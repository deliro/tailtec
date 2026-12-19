//! Opportunistic `ChaCha20` offload to the XIAO ESP32-S3's second core.
use core::{
    cell::RefCell,
    sync::atomic::{AtomicU8, AtomicU32, Ordering::Relaxed},
};

use allocator_api2::boxed::Box;
use embassy_sync::{
    blocking_mutex::{Mutex, raw::CriticalSectionRawMutex},
    signal::Signal,
};
use esp_alloc::InternalMemory;
use esp_hal::{
    peripherals::{CPU_CTRL, FROM_CPU_INTR1},
    system::Stack,
};
use esp_rtos::embassy::Executor;
use static_cell::StaticCell;
use tailtec_core::wireguard::{ChaChaImpl, Scalar};
use zeroize::Zeroize;

const CPU1_STACK_BYTES: usize = 4096;
const BLOCK_BYTES: usize = 64;
const MIN_PACKET_BYTES: usize = 768;
const WORK_BYTES: usize = 6 * BLOCK_BYTES;

type Buffer = Box<Job, InternalMemory>;

struct Job {
    key: [u8; 32],
    nonce: [u8; 12],
    counter: u32,
    len: usize,
    bytes: [u8; WORK_BYTES],
}

impl Job {
    const fn new() -> Self {
        Self {
            key: [0; 32],
            nonce: [0; 12],
            counter: 0,
            len: 0,
            bytes: [0; WORK_BYTES],
        }
    }

    const fn prepare(&mut self, key: &[u8; 32], nonce: &[u8; 12], counter: u32, buf: &[u8]) {
        self.key.copy_from_slice(key);
        self.nonce.copy_from_slice(nonce);
        self.counter = counter;
        self.len = buf.len();
        self.bytes.split_at_mut(self.len).0.copy_from_slice(buf);
    }

    fn run(&mut self) {
        let (bytes, _) = self.bytes.split_at_mut(self.len);
        Scalar::apply_keystream(&self.key, &self.nonce, self.counter, bytes);
        self.key.zeroize();
        self.nonce.zeroize();
        self.counter.zeroize();
    }

    fn clear(&mut self) {
        self.key.zeroize();
        self.nonce.zeroize();
        self.counter.zeroize();
        self.bytes.split_at_mut(self.len).0.zeroize();
        self.len = 0;
    }
}

// Each state containing a buffer has sole ownership of it. Reserved and Working hand it to
// CPU0 and CPU1 respectively. An abandoned Working job must recycle the buffer before another
// caller can submit a request. The mutex only protects ownership transfers.
enum Slot {
    Offline,
    Available(Buffer),
    Reserved,
    Pending(Buffer),
    Working,
    Complete(Buffer),
    Abandoned,
}

static SLOT: Mutex<CriticalSectionRawMutex, RefCell<Slot>> =
    Mutex::new(RefCell::new(Slot::Offline));
static WAKE: Signal<CriticalSectionRawMutex, ()> = Signal::new();
static EXECUTOR: StaticCell<Executor> = StaticCell::new();

static ACTIVE: AtomicU8 = AtomicU8::new(0);
static SUBMITTED: AtomicU32 = AtomicU32::new(0);
static APPLIED: AtomicU32 = AtomicU32::new(0);
static BYTES: AtomicU32 = AtomicU32::new(0);
static MISSED: AtomicU32 = AtomicU32::new(0);
static BUSY: AtomicU32 = AtomicU32::new(0);

fn with_slot<T>(f: impl FnOnce(&mut Slot) -> T) -> T {
    SLOT.lock(|slot| f(&mut slot.borrow_mut()))
}

fn recycle(mut job: Buffer) {
    job.clear();
    with_slot(|slot| *slot = Slot::Available(job));
}

pub fn start(cpu: CPU_CTRL<'static>, interrupt: FROM_CPU_INTR1<'static>) {
    // Both allocations are fallible. Keep the CPU0-only path if either allocation fails.
    let Ok(buffer) = Box::try_new_in(Job::new(), InternalMemory) else {
        return;
    };
    let Ok(stack) = Box::try_new_in(Stack::<CPU1_STACK_BYTES>::new(), InternalMemory) else {
        return;
    };
    esp_rtos::start_second_core(cpu, interrupt, Box::leak(stack), move || {
        EXECUTOR.init(Executor::new()).run(|spawner| {
            if let Ok(task) = worker(buffer) {
                spawner.spawn(task);
            }
        });
    });
}

#[embassy_executor::task]
async fn worker(buffer: Buffer) {
    with_slot(|slot| *slot = Slot::Available(buffer));
    ACTIVE.store(1, Relaxed);
    loop {
        WAKE.wait().await;
        let pending = with_slot(|slot| {
            if matches!(slot, Slot::Pending(_)) {
                Some(core::mem::replace(slot, Slot::Working))
            } else {
                None
            }
        });
        let Some(Slot::Pending(mut job)) = pending else {
            continue;
        };
        job.run();
        let abandoned = with_slot(|slot| {
            if matches!(slot, Slot::Abandoned) {
                Some(job)
            } else {
                *slot = Slot::Complete(job);
                None
            }
        });
        if let Some(job) = abandoned {
            recycle(job);
        }
    }
}

pub struct Dual;

impl ChaChaImpl for Dual {
    fn apply_keystream(key: &[u8; 32], nonce: &[u8; 12], counter: u32, buf: &mut [u8]) {
        if buf.len() < MIN_PACKET_BYTES || ACTIVE.load(Relaxed) == 0 {
            Scalar::apply_keystream(key, nonce, counter, buf);
            return;
        }
        let available = with_slot(|slot| {
            if matches!(slot, Slot::Available(_)) {
                Some(core::mem::replace(slot, Slot::Reserved))
            } else {
                None
            }
        });
        let Some(Slot::Available(mut job)) = available else {
            BUSY.fetch_add(1, Relaxed);
            Scalar::apply_keystream(key, nonce, counter, buf);
            return;
        };

        // Give CPU1 about a third of the packet in whole blocks. CPU0's larger share
        // gives CPU1 time to wake up. Keep the partial final block on CPU0.
        let blocks = (buf.len() / 3 / BLOCK_BYTES).min(WORK_BYTES / BLOCK_BYTES);
        let worker_bytes = blocks.saturating_mul(BLOCK_BYTES);
        let (head, tail) = buf.split_at_mut(worker_bytes);
        job.prepare(key, nonce, counter, head);
        with_slot(|slot| *slot = Slot::Pending(job));
        SUBMITTED.fetch_add(1, Relaxed);
        WAKE.signal(());

        let tail_counter = counter.wrapping_add(u32::try_from(blocks).unwrap_or_default());
        Scalar::apply_keystream(key, nonce, tail_counter, tail);

        // Check once after finishing CPU0's share. Only this call can claim its result.
        // If CPU1 is late, run the untouched head locally and let CPU1 discard its result.
        let completion = with_slot(|slot| match slot {
            Slot::Pending(_) | Slot::Complete(_) => core::mem::replace(slot, Slot::Reserved),
            Slot::Working => {
                *slot = Slot::Abandoned;
                Slot::Abandoned
            }
            _ => Slot::Abandoned,
        });
        match completion {
            Slot::Complete(job) => {
                head.copy_from_slice(job.bytes.split_at(job.len).0);
                recycle(job);
                APPLIED.fetch_add(1, Relaxed);
                BYTES.fetch_add(u32::try_from(worker_bytes).unwrap_or_default(), Relaxed);
                return;
            }
            Slot::Pending(job) => recycle(job),
            _ => {}
        }
        MISSED.fetch_add(1, Relaxed);
        Scalar::apply_keystream(key, nonce, counter, head);
    }

    fn name() -> &'static str {
        "dual-core"
    }
}

#[inline(never)]
pub fn report() {
    esp_println::println!(
        "TAILTEC WG DUAL active={} submitted={} applied={} cpu1_bytes={} missed={} busy={}",
        ACTIVE.load(Relaxed),
        SUBMITTED.load(Relaxed),
        APPLIED.load(Relaxed),
        BYTES.load(Relaxed),
        MISSED.load(Relaxed),
        BUSY.load(Relaxed)
    );
}
