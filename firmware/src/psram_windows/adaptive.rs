//! Shared TX extensions for sockets with guaranteed PSRAM windows.

use core::{cell::RefCell, fmt, task::Waker};

use embassy_net::tcp::{TcpSendBuffer, TcpSocket};
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::Instant;
use heapless::Vec;
use zeroize::Zeroize;

#[cfg(test)]
#[path = "adaptive/tests.rs"]
mod tests;

const BLOCKS: usize = 8;
const BLOCK_BYTES: usize = 64 * 1024;
pub(super) const BYTES: usize = BLOCKS * BLOCK_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockId(u8);

impl BlockId {
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl fmt::Display for BlockId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.get().fmt(formatter)
    }
}

struct Block {
    id: BlockId,
    storage: &'static mut [u8; BLOCK_BYTES],
}

struct Bank {
    base: usize,
    free: Vec<Block, BLOCKS>,
    peak: usize,
    taken: usize,
    returned: usize,
    waiter: Option<Waker>,
}

impl Bank {
    fn new(storage: &'static mut [u8; BYTES]) -> Self {
        let base = storage.as_ptr().addr();
        let (blocks, _) = storage.as_chunks_mut::<BLOCK_BYTES>();
        let free = (0_u8..)
            .zip(blocks)
            .map(|(index, storage)| Block {
                id: BlockId(index),
                storage,
            })
            .collect();
        Self {
            base,
            free,
            peak: 0,
            taken: 0,
            returned: 0,
            waiter: None,
        }
    }

    fn parse_returned(&self, storage: &'static mut [u8]) -> Option<Block> {
        let offset = storage.as_ptr().addr().checked_sub(self.base)?;
        if offset >= BYTES || !offset.is_multiple_of(BLOCK_BYTES) {
            return None;
        }
        Some(Block {
            id: BlockId(u8::try_from(offset / BLOCK_BYTES).ok()?),
            storage: storage.try_into().ok()?,
        })
    }

    fn take(&mut self) -> Option<Block> {
        let block = self.free.pop()?;
        self.taken = self.taken.wrapping_add(1);
        self.peak = self.peak.max(BLOCKS.saturating_sub(self.free.len()));
        Some(block)
    }

    fn give_back(&mut self, block: Block) -> Option<()> {
        self.free.push(block).ok()?;
        self.returned = self.returned.wrapping_add(1);
        Some(())
    }

    fn snapshot(&self) -> Snapshot {
        let free = self.free.len();
        Snapshot {
            blocks: BLOCKS,
            block_bytes: BLOCK_BYTES,
            free,
            in_use: BLOCKS.saturating_sub(free),
            peak: self.peak,
            taken: self.taken,
            returned: self.returned,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Snapshot {
    pub blocks: usize,
    pub block_bytes: usize,
    pub free: usize,
    pub in_use: usize,
    pub peak: usize,
    pub taken: usize,
    pub returned: usize,
}

static BANK: Mutex<CriticalSectionRawMutex, RefCell<Option<Bank>>> = Mutex::new(RefCell::new(None));

pub(super) fn initialize(storage: &'static mut [u8; BYTES]) -> Option<()> {
    let bank = Bank::new(storage);
    BANK.lock(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_some() {
            return None;
        }
        *slot = Some(bank);
        Some(())
    })
}

/// Whether startup installed the bank. A bank with no free blocks is available.
pub fn available() -> bool {
    BANK.lock(|slot| slot.borrow().is_some())
}

pub struct Grant {
    id: BlockId,
    buffer: TcpSendBuffer,
}

pub struct InstalledLease(BlockId);

impl InstalledLease {
    pub const fn block_id(&self) -> BlockId {
        self.0
    }
}

impl Grant {
    pub fn install(self, destination: &mut TcpSocket<'_>) -> Option<InstalledLease> {
        destination
            .extend_send_buffer(self.buffer)
            .then_some(InstalledLease(self.id))
    }
}

pub fn take() -> Option<Grant> {
    let Block { id, storage } = BANK.lock(|slot| slot.borrow_mut().as_mut()?.take())?;
    Some(Grant {
        id,
        buffer: TcpSendBuffer::new(storage, recycle),
    })
}

/// Called by the head of the relay FIFO after an unsuccessful take.
pub fn wait_for_return(waker: &Waker) {
    let ready = BANK.lock(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(bank) = slot.as_mut() else {
            return false;
        };
        if !bank.free.is_empty() {
            return true;
        }
        if bank.waiter.as_ref().is_none_or(|old| !old.will_wake(waker)) {
            bank.waiter = Some(waker.clone());
        }
        false
    });
    if ready {
        waker.wake_by_ref();
    }
}

fn recycle(storage: &'static mut [u8]) {
    let Some(block) = BANK.lock(|slot| slot.borrow().as_ref()?.parse_returned(storage)) else {
        super::reboot_without_psram("TX bank returned block address");
    };
    // The lease owns the block until this callback. Keep it out of the free
    // stack while scrubbing so a concurrent borrower only sees cleared bytes.
    block.storage.as_mut_slice().zeroize();
    let Some(waiter) = BANK.lock(|slot| {
        let mut slot = slot.borrow_mut();
        let bank = slot.as_mut()?;
        bank.give_back(block)?;
        Some(bank.waiter.take())
    }) else {
        super::reboot_without_psram("TX bank returned block count");
    };
    if let Some(waiter) = waiter {
        waiter.wake();
    }
}

pub fn snapshot() -> Snapshot {
    let empty = Snapshot {
        blocks: 0,
        block_bytes: BLOCK_BYTES,
        free: 0,
        in_use: 0,
        peak: 0,
        taken: 0,
        returned: 0,
    };
    BANK.lock(|slot| slot.borrow().as_ref().map_or(empty, Bank::snapshot))
}

pub fn report() {
    let s = snapshot();
    esp_println::println!(
        "TAILTEC SOCKS TX BANK total={} block_bytes={} free={} used={} peak={} takes={} returns={} free_bytes={} used_bytes={} peak_bytes={} ms={}",
        s.blocks,
        s.block_bytes,
        s.free,
        s.in_use,
        s.peak,
        s.taken,
        s.returned,
        s.free.saturating_mul(s.block_bytes),
        s.in_use.saturating_mul(s.block_bytes),
        s.peak.saturating_mul(s.block_bytes),
        Instant::now().as_millis()
    );
}
