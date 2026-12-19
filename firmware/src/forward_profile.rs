//! CPU0 elapsed cycles per synchronous poll, including interrupt/preemption time.
//! USB snapshots wrap modulo 2^32. Take differences around a short transfer.
use core::{
    sync::atomic::{AtomicU32, Ordering::Relaxed},
    task::Poll,
};
use embassy_time::Instant;
use xtensa_lx::timer::get_cycle_count;

#[derive(Default)]
pub struct PollCycles(AtomicU32);

impl PollCycles {
    const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    pub fn record(&self, start: u32) {
        self.0
            .fetch_add(get_cycle_count().wrapping_sub(start), Relaxed);
    }
}

pub static STATION: PollCycles = PollCycles::new();
pub static OVERLAY: PollCycles = PollCycles::new();
pub static TUNNEL: PollCycles = PollCycles::new();
pub static SERVICE: PollCycles = PollCycles::new();
static READY: AtomicU32 = AtomicU32::new(0);
static BLOCKED: AtomicU32 = AtomicU32::new(0);
static WAIT_US: AtomicU32 = AtomicU32::new(0);

#[derive(Default)]
pub struct UdpAttempt(Option<Instant>);

impl UdpAttempt {
    pub fn observe<T, E>(&mut self, poll: &Poll<Result<T, E>>) {
        match poll {
            Poll::Ready(Ok(_)) => {
                READY.fetch_add(1, Relaxed);
            }
            Poll::Pending if self.0.is_none() => {
                self.0 = Some(Instant::now());
                BLOCKED.fetch_add(1, Relaxed);
            }
            _ => {}
        }
    }
}

impl Drop for UdpAttempt {
    fn drop(&mut self) {
        if let Some(start) = self.0 {
            let us = u32::try_from(start.elapsed().as_micros()).unwrap_or(u32::MAX);
            WAIT_US.fetch_add(us, Relaxed);
        }
    }
}

#[inline(never)]
pub fn report() {
    esp_println::println!(
        "TAILTEC FORWARD us={} station={} overlay={} tunnel={} service={} udp_ok={} udp_blocked={} wait_us={}",
        Instant::now().as_micros(),
        STATION.0.load(Relaxed),
        OVERLAY.0.load(Relaxed),
        TUNNEL.0.load(Relaxed),
        SERVICE.0.load(Relaxed),
        READY.load(Relaxed),
        BLOCKED.load(Relaxed),
        WAIT_US.load(Relaxed)
    );
    let cycles = tailtec_core::wireguard::profile::cycles();
    esp_println::println!(
        "TAILTEC TUNNEL map={} encode={} decode={} control={} chacha={}",
        cycles.map,
        cycles.encode,
        cycles.decode,
        cycles.control,
        cycles.chacha
    );
    #[cfg(feature = "xiao-wg-dual")]
    crate::wg_dual::report();
}
