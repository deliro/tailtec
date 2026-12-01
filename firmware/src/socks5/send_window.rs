use core::{
    cell::{Cell, RefCell},
    future::Future,
    pin::pin,
    task::Context,
};

use embassy_net::tcp::{TcpSendBuffer, TcpSocket};
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::{Duration, Instant};
use heapless::Vec;
use static_cell::ConstStaticCell;
use zeroize::Zeroize;

use crate::network_status::SOCKS_CAPACITY;

pub const CAPACITY: usize = 2304;
const PRESSURE_BYTES: u64 = 4096;
const PRESSURE_TIME: Duration = Duration::from_secs(1);
const CONTESTED_TENURE: Duration = Duration::from_secs(3);
const DIRECTIONS: usize = SOCKS_CAPACITY as usize * 2;

struct Bank<const N: usize> {
    initial: ConstStaticCell<[u8; N]>,
    recycled: Mutex<CriticalSectionRawMutex, RefCell<Option<&'static mut [u8]>>>,
}

impl<const N: usize> Bank<N> {
    const fn new() -> Self {
        Self {
            initial: ConstStaticCell::new([0; N]),
            recycled: Mutex::new(RefCell::new(None)),
        }
    }

    fn lease(&'static self) -> Option<&'static mut [u8]> {
        self.recycled
            .lock(|recycled| recycled.borrow_mut().take())
            .or_else(|| self.initial.try_take().map(<[u8; N]>::as_mut_slice))
    }

    fn take(&'static self, return_buffer: fn(&'static mut [u8])) -> Option<TcpSendBuffer> {
        self.lease()
            .map(|storage| TcpSendBuffer::new(storage, return_buffer))
    }

    fn recycle(&self, storage: &'static mut [u8]) {
        storage.zeroize();
        self.recycled
            .lock(|recycled| *recycled.borrow_mut() = Some(storage));
    }
}

// Each independent bank occupies the RTC space freed by removing queued SYNs.
#[cfg_attr(target_arch = "xtensa", esp_hal::ram(unstable(rtc_fast)))]
static FAST: Bank<CAPACITY> = Bank::new();
#[cfg_attr(target_arch = "xtensa", esp_hal::ram(unstable(rtc_slow)))]
static SLOW: Bank<CAPACITY> = Bank::new();

pub fn take() -> Option<TcpSendBuffer> {
    FAST.take(|storage| FAST.recycle(storage))
        .or_else(|| SLOW.take(|storage| SLOW.recycle(storage)))
}

// The primary's remaining shared-arena storage serves as extra compact
// windows on native direct and as a loan for fast downloads on a DERP start.
static DOWNLOAD: Bank<{ super::DOWNLOAD_LOAN_BYTES }> = Bank::new();

pub struct CompactWindows(Option<&'static mut [u8]>);

impl CompactWindows {
    pub fn lease() -> Option<Self> {
        Some(Self(Some(DOWNLOAD.lease()?)))
    }

    pub fn bytes(&mut self) -> &mut [u8] {
        self.0.as_deref_mut().unwrap_or_default()
    }
}

impl Drop for CompactWindows {
    fn drop(&mut self) {
        if let Some(storage) = self.0.take() {
            DOWNLOAD.recycle(storage);
        }
    }
}

// A route's relay lanes run on the same task. The FIFO admits the oldest
// direction that still has evidence of demand before a new direction can enter.
pub struct Arbiter {
    next: Cell<u32>,
    waiting: RefCell<Vec<u32, DIRECTIONS>>,
}

impl Arbiter {
    pub const fn new() -> Self {
        Self {
            next: Cell::new(0),
            waiting: RefCell::new(Vec::new()),
        }
    }

    fn request(&self) -> Option<Waiter<'_>> {
        let ticket = self.next.get();
        self.waiting.borrow_mut().push(ticket).ok()?;
        self.next.set(ticket.wrapping_add(1));
        Some(Waiter {
            arbiter: self,
            ticket,
        })
    }

    fn contested(&self) -> bool {
        !self.waiting.borrow().is_empty()
    }
}

struct Waiter<'a> {
    arbiter: &'a Arbiter,
    ticket: u32,
}

impl Waiter<'_> {
    fn try_take(&self, relay_download: bool) -> Option<TcpSendBuffer> {
        if self.arbiter.waiting.borrow().first() != Some(&self.ticket) {
            return None;
        }
        if relay_download && let Some(loan) = DOWNLOAD.take(|storage| DOWNLOAD.recycle(storage)) {
            return Some(loan);
        }
        take()
    }
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        self.arbiter
            .waiting
            .borrow_mut()
            .retain(|ticket| *ticket != self.ticket);
    }
}

enum State<'a> {
    Base,
    Waiting(Waiter<'a>),
    Extended { granted: Instant },
    Draining,
}

#[derive(Clone, Copy)]
struct Sample {
    at: Instant,
    forwarded: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Stats {
    pub base: usize,
    pub grants: u16,
    pub releases: u16,
}

pub struct Demand<'a> {
    arbiter: Option<&'a Arbiter>,
    state: State<'a>,
    sample: Option<Sample>,
    last_pressure: Option<Instant>,
    stats: Stats,
    relay_download: bool,
}

impl<'a> Demand<'a> {
    pub const fn new(arbiter: Option<&'a Arbiter>, base: usize, relay_download: bool) -> Self {
        Self {
            arbiter,
            state: State::Base,
            sample: None,
            last_pressure: None,
            relay_download,
            stats: Stats {
                base,
                grants: 0,
                releases: 0,
            },
        }
    }

    pub const fn stats(&self) -> Stats {
        self.stats
    }

    pub fn retire_for_splice(&mut self, extension_released: bool) {
        self.stats.releases = self
            .stats
            .releases
            .saturating_add(u16::from(extension_released));
        self.state = State::Base;
        self.sample = None;
        self.last_pressure = None;
    }

    // Pause writes in this direction until ACKs retire every byte in the
    // extension. The other direction keeps running.
    pub fn poll_reclaim(&mut self, destination: &mut TcpSocket<'_>, cx: &mut Context<'_>) -> bool {
        if let State::Extended { granted } = self.state
            && (self.pressure_expired()
                || (granted.elapsed() >= CONTESTED_TENURE
                    && self.arbiter.is_some_and(Arbiter::contested)))
        {
            self.state = State::Draining;
        }
        if !matches!(self.state, State::Draining) {
            return true;
        }
        if destination.release_send_buffer() {
            self.stats.releases = self.stats.releases.saturating_add(1);
            self.state = State::Base;
            self.sample = None;
            self.last_pressure = None;
            // A waiting direction may have been polled earlier in this batch.
            cx.waker().wake_by_ref();
            return true;
        }
        pin!(destination.wait_send_buffer_releasable())
            .poll(cx)
            .is_ready()
    }

    pub fn observe(
        &mut self,
        source: &TcpSocket<'_>,
        destination: &mut TcpSocket<'_>,
        forwarded: u64,
    ) {
        let Some(arbiter) = self.arbiter else {
            return;
        };
        let under_pressure = match self.state {
            State::Base | State::Waiting(_) => {
                source.can_recv() && destination.send_queue() == self.stats.base
            }
            // Renew only if the flow still uses the extra space and has
            // made fresh progress. A quiet trickle cannot keep the lease.
            State::Extended { .. } => destination.send_queue() > self.stats.base,
            State::Draining => return,
        };
        if under_pressure
            && self.sample_progress(forwarded)
            && matches!(self.state, State::Base)
            && let Some(waiter) = arbiter.request()
        {
            self.state = State::Waiting(waiter);
        }
        if let State::Waiting(waiter) = &self.state {
            if self.pressure_expired() {
                self.state = State::Base;
            } else if waiter
                .try_take(self.relay_download)
                .is_some_and(|buffer| destination.extend_send_buffer(buffer))
            {
                let now = Instant::now();
                self.state = State::Extended { granted: now };
                self.last_pressure = Some(now);
                self.sample = Some(Sample { at: now, forwarded });
                self.stats.grants = self.stats.grants.saturating_add(1);
                #[cfg(test)]
                esp_println::println!(
                    "TAILTEC TEST TX GRANT base={} capacity={} port={}",
                    self.stats.base,
                    destination.send_capacity(),
                    destination
                        .remote_endpoint()
                        .map_or(0, |endpoint| endpoint.port)
                );
            }
        }
    }

    fn pressure_expired(&self) -> bool {
        self.last_pressure
            .is_none_or(|measured| measured.elapsed() >= PRESSURE_TIME)
    }

    fn sample_progress(&mut self, forwarded: u64) -> bool {
        let now = Instant::now();
        if let Some(sample) = self.sample
            && now.saturating_duration_since(sample.at) < PRESSURE_TIME
        {
            if forwarded.saturating_sub(sample.forwarded) < PRESSURE_BYTES {
                return false;
            }
            self.last_pressure = Some(now);
            self.sample = Some(Sample { at: now, forwarded });
            return true;
        }
        self.sample = Some(Sample { at: now, forwarded });
        false
    }
}

#[cfg(test)]
mod tests {
    use super::{Arbiter, Demand, State};

    #[test]
    fn retired_splice_demand_releases_the_oldest_fifo_place() {
        let arbiter = Arbiter::new();
        let mut demand = Demand::new(Some(&arbiter), 512, false);
        demand.state = State::Waiting(arbiter.request().unwrap());
        let next = arbiter.request().unwrap();
        demand.retire_for_splice(false);
        assert_eq!(arbiter.waiting.borrow().first(), Some(&next.ticket));

        demand.retire_for_splice(true);
        assert_eq!(demand.stats().releases, 1);
    }
}
