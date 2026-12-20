use core::{
    cell::{Cell, RefCell},
    future::Future,
    mem,
    pin::pin,
    task::Context,
};

use embassy_net::tcp::{SendBufferReturn, TcpSendBuffer, TcpSocket};
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
#[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
use embassy_sync::waitqueue::WakerRegistration;
use embassy_time::{Duration, Instant};
use heapless::Vec;
use static_cell::ConstStaticCell;
use zeroize::Zeroize;

use crate::network_status::MAX_SOCKS_CAPACITY;
#[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
use crate::psram_windows::adaptive::{self, BlockId};

pub const CAPACITY: usize = 2304;
const PRESSURE_BYTES: u64 = 4096;
const PRESSURE_TIME: Duration = Duration::from_secs(1);
const CONTESTED_TENURE: Duration = Duration::from_secs(3);
const DIRECTIONS: usize = MAX_SOCKS_CAPACITY * 2;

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
    #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
    waker: RefCell<WakerRegistration>,
}

impl Arbiter {
    pub const fn new() -> Self {
        Self {
            next: Cell::new(0),
            waiting: RefCell::new(Vec::new()),
            #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
            waker: RefCell::new(WakerRegistration::new()),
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
    fn try_take(&self, mode: Mode, cx: &Context<'_>) -> Option<Grant> {
        #[cfg(not(all(target_arch = "xtensa", feature = "xiao-psram-adaptive")))]
        let _ = cx;
        if self.arbiter.waiting.borrow().first() != Some(&self.ticket) {
            return None;
        }
        #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
        if mode.is_adaptive() {
            let grant = adaptive::take();
            if grant.is_none() {
                adaptive::wait_for_return(cx.waker());
            }
            return grant.map(Grant::Psram);
        }
        if matches!(mode, Mode::LegacyDownload)
            && let Some(loan) = DOWNLOAD.take(|storage| DOWNLOAD.recycle(storage))
        {
            return Some(Grant::Sram(loan));
        }
        take().map(Grant::Sram)
    }
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        let mut waiting = self.arbiter.waiting.borrow_mut();
        #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
        let was_first = waiting.first() == Some(&self.ticket);
        waiting.retain(|ticket| *ticket != self.ticket);
        #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
        if was_first && !waiting.is_empty() {
            self.arbiter.waker.borrow_mut().wake();
        }
    }
}

#[derive(Clone, Copy)]
pub enum Mode {
    Legacy,
    LegacyDownload,
    #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
    Adaptive,
}

impl Mode {
    pub const fn is_adaptive(self) -> bool {
        match self {
            Self::Legacy | Self::LegacyDownload => false,
            #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
            Self::Adaptive => true,
        }
    }
}

#[derive(Clone, Copy)]
pub enum Flow {
    Upload,
    Download,
}

#[derive(Clone, Copy)]
pub struct Connection {
    #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
    id: u32,
    pub port: u16,
}

impl Connection {
    pub fn new(mode: Mode, client: &TcpSocket<'_>) -> Self {
        #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
        static NEXT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);
        #[cfg(not(all(target_arch = "xtensa", feature = "xiao-psram-adaptive")))]
        let _ = mode;
        Self {
            #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
            id: if mode.is_adaptive() {
                NEXT.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
            } else {
                0
            },
            port: client.remote_endpoint().map_or(0, |endpoint| endpoint.port),
        }
    }

    #[cfg_attr(
        not(all(target_arch = "xtensa", feature = "xiao-psram-adaptive")),
        allow(
            clippy::unused_self,
            reason = "Only adaptive connections carry a log ID."
        )
    )]
    pub const fn id(self) -> u32 {
        #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
        return self.id;
        #[cfg(not(all(target_arch = "xtensa", feature = "xiao-psram-adaptive")))]
        return 0;
    }
}

#[cfg(any(test, all(target_arch = "xtensa", feature = "xiao-psram-adaptive")))]
struct AckDeadline {
    last_progress: Instant,
    queued: usize,
}

#[cfg(any(test, all(target_arch = "xtensa", feature = "xiao-psram-adaptive")))]
impl AckDeadline {
    const fn new(now: Instant, queued: usize) -> Self {
        Self {
            last_progress: now,
            queued,
        }
    }

    fn stalled(&mut self, now: Instant, queued: usize) -> bool {
        if queued < self.queued {
            self.queued = queued;
            self.last_progress = now;
        }
        now.saturating_duration_since(self.last_progress) >= Duration::from_secs(15)
    }
}

enum Grant {
    Sram(TcpSendBuffer),
    #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
    Psram(adaptive::Grant),
}

impl Grant {
    fn install(self, destination: &mut TcpSocket<'_>) -> Option<InstalledLease> {
        match self {
            Self::Sram(buffer) => destination
                .extend_send_buffer(buffer)
                .then_some(InstalledLease::Sram),
            #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
            Self::Psram(grant) => Some(InstalledLease::Psram(PsramLease {
                installed: grant.install(destination)?,
                peak: Peak::Unseen,
            })),
        }
    }
}

enum InstalledLease {
    Sram,
    #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
    Psram(PsramLease),
}

impl InstalledLease {
    #[cfg_attr(
        not(all(target_arch = "xtensa", feature = "xiao-psram-adaptive")),
        allow(
            clippy::missing_const_for_fn,
            reason = "The adaptive lease samples the clock and socket queue."
        )
    )]
    fn drain(self, destination: &TcpSocket<'_>) -> DrainingLease {
        #[cfg(not(all(target_arch = "xtensa", feature = "xiao-psram-adaptive")))]
        let _ = destination;
        match self {
            Self::Sram => DrainingLease::Sram,
            #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
            Self::Psram(lease) => DrainingLease::Psram {
                lease,
                ack: AckDeadline::new(Instant::now(), destination.send_queue()),
            },
        }
    }
}

#[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
struct PsramLease {
    installed: adaptive::InstalledLease,
    peak: Peak,
}

#[cfg(any(test, all(target_arch = "xtensa", feature = "xiao-psram-adaptive")))]
#[derive(PartialEq, Eq)]
enum Peak {
    Unseen,
    Recorded,
}

#[cfg(any(test, all(target_arch = "xtensa", feature = "xiao-psram-adaptive")))]
impl Peak {
    const fn record(&mut self) -> Self {
        mem::replace(self, Self::Recorded)
    }
}

#[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
#[repr(u8)]
enum WaitReport {
    Pending,
    Reported,
}

enum DrainingLease {
    Sram,
    #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
    Psram {
        lease: PsramLease,
        ack: AckDeadline,
    },
}

enum State<'a> {
    Base,
    Waiting(Waiter<'a>),
    Extended {
        granted: Instant,
        lease: InstalledLease,
    },
    Draining(DrainingLease),
}

#[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
impl State<'_> {
    const fn block_id(&self) -> Option<BlockId> {
        match self {
            Self::Extended {
                lease: InstalledLease::Psram(lease),
                ..
            }
            | Self::Draining(DrainingLease::Psram { lease, .. }) => {
                Some(lease.installed.block_id())
            }
            _ => None,
        }
    }
}

pub enum ReclaimProgress {
    ForwardingAllowed,
    WaitingForRelease,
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
    state: State<'a>,
    sample: Option<Sample>,
    last_pressure: Instant,
    stats: Stats,
    mode: Mode,
    #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
    connection: Connection,
    #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
    flow: Flow,
    #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
    wait_report: WaitReport,
}

impl<'a> Demand<'a> {
    pub const fn new(base: usize, mode: Mode, connection: Connection, flow: Flow) -> Self {
        #[cfg(not(all(target_arch = "xtensa", feature = "xiao-psram-adaptive")))]
        let _ = (connection, flow);
        Self {
            state: State::Base,
            sample: None,
            last_pressure: Instant::MIN,
            mode,
            stats: Stats {
                base,
                grants: 0,
                releases: 0,
            },
            #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
            connection,
            #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
            flow,
            #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
            wait_report: WaitReport::Pending,
        }
    }

    pub const fn stats(&self) -> Stats {
        self.stats
    }

    pub const fn holds_extension(&self) -> bool {
        matches!(self.state, State::Extended { .. } | State::Draining(_))
    }

    pub const fn can_splice_after_reclaim(upload: &Self, download: &Self) -> bool {
        // Keep uploads on the socket relay once they have used an extension.
        upload.stats.releases == 0
            && download.stats.releases != 0
            && !upload.holds_extension()
            && !download.holds_extension()
    }

    pub fn connected(&self, destination: &TcpSocket<'_>) {
        self.event("connect", destination, 0);
    }

    pub fn retire_for_splice(&mut self, returned: SendBufferReturn, forwarded: u64) {
        self.event_snapshot("splice", self.stats.base, forwarded, 0);
        if returned == SendBufferReturn::Returned {
            self.stats.releases = self.stats.releases.saturating_add(1);
        }
        self.reset();
    }

    fn reset(&mut self) {
        self.state = State::Base;
        self.sample = None;
    }

    // Pause writes in this direction until the extension can be returned.
    // The policy poll wakes the lane even when both legs are quiet.
    #[cfg_attr(
        not(all(target_arch = "xtensa", feature = "xiao-psram-adaptive")),
        allow(
            clippy::unnecessary_wraps,
            reason = "Only the adaptive path has an ACK deadline."
        )
    )]
    pub fn poll_reclaim(
        &mut self,
        destination: &mut TcpSocket<'_>,
        forwarded: u64,
        arbiter: Option<&Arbiter>,
        cx: &mut Context<'_>,
    ) -> Result<ReclaimProgress, &'static str> {
        let adaptive = self.mode.is_adaptive();
        if adaptive && matches!(self.state, State::Base | State::Waiting(_)) {
            if matches!(self.state, State::Waiting(_))
                && (self.pressure_expired() || !destination.may_send())
            {
                self.reset();
            }
            // Measure progress even if the previous poll ended without pressure.
            if self
                .sample
                .is_none_or(|sample| sample.at.elapsed() >= PRESSURE_TIME)
            {
                self.sample = Some(Sample {
                    at: Instant::now(),
                    forwarded,
                });
            }
        }
        if let State::Extended { granted, .. } = self.state
            && (self.pressure_expired()
                || (adaptive && !destination.may_send())
                || (granted.elapsed() >= CONTESTED_TENURE
                    && arbiter.is_some_and(Arbiter::contested)))
        {
            self.event("draining", destination, forwarded);
            self.state = match mem::replace(&mut self.state, State::Base) {
                State::Extended { lease, .. } => State::Draining(lease.drain(destination)),
                state => state,
            };
        }
        let State::Draining(lease) = &mut self.state else {
            return Ok(ReclaimProgress::ForwardingAllowed);
        };
        let released = match lease {
            DrainingLease::Sram => destination.release_send_buffer(),
            #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
            DrainingLease::Psram { .. } => destination.reclaim_send_buffer(),
        };
        if released {
            self.event("release", destination, forwarded);
            self.stats.releases = self.stats.releases.saturating_add(1);
            self.reset();
            // A waiting direction may have been polled earlier in this batch.
            cx.waker().wake_by_ref();
            return Ok(ReclaimProgress::ForwardingAllowed);
        }
        #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
        if let DrainingLease::Psram { ack, .. } = lease {
            if ack.stalled(Instant::now(), destination.send_queue()) {
                self.event("timeout", destination, forwarded);
                return Err("SOCKS TX drain timeout");
            }
            // The readiness API also becomes ready at FIN. After FIN the ring
            // can still contain unacknowledged extension bytes. Retry on the
            // policy timer without treating a closed send half as writable.
            if destination.may_send() {
                let _ = pin!(destination.wait_send_buffer_reclaimable()).poll(cx);
            }
            return Ok(ReclaimProgress::WaitingForRelease);
        }
        if pin!(destination.wait_send_buffer_releasable())
            .poll(cx)
            .is_ready()
        {
            Ok(ReclaimProgress::ForwardingAllowed)
        } else {
            Ok(ReclaimProgress::WaitingForRelease)
        }
    }

    pub fn observe(
        &mut self,
        source: &TcpSocket<'_>,
        destination: &mut TcpSocket<'_>,
        forwarded: u64,
        arbiter: Option<&'a Arbiter>,
        cx: &Context<'_>,
    ) {
        let Some(arbiter) = arbiter else {
            return;
        };
        let under_pressure = match self.state {
            State::Base | State::Waiting(_) => {
                source.can_recv() && destination.send_queue() == self.stats.base
            }
            // Renew only if the flow still uses the extra space and has
            // made fresh progress. A quiet trickle cannot keep the lease.
            State::Extended { .. } => destination.send_queue() > self.stats.base,
            State::Draining(_) => return,
        };
        #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
        if under_pressure
            && let State::Extended {
                lease: InstalledLease::Psram(lease),
                ..
            } = &mut self.state
            && lease.peak.record() == Peak::Unseen
        {
            self.event("peak", destination, forwarded);
        }
        if under_pressure
            && self.sample_progress(forwarded)
            && matches!(self.state, State::Base)
            && let Some(waiter) = arbiter.request()
        {
            self.state = State::Waiting(waiter);
            // Under saturation an active flow can replace an expired ticket
            // many times. One wait record covers the episode until it borrows.
            #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
            if matches!(self.wait_report, WaitReport::Pending) {
                self.wait_report = WaitReport::Reported;
                self.event("wait", destination, forwarded);
            }
        }
        if let State::Waiting(waiter) = &self.state {
            if self.pressure_expired() || (self.mode.is_adaptive() && !destination.may_send()) {
                self.reset();
                return;
            }
            #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
            if self.mode.is_adaptive() {
                arbiter.waker.borrow_mut().register(cx.waker());
            }
            if let Some(grant) = waiter.try_take(self.mode, cx)
                && let Some(lease) = grant.install(destination)
            {
                let now = Instant::now();
                self.state = State::Extended {
                    granted: now,
                    lease,
                };
                self.last_pressure = now;
                self.sample = Some(Sample { at: now, forwarded });
                self.stats.grants = self.stats.grants.saturating_add(1);
                #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
                {
                    self.wait_report = WaitReport::Pending;
                }
                self.event("grant", destination, forwarded);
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

    fn event(&self, event: &'static str, destination: &TcpSocket<'_>, forwarded: u64) {
        if self.mode.is_adaptive() {
            self.event_snapshot(
                event,
                destination.send_capacity(),
                forwarded,
                destination.send_queue(),
            );
        }
    }

    #[inline(never)]
    #[cfg_attr(
        not(all(target_arch = "xtensa", feature = "xiao-psram-adaptive")),
        allow(
            clippy::unused_self,
            clippy::missing_const_for_fn,
            reason = "The event is disabled in nonadaptive images."
        )
    )]
    fn event_snapshot(&self, event: &'static str, capacity: usize, forwarded: u64, queued: usize) {
        #[cfg(not(all(target_arch = "xtensa", feature = "xiao-psram-adaptive")))]
        let _ = (event, capacity, forwarded, queued);
        #[cfg(all(target_arch = "xtensa", feature = "xiao-psram-adaptive"))]
        if self.mode.is_adaptive() {
            let direction = match self.flow {
                Flow::Upload => "upload",
                Flow::Download => "download",
            };
            let emit = |block: &dyn core::fmt::Display| {
                esp_println::println!(
                    "TAILTEC SOCKS TX EVENT event={} id={} port={} dir={} block={} base={} capacity={} forwarded={} queued={} ms={}",
                    event,
                    self.connection.id(),
                    self.connection.port,
                    direction,
                    block,
                    self.stats.base,
                    capacity,
                    forwarded,
                    queued,
                    Instant::now().as_millis(),
                );
            };
            if let Some(index) = self.state.block_id() {
                emit(&index);
            } else {
                emit(&"none");
            }
        }
    }

    fn pressure_expired(&self) -> bool {
        self.last_pressure.elapsed() >= PRESSURE_TIME
    }

    fn sample_progress(&mut self, forwarded: u64) -> bool {
        let now = Instant::now();
        if let Some(sample) = self.sample
            && now.saturating_duration_since(sample.at) < PRESSURE_TIME
        {
            if forwarded.saturating_sub(sample.forwarded) < PRESSURE_BYTES {
                return false;
            }
            self.last_pressure = now;
            self.sample = Some(Sample { at: now, forwarded });
            return true;
        }
        self.sample = Some(Sample { at: now, forwarded });
        false
    }
}

#[cfg(test)]
mod tests {
    use embassy_net::tcp::SendBufferReturn;
    use embassy_time::Instant;

    use super::{AckDeadline, Arbiter, Connection, Demand, DrainingLease, Flow, Mode, Peak, State};

    #[test]
    fn retiring_a_direction_releases_the_oldest_fifo_place() {
        let arbiter = Arbiter::new();
        let mut demand = Demand::new(512, Mode::Legacy, Connection { port: 0 }, Flow::Upload);
        demand.state = State::Waiting(arbiter.request().unwrap());
        let next = arbiter.request().unwrap();
        assert!(!demand.holds_extension());
        demand.retire_for_splice(SendBufferReturn::NoReturn, 0);
        assert_eq!(arbiter.waiting.borrow().first(), Some(&next.ticket));
        let mut reverse = Demand::new(512, Mode::Legacy, Connection { port: 0 }, Flow::Download);
        reverse.retire_for_splice(SendBufferReturn::Returned, 0);
        assert_eq!(demand.stats().releases, 0);
        assert_eq!(reverse.stats().releases, 1);
    }

    #[test]
    fn splice_after_reclaim_requires_only_a_download_release_and_no_held_extension() {
        let connection = Connection { port: 0 };
        let mut upload = Demand::new(512, Mode::Legacy, connection, Flow::Upload);
        let mut download = Demand::new(512, Mode::Legacy, connection, Flow::Download);
        assert!(!Demand::can_splice_after_reclaim(&upload, &download));

        download.stats.releases = 1;
        assert!(Demand::can_splice_after_reclaim(&upload, &download));

        upload.state = State::Draining(DrainingLease::Sram);
        assert!(!Demand::can_splice_after_reclaim(&upload, &download));
        upload.state = State::Base;
        download.state = State::Draining(DrainingLease::Sram);
        assert!(!Demand::can_splice_after_reclaim(&upload, &download));
        download.state = State::Base;

        upload.stats.releases = 1;
        assert!(!Demand::can_splice_after_reclaim(&upload, &download));
        download.stats.releases = 0;
        assert!(!Demand::can_splice_after_reclaim(&upload, &download));
    }

    #[test]
    fn peak_is_recorded_once_for_each_lease() {
        let mut first = Peak::Unseen;
        assert!(first.record() == Peak::Unseen);
        assert!(first.record() == Peak::Recorded);
        let mut next = Peak::Unseen;
        assert!(next.record() == Peak::Unseen);
    }

    #[test]
    fn only_a_decrease_in_the_draining_queue_renews_its_ack_deadline() {
        let mut ack = AckDeadline::new(Instant::from_secs(1), 32_000);
        assert!(!ack.stalled(Instant::from_secs(15), 32_000));
        assert!(!ack.stalled(Instant::from_secs(16), 31_000));
        assert!(!ack.stalled(Instant::from_secs(30), 31_000));
        assert!(ack.stalled(Instant::from_secs(31), 31_000));
    }

    #[test]
    fn draining_can_continue_past_fifteen_seconds_while_acks_make_progress() {
        let mut ack = AckDeadline::new(Instant::from_secs(1), 32_000);
        assert!(!ack.stalled(Instant::from_secs(15), 24_000));
        assert!(!ack.stalled(Instant::from_secs(29), 16_000));
        assert!(!ack.stalled(Instant::from_secs(43), 9_000));
        assert!(!ack.stalled(Instant::from_secs(57), 9_000));
        assert!(ack.stalled(Instant::from_secs(58), 9_000));
    }
}
