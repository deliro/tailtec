#[path = "socks5/send_window.rs"]
mod send_window;

use core::{
    cell::{Cell, RefCell},
    future::{Future, pending, poll_fn},
    net::{Ipv4Addr, SocketAddrV4},
    pin::{Pin, pin},
    sync::atomic::{AtomicU32, Ordering},
    task::{Context, Poll},
};

use allocator_api2::boxed::Box;
use embassy_futures::{
    join::join,
    select::{Either, select},
};
use embassy_net::{
    IpAddress, IpListenEndpoint, Stack,
    dns::DnsQueryType,
    tcp::{ConnectError, TcpSocket, TcpSplice, TcpSpliceStatus},
};
use embassy_sync::waitqueue::{MultiWakerRegistration, WakerRegistration};
use embassy_time::{Duration, Instant, Timer, with_deadline, with_timeout};
use heapless::Vec;
use tailtec_core::socks5::{Destination, Event, Method, Parser, Reply};

use crate::{
    control::{direct::clock, map::LiveMap},
    network_status::{SOCKS_CAPACITY, SocksSession},
};

const RELAY_STEPS_PER_POLL: usize = 4;
const RELAY_BYTES_PER_STEP: usize = 4 * 1280;
const MAX_ADDRESSES: usize = 4;
const LISTEN_TIMEOUT: Duration = Duration::from_secs(90);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);
const DNS_TIMEOUT: Duration = Duration::from_secs(8);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const CONNECT_ATTEMPT: Duration = Duration::from_secs(4);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(3);
static SPLICE_ACTIVATIONS: AtomicU32 = AtomicU32::new(0);
const POLICY_INTERVAL: Duration = Duration::from_millis(100);
const PEER_CHANGED: &str = "SOCKS listener peer changed";
// Two packets can be in flight before the client has to send an ACK.
const DIRECT_OVERLAY_TX_BYTES: usize = 2560;
const COMPACT_OVERLAY_TX_BYTES: usize = 640;
const FAST_LANES: usize = 4;
const DOWNLOAD_LOAN_BYTES: usize = 5760;
pub const SHARED_ARENA_BYTES: usize = (24_usize * 1024).saturating_sub(DOWNLOAD_LOAN_BYTES);
const SHARED_FAST_OVERLAY_TX_BYTES: usize = 4 * 1024;
// The former four fast TX windows total 11,776 bytes. Each new LAN
// receive window accommodates two measured Ethernet TCP segments.
const SHARED_FAST_OUTER_RX_BYTES: usize = 2944;
const PRIMARY_DOWNLOAD_BYTES: usize = 6720;
const PRIMARY_FAST_ARENA_BYTES: usize = 18_176;
const PREPARATIONS_IN_FLIGHT: u8 = 8;

struct PreparationPool {
    in_flight: Cell<u8>,
    next_ticket: Cell<u32>,
    waiting: RefCell<Vec<u32, { SOCKS_CAPACITY as usize }>>,
    waker: RefCell<WakerRegistration>,
}

impl PreparationPool {
    const fn new() -> Self {
        Self {
            in_flight: Cell::new(0),
            next_ticket: Cell::new(0),
            waiting: RefCell::new(Vec::new()),
            waker: RefCell::new(WakerRegistration::new()),
        }
    }

    async fn acquire(&self) -> Result<PreparationPermit<'_>, Reply> {
        let ticket = self.next_ticket.get();
        self.next_ticket.set(ticket.wrapping_add(1));
        self.waiting
            .borrow_mut()
            .push(ticket)
            .map_err(|_| Reply::GeneralFailure)?;
        let queued = PreparationWaiter { pool: self, ticket };
        let permit = poll_fn(|cx| {
            let in_flight = self.in_flight.get();
            if in_flight < PREPARATIONS_IN_FLIGHT && self.waiting.borrow().first() == Some(&ticket)
            {
                self.in_flight.set(in_flight.saturating_add(1));
                Poll::Ready(PreparationPermit(self))
            } else {
                // All lanes run within the same autonomous service task.
                self.waker.borrow_mut().register(cx.waker());
                Poll::Pending
            }
        })
        .await;
        drop(queued);
        Ok(permit)
    }

    fn wake_if_available(&self) {
        if self.in_flight.get() < PREPARATIONS_IN_FLIGHT && !self.waiting.borrow().is_empty() {
            self.waker.borrow_mut().wake();
        }
    }
}

struct PreparationWaiter<'a> {
    pool: &'a PreparationPool,
    ticket: u32,
}

impl Drop for PreparationWaiter<'_> {
    fn drop(&mut self) {
        // Remove canceled waiters immediately, including mid-queue entries.
        self.pool
            .waiting
            .borrow_mut()
            .retain(|ticket| *ticket != self.ticket);
        self.pool.wake_if_available();
    }
}

struct PreparationPermit<'a>(&'a PreparationPool);

impl Drop for PreparationPermit<'_> {
    fn drop(&mut self) {
        self.0
            .in_flight
            .set(self.0.in_flight.get().saturating_sub(1));
        self.0.wake_if_available();
    }
}

#[cfg(test)]
mod preparation_tests {
    use super::*;
    use core::task::Waker;

    #[test]
    fn abandoned_waiter_releases_full_queue_capacity_without_overtaking() -> Result<(), &'static str>
    {
        let pool = PreparationPool::new();
        let mut cx = Context::from_waker(Waker::noop());
        let mut busy: Vec<_, { PREPARATIONS_IN_FLIGHT as usize }> = Vec::new();
        for _ in 0..PREPARATIONS_IN_FLIGHT {
            let permit = pin!(pool.acquire()).poll(&mut cx);
            let Poll::Ready(Ok(permit)) = permit else {
                return Err("preparation permit was unavailable");
            };
            busy.push(permit).map_err(|_| "busy fixture full")?;
        }
        let mut waiters: std::vec::Vec<_> = (0..SOCKS_CAPACITY)
            .map(|_| std::boxed::Box::pin(pool.acquire()))
            .collect();
        for waiter in &mut waiters {
            if !waiter.as_mut().poll(&mut cx).is_pending() {
                return Err("full preparation pool admitted a waiter");
            }
        }
        drop(waiters.remove(1));
        let mut replacement = pin!(pool.acquire());
        if !replacement.as_mut().poll(&mut cx).is_pending() {
            return Err("cancellation did not free queue capacity for the replacement");
        }
        drop(busy.pop());
        if !replacement.as_mut().poll(&mut cx).is_pending() {
            return Err("replacement overtook the head of the queue");
        }
        let mut oldest = waiters.remove(0);
        let Poll::Ready(Ok(permit)) = oldest.as_mut().poll(&mut cx) else {
            return Err("the oldest waiter lost its queue position");
        };
        drop(waiters);
        drop(permit);
        matches!(replacement.poll(&mut cx), Poll::Ready(Ok(_)))
            .then_some(())
            .ok_or("replacement did not acquire the free permit")
    }
}

#[derive(Clone, Copy)]
pub struct Config<'a> {
    pub outer: Stack<'a>,
    pub overlay: Stack<'a>,
    pub live: &'a LiveMap,
    pub time: (u64, Instant),
    pub local_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
    pub port: u16,
    pub activity: Option<&'a Activity>,
}

pub struct Activity {
    peer: Cell<Ipv4Addr>,
    generation: Cell<u32>,
    listeners: RefCell<MultiWakerRegistration<{ SOCKS_CAPACITY as usize }>>,
    clients: Cell<u8>,
    preparations: PreparationPool,
    send_windows: send_window::Arbiter,
    splice: &'static TcpSplice,
    idle_since: Cell<Instant>,
    last_packet: Cell<Option<Instant>>,
}

impl Activity {
    pub fn new(peer: Ipv4Addr, splice: &'static TcpSplice) -> Self {
        Self {
            peer: Cell::new(peer),
            generation: Cell::new(0),
            listeners: RefCell::new(MultiWakerRegistration::new()),
            clients: Cell::new(0),
            preparations: PreparationPool::new(),
            send_windows: send_window::Arbiter::new(),
            splice,
            idle_since: Cell::new(Instant::now()),
            last_packet: Cell::new(None),
        }
    }

    pub fn route_ready(&self) {
        self.idle_since.set(Instant::now());
    }

    pub fn idle_since(&self) -> Option<Instant> {
        (!self.active_or_negotiating()).then(|| self.idle_since.get())
    }

    pub fn active_or_negotiating(&self) -> bool {
        self.has_clients()
            || self
                .last_packet
                .get()
                .is_some_and(|packet| packet.elapsed() < HANDSHAKE_TIMEOUT)
    }

    pub const fn peer(&self) -> Ipv4Addr {
        self.peer.get()
    }

    pub const fn has_clients(&self) -> bool {
        self.clients.get() != 0
    }

    pub fn select_peer(&self, peer: Ipv4Addr) {
        if self.peer.replace(peer) != peer {
            self.splice.revoke();
            self.generation.set(self.generation.get().wrapping_add(1));
            self.listeners.borrow_mut().wake();
        }
    }

    async fn peer_changed(&self) {
        let generation = self.generation.get();
        poll_fn(|cx| {
            if self.generation.get() != generation {
                return Poll::Ready(());
            }
            self.listeners.borrow_mut().register(cx.waker());
            Poll::Pending
        })
        .await;
    }

    pub fn packet(&self) {
        self.last_packet.set(Some(Instant::now()));
    }

    fn accept(&self) -> Client<'_> {
        self.clients.set(self.clients.get().saturating_add(1));
        Client { activity: self }
    }
}

struct SpliceLog {
    splice: &'static TcpSplice,
    id: u32,
}

impl Drop for SpliceLog {
    fn drop(&mut self) {
        let reason = match self.splice.status() {
            TcpSpliceStatus::Closed => "closed",
            TcpSpliceStatus::Reset => "reset",
            TcpSpliceStatus::Active => {
                self.splice.revoke();
                "cancelled"
            }
            TcpSpliceStatus::Revoked => "revoked",
            TcpSpliceStatus::TimedOut => "timeout",
            TcpSpliceStatus::Idle => "idle",
        };
        let stats = self.splice.stats();
        esp_println::println!(
            "TAILTEC SPLICE RESULT id={} reason={} upload={} download={} upload_wire={} download_wire={} upload_packets={} download_packets={}",
            self.id,
            reason,
            stats.left_to_right_bytes,
            stats.right_to_left_bytes,
            stats.left_to_right_wire_bytes,
            stats.right_to_left_wire_bytes,
            stats.left_to_right_packets,
            stats.right_to_left_packets
        );
    }
}

struct Client<'a> {
    activity: &'a Activity,
}

impl Drop for Client<'_> {
    fn drop(&mut self) {
        let clients = self.activity.clients.get().saturating_sub(1);
        self.activity.clients.set(clients);
        if clients == 0 {
            self.activity.idle_since.set(Instant::now());
        }
    }
}

#[derive(Debug)]
pub struct Stats {
    pub uploaded: u64,
    pub downloaded: u64,
    client_port: u16,
    upload_window: send_window::Stats,
    download_window: send_window::Stats,
}

#[derive(Debug)]
pub enum Outcome {
    Relayed(Stats),
    Rejected(Rejection),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    Method,
    Reply(Reply),
    Closed,
}

pub enum OverlayWindow<'a> {
    Receive(&'a mut [u8]),
    Transmit(&'a mut [u8]),
    TransmitWithDownloadLoan(&'a mut [u8]),
    Expanded {
        overlay_tx: &'a mut [u8],
        outer_rx: &'a mut [u8],
    },
}

impl OverlayWindow<'_> {
    const fn reborrow(&mut self) -> OverlayWindow<'_> {
        match self {
            Self::Receive(buffer) => OverlayWindow::Receive(buffer),
            Self::Transmit(buffer) => OverlayWindow::Transmit(buffer),
            Self::TransmitWithDownloadLoan(buffer) => {
                OverlayWindow::TransmitWithDownloadLoan(buffer)
            }
            Self::Expanded {
                overlay_tx,
                outer_rx,
            } => OverlayWindow::Expanded {
                overlay_tx,
                outer_rx,
            },
        }
    }
}

pub async fn serve<
    const RX_BYTES: usize,
    const TX_BYTES: usize,
    const OVERLAY_FIXED_BYTES: usize,
>(
    mut config: Config<'_>,
    overlay_window: OverlayWindow<'_>,
) -> Result<Outcome, &'static str> {
    serve_with::<RX_BYTES, TX_BYTES, OVERLAY_FIXED_BYTES>(&mut config, overlay_window).await
}

async fn serve_with<
    const RX_BYTES: usize,
    const TX_BYTES: usize,
    const OVERLAY_FIXED_BYTES: usize,
>(
    config: &mut Config<'_>,
    overlay_window: OverlayWindow<'_>,
) -> Result<Outcome, &'static str> {
    config.check_interfaces()?;
    let expected = if config.activity.is_some() {
        None
    } else {
        Some(config.authorized_key()?)
    };
    #[allow(
        clippy::large_stack_arrays,
        reason = "The statically allocated proxy task stores the fixed overlay TCP window."
    )]
    let mut fixed_window = [0; OVERLAY_FIXED_BYTES];
    let (client_rx, client_tx, outer_rx, download_loan) = match overlay_window {
        OverlayWindow::Receive(leased) => (leased, fixed_window.as_mut_slice(), None, false),
        OverlayWindow::Transmit(leased) => (fixed_window.as_mut_slice(), leased, None, false),
        OverlayWindow::TransmitWithDownloadLoan(leased) => {
            (fixed_window.as_mut_slice(), leased, None, true)
        }
        OverlayWindow::Expanded {
            overlay_tx,
            outer_rx,
        } => (
            fixed_window.as_mut_slice(),
            overlay_tx,
            Some(outer_rx),
            false,
        ),
    };
    let mut client = TcpSocket::new(config.overlay, client_rx, client_tx);
    // A short proxy write can use the remaining window while a full
    // segment is still waiting for its acknowledgment.
    client.set_nagle_enabled(config.activity.is_none());
    // An idle listener has no TCP peer or inactivity timer. A pending SYN
    // does, and must release this lane quickly if the peer disappears.
    client.set_timeout(Some(HANDSHAKE_TIMEOUT));
    let endpoint = IpListenEndpoint {
        addr: Some(IpAddress::Ipv4(config.local_ip)),
        port: config.port,
    };
    esp_println::println!("TAILTEC SOCKS LISTEN {} {}", config.local_ip, config.port);
    let incoming = async {
        let accept = client.accept(endpoint);
        if config.activity.is_some() {
            accept.await.map_err(|_| "SOCKS listen")
        } else {
            with_timeout(LISTEN_TIMEOUT, accept)
                .await
                .map_err(|_| "SOCKS listen timeout")?
                .map_err(|_| "SOCKS listen")
        }
    };
    let revoked = async {
        match (config.activity, expected.as_ref()) {
            (Some(activity), _) => {
                activity.peer_changed().await;
                PEER_CHANGED
            }
            (None, Some(key)) => config.revoked(key).await,
            (None, None) => pending().await,
        }
    };
    let accepted = match select(revoked, incoming).await {
        // Drop the old socket immediately, including a half-open SYN.
        // A new listener can bind before the overlay runner consumes input.
        Either::First(PEER_CHANGED) => return Err(PEER_CHANGED),
        Either::First(error) => Err(error),
        Either::Second(result) => result,
    };
    if let Err(error) = accepted {
        abort_client(&mut client).await;
        return Err(error);
    }
    if let Some(activity) = config.activity {
        config.peer_ip = activity.peer();
    }
    if client
        .remote_endpoint()
        .is_none_or(|remote| remote.addr != IpAddress::Ipv4(config.peer_ip))
    {
        abort_client(&mut client).await;
        return Err("SOCKS peer");
    }
    let key = expected.map_or_else(|| config.authorized_key(), Ok)?;
    client.set_timeout(Some(IDLE_TIMEOUT));
    let _client = config.activity.map(Activity::accept);
    let mut outgoing_rx = [0; RX_BYTES];
    let mut outgoing_tx = [0; TX_BYTES];
    let mut outgoing = TcpSocket::new(
        config.outer,
        outer_rx.unwrap_or(&mut outgoing_rx),
        &mut outgoing_tx,
    );
    outgoing.set_nagle_enabled(config.activity.is_none());
    outgoing.set_timeout(Some(IDLE_TIMEOUT));
    let outcome = match select(
        config.revoked(&key),
        session(config, &mut client, &mut outgoing, download_loan),
    )
    .await
    {
        Either::First(error) => Err(error),
        Either::Second(result) => result,
    };
    finish(&mut client, &mut outgoing, outcome).await
}

async fn abort_client(client: &mut TcpSocket<'_>) {
    client.abort();
    let _ = with_timeout(CLOSE_TIMEOUT, client.flush()).await;
}

pub async fn serve_lane<
    const RX_BYTES: usize,
    const TX_BYTES: usize,
    const OVERLAY_FIXED_BYTES: usize,
>(
    mut config: Config<'_>,
    cases: &[&str],
    mut overlay_window: OverlayWindow<'_>,
) -> Result<(), &'static str> {
    let mut cases = cases.iter();
    loop {
        let case = if config.activity.is_some() {
            "AUTONOMOUS"
        } else if let Some(case) = cases.next() {
            case
        } else {
            return Ok(());
        };
        let result = {
            let mut session = pin!(serve_with::<RX_BYTES, TX_BYTES, OVERLAY_FIXED_BYTES>(
                &mut config,
                overlay_window.reborrow()
            ));
            poll_fn(|cx| poll_session(session.as_mut(), cx)).await
        };
        match result {
            Ok(Outcome::Relayed(stats)) => {
                esp_println::println!(
                    "TAILTEC SOCKS SESSION {} upload={} download={}",
                    case,
                    stats.uploaded,
                    stats.downloaded
                );
                let up = stats.upload_window;
                let down = stats.download_window;
                if up.grants != 0 || down.grants != 0 {
                    esp_println::println!(
                        "TAILTEC SOCKS TX WINDOW port={} up_base={} up_grants={} up_releases={} down_base={} down_grants={} down_releases={}",
                        stats.client_port,
                        up.base,
                        up.grants,
                        up.releases,
                        down.base,
                        down.grants,
                        down.releases
                    );
                }
            }
            Ok(Outcome::Rejected(_)) if config.activity.is_some() => {}
            Err(PEER_CHANGED) => {}
            Err(error) if config.activity.is_some() => {
                esp_println::println!("TAILTEC SOCKS SESSION ERROR {}", error);
                // Socket initialization errors can complete without yielding.
                Timer::after_millis(100).await;
            }
            Ok(Outcome::Rejected(_)) => return Err("SOCKS rejected"),
            Err(error) => return Err(error),
        }
    }
}

pub async fn serve_autonomous(
    config: Config<'_>,
    overlay_tx: &mut [u8],
    direct: bool,
    spare: Option<(&mut [u8], &mut [u8])>,
) -> Result<(), &'static str> {
    let compact_bytes = COMPACT_OVERLAY_TX_BYTES;
    let split_arena = overlay_tx.len() == SHARED_ARENA_BYTES;
    let mut reserved = if split_arena && direct {
        Some(send_window::CompactWindows::lease().ok_or("SOCKS compact arena")?)
    } else {
        None
    };
    let reserved = reserved
        .as_mut()
        .map_or(&mut [][..], send_window::CompactWindows::bytes);
    let remaining_fast_bytes = if direct && overlay_tx.len() >= SHARED_ARENA_BYTES {
        DIRECT_OVERLAY_TX_BYTES
    } else {
        compact_bytes
    };
    let compact_total = usize::from(SOCKS_CAPACITY)
        .saturating_sub(FAST_LANES)
        .saturating_mul(compact_bytes);
    let (additional_compact, spare) = match spare.filter(|_| direct) {
        Some((fast, compact)) => (compact, Some(fast)),
        None => (&mut [][..], None),
    };
    esp_println::println!(
        "TAILTEC SOCKS OVERLAY TX bytes={}",
        overlay_tx
            .len()
            .saturating_add(if split_arena { DOWNLOAD_LOAN_BYTES } else { 0 })
            .saturating_add(additional_compact.len())
    );
    let compact_total = compact_total
        .checked_sub(additional_compact.len().saturating_add(reserved.len()))
        .ok_or("SOCKS compact arena")?;
    let fast_total = overlay_tx.len().saturating_sub(compact_total);
    let (fast, compact) = overlay_tx
        .split_at_mut_checked(fast_total)
        .ok_or("SOCKS transmit buffers")?;
    let [first, second, third, fourth] =
        fast_windows(fast, spare, remaining_fast_bytes, split_arena && !direct)?;
    let mut compact = compact
        .chunks_exact_mut(compact_bytes)
        .chain(additional_compact.chunks_exact_mut(compact_bytes))
        .chain(reserved.chunks_exact_mut(compact_bytes));
    let fast_lane = serve_lane::<1536, 1280, 1280>;
    let compact_lane = serve_lane::<1536, 256, 480>;
    // Pin every lane in the Embassy future so polling moves only references.
    macro_rules! lane {
        ($lane:ident, $buffers:ident) => {
            pin!($lane(
                config,
                &[],
                OverlayWindow::Transmit($buffers.next().ok_or("SOCKS transmit buffers")?)
            ))
        };
    }
    let mut fast: [_; FAST_LANES] = [
        pin!(fast_lane(config, &[], first)),
        pin!(fast_lane(config, &[], second)),
        pin!(fast_lane(config, &[], third)),
        pin!(fast_lane(config, &[], fourth)),
    ];
    let mut compact: [_; SOCKS_CAPACITY as usize - FAST_LANES] = [
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
        lane!(compact_lane, compact),
    ];
    match select(
        poll_fn(|cx| poll_lanes(&mut fast, cx)),
        poll_fn(|cx| poll_lanes(&mut compact, cx)),
    )
    .await
    {
        Either::First(result) | Either::Second(result) => result,
    }
}

fn fast_windows<'a>(
    fast: &'a mut [u8],
    spare: Option<&'a mut [u8]>,
    follower_bytes: usize,
    download_loan: bool,
) -> Result<[OverlayWindow<'a>; FAST_LANES], &'static str> {
    if fast.len() == PRIMARY_FAST_ARENA_BYTES {
        return primary_fast_windows(fast, spare.ok_or("SOCKS direct spare")?);
    }
    if let Some(spare) = spare
        && fast.len() == FAST_LANES.saturating_mul(SHARED_FAST_OUTER_RX_BYTES)
        && spare.len() >= FAST_LANES.saturating_mul(SHARED_FAST_OVERLAY_TX_BYTES)
    {
        let mut receive = fast
            .as_chunks_mut::<SHARED_FAST_OUTER_RX_BYTES>()
            .0
            .iter_mut();
        let mut transmit = spare
            .as_chunks_mut::<SHARED_FAST_OVERLAY_TX_BYTES>()
            .0
            .iter_mut();
        let mut next = || {
            Ok(OverlayWindow::Expanded {
                overlay_tx: transmit.next().ok_or("SOCKS transmit buffers")?,
                outer_rx: receive.next().ok_or("SOCKS receive buffers")?,
            })
        };
        return Ok([next()?, next()?, next()?, next()?]);
    }

    let primary_bytes = fast
        .len()
        .saturating_sub(FAST_LANES.saturating_sub(1).saturating_mul(follower_bytes));
    if primary_bytes < COMPACT_OVERLAY_TX_BYTES {
        return Err("SOCKS transmit buffers");
    }
    let (primary, followers) = fast
        .split_at_mut_checked(primary_bytes)
        .ok_or("SOCKS transmit buffers")?;
    let window = if download_loan {
        OverlayWindow::TransmitWithDownloadLoan
    } else {
        OverlayWindow::Transmit
    };
    let mut followers = followers.chunks_exact_mut(follower_bytes);
    let mut next = || followers.next().map(window).ok_or("SOCKS transmit buffers");
    Ok([window(primary), next()?, next()?, next()?])
}

fn primary_fast_windows<'a>(
    fast: &'a mut [u8],
    spare: &'a mut [u8],
) -> Result<[OverlayWindow<'a>; FAST_LANES], &'static str> {
    // The 16 KiB spare holds both primary windows and one follower RX.
    // The main arena holds two follower RX windows and three follower TX windows.
    let (primary_rx, spare) = spare
        .split_at_mut_checked(PRIMARY_DOWNLOAD_BYTES)
        .ok_or("SOCKS direct spare")?;
    let (primary_tx, first_rx) = spare
        .split_at_mut_checked(PRIMARY_DOWNLOAD_BYTES)
        .ok_or("SOCKS direct spare")?;
    if first_rx.len() != SHARED_FAST_OUTER_RX_BYTES {
        return Err("SOCKS direct spare");
    }
    let (receive, transmit) = fast
        .split_at_mut_checked(SHARED_FAST_OUTER_RX_BYTES.saturating_mul(2))
        .ok_or("SOCKS direct arena")?;
    let ([second_rx, third_rx], []) = receive.as_chunks_mut::<SHARED_FAST_OUTER_RX_BYTES>() else {
        return Err("SOCKS receive buffers");
    };
    let ([first_tx, second_tx, third_tx], []) =
        transmit.as_chunks_mut::<SHARED_FAST_OVERLAY_TX_BYTES>()
    else {
        return Err("SOCKS transmit buffers");
    };
    Ok([
        OverlayWindow::Expanded {
            overlay_tx: primary_tx,
            outer_rx: primary_rx,
        },
        OverlayWindow::Expanded {
            overlay_tx: first_tx,
            outer_rx: first_rx,
        },
        OverlayWindow::Expanded {
            overlay_tx: second_tx,
            outer_rx: second_rx,
        },
        OverlayWindow::Expanded {
            overlay_tx: third_tx,
            outer_rx: third_rx,
        },
    ])
}

fn poll_lanes<F: Future<Output = Result<(), &'static str>>>(
    lanes: &mut [Pin<&mut F>],
    cx: &mut Context<'_>,
) -> Poll<F::Output> {
    for lane in lanes {
        if let Poll::Ready(result) = poll_session(lane.as_mut(), cx) {
            return Poll::Ready(result);
        }
    }
    Poll::Pending
}

// Keep the session's network stack frame separate from the lane's retry loop.
#[inline(never)]
fn poll_session<F: Future>(future: Pin<&mut F>, cx: &mut Context<'_>) -> Poll<F::Output> {
    future.poll(cx)
}

impl Config<'_> {
    fn check_interfaces(&self) -> Result<(), &'static str> {
        if self.port == 0 {
            return Err("SOCKS port");
        }
        if self
            .overlay
            .config_v4()
            .map(|local| local.address.address())
            != Some(self.local_ip)
            || self
                .outer
                .config_v4()
                .is_none_or(|local| local.address.address() == self.local_ip)
        {
            return Err("SOCKS interface");
        }
        Ok(())
    }

    fn authorized_key(&self) -> Result<[u8; 32], &'static str> {
        let now = clock(self.time.0, self.time.1).unix_secs;
        let key = self
            .live
            .with_snapshot(|map| map.peer_for_ipv4(self.peer_ip, now).map(|peer| peer.key))
            .flatten()
            .ok_or("SOCKS peer")?;
        self.check(&key)?;
        Ok(key)
    }

    fn check(&self, key: &[u8; 32]) -> Result<(), &'static str> {
        let now = clock(self.time.0, self.time.1).unix_secs;
        self.live
            .with_snapshot(|map| {
                if self.activity.is_some() {
                    map.permits_owner_tcp(key, self.peer_ip, self.local_ip, self.port, now)
                } else {
                    map.permits_inbound_tcp(key, self.peer_ip, self.local_ip, self.port, now)
                }
            })
            .unwrap_or(false)
            .then_some(())
            .ok_or("SOCKS policy")
    }

    async fn revoked(&self, key: &[u8; 32]) -> &'static str {
        loop {
            if let Err(error) = self.check(key) {
                return error;
            }
            Timer::after(POLICY_INTERVAL).await;
        }
    }

    fn allowed_destination(&self, address: Ipv4Addr) -> bool {
        address != self.local_ip
            && !address.is_unspecified()
            && !address.is_loopback()
            && !address.is_multicast()
            && !address.is_broadcast()
            && self
                .outer
                .config_v4()
                .is_some_and(|local| local.address.address() != address)
    }
}

async fn session(
    config: &Config<'_>,
    client: &mut TcpSocket<'_>,
    outgoing: &mut TcpSocket<'_>,
    download_loan: bool,
) -> Result<Outcome, &'static str> {
    let deadline = Instant::now().saturating_add(HANDSHAKE_TIMEOUT);
    let prepared = async {
        let _permit = if let Some(activity) = config.activity {
            poll_fn(|cx| poll_initial_input(client, cx)).await?;
            match select(disconnected(client), activity.preparations.acquire()).await {
                Either::First(()) => return Err("SOCKS client closed"),
                Either::Second(permit) => Some(permit.map_err(|_| "SOCKS handshake queue")?),
            }
        } else {
            None
        };
        let prepare =
            Box::try_new(prepare(config, client)).map_err(|_| "SOCKS handshake memory")?;
        Box::into_pin(prepare).await
    };
    let resolved = with_deadline(deadline, prepared)
        .await
        .map_err(|_| "SOCKS handshake timeout")??;
    let (port, addresses) = match resolved {
        Ok(ready) => ready,
        Err(rejection) => return Ok(Outcome::Rejected(rejection)),
    };
    let dialed = match select(
        disconnected(client),
        dial(config, outgoing, port, addresses),
    )
    .await
    {
        Either::First(()) => return Err("SOCKS client closed"),
        Either::Second(result) => result,
    };
    match dialed {
        Ok(bound) => write_all(client, &Reply::Success.encode(Some(bound))).await?,
        Err(reply) => {
            write_all(client, &reply.encode(None)).await?;
            return Ok(Outcome::Rejected(Rejection::Reply(reply)));
        }
    }
    let _active = SocksSession::established();
    relay(client, outgoing, config.activity, download_loan)
        .await
        .map(Outcome::Relayed)
}

struct RelayPrefix<'a, 'b> {
    stats: Stats,
    upload: &'a mut send_window::Demand<'b>,
    download: &'a mut send_window::Demand<'b>,
}

async fn splice_session(
    client: &mut TcpSocket<'_>,
    outgoing: &mut TcpSocket<'_>,
    splice: &'static TcpSplice,
    prefix: RelayPrefix<'_, '_>,
) -> Option<Result<Stats, &'static str>> {
    let mut session = client.try_splice(outgoing, splice).ok()?;
    let (client_released, outgoing_released) = session.release_send_buffers();
    prefix.upload.retire_for_splice(outgoing_released);
    prefix.download.retire_for_splice(client_released);
    let mut stats = prefix.stats;
    stats.upload_window = prefix.upload.stats();
    stats.download_window = prefix.download.stats();
    let id = SPLICE_ACTIVATIONS
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    let _log = SpliceLog { splice, id };
    esp_println::println!("TAILTEC SPLICE ATTACHED id={}", id);
    match session.wait().await {
        TcpSpliceStatus::Closed => {
            let spliced = splice.stats();
            stats.uploaded = stats.uploaded.saturating_add(spliced.left_to_right_bytes);
            stats.downloaded = stats.downloaded.saturating_add(spliced.right_to_left_bytes);
            Some(Ok(stats))
        }
        TcpSpliceStatus::Reset => Some(Err("SOCKS relay read")),
        TcpSpliceStatus::TimedOut => Some(Err("SOCKS idle timeout")),
        TcpSpliceStatus::Revoked | TcpSpliceStatus::Idle | TcpSpliceStatus::Active => {
            Some(Err("SOCKS splice revoked"))
        }
    }
}

fn poll_initial_input(
    client: &mut TcpSocket<'_>,
    cx: &mut Context<'_>,
) -> Poll<Result<(), &'static str>> {
    if client.can_recv() {
        return Poll::Ready(Ok(()));
    }
    let mut probe = [0];
    match pin!(client.read(&mut probe)).poll(cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(_) => Poll::Ready(Err("SOCKS client closed")),
    }
}

// Large parsing state exists only until the address is resolved. Its permit
// and allocation are released before the outbound TCP connection is opened.
async fn prepare(
    config: &Config<'_>,
    client: &mut TcpSocket<'_>,
) -> Result<Result<(u16, Vec<Ipv4Addr, MAX_ADDRESSES>), Rejection>, &'static str> {
    let mut parser = Parser::new();
    let negotiation = negotiate(client, &mut parser).await?;
    if let Err(rejection) = negotiation {
        return Ok(Err(rejection));
    }
    let request = parser.request().ok_or("SOCKS request")?;
    let resolved = if request.port == 0 {
        Err(Reply::ConnectionNotAllowed)
    } else {
        match select(disconnected(client), resolve(config, request.destination)).await {
            Either::First(()) => return Err("SOCKS client closed"),
            Either::Second(result) => result,
        }
    };
    match resolved {
        Ok(addresses) => Ok(Ok((request.port, addresses))),
        Err(reply) => {
            write_all(client, &reply.encode(None)).await?;
            Ok(Err(Rejection::Reply(reply)))
        }
    }
}

async fn disconnected(client: &TcpSocket<'_>) {
    // A FIN leaves the client able to receive the reply. Stop DNS and SYN
    // retries only when the client can no longer receive it.
    while client.may_send() {
        Timer::after(POLICY_INTERVAL).await;
    }
}

enum Handshake {
    NeedMore,
    Method(Method),
    Connect,
    Reject(Reply),
    Close,
}

async fn negotiate(
    socket: &mut TcpSocket<'_>,
    parser: &mut Parser,
) -> Result<Result<(), Rejection>, &'static str> {
    loop {
        match poll_fn(|cx| poll_handshake(socket, parser, cx)).await? {
            Handshake::NeedMore => {}
            Handshake::Method(method) => {
                write_all(socket, &method.encode()).await?;
                if method == Method::Unsupported {
                    return Ok(Err(Rejection::Method));
                }
            }
            Handshake::Connect => return Ok(Ok(())),
            Handshake::Reject(reply) => {
                write_all(socket, &reply.encode(None)).await?;
                return Ok(Err(Rejection::Reply(reply)));
            }
            Handshake::Close => return Ok(Err(Rejection::Closed)),
        }
    }
}

#[inline(never)]
fn poll_handshake(
    socket: &mut TcpSocket<'_>,
    parser: &mut Parser,
    cx: &mut Context<'_>,
) -> Poll<Result<Handshake, &'static str>> {
    if !socket.can_recv() {
        // The empty ring stays empty until its runner is polled. read()
        // distinguishes a clean FIN from a reset and registers the waker.
        let mut probe = [0];
        return match pin!(socket.read(&mut probe)).poll(cx) {
            Poll::Ready(Ok(0)) => Poll::Ready(Ok(match parser.end_of_input() {
                Event::Reject(reply) => Handshake::Reject(reply),
                _ => Handshake::Close,
            })),
            Poll::Ready(_) => Poll::Ready(Err("SOCKS read")),
            Poll::Pending => Poll::Pending,
        };
    }
    // Keep any pipelined application bytes in the receive ring for the relay.
    let read = socket.read_with(|bytes| {
        let progress = parser.feed(bytes);
        let event = match progress.event {
            Event::NeedMore => Handshake::NeedMore,
            Event::Method(method) => Handshake::Method(method),
            Event::Connect(_) => Handshake::Connect,
            Event::Reject(reply) => Handshake::Reject(reply),
            Event::Close => Handshake::Close,
        };
        (progress.consumed, event)
    });
    match pin!(read).poll(cx) {
        Poll::Ready(Ok(result)) => Poll::Ready(Ok(result)),
        Poll::Ready(Err(_)) => Poll::Ready(Err("SOCKS read")),
        Poll::Pending => Poll::Pending,
    }
}

async fn dial(
    config: &Config<'_>,
    outgoing: &mut TcpSocket<'_>,
    port: u16,
    addresses: Vec<Ipv4Addr, MAX_ADDRESSES>,
) -> Result<SocketAddrV4, Reply> {
    let limit = Instant::now()
        .checked_add(CONNECT_TIMEOUT)
        .ok_or(Reply::GeneralFailure)?;
    let mut failure = Reply::ConnectionNotAllowed;
    for ip in addresses {
        if !config.allowed_destination(ip) {
            continue;
        }
        let attempt = limit.min(
            Instant::now()
                .checked_add(CONNECT_ATTEMPT)
                .ok_or(Reply::GeneralFailure)?,
        );
        let endpoint = (IpAddress::Ipv4(ip), port);
        match with_deadline(attempt, outgoing.connect(endpoint)).await {
            Ok(Ok(())) => {
                let address = outgoing.local_endpoint().ok_or(Reply::GeneralFailure)?;
                let IpAddress::Ipv4(ip) = address.addr;
                return Ok(SocketAddrV4::new(ip, address.port));
            }
            Ok(Err(ConnectError::ConnectionReset)) => failure = Reply::ConnectionRefused,
            Ok(Err(ConnectError::NoRoute)) => failure = Reply::NetworkUnreachable,
            _ => failure = Reply::HostUnreachable,
        }
        outgoing.abort();
        let _ = with_deadline(limit, outgoing.flush()).await;
        if Instant::now() >= limit {
            break;
        }
    }
    Err(failure)
}

async fn resolve(
    config: &Config<'_>,
    host: Destination<'_>,
) -> Result<Vec<Ipv4Addr, MAX_ADDRESSES>, Reply> {
    let mut addresses = Vec::new();
    match host {
        Destination::Ipv4(ip) => addresses.push(ip).map_err(|_| Reply::GeneralFailure)?,
        Destination::Domain(name) => {
            let name = name.strip_suffix('.').unwrap_or(name);
            let answers = with_timeout(DNS_TIMEOUT, config.outer.dns_query(name, DnsQueryType::A))
                .await
                .map_err(|_| Reply::HostUnreachable)?
                .map_err(|_| Reply::HostUnreachable)?;
            for ip in answers {
                let IpAddress::Ipv4(ip) = ip;
                if !addresses.contains(&ip) && addresses.push(ip).is_err() {
                    break;
                }
            }
        }
    }
    if addresses.is_empty() {
        return Err(Reply::HostUnreachable);
    }
    Ok(addresses)
}

struct Direction {
    finished: bool,
    forwarded: u64,
}

impl Direction {
    const fn new() -> Self {
        Self {
            finished: false,
            forwarded: 0,
        }
    }

    fn poll_transfer(
        &mut self,
        source: &mut TcpSocket<'_>,
        destination: &mut TcpSocket<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), &'static str>> {
        if self.finished {
            return Poll::Pending;
        }
        let moved = if source.can_recv() {
            // Both TCP legs use distinct, local stacks. Poll a write directly
            // from the source ring and dequeue only the bytes it accepted.
            let mut read_context = Context::from_waker(cx.waker());
            let mut write_context = Context::from_waker(cx.waker());
            let transfer = source.read_with(|input| {
                let count = input.len().min(RELAY_BYTES_PER_STEP);
                let result = poll_write(
                    destination,
                    input.get(..count).unwrap_or_default(),
                    &mut write_context,
                );
                let consumed = match result {
                    Poll::Ready(Ok(count)) => count,
                    _ => 0,
                };
                (consumed, result)
            });
            match pin!(transfer).poll(&mut read_context) {
                Poll::Ready(Ok(result)) => result,
                Poll::Ready(Err(_)) => Poll::Ready(Err("SOCKS relay read")),
                Poll::Pending => Poll::Pending,
            }
        } else {
            // There is no other reader or concurrent stack poll. The checked
            // empty ring stays empty and read() distinguishes FIN from RST.
            let mut probe = [0];
            match pin!(source.read(&mut probe)).poll(cx) {
                Poll::Ready(Ok(0)) => {
                    self.finished = true;
                    destination.close();
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(_) => Poll::Ready(Err("SOCKS relay read")),
                Poll::Pending => Poll::Pending,
            }
        };
        moved.map_ok(|count| {
            self.forwarded = self.forwarded.saturating_add(count as u64);
        })
    }

    fn check_finished(
        &self,
        source: &TcpSocket<'_>,
        cx: &mut Context<'_>,
    ) -> Result<(), &'static str> {
        if self.finished {
            // A later RST must wake a relay that is still using the reverse half.
            if !source.may_send() {
                return Err("SOCKS send closed");
            }
            let _ = pin!(source.wait_read_ready()).poll(cx);
        }
        Ok(())
    }
}

fn poll_write(
    socket: &mut TcpSocket<'_>,
    input: &[u8],
    cx: &mut Context<'_>,
) -> Poll<Result<usize, &'static str>> {
    match pin!(socket.write(input)).poll(cx) {
        Poll::Ready(Ok(count)) if count > 0 => Poll::Ready(Ok(count)),
        Poll::Ready(_) => Poll::Ready(Err("SOCKS relay write")),
        Poll::Pending => Poll::Pending,
    }
}

enum RelayProgress {
    Complete,
    Splice(&'static TcpSplice),
}

async fn relay(
    client: &mut TcpSocket<'_>,
    outgoing: &mut TcpSocket<'_>,
    activity: Option<&Activity>,
    download_loan: bool,
) -> Result<Stats, &'static str> {
    let arbiter = activity.map(|activity| &activity.send_windows);
    let mut candidate = activity.map(|activity| activity.splice);
    let mut upload = Direction::new();
    let mut download = Direction::new();
    let mut upload_demand = send_window::Demand::new(arbiter, outgoing.send_capacity(), false);
    let mut download_demand =
        send_window::Demand::new(arbiter, client.send_capacity(), download_loan);
    let client_port = client.remote_endpoint().map_or(0, |endpoint| endpoint.port);
    let mut idle_timer = None;
    loop {
        let progress = poll_fn(|cx| {
            // A browser may open sockets before choosing one for its request.
            // Only an application transfer can claim the shared splice.
            if let Some(splice) = candidate
                && (upload.forwarded != 0 || download.forwarded != 0)
                && splice.status() == TcpSpliceStatus::Idle
                && client.is_splice_quiescent()
                && outgoing.is_splice_quiescent()
            {
                return Poll::Ready(Ok(RelayProgress::Splice(splice)));
            }
            let upload_ready = upload_demand.poll_reclaim(outgoing, cx);
            let download_ready = download_demand.poll_reclaim(client, cx);
            let result = (|| {
                for _ in 0..RELAY_STEPS_PER_POLL {
                    let up = if upload_ready {
                        upload.poll_transfer(client, outgoing, cx)?
                    } else {
                        Poll::Pending
                    };
                    let down = if download_ready {
                        download.poll_transfer(outgoing, client, cx)?
                    } else {
                        Poll::Pending
                    };
                    if upload.finished && download.finished {
                        return Poll::Ready(Ok(RelayProgress::Complete));
                    }
                    if up.is_pending() && down.is_pending() {
                        upload.check_finished(client, cx)?;
                        download.check_finished(outgoing, cx)?;
                        if candidate.is_some_and(|splice| splice.status() == TcpSpliceStatus::Idle)
                            && (upload.forwarded != 0 || download.forwarded != 0)
                        {
                            // Acknowledgements that drain a prefix can make
                            // the pair eligible without any new incoming data.
                            let _ = pin!(client.wait_send_queue_at_most(0)).poll(cx);
                            let _ = pin!(outgoing.wait_send_queue_at_most(0)).poll(cx);
                        }
                        let timer = idle_timer.get_or_insert_with(|| Timer::after(IDLE_TIMEOUT));
                        return if core::pin::Pin::new(timer).poll(cx).is_ready() {
                            Poll::Ready(Err("SOCKS idle timeout"))
                        } else {
                            Poll::Pending
                        };
                    }
                    idle_timer = None;
                }
                // Allow both runners and the policy watcher to run between batches.
                cx.waker().wake_by_ref();
                Poll::Pending
            })();
            // Sample after attempting to forward. An ACK can free the TX ring
            // before this poll, hiding the next stall until the ring is refilled.
            // The existing policy timer also wakes idle sessions every 100 ms.
            if result.is_pending() {
                upload_demand.observe(client, outgoing, upload.forwarded);
                download_demand.observe(outgoing, client, download.forwarded);
            }
            result
        })
        .await?;
        let stats = Stats {
            uploaded: upload.forwarded,
            downloaded: download.forwarded,
            client_port,
            upload_window: upload_demand.stats(),
            download_window: download_demand.stats(),
        };
        match progress {
            RelayProgress::Complete => return Ok(stats),
            RelayProgress::Splice(splice) => {
                // Only one lane can be spliced. Allocate its wait state on
                // demand so every ordinary lane need not reserve space for it.
                let prefix = RelayPrefix {
                    stats,
                    upload: &mut upload_demand,
                    download: &mut download_demand,
                };
                if let Ok(future) = Box::try_new(splice_session(client, outgoing, splice, prefix))
                    && let Some(outcome) = Box::into_pin(future).await
                {
                    return outcome;
                }
                // Both snapshots were quiescent and the storage was idle.
                // A refusal here is a socket or negotiation incompatibility.
                candidate = None;
            }
        }
    }
}

async fn finish(
    client: &mut TcpSocket<'_>,
    outgoing: &mut TcpSocket<'_>,
    outcome: Result<Outcome, &'static str>,
) -> Result<Outcome, &'static str> {
    match outcome {
        Ok(Outcome::Relayed(stats)) => {
            flush_sockets(client, outgoing).await?;
            Ok(Outcome::Relayed(stats))
        }
        Ok(Outcome::Rejected(rejection)) => {
            client.close();
            outgoing.close();
            flush_sockets(client, outgoing).await?;
            Ok(Outcome::Rejected(rejection))
        }
        Err(error) => {
            client.abort();
            outgoing.abort();
            let _ = flush_sockets(client, outgoing).await;
            Err(error)
        }
    }
}

async fn flush_sockets(
    first: &mut TcpSocket<'_>,
    second: &mut TcpSocket<'_>,
) -> Result<(), &'static str> {
    let (a, b) = with_timeout(CLOSE_TIMEOUT, join(first.flush(), second.flush()))
        .await
        .map_err(|_| "SOCKS close timeout")?;
    a.and(b).map_err(|_| "SOCKS close")
}

async fn write_all(socket: &mut TcpSocket<'_>, mut input: &[u8]) -> Result<(), &'static str> {
    while !input.is_empty() {
        let count = socket.write(input).await.map_err(|_| "SOCKS write")?;
        if count == 0 {
            return Err("SOCKS write");
        }
        input = input.get(count..).ok_or("SOCKS write")?;
    }
    Ok(())
}
