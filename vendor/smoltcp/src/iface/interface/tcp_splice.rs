//! One explicitly attached IPv4 TCP pair. The peers keep TCP reliability and
//! congestion control. The proxy holds at most one unacknowledged ingress
//! packet per direction while the other device becomes ready to transmit.

use core::cell::RefCell;
use core::task::Waker;

use super::{DispatchError, Interface, Packet, SocketSet};
use crate::iface::SocketHandle;
use crate::socket::AnySocket;
use crate::socket::tcp::{Socket, SpliceSocket};
use crate::time::{Duration, Instant};
use crate::wire::{
    IpAddress, IpProtocol, IpRepr, Ipv4Address, Ipv4Repr, TCP_HEADER_LEN, TcpControl, TcpRepr,
    TcpSeqNumber,
};

const MAX_PAYLOAD: usize = 1_500;
const MAX_WINDOW: usize = 1 << 30;
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const CLOSE_DELAY: Duration = Duration::from_secs(10);
const RESET_RETRY: Duration = Duration::from_secs(1);

/// A TCP connection pair bound by the caller to two existing socket handles.
///
/// Drives packet forwarding during ordinary interface polling. All callers
/// must run on the same executor. Only one pair fits in this storage.
pub struct TcpSplice {
    state: RefCell<State>,
}

/// Outcome of an attempt to attach a pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpSpliceError {
    /// One of the interfaces or the pair storage is already in use.
    Busy,
    /// One of the sockets is absent or is not a TCP socket.
    InvalidSocket,
    /// A socket still has pending data or acknowledgements, or left Established.
    NotQuiescent,
    /// The addresses, interface MTUs, or negotiated TCP options cannot be spliced.
    Unsupported,
}

/// State of the pair. An ended pair reserves its interfaces until detached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpSpliceStatus {
    /// No attached pair.
    Idle,
    /// Packet forwarding is in progress.
    Active,
    /// Both sides finished the stream with FIN.
    Closed,
    /// A peer reset the stream.
    Reset,
    /// Neither leg made progress before the session idle timeout.
    TimedOut,
    /// The owner revoked forwarding.
    Revoked,
}

/// Counters for the most recently attached pair.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TcpSpliceStats {
    /// Unique payload bytes acknowledged by the right peer.
    pub left_to_right_bytes: u64,
    /// Unique payload bytes acknowledged by the left peer.
    pub right_to_left_bytes: u64,
    /// Payload bytes submitted to the right device, including retransmissions.
    pub left_to_right_wire_bytes: u64,
    /// Payload bytes submitted to the left device, including retransmissions.
    pub right_to_left_wire_bytes: u64,
    /// Segments submitted to the right device, including control segments.
    pub left_to_right_packets: u64,
    /// Segments submitted to the left device, including control segments.
    pub right_to_left_packets: u64,
    /// Left ingress segments dropped while the right mailbox was occupied.
    pub left_to_right_mailbox_drops: u64,
    /// Right ingress segments dropped while the left mailbox was occupied.
    pub right_to_left_mailbox_drops: u64,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Side {
    Left,
    Right,
}

impl Side {
    const fn opposite(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Port {
    shared: &'static TcpSplice,
    pub(super) handle: SocketHandle,
    pub(super) side: Side,
    pub(super) sockets_first: bool,
}

#[derive(Clone, Copy)]
struct Leg {
    local_addr: Ipv4Address,
    local_port: u16,
    remote_addr: Ipv4Address,
    remote_port: u16,
    tx_next: TcpSeqNumber,
    rx_next: TcpSeqNumber,
    peer_window: usize,
    send_scale: u8,
    receive_scale: u8,
    peer_sack: bool,
    payload_limit: usize,
}

impl Leg {
    fn new(socket: SpliceSocket, mtu: usize) -> Result<Self, TcpSpliceError> {
        let ip_mss = mtu.saturating_sub(20 + TCP_HEADER_LEN);
        let (local_addr, remote_addr) = match (socket.local.addr, socket.remote.addr) {
            (IpAddress::Ipv4(local), IpAddress::Ipv4(remote)) => (local, remote),
            #[cfg(feature = "proto-ipv6")]
            _ => return Err(TcpSpliceError::Unsupported),
        };
        let payload_limit = ip_mss.min(socket.peer_mss);
        // A tiny receive window needs the ordinary proxy's independent
        // per-leg flow control rather than a shared packet forwarding window.
        if socket.timestamp_enabled
            || ip_mss > MAX_PAYLOAD
            || payload_limit == 0
            || socket.peer_window < payload_limit
        {
            return Err(TcpSpliceError::Unsupported);
        }
        Ok(Self {
            local_addr,
            local_port: socket.local.port,
            remote_addr,
            remote_port: socket.remote.port,
            tx_next: socket.tx_next,
            rx_next: socket.rx_next,
            peer_window: socket.peer_window,
            send_scale: socket.send_scale,
            receive_scale: socket.receive_scale,
            peer_sack: socket.peer_sack,
            payload_limit,
        })
    }

    fn matches(self, ip: &Ipv4Repr, tcp: &TcpRepr<'_>) -> bool {
        self.local_addr == ip.dst_addr
            && self.remote_addr == ip.src_addr
            && self.local_port == tcp.dst_port
            && self.remote_port == tcp.src_port
    }
}

#[derive(Clone, Copy)]
struct Stream {
    // Sequence numbers kept in the coordinate system of the sending peer.
    start: TcpSeqNumber,
    offset: i32,
    acked: TcpSeqNumber,
    highest_sent: TcpSeqNumber,
    peer_window: usize,
    window_seq: TcpSeqNumber,
    fin: Option<TcpSeqNumber>,
    bytes: u64,
    wire_bytes: u64,
    packets: u64,
    mailbox_drops: u64,
}

impl Stream {
    fn new(source: Leg, dest: Leg) -> Self {
        Self {
            start: source.rx_next,
            offset: dest.tx_next.0.wrapping_sub(source.rx_next.0),
            acked: source.rx_next,
            highest_sent: source.rx_next,
            peer_window: dest.peer_window,
            window_seq: dest.rx_next,
            fin: None,
            bytes: 0,
            wire_bytes: 0,
            packets: 0,
            mailbox_drops: 0,
        }
    }

    fn to_dest(self, seq: TcpSeqNumber) -> TcpSeqNumber {
        TcpSeqNumber(seq.0.wrapping_add(self.offset))
    }

    fn to_source(self, seq: TcpSeqNumber) -> TcpSeqNumber {
        TcpSeqNumber(seq.0.wrapping_sub(self.offset))
    }

    fn accept_ack(&mut self, ack: TcpSeqNumber, seq: TcpSeqNumber, window: usize) -> bool {
        if ack > self.highest_sent {
            return false;
        }
        if ack > self.acked || (ack == self.acked && seq >= self.window_seq) {
            self.peer_window = window;
            self.window_seq = seq;
        }
        if ack > self.acked {
            let fin = usize::from(self.fin.is_some_and(|fin| self.acked <= fin && fin < ack));
            self.bytes = self.bytes.saturating_add((ack - self.acked - fin) as u64);
            self.acked = ack;
        }
        true
    }

    fn fin_acked(self) -> bool {
        self.fin.is_some_and(|fin| self.acked > fin)
    }

    fn translated_sack(self, range: (u32, u32)) -> Option<(u32, u32)> {
        let (left, right) = range;
        let left = self.to_source(TcpSeqNumber(left as i32));
        let right = self.to_source(TcpSeqNumber(right as i32));
        (self.acked <= left && left < right && right <= self.highest_sent)
            .then_some((left.0 as u32, right.0 as u32))
    }
}

struct Flow {
    left: Leg,
    right: Leg,
    left_to_right: Stream,
    right_to_left: Stream,
    attached: (bool, bool),
    expires_at: Instant,
    reset_pending: bool,
}

impl Flow {
    fn new(left: Leg, right: Leg, now: Instant) -> Self {
        Self {
            left,
            right,
            left_to_right: Stream::new(left, right),
            right_to_left: Stream::new(right, left),
            attached: (true, true),
            expires_at: now + IDLE_TIMEOUT,
            reset_pending: false,
        }
    }

    const fn leg(&self, side: Side) -> Leg {
        match side {
            Side::Left => self.left,
            Side::Right => self.right,
        }
    }

    fn streams(&mut self, side: Side) -> (&mut Stream, &mut Stream) {
        match side {
            Side::Left => (&mut self.left_to_right, &mut self.right_to_left),
            Side::Right => (&mut self.right_to_left, &mut self.left_to_right),
        }
    }

    fn expires_after(&self, now: Instant) -> Instant {
        if self.left_to_right.fin_acked() && self.right_to_left.fin_acked() {
            now + CLOSE_DELAY
        } else {
            now + IDLE_TIMEOUT
        }
    }

    fn stats(&self) -> TcpSpliceStats {
        TcpSpliceStats {
            left_to_right_bytes: self.left_to_right.bytes,
            right_to_left_bytes: self.right_to_left.bytes,
            left_to_right_wire_bytes: self.left_to_right.wire_bytes,
            right_to_left_wire_bytes: self.right_to_left.wire_bytes,
            left_to_right_packets: self.left_to_right.packets,
            right_to_left_packets: self.right_to_left.packets,
            left_to_right_mailbox_drops: self.left_to_right.mailbox_drops,
            right_to_left_mailbox_drops: self.right_to_left.mailbox_drops,
        }
    }
}

// A device-to-device mailbox, never a TCP receive or retransmission buffer.
struct Mailbox {
    payload: [u8; MAX_PAYLOAD],
    header: Option<TcpRepr<'static>>,
    len: usize,
    sent: usize,
    retry_at: Option<Instant>,
}

impl Mailbox {
    const fn new() -> Self {
        Self {
            payload: [0; MAX_PAYLOAD],
            header: None,
            len: 0,
            sent: 0,
            retry_at: None,
        }
    }

    fn push(&mut self, header: TcpRepr<'static>, payload: &[u8]) -> bool {
        if self.header.is_some() {
            return false;
        }
        let Some(buffer) = self.payload.get_mut(..payload.len()) else {
            return false;
        };
        buffer.copy_from_slice(payload);
        self.header = Some(header);
        self.len = payload.len();
        self.sent = 0;
        self.retry_at = None;
        true
    }

    fn next_segment(&self, leg: Leg, mtu: usize) -> Option<TcpRepr<'_>> {
        let mut header = self.header?;
        let max_payload = leg
            .payload_limit
            .min(mtu.saturating_sub(20 + header.header_len()));
        let end = self.len.min(self.sent + max_payload);
        if self.sent == end && self.len > end {
            return None;
        }
        header.seq_number += self.sent;
        header.payload = self.payload.get(self.sent..end)?;
        if end != self.len {
            header.control = TcpControl::None;
        }
        Some(header)
    }
}

struct State {
    flow: Option<Flow>,
    status: TcpSpliceStatus,
    last_stats: TcpSpliceStats,
    left_to_right: Mailbox,
    right_to_left: Mailbox,
    left_waker: Option<Waker>,
    right_waker: Option<Waker>,
    owner_waker: Option<Waker>,
}

impl State {
    const fn new() -> Self {
        Self {
            flow: None,
            status: TcpSpliceStatus::Idle,
            last_stats: TcpSpliceStats {
                left_to_right_bytes: 0,
                right_to_left_bytes: 0,
                left_to_right_wire_bytes: 0,
                right_to_left_wire_bytes: 0,
                left_to_right_packets: 0,
                right_to_left_packets: 0,
                left_to_right_mailbox_drops: 0,
                right_to_left_mailbox_drops: 0,
            },
            left_to_right: Mailbox::new(),
            right_to_left: Mailbox::new(),
            left_waker: None,
            right_waker: None,
            owner_waker: None,
        }
    }

    const fn mailbox(&self, source: Side) -> &Mailbox {
        match source {
            Side::Left => &self.left_to_right,
            Side::Right => &self.right_to_left,
        }
    }

    fn waker(&mut self, side: Side) -> &mut Option<Waker> {
        match side {
            Side::Left => &mut self.left_waker,
            Side::Right => &mut self.right_waker,
        }
    }

    fn end(&mut self, status: TcpSpliceStatus) -> [Option<Waker>; 3] {
        self.status = status;
        self.left_to_right.header = None;
        self.right_to_left.header = None;
        [
            self.owner_waker.clone(),
            self.left_waker.clone(),
            self.right_waker.clone(),
        ]
    }
}

impl TcpSplice {
    /// Creates idle storage for one pair. Pass it to both stack runners on
    /// the same executor through the socket attachment.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: RefCell::new(State::new()),
        }
    }

    /// Atomically takes ownership of an established, drained TCP socket pair.
    ///
    /// The caller must own both sockets and authorize their connection before
    /// handoff. The original socket handles must remain installed until detach.
    /// A successful handoff retires both handles from the TCP socket machinery.
    ///
    /// # Errors
    ///
    /// Returns a reason when either socket or interface is unsuitable.
    /// Every error leaves both original sockets in their previous state.
    pub fn attach(
        &'static self,
        left_iface: &mut Interface,
        left_sockets: &mut SocketSet<'_>,
        left: SocketHandle,
        right_iface: &mut Interface,
        right_sockets: &mut SocketSet<'_>,
        right: SocketHandle,
    ) -> Result<(), TcpSpliceError> {
        let mut state = self.state.borrow_mut();
        if state.flow.is_some()
            || left_iface.inner.tcp_splice.is_some()
            || right_iface.inner.tcp_splice.is_some()
        {
            return Err(TcpSpliceError::Busy);
        }
        let left_socket = splice_socket(left_sockets, left)?;
        let right_socket = splice_socket(right_sockets, right)?;
        let left_mtu = left_iface.inner.ip_mtu();
        let right_mtu = right_iface.inner.ip_mtu();
        if left_mtu < 68 || right_mtu < 68 {
            return Err(TcpSpliceError::Unsupported);
        }
        let left_leg = Leg::new(
            left_socket
                .splice_snapshot()
                .ok_or(TcpSpliceError::NotQuiescent)?,
            left_mtu,
        )?;
        let right_leg = Leg::new(
            right_socket
                .splice_snapshot()
                .ok_or(TcpSpliceError::NotQuiescent)?,
            right_mtu,
        )?;

        left_socket.release_to_splice();
        right_socket.release_to_splice();
        state.flow = Some(Flow::new(
            left_leg,
            right_leg,
            left_iface.inner.now.max(right_iface.inner.now),
        ));
        state.status = TcpSpliceStatus::Active;
        left_iface.inner.tcp_splice = Some(Port {
            shared: self,
            handle: left,
            side: Side::Left,
            sockets_first: false,
        });
        right_iface.inner.tcp_splice = Some(Port {
            shared: self,
            handle: right,
            side: Side::Right,
            sockets_first: false,
        });
        Ok(())
    }

    /// Stops forwarding immediately and discards queued packets.
    pub fn revoke(&self) {
        let wakers = {
            let mut state = self.state.borrow_mut();
            if state.status != TcpSpliceStatus::Active {
                return;
            }
            state.end(TcpSpliceStatus::Revoked)
        };
        wakers.into_iter().flatten().for_each(Waker::wake);
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub fn status(&self) -> TcpSpliceStatus {
        self.state.borrow().status
    }

    /// Returns the counters for the active or most recently ended pair.
    #[must_use]
    pub fn stats(&self) -> TcpSpliceStats {
        let state = self.state.borrow();
        state.flow.as_ref().map_or(state.last_stats, Flow::stats)
    }

    /// Registers the owner for the end of the current pair.
    pub fn register_waker(&self, waker: &Waker) {
        self.state.borrow_mut().owner_waker = Some(waker.clone());
    }
}

impl Default for TcpSplice {
    fn default() -> Self {
        Self::new()
    }
}

impl Port {
    pub(super) fn register_waker(self, waker: &Waker) {
        *self.shared.state.borrow_mut().waker(self.side) = Some(waker.clone());
    }

    pub(super) fn detach(self) {
        self.shared.revoke();
        let mut state = self.shared.state.borrow_mut();
        *state.waker(self.side) = None;
        let Some(flow) = state.flow.as_mut() else {
            return;
        };
        let (left, right) = &mut flow.attached;
        match self.side {
            Side::Left => *left = false,
            Side::Right => *right = false,
        }
        if !*left && !*right {
            state.last_stats = flow.stats();
            state.flow = None;
            state.status = TcpSpliceStatus::Idle;
            state.owner_waker = None;
        }
    }

    pub(super) fn outbound_pending(self) -> bool {
        self.shared
            .state
            .borrow()
            .mailbox(self.side)
            .header
            .is_some()
    }

    pub(super) fn wake_runner(self) {
        let waker = self.shared.state.borrow_mut().waker(self.side).clone();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(super) fn poll_at(self, now: Instant) -> Option<Instant> {
        let state = self.shared.state.borrow();
        if state.status != TcpSpliceStatus::Active {
            return None;
        }
        let expires_at = state.flow.as_ref()?.expires_at;
        let mailbox = state.mailbox(self.side.opposite());
        Some(if mailbox.header.is_some() {
            mailbox.retry_at.unwrap_or(now).min(expires_at)
        } else {
            expires_at
        })
    }

    pub(super) fn expire(self, now: Instant) {
        let wakers = {
            let mut state = self.shared.state.borrow_mut();
            let Some(flow) = state.flow.as_ref() else {
                return;
            };
            if state.status != TcpSpliceStatus::Active || flow.expires_at > now {
                return;
            }
            let status = if flow.reset_pending {
                TcpSpliceStatus::Reset
            } else if flow.left_to_right.fin_acked() && flow.right_to_left.fin_acked() {
                TcpSpliceStatus::Closed
            } else {
                TcpSpliceStatus::TimedOut
            };
            state.end(status)
        };
        wakers.into_iter().flatten().for_each(Waker::wake);
    }

    /// Returns true for the exact tuple, including during closing and revocation.
    pub(super) fn receive(self, now: Instant, ip: &IpRepr, tcp: &TcpRepr<'_>) -> bool {
        let ip = match ip {
            IpRepr::Ipv4(ip) => ip,
            #[cfg(feature = "proto-ipv6")]
            IpRepr::Ipv6(_) => return false,
        };
        let mut state = self.shared.state.borrow_mut();
        let State {
            flow,
            status,
            left_to_right,
            right_to_left,
            left_waker,
            right_waker,
            ..
        } = &mut *state;
        let Some(flow) = flow.as_mut() else {
            return false;
        };
        let leg = flow.leg(self.side);
        if !leg.matches(ip, tcp) {
            return false;
        }
        if *status != TcpSpliceStatus::Active || flow.reset_pending {
            return true;
        }
        let (mailbox, opposite, waker) = match self.side {
            Side::Left => (left_to_right, right_to_left, right_waker),
            Side::Right => (right_to_left, left_to_right, left_waker),
        };
        let dest = flow.leg(self.side.opposite());
        let (out, incoming) = flow.streams(self.side);
        if mailbox.header.is_some() && tcp.control != TcpControl::Rst {
            out.mailbox_drops = out.mailbox_drops.saturating_add(1);
            return true;
        }
        let previous_ack = incoming.acked;
        let Some((header, payload)) = translate(leg, dest, out, incoming, tcp) else {
            return true;
        };
        if header.control == TcpControl::Rst {
            // A reset has no sender left to retry it. Prioritize it over any
            // backlog and stop forwarding both directions immediately.
            mailbox.header = None;
            opposite.header = None;
            flow.reset_pending = true;
            flow.expires_at = now + CLOSE_DELAY;
        } else if incoming.acked > previous_ack {
            flow.expires_at = flow.expires_after(now);
        }
        if mailbox.push(header, payload) {
            let wake = waker.clone();
            drop(state);
            if let Some(wake) = wake {
                wake.wake();
            }
        }
        true
    }

    pub(super) fn dispatch(
        self,
        now: Instant,
        mtu: usize,
        emit: impl FnOnce(Packet<'_>) -> Option<Result<(), DispatchError>>,
    ) -> bool {
        let mut state = self.shared.state.borrow_mut();
        let State {
            flow,
            status,
            left_to_right,
            right_to_left,
            left_waker,
            right_waker,
            ..
        } = &mut *state;
        if *status != TcpSpliceStatus::Active {
            return false;
        }
        let Some(flow) = flow.as_mut() else {
            return false;
        };
        let (mailbox, waker) = match self.side {
            Side::Left => (right_to_left, right_waker),
            Side::Right => (left_to_right, left_waker),
        };
        if mailbox.retry_at.is_some_and(|retry| retry > now) {
            return false;
        }
        let leg = flow.leg(self.side);
        let Some(segment) = mailbox.next_segment(leg, mtu) else {
            return false;
        };
        let ip = Ipv4Repr {
            src_addr: leg.local_addr,
            dst_addr: leg.remote_addr,
            next_header: IpProtocol::Tcp,
            payload_len: segment.buffer_len(),
            hop_limit: 64,
        };
        let Some(result) = emit(Packet::new_ipv4(ip, super::IpPayload::Tcp(segment))) else {
            return false;
        };

        let reset = segment.control == TcpControl::Rst;
        if reset && result == Err(DispatchError::NeighborPending) {
            mailbox.retry_at = Some(now + RESET_RETRY);
            return false;
        }
        let (out, _) = flow.streams(self.side.opposite());
        let mut advanced = false;
        let done = if result.is_ok() {
            let len = segment.payload.len();
            let end = out.to_source(segment.seq_number) + len;
            let next = end + segment.control.len();
            if (len > 0 || segment.control == TcpControl::Fin) && next > out.highest_sent {
                out.highest_sent = next;
                advanced = true;
            }
            if segment.control == TcpControl::Fin {
                out.fin = Some(end);
            }
            out.wire_bytes = out.wire_bytes.saturating_add(len as u64);
            out.packets = out.packets.saturating_add(1);
            mailbox.sent += len;
            mailbox.sent == mailbox.len
        } else {
            // An unresolved Ethernet next hop drops this packet. ARP can
            // progress and the sending peer's TCP will retransmit the data.
            true
        };
        if advanced {
            flow.expires_at = flow.expires_after(now);
        }
        let wake = if done {
            mailbox.header = None;
            waker.clone()
        } else {
            None
        };
        let ended = reset.then(|| state.end(TcpSpliceStatus::Reset));
        drop(state);
        if let Some(wake) = wake {
            wake.wake();
        }
        if let Some(wakers) = ended {
            wakers.into_iter().flatten().for_each(Waker::wake);
        }
        result.is_ok()
    }
}

fn splice_socket<'a, 'b>(
    sockets: &'a mut SocketSet<'b>,
    handle: SocketHandle,
) -> Result<&'a mut Socket<'b>, TcpSpliceError> {
    sockets
        .iter_mut()
        .find_map(|(candidate, socket)| (candidate == handle).then_some(socket))
        .and_then(Socket::downcast_mut)
        .ok_or(TcpSpliceError::InvalidSocket)
}

fn translate<'a>(
    source: Leg,
    dest: Leg,
    out: &Stream,
    incoming: &mut Stream,
    tcp: &TcpRepr<'a>,
) -> Option<(TcpRepr<'static>, &'a [u8])> {
    let mut header = TcpRepr {
        src_port: dest.local_port,
        dst_port: dest.remote_port,
        control: tcp.control,
        seq_number: out.to_dest(tcp.seq_number),
        ack_number: None,
        window_len: 0,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };

    match tcp.control {
        TcpControl::Syn => return None,
        TcpControl::Rst => {
            // Match RFC 5961's strict reset: the peer must be at RCV.NXT.
            return (tcp.seq_number == out.acked).then_some((header, &[]));
        }
        TcpControl::None | TcpControl::Psh | TcpControl::Fin => {}
    }
    if tcp.timestamp.is_some() {
        return None;
    }

    let mut seq = tcp.seq_number;
    let mut payload = tcp.payload;
    let end = seq + payload.len();
    if out.bytes < MAX_WINDOW as u64 && seq < out.start {
        if end <= out.start {
            // A zero-length probe can cross the boundary; bytes belonging
            // to the SOCKS negotiation never cross it.
            if seq != out.start - 1 || tcp.control == TcpControl::Fin {
                return None;
            }
            payload = &[];
        } else {
            payload = payload.get(out.start - seq..)?;
            seq = out.start;
            header.seq_number = out.to_dest(seq);
        }
    }

    // The receiver owns the window and trims or rejects probes and data.
    // Limit distant traffic without filtering legitimate retransmissions.
    if seq < out.acked - MAX_WINDOW
        || seq > out.acked + MAX_WINDOW
        || out.fin.is_some_and(|fin| match tcp.control {
            TcpControl::Fin => end != fin,
            TcpControl::None | TcpControl::Psh if payload.is_empty() => seq > fin + 1,
            TcpControl::None | TcpControl::Psh => end > fin,
            TcpControl::Syn | TcpControl::Rst => false,
        })
        || (out.fin.is_none() && tcp.control == TcpControl::Fin && end < out.highest_sent)
    {
        return None;
    }

    let ack = incoming.to_source(tcp.ack_number?);
    let window = usize::from(tcp.window_len) << source.receive_scale;
    if !incoming.accept_ack(ack, seq, window) {
        return None;
    }
    header.ack_number = Some(incoming.acked);
    header.window_len = u16::try_from(incoming.peer_window >> dest.send_scale).unwrap_or(u16::MAX);
    if dest.peer_sack {
        // Compact retained ranges: the emitter counts only present blocks.
        let translated = tcp
            .sack_ranges
            .into_iter()
            .flatten()
            .filter_map(|range| incoming.translated_sack(range));
        for (slot, range) in header.sack_ranges.iter_mut().zip(translated) {
            *slot = Some(range);
        }
    }
    Some((header, payload))
}

impl Interface {
    /// Returns whether this interface holds an attached TCP splice port.
    #[must_use]
    pub fn has_tcp_splice(&self) -> bool {
        self.inner.tcp_splice.is_some()
    }

    /// Registers the runner so the opposite splice interface can wake it.
    pub fn register_tcp_splice_waker(&self, waker: &Waker) {
        if let Some(port) = self.inner.tcp_splice {
            port.register_waker(waker);
        }
    }

    /// Revokes forwarding when this interface's address or route becomes invalid.
    pub fn revoke_tcp_splice(&self) {
        if let Some(port) = self.inner.tcp_splice {
            port.shared.revoke();
        }
    }

    /// Detaches this interface if the given handle belongs to its splice.
    pub fn detach_tcp_splice(&mut self, handle: SocketHandle) {
        if self
            .inner
            .tcp_splice
            .is_some_and(|port| port.handle == handle)
            && let Some(port) = self.inner.tcp_splice.take()
        {
            port.detach();
        }
    }
}
