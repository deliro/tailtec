//! A local-executor IP device with fixed storage for a `WireGuard` peer.

use core::{
    cell::{Cell, RefCell, RefMut},
    future::poll_fn,
    task::{Context, Poll, Waker},
};

use embassy_net_driver::{Capabilities, Driver, HardwareAddress, LinkState, RxToken, TxToken};

use crate::netmap::PublicKey;

pub const MTU: usize = 1280;
pub const RX_SLOTS: usize = 4;
pub const TX_SLOTS: usize = 6;
const SYN_RESET_BYTES: usize = 40;

/// The current ingress policy for an authenticated packet.
pub enum Ingress {
    Drop,
    Accept,
    /// An unmatched initial TCP SYN gets no reply so the client can retry.
    AcceptWithTcpRetry,
}

impl From<bool> for Ingress {
    fn from(accept: bool) -> Self {
        if accept { Self::Accept } else { Self::Drop }
    }
}

/// Measurements at the native IP device, excluding copies inside the TCP and cryptography stacks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Stats {
    pub rx_copy_packets: u32,
    pub rx_copy_bytes: u64,
    pub rx_full_drops: u32,
    /// Polls waiting for ingress capacity before consuming transport data.
    pub rx_backpressure_polls: u32,
    pub rx_policy_drops: u32,
    pub rx_peak_slots: usize,
    pub tx_in_place_packets: u32,
    pub tx_in_place_bytes: u64,
    /// Polls without an output token. Backpressure does not discard a packet.
    pub tx_backpressure_polls: u32,
    pub tx_peak_slots: usize,
}

impl Stats {
    const EMPTY: Self = Self {
        rx_copy_packets: 0,
        rx_copy_bytes: 0,
        rx_full_drops: 0,
        rx_backpressure_polls: 0,
        rx_policy_drops: 0,
        rx_peak_slots: 0,
        tx_in_place_packets: 0,
        tx_in_place_bytes: 0,
        tx_backpressure_polls: 0,
        tx_peak_slots: 0,
    };
}

/// Storage lives with the executor task or another caller-owned allocation.
pub struct VirtualIp {
    ingress: RefCell<Queue<RX_SLOTS>>,
    egress: RefCell<Queue<TX_SLOTS>>,
    stack_waker: PacketWaker,
    ingress_waker: PacketWaker,
    tunnel_waker: PacketWaker,
    stats: Cell<Stats>,
}

impl Default for VirtualIp {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualIp {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ingress: RefCell::new(Queue::new()),
            egress: RefCell::new(Queue::new()),
            stack_waker: PacketWaker::new(),
            ingress_waker: PacketWaker::new(),
            tunnel_waker: PacketWaker::new(),
            stats: Cell::new(Stats::EMPTY),
        }
    }

    /// Read the counters for the current device generation.
    #[must_use]
    pub const fn stats(&self) -> Stats {
        self.stats.get()
    }

    fn update_stats(&self, count: impl FnOnce(&mut Stats)) {
        let mut stats = self.stats.get();
        count(&mut stats);
        self.stats.set(stats);
    }

    fn ingress_full(&self) -> Error {
        self.update_stats(|stats| stats.rx_full_drops = stats.rx_full_drops.saturating_add(1));
        Error::Full
    }

    /// Start a fresh device and tunnel port. The callback checks the current
    /// ingress ACL when the stack is ready to read a queued packet.
    pub fn split<F>(&mut self, authorize: F) -> (Device<'_, F>, TunnelPort<'_>)
    where
        F: Fn(&PublicKey, &[u8]) -> bool,
    {
        self.split_with_receive_burst(RX_SLOTS, authorize)
    }

    /// Start a device whose transport retains up to `receive_burst` incoming
    /// MTU packets before offering them to the stack. The caller must wait for
    /// ingress capacity before taking a packet from that bounded storage.
    pub fn split_with_receive_burst<F, A>(
        &mut self,
        receive_burst: usize,
        authorize: F,
    ) -> (Device<'_, F>, TunnelPort<'_>)
    where
        F: Fn(&PublicKey, &[u8]) -> A,
        A: Into<Ingress>,
    {
        self.stats.set(Stats::EMPTY);
        self.ingress.get_mut().clear();
        self.egress.get_mut().clear();
        *self.stack_waker.0.get_mut() = None;
        *self.ingress_waker.0.get_mut() = None;
        *self.tunnel_waker.0.get_mut() = None;
        (
            Device {
                link: self,
                authorize,
                receive_burst,
            },
            TunnelPort { link: self },
        )
    }
}

/// This side is driven by the tunnel task. Shared storage is local to one executor.
pub struct TunnelPort<'a> {
    link: &'a VirtualIp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Packet,
    Full,
}

impl TunnelPort<'_> {
    /// Queue an authenticated packet using the public key of its `WireGuard` session.
    /// Cipher padding is removed before the one copy into the ingress slot.
    ///
    /// # Errors
    /// Returns an error for malformed or oversized input or a full queue.
    pub fn try_receive(
        &mut self,
        authenticated_key: &PublicKey,
        plaintext: &[u8],
    ) -> Result<(), Error> {
        let packet = crate::ipv4_packet(plaintext)
            .filter(|packet| packet.len() <= MTU)
            .ok_or(Error::Packet)?;
        let mut queue = self
            .link
            .ingress
            .try_borrow_mut()
            .map_err(|_| self.link.ingress_full())?;
        let slot = queue.back_mut().ok_or_else(|| self.link.ingress_full())?;
        slot.bytes
            .get_mut(..packet.len())
            .ok_or(Error::Packet)?
            .copy_from_slice(packet);
        slot.key = *authenticated_key;
        slot.len = packet.len();
        queue.commit();
        self.link.update_stats(|stats| {
            stats.rx_copy_packets = stats.rx_copy_packets.saturating_add(1);
            stats.rx_copy_bytes = stats.rx_copy_bytes.saturating_add(packet.len() as u64);
            stats.rx_peak_slots = stats.rx_peak_slots.max(queue.len);
        });
        drop(queue);
        self.link.stack_waker.wake();
        Ok(())
    }

    /// Wait until the caller can admit one more authenticated ingress packet.
    /// Cancelling the wait does not discard or reserve a packet.
    pub async fn wait_receive_ready(&self) {
        poll_fn(|cx| {
            if self
                .link
                .ingress
                .try_borrow()
                .is_ok_and(|queue| queue.len < RX_SLOTS)
            {
                return Poll::Ready(());
            }
            self.link.update_stats(|stats| {
                stats.rx_backpressure_polls = stats.rx_backpressure_polls.saturating_add(1);
            });
            self.link.ingress_waker.register(cx.waker());
            Poll::Pending
        })
        .await;
    }

    /// Try to lease the next egress packet. Verify that the route and ACL are
    /// current and encrypt the borrowed bytes before dropping the lease.
    pub fn poll_transmit(&self, cx: &Context<'_>) -> Poll<TransmitPacket<'_>> {
        self.link.poll_transmit(cx)
    }

    /// Wait for the next egress packet. Cancelling a pending wait leaves the
    /// queue untouched. Drop the returned lease before awaiting network I/O.
    pub async fn transmit(&self) -> TransmitPacket<'_> {
        poll_fn(|cx| self.link.poll_transmit(cx)).await
    }
}

impl VirtualIp {
    fn poll_transmit(&self, cx: &Context<'_>) -> Poll<TransmitPacket<'_>> {
        let Ok(queue) = self.egress.try_borrow_mut() else {
            self.tunnel_waker.register(cx.waker());
            return Poll::Pending;
        };
        if queue.front().is_none() {
            self.tunnel_waker.register(cx.waker());
            return Poll::Pending;
        }
        Poll::Ready(TransmitPacket {
            queue: Some(queue),
            stack_waker: &self.stack_waker,
        })
    }
}

/// An egress slot shared by the stack and tunnel until this lease is dropped.
pub struct TransmitPacket<'a> {
    queue: Option<RefMut<'a, Queue<TX_SLOTS>>>,
    stack_waker: &'a PacketWaker,
}

impl TransmitPacket<'_> {
    #[must_use]
    pub fn packet(&self) -> &[u8] {
        self.queue
            .as_ref()
            .and_then(|queue| queue.front())
            .map_or(&[], Frame::packet)
    }
}

impl Drop for TransmitPacket<'_> {
    fn drop(&mut self) {
        if let Some(mut queue) = self.queue.take() {
            queue.pop();
        }
        self.stack_waker.wake();
    }
}

/// An IP-native driver for a separate Embassy network stack.
pub struct Device<'a, F> {
    link: &'a VirtualIp,
    authorize: F,
    receive_burst: usize,
}

impl<F, A> Driver for Device<'_, F>
where
    F: Fn(&PublicKey, &[u8]) -> A,
    A: Into<Ingress>,
{
    type RxToken<'a>
        = Receive<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Transmit<'a>
    where
        Self: 'a;

    fn capabilities(&self) -> Capabilities {
        let mut capabilities = Capabilities::default();
        capabilities.max_transmission_unit = MTU;
        capabilities.max_burst_size = Some(self.receive_burst);
        capabilities
    }

    fn hardware_address(&self) -> HardwareAddress {
        HardwareAddress::Ip
    }

    fn link_state(&mut self, _cx: &mut Context<'_>) -> LinkState {
        LinkState::Up
    }

    fn receive(&mut self, cx: &mut Context<'_>) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let mut queue = self.link.ingress.try_borrow_mut().ok()?;
        while let Some(frame) = queue.front() {
            let packet = frame.packet();
            let admission = (self.authorize)(&frame.key, packet).into();
            if !matches!(admission, Ingress::Drop) {
                let mut tx = self.link.transmit_token(cx)?;
                // This token only carries the immediate reply to this packet.
                // Socket-generated output uses a separate transmit token.
                tx.unmatched_syn =
                    matches!(admission, Ingress::AcceptWithTcpRetry) && initial_syn(packet);
                return Some((
                    Receive {
                        queue,
                        ingress_waker: &self.link.ingress_waker,
                    },
                    tx,
                ));
            }
            queue.pop();
            self.link.ingress_waker.wake();
            self.link.update_stats(|stats| {
                stats.rx_policy_drops = stats.rx_policy_drops.saturating_add(1);
            });
        }
        self.link.stack_waker.register(cx.waker());
        None
    }

    fn transmit(&mut self, cx: &mut Context<'_>) -> Option<Self::TxToken<'_>> {
        self.link.transmit_token(cx)
    }
}

impl VirtualIp {
    fn transmit_token(&self, cx: &Context<'_>) -> Option<Transmit<'_>> {
        if let Ok(queue) = self.egress.try_borrow_mut()
            && queue.len < TX_SLOTS
        {
            return Some(Transmit {
                queue,
                link: self,
                unmatched_syn: false,
            });
        }
        self.update_stats(|stats| {
            stats.tx_backpressure_polls = stats.tx_backpressure_polls.saturating_add(1);
        });
        self.stack_waker.register(cx.waker());
        None
    }
}

pub struct Receive<'a> {
    queue: RefMut<'a, Queue<RX_SLOTS>>,
    ingress_waker: &'a PacketWaker,
}

impl RxToken for Receive<'_> {
    fn consume<R, F>(self, read: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let Self {
            mut queue,
            ingress_waker,
        } = self;
        let result = match queue.front_mut() {
            Some(frame) => read(frame.bytes.get_mut(..frame.len).unwrap_or_default()),
            None => read(&mut []),
        };
        queue.pop();
        drop(queue);
        ingress_waker.wake();
        result
    }
}

pub struct Transmit<'a> {
    queue: RefMut<'a, Queue<TX_SLOTS>>,
    link: &'a VirtualIp,
    unmatched_syn: bool,
}

fn tcp_header(packet: &[u8]) -> Option<&[u8]> {
    let [first, _, _, _, _, _, _, _, _, 6, ..] = *packet else {
        return None;
    };
    let header_len = usize::from(first & 0x0f) << 2;
    packet.get(header_len..)
}

fn initial_syn(packet: &[u8]) -> bool {
    tcp_header(packet)
        .and_then(|tcp| tcp.get(13))
        .is_some_and(|flags| flags & 0x17 == 0x02)
}

impl TxToken for Transmit<'_> {
    fn consume<R, F>(mut self, len: usize, write: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let Some(frame) = self.queue.back_mut() else {
            return write(&mut []);
        };
        let Some(buffer) = frame.bytes.get_mut(..len) else {
            return write(&mut []);
        };
        buffer.fill(0);
        let result = write(buffer);
        if self.unmatched_syn
            && len == SYN_RESET_BYTES
            && tcp_header(buffer)
                .and_then(|tcp| tcp.get(13))
                .is_some_and(|flags| *flags == 0x14)
        {
            return result;
        }
        if crate::unpadded_ipv4_packet(buffer).is_some() {
            frame.len = len;
            self.queue.commit();
            self.link.update_stats(|stats| {
                stats.tx_in_place_packets = stats.tx_in_place_packets.saturating_add(1);
                stats.tx_in_place_bytes = stats.tx_in_place_bytes.saturating_add(len as u64);
                stats.tx_peak_slots = stats.tx_peak_slots.max(self.queue.len);
            });
            drop(self.queue);
            self.link.tunnel_waker.wake();
        }
        result
    }
}

struct Frame {
    bytes: [u8; MTU],
    len: usize,
    key: PublicKey,
}

impl Frame {
    const fn new() -> Self {
        Self {
            bytes: [0; MTU],
            len: 0,
            key: [0; 32],
        }
    }

    fn packet(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

struct Queue<const SLOTS: usize> {
    frames: [Frame; SLOTS],
    head: usize,
    len: usize,
}

impl<const SLOTS: usize> Queue<SLOTS> {
    const fn new() -> Self {
        Self {
            frames: [const { Frame::new() }; SLOTS],
            head: 0,
            len: 0,
        }
    }

    fn front(&self) -> Option<&Frame> {
        (self.len != 0)
            .then(|| self.frames.get(self.head))
            .flatten()
    }

    fn front_mut(&mut self) -> Option<&mut Frame> {
        (self.len != 0)
            .then(|| self.frames.get_mut(self.head))
            .flatten()
    }

    fn back_mut(&mut self) -> Option<&mut Frame> {
        if self.len == SLOTS {
            return None;
        }
        let index = self.head.saturating_add(self.len).checked_rem(SLOTS)?;
        self.frames.get_mut(index)
    }

    const fn commit(&mut self) {
        self.len = self.len.saturating_add(1);
    }

    fn pop(&mut self) {
        if self.len != 0 {
            self.head = self
                .head
                .saturating_add(1)
                .checked_rem(SLOTS)
                .unwrap_or_default();
            self.len = self.len.saturating_sub(1);
        }
    }

    const fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }
}

struct PacketWaker(RefCell<Option<Waker>>);

impl PacketWaker {
    const fn new() -> Self {
        Self(RefCell::new(None))
    }

    fn register(&self, waker: &Waker) {
        if let Ok(mut current) = self.0.try_borrow_mut()
            && current
                .as_ref()
                .is_none_or(|registered| !registered.will_wake(waker))
        {
            *current = Some(waker.clone());
        }
    }

    fn wake(&self) {
        let waker = self
            .0
            .try_borrow_mut()
            .ok()
            .and_then(|mut current| current.take());
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}
