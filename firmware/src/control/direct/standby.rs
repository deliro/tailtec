use core::{
    future::poll_fn,
    net::{SocketAddr, SocketAddrV4},
    task::{Context, Poll, Waker},
    time::Duration as ProbeTime,
};

use embassy_net::{
    IpAddress, IpEndpoint, Stack,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_time::{Duration, Instant, with_timeout};
use tailtec_core::{
    disco::{Channel, Message, TRANSACTION_BYTES, is_discovery},
    virtual_ip::TunnelPort,
    wireguard::{EntropySource, Ingress, MAX_DATAGRAM_BYTES, Source},
};

use super::{
    HandshakeRate, HardwareEntropy, Peer, standby_proof::Proof, stun, tunnel, valid_endpoint,
};

// The station may dispatch six packets before the tunnel runs. Reserve
// additional entries for small datagrams such as TCP ACKs and for ring padding.
const UDP_RX_SLOTS: usize = 8;
const UDP_TX_SLOTS: usize = 2;
const UDP_TX_BYTES: usize = UDP_TX_SLOTS.saturating_mul(MAX_DATAGRAM_BYTES);
// Match the socket used on a native direct start: six packets may arrive
// between polls, with room in the receive ring for queued control and padding.
pub const BURST_TX_SLOTS: usize = 6;
pub const BURST_BUFFER_BYTES: usize = (UDP_RX_SLOTS + BURST_TX_SLOTS) * MAX_DATAGRAM_BYTES;
const UDP_SEND_WAIT: Duration = Duration::from_millis(25);

pub struct StandbyMetadata<const TX_SLOTS: usize = UDP_TX_SLOTS> {
    rx_meta: [PacketMetadata; UDP_RX_SLOTS],
    tx_meta: [PacketMetadata; TX_SLOTS],
}

impl<const TX_SLOTS: usize> StandbyMetadata<TX_SLOTS> {
    pub const fn new() -> Self {
        Self {
            rx_meta: [PacketMetadata::EMPTY; UDP_RX_SLOTS],
            tx_meta: [PacketMetadata::EMPTY; TX_SLOTS],
        }
    }

    pub const fn buffers(&mut self) -> (&mut [PacketMetadata], &mut [PacketMetadata]) {
        (&mut self.rx_meta, &mut self.tx_meta)
    }
}

pub struct Standby<'a> {
    socket: UdpSocket<'a>,
    pub local: SocketAddrV4,
    pub external: Option<SocketAddrV4>,
    receive: ReceiveState,
    next_candidate: usize,
}

struct ReceiveState {
    proof: Proof,
    rate: HandshakeRate,
    hinted_candidate: Option<SocketAddrV4>,
}

impl<'a> Standby<'a> {
    pub async fn open(
        stack: Stack<'a>,
        metadata: (&'a mut [PacketMetadata], &'a mut [PacketMetadata]),
        buffers: &'a mut [u8],
        config: tunnel::Config<'_>,
        peer: &Peer,
    ) -> Option<Self> {
        let (rx_meta, tx_meta) = metadata;
        let tx_slots = if tx_meta.len() >= BURST_TX_SLOTS && buffers.len() >= BURST_BUFFER_BYTES {
            BURST_TX_SLOTS
        } else {
            UDP_TX_SLOTS
        };
        let tx_meta = tx_meta.get_mut(..tx_slots)?;
        let (tx, rx) = buffers.split_at_mut_checked(tx_slots.saturating_mul(MAX_DATAGRAM_BYTES))?;
        // Preserve the two full datagrams previously guaranteed on each side.
        if rx.len() < UDP_TX_BYTES {
            return None;
        }
        let local = stack.config_v4()?.address.address();
        let mut socket = UdpSocket::new(stack, rx_meta, rx, tx_meta, tx);
        socket.bind(0).ok()?;
        let external = stun::discover(&socket, config.live, peer, config.time).await;
        Some(Self {
            local: SocketAddrV4::new(local, socket.endpoint().port),
            external,
            socket,
            receive: ReceiveState {
                proof: Proof::default(),
                rate: HandshakeRate::new(),
                hinted_candidate: None,
            },
            next_candidate: 0,
        })
    }

    pub fn peer_changed(&mut self) {
        self.receive.proof = Proof::default();
        self.next_candidate = 0;
        self.receive.hinted_candidate = None;
    }

    pub async fn wait_receive(&self) {
        self.socket.wait_recv_ready().await;
    }

    pub async fn receive(
        &mut self,
        config: tunnel::Config<'_>,
        peer: &mut Peer,
        disco: &Channel,
        packets: &mut TunnelPort<'_>,
        output: &mut [u8],
    ) -> Result<(), &'static str> {
        let receive = &mut self.receive;
        // The select only checks readiness. This single consumer dequeues
        // and processes the datagram in the socket's existing RX storage.
        let reply = self
            .socket
            .recv_from_with(|input, metadata| {
                let IpAddress::Ipv4(ip) = metadata.endpoint.addr;
                let source = SocketAddrV4::new(ip, metadata.endpoint.port);
                receive
                    .handle(config, peer, disco, packets, (source, input), output)
                    .map(|count| count.map(|count| (source, count)))
            })
            .await?;
        // Sending borrows the socket stack again, so wait for the RX borrow
        // to end before enqueuing a reply.
        if let Some((source, count)) = reply
            && let Some(reply) = output.get(..count)
        {
            let _ = self.try_send(reply, source);
        }
        Ok(())
    }

    fn current(
        config: tunnel::Config<'_>,
        peer: &Peer,
        disco: &Channel,
        source: SocketAddrV4,
    ) -> bool {
        let now = config.live.clock(config.time, super::clock).unix_secs;
        valid_endpoint(&source)
            && config.check(peer).is_ok()
            && config.live.with_snapshot(|map| {
                map.peer_for_ipv4(peer.peer_ip(), now).is_some_and(|node| {
                    node.disco_key.as_ref() == Some(disco.remote_key())
                        && node.endpoints.as_slice().contains(&SocketAddr::V4(source))
                })
            }) == Some(true)
    }

    pub fn probe(
        &mut self,
        config: tunnel::Config<'_>,
        peer: &Peer,
        disco: &Channel,
        local_key: &[u8; 32],
    ) {
        let now = time_now();
        if !self.receive.proof.should_probe(now)
            || !config
                .activity
                .is_some_and(crate::socks5::Activity::active_or_negotiating)
            || config.check(peer).is_err()
        {
            return;
        }
        let mut transaction = [0; TRANSACTION_BYTES];
        let mut nonce = [0; 24];
        let mut entropy = HardwareEntropy;
        if entropy.fill(&mut transaction).is_err() || entropy.fill(&mut nonce).is_err() {
            return;
        }
        let Ok(ping) = disco.ping(nonce, transaction, local_key) else {
            return;
        };
        let Some(target) = self.probe_target(config, peer, disco, now) else {
            return;
        };
        if self.try_send(&ping, target) {
            self.receive.proof.sent(transaction, target, now);
        }
    }

    fn probe_target(
        &mut self,
        config: tunnel::Config<'_>,
        peer: &Peer,
        disco: &Channel,
        now: ProbeTime,
    ) -> Option<SocketAddrV4> {
        if let Some(target) = self
            .receive
            .proof
            .endpoint(now)
            .or_else(|| self.receive.hinted_candidate.take())
            && Self::current(config, peer, disco, target)
        {
            return Some(target);
        }
        let now = config.live.clock(config.time, super::clock).unix_secs;
        config.live.with_snapshot(|map| {
            let node = map.peer_for_ipv4(peer.peer_ip(), now)?;
            if node.disco_key.as_ref() != Some(disco.remote_key()) {
                return None;
            }
            let endpoints = node.endpoints.as_slice();
            let start = self.next_candidate.checked_rem(endpoints.len())?;
            endpoints
                .iter()
                .cycle()
                .skip(start)
                .take(endpoints.len())
                .enumerate()
                .find_map(|(offset, end)| {
                    if let SocketAddr::V4(target) = end
                        && valid_endpoint(target)
                    {
                        self.next_candidate = start.saturating_add(offset).saturating_add(1);
                        Some(*target)
                    } else {
                        None
                    }
                })
        })?
    }

    fn try_send(&self, packet: &[u8], endpoint: SocketAddrV4) -> bool {
        let mut context = Context::from_waker(Waker::noop());
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(*endpoint.ip()), endpoint.port());
        // These are UDP control frames. If the bounded queue is full the peer can retry.
        matches!(
            self.socket.poll_send_to(packet, endpoint, &mut context),
            Poll::Ready(Ok(()))
        )
    }

    pub fn endpoint(
        &self,
        config: tunnel::Config<'_>,
        peer: &Peer,
        disco: &Channel,
    ) -> Option<SocketAddrV4> {
        self.receive
            .proof
            .endpoint(time_now())
            .filter(|&target| Self::current(config, peer, disco, target))
    }

    pub async fn send(
        &self,
        config: tunnel::Config<'_>,
        peer: &Peer,
        disco: &Channel,
        packet: &[u8],
    ) -> bool {
        let Some(target) = self.endpoint(config, peer, disco) else {
            return false;
        };
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(*target.ip()), target.port());
        #[cfg(target_arch = "xtensa")]
        #[cfg(feature = "xiao-forward-profile")]
        let mut attempt = crate::forward_profile::UdpAttempt::default();
        with_timeout(
            UDP_SEND_WAIT,
            poll_fn(|cx| {
                if self.receive.proof.endpoint(time_now()) != Some(target)
                    || !Self::current(config, peer, disco, target)
                {
                    return Poll::Ready(false);
                }
                let result = self.socket.poll_send_to(packet, endpoint, cx);
                #[cfg(target_arch = "xtensa")]
                #[cfg(feature = "xiao-forward-profile")]
                attempt.observe(&result);
                result.map(|result| result.is_ok())
            }),
        )
        .await
            == Ok(true)
    }
}

impl ReceiveState {
    fn handle(
        &mut self,
        config: tunnel::Config<'_>,
        peer: &mut Peer,
        disco: &Channel,
        packets: &mut TunnelPort<'_>,
        datagram: (SocketAddrV4, &[u8]),
        output: &mut [u8],
    ) -> Result<Option<usize>, &'static str> {
        let (source, input) = datagram;
        if input.len() > MAX_DATAGRAM_BYTES || !Standby::current(config, peer, disco, source) {
            return Ok(None);
        }
        if is_discovery(input) {
            return Ok(self.discover(peer, disco, source, input, output));
        }

        let ip = *source.ip();
        let under_load = match input {
            [1 | 2, 0, 0, 0, ..] => {
                let Some(under_load) = self.rate.allow(ip) else {
                    return Ok(None);
                };
                under_load
            }
            _ => false,
        };
        let [a, b, c, d] = ip.octets();
        let [p1, p2] = source.port().to_be_bytes();
        let route = Source::Direct {
            cookie_address: &[a, b, c, d, p1, p2],
            under_load,
        };
        let now = config.live.clock(config.time, super::clock);
        let opened = config.live.with_snapshot(|map| {
            peer.decapsulate(map, now, route, input, output, &mut HardwareEntropy)
        });
        match opened {
            Some(Ok(Ingress::Reply(reply))) => Ok(Some(reply.len())),
            Some(Ok(Ingress::Data(plaintext))) => {
                config.receive(peer, packets, plaintext)?;
                Ok(None)
            }
            Some(Ok(Ingress::HandshakeComplete | Ingress::Keepalive | Ingress::Idle) | Err(_))
            | None => Ok(None),
        }
    }

    fn discover(
        &mut self,
        peer: &Peer,
        channel: &Channel,
        remote: SocketAddrV4,
        packet: &[u8],
        scratch: &mut [u8],
    ) -> Option<usize> {
        match channel.open(packet, scratch) {
            Ok(Message::Pong { transaction, .. }) => {
                self.proof.pong(transaction, remote, time_now());
                None
            }
            Ok(Message::Ping {
                transaction,
                node_key,
            }) if node_key.as_ref().is_none_or(|key| key == peer.key()) => {
                self.hinted_candidate = Some(remote);
                let mut nonce = [0; 24];
                if HardwareEntropy.fill(&mut nonce).is_ok()
                    && let Ok(pong) = channel.pong(nonce, transaction, remote.into())
                {
                    scratch.get_mut(..pong.len())?.copy_from_slice(&pong);
                    Some(pong.len())
                } else {
                    None
                }
            }
            Ok(Message::Ping { .. } | Message::Ignored) | Err(_) => None,
        }
    }
}

fn time_now() -> ProbeTime {
    ProbeTime::from_micros(Instant::now().as_micros())
}

#[cfg(test)]
impl Standby<'_> {
    pub(crate) fn socket_capacities(&self) -> (usize, usize, usize, usize) {
        (
            self.socket.packet_recv_capacity(),
            self.socket.payload_recv_capacity(),
            self.socket.packet_send_capacity(),
            self.socket.payload_send_capacity(),
        )
    }
}
