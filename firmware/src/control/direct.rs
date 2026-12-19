mod standby;
mod standby_proof;
mod stun;
mod tcp;
mod udp_rx;

use core::{
    future::poll_fn,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    task::Poll,
};

use embassy_net::{
    IpAddress, IpEndpoint, Stack,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use esp_hal::rng::Trng;
use heapless::Vec;
use tailtec_core::{
    disco::{Channel, Discovery, Message, TRANSACTION_BYTES, is_discovery},
    map_poll::LocalNetworkInfo,
    virtual_ip::TunnelPort,
    wireguard::{
        EchoProbe, Encapsulated, EntropyError, EntropySource, Error, Ingress, MAX_DATAGRAM_BYTES,
        Now, PollOutput, Source, echo_reply,
    },
};
use zeroize::Zeroizing;

#[cfg(not(feature = "headless-xiao"))]
use crate::network_status::{Path, Route};
use crate::{identity::DeviceIdentity, traffic};

use super::{
    Peer, derp,
    map::LiveMap,
    tunnel::{self, PublishNetwork, RouteContext},
};

#[cfg(feature = "xiao-psram-windows")]
pub use standby::{BURST_BUFFER_BYTES, BURST_TX_SLOTS};
pub use standby::{Standby, StandbyMetadata};

const PROBE_TIMEOUT: Duration = Duration::from_secs(20);
const TICK: Duration = Duration::from_millis(100);
const DISCOVERY_RETRY: Duration = Duration::from_secs(1);
// The stock peer trusts a discovered UDP route for 6.5 seconds after its last pong.
const DIRECT_ROUTE_SETTLE: Duration = Duration::from_secs(7);
const MAX_CANDIDATES: usize = 12;
// Cover the full 24 KiB primary window or both 9 KiB concurrent windows,
// with room for control traffic and the datagram ring's wrap marker.
pub const TCP_RECEIVE_BURST: usize = 20;
pub const STATION_RX_PER_POLL: usize = 6;
const RX_DATAGRAMS: usize = STATION_RX_PER_POLL.saturating_add(2);
pub const WIFI_RX_QUEUE: usize = TCP_RECEIVE_BURST.saturating_add(4);
const TX_DATAGRAMS: usize = 6;

pub struct HardwareEntropy;

impl EntropySource for HardwareEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        Trng::try_new().map_err(|_| EntropyError)?.read(bytes);
        Ok(())
    }
}

pub fn clock(time: u64, received: Instant) -> Now {
    let elapsed = received.elapsed();
    let nanos = elapsed
        .as_micros()
        .checked_rem(1_000_000)
        .unwrap_or_default()
        .saturating_mul(1000);
    Now::new(
        Instant::now().as_micros().saturating_mul(1000),
        time.saturating_add(elapsed.as_secs()),
        u32::try_from(nanos).unwrap_or_default(),
    )
}

#[allow(
    clippy::large_futures,
    reason = "The bounded UDP burst storage lives in the statically allocated Embassy task."
)]
pub async fn probe(
    stack: Stack<'_>,
    time: u64,
    received: Instant,
    identity: &DeviceIdentity,
    snapshot: &LiveMap,
    peer_ipv4: Ipv4Addr,
) -> Result<(), &'static str> {
    let time = (time, received);
    let mut peer = None;
    let discovery = prepare_peer(identity, snapshot, time, peer_ipv4, &mut peer)?;
    let peer = peer.as_mut().ok_or("direct peer")?;
    probe_with_peer(stack, identity, snapshot, time, peer, &discovery, false).await?;
    esp_println::println!("TAILTEC OK DIRECT");
    Ok(())
}

#[allow(
    clippy::large_futures,
    reason = "The DERP and UDP stages reuse the static task's storage in sequence."
)]
pub async fn probe_paths(
    stack: Stack<'_>,
    time: u64,
    received: Instant,
    identity: &DeviceIdentity,
    snapshot: &LiveMap,
    peer_ipv4: Ipv4Addr,
) -> Result<(), &'static str> {
    let time = (time, received);
    let mut peer = None;
    let discovery = prepare_peer(identity, snapshot, time, peer_ipv4, &mut peer)?;
    let peer = peer.as_mut().ok_or("direct peer")?;
    probe_with_peer(stack, identity, snapshot, time, peer, &discovery, false).await?;
    esp_println::println!("TAILTEC TUNNEL PATH UDP");
    Timer::after(DIRECT_ROUTE_SETTLE).await;
    derp::probe_with_peer(stack, identity, snapshot, time, peer, &discovery).await?;
    esp_println::println!("TAILTEC TUNNEL PATH DERP");
    probe_with_peer(stack, identity, snapshot, time, peer, &discovery, true).await?;
    esp_println::println!("TAILTEC TUNNEL PATH UDP");
    Ok(())
}

fn prepare_peer(
    identity: &DeviceIdentity,
    map: &LiveMap,
    time: (u64, Instant),
    peer_ip: Ipv4Addr,
    peer: &mut Option<Peer>,
) -> Result<Discovery, &'static str> {
    init_peer(identity, map, time, peer_ip, peer)?;
    new_discovery()
}

// The caller's async state owns the large WireGuard replay windows.
#[inline(never)]
pub(super) fn init_peer(
    identity: &DeviceIdentity,
    map: &LiveMap,
    (time, received): (u64, Instant),
    peer_ip: Ipv4Addr,
    peer: &mut Option<Peer>,
) -> Result<(), &'static str> {
    let now = clock(time, received);
    map.with_snapshot(|map| Peer::init_in(peer, map, *identity.node_private_key(), peer_ip, now))
        .ok_or("direct map")?
        .map_err(|_| "direct peer")?;
    #[cfg(not(feature = "headless-xiao"))]
    peer.as_mut()
        .ok_or("direct peer")?
        .track_traffic(&traffic::COUNTERS);
    Ok(())
}

pub fn new_discovery() -> Result<Discovery, &'static str> {
    let mut disco_secret = Zeroizing::new([0; 32]);
    HardwareEntropy
        .fill(&mut *disco_secret)
        .map_err(|_| "direct entropy")?;
    Discovery::new(*disco_secret).map_err(|_| "direct discovery")
}

#[allow(
    clippy::large_futures,
    reason = "The bounded UDP burst storage lives in the statically allocated Embassy task."
)]
pub(super) async fn serve(
    config: tunnel::Config<'_>,
    packets: &mut TunnelPort<'_>,
) -> Result<(), &'static str> {
    let mut peer = None;
    init_peer(
        config.identity,
        config.live,
        config.time,
        config.peer_ip,
        &mut peer,
    )?;
    let generated;
    let discovery = if let Some(discovery) = config.discovery {
        discovery
    } else {
        generated = new_discovery()?;
        &generated
    };
    let peer = peer.as_mut().ok_or("direct peer")?;
    config.check(peer)?;
    run_with_socket(
        config.into(),
        peer,
        discovery,
        Goal::Tcp(config, packets),
        config.publication,
    )
    .await
}

enum Goal<'a, 'packet> {
    Echo { reuse_session: bool },
    Tcp(tunnel::Config<'a>, &'a mut TunnelPort<'packet>),
    UdpRx { port: u16, token: [u8; 16] },
}

enum Policy {
    Echo,
    Tcp(u16, bool),
    Udp(u16),
}

#[allow(
    clippy::large_futures,
    reason = "The bounded UDP burst storage lives in the statically allocated Embassy task."
)]
pub async fn probe_udp_rx(
    stack: Stack<'_>,
    identity: &DeviceIdentity,
    snapshot: &LiveMap,
    time: (u64, Instant),
    peer_ipv4: Ipv4Addr,
    port: u16,
    token: [u8; 16],
) -> Result<(), &'static str> {
    let mut peer = None;
    let discovery = prepare_peer(identity, snapshot, time, peer_ipv4, &mut peer)?;
    let peer = peer.as_mut().ok_or("direct peer")?;
    let route = RouteContext {
        stack,
        identity,
        live: snapshot,
        time,
    };
    run_with_socket(route, peer, &discovery, Goal::UdpRx { port, token }, route).await
}

#[allow(
    clippy::large_futures,
    reason = "The bounded UDP burst storage lives in the statically allocated Embassy task."
)]
async fn probe_with_peer(
    stack: Stack<'_>,
    identity: &DeviceIdentity,
    snapshot: &LiveMap,
    (time, received): (u64, Instant),
    peer: &mut Peer,
    discovery: &Discovery,
    reuse_session: bool,
) -> Result<(), &'static str> {
    let route = RouteContext {
        stack,
        identity,
        live: snapshot,
        time: (time, received),
    };
    run_with_socket(route, peer, discovery, Goal::Echo { reuse_session }, route).await
}

async fn run_with_socket(
    RouteContext {
        stack,
        identity,
        live: snapshot,
        time: (time, received),
    }: RouteContext<'_>,
    peer: &mut Peer,
    discovery: &Discovery,
    goal: Goal<'_, '_>,
    publisher: impl PublishNetwork,
) -> Result<(), &'static str> {
    let mut probe = DirectProbe::new(snapshot, (time, received), identity, peer, discovery)?;
    probe.policy = match &goal {
        Goal::Echo { .. } => Policy::Echo,
        Goal::Tcp(config, _) => Policy::Tcp(config.service_port, config.activity.is_some()),
        Goal::UdpRx { port, .. } => Policy::Udp(*port),
    };
    probe.check_policy()?;
    let mut rx_meta = [PacketMetadata::EMPTY; RX_DATAGRAMS];
    let mut tx_meta = [PacketMetadata::EMPTY; TX_DATAGRAMS];
    #[allow(
        clippy::large_stack_arrays,
        reason = "The async Direct route stores this bounded ciphertext window in its static Embassy task state."
    )]
    let mut rx_queue = [0; MAX_DATAGRAM_BYTES * RX_DATAGRAMS];
    let mut tx_queue = [0; MAX_DATAGRAM_BYTES * TX_DATAGRAMS];
    let mut socket = UdpSocket::new(
        stack,
        &mut rx_meta,
        &mut rx_queue,
        &mut tx_meta,
        &mut tx_queue,
    );
    socket.bind(0).map_err(|_| "direct bind")?;
    let local = stack.config_v4().ok_or("direct DHCP")?.address.address();
    let external = stun::discover(&socket, snapshot, probe.peer, (time, received)).await;
    if external.is_some() {
        esp_println::println!("TAILTEC DIRECT STUN");
    }
    publisher
        .publish(LocalNetworkInfo {
            endpoint: Some(SocketAddrV4::new(local, socket.endpoint().port)),
            stun_endpoint: external,
            disco_key: Some(*discovery.public_key()),
            preferred_derp: None,
        })
        .await?;
    match goal {
        Goal::Echo { reuse_session } => {
            with_timeout(PROBE_TIMEOUT, probe.run(&socket, reuse_session))
                .await
                .map_err(|_| "direct timeout")?
        }
        Goal::Tcp(config, packets) => probe.serve_tcp(&socket, config, packets, discovery).await,
        Goal::UdpRx { port, token } => probe.serve_udp_rx(&socket, port, token).await,
    }
}

struct DirectProbe<'a> {
    map: &'a LiveMap,
    time: u64,
    received: Instant,
    peer: &'a mut Peer,
    request: EchoProbe,
    policy: Policy,
    channel: Channel,
    transaction: [u8; TRANSACTION_BYTES],
    local_key: [u8; 32],
    target: Option<SocketAddrV4>,
    #[cfg(not(feature = "headless-xiao"))]
    route: Route,
    entropy: HardwareEntropy,
}

impl<'a> DirectProbe<'a> {
    fn new(
        map: &'a LiveMap,
        (time, received): (u64, Instant),
        identity: &DeviceIdentity,
        peer: &'a mut Peer,
        discovery: &Discovery,
    ) -> Result<Self, &'static str> {
        let now = clock(time, received);
        let remote_key = map
            .with_snapshot(|map| {
                map.peer_for_ipv4(peer.peer_ip(), now.unix_secs)
                    .and_then(|node| node.disco_key)
                    .ok_or("direct discovery key")
            })
            .ok_or("direct map")??;
        let mut entropy = HardwareEntropy;
        let mut correlation = [0; 16];
        entropy
            .fill(&mut correlation)
            .map_err(|_| "direct entropy")?;
        let mut transaction = [0; TRANSACTION_BYTES];
        entropy
            .fill(&mut transaction)
            .map_err(|_| "direct entropy")?;
        let request = EchoProbe::new(peer, correlation);
        Ok(Self {
            map,
            time,
            received,
            peer,
            request,
            policy: Policy::Echo,
            channel: discovery
                .channel(remote_key)
                .map_err(|_| "direct discovery key")?,
            transaction,
            local_key: identity.node_public_key(),
            target: None,
            #[cfg(not(feature = "headless-xiao"))]
            route: Route::new(Path::Direct),
            entropy,
        })
    }

    fn now(&self) -> Now {
        clock(self.time, self.received)
    }

    fn check_policy(&self) -> Result<(), &'static str> {
        let now = self.now();
        self.map
            .with_snapshot(|map| match self.policy {
                Policy::Echo => self.request.permitted(map, self.peer, now),
                Policy::Tcp(port, true) => map.permits_owner_tcp(
                    self.peer.key(),
                    self.peer.peer_ip(),
                    self.peer.local_ip(),
                    port,
                    now.unix_secs,
                ),
                Policy::Tcp(port, false) => map.permits_inbound_tcp(
                    self.peer.key(),
                    self.peer.peer_ip(),
                    self.peer.local_ip(),
                    port,
                    now.unix_secs,
                ),
                Policy::Udp(port) => map.permits_inbound_udp(
                    self.peer.key(),
                    self.peer.peer_ip(),
                    self.peer.local_ip(),
                    port,
                    now.unix_secs,
                ),
            })
            .ok_or("direct map")?
            .then_some(())
            .ok_or("direct policy")
    }

    fn candidates(&self) -> Result<Vec<SocketAddrV4, MAX_CANDIDATES>, &'static str> {
        let now = self.now();
        self.map
            .with_snapshot(|map| {
                let mut candidates = Vec::new();
                let peer = map
                    .peer_for_ipv4(self.peer.peer_ip(), now.unix_secs)
                    .ok_or("direct peer")?;
                if !self.peer.is_current(map, now)
                    || peer.disco_key.as_ref() != Some(self.channel.remote_key())
                {
                    return Err("direct peer");
                }
                for endpoint in peer.endpoints.as_slice() {
                    if let SocketAddr::V4(address) = endpoint
                        && valid_endpoint(address)
                    {
                        candidates.push(*address).map_err(|_| "direct candidates")?;
                    }
                }
                if candidates.is_empty() {
                    return Err("direct candidates");
                }
                Ok(candidates)
            })
            .ok_or("direct map")?
    }

    async fn run(
        &mut self,
        socket: &UdpSocket<'_>,
        reuse_session: bool,
    ) -> Result<(), &'static str> {
        self.check_policy()?;
        esp_println::println!("TAILTEC DIRECT CANDIDATES {}", self.candidates()?.len());
        let mut wire = [0; MAX_DATAGRAM_BYTES];
        let mut input = [0; MAX_DATAGRAM_BYTES];
        let mut output = [0; MAX_DATAGRAM_BYTES];
        let mut rate = HandshakeRate::new();
        self.probe_discovery(socket).await?;
        let mut last_probe = Instant::now();

        loop {
            self.check_policy()?;
            if self.target.is_none() && last_probe.elapsed() >= DISCOVERY_RETRY {
                self.probe_discovery(socket).await?;
                last_probe = Instant::now();
            }
            if !reuse_session {
                self.process_timer(socket, &mut wire).await?;
            }
            let Ok(Ok((count, metadata))) = with_timeout(TICK, socket.recv_from(&mut input)).await
            else {
                continue;
            };
            let IpAddress::Ipv4(ip) = metadata.endpoint.addr;
            let remote = SocketAddrV4::new(ip, metadata.endpoint.port);
            if !self.candidates()?.contains(&remote) {
                continue;
            }
            let Some(data) = input.get(..count) else {
                continue;
            };
            if is_discovery(data) {
                if self
                    .handle_discovery(socket, remote, data, &mut output)
                    .await?
                    && self.target.is_none()
                {
                    esp_println::println!("TAILTEC DIRECT DISCOVERY");
                    self.target = Some(remote);
                    let request = *self.request.request();
                    self.send_echo(socket, remote, &request, &mut wire, reuse_session)
                        .await?;
                }
                continue;
            }
            // The path drill accepts transport packets under the existing keys only.
            if reuse_session && !matches!(data, [4, 0, 0, 0, ..]) {
                continue;
            }
            let Some(result) = self.open_datagram(remote, data, &mut output, &mut rate)? else {
                continue;
            };
            match result {
                Ok(Ingress::HandshakeComplete) => {
                    self.target = Some(remote);
                    esp_println::println!("TAILTEC DIRECT HANDSHAKE");
                    let request = *self.request.request();
                    self.send_echo(socket, remote, &request, &mut wire, reuse_session)
                        .await?;
                }
                Ok(Ingress::Data(packet)) if self.request.matches_reply(packet) => return Ok(()),
                Ok(Ingress::Data(packet)) => {
                    if let Some(reply) = echo_reply(packet, &mut input) {
                        self.send_echo(socket, remote, reply, &mut wire, reuse_session)
                            .await?;
                        esp_println::println!("TAILTEC DIRECT ECHO REQUEST");
                    }
                }
                Ok(Ingress::Reply(reply)) => self.send(socket, reply, Some(remote)).await?,
                Err(Error::PeerUnavailable) => return Err("direct peer"),
                Ok(Ingress::Keepalive | Ingress::Idle) | Err(_) => (),
            }
        }
    }

    fn open_datagram<'output>(
        &mut self,
        remote: SocketAddrV4,
        data: &[u8],
        output: &'output mut [u8],
        rate: &mut HandshakeRate,
    ) -> Result<Option<Result<Ingress<'output>, Error>>, &'static str> {
        let ip = *remote.ip();
        let under_load = match data {
            [1 | 2, 0, 0, 0, ..] => {
                let Some(under_load) = rate.allow(ip) else {
                    return Ok(None);
                };
                under_load
            }
            _ => false,
        };
        let [a, b, c, d] = ip.octets();
        let [p1, p2] = remote.port().to_be_bytes();
        let source = Source::Direct {
            cookie_address: &[a, b, c, d, p1, p2],
            under_load,
        };
        let now = self.now();
        let opened = self
            .map
            .with_snapshot(|map| {
                self.peer
                    .decapsulate(map, now, source, data, output, &mut self.entropy)
            })
            .ok_or("direct map")?;
        #[cfg(not(feature = "headless-xiao"))]
        if matches!(
            opened,
            Ok(Ingress::Data(_) | Ingress::HandshakeComplete | Ingress::Keepalive)
        ) {
            self.route.confirm();
        }
        Ok(Some(opened))
    }

    async fn process_timer(
        &mut self,
        socket: &UdpSocket<'_>,
        wire: &mut [u8],
    ) -> Result<(), &'static str> {
        let now = self.now();
        let timer = self
            .map
            .with_snapshot(|map| self.peer.poll(map, now, wire, &mut self.entropy))
            .ok_or("direct map")?
            .map_err(|_| "direct timer")?;
        match timer {
            PollOutput::Send(payload, _) => self.send(socket, payload, self.target).await,
            PollOutput::HandshakeExpired | PollOutput::SessionsExpired => Err("direct expired"),
            PollOutput::Idle => Ok(()),
        }
    }

    async fn probe_discovery(&mut self, socket: &UdpSocket<'_>) -> Result<(), &'static str> {
        let mut nonce = [0; 24];
        self.entropy
            .fill(&mut nonce)
            .map_err(|_| "direct entropy")?;
        let ping = self
            .channel
            .ping(nonce, self.transaction, &self.local_key)
            .map_err(|_| "direct discovery")?;
        self.send(socket, &ping, None).await
    }

    async fn handle_discovery(
        &mut self,
        socket: &UdpSocket<'_>,
        remote: SocketAddrV4,
        packet: &[u8],
        scratch: &mut [u8],
    ) -> Result<bool, &'static str> {
        match self.channel.open(packet, scratch) {
            Ok(Message::Pong { transaction, .. }) => Ok(transaction == self.transaction),
            Ok(Message::Ping {
                transaction,
                node_key,
            }) if node_key.as_ref().is_none_or(|key| key == self.peer.key()) => {
                let mut nonce = [0; 24];
                self.entropy
                    .fill(&mut nonce)
                    .map_err(|_| "direct entropy")?;
                let pong = self
                    .channel
                    .pong(nonce, transaction, remote.into())
                    .map_err(|_| "direct discovery")?;
                self.send(socket, &pong, Some(remote)).await?;
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    async fn send_echo(
        &mut self,
        socket: &UdpSocket<'_>,
        remote: SocketAddrV4,
        packet: &[u8],
        wire: &mut [u8],
        reuse_session: bool,
    ) -> Result<(), &'static str> {
        let now = self.now();
        let output = self
            .map
            .with_snapshot(|map| {
                self.peer
                    .encapsulate(map, now, packet, wire, &mut self.entropy)
            })
            .ok_or("direct map")?
            .map_err(|_| "direct encode")?;
        if reuse_session && matches!(output, Encapsulated::HandshakeInitiation(_)) {
            return Err("direct session changed");
        }
        let datagram = traffic::datagram(&output, packet.len());
        self.send(socket, datagram.data, Some(remote)).await?;
        #[cfg(not(feature = "headless-xiao"))]
        datagram.sent();
        Ok(())
    }

    async fn send(
        &self,
        socket: &UdpSocket<'_>,
        bytes: &[u8],
        only: Option<SocketAddrV4>,
    ) -> Result<(), &'static str> {
        let mut sent = false;
        for endpoint in self.candidates()? {
            if only.is_some_and(|target| target != endpoint) {
                continue;
            }
            let destination = IpEndpoint::new(IpAddress::Ipv4(*endpoint.ip()), endpoint.port());
            #[cfg(feature = "xiao-forward-profile")]
            let mut attempt = crate::forward_profile::UdpAttempt::default();
            let was_sent = poll_fn(|cx| {
                // Readiness alone does not guarantee room for this datagram.
                // Recheck the endpoint and policy on every enqueue attempt.
                if !self.candidates()?.contains(&endpoint) {
                    return Poll::Ready(Ok(false));
                }
                self.check_policy()?;
                let result = socket.poll_send_to(bytes, destination, cx);
                #[cfg(feature = "xiao-forward-profile")]
                attempt.observe(&result);
                result.map(|result| Ok(result.is_ok()))
            })
            .await?;
            sent |= was_sent;
        }
        sent.then_some(()).ok_or("direct send")
    }
}

const fn valid_endpoint(endpoint: &SocketAddrV4) -> bool {
    let ip = endpoint.ip();
    endpoint.port() != 0
        && !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_loopback()
}

struct HandshakeRate {
    window: Instant,
    total: u8,
    addresses: Vec<(Ipv4Addr, u8), MAX_CANDIDATES>,
}

impl HandshakeRate {
    fn new() -> Self {
        Self {
            window: Instant::now(),
            total: 0,
            addresses: Vec::new(),
        }
    }

    fn allow(&mut self, ip: Ipv4Addr) -> Option<bool> {
        if self.window.elapsed() >= Duration::from_secs(1) {
            self.window = Instant::now();
            self.total = 0;
            self.addresses.clear();
        }
        if self.total >= 12 {
            return None;
        }
        self.total = self.total.saturating_add(1);
        if let Some((_, count)) = self
            .addresses
            .iter_mut()
            .find(|(address, _)| *address == ip)
        {
            if *count >= 4 {
                return None;
            }
            *count = count.saturating_add(1);
        } else {
            self.addresses.push((ip, 1)).ok()?;
        }
        Some(self.total > 4)
    }
}
