use super::{direct, identity, map, socks5, tunnel};

use core::{
    cell::Cell,
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    pin::pin,
    task::{Context, Poll, Waker},
};

use std::{cell::RefCell, collections::VecDeque, sync::Mutex};

use embassy_futures::{
    join::{join, join3},
    select::{Either, select},
};
use embassy_net::{Stack, StackResources, StaticConfigV4, tcp::TcpSocket};
use embassy_net_driver::{Capabilities, Driver, HardwareAddress, LinkState, RxToken, TxToken};
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant, MockDriver, with_timeout};
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket, UdpPacket, UdpRepr},
};
use tailtec_core::{
    disco::{Channel, Discovery, Message},
    netmap::{Destination, FilterRule, IpPrefix, IpRange, MapSnapshot, MapUpdate, Node, Rules},
    virtual_ip::{TunnelPort, VirtualIp},
    wireguard::{Encapsulated, Ingress, MAX_DATAGRAM_BYTES, Peer, PollOutput, Source},
};
use wireguard_sans_io::{StaticSecret, testing::DeterministicRng};

const CLIENT: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
const SERVER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const SERVER_PORT: u16 = 1080;
const TIME: u64 = 1_700_000_000;

fn run<T>(fixture: impl Future<Output = T>) -> T {
    static CLOCK_OWNER: Mutex<()> = Mutex::new(());
    let _clock_owner = CLOCK_OWNER.lock().unwrap();
    let clock = MockDriver::get();
    clock.reset();
    let mut task = pin!(fixture);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(result) = task.as_mut().poll(&mut context) {
            return result;
        }
        assert!(Instant::now().as_secs() < 188, "TCP fixture did not finish");
        clock.advance(Duration::from_millis(1));
    }
}

fn node(id: u8, ip: Ipv4Addr) -> Node {
    let key = *StaticSecret::from_bytes([id; 32]).public_key().as_bytes();
    let mut node = Node {
        id: u64::from(id),
        key,
        user: 7,
        ..Node::default()
    };
    node.addresses
        .try_push(IpPrefix::new(IpAddr::V4(ip), 32).unwrap())
        .unwrap();
    node
}

fn rules(last_port: u16) -> Rules {
    let mut rule = FilterRule::default();
    rule.sources.try_push(IpRange::Any).unwrap();
    rule.destinations
        .try_push(Destination {
            addresses: IpRange::Any,
            first_port: 1,
            last_port,
        })
        .unwrap();
    let mut rules = Rules::new();
    rules.try_push(rule).unwrap();
    rules
}

fn policy(local: Node, remote: Node, last_port: u16) -> MapUpdate {
    let mut update = MapUpdate {
        node: Some(local),
        packet_filter: Some(rules(last_port)),
        ..MapUpdate::default()
    };
    update.peers_changed.try_push(remote).unwrap();
    update
}

const fn config(address: Ipv4Addr) -> embassy_net::Config {
    embassy_net::Config::ipv4_static(StaticConfigV4 {
        address: embassy_net::Ipv4Cidr::new(address, 24),
        gateway: None,
        dns_servers: heapless::Vec::new(),
    })
}

async fn endpoint(stack: Stack<'_>, service: bool, data: u8) {
    let mut rx = [0; 128];
    let mut tx = [0; 128];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    if service {
        socket.accept(SERVER_PORT).await.unwrap();
        let mut input = [0_u8; 1];
        assert_eq!(socket.read(&mut input).await.unwrap(), 1);
        assert_eq!(socket.write(&input).await.unwrap(), 1);
        socket.flush().await.unwrap();
    } else {
        socket.connect((SERVER, SERVER_PORT)).await.unwrap();
        assert_eq!(socket.write(&[data]).await.unwrap(), 1);
        let mut input = [0_u8; 1];
        assert_eq!(socket.read(&mut input).await.unwrap(), 1);
        assert_eq!(input, [data]);
    }
}

struct Crypto<'a> {
    peer: Peer,
    map: &'a MapSnapshot,
    rng: DeterministicRng,
}

impl Crypto<'_> {
    fn open<'out>(
        &mut self,
        now: tailtec_core::wireguard::Now,
        source: Source<'_>,
        wire: &[u8],
        out: &'out mut [u8],
    ) -> Ingress<'out> {
        self.peer
            .decapsulate(self.map, now, source, wire, out, &mut self.rng)
            .unwrap()
    }

    fn encode<'out>(
        &mut self,
        now: tailtec_core::wireguard::Now,
        packet: &[u8],
        out: &'out mut [u8],
    ) -> Encapsulated<'out> {
        self.peer
            .encapsulate(self.map, now, packet, out, &mut self.rng)
            .unwrap()
    }
}

struct Link<'a> {
    client: Crypto<'a>,
    server: Crypto<'a>,
    from_client: Source<'a>,
    from_server: Source<'a>,
    config: tunnel::Config<'a>,
    client_scratch: [u8; MAX_DATAGRAM_BYTES],
    server_scratch: [u8; MAX_DATAGRAM_BYTES],
}

impl Link<'_> {
    fn now(&self) -> tailtec_core::wireguard::Now {
        direct::clock(self.config.time.0, self.config.time.1)
    }

    fn initial_handshake(&mut self) {
        let now = self.now();
        let initial = self
            .client
            .peer
            .start_handshake(
                self.client.map,
                now,
                &mut self.client_scratch,
                &mut self.client.rng,
            )
            .unwrap()
            .unwrap();
        let Ingress::Reply(response) =
            self.server
                .open(now, self.from_client, initial, &mut self.server_scratch)
        else {
            panic!("expected initial WireGuard response");
        };
        assert!(matches!(
            self.client
                .open(now, self.from_server, response, &mut self.client_scratch),
            Ingress::HandshakeComplete,
        ));
    }

    async fn client_syn(&mut self, client: &TunnelPort<'_>, server: &mut TunnelPort<'_>) {
        let packet = client.transmit().await;
        let now = self.now();
        let Encapsulated::Transport(wire) =
            self.client
                .encode(now, packet.packet(), &mut self.client_scratch)
        else {
            panic!("expected fresh SYN over previous session");
        };
        drop(packet);
        let Ingress::Data(syn) =
            self.server
                .open(now, self.from_client, wire, &mut self.server_scratch)
        else {
            panic!("expected authenticated SYN");
        };
        self.config.receive(&self.server.peer, server, syn).unwrap();
    }

    async fn cross_reject_boundary(&mut self, server: &TunnelPort<'_>) {
        let first = server.transmit().await;
        let now = self.now();
        let timer = self
            .server
            .peer
            .poll(
                self.server.map,
                now,
                &mut self.server_scratch,
                &mut self.server.rng,
            )
            .unwrap();
        assert!(matches!(timer, PollOutput::Idle));
        let Encapsulated::HandshakeInitiation(rekey) = self
            .config
            .encode(
                &mut self.server.peer,
                first.packet(),
                &mut self.server_scratch,
            )
            .unwrap()
            .unwrap()
        else {
            panic!("first SYN-ACK should start a new WireGuard handshake");
        };
        drop(first);
        let Ingress::Reply(response) =
            self.client
                .open(now, self.from_server, rekey, &mut self.client_scratch)
        else {
            panic!("expected rekey response");
        };

        // Wait to deliver the valid handshake response until the sender has
        // attempted the second authorized SYN-ACK. The stock encoder ends
        // the route on this line.
        let second = server.transmit().await;
        assert!(matches!(second.packet().get(33), Some(0x12)));
        assert!(
            self.config
                .encode(
                    &mut self.server.peer,
                    second.packet(),
                    &mut self.server_scratch,
                )
                .is_ok_and(|packet| packet.is_none()),
            "rekey should drop only this segment"
        );
        drop(second);
        assert!(matches!(
            self.server
                .open(now, self.from_client, response, &mut self.server_scratch),
            Ingress::HandshakeComplete,
        ));
        let PollOutput::Send(confirmed, _) = self
            .server
            .peer
            .poll(
                self.server.map,
                now,
                &mut self.server_scratch,
                &mut self.server.rng,
            )
            .unwrap()
        else {
            panic!("expected WireGuard confirmation keepalive");
        };
        assert!(matches!(
            self.client
                .open(now, self.from_server, confirmed, &mut self.client_scratch),
            Ingress::Keepalive,
        ));
    }

    async fn forward(
        &mut self,
        mut client: TunnelPort<'_>,
        mut server: TunnelPort<'_>,
        saw_workspace_retry: &Cell<bool>,
    ) -> ! {
        self.client_syn(&client, &mut server).await;
        self.client_syn(&client, &mut server).await;
        MockDriver::get().advance(Duration::from_millis(100));
        self.cross_reject_boundary(&server).await;
        let mut ip = [0; tailtec_core::virtual_ip::MTU];
        loop {
            let (to_server, count) = {
                let (to_server, packet) = match select(client.transmit(), server.transmit()).await {
                    Either::First(packet) => (true, packet),
                    Either::Second(packet) => (false, packet),
                };
                let data = packet.packet();
                ip.get_mut(..data.len()).unwrap().copy_from_slice(data);
                (to_server, data.len())
            };
            let ip = ip.get(..count).unwrap();
            let now = self.now();
            if to_server {
                let Encapsulated::Transport(wire) =
                    self.client.encode(now, ip, &mut self.client_scratch)
                else {
                    continue;
                };
                let Ingress::Data(plain) =
                    self.server
                        .open(now, self.from_client, wire, &mut self.server_scratch)
                else {
                    continue;
                };
                self.config
                    .receive(&self.server.peer, &mut server, plain)
                    .unwrap();
            } else {
                if !saw_workspace_retry.get()
                    && ip
                        .get(20..)
                        .and_then(|tcp| TcpPacket::new_checked(tcp).ok())
                        .is_some_and(|tcp| !tcp.payload().is_empty())
                {
                    use tailtec_core::wireguard::Error::Protocol;
                    use wireguard_sans_io::Error::{EntropyFailure, KemWorkspaceUnavailable};

                    // Keep the same authenticated peer and policy through a map update.
                    let local = self.server.map.node().unwrap();
                    self.config
                        .live
                        .publish(MapUpdate::default(), &local.key, self.config.time)
                        .unwrap();
                    self.config.check(&self.server.peer).unwrap();

                    // The timer unit test injects the allocation failures.
                    // Exercise the caller's response with real TCP data queued.
                    for error in [KemWorkspaceUnavailable; 2] {
                        assert!(matches!(
                            tunnel::timer_output(Err(Protocol(error))),
                            Ok(PollOutput::Idle)
                        ));
                    }
                    assert!(matches!(
                        tunnel::timer_output(Err(Protocol(EntropyFailure))),
                        Err(Protocol(EntropyFailure))
                    ));
                    saw_workspace_retry.set(true);
                }
                let Some(Encapsulated::Transport(wire)) = self
                    .config
                    .encode(&mut self.server.peer, ip, &mut self.server_scratch)
                    .unwrap()
                else {
                    continue;
                };
                let Ingress::Data(plain) =
                    self.client
                        .open(now, self.from_server, wire, &mut self.client_scratch)
                else {
                    continue;
                };
                client.try_receive(self.client.peer.key(), plain).unwrap();
            }
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "The two TCP stacks, their maps and the route share one test lifetime."
)]
async fn scenario(mode: tunnel::Mode, capability_version: u32) {
    let anchor = Instant::now();
    let live = map::LiveMap::new();
    let client_map_node = || Node {
        capability_version,
        ..node(2, CLIENT)
    };
    let server_map_node = || Node {
        capability_version,
        ..node(1, SERVER)
    };
    let client_node = client_map_node();
    let server_node = server_map_node();
    let mut client_map = MapSnapshot::new();
    client_map
        .apply(policy(client_map_node(), server_map_node(), u16::MAX))
        .unwrap();
    let mut server_map = MapSnapshot::new();
    server_map
        .apply(policy(server_map_node(), client_map_node(), SERVER_PORT))
        .unwrap();
    let mut client_link = VirtualIp::new();
    let mut server_link = VirtualIp::new();
    let (client_device, client_port) = client_link.split(|_, _| true);
    let (server_device, server_port) = server_link.split(|_, _| true);
    let mut client_resources = StackResources::<3>::new();
    let mut server_resources = StackResources::<3>::new();
    let (client, mut client_runner) =
        embassy_net::new(client_device, config(CLIENT), &mut client_resources, 1);
    let (server, mut server_runner) =
        embassy_net::new(server_device, config(SERVER), &mut server_resources, 2);
    let splice = Box::leak(Box::new(embassy_net::tcp::TcpSplice::new()));
    let activity = socks5::Activity::new(CLIENT, splice);
    let config = tunnel::Config {
        outer: server,
        identity: &identity::DeviceIdentity,
        live: &live,
        time: (TIME, anchor),
        peer_ip: CLIENT,
        local_ip: SERVER,
        mode,
        service_port: SERVER_PORT,
        discovery: None,
        activity: Some(&activity),
        publication: &tunnel::Publication::new(),
        ready: &Signal::new(),
        finish: &Signal::new(),
    };
    let from_client = match mode {
        tunnel::Mode::Direct => Source::Direct {
            cookie_address: b"client",
            under_load: false,
        },
        tunnel::Mode::Derp => Source::Derp {
            sender: &client_node.key,
        },
    };
    let from_server = match mode {
        tunnel::Mode::Direct => Source::Direct {
            cookie_address: b"server",
            under_load: false,
        },
        tunnel::Mode::Derp => Source::Derp {
            sender: &server_node.key,
        },
    };
    let now = direct::clock(TIME, anchor);
    let mut link = Link {
        client: Crypto {
            peer: Peer::new(&client_map, [2; 32], SERVER, now).unwrap(),
            map: &client_map,
            rng: DeterministicRng::new(2),
        },
        server: Crypto {
            peer: Peer::new(&server_map, [1; 32], CLIENT, now).unwrap(),
            map: &server_map,
            rng: DeterministicRng::new(1),
        },
        from_client,
        from_server,
        config,
        client_scratch: [0; MAX_DATAGRAM_BYTES],
        server_scratch: [0; MAX_DATAGRAM_BYTES],
    };
    link.initial_handshake();
    MockDriver::get().advance(Duration::from_millis(179_950));
    live.publish(
        policy(server_map_node(), client_map_node(), SERVER_PORT),
        &server_node.key,
        (TIME, anchor),
    )
    .unwrap();
    let services = join(endpoint(server, true, 0), endpoint(server, true, 0));
    let clients = join(endpoint(client, false, 17), endpoint(client, false, 29));
    let saw_workspace_retry = Cell::new(false);
    let tunnel = link.forward(client_port, server_port, &saw_workspace_retry);
    let network = join3(client_runner.run(), server_runner.run(), tunnel);
    let result = with_timeout(
        Duration::from_secs(5),
        select(join(services, clients), network),
    )
    .await;
    assert!(matches!(result, Ok(Either::First(_))));
    assert!(saw_workspace_retry.get());
    verify_live_policy(config, &mut link.server.peer, &server_node.key);
    if matches!(mode, tunnel::Mode::Derp) {
        verify_standby_geometry(config, &link.server.peer).await;
    }
    drop(activity);
}

async fn verify_standby_geometry(config: tunnel::Config<'_>, peer: &Peer) {
    use crate::direct::standby::{BURST_BUFFER_BYTES, BURST_TX_SLOTS, Standby, StandbyMetadata};

    const FALLBACK_TX_BYTES: usize = 2 * MAX_DATAGRAM_BYTES;
    const MIN_FALLBACK_BYTES: usize = 2 * FALLBACK_TX_BYTES;
    const ROUTE_WINDOW_BYTES: usize = 6400;
    const BURST_TX_BYTES: usize = BURST_TX_SLOTS * MAX_DATAGRAM_BYTES;
    let mut route_buffer = vec![0; BURST_BUFFER_BYTES];
    let cases = [
        (MIN_FALLBACK_BYTES - 1, None),
        (
            MIN_FALLBACK_BYTES,
            Some((8, FALLBACK_TX_BYTES, 2, FALLBACK_TX_BYTES)),
        ),
        (
            ROUTE_WINDOW_BYTES,
            Some((
                8,
                ROUTE_WINDOW_BYTES - FALLBACK_TX_BYTES,
                2,
                FALLBACK_TX_BYTES,
            )),
        ),
        (
            BURST_BUFFER_BYTES,
            Some((8, 8 * MAX_DATAGRAM_BYTES, BURST_TX_SLOTS, BURST_TX_BYTES)),
        ),
    ];
    for (size, expected) in cases {
        let mut metadata = StandbyMetadata::<BURST_TX_SLOTS>::new();
        let buffer = route_buffer.get_mut(..size).unwrap();
        let actual = Standby::open(config.outer, metadata.buffers(), buffer, config, peer)
            .await
            .map(|standby| standby.socket_capacities());
        assert_eq!(actual, expected, "standby route buffer with {size} bytes");
    }
}

fn verify_live_policy(config: tunnel::Config<'_>, server: &mut Peer, local_key: &[u8; 32]) {
    const REPLY: [u8; 40] = [
        0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 100, 64, 0, 1, 100, 64, 0, 2, 4, 0x38, 0xC0, 1, 0,
        0, 1, 0, 0, 0, 0, 0, 0x50, 0x10, 0, 0, 0, 0, 0, 0,
    ];
    let mut wire = [0; MAX_DATAGRAM_BYTES];
    assert!(matches!(
        config.encode(server, &REPLY, &mut wire),
        Ok(Some(Encapsulated::Transport(_)))
    ));
    let revoked = MapUpdate {
        packet_filter: Some(Rules::new()),
        ..MapUpdate::default()
    };
    config
        .live
        .publish(revoked, local_key, config.time)
        .unwrap();
    assert_eq!(config.check(server), Err("TCP tunnel policy"));
    assert!(matches!(config.encode(server, &REPLY, &mut wire), Ok(None)));

    let mut removed = MapUpdate::default();
    removed.peers_removed.try_push(2).unwrap();
    config
        .live
        .publish(removed, local_key, config.time)
        .unwrap();
    assert!(matches!(
        config.encode(server, &REPLY, &mut wire),
        Err("TCP tunnel peer")
    ));

    MockDriver::get().advance(map::WATCHDOG);
    assert!(matches!(
        config.encode(server, &REPLY, &mut wire),
        Err("TCP tunnel map")
    ));
}

#[test]
fn two_real_tcp_lanes_recover_after_authenticated_wireguard_rekey() {
    for mode in [tunnel::Mode::Direct, tunnel::Mode::Derp] {
        for capability_version in [151, 152] {
            run(scenario(mode, capability_version));
        }
    }
}

#[test]
fn standby_drops_oversized_or_wrong_endpoint_and_replies_once_to_discovery() {
    for (buffer_size, accepted) in [(6400, 2), (crate::direct::standby::BURST_BUFFER_BYTES, 6)] {
        run(standby_receives_once_and_replies_after_releasing_rx(
            buffer_size,
            accepted,
        ));
    }
}

#[derive(Default)]
struct TestDatagrams {
    inbound: RefCell<VecDeque<Vec<u8>>>,
    outbound: RefCell<VecDeque<Vec<u8>>>,
}

struct TestRx(Vec<u8>);
struct TestTx<'a>(&'a RefCell<VecDeque<Vec<u8>>>);

impl RxToken for TestRx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, fill: F) -> R {
        fill(&mut self.0)
    }
}

impl TxToken for TestTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, fill: F) -> R {
        let mut packet = vec![0; len];
        let result = fill(&mut packet);
        self.0.borrow_mut().push_back(packet);
        result
    }
}

impl Driver for &TestDatagrams {
    type RxToken<'a>
        = TestRx
    where
        Self: 'a;
    type TxToken<'a>
        = TestTx<'a>
    where
        Self: 'a;

    fn receive(&mut self, _: &mut Context<'_>) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.inbound.borrow_mut().pop_front()?;
        Some((TestRx(packet), TestTx(&self.outbound)))
    }

    fn transmit(&mut self, _: &mut Context<'_>) -> Option<Self::TxToken<'_>> {
        Some(TestTx(&self.outbound))
    }

    fn link_state(&mut self, _: &mut Context<'_>) -> LinkState {
        LinkState::Up
    }

    fn hardware_address(&self) -> HardwareAddress {
        HardwareAddress::Ip
    }

    fn capabilities(&self) -> Capabilities {
        let mut capabilities = Capabilities::default();
        capabilities.max_transmission_unit = 1500;
        capabilities
    }
}

fn udp_packet(source: SocketAddrV4, target: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let checksum = ChecksumCapabilities::default();
    let ip = Ipv4Repr {
        src_addr: *source.ip(),
        dst_addr: *target.ip(),
        next_header: IpProtocol::Udp,
        payload_len: 8_usize.saturating_add(payload.len()),
        hop_limit: 64,
    };
    let udp = UdpRepr {
        src_port: source.port(),
        dst_port: target.port(),
    };
    let mut packet = vec![0; ip.buffer_len().saturating_add(ip.payload_len)];
    let mut packet_view = Ipv4Packet::new_unchecked(packet.as_mut_slice());
    ip.emit(&mut packet_view, &checksum);
    udp.emit(
        &mut UdpPacket::new_unchecked(packet_view.payload_mut()),
        &ip.src_addr.into(),
        &ip.dst_addr.into(),
        payload.len(),
        |body| body.copy_from_slice(payload),
        &checksum,
    );
    packet
}

#[allow(
    clippy::too_many_lines,
    reason = "The fixture checks queue capacity, packet validation and discovery replies on one socket."
)]
async fn standby_receives_once_and_replies_after_releasing_rx(buffer_size: usize, accepted: usize) {
    use crate::direct::standby::{BURST_TX_SLOTS, Standby, StandbyMetadata};

    let wire = TestDatagrams::default();
    let mut resources = StackResources::<3>::new();
    let (outer, mut runner) = embassy_net::new(&wire, config(SERVER), &mut resources, 1);
    let live = map::LiveMap::new();
    let time = (TIME, Instant::now());
    let settings = tunnel::Config {
        outer,
        identity: &identity::DeviceIdentity,
        live: &live,
        time,
        peer_ip: CLIENT,
        local_ip: SERVER,
        mode: tunnel::Mode::Derp,
        service_port: SERVER_PORT,
        discovery: None,
        activity: None,
        publication: &tunnel::Publication::new(),
        ready: &Signal::new(),
        finish: &Signal::new(),
    };
    let client_discovery = Discovery::new([3; 32]).unwrap();
    let server_discovery = Discovery::new([4; 32]).unwrap();
    let from_client = client_discovery
        .channel(*server_discovery.public_key())
        .unwrap();
    let from_server = server_discovery
        .channel(*client_discovery.public_key())
        .unwrap();
    let source = SocketAddrV4::new(CLIENT, 41641);
    let wrong_source = SocketAddrV4::new(CLIENT, 41642);
    let remote_key = publish_standby_peer(&live, source, *client_discovery.public_key(), time);
    let mut server_map = MapSnapshot::new();
    server_map
        .apply(policy(node(1, SERVER), node(2, CLIENT), SERVER_PORT))
        .unwrap();
    let mut peer = Peer::new(&server_map, [1; 32], CLIENT, direct::clock(time.0, time.1)).unwrap();
    let mut link = VirtualIp::new();
    let (_, mut packets) = link.split(|_, _| true);
    let mut route = vec![0; buffer_size];
    let mut metadata = StandbyMetadata::<BURST_TX_SLOTS>::new();
    let mut standby = Standby::open(outer, metadata.buffers(), &mut route, settings, &peer)
        .await
        .unwrap();
    let target = standby.local;
    let mut runner = pin!(runner.run());
    let mut context = Context::from_waker(Waker::noop());
    assert!(pin!(standby.wait_receive()).poll(&mut context).is_pending());

    let transaction = [7; 12];
    let ping = from_client.ping([8; 24], transaction, &remote_key).unwrap();
    let mut oversized = vec![0; MAX_DATAGRAM_BYTES.saturating_add(1)];
    oversized
        .get_mut(..ping.len())
        .unwrap()
        .copy_from_slice(&ping);
    let mut scratch = [0; MAX_DATAGRAM_BYTES];

    // One station poll can deliver six full-size datagrams before this
    // consumer runs. Exercise the real socket instead of its reported limits.
    let payload = [0; MAX_DATAGRAM_BYTES];
    for _ in 0..6 {
        wire.inbound
            .borrow_mut()
            .push_back(udp_packet(source, target, &payload));
    }
    assert!(runner.as_mut().poll(&mut context).is_pending());
    for _ in 0..accepted {
        assert!(pin!(standby.wait_receive()).poll(&mut context).is_ready());
        standby
            .receive(
                settings,
                &mut peer,
                &from_server,
                &mut packets,
                &mut scratch,
            )
            .await
            .unwrap();
    }
    assert!(pin!(standby.wait_receive()).poll(&mut context).is_pending());

    for (endpoint, payload, expect_reply) in [
        (source, oversized.as_slice(), false),
        (wrong_source, ping.as_slice(), false),
        (source, ping.as_slice(), true),
    ] {
        wire.inbound
            .borrow_mut()
            .push_back(udp_packet(endpoint, target, payload));
        assert!(runner.as_mut().poll(&mut context).is_pending());
        // A readiness poll doesn't consume anything. This one is deliberately discarded.
        assert!(pin!(standby.wait_receive()).poll(&mut context).is_ready());
        assert!(pin!(standby.wait_receive()).poll(&mut context).is_ready());
        scratch.fill(0xA5);
        standby
            .receive(
                settings,
                &mut peer,
                &from_server,
                &mut packets,
                &mut scratch,
            )
            .await
            .unwrap();
        assert!(pin!(standby.wait_receive()).poll(&mut context).is_pending());
        assert!(runner.as_mut().poll(&mut context).is_pending());
        let reply = wire.outbound.borrow_mut().pop_front();
        assert!(wire.outbound.borrow().is_empty());
        if expect_reply {
            assert_discovery_pong(
                &reply.unwrap(),
                source.port(),
                &from_client,
                transaction,
                &mut scratch,
            );
        } else {
            assert!(reply.is_none());
            assert!(scratch.iter().all(|&byte| byte == 0xA5));
        }
    }
}

fn publish_standby_peer(
    live: &map::LiveMap,
    source: SocketAddrV4,
    discovery_key: [u8; 32],
    time: (u64, Instant),
) -> [u8; 32] {
    let mut remote = node(2, CLIENT);
    remote.disco_key = Some(discovery_key);
    remote.endpoints.try_push(source.into()).unwrap();
    let remote_key = remote.key;
    let local = node(1, SERVER);
    let local_key = local.key;
    live.publish(policy(local, remote, SERVER_PORT), &local_key, time)
        .unwrap();
    remote_key
}

fn assert_discovery_pong(
    reply: &[u8],
    port: u16,
    channel: &Channel,
    transaction: [u8; 12],
    scratch: &mut [u8],
) {
    let ip = Ipv4Packet::new_checked(reply).unwrap();
    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(udp.dst_port(), port);
    assert!(matches!(
        channel.open(udp.payload(), scratch),
        Ok(Message::Pong { transaction: actual, .. }) if actual == transaction
    ));
}
