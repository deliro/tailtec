use core::ops::Range;

use super::{
    CLIENT, Config, Context, Duration, Either, Instant, Ipv4Cidr, LiveMap, OUTER, OVERLAY,
    PROXY_PORT, Poll, Reply, Stack, StackResources, StaticConfigV4, TARGET, TARGET_PORT, TIME,
    TcpSocket, VirtualIp, bridge, close_client, config, exchange, join, join4, parallel_target,
    publish_policy, read_exact, run, select, serve_borrowed, socks5, with_timeout, write_all,
};
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net_driver::{Capabilities, Driver, HardwareAddress, LinkState, RxToken, TxToken};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, channel::Channel};

type Wire = Channel<NoopRawMutex, Vec<u8>, 16>;

struct Ethernet<'a> {
    id: u8,
    rx: &'a Wire,
    tx: &'a Wire,
}

struct Receive(Vec<u8>);

impl RxToken for Receive {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, read: F) -> R {
        read(&mut self.0)
    }
}

struct Transmit<'a>(&'a Wire);

impl TxToken for Transmit<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, write: F) -> R {
        let mut frame = vec![0; len];
        let result = write(&mut frame);
        self.0.try_send(frame).unwrap();
        result
    }
}

impl Driver for Ethernet<'_> {
    type RxToken<'a>
        = Receive
    where
        Self: 'a;
    type TxToken<'a>
        = Transmit<'a>
    where
        Self: 'a;

    fn receive(&mut self, cx: &mut Context<'_>) -> Option<(Receive, Transmit<'_>)> {
        let transmit = transmit(self.tx, cx)?;
        let Poll::Ready(frame) = self.rx.poll_receive(cx) else {
            return None;
        };
        Some((Receive(frame), transmit))
    }

    fn transmit(&mut self, cx: &mut Context<'_>) -> Option<Transmit<'_>> {
        transmit(self.tx, cx)
    }

    fn link_state(&mut self, _: &mut Context<'_>) -> LinkState {
        LinkState::Up
    }

    fn capabilities(&self) -> Capabilities {
        let mut caps = Capabilities::default();
        caps.max_transmission_unit = 1514;
        caps
    }

    fn hardware_address(&self) -> HardwareAddress {
        HardwareAddress::Ethernet([2, 0, 0, 0, 0, self.id])
    }
}

fn transmit<'a>(wire: &'a Wire, cx: &mut Context<'_>) -> Option<Transmit<'a>> {
    wire.poll_ready_to_send(cx)
        .is_ready()
        .then_some(Transmit(wire))
}

async fn answer_dns(receiver: Stack<'_>, addresses: &[[u8; 4]]) {
    let mut rx_meta = [PacketMetadata::EMPTY];
    let mut tx_meta = [PacketMetadata::EMPTY];
    let mut rx = [0; 128];
    let mut tx = [0; 128];
    let mut dns = UdpSocket::new(receiver, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
    dns.bind(53).unwrap();
    let mut query = [0; 128];
    let (size, from) = dns.recv_from(&mut query).await.unwrap();
    assert_eq!(&query[12..size], b"\x06origin\x04test\0\0\x01\0\x01");
    let mut reply = query[..size].to_vec();
    reply[2..4].copy_from_slice(&[0x81, 0x80]);
    reply[6..8].copy_from_slice(&u16::try_from(addresses.len()).unwrap().to_be_bytes());
    for ip in addresses {
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        reply.extend_from_slice(ip);
    }
    dns.send_to(&reply, from).await.unwrap();
    dns.flush().await;
}

async fn connect_client(sender: Stack<'_>, expected: Reply, elapsed_range: Range<Duration>) {
    let mut rx = [0; 32];
    let mut tx = [0; 32];
    let mut socket = TcpSocket::new(sender, &mut rx, &mut tx);
    socket.connect((OVERLAY, PROXY_PORT)).await.unwrap();
    let start = Instant::now();
    let mut request = b"\x05\x01\x00\x05\x01\x00\x03\x0borigin.test".to_vec();
    request.extend_from_slice(&TARGET_PORT.to_be_bytes());
    write_all(&mut socket, &request).await;
    let mut reply = [0; 12];
    read_exact(&mut socket, &mut reply).await;
    let elapsed = start.elapsed();
    assert_eq!(&reply[..3], &[5, 0, 5]);
    assert_eq!(
        reply[3],
        expected as u8,
        "SOCKS CONNECT reply after {} ms",
        elapsed.as_millis()
    );
    // Allow the interface's one-second neighbor retry after a silent address.
    assert!(
        elapsed_range.contains(&elapsed),
        "SOCKS CONNECT reply after {} ms",
        elapsed.as_millis()
    );
    if expected == Reply::Success {
        assert_eq!(&reply[4..10], &[0, 1, 10, 0, 0, 2]);
        exchange(&mut socket, 1).await;
    } else {
        assert_eq!(&reply[2..], &expected.encode(None));
    }
    close_client(&mut socket).await;
}

pub fn verify() {
    const SILENT: [u8; 4] = [10, 0, 0, 4];
    const DENIED: [[u8; 4]; 3] = [[127, 0, 0, 1], [224, 0, 0, 1], OUTER.octets()];
    verify_case(
        &[SILENT, TARGET.octets()],
        Reply::Success,
        Duration::from_secs(4)..Duration::from_secs(6),
    );
    verify_case(
        &[SILENT, [10, 0, 0, 5], [10, 0, 0, 6], TARGET.octets()],
        Reply::Success,
        Duration::from_secs(9)..Duration::from_secs(12),
    );
    let [loopback, multicast, local] = DENIED;
    verify_case(
        &[SILENT, loopback, multicast, local],
        Reply::HostUnreachable,
        Duration::from_secs(12)..Duration::from_secs(13),
    );
    verify_case(
        &DENIED,
        Reply::ConnectionNotAllowed,
        Duration::from_secs(0)..Duration::from_millis(100),
    );
}

fn verify_case(addresses: &[[u8; 4]], expected: Reply, elapsed_range: Range<Duration>) {
    run(async {
        let live = LiveMap::new();
        let anchor = Instant::now();
        publish_policy(&live, anchor);
        let mut client_link = VirtualIp::new();
        let mut overlay_link = VirtualIp::new();
        let (client_device, client_port) = client_link.split(|_, _| true);
        let (overlay_device, overlay_port) = overlay_link.split(|_, _| true);
        let outgoing = Wire::new();
        let incoming = Wire::new();
        let outer_device = Ethernet {
            id: 2,
            rx: &incoming,
            tx: &outgoing,
        };
        let target_device = Ethernet {
            id: 3,
            rx: &outgoing,
            tx: &incoming,
        };
        let mut client_resources = StackResources::<2>::new();
        let mut overlay_resources = StackResources::<2>::new();
        let mut outer_resources = StackResources::<2>::new();
        let mut target_resources = StackResources::<3>::new();
        let (sender, mut client_runner) = embassy_net::new(
            client_device,
            config(CLIENT, 24, None),
            &mut client_resources,
            1,
        );
        let (overlay, mut overlay_runner) = embassy_net::new(
            overlay_device,
            config(OVERLAY, 24, None),
            &mut overlay_resources,
            2,
        );
        let outer_config = Config::ipv4_static(StaticConfigV4 {
            address: Ipv4Cidr::new(OUTER, 24),
            gateway: None,
            dns_servers: heapless::Vec::from_slice(&[TARGET]).unwrap(),
        });
        let (outer, mut outer_runner) =
            embassy_net::new(outer_device, outer_config, &mut outer_resources, 3);
        let (receiver, mut target_runner) = embassy_net::new(
            target_device,
            config(TARGET, 24, None),
            &mut target_resources,
            4,
        );
        let config = socks5::Config {
            outer,
            overlay,
            live: &live,
            time: (TIME, anchor),
            local_ip: OVERLAY,
            peer_ip: CLIENT,
            port: PROXY_PORT,
            activity: None,
        };
        let network = join(
            join4(
                client_runner.run(),
                overlay_runner.run(),
                outer_runner.run(),
                target_runner.run(),
            ),
            bridge(client_port, overlay_port, None, async |_, _| false),
        );
        let origin = async {
            if expected == Reply::Success {
                parallel_target(receiver, 1).await;
            }
        };
        let scenario = join4(
            serve_borrowed(config),
            connect_client(sender, expected, elapsed_range),
            answer_dns(receiver, addresses),
            origin,
        );
        let Either::First(result) =
            select(with_timeout(Duration::from_secs(20), scenario), network).await;
        match result.unwrap().0 {
            Ok(socks5::Outcome::Relayed(_)) => assert_eq!(expected, Reply::Success),
            Ok(socks5::Outcome::Rejected(rejection)) => {
                assert_eq!(rejection, socks5::Rejection::Reply(expected));
            }
            Err(error) => {
                // A reset can still time out after the client reads the SOCKS reply.
                assert_eq!(expected, Reply::HostUnreachable);
                assert_eq!(error, "SOCKS close timeout");
            }
        }
    });
}
