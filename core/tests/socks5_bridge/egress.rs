use smoltcp::{
    iface::{
        Config, Interface, PollResult, SocketHandle, SocketSet, SocketStorage, TcpSplice,
        TcpSpliceStatus,
    },
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{Socket, SocketBuffer, State},
    time::{Duration, Instant},
    wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Packet, TcpPacket},
};
use std::collections::VecDeque;

const PROXY: IpAddress = IpAddress::v4(192, 168, 1, 1);
const PEER: IpAddress = IpAddress::v4(192, 168, 1, 2);
const SPLICE_PORT: u16 = 443;
const ORDINARY_PORT: u16 = 8443;

#[derive(Default)]
struct Link {
    inbound: VecDeque<Vec<u8>>,
    outbound: VecDeque<Vec<u8>>,
    capacity: usize,
}

struct Receive(Vec<u8>);
struct Transmit<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for Receive {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(&self.0)
    }
}

impl TxToken for Transmit<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, write: F) -> R {
        let mut packet = vec![0; len];
        let result = write(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for Link {
    type RxToken<'a> = Receive;
    type TxToken<'a> = Transmit<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Receive, Transmit<'_>)> {
        let token = (self.outbound.len() < self.capacity)
            .then(|| self.inbound.pop_front())
            .flatten()?;
        Some((Receive(token), Transmit(&mut self.outbound)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Transmit<'_>> {
        (self.outbound.len() < self.capacity).then_some(Transmit(&mut self.outbound))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

struct Endpoint<'a> {
    iface: Interface,
    device: Link,
    sockets: SocketSet<'a>,
}

impl<'a> Endpoint<'a> {
    fn new(address: IpAddress, storage: &'a mut [SocketStorage<'a>]) -> Self {
        let mut device = Link {
            capacity: 16,
            ..Link::default()
        };
        let mut iface =
            Interface::new(Config::new(HardwareAddress::Ip), &mut device, Instant::ZERO);
        iface.update_ip_addrs(|addresses| addresses.push(IpCidr::new(address, 24)).unwrap());
        Self {
            iface,
            device,
            sockets: SocketSet::new(storage),
        }
    }

    fn poll(&mut self, now: Instant) {
        self.iface.poll(now, &mut self.device, &mut self.sockets);
    }

    fn egress(&mut self, now: Instant) -> PollResult {
        self.iface
            .poll_egress(now, &mut self.device, &mut self.sockets)
    }

    fn socket(&mut self, handle: SocketHandle) -> &mut Socket<'a> {
        self.sockets.get_mut::<Socket>(handle)
    }

    fn take_tcp(&mut self) -> (u16, Vec<u8>) {
        let packet = self.device.outbound.pop_front().unwrap();
        let ip = Ipv4Packet::new_checked(&packet).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        (tcp.dst_port(), tcp.payload().to_vec())
    }
}

fn socket() -> Socket<'static> {
    let rx = Box::leak(Box::new([0; 2048]));
    let tx = Box::leak(Box::new([0; 2048]));
    Socket::new(
        SocketBuffer::new(&mut rx[..]),
        SocketBuffer::new(&mut tx[..]),
    )
}

fn connected_leg(
    proxy: &mut Endpoint<'_>,
    origin: &mut Endpoint<'_>,
    local_port: u16,
) -> (SocketHandle, SocketHandle) {
    let client = proxy.sockets.add(socket());
    let server = origin.sockets.add(socket());
    origin.socket(server).listen(SPLICE_PORT).unwrap();
    origin.socket(server).set_nagle_enabled(false);
    proxy
        .sockets
        .get_mut::<Socket>(client)
        .connect(proxy.iface.context(), (PEER, SPLICE_PORT), local_port)
        .unwrap();
    for tick in 0..5 {
        let now = Instant::from_millis(tick);
        proxy.poll(now);
        origin.device.inbound.append(&mut proxy.device.outbound);
        origin.poll(now);
        proxy.device.inbound.append(&mut origin.device.outbound);
    }
    assert_eq!(proxy.socket(client).state(), State::Established);
    assert_eq!(origin.socket(server).state(), State::Established);
    (client, server)
}

fn queue_spliced(
    origin: &mut Endpoint<'_>,
    proxy: &mut Endpoint<'_>,
    server: SocketHandle,
    data: &[u8],
    now: Instant,
) {
    assert_eq!(origin.socket(server).send_slice(data).unwrap(), data.len());
    origin.poll(now);
    assert_eq!(origin.device.outbound.len(), 1);
    proxy.device.inbound.append(&mut origin.device.outbound);
    proxy
        .iface
        .poll_ingress_single(now, &mut proxy.device, &mut proxy.sockets);
    assert!(proxy.device.outbound.is_empty());
}

#[test]
fn splice_and_normal_socket_both_progress_when_only_one_tx_slot_is_available() {
    let mut left_storage = [SocketStorage::EMPTY; 2];
    let mut right_storage = [SocketStorage::EMPTY; 1];
    let mut left_peer_storage = [SocketStorage::EMPTY; 1];
    let mut right_peer_storage = [SocketStorage::EMPTY; 1];
    let mut left = Endpoint::new(PROXY, &mut left_storage);
    let mut right = Endpoint::new(PROXY, &mut right_storage);
    let mut left_peer = Endpoint::new(PEER, &mut left_peer_storage);
    let mut right_peer = Endpoint::new(PEER, &mut right_peer_storage);
    let (left_handle, left_server) = connected_leg(&mut left, &mut left_peer, 49152);
    let (right_handle, server) = connected_leg(&mut right, &mut right_peer, 49153);

    let splice = Box::leak(Box::new(TcpSplice::new()));
    splice
        .attach(
            &mut left.iface,
            &mut left.sockets,
            left_handle,
            &mut right.iface,
            &mut right.sockets,
            right_handle,
        )
        .unwrap();
    let now = Instant::from_millis(10);
    queue_spliced(&mut right_peer, &mut right, server, b"first", now);

    let ordinary = left.sockets.add(socket());
    left.sockets
        .get_mut::<Socket>(ordinary)
        .connect(left.iface.context(), (PEER, ORDINARY_PORT), 49154)
        .unwrap();

    left.device.capacity = 0;
    assert_eq!(left.egress(now), PollResult::None);
    left.device.capacity = 1;
    assert_eq!(left.egress(now), PollResult::SocketStateChanged);
    assert_eq!(left.take_tcp(), (SPLICE_PORT, b"first".to_vec()));

    queue_spliced(&mut right_peer, &mut right, server, b"second", now);
    assert_eq!(left.egress(now), PollResult::SocketStateChanged);
    assert_eq!(left.take_tcp(), (ORDINARY_PORT, Vec::new()));

    assert_eq!(left.egress(now), PollResult::SocketStateChanged);
    assert_eq!(left.take_tcp(), (SPLICE_PORT, b"second".to_vec()));
    assert_eq!(left.egress(now), PollResult::None);

    // Idle peers may periodically send an ACK-only keepalive. It crosses
    // the splice, but must not prolong the application's inactivity limit.
    left_peer
        .socket(left_server)
        .set_keep_alive(Some(Duration::from_secs(30)));
    let probe_at = Instant::from_millis(90_000);
    left_peer.poll(probe_at);
    assert_eq!(left_peer.device.outbound.len(), 1);
    left.device.inbound.append(&mut left_peer.device.outbound);
    left.iface
        .poll_ingress_single(probe_at, &mut left.device, &mut left.sockets);
    assert_eq!(right.egress(probe_at), PollResult::SocketStateChanged);
    assert_eq!(right.take_tcp().1, Vec::<u8>::new());
    assert_eq!(splice.status(), TcpSpliceStatus::Active);
    left.iface.poll_maintenance(Instant::from_millis(120_011));
    assert_eq!(splice.status(), TcpSpliceStatus::TimedOut);
}
