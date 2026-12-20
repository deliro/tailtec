use smoltcp::{
    iface::{
        Config, Interface, PollResult, SocketHandle, SocketSet, SocketStorage, TcpSplice,
        TcpSpliceError, TcpSpliceStatus,
    },
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{Socket, SocketBuffer, State},
    time::{Duration, Instant},
    wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Packet, TcpPacket},
};
use static_cell::ConstStaticCell;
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

type SocketBuffers = [[u8; 2048]; 2];

fn socket([rx, tx]: &mut SocketBuffers) -> Socket<'_> {
    Socket::new(
        SocketBuffer::new(&mut rx[..]),
        SocketBuffer::new(&mut tx[..]),
    )
}

fn connected_leg<'proxy, 'origin>(
    proxy: &mut Endpoint<'proxy>,
    origin: &mut Endpoint<'origin>,
    local_port: u16,
    proxy_buffers: &'proxy mut SocketBuffers,
    origin_buffers: &'origin mut SocketBuffers,
) -> (SocketHandle, SocketHandle) {
    let client = proxy.sockets.add(socket(proxy_buffers));
    let server = origin.sockets.add(socket(origin_buffers));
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
    static SPLICE: ConstStaticCell<TcpSplice> = ConstStaticCell::new(TcpSplice::new());
    let mut left_storage = [SocketStorage::EMPTY; 2];
    let mut right_storage = [SocketStorage::EMPTY; 1];
    let mut left_peer_storage = [SocketStorage::EMPTY; 1];
    let mut right_peer_storage = [SocketStorage::EMPTY; 1];
    let mut ordinary_buffers = [[0; 2048]; 2];
    let mut left_buffers = [[0; 2048]; 2];
    let mut right_buffers = [[0; 2048]; 2];
    let mut sender_buffers = [[0; 2048]; 2];
    let mut receiver_buffers = [[0; 2048]; 2];
    let mut left = Endpoint::new(PROXY, &mut left_storage);
    let mut right = Endpoint::new(PROXY, &mut right_storage);
    let mut left_peer = Endpoint::new(PEER, &mut left_peer_storage);
    let mut right_peer = Endpoint::new(PEER, &mut right_peer_storage);
    let (left_handle, left_server) = connected_leg(
        &mut left,
        &mut left_peer,
        49152,
        &mut left_buffers,
        &mut sender_buffers,
    );
    let (right_handle, server) = connected_leg(
        &mut right,
        &mut right_peer,
        49153,
        &mut right_buffers,
        &mut receiver_buffers,
    );

    let splice = SPLICE.take();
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

    let ordinary = left.sockets.add(socket(&mut ordinary_buffers));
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
    left.iface.detach_tcp_splice(left_handle);
    right.iface.detach_tcp_splice(right_handle);
}

fn exchange(first: &mut Endpoint<'_>, second: &mut Endpoint<'_>, millis: i64) {
    let now = Instant::from_millis(millis);
    first.poll(now);
    second.device.inbound.append(&mut first.device.outbound);
    second.poll(now);
    first.device.inbound.append(&mut second.device.outbound);
}

#[test]
fn splice_waits_for_window_reopen_before_forwarding_final_byte_and_receipt() {
    static SPLICE: ConstStaticCell<TcpSplice> = ConstStaticCell::new(TcpSplice::new());
    let mut left_storage = [SocketStorage::EMPTY; 1];
    let mut right_storage = [SocketStorage::EMPTY; 1];
    let mut sender_storage = [SocketStorage::EMPTY; 1];
    let mut receiver_storage = [SocketStorage::EMPTY; 1];
    let mut left_buffers = [[0; 2048]; 2];
    let mut right_buffers = [[0; 2048]; 2];
    let mut sender_buffers = [[0; 2048]; 2];
    let mut receiver_buffers = [[0; 2048]; 2];
    let mut left = Endpoint::new(PROXY, &mut left_storage);
    let mut right = Endpoint::new(PROXY, &mut right_storage);
    let mut sender = Endpoint::new(PEER, &mut sender_storage);
    let mut receiver = Endpoint::new(PEER, &mut receiver_storage);
    let (left_handle, sender_handle) = connected_leg(
        &mut left,
        &mut sender,
        49152,
        &mut left_buffers,
        &mut sender_buffers,
    );
    let (right_handle, receiver_handle) = connected_leg(
        &mut right,
        &mut receiver,
        49153,
        &mut right_buffers,
        &mut receiver_buffers,
    );

    let prefix = [0x5a; 2048];
    assert_eq!(
        sender.socket(sender_handle).send_slice(&prefix),
        Ok(prefix.len())
    );
    for millis in (10..100).step_by(5) {
        exchange(&mut sender, &mut left, millis);
    }
    assert_eq!(left.socket(left_handle).recv_queue(), prefix.len());
    assert_eq!(sender.socket(sender_handle).send_queue(), 0);

    let mut body = [0; 2048];
    assert_eq!(
        left.socket(left_handle).recv_slice(&mut body),
        Ok(body.len())
    );
    assert_eq!(body, prefix);
    assert_eq!(right.socket(right_handle).send_slice(&body), Ok(body.len()));
    for millis in (100..190).step_by(5) {
        exchange(&mut right, &mut receiver, millis);
    }
    assert_eq!(right.socket(right_handle).send_queue(), 0);
    assert_eq!(
        receiver.socket(receiver_handle).recv_slice(&mut body),
        Ok(body.len())
    );
    assert_eq!(body, prefix);
    exchange(&mut right, &mut receiver, 190);
    exchange(&mut right, &mut receiver, 191);

    let splice = SPLICE.take();
    assert_eq!(
        splice.attach(
            &mut left.iface,
            &mut left.sockets,
            left_handle,
            &mut right.iface,
            &mut right.sockets,
            right_handle,
        ),
        Err(TcpSpliceError::NotQuiescent)
    );
    exchange(&mut left, &mut sender, 192);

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

    verify_spliced_tail_and_receipt(
        &mut left,
        &mut right,
        &mut sender,
        &mut receiver,
        sender_handle,
        receiver_handle,
    );
    left.iface.detach_tcp_splice(left_handle);
    right.iface.detach_tcp_splice(right_handle);
}

fn verify_spliced_tail_and_receipt(
    left: &mut Endpoint<'_>,
    right: &mut Endpoint<'_>,
    sender: &mut Endpoint<'_>,
    receiver: &mut Endpoint<'_>,
    sender_handle: SocketHandle,
    receiver_handle: SocketHandle,
) {
    assert_eq!(sender.socket(sender_handle).send_slice(b"!"), Ok(1));
    sender.socket(sender_handle).close();
    for millis in 200..220 {
        exchange(sender, left, millis);
        exchange(right, receiver, millis);
    }
    let mut tail = [0];
    assert_eq!(
        receiver.socket(receiver_handle).recv_slice(&mut tail),
        Ok(1)
    );
    assert_eq!(&tail, b"!");
    assert_eq!(receiver.socket(receiver_handle).state(), State::CloseWait);

    let receipt = b"received";
    assert_eq!(
        receiver.socket(receiver_handle).send_slice(receipt),
        Ok(receipt.len())
    );
    receiver.socket(receiver_handle).close();
    for millis in 220..250 {
        exchange(receiver, right, millis);
        exchange(left, sender, millis);
    }
    let mut reply = [0; 8];
    assert_eq!(
        sender.socket(sender_handle).recv_slice(&mut reply),
        Ok(receipt.len())
    );
    assert_eq!(&reply, receipt);
    assert_eq!(sender.socket(sender_handle).state(), State::TimeWait);
}

#[test]
fn retransmitted_syn_keeps_its_socket_when_an_earlier_listener_opens() {
    let mut client_storage = [SocketStorage::EMPTY; 1];
    let mut server_storage = [SocketStorage::EMPTY; 2];
    let mut client_buffers = [[0; 2048]; 2];
    let mut first_buffers = [[0; 2048]; 2];
    let mut second_buffers = [[0; 2048]; 2];
    let mut client = Endpoint::new(PEER, &mut client_storage);
    let mut server = Endpoint::new(PROXY, &mut server_storage);

    let client_handle = client.sockets.add(socket(&mut client_buffers));
    let first = server.sockets.add(socket(&mut first_buffers));
    let second = server.sockets.add(socket(&mut second_buffers));
    server.socket(second).listen(SPLICE_PORT).unwrap();
    client
        .sockets
        .get_mut::<Socket>(client_handle)
        .connect(client.iface.context(), (PROXY, SPLICE_PORT), 49152)
        .unwrap();

    exchange(&mut client, &mut server, 0);
    let delayed_syn_ack = client.device.inbound.pop_front().unwrap();
    assert_eq!(server.socket(second).state(), State::SynReceived);

    // Reopen the earlier lane while SYN-ACK is delayed and let the client retry.
    server.socket(first).listen(SPLICE_PORT).unwrap();
    client.poll(Instant::from_millis(1000));
    assert_eq!(client.device.outbound.len(), 1);
    server.device.inbound.append(&mut client.device.outbound);
    server.poll(Instant::from_millis(1000));
    assert_eq!(server.socket(second).state(), State::SynReceived);

    // The client may receive the original SYN-ACK before the response to its retry.
    client.device.inbound.push_back(delayed_syn_ack);
    exchange(&mut client, &mut server, 1001);
    for packet in &client.device.inbound {
        let ip = Ipv4Packet::new_checked(packet).unwrap();
        assert!(
            !TcpPacket::new_checked(ip.payload()).unwrap().rst(),
            "the original SYN-ACK must not cause a reset"
        );
    }
    assert_eq!(client.socket(client_handle).state(), State::Established);
    assert_eq!(server.socket(second).state(), State::Established);

    let greeting = [5, 1, 0];
    assert_eq!(
        client.socket(client_handle).send_slice(&greeting),
        Ok(greeting.len())
    );
    exchange(&mut client, &mut server, 1002);
    let mut received = [0; 3];
    assert_eq!(
        server.socket(second).recv_slice(&mut received),
        Ok(greeting.len())
    );
    assert_eq!(received, greeting);
    let selection = [5, 0];
    assert_eq!(
        server.socket(second).send_slice(&selection),
        Ok(selection.len())
    );
    exchange(&mut server, &mut client, 1003);
    let mut method = [0; 2];
    assert_eq!(
        client.socket(client_handle).recv_slice(&mut method),
        Ok(selection.len())
    );
    assert_eq!(method, selection);
    assert_eq!(server.socket(first).state(), State::Listen);
}

#[test]
fn same_tuple_returns_to_listener_after_time_wait_expires() {
    let mut client_storage = [SocketStorage::EMPTY; 1];
    let mut server_storage = [SocketStorage::EMPTY; 2];
    let mut client_buffers = [[0; 2048]; 2];
    let mut first_buffers = [[0; 2048]; 2];
    let mut second_buffers = [[0; 2048]; 2];
    let mut client = Endpoint::new(PROXY, &mut client_storage);
    let mut server = Endpoint::new(PEER, &mut server_storage);

    let first = server.sockets.add(socket(&mut first_buffers));
    let local_port = 49152;
    let (client_handle, second) = connected_leg(
        &mut client,
        &mut server,
        local_port,
        &mut client_buffers,
        &mut second_buffers,
    );
    server.socket(second).close();
    exchange(&mut server, &mut client, 10);
    assert_eq!(client.socket(client_handle).state(), State::CloseWait);
    client.socket(client_handle).close();
    exchange(&mut client, &mut server, 11);
    exchange(&mut client, &mut server, 12);
    assert_eq!(server.socket(second).state(), State::TimeWait);
    assert_eq!(client.socket(client_handle).state(), State::Closed);

    server.socket(first).listen(SPLICE_PORT).unwrap();
    client
        .sockets
        .get_mut::<Socket>(client_handle)
        .connect(client.iface.context(), (PEER, SPLICE_PORT), local_port)
        .unwrap();
    exchange(&mut client, &mut server, 13);
    assert_eq!(server.socket(first).state(), State::Listen);
    assert_eq!(server.socket(second).state(), State::TimeWait);
    assert_eq!(client.socket(client_handle).state(), State::SynSent);

    server.poll(Instant::from_millis(20_000));
    assert_eq!(server.socket(second).state(), State::Closed);
    exchange(&mut client, &mut server, 20_001);
    exchange(&mut client, &mut server, 20_002);
    assert_eq!(server.socket(first).state(), State::Established);
    assert_eq!(client.socket(client_handle).state(), State::Established);
}
