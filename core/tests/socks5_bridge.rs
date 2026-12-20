// Exercise the firmware bridge over two pairs of Embassy IP stacks.
#![allow(
    clippy::disallowed_macros,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "Fixture assertions check protocol bytes and exact payload lengths."
)]

extern crate self as esp_println;

#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => { $crate::capture_firmware_log(core::format_args!($($arg)*)); };
}

std::thread_local! {
    static WINDOW_LOGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static SPLICE_ATTACHMENTS: Cell<usize> = const { Cell::new(0) };
}

fn capture_firmware_log(args: core::fmt::Arguments<'_>) {
    let message = args.to_string();
    if message.starts_with("TAILTEC TEST TX GRANT") {
        WINDOW_LOGS.with_borrow_mut(|logs| logs.push(message));
    } else if message.starts_with("TAILTEC SPLICE ATTACHED ") {
        SPLICE_ATTACHMENTS.set(SPLICE_ATTACHMENTS.get().saturating_add(1));
    }
}

#[path = "../../firmware/src/control/map.rs"]
#[allow(
    dead_code,
    reason = "Only the live snapshot is used by this host fixture."
)]
mod live_map;

#[path = "../../firmware/src/network_status.rs"]
#[allow(
    unexpected_cfgs,
    reason = "The shared module tests the Heltec path in this host crate."
)]
mod network_status;

#[path = "../../firmware/src/socks5.rs"]
mod socks5;

#[path = "socks5_bridge/dial_failover.rs"]
mod dial_failover;
#[path = "socks5_bridge/early_data.rs"]
mod early_data;
#[path = "socks5_bridge/egress.rs"]
mod egress;
#[path = "socks5_bridge/preparation.rs"]
mod preparation;

async fn serve_borrowed(config: socks5::Config<'_>) -> Result<socks5::Outcome, &'static str> {
    let mut receive = [0xa5; 2048];
    socks5::serve::<2048, 2048, 2048>(config, socks5::OverlayWindow::Receive(&mut receive)).await
}

mod control {
    pub mod map {
        pub use crate::live_map::LiveMap;
    }

    pub mod direct {
        pub fn clock(base: u64, anchor: embassy_time::Instant) -> tailtec_core::wireguard::Now {
            let elapsed = anchor.elapsed();
            tailtec_core::wireguard::Now::new(
                elapsed.as_micros().saturating_mul(1000),
                base.saturating_add(elapsed.as_secs()),
                0,
            )
        }
    }
}

use core::{
    cell::{Cell, RefCell},
    future::Future,
    future::pending,
    net::{IpAddr, Ipv4Addr},
    pin::pin,
    task::{Context, Poll, Waker},
};

use embassy_futures::{
    join::{join, join_array, join3, join4},
    select::{Either, select},
};
use embassy_net::{
    Config, Ipv4Cidr, Stack, StackResources, StaticConfigV4,
    tcp::{ConnectError, SendBufferReturn, TcpSendBuffer, TcpSocket, TcpSplice},
};
use embassy_time::{Duration, Instant, MockDriver, Timer, with_timeout};
use tailtec_core::{
    netmap::{Destination, FilterRule, IpPrefix, IpRange, MapUpdate, Node, Rules},
    socks5::Reply,
    virtual_ip::{Ingress, MTU, RX_SLOTS, TunnelPort, VirtualIp},
};

use live_map::LiveMap;
use static_cell::ConstStaticCell;

const CLIENT: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
const ALTERNATE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 3);
const OVERLAY: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const OUTER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const TARGET: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);
const PROXY_PORT: u16 = 1080;
const TARGET_PORT: u16 = 8443;
const PIPELINED_BYTES: usize = 19;
const ETHERNET_TCP_MSS: u16 = 1460;
const TIME: u64 = 1_700_000_000;
const SOCKS_LANES: usize = network_status::SOCKS_CAPACITY as usize;

use std::collections::BTreeMap;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::Wake;

struct WakeFlag(AtomicBool);

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn run<T>(future: impl Future<Output = T>) -> T {
    let clock = MockDriver::get();
    clock.reset();
    let signal = Arc::new(WakeFlag(AtomicBool::new(true)));
    let waker = Waker::from(signal.clone());
    let mut context = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        assert!(
            Instant::now().as_millis() < 305_000,
            "test did not finish or lost a wakeup"
        );
        if signal.0.swap(false, Ordering::Relaxed)
            && let Poll::Ready(result) = future.as_mut().poll(&mut context)
        {
            return result;
        }
        clock.advance(Duration::from_millis(1));
    }
}

const fn config(address: Ipv4Addr, prefix: u8, gateway: Option<Ipv4Addr>) -> Config {
    Config::ipv4_static(StaticConfigV4 {
        address: Ipv4Cidr::new(address, prefix),
        gateway,
        dns_servers: heapless::Vec::new(),
    })
}

fn node(id: u8, ip: Ipv4Addr) -> Node {
    let mut node = Node {
        id: u64::from(id),
        user: 1,
        key: [id; 32],
        ..Node::default()
    };
    node.addresses
        .try_push(IpPrefix::new(IpAddr::V4(ip), 32).unwrap())
        .unwrap();
    node
}

fn publish_policy(live: &LiveMap, anchor: Instant) {
    let mut rule = FilterRule::default();
    rule.sources.try_push(IpRange::Any).unwrap();
    rule.destinations
        .try_push(Destination {
            addresses: IpRange::Any,
            first_port: PROXY_PORT,
            last_port: PROXY_PORT,
        })
        .unwrap();
    let mut rules = Rules::new();
    rules.try_push(rule).unwrap();
    let mut update = MapUpdate {
        node: Some(node(1, OVERLAY)),
        packet_filter: Some(rules),
        ..MapUpdate::default()
    };
    update.peers_changed.try_push(node(2, CLIENT)).unwrap();
    update.peers_changed.try_push(node(3, ALTERNATE)).unwrap();
    live.publish(update, &[1; 32], (TIME, anchor)).unwrap();
}

#[derive(Default)]
struct HoldSynAcks {
    held_ports: Cell<Option<[Option<u16>; 2]>>,
}

#[derive(Default)]
struct OuterLink {
    close_ack: Cell<Option<(u16, Duration)>>,
    syn_windows: RefCell<BTreeMap<u16, u16>>,
    watched_download: Cell<Option<u16>>,
    download_payload_max: Cell<usize>,
    download_last_ack: Cell<Option<u32>>,
    download_flight_max: Cell<u32>,
    drop_outer_data_once: Cell<Option<u16>>,
    dropped_outer_data: Cell<usize>,
    competing_downloads: RefCell<BTreeMap<u16, CompetingDownload>>,
}

#[derive(Default)]
struct CompetingDownload {
    hold_acks: bool,
    max_payload: usize,
}

impl OuterLink {
    fn observe_syn(&self, packet: &[u8]) {
        if packet.first() == Some(&0x45)
            && packet.get(9) == Some(&6)
            && packet.get(33).is_some_and(|flags| flags & 0x12 == 0x02)
            && let (Some([port_hi, port_lo]), Some([window_hi, window_lo])) =
                (packet.get(20..22), packet.get(34..36))
        {
            let port = u16::from_be_bytes([*port_hi, *port_lo]);
            let window = u16::from_be_bytes([*window_hi, *window_lo]);
            self.syn_windows.borrow_mut().insert(port, window);
        }
    }

    async fn intercept(&self, to_right: bool, packet: &[u8]) -> bool {
        if to_right {
            self.observe_syn(packet);
            if let Some(port) = self.drop_outer_data_once.get()
                && packet.get(9) == Some(&6)
                && packet.get(20..22) == Some(port.to_be_bytes().as_slice())
                && tcp_payload_len(packet) > 0
            {
                self.drop_outer_data_once.set(None);
                self.dropped_outer_data
                    .set(self.dropped_outer_data.get().saturating_add(1));
                return true;
            }
        } else if packet.get(33) == Some(&0x10)
            && let Some((port, duration)) = self.close_ack.get()
            && packet.get(22..24) == Some(port.to_be_bytes().as_slice())
        {
            self.close_ack.set(None);
            Timer::after(duration).await;
        }
        false
    }

    fn competing_download_ack(
        &self,
        to_proxy: bool,
        packet: &[u8],
    ) -> Option<(u16, Option<Duration>)> {
        if packet.get(9) != Some(&6) {
            return None;
        }
        let bytes = if to_proxy { 20..22 } else { 22..24 };
        let port = u16::from_be_bytes(packet.get(bytes)?.try_into().ok()?);
        let mut downloads = self.competing_downloads.borrow_mut();
        let state = downloads.get_mut(&port)?;
        if !to_proxy {
            state.max_payload = state.max_payload.max(tcp_payload_len(packet));
            return None;
        }
        if packet.get(33) != Some(&0x10) {
            return None;
        }
        Some((port, (!state.hold_acks).then(|| Duration::from_millis(12))))
    }

    fn observe_download(&self, to_proxy: bool, packet: &[u8]) -> bool {
        let Some(port) = self.watched_download.get() else {
            return false;
        };
        if packet.get(9) != Some(&6) {
            return false;
        }
        let port = port.to_be_bytes();
        if to_proxy {
            return packet.get(20..22) == Some(port.as_slice()) && packet.get(33) == Some(&0x10);
        }
        if packet.get(22..24) != Some(port.as_slice()) {
            return false;
        }
        let payload = tcp_payload_len(packet);
        self.download_payload_max
            .set(self.download_payload_max.get().max(payload));
        if payload > 0
            && let Some(sequence) = packet.get(24..28).and_then(tcp_sequence)
        {
            let ack = self.download_last_ack.get().unwrap_or(sequence);
            if self.download_last_ack.get().is_none() {
                self.download_last_ack.set(Some(sequence));
            }
            let end = sequence.wrapping_add(u32::try_from(payload).unwrap());
            let flight = end.wrapping_sub(ack);
            if flight < (1 << 31) {
                self.download_flight_max
                    .set(self.download_flight_max.get().max(flight));
            }
        }
        false
    }

    async fn close(
        &self,
        client: &mut TcpSocket<'_>,
        target: &mut TcpSocket<'_>,
        duration: Duration,
    ) {
        self.close_ack
            .set(Some((target.remote_endpoint().unwrap().port, duration)));
        target.close();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        close_client(client).await;
    }
}

impl HoldSynAcks {
    fn discard(&self, packet: &[u8]) -> bool {
        let Some([first, second]) = self.held_ports.get() else {
            return false;
        };
        if packet.get(9) != Some(&6) || packet.get(33).is_none_or(|flags| flags & 0x12 != 0x12) {
            return false;
        }
        let port = u16::from_be_bytes(packet[22..24].try_into().unwrap());
        if first.is_none() {
            self.held_ports.set(Some([Some(port), second]));
        } else if first != Some(port) {
            self.held_ports.set(Some([first, Some(port)]));
        }
        true
    }
}

struct Frame {
    wire: [u8; MTU],
    count: usize,
    to_right: bool,
}

async fn bridge(
    mut left: TunnelPort<'_>,
    mut right: TunnelPort<'_>,
    capture: Option<&OuterLink>,
    discard: impl AsyncFn(bool, &[u8]) -> bool,
) -> ! {
    let mut delayed = BTreeMap::<u16, (Instant, Frame)>::new();
    loop {
        let receive = async {
            // Release the sender's lease before borrowing the receiver.
            let (to_right, packet) = match select(left.transmit(), right.transmit()).await {
                Either::First(packet) => (true, packet),
                Either::Second(packet) => (false, packet),
            };
            let mut wire = [0; MTU];
            let count = packet.packet().len();
            wire[..count].copy_from_slice(packet.packet());
            Frame {
                wire,
                count,
                to_right,
            }
        };
        let deliver = async {
            if let Some((&port, (due, _))) = delayed.iter().min_by_key(|(_, (due, _))| due) {
                Timer::at(*due).await;
                port
            } else {
                pending().await
            }
        };

        let frame = match select(deliver, receive).await {
            Either::First(port) => {
                let (_, frame) = delayed.remove(&port).unwrap();
                if let Some(capture) = capture
                    && capture.watched_download.get() == Some(port)
                {
                    capture
                        .download_last_ack
                        .set(frame.wire.get(28..32).and_then(tcp_sequence));
                }
                frame
            }
            Either::Second(frame) => {
                let packet = &frame.wire[..frame.count];
                if discard(frame.to_right, packet).await {
                    continue;
                }
                if let Some(link) = capture {
                    let ack = link
                        .competing_download_ack(frame.to_right, packet)
                        .or_else(|| {
                            if link.observe_download(frame.to_right, packet) {
                                link.watched_download
                                    .get()
                                    .map(|port| (port, Some(Duration::from_millis(55))))
                            } else {
                                None
                            }
                        });
                    if let Some((port, delay)) = ack {
                        // Coalesce cumulative ACKs per client. Holding a donor's ACKs
                        // allows the other clients to continue on the same wire.
                        if let Some(delay) = delay {
                            let due = delayed.get(&port).map_or_else(
                                || Instant::now().checked_add(delay).unwrap(),
                                |(due, _)| *due,
                            );
                            delayed.insert(port, (due, frame));
                        } else {
                            delayed.remove(&port);
                        }
                        continue;
                    }
                }
                frame
            }
        };
        let destination = if frame.to_right {
            &mut right
        } else {
            &mut left
        };
        let peer = if frame.to_right {
            frame.wire.get(12..16)
        } else {
            frame.wire.get(16..20)
        };
        let key = if peer == Some(ALTERNATE.octets().as_slice()) {
            [3; 32]
        } else {
            [2; 32]
        };
        destination.wait_receive_ready().await;
        let _ = destination.try_receive(&key, &frame.wire[..frame.count]);
    }
}

fn tcp_sequence(bytes: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(bytes).ok().map(u32::from_be_bytes)
}

fn tcp_payload_len(packet: &[u8]) -> usize {
    let tcp_header = packet.get(32).map_or(5, |byte| byte >> 4);
    let headers = 20_usize.saturating_add(usize::from(tcp_header).saturating_mul(4));
    packet.len().saturating_sub(headers)
}

async fn write_all(socket: &mut TcpSocket<'_>, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let count = socket.write(bytes).await.unwrap();
        assert_ne!(count, 0);
        bytes = &bytes[count..];
    }
}

async fn read_exact(socket: &mut TcpSocket<'_>, mut bytes: &mut [u8]) {
    while !bytes.is_empty() {
        let count = socket.read(bytes).await.unwrap();
        assert_ne!(count, 0);
        bytes = &mut bytes[count..];
    }
}

async fn rejected_client(stack: Stack<'_>, request: &[u8], reply: &[u8]) {
    let mut rx = [0; 32];
    let mut tx = [0; 32];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    socket.connect((OVERLAY, PROXY_PORT)).await.unwrap();
    write_all(&mut socket, request).await;
    let mut received = [0; 12];
    read_exact(&mut socket, &mut received[..reply.len()]).await;
    assert_eq!(&received[..reply.len()], reply);
    assert_eq!(network_status::snapshot().socks_active, 0);
    assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
    socket.close();
    socket.flush().await.unwrap();
}

async fn verify_rejections(config: socks5::Config<'_>, sender: Stack<'_>) {
    use socks5::{Outcome, Rejection};

    let (outcome, ()) = join(
        serve_borrowed(config),
        rejected_client(sender, &[5, 1, 2], &[5, 255]),
    )
    .await;
    assert!(matches!(
        outcome.unwrap(),
        Outcome::Rejected(Rejection::Method)
    ));

    // Pipe the request behind the no-auth greeting so the bridge must deliver
    // both the method selection and the rejection before closing the socket.
    let requests: [(&[u8], Reply); 4] = [
        (&[5, 1, 0, 5, 1, 0, 4], Reply::AddressTypeNotSupported),
        (&[5, 1, 0, 5, 2, 0, 1], Reply::CommandNotSupported),
        (
            b"\x05\x01\x00\x05\x01\x00\x03\x07invalid\x00\x50",
            Reply::HostUnreachable,
        ),
        (
            &[5, 1, 0, 5, 1, 0, 1, 10, 0, 0, 3, 0x20, 0xfc],
            Reply::ConnectionRefused,
        ),
    ];
    for (request, expected) in requests {
        let mut reply = [0; 12];
        reply[..2].copy_from_slice(&[5, 0]);
        reply[2..].copy_from_slice(&expected.encode(None));
        let started = Instant::now();
        let (outcome, ()) = join(
            serve_borrowed(config),
            rejected_client(sender, request, &reply),
        )
        .await;
        if expected == Reply::ConnectionRefused {
            assert!(started.elapsed() < Duration::from_secs(1));
        }
        assert!(matches!(
            outcome.unwrap(),
            Outcome::Rejected(Rejection::Reply(actual)) if actual == expected
        ));
    }
}

async fn verify_pending_connect(config: socks5::Config<'_>, sender: Stack<'_>) {
    // The outer link has no host at 10.0.0.4, so its SYN receives no answer.
    let request = [5, 1, 0, 5, 1, 0, 1, 10, 0, 0, 4, 0x20, 0xfb];
    let mut reply = [0; 12];
    reply[..2].copy_from_slice(&[5, 0]);
    reply[2..].copy_from_slice(&Reply::HostUnreachable.encode(None));
    let (outcome, ()) = join(serve_borrowed(config), async {
        let mut rx = [0; 32];
        let mut tx = [0; 32];
        let mut socket = TcpSocket::new(sender, &mut rx, &mut tx);
        socket.connect((OVERLAY, PROXY_PORT)).await.unwrap();
        write_all(&mut socket, &request).await;
        socket.close();
        let started = Instant::now();
        let mut received = [0; 12];
        read_exact(&mut socket, &mut received).await;
        assert_eq!(received, reply);
        let elapsed = started.elapsed();
        assert!(
            (Duration::from_secs(12)..Duration::from_secs(13)).contains(&elapsed),
            "literal SOCKS CONNECT replied after {} ms",
            elapsed.as_millis()
        );
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
    })
    .await;
    assert!(matches!(
        outcome.unwrap(),
        socks5::Outcome::Rejected(socks5::Rejection::Reply(Reply::HostUnreachable))
    ));

    let mut rx = [0; 32];
    let mut tx = [0; 32];
    let mut socket = TcpSocket::new(sender, &mut rx, &mut tx);
    let reset = async {
        socket.connect((OVERLAY, PROXY_PORT)).await.unwrap();
        write_all(&mut socket, &request).await;
        let mut method = [0; 2];
        read_exact(&mut socket, &mut method).await;
        assert_eq!(method, [5, 0]);
        socket.abort();
        socket.flush().await.unwrap();
    };
    let (outcome, ()) = with_timeout(Duration::from_secs(1), join(serve_borrowed(config), reset))
        .await
        .unwrap();
    assert_eq!(outcome.unwrap_err(), "SOCKS client closed");
}

async fn verify_half_open_timeout(
    config: socks5::Config<'_>,
    sender: Stack<'_>,
    hold: &HoldSynAcks,
    activity: &socks5::Activity,
) {
    activity.select_peer(CLIENT);
    let config = socks5::Config {
        activity: Some(activity),
        ..config
    };
    let mut receive = [0; 2048];
    let lane = socks5::serve_lane::<2048, 2048, 2048>(
        config,
        &[],
        socks5::OverlayWindow::Receive(&mut receive),
    );
    let scenario = async {
        hold.held_ports.set(Some([None; 2]));
        {
            let mut rx = [0; 32];
            let mut tx = [0; 32];
            let mut socket = TcpSocket::new(sender, &mut rx, &mut tx);
            let half_open = async {
                while !matches!(hold.held_ports.get(), Some([Some(_), _])) {
                    Timer::after_millis(1).await;
                }
            };
            assert!(matches!(
                select(
                    socket.connect((OVERLAY, PROXY_PORT)),
                    with_timeout(Duration::from_secs(1), half_open),
                )
                .await,
                Either::Second(Ok(()))
            ));
        }
        Timer::after_secs(13).await;
        hold.held_ports.set(None);
        with_timeout(
            Duration::from_secs(1),
            rejected_client(sender, &[5, 1, 2], &[5, 255]),
        )
        .await
        .unwrap();
    };
    assert!(matches!(select(lane, scenario).await, Either::Second(())));
    assert!(!activity.has_clients());
}

async fn client(stack: Stack<'_>, upload: &[u8], response: &[u8]) {
    let mut rx = [0; 211];
    let mut tx = [0; 193];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    socket.set_nagle_enabled(false);
    connect_client(&mut socket, &upload[..PIPELINED_BYTES]).await;
    assert_eq!(network_status::snapshot().socks_active, 1);
    for part in upload[PIPELINED_BYTES..].chunks(173) {
        write_all(&mut socket, part).await;
    }
    socket.close();
    let mut answer = vec![0; response.len()];
    read_exact(&mut socket, &mut answer).await;
    assert_eq!(answer, response);
    assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
    socket.flush().await.unwrap();
}

async fn connect_client(socket: &mut TcpSocket<'_>, pipelined: &[u8]) {
    socket.connect((OVERLAY, PROXY_PORT)).await.unwrap();
    let [high, low] = TARGET_PORT.to_be_bytes();
    let mut hello = vec![5, 2, 2, 0, 5, 1, 0, 1, 10, 0, 0, 3, high, low];
    hello.extend_from_slice(pipelined);
    write_all(socket, &hello).await;

    let mut reply = [0; 12];
    read_exact(socket, &mut reply).await;
    assert_eq!(&reply[..10], &[5, 0, 5, 0, 0, 1, 10, 0, 0, 2]);
    assert_ne!(&reply[10..], &[0, 0]);
}

async fn reset_client(stack: Stack<'_>) {
    let mut rx = [0; 32];
    let mut tx = [0; 32];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    connect_client(&mut socket, &[]).await;
    socket.close();
    // The server sends this byte only after the proxy has forwarded the FIN.
    let mut response = [0];
    read_exact(&mut socket, &mut response).await;
    assert_eq!(response, [1]);
    socket.abort();
    socket.flush().await.unwrap();
}

async fn idle_target(stack: Stack<'_>) -> ! {
    let mut rx = [0; 32];
    let mut tx = [0; 32];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    socket.accept(TARGET_PORT).await.unwrap();
    assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
    write_all(&mut socket, &[1]).await;
    // Leave the send half open and idle while the client resets its connection.
    pending().await
}

async fn idle_client(stack: Stack<'_>, revoke: Option<&LiveMap>) -> ! {
    let mut rx = [0; 32];
    let mut tx = [0; 32];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    socket.set_keep_alive(Some(Duration::from_secs(30)));
    connect_client(&mut socket, &[]).await;
    assert_eq!(network_status::snapshot().socks_active, 1);
    if let Some(live) = revoke {
        Timer::after_millis(1).await;
        live.stop(true);
    }
    pending().await
}

async fn accepting_target(stack: Stack<'_>) -> ! {
    let mut rx = [0; 32];
    let mut tx = [0; 32];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    socket.set_keep_alive(Some(Duration::from_secs(30)));
    socket.accept(TARGET_PORT).await.unwrap();
    pending().await
}

async fn target(stack: Stack<'_>, upload: &[u8], response: &[u8]) {
    // Force backpressure and partial writes in the firmware relay.
    let mut rx = [0; 103];
    let mut tx = [0; 163];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    socket.set_nagle_enabled(false);
    socket.accept(TARGET_PORT).await.unwrap();
    assert_eq!(socket.remote_endpoint().unwrap().addr, OUTER.into());
    let mut uploaded = vec![0; upload.len()];
    read_exact(&mut socket, &mut uploaded).await;
    assert_eq!(uploaded, upload);
    // The target waits for FIN before it replies. An EOF stalled in the proxy
    // would leave both TCP streams waiting and fail the fixture's deadline.
    assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
    for part in response.chunks(83) {
        write_all(&mut socket, part).await;
    }
    socket.close();
    socket.flush().await.unwrap();
}

#[derive(Default)]
struct Concurrent {
    first_active: Cell<bool>,
    second_active: Cell<bool>,
    excess_refused: Cell<bool>,
    slot_ready: Cell<bool>,
    reused_active: Cell<bool>,
    second_recovered: Cell<bool>,
}

async fn wait_for(ready: &Cell<bool>) {
    while !ready.get() {
        Timer::after_millis(1).await;
    }
}

async fn exchange(socket: &mut TcpSocket<'_>, value: u8) {
    write_all(socket, &[value]).await;
    let mut received = [0];
    read_exact(socket, &mut received).await;
    assert_eq!(received, [value]);
}

async fn close_client(socket: &mut TcpSocket<'_>) {
    socket.close();
    assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
    socket.flush().await.unwrap();
}

async fn first_parallel_client(stack: Stack<'_>, state: &Concurrent) {
    let mut rx = [0; 32];
    let mut tx = [0; 32];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    connect_client(&mut socket, &[]).await;
    exchange(&mut socket, 1).await;
    assert_eq!(network_status::snapshot().socks_active, 1);
    state.first_active.set(true);
    wait_for(&state.excess_refused).await;
    exchange(&mut socket, 2).await;
    close_client(&mut socket).await;
}

async fn second_parallel_client(stack: Stack<'_>, state: &Concurrent) {
    wait_for(&state.first_active).await;
    let mut rx = [0; 32];
    let mut tx = [0; 32];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    connect_client(&mut socket, &[]).await;
    exchange(&mut socket, 3).await;
    assert_eq!(network_status::snapshot().socks_active, 2);
    state.second_active.set(true);
    wait_for(&state.excess_refused).await;
    exchange(&mut socket, 4).await;
    wait_for(&state.reused_active).await;
    exchange(&mut socket, 5).await;
    state.second_recovered.set(true);
    close_client(&mut socket).await;
}

async fn excess_and_replacement_client(stack: Stack<'_>, state: &Concurrent) {
    wait_for(&state.second_active).await;
    let mut rx = [0; 32];
    let mut tx = [0; 32];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    assert_eq!(
        socket.connect((OVERLAY, PROXY_PORT)).await,
        Err(ConnectError::ConnectionReset)
    );
    state.excess_refused.set(true);
    wait_for(&state.slot_ready).await;
    assert_eq!(network_status::snapshot().socks_active, 1);
    connect_client(&mut socket, &[]).await;
    exchange(&mut socket, 6).await;
    assert_eq!(network_status::snapshot().socks_active, 2);
    state.reused_active.set(true);
    wait_for(&state.second_recovered).await;
    close_client(&mut socket).await;
}

async fn parallel_target(stack: Stack<'_>, bytes: usize) {
    let mut rx = [0; 32];
    let mut tx = [0; 32];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    socket.accept(TARGET_PORT).await.unwrap();
    echo_bytes(&mut socket, bytes).await;
    assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
    socket.close();
    socket.flush().await.unwrap();
}

async fn echo_bytes(socket: &mut TcpSocket<'_>, bytes: usize) {
    let mut byte = [0];
    for _ in 0..bytes {
        read_exact(socket, &mut byte).await;
        write_all(socket, &byte).await;
    }
}

async fn verify_relayed(config: socks5::Config<'_>, count: u64) {
    let outcome = serve_borrowed(config).await.unwrap();
    assert!(matches!(
        outcome,
        socks5::Outcome::Relayed(stats) if stats.uploaded == count && stats.downloaded == count
    ));
}

#[allow(
    clippy::large_futures,
    reason = "This deliberately runs two complete production bridge sessions."
)]
async fn verify_concurrent(config: socks5::Config<'_>, sender: Stack<'_>, receiver: Stack<'_>) {
    let state = Concurrent::default();
    let first_lane = async {
        verify_relayed(config, 2).await;
        state.slot_ready.set(true);
        verify_relayed(config, 1).await;
    };
    let first_target = async {
        parallel_target(receiver, 2).await;
        parallel_target(receiver, 1).await;
    };
    join(
        join4(
            first_lane,
            verify_relayed(config, 3),
            first_target,
            parallel_target(receiver, 3),
        ),
        join3(
            first_parallel_client(sender, &state),
            second_parallel_client(sender, &state),
            excess_and_replacement_client(sender, &state),
        ),
    )
    .await;
    assert_eq!(network_status::snapshot().socks_active, 0);
}

async fn blocked_upload_client(
    stack: Stack<'_>,
    payload: &[u8],
    submitted: &Cell<usize>,
    reverse_received: &Cell<bool>,
) {
    let mut rx = [0; 96];
    let mut tx = [0; 128];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    socket.set_nagle_enabled(false);
    connect_client(&mut socket, &[]).await;
    let (mut reader, mut writer) = socket.split();
    let upload = async {
        let mut remaining = payload;
        while !remaining.is_empty() {
            let count = writer.write(remaining).await.unwrap();
            assert_ne!(count, 0);
            remaining = &remaining[count..];
            submitted.set(payload.len().saturating_sub(remaining.len()));
        }
    };
    let receive = async {
        let mut marker = [0];
        assert_eq!(reader.read(&mut marker).await.unwrap(), 1);
        assert_eq!(marker, [0x51]);
        reverse_received.set(true);
    };
    join(upload, receive).await;
    close_client(&mut socket).await;
}

async fn blocking_target(
    stack: Stack<'_>,
    payload: &[u8],
    submitted: &Cell<usize>,
    reverse_received: &Cell<bool>,
) {
    let mut rx = [0; 67];
    let mut tx = [0; 127];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    socket.set_nagle_enabled(false);
    socket.accept(TARGET_PORT).await.unwrap();
    while socket.recv_queue() != socket.recv_capacity() {
        Timer::after_millis(1).await;
    }
    // Leave the target window closed long enough for the two proxy rings to
    // fill. The client's write must make no progress during the next interval.
    let stalled_at = loop {
        let before = submitted.get();
        Timer::after_millis(200).await;
        if submitted.get() == before {
            break before;
        }
    };
    assert!(stalled_at != 0 && stalled_at < payload.len());

    // Only drain the upload once its reverse-direction byte is received.
    write_all(&mut socket, &[0x51]).await;
    wait_for(reverse_received).await;
    let mut received = vec![0; payload.len()];
    read_exact(&mut socket, &mut received).await;
    assert_eq!(received, payload);
    assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
    socket.close();
    socket.flush().await.unwrap();
}

async fn verify_reverse_while_upload_blocked(
    config: socks5::Config<'_>,
    sender: Stack<'_>,
    receiver: Stack<'_>,
    payload: &[u8],
) {
    let submitted = Cell::new(0);
    let reverse_received = Cell::new(false);
    let ((), (), result) = with_timeout(
        Duration::from_secs(5),
        join3(
            blocked_upload_client(sender, payload, &submitted, &reverse_received),
            blocking_target(receiver, payload, &submitted, &reverse_received),
            serve_borrowed(config),
        ),
    )
    .await
    .unwrap();
    assert!(matches!(
        result.unwrap(),
        socks5::Outcome::Relayed(stats) if stats.uploaded == payload.len() as u64 && stats.downloaded == 1
    ));
}

async fn verify_idle_then_revocation(
    config: socks5::Config<'_>,
    sender: Stack<'_>,
    receiver: Stack<'_>,
) {
    let live = config.live;
    publish_policy(live, config.time.1);
    let fresh_map = async {
        // Keep ACL liveness and both TCP sessions alive through the
        // relay's longer application-idle timeout.
        Timer::after_secs(90).await;
        publish_policy(live, config.time.1);
        pending::<()>().await;
    };
    let idle_start = Instant::now();
    let Either::First(result) = select(
        serve_borrowed(config),
        join3(
            idle_client(sender, None),
            accepting_target(receiver),
            fresh_map,
        ),
    )
    .await;
    // TCP inactivity and relay inactivity share the same 120-second
    // limit; their wakeups can arrive in either order.
    assert!(matches!(
        result.unwrap_err(),
        "SOCKS idle timeout" | "SOCKS relay read"
    ));
    assert!(idle_start.elapsed().as_secs() >= 120);
    assert_eq!(network_status::snapshot().socks_active, 0);

    let Either::First(result) = select(
        serve_borrowed(config),
        join(idle_client(sender, Some(live)), accepting_target(receiver)),
    )
    .await;
    assert_eq!(result.unwrap_err(), "SOCKS policy");
    assert_eq!(network_status::snapshot().socks_active, 0);
    assert!(!live.is_available());
}

async fn verify_cancelled_session(
    config: socks5::Config<'_>,
    sender: Stack<'_>,
    receiver: Stack<'_>,
) {
    let client = async {
        let mut rx = [0; 32];
        let mut tx = [0; 32];
        let mut socket = TcpSocket::new(sender, &mut rx, &mut tx);
        connect_client(&mut socket, &[]).await;
        assert_eq!(network_status::snapshot().socks_active, 1);
    };
    let result = select(
        serve_borrowed(config),
        select(client, accepting_target(receiver)),
    )
    .await;
    assert!(matches!(result, Either::Second(Either::First(()))));
    assert_eq!(network_status::snapshot().socks_active, 0);
}

#[derive(Clone, Copy, Debug)]
enum AutonomousLayout {
    DirectPrimaryExpanded,
    DirectContention,
    DirectWithSpare,
    DirectWithoutSpare,
    DerpShared,
    DerpShort,
}

#[allow(
    clippy::large_futures,
    reason = "The fixture runs the autonomous SOCKS pool and its TCP clients together."
)]
async fn verify_autonomous_reuse(
    config: socks5::Config<'_>,
    sender: Stack<'_>,
    receiver: Stack<'_>,
    hold: &HoldSynAcks,
    outer_link: &OuterLink,
    activity: &socks5::Activity,
    layout: AutonomousLayout,
) {
    activity.route_ready();
    let config = socks5::Config {
        activity: Some(activity),
        ..config
    };
    publish_policy(config.live, config.time.1);
    if matches!(layout, AutonomousLayout::DirectPrimaryExpanded) {
        activity.select_peer(CLIENT);
        verify_cancelled_derp_download(config, sender, receiver, outer_link).await;
        activity.select_peer(Ipv4Addr::UNSPECIFIED);
    }
    let (overlay_bytes, spare_bytes, direct) = match layout {
        AutonomousLayout::DirectPrimaryExpanded | AutonomousLayout::DirectContention => {
            (socks5::SHARED_ARENA_BYTES, Some((16 * 1024, 6400)), true)
        }
        AutonomousLayout::DirectWithSpare => {
            (socks5::SHARED_ARENA_BYTES, Some((16 * 1024, 0)), true)
        }
        AutonomousLayout::DirectWithoutSpare => (socks5::SHARED_ARENA_BYTES, None, true),
        AutonomousLayout::DerpShared => (socks5::SHARED_ARENA_BYTES, None, false),
        AutonomousLayout::DerpShort => (16 * 1024, None, false),
    };
    let mut overlay_tx = vec![0; overlay_bytes];
    let mut spare = spare_bytes.map(|(fast, compact)| (vec![0; fast], vec![0; compact]));
    let leases = spare
        .as_mut()
        .map(|(fast, compact)| (fast.as_mut_slice(), compact.as_mut_slice()));
    let lanes = socks5::serve_autonomous(config, &mut overlay_tx, direct, leases);
    let scenario = async {
        if matches!(layout, AutonomousLayout::DirectContention) {
            activity.select_peer(CLIENT);
            activity.packet();
            verify_competing_downloads(sender, receiver, outer_link).await;
            return;
        }
        Timer::after_secs(91).await;
        assert!(activity.idle_since().is_some());
        activity.select_peer(CLIENT);
        activity.packet();
        assert!(activity.idle_since().is_none());
        if matches!(layout, AutonomousLayout::DirectPrimaryExpanded) {
            verify_primary_download(sender, receiver, outer_link, 2000, false).await;
            Timer::after_millis(100).await;
            verify_primary_download(sender, receiver, outer_link, 160_000, true).await;
        }
        rejected_client(sender, &[5, 1, 2], &[5, 255]).await;
        Timer::after_millis(100).await;
        let upload = [1; PIPELINED_BYTES];
        let response = [2; 3];
        join(
            target(receiver, &upload, &response),
            client(sender, &upload, &response),
        )
        .await;
        while activity.has_clients() {
            Timer::after_millis(1).await;
        }
        verify_listeners_rebind(sender, activity, hold).await;
        Timer::after_millis(100).await;
        join(
            target(receiver, &upload, &response),
            client(sender, &upload, &response),
        )
        .await;
        while activity.has_clients() {
            Timer::after_millis(1).await;
        }
        // Renew the map lease before the saturation and TCP retry checks.
        config
            .live
            .publish(
                MapUpdate {
                    keep_alive: true,
                    ..MapUpdate::default()
                },
                &[1; 32],
                config.time,
            )
            .unwrap();
        if matches!(layout, AutonomousLayout::DirectPrimaryExpanded) {
            verify_late_download_adapts(sender, receiver, outer_link).await;
        }
        verify_full_autonomous_pool(sender, receiver, outer_link).await;
    };
    let result = select(lanes, scenario).await;
    assert!(
        matches!(result, Either::Second(())),
        "{layout:?}: {result:?}"
    );
    assert_eq!(network_status::snapshot().socks_active, 0);
}

async fn verify_cancelled_derp_download(
    config: socks5::Config<'_>,
    sender: Stack<'_>,
    receiver: Stack<'_>,
    links: &OuterLink,
) {
    const BASE: u32 = 4096;
    const EXTENDED: u32 = 9856;
    let mut arena = vec![0; socks5::SHARED_ARENA_BYTES];
    let traffic = async {
        let mut client_rx = vec![0; 16 * 1024];
        let mut client_tx = [0; 32];
        let mut origin_rx = [0; 32];
        let mut origin_tx = vec![0; 16 * 1024];
        let mut client = TcpSocket::new(sender, &mut client_rx, &mut client_tx);
        let mut origin = TcpSocket::new(receiver, &mut origin_rx, &mut origin_tx);
        let ((), accepted) =
            join(connect_client(&mut client, &[]), origin.accept(TARGET_PORT)).await;
        accepted.unwrap();
        assert_eq!(network_status::snapshot().socks_active, 1);

        let port = client.local_endpoint().unwrap().port;
        let grant = format!("TAILTEC TEST TX GRANT base={BASE} capacity={EXTENDED} port={port}");
        WINDOW_LOGS.with_borrow_mut(Vec::clear);
        links.watched_download.set(Some(port));
        links.download_last_ack.set(None);
        links.download_flight_max.set(0);
        let body: Vec<_> = (0..60_000_u16)
            .map(|part| part.wrapping_mul(23).to_le_bytes()[0])
            .collect();
        let progress = Cell::new(0);
        let using_loan = || {
            progress.get() >= 16_000
                && links.download_flight_max.get() > BASE
                && WINDOW_LOGS.with_borrow(|logs| logs.contains(&grant))
        };
        let result = select(
            tracked_download(&mut client, &mut origin, &body, &progress),
            wait_for_download_condition(using_loan),
        )
        .await;
        assert!(matches!(result, Either::Second(())));
        assert!(progress.get() < body.len());
        links.watched_download.set(None);
    };
    let result = select(
        Box::pin(socks5::serve_autonomous(config, &mut arena, false, None)),
        traffic,
    )
    .await;
    assert!(matches!(result, Either::Second(())), "{result:?}");
    // The next native service must lease this bank for its compact lanes.
    assert_eq!(network_status::snapshot().socks_active, 0);
}

async fn verify_primary_download(
    sender: Stack<'_>,
    receiver: Stack<'_>,
    links: &OuterLink,
    bytes: usize,
    expects_grant: bool,
) {
    let mut bulk_rx = vec![0; 32 * 1024];
    let mut bulk_tx = vec![0; 16 * 1024];
    let mut bulk_ack_rx = [0; 32];
    let mut bulk_ack_tx = [0; 32];
    let mut client = TcpSocket::new(sender, &mut bulk_rx, &mut bulk_ack_tx);
    let mut target = TcpSocket::new(receiver, &mut bulk_ack_rx, &mut bulk_tx);
    let ((), accepted) = join(connect_client(&mut client, &[]), target.accept(TARGET_PORT)).await;
    accepted.unwrap();
    assert_eq!(network_status::snapshot().socks_active, 1);
    assert_eq!(
        links
            .syn_windows
            .borrow()
            .get(&target.remote_endpoint().unwrap().port),
        Some(&4912),
        "the primary LAN socket advertises a four-packet SYN window in this fixture"
    );
    let client_port = client.local_endpoint().unwrap().port;
    WINDOW_LOGS.with_borrow_mut(Vec::clear);
    links.watched_download.set(Some(client_port));
    links.download_last_ack.set(None);
    links.download_flight_max.set(0);
    let mut payload = vec![0; bytes];
    let mut random = 42_u32;
    for byte in &mut payload {
        random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = random.to_le_bytes()[2];
    }
    let mut downloaded = vec![0; payload.len()];
    let started = Instant::now();
    join(
        write_all(&mut target, &payload),
        read_exact(&mut client, &mut downloaded),
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(downloaded, payload);
    let max_flight = links.download_flight_max.get();
    std::io::Write::write_fmt(
        &mut std::io::stdout().lock(),
        format_args!(
            "primary singleton: {bytes} verified bytes, {} mock ms, peak flight={max_flight}\n",
            elapsed.as_millis()
        ),
    )
    .unwrap();
    let expected_max = if expects_grant {
        9024
    } else {
        u32::try_from(bytes).unwrap().min(6720)
    };
    assert_eq!(
        max_flight,
        expected_max,
        "{bytes} verified bytes in {} mock ms",
        elapsed.as_millis()
    );
    links.watched_download.set(None);
    links
        .close(&mut client, &mut target, Duration::from_millis(1))
        .await;
    while network_status::snapshot().socks_active != 0 {
        Timer::after_millis(1).await;
    }
    let logs = WINDOW_LOGS.with_borrow(Clone::clone);
    let expected_grants = if expects_grant {
        vec![format!(
            "TAILTEC TEST TX GRANT base=6720 capacity=9024 port={client_port}"
        )]
    } else {
        Vec::new()
    };
    assert_eq!(logs, expected_grants);
}

async fn verify_late_download_adapts(sender: Stack<'_>, receiver: Stack<'_>, links: &OuterLink) {
    let mut client_buffers = [([0; 32], [0; 32]); 4];
    let mut target_buffers = [([0; 32], [0; 32]); 4];
    let mut clients = client_buffers
        .each_mut()
        .map(|(rx, tx)| TcpSocket::new(sender, rx, tx));
    let mut targets = target_buffers
        .each_mut()
        .map(|(rx, tx)| TcpSocket::new(receiver, rx, tx));
    for (client, target) in clients.iter_mut().zip(&mut targets) {
        let ((), accepted) = join(connect_client(client, &[]), target.accept(TARGET_PORT)).await;
        accepted.unwrap();
        join(exchange(client, 7), echo_bytes(target, 1)).await;
    }

    let mut bulk_rx = vec![0; 4096];
    let mut bulk_tx = vec![0; 4096];
    let mut bulk_ack_rx = [0; 32];
    let mut bulk_ack_tx = [0; 32];
    let mut client = TcpSocket::new(sender, &mut bulk_rx, &mut bulk_ack_tx);
    let mut target = TcpSocket::new(receiver, &mut bulk_ack_rx, &mut bulk_tx);
    let ((), accepted) = join(connect_client(&mut client, &[]), target.accept(TARGET_PORT)).await;
    accepted.unwrap();
    assert_eq!(network_status::snapshot().socks_active, 5);
    links
        .watched_download
        .set(Some(client.local_endpoint().unwrap().port));

    let payload: Vec<_> = (0..16_000_u16)
        .map(|part| part.wrapping_mul(23).to_le_bytes()[0])
        .collect();
    let mut downloaded = vec![0; payload.len()];
    join(
        write_all(&mut target, &payload),
        read_exact(&mut client, &mut downloaded),
    )
    .await;
    assert_eq!(downloaded, payload);
    assert!(
        links.download_payload_max.get() > 640,
        "a compact lane never exceeded its 640-byte base TX window"
    );
    for (holder, origin) in clients.iter_mut().zip(&mut targets) {
        join(exchange(holder, 11), echo_bytes(origin, 1)).await;
    }

    // Keep the bulk connection established. A subsequent small response must
    // use its original ring again, because there wasn't a new qualifying stall.
    Timer::after_millis(1200).await;
    links.download_payload_max.set(0);
    let mut small = [0; 1600];
    join(
        write_all(&mut target, &payload[..1600]),
        read_exact(&mut client, &mut small),
    )
    .await;
    assert_eq!(small.as_slice(), &payload[..1600]);
    assert_eq!(links.download_payload_max.get(), 640);
    links.watched_download.set(None);

    links
        .close(&mut client, &mut target, Duration::from_millis(1))
        .await;
    for (holder, origin) in clients.iter_mut().zip(&mut targets) {
        links.close(holder, origin, Duration::from_millis(1)).await;
    }
    while network_status::snapshot().socks_active != 0 {
        Timer::after_millis(1).await;
    }
}

async fn tracked_download(
    client: &mut TcpSocket<'_>,
    origin: &mut TcpSocket<'_>,
    payload: &[u8],
    progress: &Cell<usize>,
) {
    let receive = async {
        let mut received = [0; 4096];
        while progress.get() < payload.len() {
            let start = progress.get();
            let count = received.len().min(payload.len().saturating_sub(start));
            let count = client.read(&mut received[..count]).await.unwrap();
            assert_ne!(count, 0);
            let end = start.saturating_add(count);
            assert_eq!(received[..count], payload[start..end]);
            progress.set(end);
        }
    };
    join(write_all(origin, payload), receive).await;
}

fn compact_window_grants(port: u16) -> usize {
    let message = format!("TAILTEC TEST TX GRANT base=640 capacity=2944 port={port}");
    WINDOW_LOGS.with_borrow(|logs| logs.iter().filter(|log| **log == message).count())
}

async fn wait_for_download_condition(condition: impl Fn() -> bool) {
    with_timeout(Duration::from_secs(6), async {
        while !condition() {
            Timer::after_millis(10).await;
        }
    })
    .await
    .unwrap();
}

async fn verify_competing_downloads(sender: Stack<'_>, receiver: Stack<'_>, links: &OuterLink) {
    let mut client_buffers: [_; 8] = core::array::from_fn(|_| (vec![0; 4096], [0; 32]));
    let mut origin_buffers: [_; 8] = core::array::from_fn(|_| ([0; 32], vec![0; 4096]));
    let mut clients = client_buffers
        .each_mut()
        .map(|(rx, tx)| TcpSocket::new(sender, rx, tx));
    let mut origins = origin_buffers
        .each_mut()
        .map(|(rx, tx)| TcpSocket::new(receiver, rx, tx));
    for (client, origin) in clients.iter_mut().zip(&mut origins) {
        let ((), accepted) = join(connect_client(client, &[]), origin.accept(TARGET_PORT)).await;
        accepted.unwrap();
    }
    let (idle_clients, active_clients) = clients.split_last_chunk_mut::<4>().unwrap();
    let (idle_origins, active_origins) = origins.split_last_chunk_mut::<4>().unwrap();
    let [first, second, older, newer] = active_clients
        .each_ref()
        .map(|client| client.local_endpoint().unwrap().port);
    for port in [first, second, older, newer] {
        links
            .competing_downloads
            .borrow_mut()
            .insert(port, CompetingDownload::default());
    }
    let mut random = 19_u32;
    let body: Vec<_> = (0..220_000)
        .map(|_| {
            random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            random.to_le_bytes()[2]
        })
        .collect();
    WINDOW_LOGS.with_borrow_mut(Vec::clear);
    for (client, origin) in active_clients
        .iter_mut()
        .zip(active_origins.iter_mut())
        .take(2)
    {
        tracked_download(client, origin, &body[..16_000], &Cell::new(0)).await;
        assert_eq!(
            compact_window_grants(client.local_endpoint().unwrap().port),
            1
        );
    }
    {
        let mut downloads = links.competing_downloads.borrow_mut();
        downloads.get_mut(&first).unwrap().hold_acks = true;
        downloads.get_mut(&second).unwrap().hold_acks = true;
    }

    let progress: [Cell<usize>; 4] = core::array::from_fn(|_| Cell::new(0));
    let [
        first_progress,
        second_progress,
        older_progress,
        newer_progress,
    ] = &progress;
    let start_newer = Cell::new(false);
    let [first_client, second_client, older_client, newer_client] = &mut *active_clients;
    let [first_origin, second_origin, older_origin, newer_origin] = &mut *active_origins;
    let transfers = join4(
        tracked_download(first_client, first_origin, &body, first_progress),
        tracked_download(second_client, second_origin, &body, second_progress),
        tracked_download(older_client, older_origin, &body, older_progress),
        async {
            wait_for_download_condition(|| start_newer.get()).await;
            tracked_download(newer_client, newer_origin, &body, newer_progress).await;
        },
    );
    let compete = observe_competition(
        links,
        [first, second, older, newer],
        &progress,
        &start_newer,
    );
    with_timeout(Duration::from_secs(40), join(Box::pin(transfers), compete))
        .await
        .unwrap();

    for (client, origin) in active_clients
        .iter_mut()
        .chain(idle_clients)
        .zip(active_origins.iter_mut().chain(idle_origins))
    {
        links
            .competing_downloads
            .borrow_mut()
            .remove(&client.local_endpoint().unwrap().port);
        links.close(client, origin, Duration::from_millis(1)).await;
    }
    while network_status::snapshot().socks_active != 0 {
        Timer::after_millis(1).await;
    }
}

async fn observe_competition(
    links: &OuterLink,
    [first, second, older, newer]: [u16; 4],
    [
        first_progress,
        second_progress,
        older_progress,
        newer_progress,
    ]: &[Cell<usize>; 4],
    start_newer: &Cell<bool>,
) {
    // Order the waiters by progress while the donors' ACKs are held.
    wait_for_download_condition(|| older_progress.get() >= 12_000).await;
    start_newer.set(true);
    wait_for_download_condition(|| newer_progress.get() >= 12_000).await;
    Timer::after_millis(1100).await;
    assert_eq!(
        (compact_window_grants(older), compact_window_grants(newer)),
        (0, 0)
    );
    assert_eq!(
        links
            .competing_downloads
            .borrow()
            .get(&older)
            .unwrap()
            .max_payload,
        640
    );
    let blocked = (first_progress.get(), second_progress.get());
    assert!(blocked.0 <= 2944 && blocked.1 <= 2944);
    assert!(blocked.0 > 640 && blocked.1 > 640);

    // ACK one donor. Only the older waiter may take the reclaimed bank.
    links
        .competing_downloads
        .borrow_mut()
        .get_mut(&first)
        .unwrap()
        .hold_acks = false;
    wait_for_download_condition(|| compact_window_grants(older) > 0).await;
    assert_eq!(compact_window_grants(newer), 0);
    assert_eq!(second_progress.get(), blocked.1);

    links
        .competing_downloads
        .borrow_mut()
        .get_mut(&second)
        .unwrap()
        .hold_acks = false;
    wait_for_download_condition(|| compact_window_grants(newer) > 0).await;
}

async fn verify_full_autonomous_pool(
    sender: Stack<'_>,
    receiver: Stack<'_>,
    outer_link: &OuterLink,
) {
    const LANES: usize = network_status::SOCKS_CAPACITY as usize;
    let mut client_buffers = [([0; 32], [0; 32]); LANES];
    let mut target_buffers = [([0; 32], [0; 32]); LANES];
    let mut clients = client_buffers
        .each_mut()
        .map(|(rx, tx)| TcpSocket::new(sender, rx, tx));
    let mut targets = target_buffers
        .each_mut()
        .map(|(rx, tx)| TcpSocket::new(receiver, rx, tx));
    for (client, target) in clients.iter_mut().zip(&mut targets) {
        let ((), accepted) = join(connect_client(client, &[]), target.accept(TARGET_PORT)).await;
        accepted.unwrap();
        let port = target.remote_endpoint().unwrap().port;
        let window = outer_link.syn_windows.borrow().get(&port).copied();
        assert!(
            window.is_some_and(|window| window >= ETHERNET_TCP_MSS),
            "outer SYN must advertise room for one Ethernet TCP segment, got {window:?}"
        );
    }
    assert_eq!(
        network_status::snapshot().socks_active,
        network_status::SOCKS_CAPACITY
    );

    let mut peers = (1_u8..).zip(clients.iter_mut().zip(&mut targets));
    let transfers: [_; LANES] = core::array::from_fn(|_| {
        let (value, (client, target)) = peers.next().unwrap();
        transfer_both_directions(client, target, value)
    });
    join_array(transfers).await;
    let mut rx = [0; 32];
    let mut tx = [0; 32];
    let mut replacement = TcpSocket::new(sender, &mut rx, &mut tx);
    let [mut first_client, mut remaining_clients @ ..] = clients;
    let [mut first_target, mut remaining_targets @ ..] = targets;
    let release_lane = async {
        Timer::after_secs(15).await;
        outer_link
            .close(
                &mut first_client,
                &mut first_target,
                Duration::from_millis(100),
            )
            .await;
    };
    let mut target_rx = [0; 1];
    let mut target_tx = [0; 1];
    let mut new_target = TcpSocket::new(receiver, &mut target_rx, &mut target_tx);
    let ((), ((), accepted)) = with_timeout(
        // A client retransmission concurrent with lane shutdown can miss the
        // listener. Leave room for the next SYN in TCP's exponential backoff.
        Duration::from_secs(36),
        join(
            release_lane,
            join(
                connect_client(&mut replacement, &[]),
                new_target.accept(TARGET_PORT),
            ),
        ),
    )
    .await
    .unwrap();
    accepted.unwrap();
    assert_eq!(
        network_status::snapshot().socks_active,
        network_status::SOCKS_CAPACITY
    );
    drop(first_client);
    drop(first_target);
    for (value, (client, target)) in
        (1_u8..).zip(remaining_clients.iter_mut().zip(&mut remaining_targets))
    {
        join(exchange(client, value), echo_bytes(target, 1)).await;
    }
    join(
        exchange(&mut replacement, 9),
        echo_bytes(&mut new_target, 1),
    )
    .await;
    verify_overflow_waits(sender).await;
}

async fn verify_overflow_waits(sender: Stack<'_>) {
    let mut buffers = [([0; 1], [0; 1]); 33];
    let mut sockets = buffers
        .each_mut()
        .map(|(rx, tx)| TcpSocket::new(sender, rx, tx));
    let mut slots = (0_u64..).zip(&mut sockets);
    let attempts: [_; 33] = core::array::from_fn(|_| {
        let (index, socket) = slots.next().unwrap();
        async move {
            Timer::after_millis(index.saturating_mul(5)).await;
            with_timeout(
                Duration::from_secs(10),
                socket.connect((OVERLAY, PROXY_PORT)),
            )
            .await
        }
    });
    let outcomes = join_array(attempts).await;
    assert!(outcomes.iter().all(Result::is_err), "{outcomes:?}");
}

async fn transfer_both_directions(
    client: &mut TcpSocket<'_>,
    target: &mut TcpSocket<'_>,
    value: u8,
) {
    let upload = vec![value; 2048];
    let download = vec![u8::MAX.saturating_sub(value); 2048];
    let mut uploaded = vec![0; 2048];
    let mut downloaded = vec![0; 2048];
    join(
        write_all(client, &upload),
        read_exact(target, &mut uploaded),
    )
    .await;
    join(
        write_all(target, &download),
        read_exact(client, &mut downloaded),
    )
    .await;
    assert_eq!((upload, download), (uploaded, downloaded));
}

async fn verify_listeners_rebind(
    sender: Stack<'_>,
    activity: &socks5::Activity,
    hold: &HoldSynAcks,
) {
    hold.held_ports.set(Some([None; 2]));
    {
        let mut first_rx = [0; 32];
        let mut first_tx = [0; 32];
        let mut second_rx = [0; 32];
        let mut second_tx = [0; 32];
        let mut first = TcpSocket::new(sender, &mut first_rx, &mut first_tx);
        let mut second = TcpSocket::new(sender, &mut second_rx, &mut second_tx);
        let half_open = async {
            while !matches!(hold.held_ports.get(), Some([Some(_), Some(_)])) {
                Timer::after_millis(1).await;
            }
        };
        assert!(
            matches!(
                select(
                    join(
                        first.connect((OVERLAY, PROXY_PORT)),
                        second.connect((OVERLAY, PROXY_PORT)),
                    ),
                    with_timeout(Duration::from_secs(1), half_open),
                )
                .await,
                Either::Second(Ok(()))
            ),
            "held SYN-ACK ports {:?}",
            hold.held_ports.get()
        );
    }
    assert!(!activity.has_clients());
    activity.packet();
    Timer::after_secs(3).await;
    assert!(activity.idle_since().is_none());
    Timer::after_secs(9).await;
    assert!(activity.idle_since().is_some());
    hold.held_ports.set(None);
    sender.set_config_v4(config(ALTERNATE, 24, None).ipv4);
    activity.select_peer(ALTERNATE);
    // Both old SYNs must release their slots on this generation change.
    with_timeout(
        Duration::from_secs(1),
        join(
            rejected_client(sender, &[5, 1, 2], &[5, 255]),
            rejected_client(sender, &[5, 1, 2], &[5, 255]),
        ),
    )
    .await
    .unwrap();
    sender.set_config_v4(config(CLIENT, 24, None).ipv4);
    activity.select_peer(CLIENT);
}

#[test]
fn route_status_follows_the_authenticated_transport_lifetime() {
    use network_status::{Path, Route, set_wifi_ready, snapshot};

    assert_eq!(snapshot().socks_capacity, network_status::SOCKS_CAPACITY);
    assert!(!snapshot().wifi_ready);
    set_wifi_ready(true);
    assert!(snapshot().wifi_ready);
    for path in [Path::Direct, Path::Derp] {
        let mut route = Route::new(path);
        assert_eq!(snapshot().path, None);
        route.confirm();
        route.confirm();
        assert_eq!(snapshot().path, Some(path));
        let alternative = match path {
            Path::Direct => Path::Derp,
            Path::Derp => Path::Direct,
        };
        assert!(route.switch(alternative));
        assert!(!route.switch(alternative));
        assert_eq!(snapshot().path, Some(alternative));
        drop(route);
        assert_eq!(snapshot().path, None);
    }
    set_wifi_ready(false);
    assert!(!snapshot().wifi_ready);
}

async fn verify_map_expiry() {
    let live = LiveMap::new();
    assert!(!live.is_available());
    let anchor = Instant::now();
    let mut local = node(1, OVERLAY);
    local.key_expiry = Some(TIME.saturating_add(1));
    let update = MapUpdate {
        node: Some(local),
        ..MapUpdate::default()
    };
    let deadline = live.publish(update, &[1; 32], (TIME, anchor)).unwrap();
    assert_eq!(deadline, anchor.checked_add(Duration::from_secs(1)));
    assert!(live.is_available());
    Timer::at(deadline.unwrap()).await;
    assert!(!live.is_available());
    assert!(live.with_snapshot(|_| ()).is_none());
}

static TEST_TX_EXTENSION: ConstStaticCell<[u8; 16]> = ConstStaticCell::new([0; 16]);
static RECYCLED_TX_EXTENSION: std::sync::Mutex<Option<&'static mut [u8]>> =
    std::sync::Mutex::new(None);

fn test_tx_buffer(storage: &'static mut [u8]) -> TcpSendBuffer {
    TcpSendBuffer::new(storage, |buffer| {
        assert!(
            RECYCLED_TX_EXTENSION
                .lock()
                .unwrap()
                .replace(buffer)
                .is_none()
        );
    })
}

async fn wait_for_send_queue(socket: &TcpSocket<'_>, bytes: usize) {
    socket.wait_send_queue_at_most(bytes).await;
    assert_eq!(socket.send_queue(), bytes);
}

async fn verify_wrapped_send_resize(outer: Stack<'_>, receiver: Stack<'_>, link: &OuterLink) {
    let mut client_rx = [0; 32];
    let mut client_tx = [0; 8];
    let mut target_rx = [0; 6];
    let mut target_tx = [0; 32];
    let mut client = TcpSocket::new(outer, &mut client_rx, &mut client_tx);
    let mut target = TcpSocket::new(receiver, &mut target_rx, &mut target_tx);
    client.set_nagle_enabled(false);
    let (connected, accepted) = join(
        client.connect((TARGET, TARGET_PORT)),
        target.accept(TARGET_PORT),
    )
    .await;
    connected.unwrap();
    accepted.unwrap();

    write_all(&mut client, b"abcdefgh").await;
    wait_for_send_queue(&client, 2).await;
    assert_eq!(target.recv_queue(), 6);
    // Two original bytes survive the partial ACK, then six more wrap the base.
    write_all(&mut client, b"ijklmn").await;
    assert_eq!(client.send_queue(), 8);

    let spare = TEST_TX_EXTENSION.try_take().unwrap();
    assert!(client.extend_send_buffer(test_tx_buffer(spare)));
    assert_eq!(client.send_capacity(), 24);
    write_all(&mut client, b"opqrstuvwxyz0123").await;
    assert_eq!(client.send_queue(), 24);
    assert!(!client.release_send_buffer());

    // Drop the first post-extension transmission after the partial ACK.
    let port = client.local_endpoint().unwrap().port;
    link.drop_outer_data_once.set(Some(port));
    let mut data = [0; 6];
    read_exact(&mut target, &mut data).await;
    assert_eq!(&data, b"abcdef");
    wait_for_send_queue(&client, 18).await;
    read_exact(&mut target, &mut data).await;
    assert_eq!(&data, b"ghijkl");
    assert_eq!(link.dropped_outer_data.get(), 1);

    wait_for_send_queue(&client, 12).await;
    // Reuse the acknowledged base across its original physical boundary.
    write_all(&mut client, b"456789").await;
    assert!(!client.release_send_buffer());
    read_exact(&mut target, &mut data).await;
    assert_eq!(&data, b"mnopqr");
    wait_for_send_queue(&client, 12).await;
    read_exact(&mut target, &mut data).await;
    assert_eq!(&data, b"stuvwx");

    wait_for_send_queue(&client, 6).await;
    assert!(client.release_send_buffer());
    assert_eq!(client.send_capacity(), 8);
    assert_eq!(client.send_queue(), 6);
    read_exact(&mut target, &mut data).await;
    assert_eq!(&data, b"yz0123");
    read_exact(&mut target, &mut data).await;
    assert_eq!(&data, b"456789");
    wait_for_send_queue(&client, 0).await;

    let spare = RECYCLED_TX_EXTENSION.lock().unwrap().take().unwrap();
    assert!(client.extend_send_buffer(test_tx_buffer(spare)));
    verify_send_buffer_reclaim(&mut client, &mut target, link).await;

    let spare = RECYCLED_TX_EXTENSION.lock().unwrap().take().unwrap();
    assert!(client.extend_send_buffer(test_tx_buffer(spare)));
    drop(client);
    assert!(RECYCLED_TX_EXTENSION.lock().unwrap().take().is_some());
}

async fn verify_send_buffer_reclaim(
    client: &mut TcpSocket<'_>,
    target: &mut TcpSocket<'_>,
    link: &OuterLink,
) {
    let payload = b"abcdefghijklmnopqrstuvwx";
    write_all(client, payload).await;
    assert!(!client.reclaim_send_buffer());
    let mut received = [0; 24];
    for (queued, chunk) in [18, 12].into_iter().zip(received.chunks_mut(6)) {
        wait_for_send_queue(client, queued).await;
        read_exact(target, chunk).await;
    }

    // ACKs can make the queue fit while its entire tail still lives in the loan.
    client.wait_send_buffer_reclaimable().await;
    assert_eq!(client.send_queue(), 6);
    assert!(!client.release_send_buffer());
    let port = client.local_endpoint().unwrap().port;
    link.drop_outer_data_once.set(Some(port));
    read_exact(target, &mut received[12..18]).await;
    wait_for_download_condition(|| link.drop_outer_data_once.get().is_none()).await;
    assert_eq!(client.send_queue(), 6);

    assert!(client.reclaim_send_buffer());
    assert_eq!(client.send_capacity(), 8);
    assert_eq!(client.send_queue(), 6);
    assert!(!client.reclaim_send_buffer());
    RECYCLED_TX_EXTENSION
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .fill(0xff);
    read_exact(target, &mut received[18..]).await;
    assert_eq!(&received, payload);
    wait_for_send_queue(client, 0).await;

    write_all(client, b"tail").await;
    let mut tail = [0; 4];
    read_exact(target, &mut tail).await;
    assert_eq!(&tail, b"tail");
}

async fn verify_splice_send_buffer_return(
    config: socks5::Config<'_>,
    sender: Stack<'_>,
    receiver: Stack<'_>,
) {
    let mut left_rx = [0; 32];
    let mut left_tx = [0; 32];
    let mut right_rx = [0; 32];
    let mut right_tx = [0; 32];
    let mut client_rx = [0; 2048];
    let mut client_tx = [0; 32];
    let mut target_rx = [0; 2048];
    let mut target_tx = [0; 32];
    let mut left = TcpSocket::new(config.overlay, &mut left_rx, &mut left_tx);
    let mut right = TcpSocket::new(config.outer, &mut right_rx, &mut right_tx);
    let mut client = TcpSocket::new(sender, &mut client_rx, &mut client_tx);
    let mut target = TcpSocket::new(receiver, &mut target_rx, &mut target_tx);
    let (accepted_client, accepted_target, client_connected, target_connected) = join4(
        left.accept(PROXY_PORT),
        target.accept(TARGET_PORT),
        client.connect((OVERLAY, PROXY_PORT)),
        right.connect((TARGET, TARGET_PORT)),
    )
    .await;
    accepted_client.unwrap();
    accepted_target.unwrap();
    client_connected.unwrap();
    target_connected.unwrap();

    let storage = Box::leak(Box::new([0; 16]));
    assert!(right.extend_send_buffer(test_tx_buffer(storage)));
    let splice = Box::leak(Box::new(TcpSplice::new()));
    let mut session = left.try_splice(&mut right, splice).unwrap();
    let returned = session.release_send_buffers_by_side();
    assert_eq!(returned.left, SendBufferReturn::NoReturn);
    assert_eq!(returned.right, SendBufferReturn::Returned);
    assert_eq!(session.release_send_buffers(), (false, false));
    assert!(RECYCLED_TX_EXTENSION.lock().unwrap().take().is_some());
}

#[allow(
    clippy::large_futures,
    reason = "The host fixture exercises the two concurrent bridge lanes together."
)]
async fn verify_bridge(
    config: socks5::Config<'_>,
    sender: Stack<'_>,
    receiver: Stack<'_>,
    hold: &HoldSynAcks,
    outer_link: &OuterLink,
    activity: &socks5::Activity,
    layout: AutonomousLayout,
) {
    if !matches!(layout, AutonomousLayout::DirectPrimaryExpanded) {
        verify_autonomous_reuse(config, sender, receiver, hold, outer_link, activity, layout).await;
        return;
    }
    verify_wrapped_send_resize(config.outer, receiver, outer_link).await;
    verify_splice_send_buffer_return(config, sender, receiver).await;
    let upload: Vec<_> = (0..6_505_u16)
        .map(|part| part.wrapping_mul(29).to_le_bytes()[0])
        .collect();
    let response: Vec<_> = (0..6_577_u16)
        .map(|part| part.wrapping_mul(37).wrapping_add(19).to_le_bytes()[0])
        .collect();
    verify_rejections(config, sender).await;
    verify_pending_connect(config, sender).await;
    verify_half_open_timeout(config, sender, hold, activity).await;
    activity.select_peer(Ipv4Addr::UNSPECIFIED);
    let ((), result, ()) = join3(
        target(receiver, &upload, &response),
        serve_borrowed(config),
        client(sender, &upload, &response),
    )
    .await;
    assert!(matches!(
        result.unwrap(),
        socks5::Outcome::Relayed(stats) if stats.uploaded == 6_505 && stats.downloaded == 6_577
    ));
    assert_eq!(network_status::snapshot().socks_active, 0);

    let Either::Second((result, ())) = select(
        idle_target(receiver),
        join(serve_borrowed(config), reset_client(sender)),
    )
    .await;
    assert_eq!(result.unwrap_err(), "SOCKS send closed");
    assert_eq!(network_status::snapshot().socks_active, 0);
    verify_concurrent(config, sender, receiver).await;
    verify_reverse_while_upload_blocked(config, sender, receiver, &upload).await;
    verify_cancelled_session(config, sender, receiver).await;
    verify_autonomous_reuse(config, sender, receiver, hold, outer_link, activity, layout).await;
    activity.select_peer(Ipv4Addr::UNSPECIFIED);
    verify_idle_then_revocation(config, sender, receiver).await;
}

#[test]
fn relays_pipelined_payload_and_detects_fin_and_rst_over_real_tcp() {
    // The four debug-build network stacks and their joined futures exceed the
    // test harness's default worker stack.
    let fixture = std::thread::Builder::new()
        .stack_size(4 * 1024 * 1024)
        .spawn(|| {
            dial_failover::verify();
            run_bridge_fixture(BridgeFixture::EarlyData);
            run_bridge_fixture(BridgeFixture::Preparation);
            for layout in [
                AutonomousLayout::DirectPrimaryExpanded,
                AutonomousLayout::DirectContention,
                AutonomousLayout::DirectWithSpare,
                AutonomousLayout::DirectWithoutSpare,
                AutonomousLayout::DerpShared,
                AutonomousLayout::DerpShort,
            ] {
                run_bridge_fixture(BridgeFixture::Relay(layout));
            }
        })
        .unwrap();
    if let Err(panic) = fixture.join() {
        std::panic::resume_unwind(panic);
    }
}

async fn prepare_bridge(live: &LiveMap) -> Instant {
    verify_map_expiry().await;
    let anchor = Instant::now();
    publish_policy(live, anchor);
    assert!(live.is_available());
    anchor
}

#[derive(Clone, Copy, Debug)]
enum BridgeFixture {
    Relay(AutonomousLayout),
    EarlyData,
    Preparation,
}

impl BridgeFixture {
    const fn deadline(self) -> Duration {
        match self {
            Self::Relay(AutonomousLayout::DirectPrimaryExpanded) => Duration::from_secs(310),
            Self::Relay(_) => Duration::from_secs(300),
            Self::EarlyData | Self::Preparation => Duration::from_secs(30),
        }
    }

    async fn run(
        self,
        config: socks5::Config<'_>,
        sender: Stack<'_>,
        receiver: Stack<'_>,
        hold: &HoldSynAcks,
        links: &OuterLink,
        activity: &socks5::Activity,
    ) {
        match self {
            Self::Relay(layout) => {
                Box::pin(verify_bridge(
                    config, sender, receiver, hold, links, activity, layout,
                ))
                .await;
            }
            Self::Preparation => {
                activity.select_peer(CLIENT);
                let config = socks5::Config {
                    activity: Some(activity),
                    ..config
                };
                preparation::verify(config, sender, receiver).await;
            }
            Self::EarlyData => {
                activity.select_peer(CLIENT);
                let config = socks5::Config {
                    activity: Some(activity),
                    ..config
                };
                early_data::verify(config, sender, receiver).await;
            }
        }
    }
}

#[allow(
    clippy::large_futures,
    reason = "The host fixture runs four complete network stacks together."
)]
fn run_bridge_fixture(fixture: BridgeFixture) {
    run(async {
        let live = LiveMap::new();
        let anchor = prepare_bridge(&live).await;
        let splice = Box::leak(Box::new(TcpSplice::new()));
        let activity = socks5::Activity::new(Ipv4Addr::UNSPECIFIED, splice);

        let mut client_link = VirtualIp::new();
        let mut overlay_link = VirtualIp::new();
        let mut outer_link = VirtualIp::new();
        let mut target_link = VirtualIp::new();
        let (client_device, client_port) =
            client_link.split_with_receive_burst(16, |key, packet| {
                live.with_snapshot(|map| map.authorize_reply_ipv4(key, packet, PROXY_PORT, TIME))
                    .unwrap_or_default()
            });
        let (overlay_device, overlay_port) =
            overlay_link.split_with_receive_burst(RX_SLOTS, |key, packet| {
                live.with_snapshot(|map| map.authorize_inbound_ipv4(key, packet, TIME).is_some())
                    .map_or(Ingress::Drop, |authorized| {
                        match (authorized, activity.peer() == CLIENT) {
                            (true, true) => Ingress::AcceptWithTcpRetry,
                            (true, false) => Ingress::Accept,
                            (false, _) => Ingress::Drop,
                        }
                    })
            });
        let (outer_device, outer_port) = outer_link.split(|_, _| true);
        let (target_device, target_port) = target_link.split(|_, _| true);
        let mut client_resources = StackResources::<{ SOCKS_LANES + 34 }>::new();
        let mut overlay_resources = StackResources::<{ SOCKS_LANES + 1 }>::new();
        let mut outer_resources = StackResources::<{ SOCKS_LANES + 1 }>::new();
        let mut target_resources = StackResources::<{ SOCKS_LANES + 2 }>::new();
        let (sender, mut client_runner) = embassy_net::new(
            client_device,
            config(CLIENT, 24, None),
            &mut client_resources,
            1,
        );
        let (overlay, mut overlay_runner) = embassy_net::new(
            overlay_device,
            config(OVERLAY, 32, Some(CLIENT)),
            &mut overlay_resources,
            2,
        );
        let (outer, mut outer_runner) = embassy_net::new(
            outer_device,
            config(OUTER, 24, None),
            &mut outer_resources,
            3,
        );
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
        let hold = HoldSynAcks::default();
        let outer_link = OuterLink::default();
        let network = join(
            join4(
                client_runner.run(),
                overlay_runner.run(),
                outer_runner.run(),
                target_runner.run(),
            ),
            join(
                bridge(
                    client_port,
                    overlay_port,
                    Some(&outer_link),
                    async |to_right, packet| !to_right && hold.discard(packet),
                ),
                bridge(outer_port, target_port, None, async |to_right, packet| {
                    outer_link.intercept(to_right, packet).await
                }),
            ),
        );
        let scenario = fixture.run(config, sender, receiver, &hold, &outer_link, &activity);
        let Either::First(result) =
            select(with_timeout(fixture.deadline(), scenario), network).await;
        assert!(result.is_ok(), "{fixture:?}: {result:?}");
    });
}
