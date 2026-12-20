mod queued_tx;
mod relay_attempts;
mod relay_loss;
mod tcp;

pub const STANDBY_RECONNECT: &str = "DERP standby reconnect";

use core::{
    fmt::Write as _,
    future::{Future, poll_fn},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::{Pin, pin},
    task::{Context, Poll},
};

use embassy_futures::select::{Either, select};
use embassy_net::{IpAddress, Stack, dns::DnsQueryType, tcp::TcpSocket};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, mutex::Mutex};
use embassy_time::{Duration, Instant, Timer, with_deadline, with_timeout};
use embedded_io_async::{BufRead, Read, Write};
use embedded_tls::{Aes128GcmSha256, FlushPolicy, TlsConfig, TlsConnection, TlsContext};
use heapless::{String, Vec};
use rustls_pki_types::DnsName;
use tailtec_core::{
    derp::{HEADER_BYTES, Handshake, Header, Kind, Received, Session},
    disco::{Channel, Discovery, Message as DiscoveryMessage, PONG_BYTES, is_discovery},
    map_poll::LocalNetworkInfo,
    netmap::{DerpIpv4, DerpNode, MapSnapshot, RegionId},
    virtual_ip::TunnelPort,
    wireguard::{
        EchoProbe, Encapsulated, EntropySource, Error, Ingress, MAX_DATAGRAM_BYTES,
        MAX_TRANSPORT_DATAGRAM_BYTES, PacketKind, Source, echo_reply, is_handshake_initiation_for,
        peek_tailscale,
    },
};
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

use crate::{
    identity::DeviceIdentity,
    network_status::{Path, Route},
    traffic,
};

use super::{
    Peer, RouteBuffer,
    direct::{self, HardwareEntropy, Standby, StandbyMetadata, clock},
    map::LiveMap,
    tls::Provider,
    tls_read_buffer,
    tunnel::{self, PublishNetwork, RouteContext},
    write_http,
};

use self::{
    relay_attempts::Attempts,
    tcp::{Frame, SplitIo, TcpExit},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const PROBE_TIMEOUT: Duration = Duration::from_secs(25);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(4);
const ABORT_TIMEOUT: Duration = Duration::from_millis(100);
const FRAME_PAYLOAD_BYTES: usize = MAX_DATAGRAM_BYTES + 32;
const HTTP_HEADER_BYTES: usize = 2048;
const TCP_SOCKET_BYTES: usize = 8 * 1024;
const TLS_WRITE_BYTES: usize = 1536;

enum StandbyBuffer {
    Internal(RouteBuffer),
    #[cfg(feature = "xiao-psram-windows")]
    External(crate::psram_windows::StandbyLease),
}

impl StandbyBuffer {
    fn lease() -> Option<Self> {
        #[cfg(feature = "xiao-psram-windows")]
        if let Some(buffer) = crate::psram_windows::StandbyLease::take() {
            return Some(Self::External(buffer));
        }
        RouteBuffer::lease().map(Self::Internal)
    }

    fn bytes(&mut self) -> &mut [u8] {
        match self {
            Self::Internal(buffer) => buffer.bytes(),
            #[cfg(feature = "xiao-psram-windows")]
            Self::External(buffer) => buffer.bytes(),
        }
    }
}

fn is_service_payload(data: &[u8]) -> bool {
    // The smallest supported inner IPv4/TCP packet needs 40 bytes plus
    // WireGuard's 32 bytes of transport overhead. An empty keepalive never
    // creates demand for a proxy session.
    (72..=MAX_TRANSPORT_DATAGRAM_BYTES).contains(&data.len()) && data.starts_with(&[4, 0, 0, 0])
}

struct Relay {
    region: RegionId,
    host: String<253>,
    cert_name: String<253>,
    ipv4: DerpIpv4,
    port: u16,
}

impl Relay {
    fn peer_region(map: &MapSnapshot, peer_ip: Ipv4Addr, unix: u64) -> Option<RegionId> {
        let peer = map.peer_for_ipv4(peer_ip, unix)?;
        peer.home_derp.or_else(|| map.node()?.home_derp)
    }

    fn nodes(map: &MapSnapshot, region: RegionId) -> &[DerpNode] {
        map.derp_regions()
            .iter()
            .find(|entry| entry.id == region)
            .map_or(&[], |entry| entry.nodes.as_slice())
    }

    fn candidates(map: &MapSnapshot, region: RegionId) -> impl Iterator<Item = Option<Self>> + '_ {
        Self::nodes(map, region)
            .iter()
            .map(move |node| Self::from_node(region, node))
    }

    fn is_current(&self, map: &MapSnapshot) -> bool {
        Self::nodes(map, self.region).iter().any(|node| {
            !node.stun_only
                && node.ipv4 == self.ipv4
                && node.host_name.as_str() == self.host.as_str()
                && Self::cert_name(node) == self.cert_name.as_str()
                && Self::port(node) == self.port
        })
    }

    fn cert_name(node: &DerpNode) -> &str {
        let name = node.cert_name.as_str();
        if name.is_empty() {
            node.host_name.as_str()
        } else {
            name
        }
    }

    const fn port(node: &DerpNode) -> u16 {
        if node.derp_port == 0 {
            443
        } else {
            node.derp_port
        }
    }

    fn from_node(region: RegionId, node: &DerpNode) -> Option<Self> {
        if node.stun_only || node.ipv4 == DerpIpv4::Disabled {
            return None;
        }
        let host = node.host_name.as_str();
        let _ = DnsName::try_from(host).ok()?;
        Some(Self {
            region,
            host: String::try_from(host).ok()?,
            cert_name: String::try_from(Self::cert_name(node)).ok()?,
            ipv4: node.ipv4,
            port: Self::port(node),
        })
    }
}

#[allow(
    clippy::large_futures,
    reason = "Fixed connection and packet buffers live in the statically allocated Embassy task."
)]
pub async fn probe(
    stack: Stack<'_>,
    identity: &DeviceIdentity,
    live: &LiveMap,
    time: (u64, Instant),
    peer_ip: Ipv4Addr,
) -> Result<(), &'static str> {
    let mut seed = Zeroizing::new([0; 32]);
    HardwareEntropy.fill(seed.as_mut()).map_err(|_| "entropy")?;
    let discovery = Discovery::new(*seed).map_err(|_| "entropy")?;
    drop(seed);
    let now = live.clock(time, clock);
    let mut peer = None;
    live.with_snapshot(|map| {
        Peer::init_in(&mut peer, map, *identity.node_private_key(), peer_ip, now)
    })
    .ok_or("DERP map")?
    .map_err(|_| "DERP peer")?;
    let peer = peer.as_mut().ok_or("DERP peer")?;
    #[cfg(feature = "xiao-kem-workspace")]
    super::attach_kem_workspace(peer);
    #[cfg(not(feature = "headless-xiao"))]
    peer.track_traffic(&traffic::COUNTERS);
    let route = RouteContext {
        stack,
        identity,
        live,
        time,
    };
    run_probe(route, peer, &discovery, Goal::Echo(Mode::Connect), route).await
}

/// Check the current session over DERP without starting or accepting a new handshake.
#[allow(
    clippy::large_futures,
    reason = "Fixed connection and packet buffers live in the statically allocated Embassy task."
)]
pub(super) async fn probe_with_peer(
    stack: Stack<'_>,
    identity: &DeviceIdentity,
    live: &LiveMap,
    time: (u64, Instant),
    peer: &mut Peer,
    discovery: &Discovery,
) -> Result<(), &'static str> {
    let route = RouteContext {
        stack,
        identity,
        live,
        time,
    };
    run_probe(route, peer, discovery, Goal::Echo(Mode::Established), route).await
}

#[allow(
    clippy::large_futures,
    reason = "The selected route has bounded buffers in the static task."
)]
pub(super) async fn serve(
    config: tunnel::Config<'_>,
    packets: &mut TunnelPort<'_>,
) -> Result<(), &'static str> {
    let mut peer = None;
    direct::init_peer(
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
        generated = direct::new_discovery()?;
        &generated
    };
    let peer = peer.as_mut().ok_or("direct peer")?;
    config.check(peer)?;
    let mut probe = pin!(run_probe(
        config.into(),
        peer,
        discovery,
        Goal::Tcp(config, packets),
        config.publication,
    ));
    poll_fn(|cx| poll_phase(probe.as_mut(), cx)).await
}

enum Goal<'a, 'packet> {
    Echo(Mode),
    Tcp(tunnel::Config<'a>, &'a mut TunnelPort<'packet>),
}

#[derive(Clone, Copy)]
enum Mode {
    Connect,
    Established,
}

#[allow(
    clippy::too_many_lines,
    reason = "Relay authentication, publication and the two stream halves borrow the same connection."
)]
async fn run_probe(
    RouteContext {
        stack,
        identity,
        live,
        time,
    }: RouteContext<'_>,
    peer: &mut Peer,
    discovery: &Discovery,
    goal: Goal<'_, '_>,
    publisher: impl PublishNetwork,
) -> Result<(), &'static str> {
    esp_println::println!("TAILTEC DERP START");
    let now = live.clock(time, clock);
    let autonomous = matches!(&goal, Goal::Tcp(config, _) if config.activity.is_some());
    let (region, peer_disco) = live
        .with_snapshot(|map| {
            if !peer.is_current(map, now) {
                return Err("DERP peer");
            }
            let peer_ip = peer.peer_ip();
            let home = map.node().and_then(|node| node.home_derp);
            let preferred_home = home.filter(|&region| {
                autonomous && Relay::candidates(map, region).any(|relay| relay.is_some())
            });
            let region = preferred_home
                .or_else(|| Relay::peer_region(map, peer_ip, now.unix_secs))
                .ok_or("DERP region")?;
            let peer_disco = map
                .peer_for_ipv4(peer_ip, now.unix_secs)
                .and_then(|peer| peer.disco_key)
                .ok_or("DERP peer discovery")?;
            Ok((region, peer_disco))
        })
        .ok_or("DERP map")??;
    let disco = discovery
        .channel(peer_disco)
        .map_err(|_| "DERP peer discovery")?;

    let mut rx = [0; TCP_SOCKET_BYTES];
    let mut tx = [0; TCP_SOCKET_BYTES];
    let mut tls_tx = [0; TLS_WRITE_BYTES];
    let mut frame = Frame::new();
    let mut attempts = Attempts::default();
    loop {
        let now = live.clock(time, clock);
        let (relay, next) = live
            .with_snapshot(|map| {
                if !peer.is_current(map, now)
                    || map
                        .peer_for_ipv4(peer.peer_ip(), now.unix_secs)
                        .and_then(|peer| peer.disco_key)
                        != Some(peer_disco)
                {
                    return Err("DERP map changed");
                }
                attempts
                    .next(Relay::candidates(map, region))
                    .ok_or_else(|| attempts.error())
            })
            .ok_or("DERP map")??;
        attempts = next;
        esp_println::println!(
            "TAILTEC DERP RELAY TRY region={} node={}",
            region,
            attempts.number()
        );
        let deadline = Instant::now().checked_add(CONNECT_TIMEOUT).ok_or("time")?;
        let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
        if let Err(error) = with_deadline(deadline, dial(stack, &relay, &mut socket))
            .await
            .map_err(|_| "DERP connect timeout")
            .flatten()
        {
            record_relay_failure(&mut socket, error).await;
            attempts = attempts.failed(error);
            continue;
        }
        esp_println::println!("TAILTEC DERP TCP OPEN");
        let (reader, writer) = socket.split();
        let reader = Mutex::<NoopRawMutex, _>::new(reader);
        let writer = Mutex::<NoopRawMutex, _>::new(writer);
        let io = SplitIo::new(&reader, &writer);
        let mut tls_rx = tls_read_buffer()?;
        let mut connection_slot = Some(TlsConnection::<_, Aes128GcmSha256>::new(
            io,
            tls_rx.tls_bytes()?,
            &mut tls_tx,
        ));
        let connection = connection_slot.as_mut().ok_or("DERP TLS connection")?;
        let session = {
            let mut establish = pin!(authenticate_connection(
                connection,
                &relay,
                live.clock(time, clock).unix_secs,
                identity,
                &mut frame.body,
            ));
            with_deadline(deadline, poll_fn(|cx| poll_phase(establish.as_mut(), cx)))
                .await
                .map_err(|_| "DERP connect timeout")
                .flatten()
        };
        let session = match session {
            Ok(session) => session,
            Err(error) => {
                let _ = connection_slot.take();
                drop(reader);
                drop(writer);
                drop(tls_rx);
                record_relay_failure(&mut socket, error).await;
                attempts = attempts.failed(error);
                continue;
            }
        };

        let mut udp_buffers = if autonomous {
            StandbyBuffer::lease()
        } else {
            None
        };
        #[cfg(feature = "xiao-psram-windows")]
        let mut metadata = StandbyMetadata::<{ direct::BURST_TX_SLOTS }>::new();
        #[cfg(not(feature = "xiao-psram-windows"))]
        let mut metadata: StandbyMetadata = StandbyMetadata::new();
        let mut udp = match (&goal, udp_buffers.as_mut()) {
            (Goal::Tcp(config, _), Some(buffers)) => {
                let mut open = pin!(Standby::open(
                    stack,
                    metadata.buffers(),
                    buffers.bytes(),
                    *config,
                    peer
                ));
                poll_fn(|cx| poll_phase(open.as_mut(), cx)).await
            }
            (Goal::Tcp(..) | Goal::Echo(_), _) => None,
        };
        if udp.is_some() {
            esp_println::println!("TAILTEC UDP STANDBY READY");
        }

        {
            let mut publication = pin!(publisher.publish(LocalNetworkInfo {
                endpoint: udp.as_ref().map(|udp| udp.local),
                stun_endpoint: udp.as_ref().and_then(|udp| udp.external),
                preferred_derp: Some(relay.region),
                disco_key: Some(*discovery.public_key()),
            }));
            poll_fn(|cx| poll_phase(publication.as_mut(), cx)).await?;
        }
        esp_println::println!("TAILTEC DERP AUTHENTICATED");

        let (mode, service_port) = match &goal {
            Goal::Echo(mode) => (*mode, None),
            Goal::Tcp(config, _) => (Mode::Connect, Some(config.service_port)),
        };
        let mut probe = RelayProbe {
            relay: &relay,
            peer,
            live,
            mode,
            service_port,
            time,
            session: &session,
            disco,
            discovery,
            autonomous,
            local_node_key: identity.node_public_key(),
            route: Route::new(Path::Derp),
        };
        let result = match goal {
            Goal::Echo(_) => {
                // Cancellation discards the entire connection, including partial TLS records.
                let mut exchange = pin!(probe.exchange(connection, &mut frame.body));
                with_timeout(
                    PROBE_TIMEOUT,
                    poll_fn(|cx| poll_phase(exchange.as_mut(), cx)),
                )
                .await
                .map_err(|_| "DERP peer timeout")?
            }
            Goal::Tcp(config, packets) => {
                // Flushing a frame publishes the TLS record to the TCP send queue.
                // Only authenticated tunnel traffic uses this pipelined policy.
                connection.set_flush_policy(FlushPolicy::Relaxed);
                let exit = {
                    let (reader, writer) = connection.split();
                    let mut service = pin!(probe.serve_tcp(
                        reader,
                        writer,
                        &mut frame,
                        config,
                        packets,
                        udp.as_mut()
                    ));
                    poll_fn(|cx| poll_phase(service.as_mut(), cx)).await?
                };
                match exit {
                    TcpExit::Complete => {
                        drop(probe);
                        let mut closing = pin!(close_transport(&mut connection_slot));
                        poll_fn(|cx| poll_phase(closing.as_mut(), cx)).await
                    }
                    TcpExit::RelayLost => {
                        // Neither half may outlive the failed transport, especially
                        // after a canceled partial TLS record.
                        let _ = connection_slot.take();
                        drop(reader);
                        drop(writer);
                        socket.abort();
                        drop(tls_rx);
                        let mut direct = pin!(probe.continue_direct(config, packets, udp.as_mut()));
                        // Give the runner a bounded chance to send the TCP reset
                        // while the independently polled direct transfer continues.
                        let result = select(
                            with_timeout(ABORT_TIMEOUT, socket.flush()),
                            poll_fn(|cx| poll_phase(direct.as_mut(), cx)),
                        )
                        .await;
                        drop(socket);
                        esp_println::println!("TAILTEC DERP TRANSPORT RELEASED");
                        return match result {
                            Either::First(_) => poll_fn(|cx| poll_phase(direct.as_mut(), cx)).await,
                            Either::Second(result) => result,
                        };
                    }
                }
            }
        };
        drop(udp);
        drop(udp_buffers);
        drop(tls_rx);
        return result;
    }
}

async fn record_relay_failure(socket: &mut TcpSocket<'_>, error: &'static str) {
    esp_println::println!("TAILTEC DERP RELAY FAIL {}", error);
    socket.abort();
    let _ = with_timeout(ABORT_TIMEOUT, socket.flush()).await;
}

async fn authenticate_connection(
    connection: &mut TlsConnection<'_, SplitIo<'_, '_>, Aes128GcmSha256>,
    relay: &Relay,
    unix_seconds: u64,
    identity: &DeviceIdentity,
    frame: &mut [u8],
) -> Result<Session, &'static str> {
    {
        let mut tls = pin!(open_tls(connection, relay, unix_seconds));
        poll_fn(|cx| poll_phase(tls.as_mut(), cx)).await?;
    }
    upgrade(connection, relay).await?;
    esp_println::println!("TAILTEC DERP HTTP UPGRADED");
    let session = authenticate(connection, identity, frame).await?;
    esp_println::println!("TAILTEC DERP SERVER INFO VERIFIED");
    write_frame(connection, Kind::NotePreferred, &[1]).await?;
    Ok(session)
}

// Keep the TLS setup and the active relay in separate synchronous poll frames.
#[inline(never)]
fn poll_phase<F: Future>(future: Pin<&mut F>, cx: &mut Context<'_>) -> Poll<F::Output> {
    future.poll(cx)
}

async fn close_transport(
    connection: &mut Option<TlsConnection<'_, SplitIo<'_, '_>, Aes128GcmSha256>>,
) -> Result<(), &'static str> {
    let connection = connection.take().ok_or("DERP TLS connection")?;
    // Close emits close_notify and flushes the underlying transport.
    with_timeout(CLOSE_TIMEOUT, connection.close())
        .await
        .map_err(|_| "DERP close timeout")?
        .map(|_| ())
        .map_err(|_| "DERP close")
}

async fn dial(
    stack: Stack<'_>,
    relay: &Relay,
    socket: &mut TcpSocket<'_>,
) -> Result<(), &'static str> {
    let address = match relay.ipv4 {
        DerpIpv4::Address(ip) => {
            esp_println::println!("TAILTEC DERP ADDRESS MAP IPV4");
            IpAddress::Ipv4(ip)
        }
        DerpIpv4::Dns => {
            let ip = stack
                .dns_query(relay.host.as_str(), DnsQueryType::A)
                .await
                .map_err(|_| "DERP DNS")?
                .first()
                .copied()
                .ok_or("DERP DNS")?;
            esp_println::println!("TAILTEC DERP ADDRESS DNS A");
            ip
        }
        DerpIpv4::Disabled => return Err("DERP IPv4"),
    };
    socket
        .connect((address, relay.port))
        .await
        .map_err(|_| "DERP TCP")
}

async fn open_tls(
    connection: &mut TlsConnection<'_, impl Read + Write, Aes128GcmSha256>,
    relay: &Relay,
    unix_seconds: u64,
) -> Result<(), &'static str> {
    let heap = esp_alloc::HEAP.stats();
    esp_println::println!(
        "TAILTEC DERP TLS START free={} peak_since_boot={}",
        heap.size.saturating_sub(heap.current_usage),
        heap.max_usage
    );
    let mut provider =
        Provider::for_relay(unix_seconds, relay.host.as_str(), relay.cert_name.as_str())?;
    let config = TlsConfig::new()
        .enable_rsa_signatures()
        .with_server_name(relay.host.as_str());
    connection
        .open(TlsContext::new(&config, &mut provider))
        .await
        .map_err(|error| {
            esp_println::println!("TAILTEC DERP TLS {:?}", error);
            "DERP TLS"
        })?;
    if !provider.verifier.authenticated {
        return Err("DERP TLS authentication");
    }
    esp_println::println!("TAILTEC DERP TLS VERIFIED free={}", esp_alloc::HEAP.free());
    Ok(())
}

async fn upgrade(
    connection: &mut (impl BufRead + Write),
    relay: &Relay,
) -> Result<(), &'static str> {
    let mut request = String::<512>::new();
    write!(request, "GET /derp HTTP/1.1\r\nHost: {}", relay.host)
        .map_err(|_| "DERP HTTP request")?;
    if relay.port != 443 {
        write!(request, ":{}", relay.port).map_err(|_| "DERP HTTP request")?;
    }
    request
        .push_str("\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n")
        .map_err(|_| "DERP HTTP request")?;
    write_http(connection, request.as_bytes()).await?;
    connection.flush().await.map_err(|_| "DERP HTTP flush")?;
    read_upgrade(connection).await
}

async fn read_upgrade(connection: &mut impl BufRead) -> Result<(), &'static str> {
    let mut accumulated = Vec::<u8, HTTP_HEADER_BYTES>::new();
    loop {
        let bytes = connection.fill_buf().await.map_err(|_| "DERP HTTP read")?;
        if bytes.is_empty() {
            return Err("DERP HTTP truncated");
        }
        let old_len = accumulated.len();
        let take = bytes.len().min(HTTP_HEADER_BYTES.saturating_sub(old_len));
        accumulated
            .extend_from_slice(bytes.get(..take).ok_or("DERP HTTP headers")?)
            .map_err(|_| "DERP HTTP headers")?;
        if let Some(header_end) = check_upgrade(&accumulated)? {
            connection.consume(header_end.checked_sub(old_len).ok_or("DERP HTTP headers")?);
            return Ok(());
        }
        if take == 0 {
            return Err("DERP HTTP limit");
        }
        connection.consume(take);
    }
}

fn check_upgrade(bytes: &[u8]) -> Result<Option<usize>, &'static str> {
    let mut headers = [httparse::EMPTY_HEADER; 16];
    let mut response = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(end) = response.parse(bytes).map_err(|_| "DERP HTTP headers")?
    else {
        return Ok(None);
    };
    if response.version != Some(1) || response.code != Some(101) {
        return Err("DERP HTTP status");
    }
    let mut upgrade = false;
    let mut connection = false;
    for header in response.headers {
        if header.name.eq_ignore_ascii_case("Upgrade") {
            if upgrade || !header.value.trim_ascii().eq_ignore_ascii_case(b"DERP") {
                return Err("DERP HTTP upgrade");
            }
            upgrade = true;
        } else if header.name.eq_ignore_ascii_case("Connection") {
            connection |= header
                .value
                .split(|&byte| byte == b',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"));
        } else if header.name.eq_ignore_ascii_case("Transfer-Encoding")
            || header.name.eq_ignore_ascii_case("Content-Length")
        {
            return Err("DERP HTTP headers");
        }
    }
    if !(upgrade && connection) {
        return Err("DERP HTTP upgrade");
    }
    Ok(Some(end))
}

async fn authenticate(
    connection: &mut (impl Read + Write),
    identity: &DeviceIdentity,
    frame: &mut [u8],
) -> Result<Session, &'static str> {
    let header = read_header(connection).await?;
    if header.kind() != Kind::ServerKey {
        return Err("DERP greeting");
    }
    let key = read_payload(connection, header, frame)
        .await?
        .ok_or("DERP greeting")?;
    let mut nonce = [0; 24];
    HardwareEntropy.fill(&mut nonce).map_err(|_| "entropy")?;
    let private = StaticSecret::from(*identity.node_private_key());
    let (handshake, client) = Handshake::start(&private, key, nonce).map_err(|_| "DERP key")?;
    write_http(connection, &client).await?;
    connection.flush().await.map_err(|_| "DERP flush")?;
    let header = read_header(connection).await?;
    if header.kind() != Kind::ServerInfo {
        return Err("DERP server info");
    }
    let info = read_payload(connection, header, frame)
        .await?
        .ok_or("DERP server info")?;
    handshake.finish(info).map_err(|_| "DERP authentication")
}

async fn read_header(connection: &mut impl Read) -> Result<Header, &'static str> {
    let mut bytes = [0; HEADER_BYTES];
    connection
        .read_exact(&mut bytes)
        .await
        .map_err(|_| "DERP header")?;
    Header::decode(bytes).map_err(|_| "DERP frame length")
}

async fn read_payload<'a>(
    connection: &mut impl Read,
    header: Header,
    frame: &'a mut [u8],
) -> Result<Option<&'a mut [u8]>, &'static str> {
    let mut left = usize::try_from(header.payload_bytes()).map_err(|_| "DERP frame length")?;
    if left <= frame.len() {
        let output = frame.get_mut(..left).ok_or("DERP frame length")?;
        connection
            .read_exact(output)
            .await
            .map_err(|_| "DERP read")?;
        return Ok(Some(output));
    }
    // Oversized datagrams and unknown frame types are drained using the same
    // bounded scratch buffer before reading the next header.
    while left != 0 {
        let count = left.min(frame.len());
        let output = frame
            .get_mut(..count)
            .filter(|slice| !slice.is_empty())
            .ok_or("DERP frame length")?;
        connection
            .read_exact(output)
            .await
            .map_err(|_| "DERP read")?;
        left = left.saturating_sub(count);
    }
    Ok(None)
}

async fn write_frame(
    connection: &mut impl Write,
    kind: Kind,
    payload: &[u8],
) -> Result<(), &'static str> {
    let header = Header::new(kind, payload.len()).map_err(|_| "DERP write length")?;
    write_http(connection, &header.encode()).await?;
    write_http(connection, payload).await?;
    connection.flush().await.map_err(|_| "DERP flush")
}

struct RelayProbe<'a> {
    relay: &'a Relay,
    peer: &'a mut Peer,
    mode: Mode,
    service_port: Option<u16>,
    live: &'a LiveMap,
    time: (u64, Instant),
    session: &'a Session,
    disco: Channel,
    discovery: &'a Discovery,
    autonomous: bool,
    local_node_key: [u8; 32],
    route: Route,
}

impl RelayProbe<'_> {
    fn open_datagram<'output>(
        &mut self,
        sender: &[u8; 32],
        data: &[u8],
        output: &'output mut [u8],
    ) -> Result<Result<Ingress<'output>, Error>, &'static str> {
        let opened = self.with_current(|peer, snapshot, now| {
            peer.decapsulate(
                snapshot,
                now,
                Source::Derp { sender },
                data,
                output,
                &mut HardwareEntropy,
            )
        })?;
        #[cfg(not(feature = "headless-xiao"))]
        if matches!(
            opened,
            Ok(Ingress::Data(_) | Ingress::HandshakeComplete | Ingress::Keepalive)
        ) {
            self.route.confirm();
        }
        Ok(opened)
    }

    fn with_current<T>(
        &mut self,
        operate: impl FnOnce(&mut Peer, &MapSnapshot, tailtec_core::wireguard::Now) -> T,
    ) -> Result<T, &'static str> {
        let now = self.live.clock(self.time, clock);
        self.live
            .with_snapshot(|map| {
                if !self.peer.is_current(map, now)
                    || !self.relay.is_current(map)
                    || (!self.autonomous
                        && Relay::peer_region(map, self.peer.peer_ip(), now.unix_secs)
                            != Some(self.relay.region))
                    || map
                        .peer_for_ipv4(self.peer.peer_ip(), now.unix_secs)
                        .and_then(|peer| peer.disco_key)
                        .as_ref()
                        != Some(self.disco.remote_key())
                {
                    return Err("DERP map changed");
                }
                if self.service_port.is_some_and(|port| {
                    let (key, remote, local, now) = (
                        self.peer.key(),
                        self.peer.peer_ip(),
                        self.peer.local_ip(),
                        now.unix_secs,
                    );
                    if self.autonomous {
                        !map.permits_owner_tcp(key, remote, local, port, now)
                    } else {
                        !map.permits_inbound_tcp(key, remote, local, port, now)
                    }
                }) {
                    return Err("TCP tunnel policy");
                }
                Ok(operate(self.peer, map, now))
            })
            .ok_or("DERP map")?
    }

    #[inline(never)]
    fn select_tcp_peer(
        &mut self,
        config: tunnel::Config<'_>,
        sender: &[u8; 32],
        data: &[u8],
        scratch: &mut [u8],
    ) -> Result<Admission, &'static str> {
        if sender == self.peer.key() {
            return Ok(Admission::Selected);
        }
        let Some(activity) = config.activity else {
            return Ok(Admission::Ignore);
        };
        let discovery = is_discovery(data);
        let service_payload = is_service_payload(data);
        let needs_session = service_payload
            || matches!(
                peek_tailscale(data),
                Ok(PacketKind::HandshakeInitiation { .. })
            );
        // DERP authenticates the sender and WireGuard verifies the plaintext.
        // A discovery ping only gets a pong and never evicts the chosen peer.
        if !(discovery || needs_session && activity.idle_since().is_some()) {
            return Ok(Admission::Ignore);
        }
        let now = config.live.clock(config.time, clock);
        self.live
            .with_snapshot(|map| {
                if !self.peer.is_current(map, now) {
                    return Err("DERP map changed");
                }
                let Some(node) = map.peer(sender) else {
                    return Ok(Admission::Ignore);
                };
                if !discovery
                    && !service_payload
                    && !is_handshake_initiation_for(data, node.capability_version)
                {
                    return Ok(Admission::Ignore);
                }
                let ip = node.addresses.as_slice().iter().find_map(|prefix| {
                    let IpAddr::V4(ip) = prefix.address() else {
                        return None;
                    };
                    map.permits_owner_tcp(
                        sender,
                        ip,
                        config.local_ip,
                        config.service_port,
                        now.unix_secs,
                    )
                    .then_some(ip)
                });
                let Some((ip, disco)) = ip.zip(node.disco_key) else {
                    return Ok(Admission::Ignore);
                };
                if ip == self.peer.peer_ip() {
                    return Ok(Admission::Ignore);
                }
                let Ok(channel) = self.discovery.channel(disco) else {
                    return Ok(Admission::Ignore);
                };
                if discovery {
                    return match channel.open(data, scratch) {
                        Ok(DiscoveryMessage::Ping {
                            transaction,
                            node_key,
                        }) if node_key.as_ref().is_none_or(|key| key == sender) => {
                            self.relay_pong(&channel, transaction).map(Admission::Pong)
                        }
                        _ => Ok(Admission::Ignore),
                    };
                }
                if self
                    .peer
                    .rebind(map, *config.identity.node_private_key(), ip, now)
                    .is_err()
                {
                    return Ok(Admission::Ignore);
                }
                self.disco = channel;
                activity.select_peer(ip);
                activity.packet();
                Ok(Admission::Selected)
            })
            .ok_or("DERP map")?
    }

    async fn exchange(
        &mut self,
        connection: &mut (impl Read + Write),
        frame: &mut [u8],
    ) -> Result<(), &'static str> {
        let mut token = [0; 16];
        HardwareEntropy.fill(&mut token).map_err(|_| "entropy")?;
        let echo = EchoProbe::new(self.peer, token);
        let mut wg = [0; MAX_DATAGRAM_BYTES];
        let mut plaintext = [0; MAX_TRANSPORT_DATAGRAM_BYTES];
        let mut transaction = [0; 12];
        HardwareEntropy
            .fill(&mut transaction)
            .map_err(|_| "entropy")?;
        self.announce(connection, transaction).await?;
        let mut started = false;

        loop {
            let header = read_header(connection).await?;
            let Some(body) = read_payload(connection, header, frame).await? else {
                continue;
            };
            match self
                .session
                .receive(header, body)
                .map_err(|_| "DERP frame")?
            {
                Received::Ping(ping) => write_frame(connection, Kind::Pong, &ping).await?,
                Received::Restarting => return Err("DERP restarting"),
                Received::PeerGone(peer) if peer == self.peer.key() => {
                    return Err("DERP peer gone");
                }
                Received::Packet { sender, data } => {
                    if sender != self.peer.key() {
                        continue;
                    }
                    if is_discovery(data) {
                        if self
                            .handle_discovery(connection, data, &mut plaintext, transaction)
                            .await?
                            && !started
                        {
                            esp_println::println!("TAILTEC DERP DISCOVERY");
                            self.send_echo(connection, &echo, echo.request(), &mut wg)
                                .await?;
                            started = true;
                        }
                        continue;
                    }
                    if matches!(self.mode, Mode::Established) && !data.starts_with(&[4, 0, 0, 0]) {
                        continue;
                    }
                    let input = self.open_datagram(sender, data, &mut wg)?;
                    match input {
                        Ok(Ingress::Reply(reply)) => self.send(connection, reply).await?,
                        Ok(Ingress::HandshakeComplete) => {
                            esp_println::println!("TAILTEC DERP WG");
                            self.send_echo(connection, &echo, echo.request(), &mut wg)
                                .await?;
                        }
                        Ok(Ingress::Data(packet)) if echo.matches_reply(packet) => return Ok(()),
                        Ok(Ingress::Data(packet)) => {
                            if let Some(reply) = echo_reply(packet, &mut plaintext) {
                                self.send_echo(connection, &echo, reply, &mut wg).await?;
                            }
                        }
                        Ok(Ingress::Keepalive | Ingress::Idle) | Err(_) => {}
                    }
                }
                _ => {}
            }
        }
    }

    async fn announce(
        &mut self,
        connection: &mut impl Write,
        transaction: [u8; 12],
    ) -> Result<(), &'static str> {
        // Control may acknowledge the update just before the peer receives the
        // new discovery key. Retry briefly without interrupting a TLS read.
        for attempt in 0..3 {
            if attempt != 0 {
                Timer::after_millis(400).await;
            }
            let mut nonce = [0; 24];
            HardwareEntropy.fill(&mut nonce).map_err(|_| "entropy")?;
            let ping = self
                .disco
                .ping(nonce, transaction, &self.local_node_key)
                .map_err(|_| "DERP discovery")?;
            self.send(connection, &ping).await?;
        }
        Ok(())
    }

    async fn handle_discovery(
        &mut self,
        connection: &mut impl Write,
        data: &[u8],
        scratch: &mut [u8],
        expected: [u8; 12],
    ) -> Result<bool, &'static str> {
        self.with_current(|_, _, _| ())?;
        match self.disco.open(data, scratch) {
            Ok(DiscoveryMessage::Ping {
                transaction,
                node_key,
            }) if node_key.as_ref().is_none_or(|key| key == self.peer.key()) => {
                let pong = self.relay_pong(&self.disco, transaction)?;
                self.send(connection, &pong).await?;
                Ok(false)
            }
            Ok(DiscoveryMessage::Pong { transaction, .. }) => Ok(transaction == expected),
            _ => Ok(false),
        }
    }

    fn relay_pong(
        &self,
        channel: &Channel,
        transaction: [u8; 12],
    ) -> Result<[u8; PONG_BYTES], &'static str> {
        let port = u16::try_from(self.relay.region).map_err(|_| "DERP discovery region")?;
        let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 3, 3, 40), port));
        let mut nonce = [0; 24];
        HardwareEntropy.fill(&mut nonce).map_err(|_| "entropy")?;
        channel
            .pong(nonce, transaction, observed)
            .map_err(|_| "DERP discovery")
    }

    async fn send_echo(
        &mut self,
        connection: &mut impl Write,
        check: &EchoProbe,
        echo: &[u8],
        wg: &mut [u8],
    ) -> Result<(), &'static str> {
        let encoded = self.with_current(|peer, map, now| {
            if !check.permitted(map, peer, now) {
                return Err("DERP policy");
            }
            peer.encapsulate(map, now, echo, wg, &mut HardwareEntropy)
                .map_err(|_| "DERP WireGuard send")
        })??;
        if matches!(self.mode, Mode::Established)
            && matches!(encoded, Encapsulated::HandshakeInitiation(_))
        {
            return Err("DERP session changed");
        }
        let datagram = traffic::datagram(&encoded, echo.len());
        self.send(connection, datagram.data).await?;
        #[cfg(not(feature = "headless-xiao"))]
        datagram.sent();
        Ok(())
    }

    async fn send(
        &mut self,
        connection: &mut impl Write,
        datagram: &[u8],
    ) -> Result<(), &'static str> {
        let destination = self.with_current(|peer, _, _| *peer.key())?;
        self.send_to(connection, &destination, datagram).await
    }

    async fn send_to(
        &self,
        connection: &mut impl Write,
        destination: &[u8; 32],
        datagram: &[u8],
    ) -> Result<(), &'static str> {
        let header = self
            .session
            .send_header(datagram.len())
            .map_err(|_| "DERP write length")?;
        write_http(connection, &header).await?;
        write_http(connection, destination).await?;
        write_http(connection, datagram).await?;
        connection.flush().await.map_err(|_| "DERP flush")
    }
}

enum Admission {
    Ignore,
    Selected,
    Pong([u8; PONG_BYTES]),
}
