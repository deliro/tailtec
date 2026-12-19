use core::{
    future::{Future, pending, poll_fn},
    net::Ipv4Addr,
    pin::{Pin, pin},
    task::{Context, Poll},
};

use embassy_futures::{
    join::join,
    select::{Either, select},
};
use embassy_net::{Config, Ipv4Cidr, Stack, StackResources, StaticConfigV4};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::{Duration, Instant, Timer};
use tailtec_core::{
    disco::Discovery,
    virtual_ip::{Ingress, Stats, VirtualIp},
};

use crate::{
    control::{
        direct::{TCP_RECEIVE_BURST, clock},
        map::LiveMap,
        socks_rx_buffer, tunnel,
    },
    identity::DeviceIdentity,
    net_runner::RunnerPoll,
    network_status::SOCKS_CAPACITY,
    socks5,
    tcp_echo::Echo,
};

// The first lane has room for the full overlay burst in either direction.
const PRIMARY_RX_BYTES: usize = 16 * 1024;
const PRIMARY_TX_BYTES: usize = 16 * 1024;
const PRIMARY_OVERLAY_TX_BYTES: usize = 24 * 1024;
const CONCURRENT_PHYSICAL_BYTES: usize = 7 * 1024;
const CONCURRENT_OVERLAY_BYTES: usize = 9 * 1024;
const PEER_IDLE: Duration = Duration::from_secs(20);
#[cfg(feature = "headless-xiao")]
pub const ADMIN_SOCKETS: usize = crate::admin::enabled() as usize;
#[cfg(not(feature = "headless-xiao"))]
pub const ADMIN_SOCKETS: usize = 0;
pub use tailtec_core::socks5::PORT as SOCKS_PORT;
pub const SOCKS_PEER_IDLE: &str = "SOCKS peer idle";

#[derive(Clone, Copy)]
pub enum Service {
    Echo { recovery: bool },
    Socks(SocksMode),
}

#[derive(Clone, Copy)]
pub enum SocksMode {
    Standard,
    Negative,
    Concurrent,
    Autonomous,
}

#[derive(Clone, Copy)]
pub struct Bench<'a> {
    pub port: u16,
    pub service: Service,
    pub path: tunnel::Mode,
    pub discovery: Option<&'a Discovery>,
    pub splice: &'static embassy_net::tcp::TcpSplice,
}

enum Outcome {
    Echo(usize),
    Socks,
}

#[allow(
    clippy::large_futures,
    reason = "Both network stacks and bounded transmission buffers live in the static local task."
)]
#[allow(
    clippy::too_many_lines,
    reason = "The network runner, policy guard, and socket lease share the static task lifetime."
)]
pub async fn probe(
    outer: Stack<'_>,
    identity: &DeviceIdentity,
    live: &LiveMap,
    time: (u64, Instant),
    peer: Ipv4Addr,
    bench: Bench<'_>,
    overlay_poll: &mut RunnerPoll,
) -> Result<(), &'static str> {
    let (local, port) = choose_target(live, time, peer, bench.service, bench.port)?;
    let autonomous = matches!(bench.service, Service::Socks(SocksMode::Autonomous));
    crate::memory::report("tunnel-start");
    let mut link = VirtualIp::new();
    let path = match bench.path {
        tunnel::Mode::Direct => "UDP",
        tunnel::Mode::Derp => "DERP",
    };
    let receive_burst = match bench.path {
        tunnel::Mode::Direct => TCP_RECEIVE_BURST,
        // The bounded relay reader stops when the native queue fills,
        // propagating stream backpressure to the relay over TCP.
        tunnel::Mode::Derp => 8,
    };
    let result = {
        let activity = autonomous.then(|| socks5::Activity::new(peer, bench.splice));
        let activity = activity.as_ref();
        let admin_port = tunnel::admin_port(activity);
        let (device, packets) = link.split_with_receive_burst(receive_burst, |key, packet| {
            let now = live.clock(time, clock).unix_secs;
            let peer = activity.map_or(peer, socks5::Activity::peer);
            let destination = packet.get(22..24);
            let service = if destination == Some(port.to_be_bytes().as_slice()) {
                Some(port)
            } else {
                admin_port.filter(|port| destination == Some(port.to_be_bytes().as_slice()))
            };
            let authorized = packet.get(9) == Some(&6)
                && packet.get(12..16) == Some(peer.octets().as_slice())
                && service.is_some_and(|service| {
                    live.with_snapshot(|map| {
                        (!autonomous || map.permits_owner_tcp(key, peer, local, service, now))
                            && map.authorize_inbound_ipv4(key, packet, now).is_some()
                    })
                    .unwrap_or(false)
                });
            match (authorized, autonomous) {
                (true, true) => Ingress::AcceptWithTcpRetry,
                (true, false) => Ingress::Accept,
                (false, _) => Ingress::Drop,
            }
        });
        // DNS, the SOCKS listeners, and the optional XIAO admin socket share this stack.
        let mut resources =
            StackResources::<{ 1 + SOCKS_CAPACITY as usize + ADMIN_SOCKETS }>::new();
        let overlay_config = Config::ipv4_static(StaticConfigV4 {
            address: Ipv4Cidr::new(local, 32),
            // The stack emits raw IP and the tunnel independently permits only this peer.
            gateway: Some(peer),
            dns_servers: heapless::Vec::new(),
        });
        let seed = crate::wifi::random_seed();
        #[cfg(feature = "xiao-psram-cap32")]
        let mut overlay_slot = crate::psram_capacity::OVERLAY.lease();
        #[cfg(feature = "xiao-psram-cap32")]
        let mut extended = overlay_slot.as_mut().map(|slot| {
            crate::psram_capacity::place(
                slot.storage(),
                crate::psram_capacity::OverlayResources::new(),
            )
            .unwrap_or_else(|| crate::psram_capacity::fallback("overlay resource size"))
        });
        #[cfg(feature = "xiao-psram-cap32")]
        let (overlay, mut runner) = match extended.as_mut() {
            Some(extended) => embassy_net::new(device, overlay_config, extended.get_mut(), seed),
            None => embassy_net::new(device, overlay_config, &mut resources, seed),
        };
        #[cfg(not(feature = "xiao-psram-cap32"))]
        let (overlay, mut runner) = embassy_net::new(device, overlay_config, &mut resources, seed);
        esp_println::println!("TAILTEC BENCH OVERLAY");
        let publication = tunnel::Publication::new();
        let ready = Signal::<NoopRawMutex, ()>::new();
        let finish = Signal::<NoopRawMutex, ()>::new();
        let config = tunnel::Config {
            outer,
            identity,
            live,
            time,
            peer_ip: peer,
            local_ip: local,
            mode: bench.path,
            service_port: port,
            discovery: bench.discovery,
            activity,
            publication: &publication,
            ready: &ready,
            finish: &finish,
        };
        let service = run_application(
            &config,
            socks5::Config {
                outer,
                overlay,
                live,
                time,
                local_ip: local,
                peer_ip: peer,
                port,
                activity,
            },
            bench,
        );
        let tunnel = pin!(tunnel::serve(config, packets));
        let runner = pin!(runner.run());
        let service = pin!(service);
        drive_service(tunnel, runner, service, &finish, bench.path, overlay_poll).await
    };
    crate::memory::report("tunnel-end");
    report_metrics(link.stats());
    match result? {
        Outcome::Echo(count) => esp_println::println!("TAILTEC OK TCP {} bytes={}", path, count),
        Outcome::Socks => esp_println::println!("TAILTEC OK SOCKS {}", path),
    }
    Ok(())
}

#[allow(
    clippy::large_futures,
    reason = "Each benchmark uses bounded static task buffers shared with the long-running service."
)]
async fn run_application(
    route: &tunnel::Config<'_>,
    config: socks5::Config<'_>,
    bench: Bench<'_>,
) -> Result<Outcome, &'static str> {
    route
        .publication
        .run(route.outer, route.identity, route.live, route.time)
        .await;
    route.ready.wait().await;
    crate::memory::report("tunnel-ready");
    match bench.service {
        Service::Echo { recovery } => {
            let echo = Echo {
                local: config.local_ip,
                peer: config.peer_ip,
                port: config.port,
                time: config.time,
            };
            let count = echo
                .run(config.overlay, config.outer, config.live, recovery)
                .await?;
            Ok(Outcome::Echo(count))
        }
        Service::Socks(mode) => {
            if let Some(activity) = config.activity {
                activity.route_ready();
            }
            let sta = config
                .outer
                .config_v4()
                .ok_or("SOCKS DHCP")?
                .address
                .address();
            esp_println::println!("TAILTEC SOCKS STA {}", sta);
            let mut lease = socks_rx_buffer()?;
            let mut spare = if matches!(mode, SocksMode::Autonomous)
                && matches!(bench.path, tunnel::Mode::Direct)
            {
                lease.direct_fast_spare()
            } else {
                None
            };
            let overlay_window = lease.socks_bytes()?;
            let spare_bytes = spare
                .as_mut()
                .map(|(fast, compact)| {
                    Ok::<_, &'static str>((fast.socks_bytes()?, compact.bytes()))
                })
                .transpose()?;
            if !matches!(mode, SocksMode::Autonomous) {
                esp_println::println!("TAILTEC SOCKS OVERLAY RX bytes={}", overlay_window.len());
            }
            match mode {
                SocksMode::Standard | SocksMode::Negative => {
                    let mut service = pin!(serve_socks(
                        config,
                        matches!(mode, SocksMode::Negative),
                        overlay_window
                    ));
                    poll_fn(|cx| poll_one(service.as_mut(), cx)).await?;
                }
                SocksMode::Concurrent => {
                    let mut service = pin!(serve_concurrent(config, overlay_window));
                    poll_fn(|cx| poll_one(service.as_mut(), cx)).await?;
                }
                SocksMode::Autonomous => {
                    let mut service = pin!(socks5::serve_autonomous(
                        config,
                        overlay_window,
                        matches!(bench.path, tunnel::Mode::Direct),
                        spare_bytes,
                    ));
                    let lanes = poll_fn(|cx| poll_one(service.as_mut(), cx));
                    #[cfg(feature = "headless-xiao")]
                    let lanes = async {
                        let mut admin = pin!(crate::admin::serve(config));
                        let control = poll_fn(|cx| poll_one(admin.as_mut(), cx));
                        match select(lanes, control).await {
                            Either::First(result) => result,
                            Either::Second(never) => match never {},
                        }
                    };
                    match select(lanes, rotate_idle_peer(config, bench.path)).await {
                        Either::First(result) => result?,
                        Either::Second(()) => return Err(SOCKS_PEER_IDLE),
                    }
                }
            }
            drop(spare);
            drop(lease);
            Ok(Outcome::Socks)
        }
    }
}

async fn drive_service(
    mut tunnel: Pin<&mut impl Future<Output = Result<(), &'static str>>>,
    mut runner: Pin<&mut impl Future>,
    mut service: Pin<&mut impl Future<Output = Result<Outcome, &'static str>>>,
    finish: &Signal<NoopRawMutex, ()>,
    path: tunnel::Mode,
    runner_poll: &mut RunnerPoll,
) -> Result<Outcome, &'static str> {
    let mut completed = None;
    let runner_poll = runner_poll.lease();
    poll_fn(|cx| {
        runner_poll.defer();
        if let Poll::Ready(result) = profile_poll!(TUNNEL, {
            #[cfg(feature = "xiao-forward-profile")]
            let _scope = tailtec_core::wireguard::profile::tunnel_poll();
            poll_one(tunnel.as_mut(), cx)
        }) {
            return Poll::Ready(result.and_then(|()| completed.take().ok_or("tunnel closed")));
        }
        if completed.is_none()
            && let Poll::Ready(result) = profile_poll!(SERVICE, poll_one(service.as_mut(), cx))
        {
            if matches!(path, tunnel::Mode::Derp)
                && let Ok(outcome) = result
            {
                completed = Some(outcome);
                finish.signal(());
            } else {
                return Poll::Ready(result);
            }
        }
        let _ = profile_poll!(OVERLAY, runner_poll.poll(runner.as_mut(), cx.waker()));
        Poll::Pending
    })
    .await
}

// Keep the transport, stack runner and application polls in separate stack
// frames. Inlining all three into one poll exceeded the Xtensa main stack.
#[inline(never)]
fn poll_one<F: Future>(future: Pin<&mut F>, cx: &mut Context<'_>) -> Poll<F::Output> {
    future.poll(cx)
}

#[allow(
    clippy::large_futures,
    reason = "Each proxy lane holds its bounded TCP buffers in the static Embassy task."
)]
async fn serve_socks(
    config: socks5::Config<'_>,
    negative: bool,
    overlay_rx: &mut [u8],
) -> Result<(), &'static str> {
    use socks5::{Outcome as Session, Rejection};
    use tailtec_core::socks5::{
        Method,
        Reply::{AddressTypeNotSupported, CommandNotSupported, ConnectionRefused, HostUnreachable},
    };

    let cases = [
        ("LAN", None),
        ("DOMAIN", None),
        ("METHOD", Some(Rejection::Method)),
        ("IPV6", Some(Rejection::Reply(AddressTypeNotSupported))),
        ("BIND", Some(Rejection::Reply(CommandNotSupported))),
        ("DNS", Some(Rejection::Reply(HostUnreachable))),
        ("REFUSED", Some(Rejection::Reply(ConnectionRefused))),
        ("RECOVERY", None),
    ];
    let count = if negative { cases.len() } else { 2 };
    for (case, expected) in cases.into_iter().take(count) {
        let mut session = pin!(socks5::serve::<
            PRIMARY_RX_BYTES,
            PRIMARY_TX_BYTES,
            PRIMARY_OVERLAY_TX_BYTES,
        >(config, socks5::OverlayWindow::Receive(overlay_rx)));
        let result = poll_fn(|cx| poll_one(session.as_mut(), cx)).await?;
        match (result, expected) {
            (Session::Relayed(stats), None) => esp_println::println!(
                "TAILTEC SOCKS SESSION {} upload={} download={}",
                case,
                stats.uploaded,
                stats.downloaded
            ),
            (Session::Rejected(_), None) => return Err("SOCKS rejected"),
            (Session::Rejected(actual), Some(expected)) if actual == expected => {
                let code = match actual {
                    Rejection::Method => {
                        let [_, code] = Method::Unsupported.encode();
                        code
                    }
                    Rejection::Reply(reply) => reply as u8,
                    Rejection::Closed => return Err("SOCKS rejection mismatch"),
                };
                esp_println::println!("TAILTEC SOCKS REJECTED {} code={}", case, code);
            }
            _ => return Err("SOCKS rejection mismatch"),
        }
    }
    Ok(())
}

async fn serve_concurrent(
    config: socks5::Config<'_>,
    overlay_rx: &mut [u8],
) -> Result<(), &'static str> {
    // Keep the lanes symmetric even if the preferred arena is unavailable and
    // a shorter fallback lease is used. Neither socket can access its peer's data.
    let rx_bytes = (overlay_rx.len() / 2).min(CONCURRENT_OVERLAY_BYTES);
    let (first_rx, second_rx) = overlay_rx
        .get_mut(..rx_bytes.saturating_mul(2))
        .and_then(|bytes| bytes.split_at_mut_checked(rx_bytes))
        .ok_or("SOCKS receive buffers")?;
    let mut first = pin!(socks5::serve_lane::<
        CONCURRENT_PHYSICAL_BYTES,
        CONCURRENT_PHYSICAL_BYTES,
        CONCURRENT_OVERLAY_BYTES,
    >(
        config,
        &["FIRST", "REUSED"],
        socks5::OverlayWindow::Receive(first_rx)
    ));
    let mut second = pin!(socks5::serve_lane::<
        CONCURRENT_PHYSICAL_BYTES,
        CONCURRENT_PHYSICAL_BYTES,
        CONCURRENT_OVERLAY_BYTES,
    >(
        config,
        &["SECOND"],
        socks5::OverlayWindow::Receive(second_rx)
    ));
    let (first, second) = join(
        poll_fn(|cx| poll_one(first.as_mut(), cx)),
        poll_fn(|cx| poll_one(second.as_mut(), cx)),
    )
    .await;
    first.and(second)
}

async fn rotate_idle_peer(config: socks5::Config<'_>, path: tunnel::Mode) {
    let Some(activity) = config.activity else {
        return pending().await;
    };
    if matches!(path, tunnel::Mode::Derp) {
        return pending().await;
    }
    loop {
        if activity
            .idle_since()
            .is_some_and(|idle| idle.elapsed() >= PEER_IDLE)
        {
            let now = config.live.clock(config.time, clock).unix_secs;
            let alternative = config.live.with_snapshot(|map| {
                map.owner_tcp_standby_peers(config.port, now)
                    .any(|peer| peer != activity.peer())
            });
            if alternative == Some(true) {
                return;
            }
        }
        Timer::after_millis(100).await;
    }
}

fn choose_target(
    live: &LiveMap,
    time: (u64, Instant),
    peer: Ipv4Addr,
    service: Service,
    port: u16,
) -> Result<(Ipv4Addr, u16), &'static str> {
    let now = live.clock(time, clock).unix_secs;
    let default_port = match service {
        Service::Echo { .. } => 7001,
        Service::Socks(_) => SOCKS_PORT,
    };
    live.with_snapshot(|map| {
        let local = map.local_ipv4(now).ok_or("TCP local address")?;
        if matches!(service, Service::Socks(SocksMode::Autonomous)) {
            return map
                .owner_tcp_peers(SOCKS_PORT, now)
                .any(|authorized| authorized == peer)
                .then_some((local, SOCKS_PORT))
                .ok_or("TCP policy");
        }
        let port = match port {
            0 if map.permits_tcp_from(peer, local, default_port, now) => default_port,
            0 => map
                .tcp_port_for_peer(peer, local, now)
                .ok_or("TCP policy")?,
            port if map.permits_tcp_from(peer, local, port, now) => port,
            _ => return Err("TCP policy"),
        };
        Ok((local, port))
    })
    .ok_or("map stale")?
}

fn report_metrics(stats: Stats) {
    esp_println::println!(
        "TAILTEC TCP QUEUE rx_copy_packets={} rx_copy_bytes={} rx_full_drops={} rx_policy_drops={} rx_peak_slots={} tx_in_place_packets={} tx_in_place_bytes={} tx_backpressure_polls={} tx_peak_slots={} rx_backpressure_polls={}",
        stats.rx_copy_packets,
        stats.rx_copy_bytes,
        stats.rx_full_drops,
        stats.rx_policy_drops,
        stats.rx_peak_slots,
        stats.tx_in_place_packets,
        stats.tx_in_place_bytes,
        stats.tx_backpressure_polls,
        stats.tx_peak_slots,
        stats.rx_backpressure_polls,
    );
}
