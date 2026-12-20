use core::{
    future::{Future, poll_fn},
    net::Ipv4Addr,
    pin::{Pin, pin},
    task::{Context, Poll},
};

use embassy_futures::select::{Either, select};
use embassy_net::Stack;
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::{Instant, Timer};
use tailtec_core::{
    disco::Discovery,
    map_poll::LocalNetworkInfo,
    netmap::MapSnapshot,
    virtual_ip::{Error as QueueError, TunnelPort},
    wireguard::{Encapsulated, Error as PeerError, Now, PollOutput},
};

#[cfg(feature = "xiao-tcp-stage-diagnostics")]
use crate::tcp_diagnostics::{Stage, record};
use crate::{identity::DeviceIdentity, socks5::Activity};

use super::{
    Peer, derp,
    direct::{self, HardwareEntropy, clock},
    map::LiveMap,
    noise::publish_local_network,
};

#[cfg(feature = "xiao-route-scratch")]
type RouteScratch = allocator_api2::vec::Vec<u8, esp_alloc::InternalMemory>;

/// One datagram buffer owned by the active route future. The route's existing
/// error handling can retry after an allocation failure.
#[cfg(feature = "xiao-route-scratch")]
pub(super) fn allocate_scratch() -> Result<RouteScratch, &'static str> {
    use tailtec_core::wireguard::MAX_DATAGRAM_BYTES;

    let mut buffer = RouteScratch::new_in(esp_alloc::InternalMemory);
    buffer
        .try_reserve_exact(MAX_DATAGRAM_BYTES)
        .map_err(|_| "TCP tunnel wire memory")?;
    buffer.resize(MAX_DATAGRAM_BYTES, 0);
    Ok(buffer)
}

pub(super) fn timer_output(
    result: Result<PollOutput<'_>, PeerError>,
) -> Result<PollOutput<'_>, PeerError> {
    match result {
        Err(error) if error.kem_workspace_unavailable() => {
            // The tunnel paces its retry and continues to enforce key deadlines.
            esp_println::println!("TAILTEC WIREGUARD TIMER WORKSPACE RETRY");
            Ok(PollOutput::Idle)
        }
        result => result,
    }
}

pub const fn admin_port(activity: Option<&Activity>) -> Option<u16> {
    #[cfg(feature = "headless-xiao")]
    if activity.is_some() && crate::admin::enabled() {
        return Some(tailtec_core::admin::PORT);
    }
    let _ = activity;
    None
}

#[derive(Clone, Copy)]
pub enum Mode {
    Direct,
    Derp,
}

#[derive(Clone, Copy)]
pub(super) struct RouteContext<'a> {
    pub(super) stack: Stack<'a>,
    pub(super) identity: &'a DeviceIdentity,
    pub(super) live: &'a LiveMap,
    pub(super) time: (u64, Instant),
}

pub(super) trait PublishNetwork {
    async fn publish(self, local: LocalNetworkInfo) -> Result<(), &'static str>;
}

impl PublishNetwork for RouteContext<'_> {
    async fn publish(self, local: LocalNetworkInfo) -> Result<(), &'static str> {
        publish_local_network(self.stack, self.identity, self.live, self.time, local).await
    }
}

// The transport publishes once before it can signal readiness. Polling the
// publication on the application side shares storage with its SOCKS futures.
pub struct Publication {
    request: Signal<NoopRawMutex, LocalNetworkInfo>,
    result: Signal<NoopRawMutex, Result<(), &'static str>>,
}

impl Publication {
    pub const fn new() -> Self {
        Self {
            request: Signal::new(),
            result: Signal::new(),
        }
    }

    pub async fn run(
        &self,
        stack: Stack<'_>,
        identity: &DeviceIdentity,
        live: &LiveMap,
        time: (u64, Instant),
    ) {
        let local = self.request.wait().await;
        let mut publish = pin!(publish_local_network(stack, identity, live, time, local));
        let result = poll_fn(|cx| poll_route(publish.as_mut(), cx)).await;
        self.result.signal(result);
    }
}

impl PublishNetwork for &Publication {
    async fn publish(self, local: LocalNetworkInfo) -> Result<(), &'static str> {
        self.request.signal(local);
        self.result.wait().await
    }
}

#[derive(Clone, Copy)]
pub struct Config<'a> {
    pub outer: Stack<'a>,
    pub identity: &'a DeviceIdentity,
    pub live: &'a LiveMap,
    pub time: (u64, Instant),
    pub peer_ip: Ipv4Addr,
    pub local_ip: Ipv4Addr,
    pub mode: Mode,
    pub service_port: u16,
    pub discovery: Option<&'a Discovery>,
    pub activity: Option<&'a Activity>,
    pub publication: &'a Publication,
    pub ready: &'a Signal<NoopRawMutex, ()>,
    pub finish: &'a Signal<NoopRawMutex, ()>,
}

impl<'a> From<Config<'a>> for RouteContext<'a> {
    fn from(config: Config<'a>) -> Self {
        Self {
            stack: config.outer,
            identity: config.identity,
            live: config.live,
            time: config.time,
        }
    }
}

#[allow(
    clippy::large_futures,
    reason = "The selected route's bounded buffers live in the static task."
)]
pub async fn serve(config: Config<'_>, mut packets: TunnelPort<'_>) -> Result<(), &'static str> {
    if config.service_port == 0 {
        return Err("TCP tunnel port");
    }
    let now = config.live.clock(config.time, clock);
    let peer_key = config
        .live
        .with_snapshot(|map| {
            map.peer_for_ipv4(config.peer_ip, now.unix_secs)
                .map(|peer| peer.key)
        })
        .ok_or("TCP tunnel map")?
        .ok_or("TCP tunnel peer")?;
    match config.mode {
        Mode::Direct => {
            let route = pin!(direct::serve(config, &mut packets));
            monitor(config, peer_key, route).await
        }
        Mode::Derp => {
            let route = pin!(derp::serve(config, &mut packets));
            monitor(config, peer_key, route).await
        }
    }
}

async fn monitor<F: Future<Output = Result<(), &'static str>>>(
    config: Config<'_>,
    peer_key: [u8; 32],
    mut route: Pin<&mut F>,
) -> Result<(), &'static str> {
    let revoked = async {
        loop {
            if config.activity.is_some() {
                config.check_selected()?;
            } else {
                config.check_key(&peer_key)?;
            }
            Timer::after_millis(100).await;
        }
    };
    // Selecting on a pinned reference leaves the route's large packet buffers
    // in the task state. Poll it separately to bound the Xtensa stack frame.
    match select(revoked, poll_fn(|cx| poll_route(route.as_mut(), cx))).await {
        Either::First(result) | Either::Second(result) => result,
    }
}

#[inline(never)]
fn poll_route<F: Future>(route: Pin<&mut F>, cx: &mut Context<'_>) -> Poll<F::Output> {
    route.poll(cx)
}

impl Config<'_> {
    fn selected(self) -> Ipv4Addr {
        self.activity.map_or(self.peer_ip, Activity::peer)
    }

    fn check_selected(self) -> Result<(), &'static str> {
        let now = self.live.clock(self.time, clock).unix_secs;
        let key = self
            .live
            .with_snapshot(|map| map.peer_for_ipv4(self.selected(), now).map(|peer| peer.key))
            .flatten()
            .ok_or("TCP tunnel peer")?;
        self.check_key(&key)
    }

    pub(super) fn check(self, peer: &Peer) -> Result<(), &'static str> {
        if self.local_ip != peer.local_ip() || self.selected() != peer.peer_ip() {
            return Err("TCP tunnel peer");
        }
        self.check_binding(peer.key(), |map, now| peer.is_current(map, now))
    }

    fn check_key(self, key: &[u8; 32]) -> Result<(), &'static str> {
        self.check_binding(key, |map, now| {
            map.local_ipv4(now.unix_secs) == Some(self.local_ip)
                && map
                    .peer_for_ipv4(self.selected(), now.unix_secs)
                    .is_some_and(|peer| &peer.key == key)
        })
    }

    fn check_binding(
        self,
        key: &[u8; 32],
        is_current: impl FnOnce(&MapSnapshot, Now) -> bool,
    ) -> Result<(), &'static str> {
        let now = self.live.clock(self.time, clock);
        self.live
            .with_snapshot(|map| {
                if !is_current(map, now) {
                    return Err("TCP tunnel peer");
                }
                self.permits(map, key, now.unix_secs)
                    .then_some(())
                    .ok_or("TCP tunnel policy")
            })
            .ok_or("TCP tunnel map")?
    }

    fn permits(self, map: &MapSnapshot, key: &[u8; 32], now: u64) -> bool {
        if self.activity.is_some() {
            map.permits_owner_tcp(key, self.selected(), self.local_ip, self.service_port, now)
        } else {
            map.permits_inbound_tcp(key, self.peer_ip, self.local_ip, self.service_port, now)
        }
    }

    pub(super) fn receive(
        self,
        peer: &Peer,
        packets: &mut TunnelPort<'_>,
        plaintext: &[u8],
    ) -> Result<(), &'static str> {
        self.check(peer)?;
        // The WireGuard decoder checked the IPv4 header and ACL. Overlay
        // ingress checks ownership and policy for the selected destination.
        let destination = plaintext.get(22..24);
        if plaintext.get(9) != Some(&6)
            || (destination != Some(self.service_port.to_be_bytes().as_slice())
                && admin_port(self.activity)
                    .is_none_or(|port| destination != Some(port.to_be_bytes().as_slice())))
        {
            return Ok(());
        }
        match packets.try_receive(peer.key(), plaintext) {
            Ok(()) => {
                if let Some(activity) = self.activity {
                    #[cfg(feature = "xiao-tcp-stage-diagnostics")]
                    if plaintext.get(33).is_some_and(|flags| flags & 0x17 == 0x02) {
                        record(
                            if destination == Some(self.service_port.to_be_bytes().as_slice()) {
                                Stage::SocksSynQueued
                            } else {
                                Stage::AdminSynQueued
                            },
                        );
                    }
                    activity.packet();
                }
                Ok(())
            }
            Err(QueueError::Full) => Ok(()),
            Err(QueueError::Packet) => Err("TCP tunnel packet"),
        }
    }

    pub(super) fn encode<'a>(
        self,
        peer: &mut Peer,
        plaintext: &[u8],
        wire: &'a mut [u8],
    ) -> Result<Option<Encapsulated<'a>>, &'static str> {
        // There is no await between the policy lookup and encapsulation.
        let now = self.live.clock(self.time, clock);
        self.live
            .with_snapshot(|map| {
                if !peer.is_current(map, now) {
                    return Err("TCP tunnel peer");
                }
                let source = plaintext.get(20..22);
                let permitted = if source == Some(self.service_port.to_be_bytes().as_slice()) {
                    self.permits(map, peer.key(), now.unix_secs)
                        && map.authorize_reply_ipv4(
                            peer.key(),
                            plaintext,
                            self.service_port,
                            now.unix_secs,
                        )
                } else {
                    admin_port(self.activity).is_some_and(|port| {
                        source == Some(port.to_be_bytes().as_slice())
                            && map.permits_owner_tcp(
                                peer.key(),
                                self.selected(),
                                self.local_ip,
                                port,
                                now.unix_secs,
                            )
                            && map.authorize_reply_ipv4(peer.key(), plaintext, port, now.unix_secs)
                    })
                };
                if !permitted {
                    return Ok(None);
                }
                match peer.encapsulate(map, now, plaintext, wire, &mut HardwareEntropy) {
                    Ok(packet) => {
                        #[cfg(feature = "xiao-tcp-stage-diagnostics")]
                        if self.activity.is_some()
                            && matches!(packet, Encapsulated::Transport(_))
                            && plaintext.get(33).is_some_and(|flags| flags & 0x17 == 0x12)
                        {
                            record(
                                if source == Some(self.service_port.to_be_bytes().as_slice()) {
                                    Stage::SocksSynAck
                                } else {
                                    Stage::AdminSynAck
                                },
                            );
                        }
                        Ok(Some(packet))
                    }
                    // Treat the dropped packet as link loss while the peer rekeys.
                    Err(error)
                        if error.awaiting_handshake() || error.kem_workspace_unavailable() =>
                    {
                        Ok(None)
                    }
                    Err(_) => Err("TCP tunnel encode"),
                }
            })
            .ok_or("TCP tunnel map")?
    }
}
