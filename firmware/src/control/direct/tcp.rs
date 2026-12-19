use core::net::{SocketAddr, SocketAddrV4};

use embassy_futures::select::{Either3, select3};
use embassy_net::{IpAddress, udp::UdpSocket};
use embassy_time::{Instant, Timer};
use tailtec_core::{
    disco::{Discovery, Message, is_discovery, sender_key},
    virtual_ip::TunnelPort,
    wireguard::{Error, Ingress, MAX_DATAGRAM_BYTES},
};

use crate::traffic;

use super::{DISCOVERY_RETRY, DirectProbe, HandshakeRate, PROBE_TIMEOUT, TICK, tunnel};

impl DirectProbe<'_> {
    #[allow(
        clippy::too_many_lines,
        reason = "The inline and owned buffer variants share one route poll loop."
    )]
    pub(super) async fn serve_tcp(
        &mut self,
        socket: &UdpSocket<'_>,
        config: tunnel::Config<'_>,
        packets: &mut TunnelPort<'_>,
        discovery: &Discovery,
    ) -> Result<(), &'static str> {
        let began = Instant::now();
        let mut last_probe = began;
        let mut last_tick = began;
        let mut input = [0; MAX_DATAGRAM_BYTES];
        let mut output = [0; MAX_DATAGRAM_BYTES];
        #[cfg(not(feature = "xiao-route-scratch"))]
        let mut tx_output = [0; MAX_DATAGRAM_BYTES];
        #[cfg(feature = "xiao-route-scratch")]
        let mut tx_output = tunnel::allocate_scratch()?;
        let mut tx_pending: Option<traffic::Datagram<usize>> = None;
        let mut rate = HandshakeRate::new();
        config.check(self.peer)?;
        self.probe_discovery(socket).await?;

        loop {
            config.check(self.peer)?;
            match self.target {
                Some(target) if !self.candidates()?.contains(&target) => {
                    return Err("direct endpoint changed");
                }
                None if began.elapsed() >= PROBE_TIMEOUT => return Err("direct discovery timeout"),
                None if last_probe.elapsed() >= DISCOVERY_RETRY => {
                    self.probe_discovery(socket).await?;
                    last_probe = Instant::now();
                }
                _ => {}
            }

            if self.target.is_some() && last_tick.elapsed() >= TICK {
                self.process_timer(socket, &mut output).await?;
                last_tick = Instant::now();
            }

            let outgoing = async {
                if let Some(datagram) = tx_pending {
                    let bytes = tx_output
                        .get(..datagram.data)
                        .ok_or("direct transmit packet")?;
                    self.send(socket, bytes, self.target).await?;
                    // A cancelled send remains pending in the select loop.
                    #[cfg(not(feature = "headless-xiao"))]
                    datagram.sent();
                    Ok(None)
                } else {
                    Ok(Some(packets.transmit().await))
                }
            };
            let incoming = async {
                packets.wait_receive_ready().await;
                socket.recv_from(&mut input).await
            };
            let arrival = match select3(outgoing, incoming, Timer::after(TICK)).await {
                Either3::First(result) => {
                    tx_pending = match result? {
                        Some(queued) if self.target.is_some() => {
                            let packet = queued.packet();
                            config
                                .encode(self.peer, packet, &mut tx_output)?
                                .map(|encoded| {
                                    traffic::datagram(&encoded, packet.len()).map(<[u8]>::len)
                                })
                        }
                        _ => None,
                    };
                    None
                }
                // A truncated datagram has been discarded. It says nothing about
                // the current authenticated peer, so keep serving the connection.
                Either3::Second(result) => result.ok(),
                Either3::Third(()) => None,
            };
            let Some((count, metadata)) = arrival else {
                continue;
            };
            let IpAddress::Ipv4(ip) = metadata.endpoint.addr;
            let remote = SocketAddrV4::new(ip, metadata.endpoint.port);
            let data = input.get(..count).ok_or("direct packet")?;
            if self.select_tcp_peer(config, discovery, remote, data, &mut output)? {
                tx_pending = None;
                self.ready(config, remote);
            }
            if !self.candidates()?.contains(&remote) {
                continue;
            }
            if is_discovery(data) {
                if self
                    .handle_discovery(socket, remote, data, &mut output)
                    .await?
                {
                    self.ready(config, remote);
                }
                continue;
            }

            let Some(opened) = self.open_datagram(remote, data, &mut output, &mut rate)? else {
                continue;
            };
            match opened {
                Ok(Ingress::Data(plaintext)) => {
                    self.ready(config, remote);
                    config.receive(self.peer, packets, plaintext)?;
                }
                Ok(Ingress::Reply(reply)) => self.send(socket, reply, Some(remote)).await?,
                Ok(Ingress::HandshakeComplete) => self.ready(config, remote),
                Err(Error::PeerUnavailable) => return Err("direct peer"),
                Ok(Ingress::Keepalive | Ingress::Idle) | Err(_) => {}
            }
        }
    }

    #[inline(never)]
    fn select_tcp_peer(
        &mut self,
        config: tunnel::Config<'_>,
        discovery: &Discovery,
        remote: SocketAddrV4,
        packet: &[u8],
        scratch: &mut [u8],
    ) -> Result<bool, &'static str> {
        let Some(activity) = config.activity else {
            return Ok(false);
        };
        let Some(sender) = sender_key(packet) else {
            return Ok(false);
        };
        if sender == self.channel.remote_key() || activity.idle_since().is_none() {
            return Ok(false);
        }
        let source = SocketAddr::V4(remote);
        let now = self.now();
        self.map
            .with_snapshot(|map| {
                if !self.peer.is_current(map, now) {
                    return Err("direct peer");
                }
                let candidate = map
                    .owner_tcp_peers(config.service_port, now.unix_secs)
                    .find(|ip| {
                        *ip != self.peer.peer_ip()
                            && map.peer_for_ipv4(*ip, now.unix_secs).is_some_and(|peer| {
                                peer.disco_key.as_ref() == Some(sender)
                                    && peer.endpoints.as_slice().contains(&source)
                            })
                    });
                let Some(ip) = candidate else {
                    return Ok(false);
                };
                let Some(peer) = map.peer_for_ipv4(ip, now.unix_secs) else {
                    return Ok(false);
                };
                let Ok(channel) = discovery.channel(*sender) else {
                    return Ok(false);
                };
                let Ok(Message::Ping { node_key, .. }) = channel.open(packet, scratch) else {
                    return Ok(false);
                };
                if node_key.as_ref().is_some_and(|key| key != &peer.key)
                    || self
                        .peer
                        .rebind(map, *config.identity.node_private_key(), ip, now)
                        .is_err()
                {
                    return Ok(false);
                }
                self.channel = channel;
                self.target = None;
                activity.select_peer(ip);
                activity.packet();
                Ok(true)
            })
            .ok_or("direct map")?
    }

    fn ready(&mut self, config: tunnel::Config<'_>, remote: SocketAddrV4) {
        if self.target.is_none() {
            esp_println::println!("TAILTEC TCP TUNNEL DIRECT");
            config.ready.signal(());
        }
        self.target = Some(remote);
    }
}
