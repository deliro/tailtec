use core::net::SocketAddrV4;

use embassy_net::{IpAddress, udp::UdpSocket};
use embassy_time::{Duration, Instant, with_timeout};
use tailtec_core::{
    disco::is_discovery,
    wireguard::{Error, Ingress, MAX_DATAGRAM_BYTES},
};

use super::{DISCOVERY_RETRY, DirectProbe, HandshakeRate, PROBE_TIMEOUT, TICK};

const PAYLOAD_BYTES: usize = 1200;
const MAX_PACKETS: usize = 8192;
const WARMUP_SEQUENCE: u32 = u32::MAX;
const RX_LIMIT: Duration = Duration::from_secs(6);
const RX_IDLE: Duration = Duration::from_millis(500);

struct Sample {
    sequences: [u8; MAX_PACKETS / 8],
    packets: usize,
    span: Option<(Instant, Instant)>,
}

impl Sample {
    fn record(&mut self, sequence: u32) {
        let Ok(sequence) = usize::try_from(sequence) else {
            return;
        };
        let Some(seen) = self.sequences.get_mut(sequence / 8) else {
            return;
        };
        let bit = 1_u8 << (sequence % 8);
        if *seen & bit == 0 {
            *seen |= bit;
            self.packets = self.packets.saturating_add(1);
            let now = Instant::now();
            let first = self.span.map_or(now, |(first, _)| first);
            self.span = Some((first, now));
        }
    }

    fn finished(&self) -> bool {
        self.span.is_some_and(|(first, last)| {
            first.elapsed() >= RX_LIMIT || last.elapsed() >= RX_IDLE || self.packets == MAX_PACKETS
        })
    }

    fn report(&self) -> Result<(), &'static str> {
        let (first, last) = self.span.ok_or("direct UDP empty sample")?;
        esp_println::println!(
            "TAILTEC OK UDP RX packets={} bytes={} elapsed_us={}",
            self.packets,
            self.packets.saturating_mul(PAYLOAD_BYTES),
            last.duration_since(first).as_micros(),
        );
        Ok(())
    }
}

impl DirectProbe<'_> {
    pub(super) async fn serve_udp_rx(
        &mut self,
        socket: &UdpSocket<'_>,
        port: u16,
        token: [u8; 16],
    ) -> Result<(), &'static str> {
        let began = Instant::now();
        let mut last_probe = began;
        let mut last_tick = began;
        let mut warm = None;
        let mut input = [0; MAX_DATAGRAM_BYTES];
        let mut output = [0; MAX_DATAGRAM_BYTES];
        let mut rate = HandshakeRate::new();
        let mut sample = Sample {
            sequences: [0; MAX_PACKETS / 8],
            packets: 0,
            span: None,
        };
        self.check_policy()?;
        esp_println::println!("TAILTEC UDP RX LISTEN {} {}", self.peer.local_ip(), port);
        self.probe_discovery(socket).await?;

        loop {
            if sample.finished() {
                return sample.report();
            }
            if last_tick.elapsed() >= TICK {
                self.check_policy()?;
                if let Some(target) = self.target {
                    if !self.candidates()?.contains(&target) {
                        return Err("direct endpoint changed");
                    }
                    self.process_timer(socket, &mut output).await?;
                } else if last_probe.elapsed() >= DISCOVERY_RETRY {
                    self.probe_discovery(socket).await?;
                    last_probe = Instant::now();
                }
                if warm.map_or_else(
                    || began.elapsed() >= PROBE_TIMEOUT,
                    |at: Instant| sample.span.is_none() && at.elapsed() >= RX_LIMIT,
                ) {
                    return Err("direct UDP timeout");
                }
                last_tick = Instant::now();
            }

            let Ok(Ok((count, metadata))) = with_timeout(TICK, socket.recv_from(&mut input)).await
            else {
                continue;
            };
            let IpAddress::Ipv4(ip) = metadata.endpoint.addr;
            let remote = SocketAddrV4::new(ip, metadata.endpoint.port);
            let known_endpoint = if warm.is_some() {
                self.target == Some(remote)
            } else {
                self.candidates()?.contains(&remote)
            };
            if !known_endpoint {
                continue;
            }
            let data = input.get(..count).ok_or("direct packet")?;
            if is_discovery(data) {
                if self
                    .handle_discovery(socket, remote, data, &mut output)
                    .await?
                {
                    self.target = Some(remote);
                }
                continue;
            }

            let Some(opened) = self.open_datagram(remote, data, &mut output, &mut rate)? else {
                continue;
            };
            match opened {
                Ok(Ingress::Data(packet)) => {
                    if let Some(sequence) = sequence(packet, port, &token) {
                        if sequence == WARMUP_SEQUENCE {
                            if warm.is_none() {
                                self.target = Some(remote);
                                warm = Some(Instant::now());
                                esp_println::println!("TAILTEC UDP RX WARM");
                            }
                        } else if warm.is_some() {
                            sample.record(sequence);
                        }
                    }
                }
                Ok(Ingress::Reply(reply)) => self.send(socket, reply, Some(remote)).await?,
                Ok(Ingress::HandshakeComplete) => self.target = Some(remote),
                Err(Error::PeerUnavailable) => return Err("direct peer"),
                Ok(Ingress::Keepalive | Ingress::Idle) | Err(_) => {}
            }
        }
    }
}

fn sequence(packet: &[u8], port: u16, token: &[u8; 16]) -> Option<u32> {
    // Decapsulation has already checked the addresses, UDP length, and current ACL.
    let payload = packet.get(28..)?;
    if packet.get(9) != Some(&17)
        || packet.get(22..24) != Some(port.to_be_bytes().as_slice())
        || payload.len() != PAYLOAD_BYTES
    {
        return None;
    }
    let tail = payload.strip_prefix(token)?;
    Some(u32::from_be_bytes(tail.get(..4)?.try_into().ok()?))
}
