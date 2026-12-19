use core::net::{IpAddr, Ipv4Addr};

use sha2::{Digest, Sha256};

use super::{Destination, IpPrefix, IpRange, MapSnapshot, Node, PublicKey};

#[derive(Clone, Copy)]
struct Packet {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    ports: Option<(u16, u16)>,
}

impl MapSnapshot {
    /// Look up this node's usable local IPv4 address.
    #[must_use]
    pub fn local_ipv4(&self, unix_seconds: u64) -> Option<Ipv4Addr> {
        let now = unix_seconds.max(self.control_time().unwrap_or_default());
        let node = self.node().filter(|node| current(node, now))?;
        node.addresses
            .as_slice()
            .iter()
            .find_map(|prefix| match prefix.address() {
                IpAddr::V4(address) if assigned(node, address) => Some(address),
                _ => None,
            })
    }

    /// Look up the current peer entitled to use its assigned IPv4 address.
    #[must_use]
    pub fn peer_for_ipv4(&self, address: Ipv4Addr, unix_seconds: u64) -> Option<&Node> {
        let now = unix_seconds.max(self.control_time().unwrap_or_default());
        self.peers()
            .iter()
            .find(|node| current(node, now) && peer_source(node, address))
    }

    /// Look up a peer whose key remains valid at the current control time.
    #[must_use]
    pub fn current_peer(&self, key: &PublicKey, unix_seconds: u64) -> Option<&Node> {
        let now = unix_seconds.max(self.control_time().unwrap_or_default());
        self.peer(key).filter(|node| current(node, now))
    }

    /// Authorize IPv4 plaintext for delivery to this node and discard `WireGuard` padding.
    /// The key must come from the authenticated `WireGuard` session for this packet.
    /// Every packet uses the current map, including traffic on existing connections.
    /// Supported payloads are TCP, UDP, and ICMP echo. Fragments and IP options are dropped.
    #[must_use]
    pub fn authorize_inbound_ipv4<'packet>(
        &self,
        peer_key: &PublicKey,
        plaintext: &'packet [u8],
        unix_seconds: u64,
    ) -> Option<&'packet [u8]> {
        let packet = crate::ipv4_packet(plaintext)?;
        self.permits_inbound_ipv4(peer_key, packet, unix_seconds)
            .then_some(packet)
    }

    // `packet` already has the length declared in its IPv4 header.
    pub(crate) fn permits_inbound_ipv4(
        &self,
        peer_key: &PublicKey,
        packet: &[u8],
        unix_seconds: u64,
    ) -> bool {
        Packet::parse(packet).is_some_and(|parsed| self.permits(peer_key, parsed, unix_seconds))
    }

    /// Authorize a response from the TCP service under the current reverse-flow ACL.
    #[must_use]
    pub fn authorize_reply_ipv4(
        &self,
        peer_key: &PublicKey,
        packet: &[u8],
        service_port: u16,
        unix_seconds: u64,
    ) -> bool {
        crate::unpadded_ipv4_packet(packet)
            .and_then(Packet::parse)
            .is_some_and(|parsed| {
                parsed.protocol == 6
                    && service_port != 0
                    && parsed.ports.is_some_and(|(port, _)| port == service_port)
                    && self.permits(peer_key, parsed.reverse(), unix_seconds)
            })
    }

    /// Check that a named peer may connect to an exact local TCP socket.
    #[must_use]
    pub fn permits_inbound_tcp(
        &self,
        peer_key: &PublicKey,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        port: u16,
        unix_seconds: u64,
    ) -> bool {
        port != 0
            && self.permits(
                peer_key,
                Packet::tcp(source, destination, port),
                unix_seconds,
            )
    }

    /// Check ownership as well as the current inbound TCP policy.
    #[must_use]
    pub fn permits_owner_tcp(
        &self,
        peer_key: &PublicKey,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        port: u16,
        unix_seconds: u64,
    ) -> bool {
        self.node().is_some_and(|local| {
            local.user != 0
                && self
                    .peer(peer_key)
                    .is_some_and(|peer| peer.user == local.user)
        }) && self.permits_inbound_tcp(peer_key, source, destination, port, unix_seconds)
    }

    /// Enumerate peers eligible for a service restricted to this node's owner.
    pub fn owner_tcp_peers(
        &self,
        port: u16,
        unix_seconds: u64,
    ) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.owner_tcp_candidates(port, unix_seconds)
            .map(|(address, _)| address)
    }

    /// Enumerate authorized peers for which an idle service should be reachable.
    /// An unknown online status is eligible. Packet authorization does not use status.
    pub fn owner_tcp_standby_peers(
        &self,
        port: u16,
        unix_seconds: u64,
    ) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.owner_tcp_candidates(port, unix_seconds)
            .filter_map(|(address, online)| (online != Some(false)).then_some(address))
    }

    /// Fingerprint the eligible standby IPv4 addresses and their authenticated keys.
    /// A peer list reordered by the controller produces the same fingerprint.
    #[must_use]
    pub fn owner_tcp_standby_fingerprint(&self, port: u16, unix_seconds: u64) -> Option<[u8; 32]> {
        let mut addresses = heapless::Vec::<Ipv4Addr, 32>::new();
        for address in self.owner_tcp_standby_peers(port, unix_seconds) {
            addresses.push(address).ok()?;
        }
        addresses.sort_unstable();
        let mut hash = Sha256::new();
        for address in addresses {
            let peer = self.peer_for_ipv4(address, unix_seconds)?;
            hash.update(address.octets());
            hash.update(peer.key);
        }
        Some(hash.finalize().into())
    }

    fn owner_tcp_candidates(
        &self,
        port: u16,
        unix_seconds: u64,
    ) -> impl Iterator<Item = (Ipv4Addr, Option<bool>)> + '_ {
        let destination = self.local_ipv4(unix_seconds);
        self.peers().iter().filter_map(move |peer| {
            let destination = destination?;
            peer.addresses.as_slice().iter().find_map(|prefix| {
                let IpAddr::V4(source) = prefix.address() else {
                    return None;
                };
                self.permits_owner_tcp(&peer.key, source, destination, port, unix_seconds)
                    .then_some((source, peer.online))
            })
        })
    }

    /// Check that a named peer may send to an exact local UDP port.
    #[must_use]
    pub fn permits_inbound_udp(
        &self,
        peer_key: &PublicKey,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        port: u16,
        unix_seconds: u64,
    ) -> bool {
        port != 0
            && self.permits(
                peer_key,
                Packet {
                    source,
                    destination,
                    protocol: 17,
                    ports: Some((0, port)),
                },
                unix_seconds,
            )
    }

    #[must_use]
    pub fn permits_tcp_from(
        &self,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        port: u16,
        unix_seconds: u64,
    ) -> bool {
        self.peer_for_ipv4(source, unix_seconds)
            .is_some_and(|peer| {
                self.permits_inbound_tcp(&peer.key, source, destination, port, unix_seconds)
            })
    }

    /// Pick an allowed TCP service port for this exact IPv4 peer and destination.
    #[must_use]
    pub fn tcp_port_for_peer(
        &self,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        unix_seconds: u64,
    ) -> Option<u16> {
        let peer = self.peer_for_ipv4(source, unix_seconds)?;
        let parsed = Packet::tcp(source, destination, 0);
        if !self.valid_flow(&peer.key, parsed, unix_seconds) {
            return None;
        }
        for minimum in [1024, 1] {
            if let Some(port) = self.destinations(parsed).find_map(|range| {
                let port = range.first_port.max(minimum);
                (port <= range.last_port).then_some(port)
            }) {
                return Some(port);
            }
        }
        None
    }

    fn permits(&self, key: &PublicKey, parsed: Packet, unix_seconds: u64) -> bool {
        self.valid_flow(key, parsed, unix_seconds)
            && self.destinations(parsed).any(|range| {
                parsed
                    .ports
                    .is_none_or(|(_, port)| (range.first_port..=range.last_port).contains(&port))
            })
    }

    fn valid_flow(&self, key: &PublicKey, parsed: Packet, unix_seconds: u64) -> bool {
        let now = unix_seconds.max(self.control_time().unwrap_or_default());
        self.node()
            .is_some_and(|own| current(own, now) && assigned(own, parsed.destination))
            && self
                .peer(key)
                .is_some_and(|peer| current(peer, now) && peer_source(peer, parsed.source))
    }

    fn destinations(&self, parsed: Packet) -> impl Iterator<Item = &Destination> {
        self.rules()
            .filter(move |rule| {
                rule.protocols.contains(parsed.protocol)
                    && rule
                        .sources
                        .as_slice()
                        .iter()
                        .any(|range| matches(*range, parsed.source))
            })
            .flat_map(|rule| rule.destinations.as_slice())
            .filter(move |range| matches(range.addresses, parsed.destination))
    }
}

fn peer_source(node: &Node, address: Ipv4Addr) -> bool {
    assigned(node, address)
        && node
            .allowed_ips()
            .iter()
            .any(|prefix| contains(*prefix, address))
}

fn current(node: &Node, now: u64) -> bool {
    !node.expired
        && !node.unsigned_peer_api_only
        && node.key_expiry.is_none_or(|expiry| now < expiry)
}

fn assigned(node: &Node, address: Ipv4Addr) -> bool {
    if address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
        || address.is_loopback()
    {
        return false;
    }
    node.addresses
        .as_slice()
        .iter()
        .any(|prefix| prefix.address() == IpAddr::V4(address) && prefix.bits() == 32)
}

fn contains(prefix: IpPrefix, address: Ipv4Addr) -> bool {
    match prefix.address() {
        IpAddr::V4(network) => {
            (u32::from(address) ^ u32::from(network)).leading_zeros() >= u32::from(prefix.bits())
        }
        IpAddr::V6(_) => false,
    }
}

fn matches(range: IpRange, address: Ipv4Addr) -> bool {
    match range {
        IpRange::Any => true,
        IpRange::Prefix(prefix) => contains(prefix, address),
        IpRange::Inclusive {
            first: IpAddr::V4(first),
            last: IpAddr::V4(last),
        } => (first..=last).contains(&address),
        IpRange::Inclusive { .. } => false,
    }
}

impl Packet {
    const fn tcp(source: Ipv4Addr, destination: Ipv4Addr, port: u16) -> Self {
        Self {
            source,
            destination,
            protocol: 6,
            ports: Some((0, port)),
        }
    }

    fn reverse(self) -> Self {
        Self {
            source: self.destination,
            destination: self.source,
            protocol: self.protocol,
            ports: self
                .ports
                .map(|(source, destination)| (destination, source)),
        }
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let [
            0x45,
            _,
            _,
            _,
            _,
            _,
            fragment_high,
            fragment_low,
            _,
            protocol,
            _,
            _,
            src1,
            src2,
            src3,
            src4,
            dst1,
            dst2,
            dst3,
            dst4,
            payload @ ..,
        ] = bytes
        else {
            return None;
        };
        // Only the Don't Fragment flag may be set.
        if fragment_high & !0x40 != 0 || *fragment_low != 0 {
            return None;
        }
        let ports = match (*protocol, payload) {
            (6, [sh, sl, dh, dl, ..]) if valid_tcp(payload) => Some((
                u16::from_be_bytes([*sh, *sl]),
                u16::from_be_bytes([*dh, *dl]),
            )),
            (17, [sh, sl, dh, dl, len_high, len_low, _, _, ..])
                if usize::from(u16::from_be_bytes([*len_high, *len_low])) == payload.len() =>
            {
                Some((
                    u16::from_be_bytes([*sh, *sl]),
                    u16::from_be_bytes([*dh, *dl]),
                ))
            }
            (1, [0 | 8, 0, _, _, _, _, _, _, ..]) => None,
            _ => return None,
        };
        Some(Self {
            source: Ipv4Addr::new(*src1, *src2, *src3, *src4),
            destination: Ipv4Addr::new(*dst1, *dst2, *dst3, *dst4),
            protocol: *protocol,
            ports,
        })
    }
}

const fn valid_tcp(payload: &[u8]) -> bool {
    match payload {
        [_, _, _, _, _, _, _, _, _, _, _, _, offset, ..] => {
            let data_offset = ((*offset >> 4) as usize) << 2;
            data_offset >= 20 && data_offset <= payload.len()
        }
        _ => false,
    }
}
