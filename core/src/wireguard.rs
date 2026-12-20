//! A `WireGuard` tunnel bound to one current control-map peer.

mod echo;
#[cfg(all(target_arch = "xtensa", feature = "xtensa-forward-profile"))]
pub mod profile;

#[cfg(all(target_arch = "xtensa", feature = "xtensa-forward-profile"))]
type Backend<B> = profile::Profiled<B>;
#[cfg(not(all(target_arch = "xtensa", feature = "xtensa-forward-profile")))]
type Backend<B> = B;

macro_rules! protocol_call {
    ($phase:ident, $operation:expr) => {{
        #[cfg(all(target_arch = "xtensa", feature = "xtensa-forward-profile"))]
        let _scope = profile::$phase.enter();
        $operation
    }};
}

pub use echo::{EchoProbe, echo_reply};
#[cfg(feature = "reusable-kem-workspace")]
pub use wireguard_sans_io::KemWorkspaceReserve;
pub use wireguard_sans_io::{
    ChaChaImpl, Encapsulated, EntropyError, EntropySource, Now, PacketKind, PollOutput, Scalar,
    Ticks, peek_tailscale,
};

#[cfg(feature = "wireguard-traffic")]
use core::sync::atomic::{AtomicU32, Ordering};
use core::{net::Ipv4Addr, num::NonZeroU16};
use wireguard_sans_io::{
    Config, HandshakeProtocol, PublicKey, Received, StaticSecret, Tunnel,
    consts::{HANDSHAKE_INITIATION_LEN, HYBRID_HANDSHAKE_INITIATION_LEN, TRANSPORT_OVERHEAD},
};

use crate::netmap::MapSnapshot;

// Tailscale tailcfg capability version for hybrid WireGuard support.
const HYBRID_CAPABILITY_VERSION: u32 = 152;
const MTU: u16 = 1280;
/// Largest encrypted transport datagram for this tunnel MTU.
pub const MAX_TRANSPORT_DATAGRAM_BYTES: usize = (MTU as usize).saturating_add(TRANSPORT_OVERHEAD);
/// Capacity for a transport datagram or a Tailscale hybrid handshake.
pub const MAX_DATAGRAM_BYTES: usize = HYBRID_HANDSHAKE_INITIATION_LEN;

const fn protocol_for_peer(capability_version: u32) -> HandshakeProtocol {
    if capability_version >= HYBRID_CAPABILITY_VERSION {
        HandshakeProtocol::TailscaleHybrid
    } else {
        HandshakeProtocol::WireGuard
    }
}

/// Recognize a handshake for ingress rate limiting and diagnostics.
#[must_use]
pub fn is_handshake_datagram(datagram: &[u8]) -> bool {
    matches!(datagram, [1 | 2, ..])
        && matches!(
            peek_tailscale(datagram),
            Ok(PacketKind::HandshakeInitiation { .. } | PacketKind::HandshakeResponse { .. })
        )
}

/// Check the shape of an initiation against the peer's authenticated map
/// capability. `WireGuard` must still authenticate the datagram.
#[must_use]
pub fn is_handshake_initiation_for(datagram: &[u8], capability_version: u32) -> bool {
    let len = match protocol_for_peer(capability_version) {
        HandshakeProtocol::WireGuard => HANDSHAKE_INITIATION_LEN,
        HandshakeProtocol::TailscaleHybrid => HYBRID_HANDSHAKE_INITIATION_LEN,
    };
    datagram.len() == len
        && matches!(
            peek_tailscale(datagram),
            Ok(PacketKind::HandshakeInitiation { .. })
        )
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    PeerUnavailable,
    InvalidPacket,
    Policy,
    Protocol(wireguard_sans_io::Error),
}

impl Error {
    /// An outgoing packet needs the `WireGuard` session to finish establishing.
    #[must_use]
    pub const fn awaiting_handshake(&self) -> bool {
        matches!(
            self,
            Self::Protocol(wireguard_sans_io::Error::NotEstablished)
        )
    }

    /// Temporary memory pressure prevented local handshake work.
    #[must_use]
    pub const fn kem_workspace_unavailable(&self) -> bool {
        matches!(
            self,
            Self::Protocol(wireguard_sans_io::Error::KemWorkspaceUnavailable)
        )
    }

    /// The sender used a receiver index absent from the current session.
    #[must_use]
    pub const fn unknown_receiver_index(&self) -> bool {
        matches!(
            self,
            Self::Protocol(wireguard_sans_io::Error::UnknownReceiverIndex)
        )
    }
}

impl From<wireguard_sans_io::Error> for Error {
    fn from(error: wireguard_sans_io::Error) -> Self {
        Self::Protocol(error)
    }
}

#[derive(Clone, Copy)]
pub enum Source<'a> {
    Direct {
        cookie_address: &'a [u8],
        under_load: bool,
    },
    Derp {
        sender: &'a [u8; 32],
    },
}

pub enum Ingress<'a> {
    Data(&'a [u8]),
    Reply(&'a [u8]),
    HandshakeComplete,
    Keepalive,
    Idle,
}

/// Counts complete inner IP bytes in both directions from the node's perspective.
#[cfg(feature = "wireguard-traffic")]
#[derive(Default)]
pub struct Traffic {
    rx: AtomicU32,
    tx: AtomicU32,
}

#[cfg(feature = "wireguard-traffic")]
impl Traffic {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rx: AtomicU32::new(0),
            tx: AtomicU32::new(0),
        }
    }

    /// Read wrapping cumulative totals in (RX, TX) order.
    #[must_use]
    pub fn totals(&self) -> (u32, u32) {
        (
            self.rx.load(Ordering::Relaxed),
            self.tx.load(Ordering::Relaxed),
        )
    }

    /// Record inner bytes after the encoded datagram has been sent successfully.
    pub fn sent(&self, bytes: usize) {
        if bytes != 0 {
            self.tx
                .fetch_add(u32::try_from(bytes).unwrap_or_default(), Ordering::Relaxed);
        }
    }

    fn received(&self, bytes: usize) {
        self.rx
            .fetch_add(u32::try_from(bytes).unwrap_or_default(), Ordering::Relaxed);
    }
}

pub type Peer = PeerWithBackend<Scalar>;

pub struct PeerWithBackend<B: ChaChaImpl> {
    tunnel: Tunnel<Backend<B>>,
    handshake_protocol: HandshakeProtocol,
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    local_key: [u8; 32],
    remote_key: [u8; 32],
    #[cfg(feature = "wireguard-traffic")]
    traffic: Option<&'static Traffic>,
}

impl<B: ChaChaImpl> PeerWithBackend<B> {
    /// Select one peer using its assigned IPv4 address in the current map.
    ///
    /// # Errors
    /// Returns an error for an unavailable peer or a key inconsistent with the map.
    pub fn new(
        map: &MapSnapshot,
        private: [u8; 32],
        peer_ip: Ipv4Addr,
        now: Now,
    ) -> Result<Self, Error> {
        Self::build(map, private, peer_ip, now, core::convert::identity)
    }

    /// Initialize existing peer storage after validating the map and its keys.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::new`] and leaves `slot` unchanged on failure.
    pub fn init_in(
        slot: &mut Option<Self>,
        map: &MapSnapshot,
        private: [u8; 32],
        peer_ip: Ipv4Addr,
        now: Now,
    ) -> Result<(), Error> {
        Self::build(map, private, peer_ip, now, |peer| *slot = Some(peer))
    }

    /// Replace the peer in existing storage after checking the current map.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::new`] and leaves the peer unchanged on failure.
    pub fn rebind(
        &mut self,
        map: &MapSnapshot,
        private: [u8; 32],
        peer_ip: Ipv4Addr,
        now: Now,
    ) -> Result<(), Error> {
        Self::build(map, private, peer_ip, now, |peer| {
            #[cfg(feature = "reusable-kem-workspace")]
            let peer = {
                let mut peer = peer;
                peer.tunnel
                    .set_kem_workspace_reserve(self.tunnel.kem_workspace_reserve());
                peer
            };
            #[cfg(feature = "wireguard-traffic")]
            let peer = Self {
                traffic: self.traffic,
                ..peer
            };
            *self = peer;
        })
    }

    /// Share a preallocated KEM workspace with this peer and any later rebind.
    #[cfg(feature = "reusable-kem-workspace")]
    pub fn use_kem_workspace_reserve(&mut self, reserve: &'static KemWorkspaceReserve) {
        self.tunnel.set_kem_workspace_reserve(Some(reserve));
    }

    fn build<T>(
        map: &MapSnapshot,
        private: [u8; 32],
        peer_ip: Ipv4Addr,
        now: Now,
        finish: impl FnOnce(Self) -> T,
    ) -> Result<T, Error> {
        let static_key = StaticSecret::from_bytes(private);
        let local_key = *static_key.public_key().as_bytes();
        let local_ip = map
            .local_ipv4(now.unix_secs)
            .ok_or(Error::PeerUnavailable)?;
        if map.node().is_none_or(|node| node.key != local_key) {
            return Err(Error::PeerUnavailable);
        }
        let peer = map
            .peer_for_ipv4(peer_ip, now.unix_secs)
            .ok_or(Error::PeerUnavailable)?;
        let handshake_protocol = protocol_for_peer(peer.capability_version);
        let mut config = Config::new(static_key, PublicKey::from_bytes(peer.key));
        config.mtu = NonZeroU16::new(MTU);
        let tunnel =
            Tunnel::<Backend<B>>::with_backend_and_handshake_protocol(config, handshake_protocol)?;
        Ok(finish(Self {
            tunnel,
            handshake_protocol,
            local_ip,
            remote_ip: peer_ip,
            local_key,
            remote_key: peer.key,
            #[cfg(feature = "wireguard-traffic")]
            traffic: None,
        }))
    }

    /// Use these counters for all authenticated inner IP packets received by this peer.
    #[cfg(feature = "wireguard-traffic")]
    pub const fn track_traffic(&mut self, traffic: &'static Traffic) {
        self.traffic = Some(traffic);
    }

    #[must_use]
    pub const fn local_ip(&self) -> Ipv4Addr {
        self.local_ip
    }

    #[must_use]
    pub const fn peer_ip(&self) -> Ipv4Addr {
        self.remote_ip
    }

    #[must_use]
    pub const fn key(&self) -> &[u8; 32] {
        &self.remote_key
    }

    #[must_use]
    pub fn is_current(&self, map: &MapSnapshot, now: Now) -> bool {
        map.local_ipv4(now.unix_secs) == Some(self.local_ip)
            && map.node().is_some_and(|node| node.key == self.local_key)
            && map
                .peer_for_ipv4(self.remote_ip, now.unix_secs)
                .is_some_and(|node| {
                    node.key == self.remote_key
                        && protocol_for_peer(node.capability_version) == self.handshake_protocol
                })
    }

    /// Start a handshake without an inner packet when a peer needs a new session.
    ///
    /// # Errors
    /// Rejects changed map bindings and failed protocol operations. When the
    /// protocol rate limit is still active, returns `Ok(None)`.
    pub fn start_handshake<'a>(
        &mut self,
        map: &MapSnapshot,
        now: Now,
        out: &'a mut [u8],
        entropy: &mut dyn EntropySource,
    ) -> Result<Option<&'a [u8]>, Error> {
        if !self.is_current(map, now) {
            return Err(Error::PeerUnavailable);
        }
        match protocol_call!(CONTROL, self.tunnel.initiate_handshake(now, out, entropy)) {
            Ok(packet) => Ok(Some(packet)),
            Err(wireguard_sans_io::Error::HandshakeRateLimited) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Encode an unpadded IPv4 packet addressed to this peer.
    ///
    /// # Errors
    /// Rejects invalid or misrouted packets, changed map bindings, or failed protocol operations.
    pub fn encapsulate<'a>(
        &mut self,
        map: &MapSnapshot,
        now: Now,
        plaintext: &[u8],
        out: &'a mut [u8],
        entropy: &mut dyn EntropySource,
    ) -> Result<Encapsulated<'a>, Error> {
        if !self.is_current(map, now) {
            return Err(Error::PeerUnavailable);
        }
        if plaintext.len() > usize::from(MTU)
            || crate::unpadded_ipv4_packet(plaintext).is_none()
            || addresses(plaintext) != Some((self.local_ip, self.remote_ip))
        {
            return Err(Error::InvalidPacket);
        }
        Ok(protocol_call!(
            ENCODE,
            self.tunnel.encapsulate(now, plaintext, out, entropy)
        )?)
    }

    /// Decipher a datagram and authorize authenticated data against the current map.
    ///
    /// # Errors
    /// Drops invalid datagrams, unexpected keys, and plaintext forbidden by the policy.
    pub fn decapsulate<'a>(
        &mut self,
        map: &MapSnapshot,
        now: Now,
        source: Source<'_>,
        datagram: &[u8],
        out: &'a mut [u8],
        entropy: &mut dyn EntropySource,
    ) -> Result<Ingress<'a>, Error> {
        if !self.is_current(map, now) {
            return Err(Error::PeerUnavailable);
        }
        if datagram.len() > MAX_TRANSPORT_DATAGRAM_BYTES
            && (self.handshake_protocol != HandshakeProtocol::TailscaleHybrid
                || datagram.len() != HYBRID_HANDSHAKE_INITIATION_LEN
                || !matches!(datagram, [1, ..]))
        {
            return Err(Error::InvalidPacket);
        }
        let (remote, under_load) = match source {
            Source::Direct {
                cookie_address,
                under_load,
            } => (cookie_address, under_load),
            Source::Derp { sender } if sender == self.key() => (sender.as_slice(), false),
            Source::Derp { .. } => return Err(Error::PeerUnavailable),
        };
        match protocol_call!(
            DECODE,
            self.tunnel
                .decapsulate(now, remote, under_load, datagram, out, entropy)
        )? {
            Received::Data(plaintext) => {
                let packet = crate::ipv4_packet(plaintext).ok_or(Error::Policy)?;
                #[cfg(feature = "wireguard-traffic")]
                if let Some(traffic) = self.traffic {
                    traffic.received(packet.len());
                }
                if !map.permits_inbound_ipv4(&self.remote_key, packet, now.unix_secs)
                    || addresses(packet) != Some((self.remote_ip, self.local_ip))
                {
                    return Err(Error::Policy);
                }
                Ok(Ingress::Data(packet))
            }
            Received::Reply(reply) => Ok(Ingress::Reply(reply)),
            Received::HandshakeComplete => Ok(Ingress::HandshakeComplete),
            Received::Keepalive => Ok(Ingress::Keepalive),
            Received::CookieStored => Ok(Ingress::Idle),
        }
    }

    /// Produce timer-driven protocol output.
    ///
    /// # Errors
    /// Returns an error if the peer bindings have changed or protocol processing fails.
    pub fn poll<'a>(
        &mut self,
        map: &MapSnapshot,
        now: Now,
        out: &'a mut [u8],
        entropy: &mut dyn EntropySource,
    ) -> Result<PollOutput<'a>, Error> {
        if !self.is_current(map, now) {
            return Err(Error::PeerUnavailable);
        }
        Ok(protocol_call!(
            CONTROL,
            self.tunnel.poll(now, out, entropy)
        )?)
    }

    #[must_use]
    pub fn next_wake(&self) -> Option<Ticks> {
        self.tunnel.next_wake()
    }
}

fn addresses(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let [src_1, src_2, src_3, src_4, dst_1, dst_2, dst_3, dst_4] = *packet.get(12..20)? else {
        return None;
    };
    Some((
        Ipv4Addr::new(src_1, src_2, src_3, src_4),
        Ipv4Addr::new(dst_1, dst_2, dst_3, dst_4),
    ))
}
