use core::net::Ipv4Addr;

use super::{ChaChaImpl, Now, PeerWithBackend};
use crate::netmap::MapSnapshot;

const BODY_LEN: usize = 16;
const ECHO_LEN: usize = 20 + 8 + BODY_LEN;

pub struct EchoProbe {
    packet: [u8; ECHO_LEN],
    source: Ipv4Addr,
    destination: Ipv4Addr,
}

impl EchoProbe {
    /// Construct an echo request with caller-provided unpredictable correlation data.
    #[must_use]
    pub fn new<B: ChaChaImpl>(peer: &PeerWithBackend<B>, token: [u8; BODY_LEN]) -> Self {
        let source = peer.local_ip();
        let destination = peer.peer_ip();
        let [s1, s2, s3, s4] = source.octets();
        let [d1, d2, d3, d4] = destination.octets();
        let [
            t1,
            t2,
            t3,
            t4,
            t5,
            t6,
            t7,
            t8,
            t9,
            t10,
            t11,
            t12,
            t13,
            t14,
            t15,
            t16,
        ] = token;
        let mut packet = [
            0x45, 0, 0, 44, 0, 0, 0x40, 0, 64, 1, 0, 0, s1, s2, s3, s4, d1, d2, d3, d4, 8, 0, 0, 0,
            t1, t2, 0, 1, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, t15, t16,
        ];
        if let Some((header, body)) = packet.split_at_mut_checked(20) {
            set_checksum(header, 10);
            set_checksum(body, 2);
        }
        Self {
            packet,
            source,
            destination,
        }
    }

    #[must_use]
    pub const fn request(&self) -> &[u8; ECHO_LEN] {
        &self.packet
    }

    /// Check that this probe's response is admissible under the current inbound policy.
    #[must_use]
    pub fn permitted<B: ChaChaImpl>(
        &self,
        map: &MapSnapshot,
        peer: &PeerWithBackend<B>,
        now: Now,
    ) -> bool {
        let mut reply = [0; ECHO_LEN];
        echo_reply(&self.packet, &mut reply).is_some_and(|packet| {
            map.authorize_inbound_ipv4(peer.key(), packet, now.unix_secs)
                .is_some()
        })
    }

    #[must_use]
    pub fn matches_reply(&self, packet: &[u8]) -> bool {
        let Some((header, body)) = echo_parts(packet, 0) else {
            return false;
        };
        super::addresses(header) == Some((self.destination, self.source))
            && body.get(4..) == self.packet.get(24..)
    }
}

/// Construct a reply to an authenticated, authorized IPv4 echo request.
#[must_use]
pub fn echo_reply<'a>(packet: &[u8], out: &'a mut [u8]) -> Option<&'a [u8]> {
    let (_, _) = echo_parts(packet, 8)?;
    let response = out.get_mut(..packet.len())?;
    response.copy_from_slice(packet);
    let (header, body) = response.split_at_mut_checked(20)?;
    let ip_addresses = header.get_mut(12..20)?;
    ip_addresses.rotate_left(4);
    *header.get_mut(8)? = 64;
    *body.first_mut()? = 0;
    set_checksum(header, 10);
    set_checksum(body, 2);
    Some(response)
}

fn echo_parts(packet: &[u8], kind: u8) -> Option<(&[u8], &[u8])> {
    let packet = crate::unpadded_ipv4_packet(packet)?;
    let (header, body) = packet.split_at_checked(20)?;
    let [0x45, _, _, _, _, _, fragment_high, 0, _, 1, ..] = header else {
        return None;
    };
    let [received, 0, _, _, _, _, _, _, ..] = body else {
        return None;
    };
    (*received == kind
        && fragment_high & !0x40 == 0
        && checksum(header) == 0
        && checksum(body) == 0)
        .then_some((header, body))
}

fn set_checksum(bytes: &mut [u8], offset: usize) {
    let field = offset..offset.saturating_add(2);
    if let Some(value) = bytes.get_mut(field.clone()) {
        value.fill(0);
        let sum = checksum(bytes).to_be_bytes();
        if let Some(value) = bytes.get_mut(field) {
            value.copy_from_slice(&sum);
        }
    }
}

fn checksum(bytes: &[u8]) -> u16 {
    let sum = bytes.chunks(2).fold(0u32, |sum, chunk| {
        let word = match chunk {
            [high, low] => u16::from_be_bytes([*high, *low]),
            [high] => u16::from_be_bytes([*high, 0]),
            _ => 0,
        };
        let sum = sum.saturating_add(u32::from(word));
        (sum & 0xffff).saturating_add(sum >> 16)
    });
    !u16::try_from(sum).unwrap_or_default()
}
