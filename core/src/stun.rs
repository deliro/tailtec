//! Discover the external IPv4 endpoint of the current UDP socket.

use core::net::{Ipv4Addr, SocketAddrV4};
use crc::{CRC_32_ISO_HDLC, Crc};

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const CRC: Crc<u32> = Crc::<u32>::new(&CRC_32_ISO_HDLC);
const REQUEST_BYTES: usize = 40;
pub const TRANSACTION_BYTES: usize = 12;

/// A binding request bound to one map-supplied server and random transaction ID.
#[derive(Clone, Copy)]
pub struct BindingRequest {
    server: SocketAddrV4,
    transaction: [u8; TRANSACTION_BYTES],
}

impl BindingRequest {
    #[must_use]
    pub const fn new(server: SocketAddrV4, transaction: [u8; TRANSACTION_BYTES]) -> Self {
        Self {
            server,
            transaction,
        }
    }

    #[must_use]
    pub fn encode(self) -> [u8; REQUEST_BYTES] {
        let [c1, c2, c3, c4] = COOKIE;
        let [t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12] = self.transaction;
        let mut packet = [
            0, 1, 0, 20, c1, c2, c3, c4, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12,
            // Tailscale relay STUN servers require the SOFTWARE attribute and fingerprint.
            0x80, 0x22, 0, 8, b't', b'a', b'i', b'l', b'n', b'o', b'd', b'e', 0x80, 0x28, 0, 4, 0,
            0, 0, 0,
        ];
        if let Some((header, checksum)) = packet.split_at_mut_checked(36) {
            let prefix = header.get(..32).unwrap_or_default();
            checksum.copy_from_slice(&fingerprint(prefix));
        }
        packet
    }

    #[must_use]
    pub fn read_response(self, source: SocketAddrV4, packet: &[u8]) -> Option<SocketAddrV4> {
        if source != self.server {
            return None;
        }
        let [1, 1, len_hi, len_lo, 0x21, 0x12, 0xa4, 0x42, tail @ ..] = packet else {
            return None;
        };
        let (transaction, mut attributes) = tail.split_first_chunk::<TRANSACTION_BYTES>()?;
        if transaction != &self.transaction
            || usize::from(u16::from_be_bytes([*len_hi, *len_lo])) != attributes.len()
        {
            return None;
        }

        let mut endpoint = None;
        while !attributes.is_empty() {
            let ([type_hi, type_lo, size_hi, size_lo], rest) =
                attributes.split_first_chunk::<4>()?;
            let kind = u16::from_be_bytes([*type_hi, *type_lo]);
            let size = usize::from(u16::from_be_bytes([*size_hi, *size_lo]));
            let padded_size = size.saturating_add(3) & !3;
            let (data, remainder) = rest.split_at_checked(padded_size)?;
            let value = data.get(..size)?;
            match kind {
                0x0001 | 0x0020 | 0x8020 => {
                    let parsed = address(value, kind != 0x0001)?;
                    if endpoint.is_some_and(|prior| prior != parsed) {
                        return None;
                    }
                    endpoint = Some(parsed);
                }
                0x8028
                    if !remainder.is_empty()
                        || value != fingerprint(packet.get(..packet.len().checked_sub(8)?)?) =>
                {
                    return None;
                }
                _ => (),
            }
            attributes = remainder;
        }
        endpoint
    }
}

fn address(bytes: &[u8], xor: bool) -> Option<SocketAddrV4> {
    let [0, 1, high, low, a, b, c, d] = *bytes else {
        return None;
    };
    let mut port = u16::from_be_bytes([high, low]);
    let mut ip = [a, b, c, d];
    if xor {
        port ^= 0x2112;
        for (byte, mask) in ip.iter_mut().zip(COOKIE) {
            *byte ^= mask;
        }
    }
    let ip = Ipv4Addr::from(ip);
    (port != 0
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_broadcast())
    .then_some(SocketAddrV4::new(ip, port))
}

const fn fingerprint(packet: &[u8]) -> [u8; 4] {
    (CRC.checksum(packet) ^ 0x5354_554e).to_be_bytes()
}
