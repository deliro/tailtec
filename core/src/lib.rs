#![no_std]

extern crate alloc;

mod bounded_json;

pub mod admin;
pub mod control_key;
pub mod derp;
pub mod disco;
pub mod http2;
pub mod map_poll;
pub mod netmap;
pub mod registration;
pub mod roughtime;
pub mod setup_http;
pub mod socks5;
pub mod stun;
pub mod ts2021;
pub mod virtual_ip;
pub mod wireguard;

/// Extract one IPv4 packet from authenticated tunnel plaintext, excluding padding.
/// The IP stack remains responsible for validating the header checksum.
#[must_use]
pub fn ipv4_packet(plaintext: &[u8]) -> Option<&[u8]> {
    let [first, _, len_hi, len_lo, ..] = *plaintext else {
        return None;
    };
    let header_len = usize::from(first & 0x0f) << 2;
    if first >> 4 != 4 || header_len < 20 || plaintext.len() < header_len {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    if total < header_len {
        return None;
    }
    plaintext.get(..total)
}

// ipv4_packet returns a prefix of bytes, so matching lengths guarantee
// that the declared IPv4 packet occupies the entire input.
fn unpadded_ipv4_packet(bytes: &[u8]) -> Option<&[u8]> {
    ipv4_packet(bytes).filter(|packet| packet.len() == bytes.len())
}

#[cfg(test)]
#[allow(clippy::disallowed_macros, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn trims_tunnel_padding_and_preserves_ip_options() {
        let mut packet = [0u8; 32];
        packet[0] = 0x46;
        packet[3] = 28;
        assert_eq!(ipv4_packet(&packet), Some(&packet[..28]));
        assert!(unpadded_ipv4_packet(&packet).is_none());
        assert_eq!(unpadded_ipv4_packet(&packet[..28]), Some(&packet[..28]));
    }

    #[test]
    fn rejects_invalid_lengths_and_versions() {
        let mut packet = [0u8; 32];
        for (first, total) in [(0x65, 20), (0x44, 20), (0x46, 20), (0x45, 33)] {
            packet[0] = first;
            packet[3] = total;
            assert!(ipv4_packet(&packet).is_none());
        }
        for length in 0..20 {
            assert!(ipv4_packet(&packet[..length]).is_none());
        }
    }
}
