#![allow(clippy::disallowed_macros, clippy::indexing_slicing)]

use core::net::{Ipv4Addr, SocketAddrV4};

use tailtec_core::stun::BindingRequest;

const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 17), 3478);
const RESPONSE: [u8; 32] = [
    1, 1, 0, 12, 0x21, 0x12, 0xa4, 0x42, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 0, 0x20, 0, 8, 0, 1,
    0x93, 0x7c, 0xe7, 0x21, 0xc0, 0x45,
];

#[test]
fn matches_tailscale_binding_request_and_decodes_xor_mapped_endpoint() {
    let binding = BindingRequest::new(SERVER, [7; 12]);
    let expected = [
        0, 1, 0, 20, 0x21, 0x12, 0xa4, 0x42, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 0x80, 0x22, 0, 8,
        b't', b'a', b'i', b'l', b'n', b'o', b'd', b'e', 0x80, 0x28, 0, 4, 0x75, 0x9f, 0x50, 0xd3,
    ];
    assert_eq!(binding.encode(), expected);
    assert_eq!(
        binding.read_response(SERVER, &RESPONSE),
        Some(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 45678))
    );
}

#[test]
fn rejects_unmatched_source_transaction_lengths_and_fingerprint() {
    let binding = BindingRequest::new(SERVER, [7; 12]);
    let wrong_port = SocketAddrV4::new(*SERVER.ip(), 3479);
    assert_eq!(binding.read_response(wrong_port, &RESPONSE), None);
    assert_eq!(
        BindingRequest::new(SERVER, [8; 12]).read_response(SERVER, &RESPONSE),
        None
    );
    assert_eq!(binding.read_response(SERVER, &RESPONSE[..31]), None);
    let mut invalid = RESPONSE;
    invalid[23] = 12;
    assert_eq!(binding.read_response(SERVER, &invalid), None);

    let mut invalid = [0; 40];
    invalid[..32].copy_from_slice(&RESPONSE);
    invalid[3] = 20;
    invalid[32..].copy_from_slice(&[0x80, 0x28, 0, 4, 0, 0, 0, 0]);
    assert_eq!(binding.read_response(SERVER, &invalid), None);
}
