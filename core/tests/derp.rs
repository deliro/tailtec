#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::disallowed_macros
)]

use tailtec_core::derp::{Error, Handshake, Header, Kind, Received};
use x25519_dalek::StaticSecret;

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N.saturating_mul(2));
    let mut bytes = [0; N];
    for (byte, pair) in bytes.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
        *byte = u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    bytes
}

// Go's golang.org/x/crypto/nacl/box using private keys [9;32] and [7;32]
// and nonces [6;24] and [8;24], respectively.
fn greeting() -> [u8; 40] {
    bytes("44455250f09f949113be4feaeaf204c7fd3358fc9c00721881d174278128227ec674f37f7fe97b6d")
}

fn server_info() -> [u8; 53] {
    bytes(
        "08080808080808080808080808080808080808080808080837d2553910ccd19b6b8091c9cc1b924c6bcbf5e2ff04754cdaeae2f9bb",
    )
}

#[test]
fn authenticates_go_box_and_retains_routing_keys() {
    let (handshake, client_frame) =
        Handshake::start(&StaticSecret::from([9; 32]), &greeting(), [6; 24]).unwrap();
    let expected: [u8; 129] = bytes(concat!(
        "020000007c",
        "57db4b359f23ae5e146e4e2512056704722506348c150c14753d0c933d04d421",
        "060606060606060606060606060606060606060606060606",
        "a508aea97e774464844736426ac3d6a491a1cca3b875e34b33db35bd4a10fa1423eb114c329ad31abf4ffefd20c9faf614842c39e79f09ec910ffaa97abffc529d0e4426",
    ));
    assert_eq!(client_frame, expected);
    let session = handshake.finish(&mut server_info()).unwrap();
    let mut packet = [3; 37];
    packet[32..].copy_from_slice(b"hello");
    let header = Header::decode([0x05, 0, 0, 0, 37]).unwrap();
    assert_eq!(
        session.receive(header, &packet),
        Ok(Received::Packet {
            sender: &[3; 32],
            data: b"hello",
        })
    );
    assert_eq!(session.send_header(5).unwrap(), [0x04, 0, 0, 0, 37]);
    let ping = [1, 2, 3, 4, 5, 6, 7, 8];
    let header = Header::decode([0x12, 0, 0, 0, 8]).unwrap();
    assert_eq!(session.receive(header, &ping), Ok(Received::Ping(ping)));
}

#[test]
fn rejects_reflection_tampering_small_order_points_and_bad_lengths() {
    let node = StaticSecret::from([9; 32]);
    let (handshake, mut client_frame) = Handshake::start(&node, &greeting(), [6; 24]).unwrap();
    assert_eq!(
        handshake.finish(&mut client_frame[37..]).err(),
        Some(Error::Authentication),
    );

    let (handshake, _) = Handshake::start(&node, &greeting(), [6; 24]).unwrap();
    let mut forged = server_info();
    forged[50] ^= 1;
    assert_eq!(
        handshake.finish(&mut forged).err(),
        Some(Error::Authentication),
    );

    let mut small_order = greeting();
    small_order[8..].fill(0);
    assert_eq!(
        Handshake::start(&node, &small_order, [6; 24]).err(),
        Some(Error::Authentication),
    );
    assert_eq!(Header::decode([0x05, 0, 1, 0, 33]), Err(Error::Length),);
    assert_eq!(Header::new(Kind::ServerKey, 1025), Err(Error::Length),);
    assert_eq!(Header::new(Kind::KeepAlive, 1), Err(Error::Length));
}
