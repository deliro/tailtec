#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::disallowed_macros
)]

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N.saturating_mul(2));
    let mut bytes = [0; N];
    for (byte, pair) in bytes.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
        *byte = u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    bytes
}

#[test]
fn discovers_a_map_peer_using_authenticated_go_wire_format() {
    use tailtec_core::disco::{Discovery, Error as DiscoError, Message, is_discovery};

    let initiator = Discovery::new([9; 32]).unwrap();
    let responder = Discovery::new([7; 32]).unwrap();
    let client = initiator.channel(*responder.public_key()).unwrap();
    let server = responder.channel(*initiator.public_key()).unwrap();
    let probe = client.ping([6; 24], [3; 12], &[4; 32]).unwrap();
    assert_eq!(
        probe,
        bytes(concat!(
            "5453f09f92ac",
            "57db4b359f23ae5e146e4e2512056704722506348c150c14753d0c933d04d421",
            "060606060606060606060606060606060606060606060606",
            "26c5cbdcc7ce86a55272fdeb805fe1a5eb83b9c5c90589275efa0c8c6531bd7149ae762366f7b979c869c08d56b89bde32c1584dadfa608db731dcd91fd2",
        ))
    );
    assert!(is_discovery(&probe));

    let mut scratch = [0; 256];
    assert_eq!(
        server.open(&probe, &mut scratch),
        Ok(Message::Ping {
            transaction: [3; 12],
            node_key: Some([4; 32]),
        })
    );
    let observed = "127.3.3.40:14".parse().unwrap();
    let answer = server.pong([8; 24], [3; 12], observed).unwrap();
    assert_eq!(
        client.open(&answer, &mut scratch),
        Ok(Message::Pong {
            transaction: [3; 12],
            observed,
        })
    );
    let mut forged = answer;
    forged[0x38] ^= 1;
    assert_eq!(
        client.open(&forged, &mut scratch),
        Err(DiscoError::Authentication)
    );
    assert_eq!(
        server.open(&answer, &mut scratch),
        Err(DiscoError::Authentication)
    );
    assert_eq!(server.open(&probe, &mut []), Err(DiscoError::Length));
}
