#![allow(
    clippy::disallowed_macros,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "The host tests assert on fixed packet offsets and fail if an expected reply is absent."
)]

use core::net::Ipv4Addr;

#[path = "../../firmware/src/dhcp/packet.rs"]
mod packet;

use packet::{BUFFER_SIZE, Responder, SERVER_ADDRESS};

const CLIENT_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 4, 2);
const COOKIE: [u8; 4] = [99, 130, 83, 99];
const TRANSACTION: [u8; 4] = [0xc0, 0xde, 0x12, 0x34];
const CLIENT: [u8; 6] = [2, 0, 0, 50, 0, 3];
const SECOND_CLIENT: [u8; 6] = [2, 0, 0, 60, 0, 3];
const DISCOVER: &[u8] = &[0, 53, 1, 1, 55, 2, 3, 6, 61, 2, 0, 23, 255];
const REQUEST: &[u8] = &[53, 1, 3, 50, 4, 192, 168, 4, 2, 54, 4, 192, 168, 4, 1, 255];

fn packet(mac: [u8; 6], ciaddr: Ipv4Addr, options: &[u8]) -> Vec<u8> {
    let mut data = vec![0; 240];
    data[..4].copy_from_slice(&[1, 1, 6, 0]);
    data[4..8].copy_from_slice(&TRANSACTION);
    data[10] = 0x80;
    data[12..16].copy_from_slice(&ciaddr.octets());
    data[28..34].copy_from_slice(&mac);
    data[236..240].copy_from_slice(&COOKIE);
    data.extend_from_slice(options);
    data
}

#[test]
fn offers_a_local_address_and_acknowledges_the_request() {
    let mut responder = Responder::default();
    let mut response = [0; BUFFER_SIZE];
    let discover = packet(CLIENT, Ipv4Addr::UNSPECIFIED, DISCOVER);
    assert_eq!(
        responder.respond(&discover, 25_000, &mut response),
        Some((300, Ipv4Addr::BROADCAST)),
    );
    assert_eq!(&response[..4], &[2, 1, 6, 0]);
    assert_eq!(&response[4..8], &TRANSACTION);
    assert_eq!(&response[10..12], &[0x80, 0]);
    assert_eq!(&response[16..20], &CLIENT_ADDRESS.octets());
    assert_eq!(&response[28..34], &CLIENT);
    assert_eq!(&response[236..240], &COOKIE);
    // No router or DNS options, even though the phone requested them.
    assert_eq!(
        &response[240..266],
        &[
            53, 1, 2, 54, 4, 192, 168, 4, 1, 1, 4, 255, 255, 255, 0, 51, 4, 0, 0, 0, 90, 61, 2, 0,
            23, 255,
        ],
    );
    let select = packet(CLIENT, Ipv4Addr::UNSPECIFIED, REQUEST);
    assert_eq!(
        responder.respond(&select, 25_000, &mut response),
        Some((300, Ipv4Addr::BROADCAST)),
    );
    assert_eq!(&response[240..243], &[53, 1, 5]);
}

#[test]
fn renews_unicast_and_releases_the_lease_on_request() {
    let mut responder = Responder::default();
    let mut response = [0; BUFFER_SIZE];
    let select = packet(CLIENT, Ipv4Addr::UNSPECIFIED, REQUEST);
    let next_client = packet(SECOND_CLIENT, Ipv4Addr::UNSPECIFIED, DISCOVER);
    let renew = packet(CLIENT, CLIENT_ADDRESS, &[53, 1, 3, 255]);
    assert!(responder.respond(&select, 10_000, &mut response).is_some());
    assert_eq!(
        responder.respond(&renew, 50_000, &mut response),
        Some((300, CLIENT_ADDRESS)),
    );
    assert_eq!(&response[12..16], &CLIENT_ADDRESS.octets());
    assert_eq!(&response[240..243], &[53, 1, 5]);
    assert_eq!(
        responder.respond(&next_client, 100_000, &mut response),
        None
    );
    let [a, b, c, d] = SERVER_ADDRESS.octets();
    let release = packet(CLIENT, CLIENT_ADDRESS, &[53, 1, 7, 54, 4, a, b, c, d, 255]);
    assert_eq!(responder.respond(&release, 100_000, &mut response), None);
    assert_eq!(
        responder.respond(&next_client, 100_000, &mut response),
        Some((300, Ipv4Addr::BROADCAST)),
    );
    assert_eq!(&response[240..243], &[53, 1, 2]);
}

#[test]
fn expires_leases_and_handles_requests_for_other_addresses() {
    let mut responder = Responder::default();
    let mut response = [0; BUFFER_SIZE];
    let stale = packet(
        CLIENT,
        Ipv4Addr::UNSPECIFIED,
        &[53, 1, 3, 50, 4, 10, 1, 30, 101, 255],
    );
    assert_eq!(
        responder.respond(&stale, 25_000, &mut response),
        Some((300, Ipv4Addr::BROADCAST)),
    );
    assert_eq!(&response[12..20], &[0; 8]);
    assert_eq!(&response[240..243], &[53, 1, 6]);
    let other_server = packet(
        CLIENT,
        Ipv4Addr::UNSPECIFIED,
        &[53, 1, 3, 50, 4, 192, 168, 4, 2, 54, 4, 192, 168, 4, 7, 255],
    );
    assert_eq!(
        responder.respond(&other_server, 25_000, &mut response),
        None
    );
    let select = packet(CLIENT, Ipv4Addr::UNSPECIFIED, REQUEST);
    let next_client = packet(SECOND_CLIENT, Ipv4Addr::UNSPECIFIED, DISCOVER);
    assert!(responder.respond(&select, 25_000, &mut response).is_some());
    assert_eq!(
        responder.respond(&next_client, 114_999, &mut response),
        None
    );
    assert!(
        responder
            .respond(&next_client, 115_000, &mut response)
            .is_some()
    );
}

#[test]
fn ignores_truncated_and_malformed_packets() {
    let mut responder = Responder::default();
    let mut response = [0; BUFFER_SIZE];
    let valid = packet(CLIENT, Ipv4Addr::UNSPECIFIED, DISCOVER);
    for end in 0..valid.len() {
        assert_eq!(responder.respond(&valid[..end], 0, &mut response), None);
    }
    for options in [
        &[53, 2, 1, 1, 255][..],
        &[53, 1, 1, 53, 1, 3, 255][..],
        &[53, 1, 1, 61, 1, 0, 255][..],
    ] {
        let malformed = packet(CLIENT, Ipv4Addr::UNSPECIFIED, options);
        assert_eq!(responder.respond(&malformed, 0, &mut response), None);
    }
    let no_mac = packet([0; 6], Ipv4Addr::UNSPECIFIED, DISCOVER);
    assert_eq!(responder.respond(&no_mac, 0, &mut response), None);
}
