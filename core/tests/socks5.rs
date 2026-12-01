#![allow(
    clippy::disallowed_macros,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]

use core::net::{Ipv4Addr, SocketAddrV4};
use tailtec_core::socks5::{
    Destination, Event, MAX_REQUEST_BYTES, Method, Parser, Progress, Reply, Request,
};

const HELLO: [u8; 4] = [5, 2, 2, 0];
const IPV4_REQUEST: [u8; 10] = [5, 1, 0, 1, 192, 0, 2, 17, 1, 0xbb];

fn negotiated() -> Parser {
    let mut parser = Parser::new();
    assert_eq!(
        parser.feed(&HELLO),
        Progress {
            consumed: HELLO.len(),
            event: Event::Method(Method::NoAuth)
        }
    );
    parser
}

fn domain_request(domain: &[u8], port: u16) -> Vec<u8> {
    let mut request = vec![5, 1, 0, 3, u8::try_from(domain.len()).unwrap()];
    request.extend_from_slice(domain);
    request.extend_from_slice(&port.to_be_bytes());
    request
}

#[test]
fn fragmented_greeting_selects_no_auth_only_after_the_complete_offer() {
    for split in 0..HELLO.len() {
        let mut parser = Parser::new();
        assert_eq!(
            parser.feed(&HELLO[..split]),
            Progress {
                consumed: split,
                event: Event::NeedMore
            }
        );
        assert_eq!(
            parser.feed(&HELLO[split..]),
            Progress {
                consumed: HELLO.len().saturating_sub(split),
                event: Event::Method(Method::NoAuth)
            }
        );
    }
    assert_eq!(Method::NoAuth.encode(), [5, 0]);
}

#[test]
fn ipv4_and_dns_addresses_survive_all_read_boundaries() {
    let domain = domain_request(b"Test-1.example.", 2000);
    for (wire, request) in [
        (
            IPV4_REQUEST.as_slice(),
            Request {
                destination: Destination::Ipv4(Ipv4Addr::new(192, 0, 2, 17)),
                port: 443,
            },
        ),
        (
            domain.as_slice(),
            Request {
                destination: Destination::Domain("Test-1.example."),
                port: 2000,
            },
        ),
    ] {
        for split in 0..wire.len() {
            let mut parser = negotiated();
            assert_eq!(
                parser.feed(&wire[..split]),
                Progress {
                    consumed: split,
                    event: Event::NeedMore
                }
            );
            assert_eq!(
                parser.feed(&wire[split..]),
                Progress {
                    consumed: wire.len().saturating_sub(split),
                    event: Event::Connect(request)
                }
            );
        }
        let mut parser = negotiated();
        for byte in wire.iter().take(wire.len().saturating_sub(1)) {
            assert_eq!(
                parser.feed(core::slice::from_ref(byte)).event,
                Event::NeedMore
            );
        }
        assert_eq!(
            parser
                .feed(core::slice::from_ref(wire.last().unwrap()))
                .event,
            Event::Connect(request)
        );
    }
}

#[test]
fn greeting_request_and_application_data_can_share_one_read() {
    let mut data = HELLO.to_vec();
    data.extend_from_slice(&IPV4_REQUEST);
    let payload = [0x55; 4096];
    data.extend_from_slice(&payload);

    let mut parser = Parser::new();
    let greeting = parser.feed(&data);
    assert_eq!(greeting.consumed, HELLO.len());
    assert_eq!(greeting.event, Event::Method(Method::NoAuth));
    let remaining = &data[greeting.consumed..];

    let request = parser.feed(remaining);
    assert_eq!(request.consumed, IPV4_REQUEST.len());
    assert!(matches!(request.event, Event::Connect(_)));
    assert_eq!(&remaining[request.consumed..], payload);
    assert_eq!(
        parser.feed(&payload),
        Progress {
            consumed: 0,
            event: Event::Close
        }
    );
}

#[test]
fn supports_full_method_count_and_bounded_dns_hostnames() {
    let mut greeting = [2; 257];
    greeting[..3].copy_from_slice(&[5, 255, 0]);
    let mut parser = Parser::new();
    assert_eq!(parser.feed(&greeting[..256]).event, Event::NeedMore);
    assert_eq!(
        parser.feed(&greeting[256..]).event,
        Event::Method(Method::NoAuth)
    );
    let name = format!(
        "{}.{}.{}.{}.",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    let request = domain_request(name.as_bytes(), u16::MAX);
    assert_eq!(request.len(), MAX_REQUEST_BYTES);
    assert_eq!(
        parser.feed(&request).event,
        Event::Connect(Request {
            destination: Destination::Domain(&name),
            port: u16::MAX
        })
    );

    let mut parser = negotiated();
    let request = domain_request(&[b'a'; 255], 80);
    assert_eq!(
        parser.feed(&request),
        Progress {
            consumed: 5,
            event: Event::Reject(Reply::GeneralFailure)
        }
    );
}

#[test]
fn rejects_unsupported_methods_commands_and_address_types() {
    for offer in [&[5, 0][..], &[5, 2, 1, 2]] {
        let mut parser = Parser::new();
        assert_eq!(parser.feed(offer).event, Event::Method(Method::Unsupported));
        assert_eq!(
            parser.feed(&IPV4_REQUEST),
            Progress {
                consumed: 0,
                event: Event::Close
            }
        );
    }
    assert_eq!(Method::Unsupported.encode(), [5, 0xff]);
    assert_eq!(Parser::new().feed(&[4, 1, 0]).event, Event::Close);

    for (header, code) in [
        ([5, 2, 0, 1], Reply::CommandNotSupported),
        ([5, 3, 0, 1], Reply::CommandNotSupported),
        ([5, 255, 0, 3], Reply::CommandNotSupported),
        ([5, 1, 0, 4], Reply::AddressTypeNotSupported),
        ([5, 1, 0, 0], Reply::AddressTypeNotSupported),
        ([5, 1, 1, 1], Reply::GeneralFailure),
        ([4, 1, 0, 1], Reply::GeneralFailure),
    ] {
        assert_eq!(negotiated().feed(&header).event, Event::Reject(code));
    }
}

#[test]
fn rejects_bad_dns_names_without_holding_unbounded_payload() {
    let too_long_label = [b'a'; 64];
    for name in [
        &b""[..],
        &b"a..com"[..],
        &b".host"[..],
        b".",
        &b"-other.invalid"[..],
        &b"foo-.invalid"[..],
        &b"other/host"[..],
        &b"oth\x00er"[..],
        &b"oth\xffer"[..],
        &too_long_label[..],
    ] {
        let mut parser = negotiated();
        assert_eq!(
            parser.feed(&domain_request(name, 80)).event,
            Event::Reject(Reply::GeneralFailure)
        );
    }
}

#[test]
fn eof_during_greeting_closes_and_partial_request_rejects() {
    for split in 0..HELLO.len() {
        let mut parser = Parser::new();
        assert_eq!(parser.feed(&HELLO[..split]).event, Event::NeedMore);
        assert_eq!(parser.end_of_input(), Event::Close);
    }
    for split in 1..IPV4_REQUEST.len() {
        let mut parser = negotiated();
        assert_eq!(parser.feed(&IPV4_REQUEST[..split]).event, Event::NeedMore);
        assert_eq!(parser.end_of_input(), Event::Reject(Reply::GeneralFailure));
        assert_eq!(parser.feed(&IPV4_REQUEST[split..]).event, Event::Close);
    }
}

#[test]
fn replies_use_network_order_and_standard_failure_values() {
    let bound = SocketAddrV4::new(Ipv4Addr::new(10, 1, 30, 37), 32123);
    assert_eq!(
        Reply::Success.encode(Some(bound)),
        [5, 0, 0, 1, 10, 1, 30, 37, 0x7d, 0x7b]
    );
    for (reply, code) in [
        (Reply::GeneralFailure, 1),
        (Reply::ConnectionNotAllowed, 2),
        (Reply::NetworkUnreachable, 3),
        (Reply::HostUnreachable, 4),
        (Reply::ConnectionRefused, 5),
        (Reply::TtlExpired, 6),
        (Reply::CommandNotSupported, 7),
        (Reply::AddressTypeNotSupported, 8),
    ] {
        assert_eq!(reply.encode(None), [5, code, 0, 1, 0, 0, 0, 0, 0, 0]);
    }
}
