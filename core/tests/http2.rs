#![allow(
    clippy::arithmetic_side_effects,
    clippy::disallowed_macros,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use core::{
    convert::Infallible,
    future::{Future, pending, ready},
    pin::pin,
    task::{Context, Poll, Waker},
};

use embedded_io_async::{ErrorType, Read, Write};
use tailtec_core::{
    http2::{Error, post_map, register, register_in_place, update_map},
    map_poll::{LocalNetworkInfo, MAX_MESSAGE_BYTES, MAX_REQUEST_BYTES, MapRequest, Message},
};

const AUTHORITY: &str = "controlplane.tailscale.com";
const LB_HINT: &str = "nodekey:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const SETTINGS: u8 = 4;
const HEADERS: u8 = 1;
const DATA: u8 = 0;
const CONTINUATION: u8 = 9;

struct FragmentedIo {
    received: Vec<u8>,
    sent: Vec<u8>,
    cursor: usize,
    fragment: usize,
}

impl ErrorType for FragmentedIo {
    type Error = Infallible;
}

impl Read for FragmentedIo {
    fn read(&mut self, output: &mut [u8]) -> impl Future<Output = Result<usize, Self::Error>> {
        let input = &self.received[self.cursor..];
        let count = input.len().min(output.len()).min(self.fragment);
        output[..count].copy_from_slice(&input[..count]);
        self.cursor += count;
        ready(Ok(count))
    }
}

impl Write for FragmentedIo {
    fn write(&mut self, input: &[u8]) -> impl Future<Output = Result<usize, Self::Error>> {
        let count = input.len().min(self.fragment);
        self.sent.extend_from_slice(&input[..count]);
        ready(Ok(count))
    }

    fn flush(&mut self) -> impl Future<Output = Result<(), Self::Error>> {
        ready(Ok(()))
    }
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let [0, hi, mid, lo] = u32::try_from(payload.len()).unwrap().to_be_bytes() else {
        panic!("test frame too large");
    };
    let mut result = vec![hi, mid, lo, kind, flags];
    result.extend_from_slice(&stream.to_be_bytes());
    result.extend_from_slice(payload);
    result
}

fn server_settings() -> Vec<u8> {
    [frame(SETTINGS, 0, 0, &[]), frame(SETTINGS, 1, 0, &[])].concat()
}

fn exchange(
    received: Vec<u8>,
    fragment: usize,
    response: &mut [u8],
) -> (Result<usize, Error<Infallible>>, bool, Vec<u8>) {
    let mut io = FragmentedIo {
        received,
        sent: Vec::new(),
        cursor: 0,
        fragment,
    };
    let mut started = false;
    let result = {
        let mut future = pin!(register(
            &mut io,
            AUTHORITY,
            LB_HINT,
            b"{}",
            response,
            &mut started,
        ));
        let Poll::Ready(result) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("in-memory I/O must be ready");
        };
        result
    };
    (result, started, io.sent)
}

#[test]
fn registration_reuses_request_storage_for_a_full_fragmented_response() {
    let response = b"{\"MachineAuthorized\":true}";
    let input = [
        server_settings(),
        frame(HEADERS, 4, 1, b"\x88"),
        frame(DATA, 1, 1, response),
    ]
    .concat();
    let mut expected_response = [0; 26];
    let (expected_result, _, expected_request) = exchange(input.clone(), 1, &mut expected_response);
    let mut io = FragmentedIo {
        received: input,
        sent: Vec::new(),
        cursor: 0,
        fragment: 1,
    };
    let mut buffer = [0xa5; 26];
    buffer[..2].copy_from_slice(b"{}");
    let mut started = false;
    assert_eq!(
        poll_registration_in_place(&mut io, &mut buffer, &mut started),
        Poll::Ready(Ok(response.len())),
    );
    assert_eq!(expected_result, Ok(response.len()));
    assert!(started);
    assert_eq!(io.sent, expected_request);
    assert_eq!(buffer, *response);
}

#[test]
fn in_place_registration_rejects_a_body_larger_than_its_storage() {
    let mut io = FragmentedIo {
        received: [
            server_settings(),
            frame(HEADERS, 4, 1, b"\x88"),
            frame(DATA, 1, 1, b"large"),
        ]
        .concat(),
        sent: Vec::new(),
        cursor: 0,
        fragment: 1,
    };
    let mut buffer = *b"{}";
    let mut started = false;
    assert_eq!(
        poll_registration_in_place(&mut io, &mut buffer, &mut started),
        Poll::Ready(Err(Error::Limit)),
    );
    assert!(started);
    assert!(io.sent.ends_with(&frame(DATA, 1, 1, b"{}")));
    assert_eq!(buffer, *b"{}");
}

#[test]
fn cancelling_in_place_registration_during_a_body_read_releases_storage() {
    let partial_data_frame = frame(DATA, 1, 1, b"test");
    let mut io = StalledRead(FragmentedIo {
        received: [
            server_settings(),
            frame(HEADERS, 4, 1, b"\x88"),
            partial_data_frame[..11].to_vec(),
        ]
        .concat(),
        sent: Vec::new(),
        cursor: 0,
        fragment: 1,
    });
    let mut buffer = *b"{}xx";
    let mut started = false;
    assert_eq!(
        poll_registration_in_place(&mut io, &mut buffer, &mut started),
        Poll::Pending,
    );
    assert!(started);
    assert!(io.0.sent.ends_with(&frame(DATA, 1, 1, b"{}")));
    assert_eq!(&buffer[..2], b"te");
    buffer.copy_from_slice(b"next");
    assert_eq!(buffer, *b"next");
}

fn poll_registration_in_place(
    io: &mut (impl Read<Error = Infallible> + Write),
    buffer: &mut [u8],
    started: &mut bool,
) -> Poll<Result<usize, Error<Infallible>>> {
    pin!(register_in_place(
        io, AUTHORITY, LB_HINT, buffer, 2, started
    ))
    .as_mut()
    .poll(&mut Context::from_waker(Waker::noop()))
}

struct StalledRead(FragmentedIo);

impl ErrorType for StalledRead {
    type Error = Infallible;
}

impl Read for StalledRead {
    async fn read(&mut self, output: &mut [u8]) -> Result<usize, Self::Error> {
        if self.0.cursor == self.0.received.len() {
            pending().await
        } else {
            self.0.read(output).await
        }
    }
}

impl Write for StalledRead {
    fn write(&mut self, input: &[u8]) -> impl Future<Output = Result<usize, Self::Error>> {
        self.0.write(input)
    }

    fn flush(&mut self) -> impl Future<Output = Result<(), Self::Error>> {
        self.0.flush()
    }
}

#[test]
fn posts_registration_and_reads_fragmented_go_hpack_headers_and_padded_data() {
    // Go x/net/http2/hpack Encoder after SetMaxDynamicTableSize(0):
    // :status 200, content-type application/json, content-length 12,
    // date Wed, 25 Nov 2026 14:00:00 GMT, x-control-test edge/control.
    let headers = b"\x20\x88\x0f\x10\x8b\x1d\x75\xd0\x62\x0d\x26\x3d\x4c\x74\x41\xea\x0f\x0d\x02\x31\x32\x0f\x12\x96\xe4\x59\x3e\x94\x13\x6a\x69\x3f\x75\x04\x01\x38\xa0\x5a\xb8\x00\x5c\x00\x14\xc5\xa3\x7f\x00\x8a\xf2\xb1\x0f\x52\x6c\x3d\x0b\x24\xa8\x4f\x89\x2c\x93\x15\x82\x1e\xa4\xd8\x7a\x3f";
    // Pad length and priority precede the first field fragment. A pad byte follows it.
    let header_start = [&[1, 0, 0, 0, 0, 0][..], &headers[..7], &[0]].concat();
    let input = [
        frame(SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 1]),
        frame(8, 0, 0, &[0, 0, 0, 2]),
        frame(6, 0, 0, b"12345678"),
        frame(SETTINGS, 1, 0, &[]),
        frame(HEADERS, 0x28, 1, &header_start),
        frame(CONTINUATION, 4, 1, &headers[7..]),
        frame(DATA, 8, 1, b"\x02{\"ok\"\x00\x00"),
        frame(DATA, 1, 1, b": true}"),
    ]
    .concat();
    let mut response = [0; 32];
    let (result, started, outgoing) = exchange(input, 1, &mut response);
    assert_eq!(result, Ok(12));
    assert!(started);
    assert_eq!(&response[..12], b"{\"ok\": true}");

    let mut request_headers = vec![0x83, 0x87, 1, u8::try_from(AUTHORITY.len()).unwrap()];
    request_headers.extend_from_slice(AUTHORITY.as_bytes());
    request_headers.extend_from_slice(b"\x04\x11/machine/register");
    request_headers.extend_from_slice(b"\x0f\x10\x10application/json\x0f\x0d\x012");
    request_headers.extend_from_slice(b"\x0f\x01\x08identity\x00\x05ts-lb");
    request_headers.push(u8::try_from(LB_HINT.len()).unwrap());
    request_headers.extend_from_slice(LB_HINT.as_bytes());
    let expected = [
        PREFACE,
        &frame(
            SETTINGS,
            0,
            0,
            &[0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 6, 0, 0, 16, 0],
        ),
        &frame(SETTINGS, 1, 0, &[]),
        &frame(6, 1, 0, b"12345678"),
        &frame(HEADERS, 4, 1, &request_headers),
        &frame(DATA, 1, 1, b"{}"),
    ]
    .concat();
    assert_eq!(outgoing, expected);
}

#[test]
fn waits_for_settings_ack_before_sending_registration() {
    for (input, expected) in [
        (frame(SETTINGS, 0, 0, &[]), Error::UnexpectedEof),
        (frame(SETTINGS, 1, 0, &[]), Error::Protocol),
        (
            [frame(SETTINGS, 0, 0, &[]), frame(HEADERS, 5, 1, &[0x88])].concat(),
            Error::Protocol,
        ),
        (
            [
                frame(SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 0]),
                frame(SETTINGS, 1, 0, &[]),
            ]
            .concat(),
            Error::Limit,
        ),
    ] {
        let (result, started, _) = exchange(input, 3, &mut []);
        assert_eq!(result, Err(expected));
        assert!(!started);
    }
    let (result, started, _) = exchange(Vec::new(), 0, &mut []);
    assert_eq!(result, Err(Error::WriteZero));
    assert!(!started);
}

#[test]
fn bounds_and_validates_response_frames() {
    let cases = [
        (frame(DATA, 1, 1, b"x"), Error::Protocol),
        (frame(HEADERS, 5, 1, &[0x8d]), Error::Status(404)),
        (frame(HEADERS, 5, 3, &[0x88]), Error::Protocol),
        (frame(3, 0, 1, &[0, 0, 0, 8]), Error::Reset(8)),
        (frame(7, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 2]), Error::GoAway(2)),
        (
            [frame(HEADERS, 0, 1, &[0x88]), frame(6, 0, 0, b"12345678")].concat(),
            Error::Protocol,
        ),
        (
            [frame(HEADERS, 4, 1, &[0x88]), frame(DATA, 9, 1, b"\x02x")].concat(),
            Error::Protocol,
        ),
        (
            [frame(HEADERS, 4, 1, &[0x88]), frame(DATA, 1, 1, b"large")].concat(),
            Error::Limit,
        ),
        (
            [
                frame(HEADERS, 4, 1, b"\x88\x0f\x0d\x013"),
                frame(DATA, 1, 1, b"xy"),
            ]
            .concat(),
            Error::Protocol,
        ),
    ];
    for (response_wire, expected) in cases {
        let mut input = server_settings();
        input.extend_from_slice(&response_wire);
        let (result, started, _) = exchange(input, 3, &mut [0; 4]);
        assert_eq!(result, Err(expected));
        assert!(started);
    }
}

#[test]
fn rejects_compression_errors_and_oversized_headers() {
    for headers in [
        &b"\x88\xbe"[..],                         // Dynamic index 62.
        &b"\x88\x20"[..],                         // Table update after a field.
        &b"\x88\x21"[..],                         // Nonzero table after fields.
        &b"\x21\x88"[..],                         // Nonzero table before fields.
        &b"\x88\x00\x81\xff\x00"[..],             // Padding too long.
        &b"\x88\x00\x84\xff\xff\xff\xff\x00"[..], // EOS symbol.
        &b"\xff\xff\xff\xff\xff\xff\x80"[..],     // Overflowing HPACK integer.
        &b"\x88\x88"[..],                         // Duplicate status.
        &b"\x8f\x88"[..],                         // Status after ordinary field.
    ] {
        let mut input = server_settings();
        input.extend(frame(HEADERS, 5, 1, headers));
        assert_eq!(exchange(input, 8, &mut []).0, Err(Error::Compression));
    }

    for size in [128, 2049] {
        let mut headers = vec![0xa1; size]; // Static date field counts toward list size.
        headers[0] = 0x88;
        let mut input = server_settings();
        input.extend(frame(HEADERS, 5, 1, &headers));
        assert_eq!(exchange(input, 8, &mut []).0, Err(Error::Limit));
    }
}

#[test]
fn accepts_informational_headers_and_trailers() {
    let mut input = server_settings();
    input.extend(frame(HEADERS, 4, 1, b"\x08\x03103"));
    input.extend(frame(HEADERS, 4, 1, b"\x88\x0f\x0d\x012"));
    input.extend(frame(DATA, 0, 1, b"{}"));
    input.extend(frame(HEADERS, 5, 1, b"\x00\x07x-check\x02ok"));
    let mut output = [0; 2];
    assert_eq!(exchange(input, 2, &mut output).0, Ok(2));
    assert_eq!(&output, b"{}");
}

#[test]
fn map_stream_restores_both_windows_and_reads_across_frame_and_message_boundaries() {
    let map = vec![b'x'; 70_000];
    let map_len = u32::try_from(map.len()).unwrap().to_le_bytes();
    let keepalive = br#"{"KeepAlive":true}"#;
    let keepalive_len = u32::try_from(keepalive.len()).unwrap().to_le_bytes();

    let mut input = server_settings();
    input.extend_from_slice(&frame(HEADERS, 4, 1, &[0x88]));
    // Use a padded frame splitting the length, exercising credit for the
    // padding length field and pad bytes as well as the real body data.
    input.extend_from_slice(&frame(DATA, 8, 1, &[2, map_len[0], 0, 0]));
    let body = [&map_len[1..], &map, &keepalive_len, keepalive].concat();
    for part in body.chunks(16_384) {
        input.extend_from_slice(&frame(DATA, 0, 1, part));
    }
    input.extend_from_slice(&frame(DATA, 1, 1, &[]));
    let mut io = FragmentedIo {
        received: input,
        sent: Vec::new(),
        cursor: 0,
        fragment: 37,
    };
    let mut started = false;
    {
        let mut future = pin!(async {
            let mut stream = post_map(&mut io, AUTHORITY, LB_HINT, b"{}", &mut started)
                .await
                .unwrap();
            for expected in [&map[..], &keepalive[..]] {
                let mut message = Message::next(&mut stream).await.unwrap().unwrap();
                assert_eq!(message.size(), expected.len());
                let mut count = 0;
                let mut chunk = [0; 512];
                loop {
                    let read = message.read(&mut stream, &mut chunk).await.unwrap();
                    if read == 0 {
                        break;
                    }
                    assert_eq!(&chunk[..read], &expected[count..count + read]);
                    count += read;
                }
                assert_eq!(count, expected.len());
            }
            assert!(Message::next(&mut stream).await.unwrap().is_none());
        });
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        );
    }
    assert!(started);
    assert!(
        io.sent
            .windows(b"/machine/map".len())
            .any(|bytes| bytes == b"/machine/map")
    );
    let updates = [
        frame(8, 0, 0, &16_388u32.to_be_bytes()),
        frame(8, 0, 1, &16_388u32.to_be_bytes()),
    ]
    .concat();
    assert!(io.sent.windows(updates.len()).any(|bytes| bytes == updates));
}

#[test]
fn map_stream_rejects_oversized_and_truncated_messages() {
    for (body, error) in [
        (&[0, 0, 0, 0][..], Error::Limit),
        (
            &u32::try_from(MAX_MESSAGE_BYTES + 1).unwrap().to_le_bytes(),
            Error::Limit,
        ),
        (&[1, 0, 0], Error::UnexpectedEof),
        (&[3, 0, 0, 0, b'{', b'}'], Error::UnexpectedEof),
    ] {
        let received = [
            server_settings(),
            frame(HEADERS, 4, 1, &[0x88]),
            frame(DATA, 1, 1, body),
        ]
        .concat();
        let mut io = FragmentedIo {
            received,
            sent: Vec::new(),
            cursor: 0,
            fragment: 1,
        };
        let mut future = pin!(async {
            let mut stream = post_map(&mut io, AUTHORITY, LB_HINT, b"{}", &mut false).await?;
            let mut message = Message::next(&mut stream).await?.unwrap();
            while message.read(&mut stream, &mut [0; 8]).await? != 0 {}
            Ok(())
        });
        assert_eq!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(error))
        );
    }
}

#[test]
fn encodes_uncompressed_read_only_map_stream_request() {
    let mut output = [0; MAX_REQUEST_BYTES];
    let request = MapRequest {
        version: 152,
        node_key: &[0x17; 32],
        backend_log_id: &[0x29; 32],
        hostname: "tailtec",
    };
    let body = request.encode(&mut output).unwrap();
    let expected = format!(
        r#"{{"Version":152,"NodeKey":"nodekey:{}","DiscoKey":"discokey:{}","Hostinfo":{{"BackendLogID":"{}","Hostname":"tailtec"}},"KeepAlive":true,"Stream":true}}"#,
        "17".repeat(32),
        "00".repeat(32),
        "29".repeat(32)
    );
    assert_eq!(body, expected.as_bytes());
}

#[test]
fn endpoint_update_uses_omit_peers_and_does_not_wait_for_a_response_body() {
    let request = MapRequest {
        version: 152,
        node_key: &[0x17; 32],
        backend_log_id: &[0x29; 32],
        hostname: "tailtec",
    };
    let mut output = [0; MAX_REQUEST_BYTES];
    let request = request
        .encode_update(
            &mut output,
            LocalNetworkInfo {
                endpoint: Some("192.0.2.12:41641".parse().unwrap()),
                stun_endpoint: None,
                preferred_derp: Some(9),
                disco_key: Some([0x35; 32]),
            },
        )
        .unwrap();
    let expected = format!(
        r#"{{"Version":152,"NodeKey":"nodekey:{}","DiscoKey":"discokey:{}","Hostinfo":{{"BackendLogID":"{}","Hostname":"tailtec","NetInfo":{{"PreferredDERP":9}}}},"KeepAlive":true,"Stream":false,"OmitPeers":true,"Endpoints":["192.0.2.12:41641"],"EndpointTypes":[1]}}"#,
        "17".repeat(32),
        "35".repeat(32),
        "29".repeat(32)
    );
    assert_eq!(request, expected.as_bytes());

    // An HTTP 200 without END_STREAM must suffice for the update.
    for (headers, expected) in [
        (&[0x88][..], Ok(())),
        (&[0x8d][..], Err(Error::Status(404))),
    ] {
        let received = [server_settings(), frame(HEADERS, 4, 1, headers)].concat();
        let mut io = FragmentedIo {
            received,
            sent: Vec::new(),
            cursor: 0,
            fragment: 1,
        };
        let mut started = false;
        let mut future = pin!(update_map(
            &mut io,
            AUTHORITY,
            LB_HINT,
            request,
            &mut started
        ));
        assert_eq!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(expected)
        );
    }
}

#[test]
fn endpoint_advertisement_pairs_types_deduplicates_and_clears() {
    let request = MapRequest {
        version: 152,
        node_key: &[0x17; 32],
        backend_log_id: &[0x29; 32],
        hostname: "tailtec",
    };
    let local = "192.0.2.12:41641".parse().unwrap();
    let mapped = "198.51.100.10:49142".parse().unwrap();
    let mut output = [0; MAX_REQUEST_BYTES];
    for (endpoint, stun_endpoint, suffix) in [
        (
            Some(local),
            Some(mapped),
            r#""Endpoints":["192.0.2.12:41641","198.51.100.10:49142"],"EndpointTypes":[1,2]}"#,
        ),
        (
            Some(local),
            Some(local),
            r#""Endpoints":["192.0.2.12:41641"],"EndpointTypes":[1]}"#,
        ),
        (
            None,
            Some(mapped),
            r#""Endpoints":["198.51.100.10:49142"],"EndpointTypes":[2]}"#,
        ),
        (None, None, r#""Endpoints":[],"EndpointTypes":[]}"#),
    ] {
        let body = request
            .encode_update(
                &mut output,
                LocalNetworkInfo {
                    endpoint,
                    stun_endpoint,
                    preferred_derp: None,
                    disco_key: Some([0x35; 32]),
                },
            )
            .unwrap();
        assert!(body.ends_with(suffix.as_bytes()));
    }
}
