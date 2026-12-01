#![allow(
    clippy::disallowed_macros,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]

extern crate alloc;

use core::{
    future::{Future, ready},
    task::{Context, Poll, Waker},
};
use embedded_io_async::{ErrorKind, ErrorType, Read, Write};
use tailtec_core::ts2021::{
    ClientHandshake, Error, INITIATION_LEN, MAX_RECORD_LEN, MAX_RECORD_PLAINTEXT, RESPONSE_LEN,
    Transport, record_len,
};

// Include the firmware stream and its HTTP Upgrade parser on the host.
#[allow(
    clippy::redundant_pub_crate,
    reason = "The firmware's parent-only visibility is crate-wide in this test harness."
)]
#[path = "../../firmware/src/control/noise/stream.rs"]
mod stream;

const MAX_HTTP_RESPONSE: usize = 4096;
const HTTP_UPGRADE: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: tailscale-control-protocol\r\n\r\n";

async fn write_http(connection: &mut impl Write, bytes: &[u8]) -> Result<(), &'static str> {
    connection
        .write_all(bytes)
        .await
        .map_err(|_| "fixture write")
}

// Captured using controlbase.ClientDeferred and controlbase.Server from
// tailscale.com v1.106.1 over net.Pipe, at protocol version 148. The machine
// and control static secrets were 0x12 and 0x24 repeated 32 times, respectively.
// Their crypto/rand readers filled ephemeral secrets with 0x42 and 0x57.
const CONTROL_PUBLIC: &str = "04bcd2e0d00f2cce5fe8f1c6c2fbec5c07fa56e3aa5c88a5689975d88b3fce05";
const CLIENT_INIT: &str = concat!(
    "0094010060132c442be010fbd57e72603328aa76e71fccc1503aae219327d14d9c9993f472",
    "3a11d1581f6263cac33038f48d2400af643c218a05014b526c575b3603e0373bdde8",
    "ffdeb6042870f240c700141b8051045fdd0ae23c742bd5b71535b5a9fd32",
);
const SERVER_RESPONSE: &str = concat!(
    "0200307d904be3bcab1a910c65ac4b0a2cdd16a846ad8a0ac72db31cc3e47671d30e0",
    "2d36dd1f23894035563dad304e1dbc06c",
);
const HANDSHAKE_HASH: &str = "585eb35adcb9376bb12024569f50b6b7ac731d682f7ffbcafc736f026b0fa5b2";
const CLIENT_ZERO: &str =
    "04002249f329a3796d7de263b5461d1d3be9e694f4c5af0ac1ab0d1df5a56d2ed3b2d8b226";
const CLIENT_ONE: &str = "0400215c27c0f4928d5876fba64957307df2b91a1ff8157bc182282732871a9984cb85de";
const SERVER_ZERO: &str =
    "0400230e88a8278bf7e339e1120eb62ec19926ce88b3c04389afdaafc78030f0de7e9dddea1d";
const SERVER_ONE: &str =
    "0400220bf573e1048703b7549b16ee6586d3ded38cd2a54628256d5247cfdf68c22538d5b6";

// The same Go handshake, with an early header split between records. The
// second record contains the rest of the header, "{}" and the first four
// bytes of an HTTP/2 SETTINGS frame. Its remaining bytes are in record three.
const SERVER_EARLY_AND_SETTINGS: &str = concat!(
    "04001292187f243ea044b788c47272910f182ff311",
    "04001d97ce4e9576e86dec5bfe758713952d2bedcb6bcd52a3908d2fcdd616d7",
    "04001b8a9d2a856d9aabb1363e5d837bfb1a3c0bd7aef149093798bd5ac9",
);
const SERVER_SETTINGS: &str = concat!(
    "0400146de7c057dc0d97d7df57a92e3f730358edfb307e",
    "04001b689a1d9576e86c9726fe740570d09bebca3d744c74c61114a0749d",
);
const SETTINGS: &[u8; 15] = b"\0\0\x06\x04\0\0\0\0\0\0\x03\0\0\0\x01";

fn hex<const LEN: usize>(value: &str) -> [u8; LEN] {
    let (bytes, remainder) = value.as_bytes().as_chunks::<2>();
    assert_eq!(remainder, &[] as &[u8]);
    assert_eq!(bytes.len(), LEN);
    let mut decoded = [0; LEN];
    for (output, input) in decoded.iter_mut().zip(bytes) {
        let input = core::str::from_utf8(input).unwrap();
        *output = u8::from_str_radix(input, 16).unwrap();
    }
    decoded
}

fn start(version: u16) -> (ClientHandshake, [u8; INITIATION_LEN]) {
    ClientHandshake::start(version, &[0x12; 32], hex(CONTROL_PUBLIC), |seed| {
        seed.fill(0x42);
        Ok(())
    })
    .unwrap()
}

fn transport() -> Transport {
    start(148)
        .0
        .finish(&hex::<RESPONSE_LEN>(SERVER_RESPONSE))
        .unwrap()
}

#[test]
fn matches_tailscale_controlbase_v1_106_1() {
    let (handshake, init) = start(148);
    assert_eq!(init, hex(CLIENT_INIT));
    let mut transport = handshake
        .finish(&hex::<RESPONSE_LEN>(SERVER_RESPONSE))
        .unwrap();
    assert_eq!(*transport.handshake_hash(), hex(HANDSHAKE_HASH));

    let mut output = [0; MAX_RECORD_LEN];
    let size = transport
        .seal_record(b"client record zero", &mut output)
        .unwrap();
    assert_eq!(&output[..size], &hex::<37>(CLIENT_ZERO));
    let size = transport
        .seal_record(b"client record one", &mut output)
        .unwrap();
    assert_eq!(&output[..size], &hex::<36>(CLIENT_ONE));

    assert_eq!(
        transport.open_record(&mut hex::<38>(SERVER_ZERO)).unwrap(),
        b"control record zero"
    );
    assert_eq!(
        transport.open_record(&mut hex::<37>(SERVER_ONE)).unwrap(),
        b"control record one"
    );
}

#[test]
fn authenticates_version_and_server_before_transport() {
    let response = hex::<RESPONSE_LEN>(SERVER_RESPONSE);
    assert_eq!(
        start(149).0.finish(&response).err(),
        Some(Error::Authentication)
    );
    let mut wrong_tag = response;
    *wrong_tag.last_mut().unwrap() ^= 1;
    assert_eq!(
        start(148).0.finish(&wrong_tag).err(),
        Some(Error::Authentication)
    );
    let mut low_order_point = response;
    low_order_point[3..35].fill(0);
    assert_eq!(
        start(148).0.finish(&low_order_point).err(),
        Some(Error::Authentication)
    );
    assert_eq!(
        start(148).0.finish(&response[..50]).err(),
        Some(Error::InvalidLength)
    );
    assert_eq!(
        start(148).0.finish(&[3, 0, 0]).err(),
        Some(Error::ServerRejectedHandshake)
    );
    assert_eq!(
        ClientHandshake::start(148, &[0x12; 32], [0; 32], |seed| {
            seed.fill(0x42);
            Ok(())
        })
        .err(),
        Some(Error::Authentication),
    );
    assert_eq!(
        ClientHandshake::start(148, &[0x12; 32], hex(CONTROL_PUBLIC), |_| Ok(())).err(),
        Some(Error::Entropy),
    );
    assert_eq!(&start(u16::MAX).1[..5], &[0xff, 0xff, 1, 0, 96]);
}

#[test]
fn rejects_bad_frames_and_closes_after_authentication_failure() {
    assert_eq!(record_len([4, 0, 16]), Ok(19));
    assert_eq!(record_len([4, 15, 253]), Ok(MAX_RECORD_LEN));
    assert_eq!(record_len([4, 15, 254]), Err(Error::InvalidLength));
    assert_eq!(record_len([4, 0, 15]), Err(Error::InvalidLength));
    assert_eq!(record_len([2, 0, 16]), Err(Error::InvalidHeader));

    let mut transport = transport();
    let mut invalid = hex::<38>(SERVER_ZERO);
    *invalid.last_mut().unwrap() ^= 1;
    assert_eq!(
        transport.open_record(&mut invalid),
        Err(Error::Authentication)
    );
    assert_eq!(
        transport.open_record(&mut hex::<38>(SERVER_ZERO)),
        Err(Error::Closed)
    );
    assert_eq!(
        transport.seal_record(b"message", &mut [0; 64]),
        Err(Error::Closed)
    );
}

#[test]
fn rejected_output_buffers_do_not_advance_send_nonce() {
    let mut transport = transport();
    assert_eq!(
        transport.seal_record(b"client record zero", &mut [0; 36]),
        Err(Error::InvalidLength)
    );
    let mut output = [0; MAX_RECORD_LEN];
    let size = transport
        .seal_record(b"client record zero", &mut output)
        .unwrap();
    assert_eq!(&output[..size], &hex::<37>(CLIENT_ZERO));
    assert_eq!(
        transport.seal_record(&[0; MAX_RECORD_PLAINTEXT + 1], &mut output),
        Err(Error::InvalidLength),
    );
    assert_eq!(
        transport.seal_record(&[0; MAX_RECORD_PLAINTEXT], &mut output),
        Ok(MAX_RECORD_LEN)
    );
    assert_eq!(&output[..3], &[4, 15, 253]);
}

#[test]
fn preserves_settings_with_and_without_early_payload() {
    let early = hex::<83>(SERVER_EARLY_AND_SETTINGS);
    let no_early = hex::<53>(SERVER_SETTINGS);
    for records in [early.as_slice(), no_early.as_slice()] {
        // Include single-byte fragmentation and one read containing all of
        // Upgrade, the handshake response and encrypted transport.
        for chunk in [1, 7, 73, 111, 159, usize::MAX] {
            let exchange = async {
                let response = hex::<RESPONSE_LEN>(SERVER_RESPONSE);
                let input = [HTTP_UPGRADE, &response, records].concat();
                let mut connection = FixtureIo {
                    input: &input,
                    output: Vec::new(),
                    chunk,
                };

                let mut input = [0; stream::RX_BYTES];
                let mut output = [0; stream::TX_FRAME];
                let mut incoming = stream::Incoming::new(&mut input);
                incoming.read_upgrade(&mut connection).await.unwrap();
                let reply = incoming.peek(&mut connection, RESPONSE_LEN).await.unwrap();
                let transport = start(148).0.finish(reply).unwrap();
                incoming.consume(RESPONSE_LEN).unwrap();
                let mut session =
                    stream::Session::new(&mut connection, transport, incoming, &mut output);

                let mut received = [0; SETTINGS.len()];
                for bytes in received.chunks_mut(3) {
                    session.read_exact(bytes).await.unwrap();
                }
                assert_eq!(&received, SETTINGS);
                assert_eq!(session.write(b"client record zero").await.unwrap(), 18);
                assert_eq!(connection.output, hex::<37>(CLIENT_ZERO));
            };
            let mut exchange = core::pin::pin!(exchange);
            assert_eq!(
                exchange
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(())
            );
        }
    }
}

struct FixtureIo<'a> {
    input: &'a [u8],
    output: Vec<u8>,
    chunk: usize,
}

impl ErrorType for FixtureIo<'_> {
    type Error = ErrorKind;
}

impl Read for FixtureIo<'_> {
    fn read(&mut self, output: &mut [u8]) -> impl Future<Output = Result<usize, Self::Error>> {
        let len = output.len().min(self.input.len()).min(self.chunk);
        let (next, remaining) = self.input.split_at(len);
        output[..len].copy_from_slice(next);
        self.input = remaining;
        ready(Ok(len))
    }
}

impl Write for FixtureIo<'_> {
    fn write(&mut self, bytes: &[u8]) -> impl Future<Output = Result<usize, Self::Error>> {
        let len = bytes.len().min(self.chunk);
        self.output.extend_from_slice(&bytes[..len]);
        ready(Ok(len))
    }

    fn flush(&mut self) -> impl Future<Output = Result<(), Self::Error>> {
        ready(Ok(()))
    }
}
