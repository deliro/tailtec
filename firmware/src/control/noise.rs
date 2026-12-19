mod map;
mod stream;

use core::{
    future::{Future, poll_fn},
    pin::{Pin, pin},
    task::{Context, Poll},
};

use base64ct::{Base64, Encoding};
use embassy_net::{Stack, tcp::TcpSocket};
use embassy_sync::{
    blocking_mutex::raw::CriticalSectionRawMutex,
    mutex::{Mutex, MutexGuard},
};
use embassy_time::{Duration, Instant, with_deadline, with_timeout};
use embedded_io_async::{ErrorKind, Read, Write};
use esp_hal::rng::Trng;
use heapless::String;
use tailtec_core::{
    http2,
    map_poll::{LocalNetworkInfo, MapRequest},
    registration::{
        MAX_AUTH_URL_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, RegisterRequest,
        RegisterResponse, node_key_text,
    },
    ts2021::{ClientHandshake, Error, HEADER_LEN, INITIATION_LEN, RESPONSE_LEN, Transport},
};

use zeroize::Zeroize;

use super::{
    Connection, HOST, MAX_HTTP_RESPONSE, TlsHandshakeFailure, check, open_tls, resolve,
    tls_read_buffer, write_http,
};
pub use map::{MapMode, MapRun, poll_map, publish_local_network};
use stream::{Incoming, RX_BYTES, Session, TX_FRAME, UPGRADE};

// tailcfg.CurrentCapabilityVersion in Tailscale v1.106.1.
pub const PROTOCOL_VERSION: u16 = 152;
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(25);
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(12);
const REGISTER_TIMEOUT: Duration = Duration::from_secs(60);
const BASE64_LEN: usize = INITIATION_LEN.div_ceil(3) * 4;

struct Buffers {
    rx: [u8; RX_BYTES],
    tx: [u8; TX_FRAME],
}

type Slot = Mutex<CriticalSectionRawMutex, Buffers>;
const EMPTY_BUFFERS: Buffers = Buffers {
    rx: [0; RX_BYTES],
    tx: [0; TX_FRAME],
};
// A live map and a network-state publication can have separate TS2021 sessions.
// These CPU-only scratch slots are initialized app data, each in its own RTC bank.
#[esp_hal::ram(unstable(rtc_fast))]
static FAST_RECORD: Slot = Slot::new(EMPTY_BUFFERS);
#[esp_hal::ram(unstable(rtc_slow))]
static SLOW_RECORD: Slot = Slot::new(EMPTY_BUFFERS);

struct Scratch(MutexGuard<'static, CriticalSectionRawMutex, Buffers>);

impl Scratch {
    fn as_mut(&mut self) -> (&mut [u8], &mut [u8]) {
        let Buffers { rx, tx } = &mut *self.0;
        (rx, tx)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Both the JSON scratch and the Noise receive slot can hold an AuthURL.
        self.0.rx.zeroize();
        self.0.tx.zeroize();
    }
}

fn buffers() -> Result<Scratch, &'static str> {
    [&FAST_RECORD, &SLOW_RECORD]
        .into_iter()
        .find_map(|slot| slot.try_lock().ok())
        .map(Scratch)
        .ok_or("memory")
}

pub enum Registration {
    OpenAuthUrl(AuthUrl),
    Authorized,
    AwaitingMachineApproval,
    NodeKeyExpired,
    TailnetLockSignatureRequired,
    Rejected,
}

pub struct AuthUrl {
    scratch: Scratch,
    len: usize,
}

impl AuthUrl {
    /// Borrow the decoded authorization URL from the retained record scratch.
    /// # Errors
    /// Returns an error if the retained bytes cannot be viewed as UTF-8.
    pub fn as_str(&self) -> Result<&str, &'static str> {
        self.scratch
            .0
            .tx
            .get(..self.len)
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
            .ok_or("registration response")
    }
}

enum Operation<'a> {
    Handshake,
    Register(&'a RegisterRequest<'a>, &'a mut bool),
    Map(&'a MapRun<'a>, &'a mut bool),
    Publish(&'a MapRequest<'a>, LocalNetworkInfo, &'a mut bool),
}

enum Outcome {
    Handshake([u8; 32]),
    Register(Registration),
    Map,
}

pub async fn handshake(
    stack: Stack<'_>,
    time: u64,
    received: Instant,
    machine_key: &[u8; 32],
) -> Result<[u8; 32], &'static str> {
    let control_key = check(stack, time, received)
        .await
        .map_err(|_| "key")?
        .public;
    let outcome = match connect_and_upgrade(
        stack,
        Some((time, received)),
        machine_key,
        control_key,
        Operation::Handshake,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => {
            connect_and_upgrade(stack, None, machine_key, control_key, Operation::Handshake).await?
        }
    };
    match outcome {
        Outcome::Handshake(hash) => Ok(hash),
        _ => Err("handshake result"),
    }
}

pub async fn register(
    stack: Stack<'_>,
    time: u64,
    received: Instant,
    machine_key: &[u8; 32],
    request: &RegisterRequest<'_>,
) -> Result<Registration, &'static str> {
    let control_key = check(stack, time, received)
        .await
        .map_err(|_| "key")?
        .public;
    let mut started = false;
    // Noise authenticates the raw HTTP Upgrade with the control key from verified HTTPS.
    let outcome = match connect_and_upgrade(
        stack,
        None,
        machine_key,
        control_key,
        Operation::Register(request, &mut started),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(error) if started => return Err(error),
        Err(_) => {
            connect_and_upgrade(
                stack,
                Some((time, received)),
                machine_key,
                control_key,
                Operation::Register(request, &mut started),
            )
            .await?
        }
    };
    match outcome {
        Outcome::Register(response) => Ok(response),
        _ => Err("registration result"),
    }
}

async fn connect_and_upgrade(
    stack: Stack<'_>,
    tls_time: Option<(u64, Instant)>,
    machine_key: &[u8; 32],
    control_key: [u8; 32],
    operation: Operation<'_>,
) -> Result<Outcome, &'static str> {
    let deadline = Instant::now().checked_add(UPGRADE_TIMEOUT).ok_or("time")?;
    let deadline = if let Operation::Map(run, _) = &operation {
        run.upgrade_deadline(deadline)
    } else {
        deadline
    };
    if Instant::now() >= deadline {
        return Err("timeout");
    }
    let address = with_deadline(deadline, resolve(stack))
        .await
        .map_err(|_| "timeout")??;
    let mut rx = [0; 1536];
    let mut tx = [0; 1536];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    if matches!(&operation, Operation::Map(run, _) if run.mode.streams()) {
        socket.set_keep_alive(Some(Duration::from_secs(10)));
    }
    let port = if tls_time.is_some() { 443 } else { 80 };
    with_deadline(deadline, socket.connect((address, port)))
        .await
        .map_err(|_| "timeout")?
        .map_err(|_| "TCP")?;
    if let Some(anchor) = tls_time {
        let (time, received) = if let Operation::Map(run, _) = &operation {
            run.live.clock_anchor(anchor)
        } else {
            anchor
        };
        let mut tls_rx = tls_read_buffer()?;
        let mut tls_tx = [0; 512];
        let mut connection = Connection::new(socket, tls_rx.tls_bytes()?, &mut tls_tx);
        with_deadline(deadline, open_tls(&mut connection, time, received))
            .await
            .map_err(|_| "timeout")?
            .map_err(|error| {
                if matches!(error, TlsHandshakeFailure::RsaMemory)
                    && matches!(&operation, Operation::Map(run, _)
                        if matches!(run.mode, MapMode::Autonomous { .. })
                            && run.live.deadline().is_some())
                {
                    "TLS RSA memory"
                } else {
                    error.reason()
                }
            })?;
        let result = {
            let mut exchange = pin!(exchange(
                &mut connection,
                deadline,
                machine_key,
                &control_key,
                operation,
            ));
            poll_fn(|cx| poll_exchange(exchange.as_mut(), cx)).await
        };
        drop(tls_rx);
        result
    } else {
        let mut exchange = pin!(exchange(
            &mut socket,
            deadline,
            machine_key,
            &control_key,
            operation,
        ));
        poll_fn(|cx| poll_exchange(exchange.as_mut(), cx)).await
    }
}

// Keep the exchange frame off the stack during the TLS handshake.
#[inline(never)]
fn poll_exchange<F: Future>(exchange: Pin<&mut F>, cx: &mut Context<'_>) -> Poll<F::Output> {
    exchange.poll(cx)
}

async fn exchange(
    connection: &mut (impl Read + Write),
    deadline: Instant,
    machine_key: &[u8; 32],
    control_key: &[u8; 32],
    operation: Operation<'_>,
) -> Result<Outcome, &'static str> {
    let mut buffers = buffers()?;
    let (rx, tx) = buffers.as_mut();
    let mut incoming = Incoming::new(rx);
    let transport = with_deadline(
        deadline,
        upgrade(connection, &mut incoming, machine_key, *control_key),
    )
    .await
    .map_err(|_| "timeout")??;

    let result = match operation {
        Operation::Handshake => Ok(Outcome::Handshake(*transport.handshake_hash())),
        Operation::Register(request, started) => {
            let mut session = Session::new(connection, transport, incoming, tx);
            with_timeout(REGISTER_TIMEOUT, submit(&mut session, request, started))
                .await
                .map_err(|_| "registration timeout")?
                .map(Outcome::Register)
        }
        Operation::Map(run, started) => {
            let mut session = Session::new(connection, transport, incoming, tx);
            map::submit(&mut session, run, started)
                .await
                .map(|()| Outcome::Map)
        }
        Operation::Publish(request, local, started) => {
            let mut session = Session::new(connection, transport, incoming, tx);
            with_timeout(
                PUBLISH_TIMEOUT,
                map::publish(&mut session, request, local, started),
            )
            .await
            .map_err(|_| {
                let phase = if *started {
                    "response"
                } else {
                    "HTTP/2 settings"
                };
                esp_println::println!("TAILTEC MAP PUBLISH TIMEOUT {}", phase);
                "map timeout"
            })?
            .map(|()| Outcome::Map)
        }
    };
    drop(buffers);
    result
}

async fn submit(
    session: &mut (impl Read<Error = ErrorKind> + Write),
    request: &RegisterRequest<'_>,
    started: &mut bool,
) -> Result<Registration, &'static str> {
    // Registration runs by itself. Its session uses one TS2021 slot and can
    // borrow the other for JSON and, if needed, retain it until UART delivery.
    let mut scratch = buffers()?;
    let lb = node_key_text(request.node_key).map_err(|_| "registration request")?;
    let received = {
        let exchange = scratch
            .0
            .rx
            .get_mut(..MAX_RESPONSE_BYTES)
            .ok_or("registration response")?;
        let request_bytes = exchange
            .get_mut(..MAX_REQUEST_BYTES)
            .ok_or("registration request")?;
        let request_len = request
            .encode(request_bytes)
            .map_err(|_| "registration request")?
            .len();
        http2::register_in_place(session, HOST, lb.as_str(), exchange, request_len, started)
            .await
            .map_err(http2_error)?
    };
    decode_registration(scratch, received)
}

fn decode_registration(
    mut scratch: Scratch,
    received: usize,
) -> Result<Registration, &'static str> {
    let (rx, tx) = scratch.as_mut();
    let body = rx.get(..received).ok_or("registration response")?;
    let unescape = tx
        .get_mut(..MAX_AUTH_URL_BYTES)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("registration response")?;
    let response = RegisterResponse::decode(body, unescape).map_err(|_| "registration response")?;
    match response {
        RegisterResponse::OpenAuthUrl(url) => {
            let len = url.len();
            Ok(Registration::OpenAuthUrl(AuthUrl { scratch, len }))
        }
        RegisterResponse::Authorized => Ok(Registration::Authorized),
        RegisterResponse::AwaitingMachineApproval => Ok(Registration::AwaitingMachineApproval),
        RegisterResponse::NodeKeyExpired => Ok(Registration::NodeKeyExpired),
        RegisterResponse::TailnetLockSignatureRequired => {
            Ok(Registration::TailnetLockSignatureRequired)
        }
        RegisterResponse::Rejected => Ok(Registration::Rejected),
    }
}

const fn http2_error(error: http2::Error<ErrorKind>) -> &'static str {
    match error {
        http2::Error::Io(ErrorKind::InvalidData) => "Noise record",
        http2::Error::Io(_) | http2::Error::WriteZero | http2::Error::UnexpectedEof => "HTTP/2 I/O",
        http2::Error::Protocol | http2::Error::Compression => "HTTP/2 protocol",
        http2::Error::Limit => "HTTP/2 limit",
        http2::Error::Status(_) => "HTTP/2 status",
        http2::Error::Reset(_) | http2::Error::GoAway(_) => "HTTP/2 closed",
    }
}

async fn upgrade(
    connection: &mut (impl Read + Write),
    incoming: &mut Incoming<'_>,
    machine_key: &[u8; 32],
    control_key: [u8; 32],
) -> Result<Transport, &'static str> {
    let (handshake, initiation) =
        ClientHandshake::start(PROTOCOL_VERSION, machine_key, control_key, |seed| {
            Trng::try_new().map_err(|_| Error::Entropy)?.read(seed);
            Ok(())
        })
        .map_err(|error| match error {
            Error::Entropy => "entropy",
            _ => "handshake initiation",
        })?;
    let request = upgrade_request(&initiation)?;
    write_http(connection, request.as_bytes()).await?;
    connection.flush().await.map_err(|_| "HTTP flush")?;

    incoming.read_upgrade(connection).await?;
    match incoming
        .peek(connection, HEADER_LEN)
        .await
        .map_err(|_| "handshake read")?
    {
        [2, 0, 48] => (),
        [3, ..] => return Err("handshake rejected"),
        _ => return Err("handshake frame"),
    }
    let response = incoming
        .peek(connection, RESPONSE_LEN)
        .await
        .map_err(|_| "handshake read")?;
    let transport = handshake
        .finish(response)
        .map_err(|_| "handshake authentication")?;
    incoming
        .consume(RESPONSE_LEN)
        .map_err(|_| "handshake frame")?;
    Ok(transport)
}

fn upgrade_request(initiation: &[u8; INITIATION_LEN]) -> Result<String<320>, &'static str> {
    use core::fmt::Write as _;

    let mut encoded = [0; BASE64_LEN];
    let encoded = Base64::encode(initiation, &mut encoded).map_err(|_| "handshake initiation")?;
    let mut request = String::new();
    write!(
        request,
        "POST /ts2021 HTTP/1.1\r\nHost: {HOST}\r\nConnection: upgrade\r\nUpgrade: {UPGRADE}\r\nContent-Length: 0\r\nX-Tailscale-Handshake: {encoded}\r\n\r\n"
    )
    .map_err(|_| "handshake initiation")?;
    Ok(request)
}
