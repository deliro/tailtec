use core::{cell::RefCell, convert::Infallible, fmt::Write as _};

use embassy_futures::yield_now;
use embassy_net::{IpAddress, tcp::TcpSocket};
use embassy_sync::{
    blocking_mutex::{Mutex, raw::CriticalSectionRawMutex},
    signal::Signal,
};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use embedded_io_async::Write;
use tailtec_core::admin::{
    Command, FRAME_START, Frame, PORT, ProfileGate, ProfileReceipt, ProfileState, Rejection,
    TokenVerifier,
};
use zeroize::Zeroizing;

use crate::{
    socks5::{Activity, Config},
    storage::Profile,
};

const VERIFIER: Option<&str> = option_env!("TAILTEC_ADMIN_TOKEN_SHA256");
pub const fn enabled() -> bool {
    VERIFIER.is_some()
}

const FRAME_DEADLINE: Duration = Duration::from_secs(3);
const WRITE_DEADLINE: Duration = Duration::from_secs(2);
const CLOSE_DEADLINE: Duration = Duration::from_millis(200);
const REPLY_BYTES: usize = 160;

static PROFILE_STATUS: ProfileGate = ProfileGate::new();
static PROFILE_READY: Signal<CriticalSectionRawMutex, ()> = Signal::new();
static PROFILE_REQUEST: Mutex<CriticalSectionRawMutex, RefCell<Option<ProfileRequest>>> =
    Mutex::new(RefCell::new(None));

pub struct ProfileRequest {
    pub profile: Profile,
    pub receipt: ProfileReceipt<'static>,
}

pub async fn wait_profile() {
    PROFILE_READY.wait().await;
}

pub fn take_profile() -> Option<ProfileRequest> {
    PROFILE_REQUEST.lock(|request| request.borrow_mut().take())
}

fn submit(request: ProfileRequest) {
    // The receipt reserves the mailbox until the supervisor finishes the attempt.
    PROFILE_REQUEST.lock(|pending| *pending.borrow_mut() = Some(request));
    PROFILE_READY.signal(());
}

fn profile_status() -> &'static str {
    match PROFILE_STATUS.state() {
        ProfileState::Idle => "idle",
        ProfileState::Pending => "pending",
        ProfileState::Saved => "saved",
        ProfileState::Failed => "failed",
    }
}

enum Prepared {
    Status,
    #[cfg(feature = "xiao-memory-diagnostics")]
    Memory,
    Reboot,
    Wifi(ProfileRequest),
    Rejected(&'static str),
}

impl Prepared {
    fn new(command: Result<Command, Rejection>) -> Self {
        match command {
            Ok(Command::Status) => Self::Status,
            #[cfg(feature = "xiao-memory-diagnostics")]
            Ok(Command::Memory) => Self::Memory,
            #[cfg(not(feature = "xiao-memory-diagnostics"))]
            Ok(Command::Memory) => Self::Rejected("unavailable"),
            Ok(Command::Reboot) => Self::Reboot,
            Ok(Command::WifiSet(input)) => {
                let Some(profile) = input
                    .fields()
                    .and_then(|(ssid, password)| Profile::new(ssid, password))
                else {
                    return Self::Rejected("profile");
                };
                let Some(receipt) = PROFILE_STATUS.reserve() else {
                    return Self::Rejected("busy");
                };
                Self::Wifi(ProfileRequest { profile, receipt })
            }
            Err(Rejection::Command) => Self::Rejected("command"),
            Err(Rejection::TooLong) => Self::Rejected("frame"),
            Err(Rejection::Denied) => Self::Rejected("denied"),
        }
    }

    fn begin_reply(self) -> Self {
        match self {
            Self::Wifi(ProfileRequest { profile, receipt }) => Self::Wifi(ProfileRequest {
                profile,
                receipt: receipt.responding(),
            }),
            other => other,
        }
    }

    fn reply(&self) -> heapless::String<REPLY_BYTES> {
        let mut reply = heapless::String::new();
        match self {
            Self::Status => {
                let _ = writeln!(
                    reply,
                    "TAILTEC ADMIN OK status uptime_s={} wifi={} socks_active={} socks_limit={} profile={}",
                    Instant::now().as_secs(),
                    if crate::network_status::wifi_ready() {
                        "up"
                    } else {
                        "down"
                    },
                    crate::network_status::socks_active(),
                    crate::network_status::socks_limit(),
                    profile_status(),
                );
            }
            #[cfg(feature = "xiao-memory-diagnostics")]
            Self::Memory => {
                let memory = crate::memory::trials::snapshot();
                let _ = writeln!(
                    reply,
                    "TAILTEC ADMIN OK memory cpu0_stack_untouched={} cpu0_stack_painted={} internal_heap_free={} internal_block_upper_bound={}",
                    memory.stack_untouched,
                    memory.stack_painted,
                    memory.internal_heap_free,
                    memory.internal_block_upper_bound,
                );
            }
            Self::Reboot => {
                let _ = reply.push_str("TAILTEC ADMIN OK reboot\n");
            }
            Self::Wifi(_) => {
                let _ = reply.push_str("TAILTEC ADMIN OK wifi-set pending\n");
            }
            Self::Rejected(reason) => {
                let _ = writeln!(reply, "TAILTEC ADMIN ERR {reason}");
            }
        }
        reply
    }
}

#[derive(Default)]
#[allow(
    clippy::large_enum_variant,
    reason = "USB frame storage is bounded and owned by the receiver without heap allocation."
)]
pub enum UsbInput {
    #[default]
    Idle,
    Frame {
        start: Instant,
        frame: Frame,
        verifier: TokenVerifier,
    },
    Discard,
    RebootAt(Instant),
}

impl UsbInput {
    /// A frame can outlive a station wait. Keep it with the USB receiver so
    /// cancellation never reinterprets its suffix as a legacy command.
    pub fn byte(&mut self, byte: u8) -> Option<u8> {
        // `@` cannot occur inside a valid request. It also recovers the USB
        // stream if a previous host disconnected partway through a frame.
        if byte == FRAME_START && !matches!(self, Self::RebootAt(_)) {
            *self = verifier().map_or(Self::Discard, |verifier| Self::Frame {
                start: Instant::now(),
                frame: Frame::new(),
                verifier,
            });
            return None;
        }
        match self {
            Self::Idle => return Some(byte),
            Self::Frame { start, .. } if start.elapsed() >= FRAME_DEADLINE => {
                *self = if byte == b'\n' {
                    Self::Idle
                } else {
                    Self::Discard
                };
            }
            Self::Frame {
                frame, verifier, ..
            } => {
                if let Some(result) = frame.push(byte, verifier) {
                    *self = if byte == b'\n' {
                        Self::Idle
                    } else {
                        Self::Discard
                    };
                    let request = Prepared::new(result).begin_reply();
                    esp_println::print!("{}", request.reply());
                    match request {
                        Prepared::Reboot => {
                            *self = Self::RebootAt(Instant::now().saturating_add(CLOSE_DEADLINE));
                        }
                        Prepared::Wifi(request) => submit(request),
                        #[cfg(feature = "xiao-memory-diagnostics")]
                        Prepared::Memory => (),
                        Prepared::Status | Prepared::Rejected(_) => (),
                    }
                }
            }
            Self::Discard if byte == b'\n' => *self = Self::Idle,
            Self::Discard | Self::RebootAt(_) => (),
        }
        None
    }

    pub fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Frame { start, .. } => Some(start.saturating_add(FRAME_DEADLINE)),
            Self::RebootAt(at) => Some(*at),
            Self::Idle | Self::Discard => None,
        }
    }

    pub fn expire(&mut self) {
        if matches!(self, Self::RebootAt(_)) {
            crate::reboot::planned();
        }
        *self = Self::Discard;
    }
}

fn verifier() -> Option<TokenVerifier> {
    TokenVerifier::from_hex(VERIFIER?.as_bytes())
}

pub async fn serve(config: Config<'_>) -> Infallible {
    let Some(verifier) = verifier() else {
        return core::future::pending().await;
    };
    let mut rx = Zeroizing::new([0; 128]);
    let mut tx = [0; REPLY_BYTES];
    loop {
        let mut socket = TcpSocket::new(config.overlay, rx.as_mut(), &mut tx);
        // Also bound the time a half-open TCP connection owns the listener.
        socket.set_timeout(Some(FRAME_DEADLINE));
        if socket.accept((config.local_ip, PORT)).await.is_ok() {
            #[cfg(feature = "xiao-tcp-stage-diagnostics")]
            crate::tcp_diagnostics::record(crate::tcp_diagnostics::Stage::AdminAccepted);
            handle(config, &mut socket, &verifier).await;
            socket.abort();
            let _ = with_timeout(CLOSE_DEADLINE, socket.flush()).await;
        } else {
            // Avoid retrying the same listen error repeatedly in one poll.
            Timer::after_millis(20).await;
        }
        drop(socket);
        zeroize::Zeroize::zeroize(rx.as_mut());
        yield_now().await;
    }
}

fn owner_key(config: Config<'_>, address: IpAddress) -> Option<[u8; 32]> {
    let IpAddress::Ipv4(remote) = address;
    if config.activity.map(Activity::peer) != Some(remote) {
        return None;
    }
    let now = config
        .live
        .clock(config.time, crate::control::direct::clock)
        .unix_secs;
    config.live.with_snapshot(|map| {
        let key = map.peer_for_ipv4(remote, now)?.key;
        map.permits_owner_tcp(&key, remote, config.local_ip, PORT, now)
            .then_some(key)
    })?
}

async fn handle(config: Config<'_>, socket: &mut TcpSocket<'_>, verifier: &TokenVerifier) {
    let Some(remote) = socket.remote_endpoint().map(|endpoint| endpoint.addr) else {
        return;
    };
    let Some(key) = owner_key(config, remote) else {
        return;
    };
    let Ok(Ok(result)) = with_timeout(FRAME_DEADLINE, read_frame(socket, verifier)).await else {
        return;
    };
    if owner_key(config, remote) != Some(key) {
        return;
    }
    let request = Prepared::new(result).begin_reply();
    let reply = request.reply();
    let delivered = with_timeout(WRITE_DEADLINE, async {
        socket.write_all(reply.as_bytes()).await?;
        socket.close();
        socket.flush().await
    })
    .await;
    if owner_key(config, remote) == Some(key) {
        match request {
            Prepared::Reboot => crate::reboot::planned(),
            Prepared::Wifi(request) if matches!(delivered, Ok(Ok(()))) => {
                submit(request);
            }
            _ => (),
        }
    }
}

async fn read_frame(
    socket: &mut TcpSocket<'_>,
    verifier: &TokenVerifier,
) -> Result<Result<Command, Rejection>, embassy_net::tcp::Error> {
    let mut frame = Frame::new();
    let mut chunk = Zeroizing::new([0; 64]);
    let count = socket.read(chunk.as_mut()).await?;
    if count == 0 || chunk.first() != Some(&FRAME_START) {
        return Ok(Err(Rejection::Denied));
    }
    for &byte in chunk.iter().take(count).skip(1) {
        if let Some(result) = frame.push(byte, verifier) {
            return Ok(result);
        }
    }
    loop {
        let count = socket.read(chunk.as_mut()).await?;
        if count == 0 {
            return Ok(Err(Rejection::Denied));
        }
        for &byte in chunk.iter().take(count) {
            if let Some(result) = frame.push(byte, verifier) {
                return Ok(result);
            }
        }
    }
}
