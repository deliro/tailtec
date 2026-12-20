pub mod derp;
pub mod direct;
pub mod map;
pub mod noise;
mod tls;

pub use tls::has_rsa_headroom_for;
pub mod tunnel;

use embassy_net::{IpAddress, Stack, dns::DnsQueryType, tcp::TcpSocket};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::{Mutex, MutexGuard};
use embassy_time::{Duration, Instant, with_timeout};
use embedded_io_async::Write;
use embedded_tls::{Aes128GcmSha256, TlsConfig, TlsConnection, TlsContext, TlsError};
use rsa::sha2::{Digest, Sha256};
use tailtec_core::control_key::{ControlKeys, KeyError, MAX_KEY_RESPONSE_BYTES, parse_keys};
#[cfg(feature = "xiao-kem-workspace")]
use tailtec_core::wireguard::KemWorkspaceReserve;
use zeroize::Zeroize;

use crate::identity::DeviceIdentity;

#[cfg(feature = "xiao-wg-dual")]
type Peer = tailtec_core::wireguard::PeerWithBackend<crate::wg_dual::Dual>;
#[cfg(not(feature = "xiao-wg-dual"))]
use tailtec_core::wireguard::Peer;

#[cfg(feature = "xiao-kem-workspace")]
static KEM_WORKSPACE: embassy_sync::once_lock::OnceLock<KemWorkspaceReserve> =
    embassy_sync::once_lock::OnceLock::new();

#[cfg(feature = "xiao-kem-workspace")]
pub fn reserve_kem_workspace() {
    if crate::psram_capacity::available()
        && let Ok(reserve) = KemWorkspaceReserve::try_new()
    {
        let _ = KEM_WORKSPACE.init(reserve);
    }
    let reserved = KEM_WORKSPACE
        .try_get()
        .map_or(0, KemWorkspaceReserve::capacity);
    esp_println::println!("TAILTEC HYBRID WORKSPACE reserved_bytes={}", reserved);
}

#[cfg(feature = "xiao-kem-workspace")]
fn attach_kem_workspace(peer: &mut Peer) {
    if let Some(reserve) = KEM_WORKSPACE.try_get() {
        peer.use_kem_workspace_reserve(reserve);
    }
}

pub fn backend_log_id(identity: &DeviceIdentity) -> [u8; 32] {
    let mut log_id = Sha256::new();
    log_id.update(b"tailtec/backend-log-id/v1");
    log_id.update(identity.machine_public_key());
    log_id.finalize().into()
}

const HOST: &str = "controlplane.tailscale.com";
const REQUEST: &[u8] =
    b"GET /key?v=125 HTTP/1.1\r\nHost: controlplane.tailscale.com\r\nConnection: close\r\n\r\n";
const MAX_TLS_RECORD: usize = 16_640;
const TLS_HEADER: usize = 5;
const MAX_HTTP_RESPONSE: usize = 4096;
const NETWORK_TIMEOUT: Duration = Duration::from_secs(30);
const TLS_READ_BYTES: usize = MAX_TLS_RECORD.saturating_add(TLS_HEADER);
const SOCKS_RX_BYTES: usize = crate::socks5::SHARED_ARENA_BYTES;
const FALLBACK_SOCKS_RX_BYTES: usize = 16 * 1024;
pub const ROUTE_BUFFER_BYTES: usize = 6400;

type BufferSlot<const N: usize> = Mutex<CriticalSectionRawMutex, [u8; N]>;
type BufferGuard<const N: usize> = MutexGuard<'static, CriticalSectionRawMutex, [u8; N]>;
static TLS_READ_POOL: [BufferSlot<TLS_READ_BYTES>; 2] =
    [const { Mutex::new([0; TLS_READ_BYTES]) }; 2];
// Publication can need a third TLS record while the map and DERP are open.
// After publication only those two connections can overlap with the proxy.
static SHARED_BUFFER: BufferSlot<SOCKS_RX_BYTES> = Mutex::new([0; SOCKS_RX_BYTES]);
// A service started on Direct can use this for ten compact SOCKS TX windows.
// A service started on DERP keeps its original windows even after UDP returns.
#[cfg(not(feature = "headless-xiao"))]
static ROUTE_BUFFER: BufferSlot<ROUTE_BUFFER_BYTES> = Mutex::new([0; ROUTE_BUFFER_BYTES]);

pub enum RecordBuffer {
    Tls(BufferGuard<TLS_READ_BYTES>),
    Shared(BufferGuard<SOCKS_RX_BYTES>),
}

#[cfg(not(feature = "headless-xiao"))]
pub struct RouteBuffer(BufferGuard<ROUTE_BUFFER_BYTES>);

#[cfg(feature = "headless-xiao")]
pub enum RouteBuffer {
    #[cfg(feature = "xiao-psram-windows")]
    External(crate::psram_windows::DirectRouteLease),
    Internal(allocator_api2::vec::Vec<u8, esp_alloc::InternalMemory>),
}

impl RouteBuffer {
    #[cfg(not(feature = "headless-xiao"))]
    pub fn lease() -> Option<Self> {
        ROUTE_BUFFER.try_lock().ok().map(Self)
    }

    #[cfg(feature = "headless-xiao")]
    #[inline(never)]
    pub fn lease() -> Option<Self> {
        #[cfg(feature = "xiao-psram-windows")]
        if let Some(window) = crate::psram_windows::direct_route_window() {
            return Some(Self::External(window));
        }
        // This extra direct-path window is optional on the SRAM fallback.
        // Other SOCKS lanes use their original guaranteed windows.
        let mut window = allocator_api2::vec::Vec::new_in(esp_alloc::InternalMemory);
        window.try_reserve_exact(ROUTE_BUFFER_BYTES).ok()?;
        window.resize(ROUTE_BUFFER_BYTES, 0);
        Some(Self::Internal(window))
    }

    pub fn bytes(&mut self) -> &mut [u8] {
        #[cfg(not(feature = "headless-xiao"))]
        {
            self.0.as_mut_slice()
        }
        #[cfg(feature = "headless-xiao")]
        match self {
            #[cfg(feature = "xiao-psram-windows")]
            Self::External(window) => window.bytes(),
            Self::Internal(window) => window.as_mut_slice(),
        }
    }
}

impl Drop for RouteBuffer {
    fn drop(&mut self) {
        self.bytes().zeroize();
    }
}

impl RecordBuffer {
    fn bytes(&mut self) -> &mut [u8] {
        match self {
            Self::Tls(buffer) => buffer.as_mut_slice(),
            Self::Shared(buffer) => buffer.as_mut_slice(),
        }
    }

    fn tls_bytes(&mut self) -> Result<&mut [u8], &'static str> {
        self.bytes().get_mut(..TLS_READ_BYTES).ok_or("memory")
    }

    pub fn socks_bytes(&mut self) -> Result<&mut [u8], &'static str> {
        let capacity = match self {
            Self::Tls(_) => FALLBACK_SOCKS_RX_BYTES,
            Self::Shared(_) => SOCKS_RX_BYTES,
        };
        self.bytes().get_mut(..capacity).ok_or("memory")
    }

    /// After direct endpoint publication, keep one dedicated TLS record for the live map.
    pub fn direct_fast_spare(&self) -> Option<(Self, RouteBuffer)> {
        match self {
            Self::Shared(_) => Some((dedicated_tls_buffer()?, RouteBuffer::lease()?)),
            Self::Tls(_) => None,
        }
    }
}

impl Drop for RecordBuffer {
    fn drop(&mut self) {
        // The record and socket receive buffers may hold plaintext.
        self.bytes().zeroize();
    }
}

type Connection<'a, 's> = TlsConnection<'a, TcpSocket<'s>, Aes128GcmSha256>;

pub async fn check(
    stack: Stack<'_>,
    time: u64,
    received: Instant,
) -> Result<ControlKeys, &'static str> {
    with_timeout(NETWORK_TIMEOUT, fetch(stack, time, received))
        .await
        .map_err(|_| "timeout")?
}

async fn fetch(
    stack: Stack<'_>,
    time: u64,
    received: Instant,
) -> Result<ControlKeys, &'static str> {
    let address = resolve(stack).await?;
    let mut rx = [0; 1536];
    let mut tx = [0; 1536];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    socket.connect((address, 443)).await.map_err(|_| "TCP")?;

    let mut tls_rx = tls_read_buffer()?;
    let mut tls_tx = [0; 512];
    let mut connection = Connection::new(socket, tls_rx.tls_bytes()?, &mut tls_tx);
    open_tls(&mut connection, time, received)
        .await
        .map_err(TlsHandshakeFailure::reason)?;
    let result = exchange(&mut connection).await;
    drop(tls_rx);
    result
}

async fn resolve(stack: Stack<'_>) -> Result<IpAddress, &'static str> {
    stack
        .dns_query(HOST, DnsQueryType::A)
        .await
        .map_err(|_| "DNS")?
        .first()
        .copied()
        .ok_or("DNS")
}

fn dedicated_tls_buffer() -> Option<RecordBuffer> {
    TLS_READ_POOL
        .iter()
        .find_map(|slot| slot.try_lock().ok())
        .map(RecordBuffer::Tls)
}

fn tls_read_buffer() -> Result<RecordBuffer, &'static str> {
    dedicated_tls_buffer()
        .or_else(|| SHARED_BUFFER.try_lock().ok().map(RecordBuffer::Shared))
        .ok_or("memory")
}

/// Borrow the spare record after the route has published its endpoints and signaled readiness.
pub fn socks_rx_buffer() -> Result<RecordBuffer, &'static str> {
    SHARED_BUFFER
        .try_lock()
        .ok()
        .map(RecordBuffer::Shared)
        .or_else(dedicated_tls_buffer)
        .ok_or("memory")
}

enum TlsHandshakeFailure {
    RsaMemory,
    Other(&'static str),
}

impl TlsHandshakeFailure {
    const fn reason(self) -> &'static str {
        match self {
            Self::RsaMemory => "TLS",
            Self::Other(reason) => reason,
        }
    }
}

async fn open_tls(
    connection: &mut Connection<'_, '_>,
    time: u64,
    received: Instant,
) -> Result<(), TlsHandshakeFailure> {
    let unix_seconds = time
        .checked_add(received.elapsed().as_secs())
        .ok_or(TlsHandshakeFailure::Other("time"))?;
    let mut provider = tls::Provider::new(unix_seconds).map_err(TlsHandshakeFailure::Other)?;
    let config = TlsConfig::new()
        .enable_rsa_signatures()
        .with_server_name(HOST);
    connection
        .open(TlsContext::new(&config, &mut provider))
        .await
        .map_err(|error| {
            esp_println::println!("TAILTEC TLS HANDSHAKE {:?}", error);
            if matches!(error, TlsError::OutOfMemory) && provider.verifier.rsa_memory_rejected() {
                TlsHandshakeFailure::RsaMemory
            } else {
                TlsHandshakeFailure::Other("TLS")
            }
        })?;
    if !provider.verifier.authenticated {
        return Err(TlsHandshakeFailure::Other("TLS authentication"));
    }
    Ok(())
}

async fn exchange(connection: &mut Connection<'_, '_>) -> Result<ControlKeys, &'static str> {
    write_http(connection, REQUEST).await?;
    connection.flush().await.map_err(|_| "HTTP flush")?;

    let mut response = [0; MAX_HTTP_RESPONSE];
    let mut received = 0_usize;
    let mut body_range = None;
    loop {
        let remaining = response
            .get_mut(received..)
            .filter(|remaining| !remaining.is_empty())
            .ok_or("HTTP response limit")?;
        let read = connection.read(remaining).await.map_err(|_| "HTTP read")?;
        if read == 0 {
            return Err("HTTP truncated");
        }
        received = received.checked_add(read).ok_or("HTTP response length")?;
        let bytes = response.get(..received).ok_or("HTTP response length")?;
        if body_range.is_none() {
            body_range = parse_headers(bytes)?;
        }
        if let Some((start, end)) = body_range
            && received >= end
        {
            if received != end {
                return Err("HTTP response length");
            }
            return parse_keys(bytes.get(start..end).ok_or("HTTP response length")?).map_err(
                |error| match error {
                    KeyError::Json => "key JSON",
                    KeyError::Public => "key format",
                    KeyError::Legacy => "legacy key format",
                },
            );
        }
    }
}

async fn write_http(connection: &mut impl Write, mut bytes: &[u8]) -> Result<(), &'static str> {
    while !bytes.is_empty() {
        let written = connection.write(bytes).await.map_err(|_| "HTTP write")?;
        if written == 0 {
            return Err("HTTP write");
        }
        bytes = bytes.get(written..).ok_or("HTTP write")?;
    }
    Ok(())
}

fn parse_headers(bytes: &[u8]) -> Result<Option<(usize, usize)>, &'static str> {
    let mut headers = [httparse::EMPTY_HEADER; 24];
    let mut response = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(body_start) =
        response.parse(bytes).map_err(|_| "HTTP headers")?
    else {
        return Ok(None);
    };
    if response.code != Some(200) {
        return Err("HTTP status");
    }
    let mut body_length = None;
    for header in response.headers {
        if header.name.eq_ignore_ascii_case("transfer-encoding")
            || header.name.eq_ignore_ascii_case("content-encoding")
        {
            return Err("HTTP encoding");
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            let value = core::str::from_utf8(header.value).map_err(|_| "HTTP response length")?;
            if body_length.is_some() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err("HTTP response length");
            }
            body_length = value
                .parse::<usize>()
                .ok()
                .filter(|length| (1..=MAX_KEY_RESPONSE_BYTES).contains(length));
            if body_length.is_none() {
                return Err("HTTP response length");
            }
        }
    }
    let body_end = body_length
        .and_then(|length| body_start.checked_add(length))
        .filter(|end| *end <= MAX_HTTP_RESPONSE)
        .ok_or("HTTP response length")?;
    Ok(Some((body_start, body_end)))
}
