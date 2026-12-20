use core::pin::Pin;

use allocator_api2::boxed::Box;
use base64ct::{Base64, Encoding};
use embassy_net::{
    IpEndpoint, Stack,
    dns::DnsQueryType,
    tcp::TcpSocket,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_time::{Duration, Instant, with_timeout};
use embedded_io_async::{Read, Write};
use esp_hal::rng::Trng;
use tailtec_core::roughtime::{
    self, FRAME_BYTES, NONCE_BYTES, PACKET_BYTES, Profile, Sample, TimeQuorum,
};

type FetchResult = Result<(u64, Instant), &'static str>;
type LiveProbe<F> = Pin<Box<F, esp_alloc::InternalMemory>>;

const WAIT: Duration = Duration::from_millis(roughtime::MAX_ROUND_TRIP_MILLIS);

struct Server {
    host: &'static str,
    key: &'static str,
    profile: Profile,
    udp: u16,
    tcp: Option<u16>,
}

// TimeNL publishes its pin at https://nts.time.nl/. The other pins are
// published at https://github.com/cloudflare/roughtime/blob/master/ecosystem.json
// and https://roughtime.sturdystatistics.com/.
const SERVERS: [Server; 6] = [
    Server {
        host: "rough.time.nl",
        key: "v2CievhgKsxzlWPwIkYFUXeA51Akhkv5uhJCj1/kbiY=",
        profile: Profile::Modern,
        udp: 5319,
        tcp: Some(5319),
    },
    Server {
        host: "time.txryan.com",
        key: "iBVjxg/1j7y1+kQUTBYdTabxCppesU/07D4PMDJk2WA=",
        profile: Profile::Modern,
        udp: 2002,
        tcp: Some(5319),
    },
    Server {
        host: "roughtime.se",
        key: "S3AzfZJ5CjSdkJ21ZJGbxqdYP/SoE8fXKY0+aicsehI=",
        profile: Profile::Modern,
        udp: 2002,
        tcp: None,
    },
    Server {
        host: "roughtime.int08h.com",
        key: "AW5uAoTSTDfG5NfY1bTh08GUnOqlRb+HVhbJ3ODJvsE=",
        profile: Profile::Modern,
        udp: 2002,
        tcp: None,
    },
    Server {
        host: "roughtime.sturdystatistics.com",
        key: "NqIjwLopQn6yQChtE21Mb97dAbAPe5UOuTa0tOakgD8=",
        profile: Profile::Modern,
        udp: 2002,
        tcp: None,
    },
    Server {
        host: "roughtime.cloudflare.com",
        key: "0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=",
        profile: Profile::Draft11,
        udp: 2003,
        tcp: None,
    },
];

#[derive(Clone, Copy)]
struct Measurement {
    sample: Sample,
    sent: Instant,
    received: Instant,
}

pub async fn fetch(stack: Stack<'_>) -> FetchResult {
    let mut quorum = TimeQuorum::<{ SERVERS.len() }>::default();
    for server in &SERVERS {
        let mut key = [0; 32];
        Base64::decode(server.key, &mut key).map_err(|_| "Roughtime public key")?;
        if let Some(measurement) = probe(stack, server, &key).await
            && quorum.observe(
                key,
                measurement.sample,
                measurement.sent.as_millis(),
                measurement.received.as_millis(),
            )
        {
            let now = Instant::now();
            if let Some(unix) = quorum.estimate(now.as_millis(), 3) {
                return Ok((unix, now));
            }
        }
    }
    let now = Instant::now();
    quorum
        .estimate(now.as_millis(), 2)
        .map(|unix| (unix, now))
        .ok_or("Roughtime quorum unavailable")
}

pub async fn fetch_live(stack: Stack<'_>) -> FetchResult {
    #[cfg(feature = "xiao-psram-cap32")]
    if let Some(slot) = crate::psram_capacity::CLOCK.lease() {
        return slot
            .run(|| fetch(stack))
            .await
            .ok_or("Roughtime refresh PSRAM size")?;
    }
    allocate_live_probe(stack)?.await
}

// The startup fetch keeps its scratch in the station's startup future. The
// SRAM fallback borrows heap only while a live refresh is in progress.
#[inline(never)]
fn allocate_live_probe(
    stack: Stack<'_>,
) -> Result<LiveProbe<impl Future<Output = FetchResult>>, &'static str> {
    let probe = fetch(stack);
    if !crate::control::has_rsa_headroom_for(core::mem::size_of_val(&probe)) {
        return Err("Roughtime refresh memory");
    }
    let probe = Box::try_new_in(probe, esp_alloc::InternalMemory)
        .map_err(|_| "Roughtime refresh memory")?;
    Ok(Box::into_pin(probe))
}

async fn probe(stack: Stack<'_>, server: &Server, key: &[u8; 32]) -> Option<Measurement> {
    let ips = with_timeout(WAIT, stack.dns_query(server.host, DnsQueryType::A))
        .await
        .ok()?
        .ok()?;
    let ip = *ips.first()?;
    if let Some(port) = server.tcp
        && let Ok(Some(sample)) = with_timeout(
            WAIT,
            tcp(stack, IpEndpoint::new(ip, port), server.profile, key),
        )
        .await
    {
        return Some(sample);
    }
    with_timeout(
        WAIT,
        udp(stack, IpEndpoint::new(ip, server.udp), server.profile, key),
    )
    .await
    .ok()?
}

fn request(
    profile: Profile,
    key: &[u8; 32],
    packet: &mut [u8; PACKET_BYTES],
) -> Option<[u8; NONCE_BYTES]> {
    let mut nonce = [0; NONCE_BYTES];
    Trng::try_new().ok()?.read(&mut nonce);
    roughtime::request(profile, key, &nonce, packet)?;
    Some(nonce)
}

fn validate(
    profile: Profile,
    key: &[u8; 32],
    nonce: &[u8; NONCE_BYTES],
    packet: &[u8; PACKET_BYTES],
    reply: &[u8],
    sent: Instant,
) -> Option<Measurement> {
    let received = Instant::now();
    if received.saturating_duration_since(sent) > WAIT {
        return None;
    }
    let sample = roughtime::verify(profile, key, nonce, packet, reply)?;
    Some(Measurement {
        sample,
        sent,
        received,
    })
}

async fn udp(
    stack: Stack<'_>,
    endpoint: IpEndpoint,
    profile: Profile,
    key: &[u8; 32],
) -> Option<Measurement> {
    let mut rx = [0; PACKET_BYTES];
    let mut tx = [0; PACKET_BYTES];
    let mut rx_meta = [PacketMetadata::EMPTY; 1];
    let mut tx_meta = [PacketMetadata::EMPTY; 1];
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
    socket.bind(0).ok()?;
    let mut packet = [0; PACKET_BYTES];
    let nonce = request(profile, key, &mut packet)?;
    let mut reply = [0; PACKET_BYTES];
    let sent = Instant::now();
    socket.send_to(&packet, endpoint).await.ok()?;
    while sent.elapsed() <= WAIT {
        if let Ok((size, metadata)) = socket.recv_from(&mut reply).await
            && metadata.endpoint == endpoint
            && let Some(sample) = validate(profile, key, &nonce, &packet, reply.get(..size)?, sent)
        {
            return Some(sample);
        }
    }
    None
}

async fn tcp(
    stack: Stack<'_>,
    endpoint: IpEndpoint,
    profile: Profile,
    key: &[u8; 32],
) -> Option<Measurement> {
    let mut rx = [0; 512];
    let mut tx = [0; 512];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    socket.connect(endpoint).await.ok()?;
    let mut packet = [0; PACKET_BYTES];
    let nonce = request(profile, key, &mut packet)?;
    let mut reply = [0; PACKET_BYTES];
    let sent = Instant::now();
    socket.write_all(&packet).await.ok()?;
    let (header, body) = reply.split_first_chunk_mut::<FRAME_BYTES>()?;
    socket.read_exact(header).await.ok()?;
    let bytes = roughtime::frame_len(header)?;
    socket.read_exact(body.get_mut(..bytes)?).await.ok()?;
    let reply = reply.get(..FRAME_BYTES.checked_add(bytes)?)?;
    validate(profile, key, &nonce, &packet, reply, sent)
}
