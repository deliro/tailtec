//! Local Rust peer for the pinned Tailscale wireguard-go interoperability test.

use std::{
    error::Error,
    fs::File,
    io::{self, BufRead, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use wireguard_sans_io::{
    Config, Encapsulated, EntropyError, EntropySource, HandshakeProtocol, Now, PollOutput,
    PublicKey, Received, StaticSecret, Tunnel, ip_packet_len,
};

struct OsEntropy(File);

impl EntropySource for OsEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyError> {
        self.0.read_exact(buf).map_err(|_| EntropyError)
    }
}

enum Command {
    Handshake,
    Send(Vec<u8>),
}

impl Command {
    fn parse(line: &str) -> Result<Self, Box<dyn Error>> {
        if line == "handshake" {
            return Ok(Self::Handshake);
        }
        let packet = decode_hex(line.strip_prefix("send ").ok_or("invalid command")?)?;
        if ip_packet_len(&packet) != Some(packet.len()) {
            return Err("send requires one complete IP packet".into());
        }
        Ok(Self::Send(packet))
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !s.is_ascii() || s.len() % 2 != 0 {
        return Err("expected hex bytes".into());
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

fn write_hex(mut out: impl Write, label: &str, bytes: &[u8]) -> io::Result<()> {
    out.write_all(label.as_bytes())?;
    for byte in bytes {
        write!(out, "{byte:02x}")?;
    }
    writeln!(out)?;
    out.flush()
}

fn now(start: Instant) -> Result<Now, Box<dyn Error>> {
    let wall = SystemTime::now().duration_since(UNIX_EPOCH)?;
    Ok(Now::new(
        start.elapsed().as_nanos().try_into()?,
        wall.as_secs(),
        wall.subsec_nanos(),
    ))
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let port = args.next().ok_or("expected peer UDP port")?.parse()?;
    let peer = decode_hex(&args.next().ok_or("expected peer public key")?)?
        .try_into()
        .map_err(|_| "expected a 32-byte peer public key")?;
    let mut rng = OsEntropy(File::open("/dev/urandom")?);
    let secret = StaticSecret::generate(&mut rng)?;
    let public = secret.public_key();
    let config = Config::new(secret, PublicKey::from_bytes(peer));
    let mut tunnel = Tunnel::with_handshake_protocol(config, HandshakeProtocol::TailscaleHybrid)?;

    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let remote = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    socket.connect(remote)?;
    socket.set_read_timeout(Some(Duration::from_millis(10)))?;
    let remote_label = remote.to_string();

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut stdout = io::stdout().lock();
    let port = socket.local_addr()?.port();
    write_hex(&mut stdout, &format!("ready {port} "), public.as_bytes())?;
    let start = Instant::now();
    let mut incoming = [0; 2048];
    let mut outgoing = [0; 2048];
    loop {
        match rx.try_recv() {
            Ok(line) => {
                let wire = match Command::parse(&line?)? {
                    Command::Handshake => {
                        tunnel.initiate_handshake(now(start)?, &mut outgoing, &mut rng)?
                    }
                    Command::Send(packet) => {
                        let encap =
                            tunnel.encapsulate(now(start)?, &packet, &mut outgoing, &mut rng)?;
                        let Encapsulated::Transport(wire) = encap else {
                            return Err("send requires an established session".into());
                        };
                        wire
                    }
                };
                socket.send(wire)?;
            }
            Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
            Err(mpsc::TryRecvError::Empty) => (),
        }
        if let PollOutput::Send(wire, _) = tunnel.poll(now(start)?, &mut outgoing, &mut rng)? {
            socket.send(wire)?;
        }
        let len = match socket.recv(&mut incoming) {
            Ok(len) => len,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(err) => return Err(err.into()),
        };
        let wire = incoming.get(..len).ok_or("invalid datagram length")?;
        match tunnel.decapsulate(
            now(start)?,
            remote_label.as_bytes(),
            false,
            wire,
            &mut outgoing,
            &mut rng,
        )? {
            Received::Reply(reply) => {
                socket.send(reply)?;
            }
            Received::Data(data) => {
                let len = ip_packet_len(data).ok_or("expected a received IP packet")?;
                let packet = data.get(..len).ok_or("truncated received IP packet")?;
                write_hex(&mut stdout, "data ", packet)?;
            }
            Received::HandshakeComplete | Received::Keepalive | Received::CookieStored => (),
        }
    }
}
