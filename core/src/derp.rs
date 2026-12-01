//! Framing and authentication for a DERP v2 relay over an authenticated TLS connection.

use crypto_box::{PublicKey, SalsaBox, SecretKey, aead::AeadInPlace};
use serde::Deserialize;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

use crate::bounded_json::validate_tokens;

pub const HEADER_BYTES: usize = 5;
pub const MAX_PACKET_BYTES: usize = 65_536;
pub const MAX_SERVER_KEY_BYTES: usize = 1024;
pub const MAX_SERVER_INFO_BYTES: usize = 1024;
const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const MAX_FRAME_BYTES: usize = 1 << 20;
const MAGIC: &[u8; 8] = b"DERP\xf0\x9f\x94\x91";
const CLIENT_INFO: &[u8] = br#"{"version":2,"CanAckPings":true,"AppName":"tailtec"}"#;
pub const CLIENT_INFO_FRAME_BYTES: usize =
    HEADER_BYTES + KEY_BYTES + NONCE_BYTES + TAG_BYTES + CLIENT_INFO.len();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Length,
    Authentication,
    Version,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    ServerKey,
    ClientInfo,
    ServerInfo,
    SendPacket,
    RecvPacket,
    KeepAlive,
    NotePreferred,
    PeerGone,
    Ping,
    Pong,
    Restarting,
    Other(u8),
}

impl Kind {
    #[must_use]
    pub const fn from_byte(value: u8) -> Self {
        match value {
            0x01 => Self::ServerKey,
            0x02 => Self::ClientInfo,
            0x03 => Self::ServerInfo,
            0x04 => Self::SendPacket,
            0x05 => Self::RecvPacket,
            0x06 => Self::KeepAlive,
            0x07 => Self::NotePreferred,
            0x08 => Self::PeerGone,
            0x12 => Self::Ping,
            0x13 => Self::Pong,
            0x15 => Self::Restarting,
            value => Self::Other(value),
        }
    }

    #[must_use]
    pub const fn wire_byte(self) -> u8 {
        match self {
            Self::ServerKey => 0x01,
            Self::ClientInfo => 0x02,
            Self::ServerInfo => 0x03,
            Self::SendPacket => 0x04,
            Self::RecvPacket => 0x05,
            Self::KeepAlive => 0x06,
            Self::NotePreferred => 0x07,
            Self::PeerGone => 0x08,
            Self::Ping => 0x12,
            Self::Pong => 0x13,
            Self::Restarting => 0x15,
            Self::Other(value) => value,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    kind: Kind,
    len: u32,
}

impl Header {
    /// # Errors
    /// Returns an error if the payload length is outside the frame type's wire limits.
    pub fn new(kind: Kind, len: usize) -> Result<Self, Error> {
        let allowed = match kind {
            Kind::ServerKey => 40..=MAX_SERVER_KEY_BYTES,
            Kind::ServerInfo => (NONCE_BYTES + TAG_BYTES)..=MAX_SERVER_INFO_BYTES,
            Kind::SendPacket | Kind::RecvPacket => (KEY_BYTES + 1)..=(KEY_BYTES + MAX_PACKET_BYTES),
            Kind::KeepAlive => 0..=0,
            Kind::NotePreferred => 1..=1,
            Kind::Ping | Kind::Pong | Kind::Restarting => 8..=8,
            Kind::PeerGone => KEY_BYTES..=(KEY_BYTES + 1),
            Kind::ClientInfo | Kind::Other(_) => 0..=MAX_FRAME_BYTES,
        };
        if !allowed.contains(&len) {
            return Err(Error::Length);
        }
        Ok(Self {
            kind,
            len: u32::try_from(len).map_err(|_| Error::Length)?,
        })
    }

    /// # Errors
    /// Returns an error if the payload length is outside the frame type's wire limits.
    pub fn decode([kind, a, b, c, d]: [u8; HEADER_BYTES]) -> Result<Self, Error> {
        let len = u32::from_be_bytes([a, b, c, d]);
        Self::new(
            Kind::from_byte(kind),
            usize::try_from(len).map_err(|_| Error::Length)?,
        )
    }

    #[must_use]
    pub const fn encode(self) -> [u8; HEADER_BYTES] {
        let [a, b, c, d] = self.len.to_be_bytes();
        [self.kind.wire_byte(), a, b, c, d]
    }

    #[must_use]
    pub const fn kind(self) -> Kind {
        self.kind
    }

    #[must_use]
    pub const fn payload_bytes(self) -> u32 {
        self.len
    }
}

/// Proof pending after sending client information with a fresh, random 24-byte nonce.
pub struct Handshake {
    channel: SalsaBox,
    client_nonce: [u8; NONCE_BYTES],
}

impl Handshake {
    /// Authenticate the announced relay key within an already verified TLS stream.
    ///
    /// The caller supplies a unique cryptographically random nonce and sends the returned frame
    /// on the same stream. The relay is available only after its proof passes `finish`.
    ///
    /// # Errors
    /// Returns an error for invalid greeting or unsupported key material.
    pub fn start(
        node_private: &StaticSecret,
        greeting: &[u8],
        client_nonce: [u8; NONCE_BYTES],
    ) -> Result<(Self, [u8; CLIENT_INFO_FRAME_BYTES]), Error> {
        Header::new(Kind::ServerKey, greeting.len())?;
        let (magic, rest) = greeting
            .split_at_checked(MAGIC.len())
            .ok_or(Error::Length)?;
        if magic != MAGIC {
            return Err(Error::Invalid);
        }
        let (public, _) = rest.split_first_chunk::<KEY_BYTES>().ok_or(Error::Length)?;
        if !node_private
            .diffie_hellman(&X25519Public::from(*public))
            .was_contributory()
        {
            return Err(Error::Authentication);
        }
        let private = SecretKey::from(node_private.to_bytes());
        let channel = SalsaBox::new(&PublicKey::from(*public), &private);

        let mut plaintext = [0; CLIENT_INFO.len()];
        plaintext.copy_from_slice(CLIENT_INFO);
        let tag = channel
            .encrypt_in_place_detached((&client_nonce).into(), b"", &mut plaintext)
            .map_err(|_| Error::Authentication)?;

        // NaCl box prepends the authentication tag to the ciphertext.
        let header = Header::new(
            Kind::ClientInfo,
            CLIENT_INFO_FRAME_BYTES.saturating_sub(HEADER_BYTES),
        )?
        .encode();
        let mut frame = [0; CLIENT_INFO_FRAME_BYTES];
        let mut remaining = frame.as_mut_slice();
        for part in [
            header.as_slice(),
            private.public_key().as_bytes(),
            client_nonce.as_slice(),
            tag.as_slice(),
            plaintext.as_slice(),
        ] {
            let (start, end) = remaining
                .split_at_mut_checked(part.len())
                .ok_or(Error::Length)?;
            start.copy_from_slice(part);
            remaining = end;
        }
        Ok((
            Self {
                channel,
                client_nonce,
            },
            frame,
        ))
    }

    /// Authenticate the relay's `ServerInfo` frame and require DERP version 2.
    ///
    /// # Errors
    /// Returns an error for invalid framing, an unauthenticated box, or unsupported protocol.
    pub fn finish(self, payload: &mut [u8]) -> Result<Session, Error> {
        Header::new(Kind::ServerInfo, payload.len())?;
        let (nonce, rest) = payload
            .split_first_chunk_mut::<NONCE_BYTES>()
            .ok_or(Error::Length)?;
        let (tag, plaintext) = rest
            .split_first_chunk_mut::<TAG_BYTES>()
            .ok_or(Error::Length)?;
        if nonce == &self.client_nonce {
            return Err(Error::Authentication);
        }
        self.channel
            .decrypt_in_place_detached((&*nonce).into(), b"", plaintext, (&*tag).into())
            .map_err(|_| Error::Authentication)?;

        if core::str::from_utf8(plaintext).is_err() {
            return Err(Error::Invalid);
        }
        validate_tokens(plaintext).map_err(|_| Error::Invalid)?;
        let (info, used) =
            serde_json_core::from_slice::<ServerInfo>(plaintext).map_err(|_| Error::Invalid)?;
        if !plaintext.get(used..).is_some_and(|rest| {
            rest.iter()
                .all(|byte| matches!(byte, b' ' | b'\n' | b'\r' | b'\t'))
        }) {
            return Err(Error::Invalid);
        }
        if info.version != 2 || info.client_can_ack_pings.is_some() {
            return Err(Error::Version);
        }
        Ok(Session { _verified: () })
    }
}

#[derive(Deserialize)]
struct ServerInfo {
    version: u64,
    // A client-information box isn't a server-information proof.
    #[serde(rename = "CanAckPings")]
    client_can_ack_pings: Option<bool>,
}

/// The frame codec after the relay has proved possession of its announced key.
pub struct Session {
    _verified: (),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Received<'a> {
    Packet {
        sender: &'a [u8; KEY_BYTES],
        data: &'a [u8],
    },
    Ping([u8; 8]),
    Pong([u8; 8]),
    KeepAlive,
    PeerGone(&'a [u8; KEY_BYTES]),
    Restarting,
    Ignored,
}

impl Session {
    /// Decode a complete frame received over the established TLS stream.
    ///
    /// The DERP sender key is a routing hint. Authenticate the datagram and check current
    /// peer/source/filter policy independently before delivering its plaintext.
    ///
    /// # Errors
    /// Returns an error for inconsistent lengths or an unexpected handshake frame.
    pub fn receive<'packet>(
        &self,
        header: Header,
        payload: &'packet [u8],
    ) -> Result<Received<'packet>, Error> {
        if payload.len() != usize::try_from(header.len).map_err(|_| Error::Length)? {
            return Err(Error::Length);
        }
        Ok(match header.kind {
            Kind::RecvPacket => {
                let (sender, data) = payload.split_first_chunk().ok_or(Error::Length)?;
                Received::Packet { sender, data }
            }
            Kind::Ping => Received::Ping(payload.try_into().map_err(|_| Error::Length)?),
            Kind::Pong => Received::Pong(payload.try_into().map_err(|_| Error::Length)?),
            Kind::KeepAlive => Received::KeepAlive,
            Kind::PeerGone => {
                let (key, _) = payload.split_first_chunk().ok_or(Error::Length)?;
                Received::PeerGone(key)
            }
            Kind::Restarting => Received::Restarting,
            Kind::Other(_) => Received::Ignored,
            _ => return Err(Error::Invalid),
        })
    }

    /// Return the wire header for a send frame, followed by the receiver key and packet.
    ///
    /// # Errors
    /// Returns an error if the packet length exceeds the DERP limit.
    pub fn send_header(&self, packet_len: usize) -> Result<[u8; HEADER_BYTES], Error> {
        Header::new(Kind::SendPacket, KEY_BYTES.saturating_add(packet_len)).map(Header::encode)
    }
}
