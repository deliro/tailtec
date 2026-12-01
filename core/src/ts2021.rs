//! Client-side Noise handshake and encrypted records for the Tailscale control channel.
//!
//! The caller handles HTTP Upgrade, stream I/O, and how the control public key is
//! authenticated. Wire format follows [Tailscale's controlbase package][controlbase].
//!
//! [controlbase]: https://github.com/tailscale/tailscale/tree/v1.106.1/control/controlbase

use blake2::{Blake2s256, Digest};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, Tag, aead::AeadInPlace};
use core::fmt::Write;
use heapless::String;
use noise_protocol::{DH, HandshakeState, Hash, U8Array, patterns::noise_ik};
use noise_rust_crypto::{ChaCha20Poly1305 as NoiseCipher, sensitive::Sensitive};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};

const INITIATION_TYPE: u8 = 1;
const RESPONSE_TYPE: u8 = 2;
const ERROR_TYPE: u8 = 3;
const RECORD_TYPE: u8 = 4;
const TAG_LEN: usize = 16;
const INITIATION_PAYLOAD_LEN: u16 = 96;
const RESPONSE_PAYLOAD_LEN: usize = 48;
const PROLOGUE_PREFIX: &str = "Tailscale Control Protocol v";
const MAX_PROLOGUE_LEN: usize = PROLOGUE_PREFIX.len() + 5;

pub const INITIATION_LEN: usize = 5 + INITIATION_PAYLOAD_LEN as usize;
pub const RESPONSE_LEN: usize = HEADER_LEN + RESPONSE_PAYLOAD_LEN;
pub const HEADER_LEN: usize = 3;
pub const MAX_RECORD_LEN: usize = 4096;
pub const MAX_RECORD_PLAINTEXT: usize = MAX_RECORD_LEN - HEADER_LEN - TAG_LEN;

type Secret = Sensitive<[u8; 32]>;
type NoiseHandshake = HandshakeState<X25519, NoiseCipher, Blake2s>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Entropy,
    InvalidHeader,
    InvalidLength,
    ServerRejectedHandshake,
    Authentication,
    CipherExhausted,
    Closed,
}

pub struct ClientHandshake(NoiseHandshake);

impl ClientHandshake {
    /// Return the client initiation bytes and the state that verifies the response.
    ///
    /// `fill_ephemeral` must supply fresh cryptographically random bytes on each
    /// call. The caller must obtain `control_public_key` from a trusted source.
    ///
    /// # Errors
    ///
    /// Returns an error if entropy is unavailable or the Noise handshake cannot
    /// use the supplied keys.
    pub fn start(
        protocol_version: u16,
        machine_private_key: &[u8; 32],
        control_public_key: [u8; 32],
        fill_ephemeral: impl FnOnce(&mut [u8; 32]) -> Result<(), Error>,
    ) -> Result<(Self, [u8; INITIATION_LEN]), Error> {
        let mut ephemeral_key = Secret::new();
        fill_ephemeral(&mut ephemeral_key)?;
        if bool::from(ephemeral_key.ct_eq(&[0; 32])) {
            return Err(Error::Entropy);
        }

        let mut prologue = String::<MAX_PROLOGUE_LEN>::new();
        write!(prologue, "{PROLOGUE_PREFIX}{protocol_version}")
            .map_err(|_| Error::InvalidLength)?;

        let mut handshake = NoiseHandshake::new(
            noise_ik(),
            true,
            prologue.as_bytes(),
            Some(Secret::from_slice(machine_private_key)),
            Some(ephemeral_key),
            Some(control_public_key),
            None,
        );
        let mut frame = [0; INITIATION_LEN];
        let [high, low] = protocol_version.to_be_bytes();
        let [
            frame_high,
            frame_low,
            frame_type,
            length_high,
            length_low,
            payload @ ..,
        ] = &mut frame;
        *frame_high = high;
        *frame_low = low;
        *frame_type = INITIATION_TYPE;
        [*length_high, *length_low] = INITIATION_PAYLOAD_LEN.to_be_bytes();
        handshake
            .write_message(&[], payload)
            .map_err(|_| Error::Authentication)?;
        Ok((Self(handshake), frame))
    }

    /// Authenticate one complete server handshake response and start transport.
    ///
    /// # Errors
    ///
    /// Returns an error for a refusal, invalid response framing or failed authentication.
    pub fn finish(mut self, response: &[u8]) -> Result<Transport, Error> {
        let [kind, high, low, payload @ ..] = response else {
            return Err(Error::InvalidLength);
        };
        match *kind {
            RESPONSE_TYPE => {}
            ERROR_TYPE => return Err(Error::ServerRejectedHandshake),
            _ => return Err(Error::InvalidHeader),
        }
        if usize::from(u16::from_be_bytes([*high, *low])) != RESPONSE_PAYLOAD_LEN
            || payload.len() != RESPONSE_PAYLOAD_LEN
        {
            return Err(Error::InvalidLength);
        }
        self.0
            .read_message(payload, &mut [])
            .map_err(|_| Error::Authentication)?;
        let handshake_hash = self
            .0
            .get_hash()
            .try_into()
            .map_err(|_| Error::InvalidLength)?;
        let (send, receive) = self.0.get_ciphers();
        Ok(Transport {
            handshake_hash,
            ciphers: Some(Ciphers {
                send: RecordCipher::new(&send.extract().0),
                receive: RecordCipher::new(&receive.extract().0),
            }),
        })
    }
}

/// Determine the total bytes to buffer for a transport record from its wire header.
///
/// # Errors
///
/// Returns an error for a non-record header or an invalid record length.
pub fn record_len([kind, high, low]: [u8; HEADER_LEN]) -> Result<usize, Error> {
    if kind != RECORD_TYPE {
        return Err(Error::InvalidHeader);
    }
    let len = usize::from(u16::from_be_bytes([high, low]));
    if !(TAG_LEN..=MAX_RECORD_LEN - HEADER_LEN).contains(&len) {
        return Err(Error::InvalidLength);
    }
    len.checked_add(HEADER_LEN).ok_or(Error::InvalidLength)
}

pub struct Transport {
    ciphers: Option<Ciphers>,
    handshake_hash: [u8; 32],
}

impl Transport {
    #[must_use]
    pub const fn handshake_hash(&self) -> &[u8; 32] {
        &self.handshake_hash
    }

    /// Encrypt one record into `output` and return the written byte count.
    ///
    /// Write all returned bytes before encrypting another record. If stream I/O
    /// fails before the complete record is sent, discard this transport.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid buffer sizes, a closed transport, or nonce exhaustion.
    pub fn seal_record(&mut self, plaintext: &[u8], output: &mut [u8]) -> Result<usize, Error> {
        if plaintext.len() > MAX_RECORD_PLAINTEXT {
            return Err(Error::InvalidLength);
        }
        let payload_len = plaintext
            .len()
            .checked_add(TAG_LEN)
            .ok_or(Error::InvalidLength)?;
        let [high, low] = u16::try_from(payload_len)
            .map_err(|_| Error::InvalidLength)?
            .to_be_bytes();
        let output_len = record_len([RECORD_TYPE, high, low])?;
        let [kind, frame_high, frame_low, ciphertext @ ..] =
            output.get_mut(..output_len).ok_or(Error::InvalidLength)?
        else {
            return Err(Error::InvalidLength);
        };
        let (body, tag) = ciphertext.split_at_mut(plaintext.len());
        let cipher = &mut self.ciphers.as_mut().ok_or(Error::Closed)?.send;
        let nonce = cipher.next_nonce()?;
        body.copy_from_slice(plaintext);
        let authentication_tag = cipher
            .aead
            .encrypt_in_place_detached(&nonce, &[], body)
            .map_err(|_| Error::Authentication)?;
        tag.copy_from_slice(&authentication_tag);
        [*kind, *frame_high, *frame_low] = [RECORD_TYPE, high, low];
        Ok(output_len)
    }

    /// Authenticate and decrypt one complete record in place.
    ///
    /// # Errors
    ///
    /// Invalid framing, authentication failure or nonce exhaustion closes the
    /// transport. A later call then returns `Error::Closed`.
    pub fn open_record<'a>(&mut self, frame: &'a mut [u8]) -> Result<&'a mut [u8], Error> {
        let receive = &mut self.ciphers.as_mut().ok_or(Error::Closed)?.receive;
        let result = receive.open(frame);
        if result.is_err() {
            self.ciphers = None;
        }
        result
    }
}

struct Ciphers {
    send: RecordCipher,
    receive: RecordCipher,
}

struct RecordCipher {
    aead: ChaCha20Poly1305,
    counter: u64,
}

impl RecordCipher {
    fn new(key: &Secret) -> Self {
        Self {
            aead: ChaCha20Poly1305::new((&**key).into()),
            counter: 0,
        }
    }

    fn next_nonce(&mut self) -> Result<Nonce, Error> {
        // TS2021 records use a big-endian counter. Noise IK handshake messages
        // always use a fresh key per encrypted field, so their nonces are zero.
        let mut nonce = [0; 12];
        let [_, _, _, _, counter @ ..] = &mut nonce;
        *counter = self.counter.to_be_bytes();
        self.counter = self.counter.checked_add(1).ok_or(Error::CipherExhausted)?;
        Ok(nonce.into())
    }

    fn open<'a>(&mut self, frame: &'a mut [u8]) -> Result<&'a mut [u8], Error> {
        let frame_len = frame.len();
        let [kind, high, low, payload @ ..] = frame else {
            return Err(Error::InvalidLength);
        };
        if record_len([*kind, *high, *low])? != frame_len {
            return Err(Error::InvalidLength);
        }
        let (body, tag) = payload.split_at_mut(
            payload
                .len()
                .checked_sub(TAG_LEN)
                .ok_or(Error::InvalidLength)?,
        );
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().map_err(|_| Error::InvalidLength)?;
        let nonce = self.next_nonce()?;
        self.aead
            .decrypt_in_place_detached(&nonce, &[], body, Tag::from_slice(tag))
            .map_err(|_| Error::Authentication)?;
        Ok(body)
    }
}

enum X25519 {}

impl DH for X25519 {
    type Key = Secret;
    type Pubkey = [u8; 32];
    type Output = Secret;

    fn name() -> &'static str {
        "25519"
    }

    fn genkey() -> Self::Key {
        // Noise only calls this if no ephemeral key was supplied. Any attempt
        // to use this sentinel in DH fails before a handshake can complete.
        Secret::new()
    }

    fn pubkey(key: &Self::Key) -> Self::Pubkey {
        PublicKey::from(&StaticSecret::from(**key)).to_bytes()
    }

    fn dh(key: &Self::Key, peer: &Self::Pubkey) -> Result<Self::Output, ()> {
        let shared = StaticSecret::from(**key).diffie_hellman(&PublicKey::from(*peer));
        if bool::from(key.ct_eq(&[0; 32])) || !shared.was_contributory() {
            return Err(());
        }
        Ok(Secret::from_slice(shared.as_bytes()))
    }
}

#[derive(Default)]
struct Blake2s(Blake2s256);

impl Hash for Blake2s {
    type Block = Sensitive<[u8; 64]>;
    type Output = Secret;

    fn name() -> &'static str {
        "BLAKE2s"
    }

    fn input(&mut self, input: &[u8]) {
        self.0.update(input);
    }

    fn result(&mut self) -> Self::Output {
        Secret::from_slice(&self.0.finalize_reset())
    }
}
