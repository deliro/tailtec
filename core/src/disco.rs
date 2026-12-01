//! Authenticated Tailscale discovery pings and pongs for a current map peer.

use core::net::{IpAddr, Ipv6Addr, SocketAddr};

use crypto_box::{PublicKey, SalsaBox, SecretKey, aead::AeadInPlace};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

const MAGIC: &[u8; 6] = b"TS\xf0\x9f\x92\xac";
const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const HEADER_BYTES: usize = MAGIC.len() + KEY_BYTES + NONCE_BYTES + TAG_BYTES;
const TYPE_PING: u8 = 1;
const TYPE_PONG: u8 = 2;
pub const TRANSACTION_BYTES: usize = 12;
pub const PING_BYTES: usize = HEADER_BYTES + 2 + TRANSACTION_BYTES + KEY_BYTES;
pub const PONG_BYTES: usize = HEADER_BYTES + 2 + TRANSACTION_BYTES + 18;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Authentication,
    Invalid,
    Length,
}

pub struct Discovery {
    private: StaticSecret,
    public: [u8; KEY_BYTES],
}

impl Discovery {
    /// Build a discovery identity from independently generated cryptographic randomness.
    ///
    /// # Errors
    /// Returns an error for an all-zero secret.
    pub fn new(random: [u8; KEY_BYTES]) -> Result<Self, Error> {
        if random == [0; KEY_BYTES] {
            return Err(Error::Invalid);
        }
        let private = StaticSecret::from(random);
        let public = X25519Public::from(&private).to_bytes();
        Ok(Self { private, public })
    }

    #[must_use]
    pub const fn public_key(&self) -> &[u8; KEY_BYTES] {
        &self.public
    }

    /// Bind a discovery channel to a peer's verified control-map discovery key.
    ///
    /// # Errors
    /// Returns an error for a public key that does not contribute to the shared secret.
    pub fn channel(&self, remote: [u8; KEY_BYTES]) -> Result<Channel, Error> {
        if remote == self.public
            || !self
                .private
                .diffie_hellman(&X25519Public::from(remote))
                .was_contributory()
        {
            return Err(Error::Authentication);
        }
        let shared = SalsaBox::new(
            &PublicKey::from(remote),
            &SecretKey::from(self.private.to_bytes()),
        );
        Ok(Channel {
            shared,
            local: self.public,
            remote,
        })
    }
}

/// One known discovery peer. Discovery authenticates routing probes, not data-plane packets.
pub struct Channel {
    shared: SalsaBox,
    local: [u8; KEY_BYTES],
    remote: [u8; KEY_BYTES],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Message {
    Ping {
        transaction: [u8; TRANSACTION_BYTES],
        node_key: Option<[u8; KEY_BYTES]>,
    },
    Pong {
        transaction: [u8; TRANSACTION_BYTES],
        observed: SocketAddr,
    },
    Ignored,
}

#[must_use]
pub fn is_discovery(packet: &[u8]) -> bool {
    packet.starts_with(MAGIC)
}

/// Read the claimed discovery public key before authenticating the datagram.
#[must_use]
pub fn sender_key(packet: &[u8]) -> Option<&[u8; KEY_BYTES]> {
    packet.strip_prefix(MAGIC)?.first_chunk()
}

impl Channel {
    #[must_use]
    pub const fn remote_key(&self) -> &[u8; KEY_BYTES] {
        &self.remote
    }

    /// Encrypt a discovery ping with a fresh random nonce and transaction ID.
    ///
    /// # Errors
    /// Returns an error if the fixed-size message cannot be sealed.
    pub fn ping(
        &self,
        nonce: [u8; NONCE_BYTES],
        transaction: [u8; TRANSACTION_BYTES],
        node_key: &[u8; KEY_BYTES],
    ) -> Result<[u8; PING_BYTES], Error> {
        let mut out = [0; PING_BYTES];
        let (_, data) = out
            .split_at_mut_checked(HEADER_BYTES)
            .ok_or(Error::Length)?;
        let ([kind, version], data) = data.split_first_chunk_mut::<2>().ok_or(Error::Length)?;
        *kind = TYPE_PING;
        *version = 0;
        let (txid, data) = data
            .split_first_chunk_mut::<TRANSACTION_BYTES>()
            .ok_or(Error::Length)?;
        *txid = transaction;
        data.copy_from_slice(node_key);
        self.seal(nonce, &mut out)?;
        Ok(out)
    }

    /// Encrypt a discovery pong with a fresh random nonce and the observed source address.
    ///
    /// # Errors
    /// Returns an error if the fixed-size message cannot be sealed.
    pub fn pong(
        &self,
        nonce: [u8; NONCE_BYTES],
        transaction: [u8; TRANSACTION_BYTES],
        observed: SocketAddr,
    ) -> Result<[u8; PONG_BYTES], Error> {
        let mut out = [0; PONG_BYTES];
        let (_, data) = out
            .split_at_mut_checked(HEADER_BYTES)
            .ok_or(Error::Length)?;
        let ([kind, version], data) = data.split_first_chunk_mut::<2>().ok_or(Error::Length)?;
        *kind = TYPE_PONG;
        *version = 0;
        let (txid, data) = data
            .split_first_chunk_mut::<TRANSACTION_BYTES>()
            .ok_or(Error::Length)?;
        *txid = transaction;
        let (ip, port) = data.split_first_chunk_mut::<16>().ok_or(Error::Length)?;
        *ip = match observed.ip() {
            IpAddr::V4(address) => address.to_ipv6_mapped(),
            IpAddr::V6(address) => address,
        }
        .octets();
        port.copy_from_slice(&observed.port().to_be_bytes());
        self.seal(nonce, &mut out)?;
        Ok(out)
    }

    fn seal(&self, nonce: [u8; NONCE_BYTES], out: &mut [u8]) -> Result<(), Error> {
        let (magic, out) = out.split_first_chunk_mut::<6>().ok_or(Error::Length)?;
        let (source, out) = out
            .split_first_chunk_mut::<KEY_BYTES>()
            .ok_or(Error::Length)?;
        let (wire_nonce, out) = out
            .split_first_chunk_mut::<NONCE_BYTES>()
            .ok_or(Error::Length)?;
        let (wire_tag, payload) = out
            .split_first_chunk_mut::<TAG_BYTES>()
            .ok_or(Error::Length)?;
        *magic = *MAGIC;
        *source = self.local;
        *wire_nonce = nonce;
        let tag = self
            .shared
            .encrypt_in_place_detached((&nonce).into(), b"", payload)
            .map_err(|_| Error::Authentication)?;
        wire_tag.copy_from_slice(&tag);
        Ok(())
    }

    /// Open a discovery message from the known map peer into bounded caller scratch.
    ///
    /// # Errors
    /// Returns an error if the frame, sender or tag is invalid, or scratch is too small.
    pub fn open(&self, packet: &[u8], scratch: &mut [u8]) -> Result<Message, Error> {
        let packet = packet.strip_prefix(MAGIC).ok_or(Error::Invalid)?;
        let (sender, packet) = packet
            .split_first_chunk::<KEY_BYTES>()
            .ok_or(Error::Length)?;
        if sender != &self.remote {
            return Err(Error::Authentication);
        }
        let (nonce, packet) = packet
            .split_first_chunk::<NONCE_BYTES>()
            .ok_or(Error::Length)?;
        let (tag, payload) = packet
            .split_first_chunk::<TAG_BYTES>()
            .ok_or(Error::Length)?;
        let plaintext = scratch.get_mut(..payload.len()).ok_or(Error::Length)?;
        plaintext.copy_from_slice(payload);
        self.shared
            .decrypt_in_place_detached(nonce.into(), b"", plaintext, tag.into())
            .map_err(|_| Error::Authentication)?;
        let ([kind, _version], body) = plaintext.split_first_chunk::<2>().ok_or(Error::Length)?;
        if !matches!(*kind, TYPE_PING | TYPE_PONG) {
            return Ok(Message::Ignored);
        }
        let (transaction, body) = body
            .split_first_chunk::<TRANSACTION_BYTES>()
            .ok_or(Error::Length)?;
        match *kind {
            TYPE_PING => {
                let node_key = body
                    .first_chunk::<KEY_BYTES>()
                    .filter(|key| **key != [0; KEY_BYTES])
                    .copied();
                Ok(Message::Ping {
                    transaction: *transaction,
                    node_key,
                })
            }
            TYPE_PONG => {
                let (ip, body) = body.split_first_chunk::<16>().ok_or(Error::Length)?;
                let port = u16::from_be_bytes(*body.first_chunk::<2>().ok_or(Error::Length)?);
                let ip = IpAddr::V6(Ipv6Addr::from(*ip)).to_canonical();
                Ok(Message::Pong {
                    transaction: *transaction,
                    observed: SocketAddr::new(ip, port),
                })
            }
            _ => Ok(Message::Ignored),
        }
    }
}
