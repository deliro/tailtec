//! Bounded, one-request administration protocol for protected transports.

mod profile_gate;
pub use profile_gate::{ProfileGate, ProfileOutcome, ProfileReceipt, ProfileState};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const PORT: u16 = 1081;
pub const FRAME_START: u8 = b'@';
const TOKEN_BYTES: usize = 32;
const TOKEN_DIGITS: usize = 2 * TOKEN_BYTES;
const MAX_SSID: usize = 32;
const MAX_PASSWORD: usize = 64;
const MAX_LINE: usize = TOKEN_DIGITS + b" wifi-set  \r".len() + 2 * (MAX_SSID + MAX_PASSWORD);

pub struct TokenVerifier([u8; TOKEN_BYTES]);

impl TokenVerifier {
    /// Parse the SHA-256 digest of the 32-byte owner token.
    #[must_use]
    pub fn from_hex(digest: &[u8]) -> Option<Self> {
        let mut bytes = [0; TOKEN_BYTES];
        decode_hex(digest, &mut bytes)?;
        Some(Self(bytes))
    }

    fn accepts(&self, encoded: &[u8]) -> bool {
        let mut token = Zeroizing::new([0; TOKEN_BYTES]);
        decode_hex(encoded, &mut token).is_some()
            && bool::from(Sha256::digest(token.as_slice()).as_slice().ct_eq(&self.0))
    }
}

fn decode_hex(encoded: &[u8], decoded: &mut [u8; TOKEN_BYTES]) -> Option<()> {
    if encoded.len() != TOKEN_DIGITS {
        return None;
    }
    decode(encoded, decoded)
}

fn decode(encoded: &[u8], output: &mut [u8]) -> Option<()> {
    let (pairs, rest) = encoded.as_chunks::<2>();
    if !rest.is_empty() || pairs.len() != output.len() {
        return None;
    }
    for (out, &[high, low]) in output.iter_mut().zip(pairs) {
        *out = (nibble(high)? << 4) | nibble(low)?;
    }
    Some(())
}

const fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(byte.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

pub enum Command {
    Status,
    Memory,
    Reboot,
    WifiSet(WifiInput),
}

pub struct WifiInput {
    ssid: HexField<MAX_SSID>,
    password: HexField<MAX_PASSWORD>,
}

impl WifiInput {
    #[must_use]
    pub fn fields(&self) -> Option<(&str, &str)> {
        Some((self.ssid.utf8()?, self.password.utf8()?))
    }

    fn parse(arguments: &[u8]) -> Option<Self> {
        let split = arguments.iter().position(|byte| *byte == b' ')?;
        let (ssid, password) = arguments.split_at_checked(split)?;
        Some(Self {
            ssid: HexField::decode(ssid)?,
            password: HexField::decode(password.strip_prefix(b" ")?)?,
        })
    }
}

struct HexField<const N: usize> {
    data: Zeroizing<[u8; N]>,
    len: usize,
}

impl<const N: usize> HexField<N> {
    fn decode(encoded: &[u8]) -> Option<Self> {
        let len = encoded.len() / 2;
        if len == 0 {
            return None;
        }
        let mut data = Zeroizing::new([0; N]);
        decode(encoded, data.get_mut(..len)?)?;
        Some(Self { data, len })
    }

    fn utf8(&self) -> Option<&str> {
        core::str::from_utf8(self.data.get(..self.len)?).ok()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    Denied,
    Command,
    TooLong,
}

/// The caller consumes one initial `@` and enforces a deadline for the rest.
/// After overflow, the caller discards the frame through the next newline.
pub struct Frame {
    bytes: Zeroizing<[u8; MAX_LINE]>,
    len: usize,
}

impl Frame {
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: Zeroizing::new([0; MAX_LINE]),
            len: 0,
        }
    }

    #[must_use]
    pub fn push(
        &mut self,
        byte: u8,
        verifier: &TokenVerifier,
    ) -> Option<Result<Command, Rejection>> {
        if byte == b'\n' {
            return Some(self.command(verifier));
        }
        let Some(next) = self.bytes.get_mut(self.len) else {
            return Some(Err(Rejection::TooLong));
        };
        *next = byte;
        self.len = self.len.saturating_add(1);
        None
    }

    fn command(&self, verifier: &TokenVerifier) -> Result<Command, Rejection> {
        let line = self.bytes.get(..self.len).ok_or(Rejection::Denied)?;
        let (token, command) = line
            .split_first_chunk::<TOKEN_DIGITS>()
            .ok_or(Rejection::Denied)?;
        if !verifier.accepts(token) {
            return Err(Rejection::Denied);
        }
        match command.strip_suffix(b"\r").unwrap_or(command) {
            b" status" => Ok(Command::Status),
            b" memory" => Ok(Command::Memory),
            b" reboot" => Ok(Command::Reboot),
            command => command
                .strip_prefix(b" wifi-set ")
                .and_then(WifiInput::parse)
                .map(Command::WifiSet)
                .ok_or(Rejection::Command),
        }
    }
}

impl Default for Frame {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::disallowed_macros)]
mod tests {
    use super::*;

    const TOKEN: &[u8] = b"4747474747474747474747474747474747474747474747474747474747474747";
    const OTHER_TOKEN: &[u8] = b"5747474747474747474747474747474747474747474747474747474747474747";
    const DIGEST: &[u8] = b"ebec2554dbc09345eccdeea2246d08bc4f9a1d396b77e7e40512b71602738145";

    fn parse(token: &[u8], command: &[u8]) -> Option<Result<Command, Rejection>> {
        let verifier = TokenVerifier::from_hex(DIGEST).expect("fixed verifier");
        let mut frame = Frame::new();
        token
            .iter()
            .chain(command)
            .find_map(|&byte| frame.push(byte, &verifier))
    }

    #[test]
    fn complete_frame_requires_the_owner_token() {
        assert!(matches!(
            parse(TOKEN, b" memory\n"),
            Some(Ok(Command::Memory))
        ));
        assert!(matches!(
            parse(TOKEN, b" status\n"),
            Some(Ok(Command::Status))
        ));
        assert!(matches!(
            parse(TOKEN, b" reboot\r\n"),
            Some(Ok(Command::Reboot))
        ));
        assert!(parse(TOKEN, b" reboot").is_none());
        assert!(matches!(
            parse(OTHER_TOKEN, b" reboot\n"),
            Some(Err(Rejection::Denied))
        ));
        assert!(matches!(
            parse(b"", b"reboot\n"),
            Some(Err(Rejection::Denied))
        ));
        assert!(TokenVerifier::from_hex(TOKEN.get(..62).expect("fixed token")).is_none());
        assert!(TokenVerifier::from_hex(&[b'z'; 64]).is_none());
    }

    #[test]
    fn command_parser_rejects_suffixes_and_bounded_input_overflow() {
        assert!(matches!(
            parse(TOKEN, b" reboot \n"),
            Some(Err(Rejection::Command))
        ));
        assert!(matches!(
            parse(TOKEN, &[b'a'; MAX_LINE]),
            Some(Err(Rejection::TooLong))
        ));
        assert!(matches!(
            parse(TOKEN, b" help\n"),
            Some(Err(Rejection::Command))
        ));
    }

    #[test]
    fn wifi_fields_preserve_spaces_and_are_bounded() {
        let result = parse(TOKEN, b" wifi-set 412042 7061737361737320\n");
        assert!(
            matches!(result, Some(Ok(Command::WifiSet(fields))) if fields.fields() == Some(("A B", "passass ")))
        );
        assert!(matches!(
            parse(OTHER_TOKEN, b" wifi-set 41 7061737361737320\n"),
            Some(Err(Rejection::Denied))
        ));
        assert!(matches!(
            parse(TOKEN, b" wifi-set 41 zz\n"),
            Some(Err(Rejection::Command))
        ));
        assert!(matches!(
            parse(TOKEN, b" wifi-set 4 7061737361737320\n"),
            Some(Err(Rejection::Command))
        ));
    }
}
