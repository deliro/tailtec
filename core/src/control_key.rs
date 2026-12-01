use serde::Deserialize;

use crate::bounded_json::validate_tokens;

pub const MAX_KEY_RESPONSE_BYTES: usize = 2048;

#[derive(Debug, Eq, PartialEq)]
pub struct ControlKeys {
    pub public: [u8; 32],
    pub legacy: Option<[u8; 32]>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum KeyError {
    Json,
    Public,
    Legacy,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyResponse<'a> {
    public_key: &'a str,
    legacy_public_key: Option<&'a str>,
}

/// Decode a Tailscale control-plane key response from an authenticated transport.
///
/// # Errors
///
/// Returns an error for malformed JSON or invalid key material.
pub fn parse_keys(bytes: &[u8]) -> Result<ControlKeys, KeyError> {
    if bytes.len() > MAX_KEY_RESPONSE_BYTES || core::str::from_utf8(bytes).is_err() {
        return Err(KeyError::Json);
    }
    validate_tokens(bytes).map_err(|_| KeyError::Json)?;
    let (response, used) =
        serde_json_core::from_slice::<KeyResponse<'_>>(bytes).map_err(|_| KeyError::Json)?;
    if !bytes.get(used..).is_some_and(|rest| {
        rest.iter()
            .all(|&byte| matches!(byte, b' ' | b'\n' | b'\r' | b'\t'))
    }) {
        return Err(KeyError::Json);
    }
    let public = parse_machine_key(response.public_key).ok_or(KeyError::Public)?;
    if public == [0; 32] {
        return Err(KeyError::Public);
    }
    let legacy = match response.legacy_public_key {
        Some(text) => Some(parse_machine_key(text).ok_or(KeyError::Legacy)?),
        None => None,
    };
    Ok(ControlKeys { public, legacy })
}

fn parse_machine_key(text: &str) -> Option<[u8; 32]> {
    let hex = text.strip_prefix("mkey:")?.as_bytes();
    if hex.len() != 64 {
        return None;
    }
    let mut key = [0; 32];
    for (byte, &[high, low]) in key.iter_mut().zip(hex.as_chunks::<2>().0) {
        *byte = (hex_value(high)? << 4) | hex_value(low)?;
    }
    Some(key)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte
            .checked_sub(b'a')
            .and_then(|value| value.checked_add(10)),
        b'A'..=b'F' => byte
            .checked_sub(b'A')
            .and_then(|value| value.checked_add(10)),
        _ => None,
    }
}
