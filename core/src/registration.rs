//! Interactive node registration JSON for the Tailscale TS2021 control connection.
//!
//! [Wire format](https://github.com/tailscale/tailscale/blob/v1.106.1/tailcfg/tailcfg.go).

use core::fmt::Write;

use heapless::String;
use serde::{Deserialize, Serialize};
use serde_json_core::str::{EscapedStr, EscapedStringFragment};

use crate::bounded_json::{JsonError, validate_tokens};

pub const REGISTER_PATH: &str = "/machine/register";
pub const LOAD_BALANCER_HEADER: &str = "ts-lb";
pub const MAX_REQUEST_BYTES: usize = 2048;
/// Limit the HTTP response stream to this many body bytes before decoding.
pub const MAX_RESPONSE_BYTES: usize = 4096;
pub const MAX_AUTH_URL_BYTES: usize = 1024;
const MAX_HOSTNAME_BYTES: usize = 63;
const NO_EXPIRY: &str = "0001-01-01T00:00:00Z";
const ZERO_KEY: [u8; 32] = [0; 32];

/// Machine authentication uses the underlying TS2021 connection. The JSON
/// body identifies the candidate node key and carries the browser follow-up.
pub struct RegisterRequest<'a> {
    pub version: u16,
    pub node_key: &'a [u8; 32],
    pub old_node_key: Option<&'a [u8; 32]>,
    pub network_lock_key: Option<&'a [u8; 32]>,
    pub backend_log_id: &'a [u8; 32],
    pub hostname: &'a str,
    /// Use the exact `AuthURL` returned for this candidate on a follow-up call.
    pub followup: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    InvalidIdentity,
    InvalidHostname,
    InvalidAuthUrl,
    Buffer,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct RequestJson<'a> {
    version: u16,
    node_key: &'a str,
    old_node_key: &'a str,
    #[serde(rename = "NLKey", skip_serializing_if = "Option::is_none")]
    network_lock_key: Option<&'a str>,
    expiry: &'static str,
    followup: &'a str,
    hostinfo: HostinfoJson<'a>,
    node_key_signature: (),
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct HostinfoJson<'a> {
    #[serde(rename = "BackendLogID")]
    backend_log_id: &'a str,
    hostname: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    net_info: Option<NetInfoJson>,
}

#[derive(Serialize)]
struct NetInfoJson {
    #[serde(rename = "PreferredDERP")]
    preferred_derp: u64,
}

impl<'a> HostinfoJson<'a> {
    pub(crate) fn new(backend_log_id: &'a str, hostname: &'a str) -> Result<Self, RequestError> {
        if hostname.is_empty()
            || hostname.len() > MAX_HOSTNAME_BYTES
            || hostname.chars().any(char::is_control)
        {
            return Err(RequestError::InvalidHostname);
        }
        Ok(Self {
            backend_log_id,
            hostname,
            net_info: None,
        })
    }

    pub(crate) const fn with_preferred_derp(mut self, preferred_derp: Option<u64>) -> Self {
        if let Some(preferred_derp) = preferred_derp {
            self.net_info = Some(NetInfoJson { preferred_derp });
        }
        self
    }
}

impl RegisterRequest<'_> {
    /// Encode a registration request for an HTTP/2 POST over TS2021.
    ///
    /// # Errors
    /// Returns an error for invalid fields or insufficient output space.
    pub fn encode<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], RequestError> {
        if self.version == 0
            || *self.node_key == ZERO_KEY
            || self.network_lock_key == Some(&ZERO_KEY)
        {
            return Err(RequestError::InvalidIdentity);
        }
        let backend_log_id = prefixed_hex::<64>("", self.backend_log_id)?;
        let hostinfo = HostinfoJson::new(&backend_log_id, self.hostname)?;
        if self.followup.is_some_and(|url| !valid_auth_url(url)) {
            return Err(RequestError::InvalidAuthUrl);
        }

        let node_key = node_key_text(self.node_key)?;
        let old_node_key = node_key_text(self.old_node_key.unwrap_or(&ZERO_KEY))?;
        let network_lock_key = self
            .network_lock_key
            .map(|key| prefixed_hex::<70>("nlpub:", key))
            .transpose()?;
        let request = RequestJson {
            version: self.version,
            node_key: &node_key,
            old_node_key: &old_node_key,
            network_lock_key: network_lock_key.as_deref(),
            expiry: NO_EXPIRY,
            followup: self.followup.unwrap_or_default(),
            hostinfo,
            node_key_signature: (),
        };
        let bytes =
            serde_json_core::to_slice(&request, output).map_err(|_| RequestError::Buffer)?;
        output.get(..bytes).ok_or(RequestError::Buffer)
    }
}

/// Wire representation of a public node key for `NodeKey` and `ts-lb`.
///
/// # Errors
/// Returns a buffer error if the encoded key does not fit.
pub fn node_key_text(key: &[u8; 32]) -> Result<String<72>, RequestError> {
    prefixed_hex("nodekey:", key)
}

pub(crate) fn prefixed_hex<const N: usize>(
    prefix: &str,
    bytes: &[u8; 32],
) -> Result<String<N>, RequestError> {
    let mut text = String::new();
    text.push_str(prefix).map_err(|_| RequestError::Buffer)?;
    for byte in bytes {
        write!(text, "{byte:02x}").map_err(|_| RequestError::Buffer)?;
    }
    Ok(text)
}

/// Outcome of a registration response. The authorization URL is a credential
/// for this registration attempt. Only expose it during user-initiated setup.
pub enum RegisterResponse<'a> {
    OpenAuthUrl(&'a str),
    Authorized,
    AwaitingMachineApproval,
    NodeKeyExpired,
    TailnetLockSignatureRequired,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseError {
    TooLarge,
    TooDeep,
    InvalidJson,
    InvalidAuthUrl,
    MissingResult,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ResponseJson<'a> {
    #[serde(rename = "AuthURL", borrow)]
    auth_url: Option<EscapedStr<'a>>,
    machine_authorized: Option<bool>,
    #[serde(default)]
    node_key_expired: bool,
    #[serde(borrow)]
    node_key_signature: Option<EscapedStr<'a>>,
    #[serde(borrow)]
    error: Option<EscapedStr<'a>>,
}

impl<'a> RegisterResponse<'a> {
    /// Decode the complete JSON body after a successful (200) response.
    ///
    /// The caller owns the unescape buffer for both temporary decoding and the
    /// returned URL. Escaped strings in ignored fields must also fit that buffer.
    ///
    /// # Errors
    /// Returns an error for oversized, deeply nested or malformed JSON, invalid
    /// authorization URLs, or a missing result.
    pub fn decode(
        body: &[u8],
        unescape: &'a mut [u8; MAX_AUTH_URL_BYTES],
    ) -> Result<Self, ResponseError> {
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(ResponseError::TooLarge);
        }
        validate_tokens(body).map_err(|error| match error {
            JsonError::InvalidJson => ResponseError::InvalidJson,
            JsonError::TooDeep => ResponseError::TooDeep,
        })?;
        let (response, _): (ResponseJson<'_>, _) =
            serde_json_core::from_slice_escaped(body, unescape)
                .map_err(|_| ResponseError::InvalidJson)?;
        if is_nonempty(response.error) {
            return Ok(Self::Rejected);
        }
        if is_nonempty(response.node_key_signature) {
            return Ok(Self::TailnetLockSignatureRequired);
        }
        if response.node_key_expired {
            return Ok(Self::NodeKeyExpired);
        }
        if let Some(url) = response.auth_url.filter(|url| !url.0.is_empty()) {
            return decode_auth_url(url, unescape).map(Self::OpenAuthUrl);
        }
        match response.machine_authorized {
            Some(true) => Ok(Self::Authorized),
            Some(false) => Ok(Self::AwaitingMachineApproval),
            None => Err(ResponseError::MissingResult),
        }
    }
}

fn is_nonempty(value: Option<EscapedStr<'_>>) -> bool {
    value.is_some_and(|value| !value.0.is_empty())
}

fn decode_auth_url<'a>(
    url: EscapedStr<'_>,
    scratch: &'a mut [u8],
) -> Result<&'a str, ResponseError> {
    let mut remaining = &mut *scratch;
    let mut len = 0usize;
    for fragment in url.fragments() {
        let mut utf8 = [0; 4];
        let text = match fragment.map_err(|_| ResponseError::InvalidJson)? {
            EscapedStringFragment::NotEscaped(text) => text,
            EscapedStringFragment::Escaped(ch) => ch.encode_utf8(&mut utf8),
        };
        let (target, rest) = remaining
            .split_at_mut_checked(text.len())
            .ok_or(ResponseError::InvalidAuthUrl)?;
        target.copy_from_slice(text.as_bytes());
        remaining = rest;
        len = len.saturating_add(text.len());
    }
    let value = scratch
        .get(..len)
        .and_then(|bytes| core::str::from_utf8(bytes).ok())
        .ok_or(ResponseError::InvalidAuthUrl)?;
    if !valid_auth_url(value) {
        return Err(ResponseError::InvalidAuthUrl);
    }
    Ok(value)
}

fn valid_auth_url(url: &str) -> bool {
    if url.len() > MAX_AUTH_URL_BYTES
        || url
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() || matches!(byte, b'\\' | b'"' | b'<' | b'>'))
    {
        return false;
    }
    url.strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| !authority.is_empty() && !authority.contains('@'))
}
