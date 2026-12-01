//! Request encoding and length framing for Tailscale's streamed `MapResponse` JSON.
//!
//! Follows Tailscale v1.106.1's tailcfg.MapRequest and controlclient.readMapMessage.

use core::{fmt::Write as _, net::SocketAddrV4};

use embedded_io_async::{Read, Write};
use heapless::{String, Vec};
use serde::Serialize;

use crate::{
    http2::{Error, MapStream},
    registration::{HostinfoJson, RequestError, node_key_text, prefixed_hex},
};

pub const MAX_REQUEST_BYTES: usize = 512;
pub const MAX_MESSAGE_BYTES: usize = 2 * 1024 * 1024;

pub struct MapRequest<'a> {
    pub version: u16,
    pub node_key: &'a [u8; 32],
    pub backend_log_id: &'a [u8; 32],
    pub hostname: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct RequestJson<'a> {
    version: u16,
    node_key: &'a str,
    disco_key: &'a str,
    hostinfo: HostinfoJson<'a>,
    keep_alive: bool,
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    omit_peers: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoints: Option<&'a [&'a str]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint_types: Option<&'a [u8]>,
}

/// Current receive routes on the local node. Supply both routes when they
/// are active together. Neither route means the node has stopped serving.
#[derive(Clone, Copy, Default)]
pub struct LocalNetworkInfo {
    pub endpoint: Option<SocketAddrV4>,
    pub stun_endpoint: Option<SocketAddrV4>,
    pub preferred_derp: Option<u64>,
    pub disco_key: Option<[u8; 32]>,
}

impl MapRequest<'_> {
    /// Encode an uncompressed, streamed map request.
    ///
    /// # Errors
    /// Returns an error for invalid fields or insufficient output space.
    pub fn encode<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], RequestError> {
        self.encode_mode(output, None)
    }

    /// Encode an endpoint update without starting another map stream.
    ///
    /// # Errors
    /// Returns an error for invalid fields or insufficient output space.
    pub fn encode_update<'a>(
        &self,
        output: &'a mut [u8],
        local: LocalNetworkInfo,
    ) -> Result<&'a [u8], RequestError> {
        self.encode_mode(output, Some(local))
    }

    fn encode_mode<'a>(
        &self,
        output: &'a mut [u8],
        local: Option<LocalNetworkInfo>,
    ) -> Result<&'a [u8], RequestError> {
        if self.version < 68 || *self.node_key == [0; 32] {
            return Err(RequestError::InvalidIdentity);
        }
        let node_key = node_key_text(self.node_key)?;
        let disco_key = local.and_then(|local| local.disco_key).unwrap_or([0; 32]);
        let backend_log_id = prefixed_hex::<64>("", self.backend_log_id)?;
        let endpoint = local.and_then(|local| local.endpoint);
        let stun_endpoint = local
            .and_then(|local| local.stun_endpoint)
            .filter(|&stun| Some(stun) != endpoint);
        let mut text = [String::<21>::new(), String::<21>::new()];
        let mut endpoints = Vec::<_, 2>::new();
        let mut endpoint_types = Vec::<_, 2>::new();
        // tailcfg.EndpointLocal = 1 and EndpointSTUN = 2.
        for ((address, kind), text) in [(endpoint, 1), (stun_endpoint, 2)]
            .into_iter()
            .zip(&mut text)
        {
            if let Some(address) = address {
                let ip = address.ip();
                if address.port() == 0
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                {
                    return Err(RequestError::InvalidIdentity);
                }
                write!(text, "{address}").map_err(|_| RequestError::Buffer)?;
                endpoints
                    .push(text.as_str())
                    .map_err(|_| RequestError::Buffer)?;
                endpoint_types
                    .push(kind)
                    .map_err(|_| RequestError::Buffer)?;
            }
        }
        let preferred_derp = local.and_then(|local| local.preferred_derp);
        if preferred_derp == Some(0)
            || ((!endpoints.is_empty() || preferred_derp.is_some()) && disco_key == [0; 32])
        {
            return Err(RequestError::InvalidIdentity);
        }
        let disco_key = prefixed_hex::<73>("discokey:", &disco_key)?;
        let request = RequestJson {
            version: self.version,
            node_key: &node_key,
            disco_key: &disco_key,
            hostinfo: HostinfoJson::new(&backend_log_id, self.hostname)?
                .with_preferred_derp(preferred_derp),
            keep_alive: true,
            stream: local.is_none(),
            omit_peers: local.map(|_| true),
            endpoints: local.map(|_| endpoints.as_slice()),
            endpoint_types: local.map(|_| endpoint_types.as_slice()),
        };
        let count =
            serde_json_core::to_slice(&request, output).map_err(|_| RequestError::Buffer)?;
        output.get(..count).ok_or(RequestError::Buffer)
    }
}

/// A single size-prefixed message being streamed out of the HTTP body.
pub struct Message {
    len: usize,
    remaining: usize,
}

impl Message {
    /// Read the 4-byte little-endian length of the next message.
    ///
    /// # Errors
    /// Returns an HTTP/2 transport error, an unexpected EOF for a partial
    /// header, or a limit error for invalid message sizes.
    pub async fn next<T: Read + Write>(
        stream: &mut MapStream<'_, T>,
    ) -> Result<Option<Self>, Error<T::Error>> {
        let mut header = [0; 4];
        let mut remaining = header.as_mut_slice();
        while !remaining.is_empty() {
            let count = stream.read(remaining).await?;
            if count == 0 {
                return if remaining.len() == 4 {
                    Ok(None)
                } else {
                    Err(Error::UnexpectedEof)
                };
            }
            remaining = remaining.get_mut(count..).ok_or(Error::Protocol)?;
        }
        let len = usize::try_from(u32::from_le_bytes(header)).map_err(|_| Error::Limit)?;
        if !(1..=MAX_MESSAGE_BYTES).contains(&len) {
            return Err(Error::Limit);
        }
        Ok(Some(Self {
            len,
            remaining: len,
        }))
    }

    /// Read a chunk of the message. A zero result marks the message boundary
    /// when the supplied buffer is nonempty.
    ///
    /// # Errors
    /// Returns an HTTP/2 transport error or an unexpected EOF for a partial
    /// message.
    pub async fn read<T: Read + Write>(
        &mut self,
        stream: &mut MapStream<'_, T>,
        output: &mut [u8],
    ) -> Result<usize, Error<T::Error>> {
        let count = output.len().min(self.remaining);
        if count == 0 {
            return Ok(0);
        }
        let count = stream
            .read(output.get_mut(..count).ok_or(Error::Limit)?)
            .await?;
        if count == 0 {
            return Err(Error::UnexpectedEof);
        }
        self.remaining = self.remaining.checked_sub(count).ok_or(Error::Protocol)?;
        Ok(count)
    }

    #[must_use]
    pub const fn size(&self) -> usize {
        self.len
    }
}
