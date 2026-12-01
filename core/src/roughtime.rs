//! Authenticated Roughtime samples for bootstrapping the wall clock.
//!
//! Uses RFC 10049 and draft-19, with a separate draft-11 profile for servers
//! which still hash just the nonce and put the selected version outside SREP.

use ed25519_compact::{PublicKey, Signature};
use sha2::{Digest, Sha512};

pub const PACKET_BYTES: usize = 1024;
pub const FRAME_BYTES: usize = 12;
pub const NONCE_BYTES: usize = 32;
const HASH_BYTES: usize = 32;
const RFC_10049: u32 = 1;
const DRAFT_19: u32 = 0x8000_000c;
const DRAFT_11: u32 = 0x8000_000b;
const MAGIC: &[u8; 8] = b"ROUGHTIM";
const BODY_BYTES: u32 = 1012;

#[derive(Clone, Copy)]
pub enum Profile {
    Modern,
    Draft11,
}

#[derive(Clone, Copy)]
pub struct Sample {
    pub midpoint: u64,
    pub radius: u32,
}

/// Write a request of the minimum size used by deployed UDP servers.
#[must_use]
pub fn request(
    profile: Profile,
    public_key: &[u8; 32],
    nonce: &[u8; NONCE_BYTES],
    packet: &mut [u8; PACKET_BYTES],
) -> Option<()> {
    packet.fill(0);
    let mut output = packet.as_mut_slice();
    output = write(output, MAGIC)?;
    output = write(output, &BODY_BYTES.to_le_bytes())?;
    match profile {
        Profile::Modern => {
            // Offsets from the start of the values, in little-endian tag order.
            output = write(
                output,
                &[
                    5, 0, 0, 0, 8, 0, 0, 0, 40, 0, 0, 0, 72, 0, 0, 0, 76, 0, 0, 0,
                ],
            )?;
            output = write(output, b"VER\0SRV\0NONCTYPEZZZZ")?;
            output = write(output, &RFC_10049.to_le_bytes())?;
            output = write(output, &DRAFT_19.to_le_bytes())?;
        }
        Profile::Draft11 => {
            output = write(output, &[4, 0, 0, 0, 4, 0, 0, 0, 36, 0, 0, 0, 68, 0, 0, 0])?;
            output = write(output, b"VER\0SRV\0NONCZZZZ")?;
            output = write(output, &DRAFT_11.to_le_bytes())?;
        }
    }
    output = write(output, &hash(0xff, public_key, &[])?)?;
    write(output, nonce)?;
    Some(())
}

fn write<'a>(output: &'a mut [u8], bytes: &[u8]) -> Option<&'a mut [u8]> {
    let (field, remaining) = output.split_at_mut_checked(bytes.len())?;
    field.copy_from_slice(bytes);
    Some(remaining)
}

/// Return the payload size from a fixed-size frame header read over TCP.
#[must_use]
pub fn frame_len(header: &[u8; FRAME_BYTES]) -> Option<usize> {
    let (magic, size) = header.split_first_chunk::<8>()?;
    let length = usize::try_from(read_u32(size)?).ok()?;
    (magic == MAGIC && length <= usize::try_from(BODY_BYTES).ok()?).then_some(length)
}

/// Authenticate both signatures and prove request freshness through the Merkle path.
#[must_use]
pub fn verify(
    profile: Profile,
    public_key: &[u8; 32],
    nonce: &[u8; NONCE_BYTES],
    request: &[u8; PACKET_BYTES],
    response: &[u8],
) -> Option<Sample> {
    let (header, body) = response.split_first_chunk::<FRAME_BYTES>()?;
    if frame_len(header)? != body.len() {
        return None;
    }
    let response = Message::parse(body)?;
    let signed_bytes = response.get(*b"SREP")?;
    let signed = Message::parse(signed_bytes)?;
    let leaf = match profile {
        Profile::Modern
            if response.get(*b"NONC")? == nonce && read_u32(response.get(*b"TYPE")?)? == 1 =>
        {
            let version = read_u32(signed.get(*b"VER\0")?)?;
            if !matches!(version, RFC_10049 | DRAFT_19)
                || !versions_contain(signed.get(*b"VERS")?, version)
            {
                return None;
            }
            (version, request.as_slice())
        }
        // Cloudflare's draft-11 endpoint omits the NONC echo. The signed
        // Merkle proof still has to demonstrate knowledge of the fresh nonce.
        Profile::Draft11
            if read_u32(response.get(*b"VER\0")?)? == DRAFT_11
                && response.get(*b"NONC").is_none_or(|echo| echo == nonce) =>
        {
            (DRAFT_11, nonce.as_slice())
        }
        _ => return None,
    };
    let (version, leaf) = leaf;
    let path = response.get(*b"PATH")?;
    let index = read_u32(response.get(*b"INDX")?)?;
    if merkle_root(leaf, path, index)? != signed.get(*b"ROOT")? {
        return None;
    }

    let midpoint = read_u64(signed.get(*b"MIDP")?)?;
    let radius = read_u32(signed.get(*b"RADI")?)?;
    if radius == 0 || midpoint <= u64::from(radius) {
        return None;
    }
    let certificate = Message::parse(response.get(*b"CERT")?)?;
    let delegation_bytes = certificate.get(*b"DELE")?;
    let delegation = Message::parse(delegation_bytes)?;
    let min = read_u64(delegation.get(*b"MINT")?)?;
    let max = read_u64(delegation.get(*b"MAXT")?)?;
    if !(min..=max).contains(&midpoint) {
        return None;
    }

    let (delegation_context, response_context) = if version == RFC_10049 {
        (
            b"Roughtime v1 delegation signature\0".as_slice(),
            b"Roughtime v1 response signature\0".as_slice(),
        )
    } else {
        let delegation_context = if version == DRAFT_11 {
            b"RoughTime v1 delegation signature--\0".as_slice()
        } else {
            b"RoughTime v1 delegation signature\0".as_slice()
        };
        (
            delegation_context,
            b"RoughTime v1 response signature\0".as_slice(),
        )
    };
    verify_signed(
        public_key,
        certificate.get(*b"SIG\0")?,
        delegation_context,
        delegation_bytes,
    )?;
    verify_signed(
        delegation.get(*b"PUBK")?,
        response.get(*b"SIG\0")?,
        response_context,
        signed_bytes,
    )?;
    Some(Sample { midpoint, radius })
}

fn verify_signed(key: &[u8], signature: &[u8], context: &[u8], payload: &[u8]) -> Option<()> {
    let key = PublicKey::from_slice(key).ok()?;
    let signature = Signature::from_slice(signature).ok()?;
    let mut verifier = key.verify_incremental(&signature).ok()?;
    verifier.absorb(context);
    verifier.absorb(payload);
    verifier.verify().ok()
}

fn versions_contain(bytes: &[u8], version: u32) -> bool {
    let (versions, remainder) = bytes.as_chunks::<4>();
    remainder.is_empty()
        && versions.len() <= 32
        && versions.windows(2).all(|pair| match pair {
            [previous, current] => u32::from_le_bytes(*previous) < u32::from_le_bytes(*current),
            _ => false,
        })
        && versions.contains(&version.to_le_bytes())
}

fn merkle_root(leaf: &[u8], path: &[u8], mut index: u32) -> Option<[u8; HASH_BYTES]> {
    let (siblings, remainder) = path.as_chunks::<HASH_BYTES>();
    if !remainder.is_empty() || siblings.len() > 32 {
        return None;
    }
    let mut root = hash(0, leaf, &[])?;
    for sibling in siblings {
        root = if index & 1 == 0 {
            hash(1, &root, sibling)?
        } else {
            hash(1, sibling, &root)?
        };
        index >>= 1;
    }
    (index == 0).then_some(root)
}

fn hash(prefix: u8, first: &[u8], second: &[u8]) -> Option<[u8; HASH_BYTES]> {
    let digest = Sha512::new()
        .chain_update([prefix])
        .chain_update(first)
        .chain_update(second)
        .finalize();
    Some(*digest.first_chunk::<HASH_BYTES>()?)
}

struct Message<'a> {
    offsets: &'a [[u8; 4]],
    tags: &'a [[u8; 4]],
    values: &'a [u8],
}

impl<'a> Message<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (count, rest) = bytes.split_first_chunk::<4>()?;
        let tag_bytes = usize::try_from(u32::from_le_bytes(*count))
            .ok()?
            .checked_mul(4)?;
        let (offsets, rest) = rest.split_at_checked(tag_bytes.checked_sub(4)?)?;
        let (tags, values) = rest.split_at_checked(tag_bytes)?;
        let (tags, _) = tags.as_chunks::<4>();
        let (offsets, _) = offsets.as_chunks::<4>();
        let mut previous = 0;
        for offset in offsets {
            let offset = usize::try_from(u32::from_le_bytes(*offset)).ok()?;
            if offset % 4 != 0 || offset < previous || offset > values.len() {
                return None;
            }
            previous = offset;
        }
        (values.len() % 4 == 0
            && tags.windows(2).all(|pair| match pair {
                [previous, current] => u32::from_le_bytes(*previous) < u32::from_le_bytes(*current),
                _ => false,
            }))
        .then_some(Self {
            offsets,
            tags,
            values,
        })
    }

    fn get(&self, tag: [u8; 4]) -> Option<&'a [u8]> {
        let field = self.tags.iter().position(|candidate| *candidate == tag)?;
        let start = field
            .checked_sub(1)
            .map_or(0, |previous| self.offset(previous, 0));
        let end = self.offset(field, self.values.len());
        self.values.get(start..end)
    }

    fn offset(&self, field: usize, default: usize) -> usize {
        self.offsets
            .get(field)
            .and_then(|offset| usize::try_from(u32::from_le_bytes(*offset)).ok())
            .unwrap_or(default)
    }
}

fn read_u32(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn read_u64(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

const MILLIS_PER_SEC: u64 = 1_000;
const MAX_RADIUS: u32 = 20;
// Latest UTC time expressible by a four-digit year in a TLS certificate.
const MAX_UNIX_TIME: u64 = 253_402_300_799;
pub const MAX_ROUND_TRIP_MILLIS: u64 = 2_000;

#[derive(Clone, Copy)]
struct Observation {
    sample: Sample,
    sent: u64,
    received: u64,
}

impl Observation {
    fn bounds(self, now: u64) -> Option<(u64, u64)> {
        let radius = u64::from(self.sample.radius);
        let lower = self
            .sample
            .midpoint
            .checked_sub(radius)?
            .checked_mul(MILLIS_PER_SEC)?;
        let upper = self
            .sample
            .midpoint
            .checked_add(radius)?
            .checked_mul(MILLIS_PER_SEC)?;
        // A server measures after send and before receipt. Allow the entire
        // round trip instead of assuming symmetric delays.
        let lower = lower.checked_add(now.checked_sub(self.received)?)?;
        let upper = upper.checked_add(now.checked_sub(self.sent)?)?;
        Some((lower, upper))
    }
}

/// Collect one verified observation per independent pinned operator.
#[derive(Default)]
pub struct TimeQuorum<const N: usize> {
    observations: heapless::Vec<([u8; 32], Observation), N>,
}

impl<const N: usize> TimeQuorum<N> {
    /// Timing arguments use a shared monotonic clock in milliseconds.
    pub fn observe(&mut self, key: [u8; 32], sample: Sample, sent: u64, received: u64) -> bool {
        if sample.radius == 0
            || sample.radius > MAX_RADIUS
            || sample.midpoint > MAX_UNIX_TIME
            || sample.midpoint <= u64::from(sample.radius)
            || received
                .checked_sub(sent)
                .is_none_or(|rtt| rtt > MAX_ROUND_TRIP_MILLIS)
            || self
                .observations
                .iter()
                .any(|(operator, _)| *operator == key)
        {
            return false;
        }
        self.observations
            .push((
                key,
                Observation {
                    sample,
                    sent,
                    received,
                },
            ))
            .is_ok()
    }

    /// Estimate Unix seconds from at least two overlapping intervals, after
    /// collecting `min_observations` sources. The common interval is preferred
    /// when all sources agree. An agreeing pair contains an honest operator
    /// when at most one trust anchor is faulty.
    #[must_use]
    pub fn estimate(&self, monotonic_millis: u64, min_observations: usize) -> Option<u64> {
        let intervals = self
            .observations
            .iter()
            .filter_map(|(_, sample)| sample.bounds(monotonic_millis));
        if intervals.clone().count() < min_observations.max(2) {
            return None;
        }
        if let Some((lower, upper)) = intervals.clone().reduce(intersect)
            && lower < upper
        {
            return Some(u64::midpoint(lower, upper) / MILLIS_PER_SEC);
        }
        for (index, first) in intervals.clone().enumerate() {
            for second in intervals.clone().skip(index.saturating_add(1)) {
                let (lower, upper) = intersect(first, second);
                if lower < upper {
                    return Some(u64::midpoint(lower, upper) / MILLIS_PER_SEC);
                }
            }
        }
        None
    }
}

fn intersect(left: (u64, u64), right: (u64, u64)) -> (u64, u64) {
    (left.0.max(right.0), left.1.min(right.1))
}
