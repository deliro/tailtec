use ed25519_compact::{KeyPair, Seed};
use sha2::{Digest, Sha512};
use tailtec_core::roughtime::{NONCE_BYTES, Profile};

pub enum Version {
    Rfc10049,
    Draft19,
    Draft11,
}

impl Version {
    const fn number(&self) -> u32 {
        match self {
            Self::Rfc10049 => 1,
            Self::Draft19 => 0x8000_000c,
            Self::Draft11 => 0x8000_000b,
        }
    }

    pub const fn profile(&self) -> Profile {
        match self {
            Self::Rfc10049 | Self::Draft19 => Profile::Modern,
            Self::Draft11 => Profile::Draft11,
        }
    }

    const fn signature_contexts(&self) -> (&'static [u8], &'static [u8]) {
        match self {
            Self::Rfc10049 => (
                b"Roughtime v1 delegation signature\0",
                b"Roughtime v1 response signature\0",
            ),
            Self::Draft19 => (
                b"RoughTime v1 delegation signature\0",
                b"RoughTime v1 response signature\0",
            ),
            Self::Draft11 => (
                b"RoughTime v1 delegation signature--\0",
                b"RoughTime v1 response signature\0",
            ),
        }
    }
}

pub struct Reply {
    pub key: [u8; 32],
    pub nonce: [u8; NONCE_BYTES],
    pub packet: Vec<u8>,
    pub midpoint: u64,
    pub radius: u32,
}

/// Build a signed response from fixed test seeds and independent wire encoding.
pub fn signed_reply(version: &Version) -> Option<Reply> {
    let root_key = KeyPair::from_seed(Seed::new([0x11; 32]));
    let delegate = KeyPair::from_seed(Seed::new([0x22; 32]));
    let nonce = [0x33; NONCE_BYTES];
    let midpoint = 1_700_000_000_u64;
    let radius = 3_u32;
    let ver = version.number().to_le_bytes();
    let (delegation_context, response_context) = version.signature_contexts();

    let delegation = message([
        (*b"MINT", &1_699_999_900_u64.to_le_bytes()),
        (*b"MAXT", &1_700_000_100_u64.to_le_bytes()),
        (*b"PUBK", &*delegate.pk),
    ])?;
    let delegation_sig = root_key
        .sk
        .sign([delegation_context, &delegation].concat(), None);
    let certificate = message([(*b"DELE", &delegation), (*b"SIG\0", &*delegation_sig)])?;

    let leaf = match version.profile() {
        Profile::Modern => {
            let server_id = Sha512::new()
                .chain_update([0xff])
                .chain_update(*root_key.pk)
                .finalize();
            let request = message([
                (*b"VER\0", &[1, 0, 0, 0, 12, 0, 0, 128]),
                (*b"SRV\0", server_id.first_chunk::<32>()?),
                (*b"NONC", &nonce),
                (*b"TYPE", &[0; 4]),
                (*b"ZZZZ", &[0; 896]),
            ])?;
            frame(&request)?
        }
        Profile::Draft11 => nonce.to_vec(),
    };
    let digest = Sha512::new()
        .chain_update([0])
        .chain_update(&leaf)
        .finalize();
    let root = digest.first_chunk::<32>()?;
    let time = midpoint.to_le_bytes();
    let uncertainty = radius.to_le_bytes();
    let signed = match version.profile() {
        Profile::Modern => message([
            (*b"VER\0", &ver),
            (*b"RADI", &uncertainty),
            (*b"MIDP", &time),
            (*b"VERS", &ver),
            (*b"ROOT", root),
        ])?,
        Profile::Draft11 => message([
            (*b"RADI", &uncertainty),
            (*b"MIDP", &time),
            (*b"ROOT", root),
        ])?,
    };
    let sig = delegate.sk.sign([response_context, &signed].concat(), None);
    let reply = match version.profile() {
        Profile::Modern => message([
            (*b"SIG\0", &*sig),
            (*b"NONC", &nonce),
            (*b"TYPE", &[1, 0, 0, 0]),
            (*b"PATH", &[]),
            (*b"SREP", &signed),
            (*b"CERT", &certificate),
            (*b"INDX", &[0; 4]),
        ])?,
        Profile::Draft11 => message([
            (*b"SIG\0", &*sig),
            (*b"VER\0", &ver),
            (*b"PATH", &[]),
            (*b"SREP", &signed),
            (*b"CERT", &certificate),
            (*b"INDX", &[0; 4]),
        ])?,
    };
    Some(Reply {
        key: *root_key.pk,
        nonce,
        packet: frame(&reply)?,
        midpoint,
        radius,
    })
}

fn message<const N: usize>(mut fields: [([u8; 4], &[u8]); N]) -> Option<Vec<u8>> {
    fields.sort_unstable_by_key(|(tag, _)| u32::from_le_bytes(*tag));
    let mut output = u32::try_from(N).ok()?.to_le_bytes().to_vec();
    let mut offset = 0_u32;
    for (_, value) in fields.iter().take(N.saturating_sub(1)) {
        offset = offset.checked_add(u32::try_from(value.len()).ok()?)?;
        output.extend_from_slice(&offset.to_le_bytes());
    }
    for (tag, _) in fields {
        output.extend_from_slice(&tag);
    }
    for (_, value) in fields {
        output.extend_from_slice(value);
    }
    Some(output)
}

fn frame(body: &[u8]) -> Option<Vec<u8>> {
    let length = u32::try_from(body.len()).ok()?.to_le_bytes();
    Some([b"ROUGHTIM".as_slice(), &length, body].concat())
}
