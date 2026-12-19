use esp_hal::rng::Trng;
use esp_storage::FlashStorage;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::flash_layout::{
    IDENTITY_START as PARTITION_START, LayoutError, PROFILES_START as PARTITION_END, ReadError,
    retry_reads, validate,
};

// Each slot has a marker, two X25519 secrets, CRC-32, a commit word and erased padding.
// Provision only into a blank slot. An interrupted attempt keeps its slot so that
// identity storage never needs to erase any data.
const SLOT_BYTES: usize = 128;
const MAGIC: [u8; 4] = *b"TID1";
const COMMIT: [u8; 4] = *b"DONE";
const KEY_BYTES: usize = 32;
const CRC_OFFSET: usize = MAGIC.len() + 2 * KEY_BYTES;
const COMMIT_OFFSET: usize = CRC_OFFSET + 4;
const RECORD_BYTES: usize = COMMIT_OFFSET + COMMIT.len();
const CHECKSUM: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC);

#[repr(C, align(4))]
struct Aligned<T>(T);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Partition,
    Contents,
    Read,
    Flash,
    Entropy,
    Full,
    Verification,
}

pub struct DeviceIdentity {
    machine: Zeroizing<[u8; KEY_BYTES]>,
    node: Zeroizing<[u8; KEY_BYTES]>,
}

impl DeviceIdentity {
    pub fn machine_private_key(&self) -> &[u8; KEY_BYTES] {
        &self.machine
    }

    pub fn machine_public_key(&self) -> [u8; KEY_BYTES] {
        PublicKey::from(&StaticSecret::from(*self.machine)).to_bytes()
    }

    pub fn node_private_key(&self) -> &[u8; KEY_BYTES] {
        &self.node
    }

    pub fn node_public_key(&self) -> [u8; KEY_BYTES] {
        PublicKey::from(&StaticSecret::from(*self.node_private_key())).to_bytes()
    }

    fn generate() -> Result<Self, Error> {
        // The initialized Wi-Fi radio supplies the hardware RNG's entropy source.
        let rng = Trng::try_new().map_err(|_| Error::Entropy)?;
        let mut machine = Zeroizing::new([0; KEY_BYTES]);
        let mut node = Zeroizing::new([0; KEY_BYTES]);
        rng.read(machine.as_mut());
        rng.read(node.as_mut());
        if *machine == [0; KEY_BYTES] || *node == [0; KEY_BYTES] {
            return Err(Error::Entropy);
        }
        clamp(&mut machine);
        clamp(&mut node);
        if *machine == *node {
            return Err(Error::Entropy);
        }
        Ok(Self { machine, node })
    }

    fn decode(body: &[u8], checksum: [u8; 4]) -> Option<Self> {
        if CHECKSUM.checksum(body) != u32::from_le_bytes(checksum) {
            return None;
        }
        let (magic, keys) = body.split_first_chunk::<{ MAGIC.len() }>()?;
        let (machine, node) = keys.split_first_chunk::<KEY_BYTES>()?;
        let node: &[u8; KEY_BYTES] = node.try_into().ok()?;
        if *magic != MAGIC || machine == node || !is_clamped(machine) || !is_clamped(node) {
            return None;
        }
        Some(Self {
            machine: Zeroizing::new(*machine),
            node: Zeroizing::new(*node),
        })
    }
}

enum Slot {
    Blank,
    Interrupted,
    Committed(DeviceIdentity),
}

enum Journal {
    ProvisionAt(u32),
    Saved(DeviceIdentity),
}

pub async fn load_or_create(flash: &mut FlashStorage<'_>) -> Result<DeviceIdentity, Error> {
    let (flash, journal) = retry_reads(flash, |flash| match scan(flash) {
        Err(Error::Read) => Err(flash),
        result => Ok((flash, result)),
    })
    .await;
    match journal? {
        Journal::Saved(identity) => Ok(identity),
        Journal::ProvisionAt(address) => provision(flash, address).await,
    }
}

#[inline(never)]
fn scan(flash: &mut FlashStorage<'_>) -> Result<Journal, Error> {
    validate(flash).map_err(|error| match error {
        LayoutError::Invalid => Error::Partition,
        LayoutError::Read(error) => read_error(error),
    })?;
    let mut blank = None;
    let mut identity = None;
    let mut slot = Aligned(Zeroizing::new([0; SLOT_BYTES]));
    for address in (PARTITION_START..PARTITION_END).step_by(SLOT_BYTES) {
        flash
            .read_nor(address, slot.0.as_mut())
            .map_err(|error| read_error(error.into()))?;
        match read_slot(slot.0.as_ref())? {
            Slot::Blank => blank = blank.or(Some(address)),
            Slot::Interrupted if blank.is_none() && identity.is_none() => (),
            Slot::Committed(saved) if blank.is_none() && identity.is_none() => {
                identity = Some(saved);
            }
            Slot::Interrupted | Slot::Committed(_) => return Err(Error::Contents),
        }
    }
    if let Some(saved) = identity {
        return Ok(Journal::Saved(saved));
    }
    blank.map(Journal::ProvisionAt).ok_or(Error::Full)
}

async fn provision(flash: &mut FlashStorage<'_>, address: u32) -> Result<DeviceIdentity, Error> {
    let identity = DeviceIdentity::generate()?;
    let mut encoded = Aligned(Zeroizing::new([u8::MAX; SLOT_BYTES]));
    let (body, footer) = encoded.0.split_at_mut(CRC_OFFSET);
    let (magic, keys) = body.split_at_mut(MAGIC.len());
    let (machine, node) = keys.split_at_mut(KEY_BYTES);
    magic.copy_from_slice(&MAGIC);
    machine.copy_from_slice(identity.machine.as_ref());
    node.copy_from_slice(identity.node.as_ref());
    let checksum = footer.first_chunk_mut::<4>().ok_or(Error::Contents)?;
    *checksum = CHECKSUM.checksum(body).to_le_bytes();

    // Establish ownership before writing the keys. The commit word is written after
    // a byte-for-byte readback of the uncommitted record.
    flash
        .write_nor(address, &Aligned(MAGIC).0)
        .map_err(|_| Error::Flash)?;
    let mut readback = Aligned(Zeroizing::new([0; SLOT_BYTES]));
    verify_read(
        flash,
        address,
        readback.0.first_chunk_mut::<4>().ok_or(Error::Contents)?,
    )
    .await?;
    if readback.0.first_chunk::<4>() != Some(&MAGIC) {
        return Err(Error::Verification);
    }
    flash
        .write_nor(
            offset(address, MAGIC.len())?,
            encoded
                .0
                .get(MAGIC.len()..COMMIT_OFFSET)
                .ok_or(Error::Contents)?,
        )
        .map_err(|_| Error::Flash)?;
    verify_read(flash, address, readback.0.as_mut()).await?;
    if *readback.0 != *encoded.0 {
        return Err(Error::Verification);
    }
    let footer_address = offset(address, COMMIT_OFFSET)?;
    flash
        .write_nor(footer_address, &Aligned(COMMIT).0)
        .map_err(|_| Error::Flash)?;
    verify_read(flash, address, readback.0.as_mut()).await?;
    encoded
        .0
        .get_mut(COMMIT_OFFSET..RECORD_BYTES)
        .ok_or(Error::Contents)?
        .copy_from_slice(&COMMIT);
    if *readback.0 != *encoded.0 {
        return Err(Error::Verification);
    }
    Ok(identity)
}

async fn verify_read(
    flash: &mut FlashStorage<'_>,
    address: u32,
    readback: &mut [u8],
) -> Result<(), Error> {
    // Keep the address and encoded record across waits; a read fault must
    // never turn a partially written slot into another provisioning attempt.
    retry_reads((flash, readback), |(flash, readback)| {
        match flash.read_nor(address, readback) {
            Err(error) if matches!(ReadError::from(error), ReadError::Transient) => {
                Err((flash, readback))
            }
            result => Ok(result.map_err(|_| Error::Flash)),
        }
    })
    .await
}

const fn read_error(error: ReadError) -> Error {
    match error {
        ReadError::Transient => Error::Read,
        ReadError::Permanent => Error::Flash,
    }
}

fn read_slot(slot: &[u8]) -> Result<Slot, Error> {
    if is_erased(slot) {
        return Ok(Slot::Blank);
    }
    let (body, trailer) = slot.split_at_checked(CRC_OFFSET).ok_or(Error::Contents)?;
    let (checksum, trailer) = trailer.split_first_chunk::<4>().ok_or(Error::Contents)?;
    let (commit, padding) = trailer.split_first_chunk::<4>().ok_or(Error::Contents)?;
    if !is_erased(padding) {
        return Err(Error::Contents);
    }
    let (magic, rest) = slot.split_first_chunk::<4>().ok_or(Error::Contents)?;
    if *magic != MAGIC {
        return if is_erased(rest) && partial_word(*magic, MAGIC) {
            Ok(Slot::Interrupted)
        } else {
            Err(Error::Contents)
        };
    }
    if is_erased(commit) {
        return Ok(Slot::Interrupted);
    }
    let identity = DeviceIdentity::decode(body, *checksum).ok_or(Error::Contents)?;
    if *commit == COMMIT {
        Ok(Slot::Committed(identity))
    } else if partial_word(*commit, COMMIT) {
        Ok(Slot::Interrupted)
    } else {
        Err(Error::Contents)
    }
}

fn is_erased(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == u8::MAX)
}

fn partial_word(bytes: [u8; 4], word: [u8; 4]) -> bool {
    bytes
        .into_iter()
        .zip(word)
        .all(|(read, intended)| read & intended == intended)
}

fn offset(base: u32, delta: usize) -> Result<u32, Error> {
    base.checked_add(u32::try_from(delta).map_err(|_| Error::Contents)?)
        .ok_or(Error::Contents)
}

const fn clamp(key: &mut [u8; KEY_BYTES]) {
    let [first, .., last] = key;
    *first &= 0xf8;
    *last = (*last & 0x7f) | 0x40;
}

const fn is_clamped(key: &[u8; KEY_BYTES]) -> bool {
    let [first, .., last] = *key;
    first.trailing_zeros() >= 3 && last & 0xc0 == 0x40
}
