use core::str;

use esp_storage::FlashStorage;
use heapless::{String, Vec};

use crate::flash_layout::{
    FLASH_END as PARTITION_END, LayoutError, PROFILES_SECOND_SECTOR as SECOND_SECTOR,
    PROFILES_START as PARTITION_START, ReadError, validate,
};

const MAX_PROFILES: usize = 4;
const SSID_BYTES: usize = 32;
const PASSWORD_BYTES: usize = 64;
const PROFILE_BYTES: usize = SSID_BYTES + PASSWORD_BYTES;

// A sector contains a format marker, generation, four fixed-width profiles, CRC-32 and a
// commit word. Program the commit word after verifying the record. A separate erase
// intent word marks that the neighboring sector was checked and can be erased.
const MAGIC: [u8; 4] = *b"TWP1";
const COMMIT: [u8; 4] = *b"DONE";
const RECLAIM: [u8; 4] = *b"ERAS";
const PAYLOAD_BYTES: usize = 4 + MAX_PROFILES * PROFILE_BYTES;
const CRC_OFFSET: usize = MAGIC.len() + PAYLOAD_BYTES;
const COMMIT_OFFSET: usize = CRC_OFFSET + 4;
const RECLAIM_OFFSET: usize = COMMIT_OFFSET + COMMIT.len();
const RECORD_BYTES: usize = RECLAIM_OFFSET + RECLAIM.len();
const CHECKSUM: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC);

#[repr(align(4))]
struct Aligned<const N: usize>([u8; N]);

#[derive(Clone, PartialEq, Eq)]
pub struct Profile {
    ssid: String<SSID_BYTES>,
    password: String<PASSWORD_BYTES>,
}

impl Profile {
    pub fn new(ssid: &str, password: &str) -> Option<Self> {
        let valid_password = (8..=63).contains(&password.len())
            || (password.len() == 64 && password.bytes().all(|byte| byte.is_ascii_hexdigit()));
        if ssid.is_empty() || !valid_password || ssid.contains('\0') || password.contains('\0') {
            return None;
        }
        Some(Self {
            ssid: ssid.try_into().ok()?,
            password: password.try_into().ok()?,
        })
    }

    pub fn ssid(&self) -> &str {
        self.ssid.as_str()
    }

    pub fn password(&self) -> &str {
        self.password.as_str()
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Profiles(Vec<Profile, MAX_PROFILES>);

impl Profiles {
    pub fn iter(&self) -> impl Iterator<Item = &Profile> + Clone {
        self.0.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn has_room_for(&self, ssid: &str) -> bool {
        !self.0.is_full() || self.iter().any(|saved| saved.ssid() == ssid)
    }

    fn set(&mut self, profile: Profile) -> Result<bool, Error> {
        if let Some(saved) = self.0.iter_mut().find(|saved| saved.ssid == profile.ssid) {
            if *saved == profile {
                return Ok(false);
            }
            *saved = profile;
        } else {
            self.0.push(profile).map_err(|_| Error::Full)?;
        }
        Ok(true)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Error {
    Partition,
    Read,
    Flash,
    Contents,
    Full,
    Verification,
}

pub struct Storage<'a> {
    flash: FlashStorage<'a>,
}

enum Change<'a> {
    Save(Profile),
    Delete(&'a str),
}

#[derive(Clone, Copy)]
enum Sector {
    First,
    Second,
}

impl Sector {
    const fn other(self) -> Self {
        match self {
            Self::First => Self::Second,
            Self::Second => Self::First,
        }
    }

    const fn bounds(self) -> (u32, u32) {
        match self {
            Self::First => (PARTITION_START, SECOND_SECTOR),
            Self::Second => (SECOND_SECTOR, PARTITION_END),
        }
    }
}

#[derive(PartialEq, Eq)]
struct Record {
    generation: u32,
    profiles: Profiles,
}

#[allow(
    clippy::large_enum_variant,
    reason = "The fixed-size records keep credentials in bounded memory without allocating."
)]
enum Slot {
    Blank,
    Interrupted { reclaim: bool },
    Damaged,
    Dirty,
    Unknown,
    Committed { record: Record, reclaim: bool },
}

impl Slot {
    const fn reclaim(&self) -> bool {
        match self {
            Self::Interrupted { reclaim } | Self::Committed { reclaim, .. } => *reclaim,
            _ => false,
        }
    }
}

impl Storage<'_> {
    pub fn new(mut flash: FlashStorage<'_>) -> Result<Storage<'_>, (FlashStorage<'_>, Error)> {
        match validate(&mut flash) {
            Ok(()) => Ok(Storage { flash }),
            Err(LayoutError::Invalid) => Err((flash, Error::Partition)),
            Err(LayoutError::Read(error)) => Err((flash, read_error(error))),
        }
    }

    #[inline(never)]
    pub fn load(&mut self) -> Result<Profiles, Error> {
        let (active, _, _) = self.slots()?;
        Ok(match active {
            Slot::Committed { record, .. } => record.profiles,
            _ => Profiles::default(),
        })
    }

    pub fn save(&mut self, profile: Profile) -> Result<Profiles, Error> {
        self.change(Change::Save(profile))
    }

    pub fn delete(&mut self, ssid: &str) -> Result<Profiles, Error> {
        self.change(Change::Delete(ssid))
    }

    fn change(&mut self, change: Change<'_>) -> Result<Profiles, Error> {
        let (active, sector, inactive) = self.slots()?;
        let reclaim = active.reclaim();
        let (generation, mut profiles) = match active {
            Slot::Committed { record, .. } => (record.generation, record.profiles),
            _ => (0, Profiles::default()),
        };
        let changed = match change {
            Change::Save(profile) => profiles.set(profile)?,
            Change::Delete(ssid) => {
                let Some(index) = profiles.iter().position(|saved| saved.ssid() == ssid) else {
                    return Ok(profiles);
                };
                profiles.0.remove(index);
                true
            }
        };
        if !changed {
            return Ok(profiles);
        }
        if matches!(inactive, Slot::Unknown) || (matches!(inactive, Slot::Dirty) && !reclaim) {
            return Err(Error::Contents);
        }
        let desired = Record {
            generation: generation.checked_add(1).ok_or(Error::Contents)?,
            profiles,
        };
        let data = desired.encode()?;
        let (start, end) = sector.bounds();
        if !matches!(inactive, Slot::Blank) {
            if !reclaim {
                // The other sector records that the target was checked before erase.
                // If erase is interrupted, the target's magic and CRC may no longer recognize it.
                let (active, _) = sector.other().bounds();
                self.write_word(address(active, RECLAIM_OFFSET)?, RECLAIM)?;
            }
            self.flash.erase(start, end).map_err(|_| Error::Flash)?;
            if !matches!(self.read_slot(sector)?, Slot::Blank) {
                return Err(Error::Verification);
            }
        }

        // Establish ownership before writing any profile data. If power fails while programming
        // this word, a compatible partial word followed by erased bytes can be safely reclaimed.
        self.write_word(start, MAGIC)?;

        let body_address = address(start, MAGIC.len())?;
        let (_, body) = data.0.split_at(MAGIC.len());
        self.flash
            .write_nor(body_address, body)
            .map_err(|_| Error::Flash)?;
        let mut readback = Aligned([0; COMMIT_OFFSET]);
        self.flash
            .read_nor(start, &mut readback.0)
            .map_err(|_| Error::Flash)?;
        if readback.0 != data.0 {
            return Err(Error::Verification);
        }

        let commit_address = address(start, COMMIT_OFFSET)?;
        self.flash
            .write_nor(commit_address, &Aligned(COMMIT).0)
            .map_err(|_| Error::Flash)?;
        match self.read_slot(sector)? {
            Slot::Committed { record, .. } if record == desired => Ok(record.profiles),
            _ => Err(Error::Verification),
        }
    }

    fn write_word(&mut self, address: u32, word: [u8; 4]) -> Result<(), Error> {
        self.flash
            .write_nor(address, &Aligned(word).0)
            .map_err(|_| Error::Flash)?;
        let mut marker = Aligned([0; 4]);
        self.flash
            .read_nor(address, &mut marker.0)
            .map_err(|_| Error::Flash)?;
        if marker.0 == word {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }

    fn slots(&mut self) -> Result<(Slot, Sector, Slot), Error> {
        let first = self.read_slot(Sector::First)?;
        let second = self.read_slot(Sector::Second)?;
        if let (Slot::Committed { record: a, .. }, Slot::Committed { record: b, .. }) =
            (&first, &second)
        {
            return match a.generation.cmp(&b.generation) {
                core::cmp::Ordering::Less => Ok((second, Sector::First, first)),
                core::cmp::Ordering::Greater => Ok((first, Sector::Second, second)),
                core::cmp::Ordering::Equal => Err(Error::Contents),
            };
        }
        match (first, second) {
            (a @ Slot::Committed { .. }, b) => Ok((a, Sector::Second, b)),
            (a, b @ Slot::Committed { .. }) => Ok((b, Sector::First, a)),
            (Slot::Unknown, _) | (_, Slot::Unknown) => Err(Error::Contents),
            (a, b) if a.reclaim() => Ok((a, Sector::Second, b)),
            (a, b) if b.reclaim() => Ok((b, Sector::First, a)),
            (Slot::Damaged | Slot::Dirty, _) | (_, Slot::Damaged | Slot::Dirty) => {
                Err(Error::Contents)
            }
            (a, Slot::Blank) => Ok((a, Sector::Second, Slot::Blank)),
            (a, b) => Ok((b, Sector::First, a)),
        }
    }

    fn read_slot(&mut self, sector: Sector) -> Result<Slot, Error> {
        let (start, end) = sector.bounds();
        let mut record = Aligned([0; RECORD_BYTES]);
        self.flash
            .read_nor(start, &mut record.0)
            .map_err(|error| read_error(error.into()))?;
        if !self.erased_tail(address(start, RECORD_BYTES)?, end)? {
            return Ok(Slot::Unknown);
        }
        let (head, intent) = record.0.split_at(RECLAIM_OFFSET);
        let (magic, rest) = head.split_at(MAGIC.len());
        let (body, footer) = head.split_at(COMMIT_OFFSET);
        let intent_erased = intent.iter().all(|byte| *byte == u8::MAX);
        if magic.starts_with(b"TWP") && !possible_partial_word(magic, MAGIC) {
            return Ok(Slot::Unknown);
        }
        if !possible_partial_word(intent, RECLAIM) {
            return Ok(Slot::Dirty);
        }
        let reclaim = !intent_erased;
        let slot = if magic == MAGIC && footer == COMMIT {
            // The format and commit markers identify this copy even if its body is damaged.
            Record::decode(body).map_or(Slot::Damaged, |record| Slot::Committed { record, reclaim })
        } else if (magic == MAGIC && possible_partial_word(footer, COMMIT))
            || (rest.iter().all(|byte| *byte == u8::MAX) && possible_partial_word(magic, MAGIC))
        {
            if !reclaim && magic.iter().all(|byte| *byte == u8::MAX) {
                Slot::Blank
            } else {
                Slot::Interrupted { reclaim }
            }
        } else {
            Slot::Dirty
        };
        Ok(slot)
    }

    fn erased_tail(&mut self, mut offset: u32, end: u32) -> Result<bool, Error> {
        let mut buffer = Aligned([0; 256]);
        while offset < end {
            let remaining = end.checked_sub(offset).ok_or(Error::Contents)?;
            let count = buffer
                .0
                .len()
                .min(usize::try_from(remaining).map_err(|_| Error::Contents)?);
            let bytes = buffer.0.get_mut(..count).ok_or(Error::Contents)?;
            self.flash
                .read_nor(offset, bytes)
                .map_err(|error| read_error(error.into()))?;
            if bytes.iter().any(|byte| *byte != u8::MAX) {
                return Ok(false);
            }
            offset = address(offset, count)?;
        }
        Ok(true)
    }
}

const fn read_error(error: ReadError) -> Error {
    match error {
        ReadError::Transient => Error::Read,
        ReadError::Permanent => Error::Flash,
    }
}

impl Record {
    fn encode(&self) -> Result<Aligned<COMMIT_OFFSET>, Error> {
        let mut data = Aligned([0; COMMIT_OFFSET]);
        let (body, checksum) = data.0.split_at_mut(CRC_OFFSET);
        let (magic, payload) = body.split_at_mut(MAGIC.len());
        magic.copy_from_slice(&MAGIC);
        let (generation, entries) = payload.split_at_mut(4);
        generation.copy_from_slice(&self.generation.to_le_bytes());
        for (profile, entry) in self
            .profiles
            .iter()
            .zip(entries.as_chunks_mut::<PROFILE_BYTES>().0)
        {
            let (ssid, password) = entry.split_at_mut(SSID_BYTES);
            write_field(ssid, profile.ssid())?;
            write_field(password, profile.password())?;
        }
        checksum.copy_from_slice(&CHECKSUM.checksum(body).to_le_bytes());
        Ok(data)
    }

    fn decode(data: &[u8]) -> Option<Self> {
        let (body, checksum) = data.split_at_checked(CRC_OFFSET)?;
        let checksum = u32::from_le_bytes(checksum.try_into().ok()?);
        if CHECKSUM.checksum(body) != checksum {
            return None;
        }
        let (_, payload) = body.split_at_checked(MAGIC.len())?;
        let (generation, entries) = payload.split_at_checked(4)?;
        let generation = u32::from_le_bytes(generation.try_into().ok()?);
        if generation == 0 {
            return None;
        }
        let mut profiles = Profiles::default();
        let mut empty_seen = false;
        for entry in entries.as_chunks::<PROFILE_BYTES>().0 {
            if entry.iter().all(|byte| *byte == 0) {
                empty_seen = true;
                continue;
            }
            let (ssid, password) = entry.split_at_checked(SSID_BYTES)?;
            let profile = Profile::new(read_field(ssid)?, read_field(password)?)?;
            if empty_seen || profiles.iter().any(|saved| saved.ssid == profile.ssid) {
                return None;
            }
            profiles.0.push(profile).ok()?;
        }
        Some(Self {
            generation,
            profiles,
        })
    }
}

fn address(base: u32, offset: usize) -> Result<u32, Error> {
    base.checked_add(u32::try_from(offset).map_err(|_| Error::Contents)?)
        .ok_or(Error::Contents)
}

fn possible_partial_word(bytes: &[u8], word: [u8; 4]) -> bool {
    bytes
        .iter()
        .zip(word)
        .all(|(read, intended)| read & intended == intended)
}

fn write_field(field: &mut [u8], value: &str) -> Result<(), Error> {
    field
        .get_mut(..value.len())
        .ok_or(Error::Contents)?
        .copy_from_slice(value.as_bytes());
    Ok(())
}

fn read_field(field: &[u8]) -> Option<&str> {
    let value = str::from_utf8(field).ok()?.trim_end_matches('\0');
    Some(value)
}
