// Run the real firmware storage implementation with a host NOR flash model.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::disallowed_macros,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "The host fixture uses bounded test offsets and asserts on model violations."
)]

extern crate self as esp_hal;
extern crate self as esp_storage;

#[path = "../../firmware/src/wifi/boot_storage.rs"]
mod boot_storage;
#[path = "../../firmware/src/flash_layout.rs"]
mod flash_layout;
#[path = "../../firmware/src/identity.rs"]
mod identity;
#[path = "../../firmware/src/storage.rs"]
mod storage;

use core::{
    future::Future as _,
    pin::pin,
    task::{Context, Poll, Waker},
};
use embassy_time::{Duration, MockDriver};
use storage::{Profile, Profiles, Storage};

const BASE: u32 = 0x007f_e000;
const END: u32 = 0x0080_0000;
const MARKER_START: u32 = 0x007f_c000;
const MARKER: [u8; 16] = *b"TailtecS3Direct1";
const IDENTITY_START: u32 = 0x007f_d000;
const SECTOR: usize = 4096;
const IDENTITY_INDEX: usize = 2 * SECTOR;
const WORD: usize = 4;
const PROFILE_FIELDS: [(&str, &str); 5] = [
    ("Test Network 1", "testpw01"),
    ("Test Network 2", "testpw02"),
    ("Test Network 3", "testpw03"),
    ("Test Network 4", "testpw04"),
    ("Test Network 5", "testpw05"),
];

#[derive(Debug)]
pub struct Flash<'a>(&'a mut Image);

type FlashStorage<'a> = Flash<'a>;

#[derive(Clone, Copy, Debug)]
pub enum FlashStorageError {
    IoError,
    IoTimeout,
    PowerCut,
}

#[derive(Clone, Debug)]
struct ReadFault {
    offset: u32,
    skip: usize,
    remaining: usize,
    error: FlashStorageError,
}

#[derive(Clone, Debug)]
struct Image {
    bytes: [u8; 3 * SECTOR],
    erase_counts: [usize; 3],
    power: usize,
    reversed_erase: bool,
    exhaust_final_bit: bool,
    flash_capacity: usize,
    layout_marker: [u8; 16],
    read_fault: Option<ReadFault>,
}

impl Default for Image {
    fn default() -> Self {
        Self {
            bytes: [0xff; 3 * SECTOR],
            erase_counts: [0; 3],
            power: usize::MAX,
            reversed_erase: false,
            exhaust_final_bit: false,
            flash_capacity: END as usize,
            layout_marker: MARKER,
            read_fault: None,
        }
    }
}

impl Image {
    const fn consume_power(&mut self) -> Result<(), FlashStorageError> {
        if self.power == 0 {
            return Err(FlashStorageError::PowerCut);
        }
        self.power -= 1;
        Ok(())
    }
}

#[allow(
    clippy::needless_pass_by_ref_mut,
    clippy::panic_in_result_fn,
    clippy::unnecessary_wraps,
    reason = "Match the ESP flash interface and fail the test on invalid flash access."
)]
impl Flash<'_> {
    const fn capacity(&self) -> usize {
        self.0.flash_capacity
    }

    fn read_nor(&mut self, offset: u32, data: &mut [u8]) -> Result<(), FlashStorageError> {
        assert!((offset as usize).is_multiple_of(WORD));
        assert!(data.len().is_multiple_of(WORD));
        assert!((data.as_ptr() as usize).is_multiple_of(WORD));
        assert_eq!(self.capacity(), END as usize);
        if let Some(fault) = self
            .0
            .read_fault
            .as_mut()
            .filter(|fault| fault.offset == offset)
        {
            if fault.skip != 0 {
                fault.skip -= 1;
            } else if fault.remaining != 0 {
                fault.remaining -= 1;
                data.fill(0xff);
                return Err(fault.error);
            }
        }
        if offset == MARKER_START {
            data.copy_from_slice(&self.0.layout_marker);
            return Ok(());
        }
        assert_eq!(self.0.layout_marker, MARKER);
        let start = flash_index(offset);
        data.copy_from_slice(&self.0.bytes[start..start + data.len()]);
        Ok(())
    }

    fn erase(&mut self, from: u32, to: u32) -> Result<(), FlashStorageError> {
        assert!((from as usize).is_multiple_of(SECTOR));
        assert_eq!((to - from) as usize, SECTOR);
        let start = flash_index(from);
        self.0.erase_counts[start / SECTOR] += 1;
        for byte_index in 0..SECTOR {
            self.0.consume_power()?;
            let erase_index = if self.0.reversed_erase {
                SECTOR - 1 - byte_index
            } else {
                byte_index
            };
            self.0.bytes[start + erase_index] = 0xff;
        }
        Ok(())
    }

    fn write_nor(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashStorageError> {
        assert!((offset as usize).is_multiple_of(WORD));
        assert!(data.len().is_multiple_of(WORD));
        assert!((data.as_ptr() as usize).is_multiple_of(WORD));
        let start = flash_index(offset);
        assert!(
            self.0.bytes[start..start + data.len()]
                .iter()
                .all(|&b| b == 0xff)
        );
        for (index, intended) in data.iter().enumerate() {
            for bit in 0..8 {
                self.0.consume_power()?;
                if intended & (1 << bit) == 0 {
                    self.0.bytes[start + index] &= !(1 << bit);
                }
            }
        }
        if self.0.exhaust_final_bit && self.0.power == 0 {
            return Err(FlashStorageError::PowerCut);
        }
        Ok(())
    }
}

const fn flash_index(offset: u32) -> usize {
    if offset < BASE {
        IDENTITY_INDEX + (offset - IDENTITY_START) as usize
    } else {
        (offset - BASE) as usize
    }
}

mod rng {
    use core::cell::Cell;

    pub struct Trng(Cell<u8>);
    pub struct TrngError;

    impl Trng {
        #[allow(clippy::unnecessary_wraps, reason = "Match the ESP TRNG interface.")]
        pub const fn try_new() -> Result<Self, TrngError> {
            Ok(Self(Cell::new(0xa4)))
        }

        pub fn read(&self, bytes: &mut [u8]) {
            let seed = self.0.get();
            bytes.fill(seed);
            self.0.set(seed ^ 0x13);
        }
    }
}

fn load_identity(
    flash: &mut FlashStorage<'_>,
) -> Result<identity::DeviceIdentity, identity::Error> {
    embassy_futures::block_on(identity::load_or_create(flash))
}

#[test]
fn identity_survives_reboot_with_distinct_keys_and_without_writes() {
    let mut image = Image::default();
    let keys = load_identity(&mut Flash(&mut image)).unwrap();
    let machine = keys.machine_public_key();
    let node = keys.node_public_key();
    assert_ne!(machine, node);
    let snapshot = image.bytes;

    image.power = 0;
    let reboot = load_identity(&mut Flash(&mut image)).unwrap();
    assert_eq!(reboot.machine_private_key(), keys.machine_private_key());
    assert_eq!(reboot.machine_public_key(), machine);
    assert_eq!(reboot.node_public_key(), node);
    assert_eq!(image.bytes, snapshot);
}

#[test]
fn station_boot_recovers_identity_and_profiles_after_transient_reads() {
    let mut image = Image::default();
    let saved = load_identity(&mut Flash(&mut image)).unwrap();
    Storage::new(Flash(&mut image))
        .unwrap()
        .save(profile(0))
        .unwrap();
    let bytes = image.bytes;
    let erase_counts = image.erase_counts;
    image.power = 0;
    let clock = MockDriver::get();
    let mut context = Context::from_waker(Waker::noop());

    for (offset, skip, error, delays) in [
        (
            MARKER_START,
            0,
            FlashStorageError::IoTimeout,
            [100].as_slice(),
        ),
        (
            MARKER_START,
            1,
            FlashStorageError::IoError,
            [100].as_slice(),
        ),
        (
            IDENTITY_START,
            0,
            FlashStorageError::IoTimeout,
            [100].as_slice(),
        ),
        (
            BASE,
            0,
            FlashStorageError::IoError,
            [100, 200, 400, 800, 1600, 3200, 5000, 5000].as_slice(),
        ),
    ] {
        image.read_fault = Some(ReadFault {
            offset,
            skip,
            remaining: delays.len(),
            error,
        });
        {
            let mut loading = pin!(boot_storage::load(Flash(&mut image)));
            for &millis in delays {
                assert!(loading.as_mut().poll(&mut context).is_pending());
                clock.advance(Duration::from_millis(millis - 1));
                assert!(loading.as_mut().poll(&mut context).is_pending());
                clock.advance(Duration::from_millis(1));
            }
            let result = match loading.as_mut().poll(&mut context) {
                Poll::Ready(result) => Some(result),
                Poll::Pending => None,
            };
            let (identity, storage, profiles) = result.unwrap();
            let identity = identity.unwrap();
            let profiles = profiles.unwrap();
            assert!(storage.is_some());
            assert_eq!(identity.machine_private_key(), saved.machine_private_key());
            assert_eq!(identity.node_private_key(), saved.node_private_key());
            assert_eq!(profiles.iter().next().unwrap().ssid(), PROFILE_FIELDS[0].0);
        }
        assert_eq!(image.bytes, bytes);
        assert_eq!(image.erase_counts, erase_counts);
    }

    let mut blank = Image::default();
    let mut loading = pin!(boot_storage::load(Flash(&mut blank)));
    assert!(matches!(
        loading.as_mut().poll(&mut context),
        Poll::Ready((Some(_), Some(_), Some(profiles))) if profiles.is_empty()
    ));
    assert_provision_readback_retries(clock, &mut context);
}

fn assert_provision_readback_retries(clock: &MockDriver, context: &mut Context<'_>) {
    let mut baseline = Image::default();
    let expected = load_identity(&mut Flash(&mut baseline)).unwrap();
    for skip in [1, 2, 3] {
        let mut image = Image {
            read_fault: Some(ReadFault {
                offset: IDENTITY_START,
                skip,
                // More failures than identity slots. Every attempt must keep its slot.
                remaining: 33,
                error: FlashStorageError::IoTimeout,
            }),
            ..Image::default()
        };
        let mut flash = Flash(&mut image);
        {
            let mut provisioning = pin!(identity::load_or_create(&mut flash));
            for _ in 0..33 {
                assert!(provisioning.as_mut().poll(context).is_pending());
                clock.advance(Duration::from_secs(5));
            }
            let identity = match provisioning.as_mut().poll(context) {
                Poll::Ready(result) => result.ok(),
                Poll::Pending => None,
            }
            .unwrap();
            assert_eq!(
                identity.machine_private_key(),
                expected.machine_private_key()
            );
        }
        assert_eq!(image.bytes, baseline.bytes);
        assert_eq!(image.power, baseline.power);
    }
}

#[test]
fn identity_retries_after_every_interrupted_programming_bit() {
    let mut complete = Image::default();
    let _ = load_identity(&mut Flash(&mut complete)).unwrap();
    let programmed_bits = usize::MAX - complete.power;
    for cut in 0..=programmed_bits {
        let mut image = Image {
            power: cut,
            exhaust_final_bit: true,
            ..Image::default()
        };
        assert!(matches!(
            load_identity(&mut Flash(&mut image)),
            Err(identity::Error::Flash)
        ));
        let was_committed = image.bytes == complete.bytes;
        let first_slot = image.bytes[IDENTITY_INDEX..IDENTITY_INDEX + 128].to_vec();
        image.power = if was_committed { 0 } else { usize::MAX };
        let recovered = load_identity(&mut Flash(&mut image)).unwrap();
        if first_slot.iter().any(|&byte| byte != u8::MAX) {
            assert_eq!(
                image.bytes[IDENTITY_INDEX..IDENTITY_INDEX + 128],
                first_slot
            );
        }
        let persisted = image.bytes;
        image.power = 0;
        let reboot = load_identity(&mut Flash(&mut image)).unwrap();
        assert_eq!(
            reboot.machine_private_key(),
            recovered.machine_private_key()
        );
        assert_eq!(image.bytes, persisted);
    }
}

#[test]
fn identity_preserves_unknown_and_corrupt_contents() {
    let mut unknown = Image::default();
    unknown.bytes[IDENTITY_INDEX + SECTOR - 1] = 0xfe;
    let before = unknown.bytes;
    assert!(matches!(
        load_identity(&mut Flash(&mut unknown)),
        Err(identity::Error::Contents)
    ));
    assert_eq!(unknown.bytes, before);

    let mut corrupt = Image::default();
    let _ = load_identity(&mut Flash(&mut corrupt)).unwrap();
    corrupt.bytes[IDENTITY_INDEX + WORD] ^= 0x80;
    let before = corrupt.bytes;
    assert!(matches!(
        load_identity(&mut Flash(&mut corrupt)),
        Err(identity::Error::Contents)
    ));
    assert_eq!(corrupt.bytes, before);
}

#[test]
fn settings_reject_unknown_flash_layout_without_writes() {
    for (flash_capacity, layout_marker) in [
        (0, MARKER),
        (END as usize / 2, MARKER),
        (END as usize * 2, MARKER),
        (END as usize, [0xff; MARKER.len()]),
        (END as usize, *b"TailtecS3Direct2"),
    ] {
        let mut image = Image {
            flash_capacity,
            layout_marker,
            ..Image::default()
        };
        let before = image.bytes;
        assert!(matches!(
            load_identity(&mut Flash(&mut image)),
            Err(identity::Error::Partition)
        ));
        assert!(matches!(
            Storage::new(Flash(&mut image)),
            Err((_, storage::Error::Partition))
        ));
        assert_eq!(image.bytes, before);
    }
}

fn profile(index: usize) -> Profile {
    let (ssid, pass) = PROFILE_FIELDS[index];
    Profile::new(ssid, pass).unwrap()
}

fn profiles(value: &Profiles) -> Vec<(&str, &str)> {
    value
        .iter()
        .map(|item| (item.ssid(), item.password()))
        .collect()
}

fn assert_profiles(image: &mut Image, expected: &[(&str, &str)]) {
    let value = Storage::new(Flash(image)).unwrap().load().unwrap();
    assert_eq!(profiles(&value), expected);
}

fn seed(image: &mut Image, count: usize) {
    let mut storage = Storage::new(Flash(image)).unwrap();
    for index in 0..count {
        storage.save(profile(index)).unwrap();
    }
}

#[test]
fn retains_profiles_after_restart_replace_and_capacity_error() {
    let mut image = Image::default();
    assert_profiles(&mut image, &[]);
    seed(&mut image, 4);
    assert_profiles(&mut image, &PROFILE_FIELDS[..4]);
    let saved = Storage::new(Flash(&mut image)).unwrap().load().unwrap();
    assert!(saved.has_room_for(PROFILE_FIELDS[1].0));
    assert!(!saved.has_room_for(PROFILE_FIELDS[4].0));
    let before = image.bytes;
    let mut storage = Storage::new(Flash(&mut image)).unwrap();
    assert!(matches!(
        storage.save(profile(4)),
        Err(storage::Error::Full)
    ));
    storage.save(profile(1)).unwrap();
    assert_eq!(image.bytes, before);
    let mut storage = Storage::new(Flash(&mut image)).unwrap();
    storage
        .save(Profile::new("Test Network 2", "testpw06").unwrap())
        .unwrap();
    assert_profiles(
        &mut image,
        &[
            PROFILE_FIELDS[0],
            ("Test Network 2", "testpw06"),
            PROFILE_FIELDS[2],
            PROFILE_FIELDS[3],
        ],
    );
}

#[test]
fn deletes_only_the_requested_profile_and_reuses_the_capacity() {
    let mut image = Image::default();
    seed(&mut image, 4);
    let mut storage = Storage::new(Flash(&mut image)).unwrap();
    storage.delete(PROFILE_FIELDS[1].0).unwrap();
    assert_profiles(
        &mut image,
        &[PROFILE_FIELDS[0], PROFILE_FIELDS[2], PROFILE_FIELDS[3]],
    );
    let before = image.bytes;
    let mut storage = Storage::new(Flash(&mut image)).unwrap();
    storage.delete(PROFILE_FIELDS[1].0).unwrap();
    assert_eq!(image.bytes, before);
    Storage::new(Flash(&mut image))
        .unwrap()
        .save(profile(4))
        .unwrap();
    assert_profiles(
        &mut image,
        &[
            PROFILE_FIELDS[0],
            PROFILE_FIELDS[2],
            PROFILE_FIELDS[3],
            PROFILE_FIELDS[4],
        ],
    );
}

#[test]
fn cuts_keep_either_the_last_profile_or_a_committed_empty_list() {
    let mut start = Image::default();
    seed(&mut start, 1);
    let mut completed = start.clone();
    Storage::new(Flash(&mut completed))
        .unwrap()
        .delete(PROFILE_FIELDS[0].0)
        .unwrap();
    for cut in 0..=start.power - completed.power {
        let mut image = start.clone();
        image.power = cut;
        image.exhaust_final_bit = true;
        let mut storage = Storage::new(Flash(&mut image)).unwrap();
        assert!(matches!(
            storage.delete(PROFILE_FIELDS[0].0),
            Err(storage::Error::Flash)
        ));
        image.power = usize::MAX;
        let mut storage = Storage::new(Flash(&mut image)).unwrap();
        let value = storage.load().unwrap();
        assert!(value.is_empty() || profiles(&value) == PROFILE_FIELDS[..1]);
        storage.delete(PROFILE_FIELDS[0].0).unwrap();
        assert_profiles(&mut image, &[]);
    }
    Storage::new(Flash(&mut completed))
        .unwrap()
        .save(profile(1))
        .unwrap();
    assert_profiles(&mut completed, &PROFILE_FIELDS[1..2]);
}

#[test]
fn keeps_an_unrecognized_record_while_loading_the_saved_profile() {
    let mut image = Image::default();
    seed(&mut image, 1);
    let inactive = if image.bytes[..SECTOR].iter().all(|&byte| byte == 0xff) {
        0
    } else {
        SECTOR
    };
    image.bytes[inactive..inactive + WORD].copy_from_slice(b"TWP2");
    let before = image.bytes;
    assert_profiles(&mut image, &PROFILE_FIELDS[..1]);
    let mut storage = Storage::new(Flash(&mut image)).unwrap();
    assert!(matches!(
        storage.save(profile(1)),
        Err(storage::Error::Contents)
    ));
    assert_eq!(image.bytes, before);
}

#[test]
fn replaces_a_damaged_committed_copy_after_falling_back() {
    let mut image = Image::default();
    seed(&mut image, 2);
    // The second save uses the first sector. Flip a generation bit and leave its CRC intact.
    image.bytes[WORD] ^= 1;
    let mut storage = Storage::new(Flash(&mut image)).unwrap();
    let fallback = storage.load().unwrap();
    let repaired = storage.save(profile(2)).unwrap();
    assert_eq!(
        (profiles(&fallback), profiles(&repaired)),
        (
            PROFILE_FIELDS[..1].to_vec(),
            vec![PROFILE_FIELDS[0], PROFILE_FIELDS[2]],
        )
    );
}

#[test]
fn alternates_erases_between_the_two_profile_sectors() {
    let mut image = Image::default();
    let mut storage = Storage::new(Flash(&mut image)).unwrap();
    for password in ["testpw07", "testpw06"].into_iter().cycle().take(8) {
        storage
            .save(Profile::new("Test Network 1", password).unwrap())
            .unwrap();
    }
    assert_eq!(image.erase_counts, [3, 3, 0]);
}

#[test]
fn profile_reads_and_unchanged_edits_need_no_program_or_erase() {
    let mut image = Image::default();
    seed(&mut image, 4);
    image.power = 0;
    let mut storage = Storage::new(Flash(&mut image)).unwrap();
    let _ = storage.load().unwrap();
    let _ = storage.save(profile(1)).unwrap();
    let _ = storage.delete(PROFILE_FIELDS[4].0).unwrap();
}

#[test]
fn cuts_preserve_committed_snapshot_and_allow_retry() {
    for previously_saved in 0..=3 {
        let mut start = Image::default();
        seed(&mut start, previously_saved);
        let mut completed = start.clone();
        Storage::new(Flash(&mut completed))
            .unwrap()
            .save(profile(previously_saved))
            .unwrap();
        let operation_count = start.power - completed.power;
        for reversed_erase in [false, true] {
            for cut in 0..=operation_count {
                let mut image = start.clone();
                image.power = cut;
                image.reversed_erase = reversed_erase;
                image.exhaust_final_bit = true;
                let mut storage = Storage::new(Flash(&mut image)).unwrap();
                assert!(
                    matches!(
                        storage.save(profile(previously_saved)),
                        Err(storage::Error::Flash)
                    ),
                    "expected synthetic cut: {previously_saved} saved, cut {cut}, reversed erase {reversed_erase}"
                );
                image.power = usize::MAX;
                let mut reboot = Storage::new(Flash(&mut image)).unwrap();
                let value = reboot.load().unwrap();
                let actual = profiles(&value);
                assert!(
                    actual == PROFILE_FIELDS[..previously_saved]
                        || actual == PROFILE_FIELDS[..=previously_saved],
                    "{previously_saved} saved, cut {cut}, reversed erase {reversed_erase}: {actual:?}"
                );
                reboot.save(profile(previously_saved)).unwrap_or_else(|error|
                    panic!("{previously_saved} saved, cut {cut}, reversed erase {reversed_erase}: {error:?}"));
                assert_profiles(&mut image, &PROFILE_FIELDS[..=previously_saved]);
            }
        }
    }
}

#[test]
fn permits_retry_after_power_cuts_during_first_boot_repeated_attempts() {
    let mut image = Image::default();
    // Tear both initial programs after a valid magic word and some body data,
    // then tear the erase needed before either slot can be reused.
    for cut in [WORD * 8 + 8, WORD * 8 + 8, WORD] {
        image.power = cut;
        let mut storage = Storage::new(Flash(&mut image)).unwrap();
        assert!(matches!(
            storage.save(profile(0)),
            Err(storage::Error::Flash)
        ));
    }
    image.power = usize::MAX;
    assert_profiles(&mut image, &[]);
    Storage::new(Flash(&mut image))
        .unwrap()
        .save(profile(0))
        .unwrap();
    assert_profiles(&mut image, &PROFILE_FIELDS[..1]);
}
