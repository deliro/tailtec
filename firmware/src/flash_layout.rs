use embassy_time::{Duration, Timer};
use esp_storage::{FlashStorage, FlashStorageError};

// The direct-boot linker confines the image to the first 4 MiB. The USB
// installer writes the layout marker into a separate sector after checking
// the 8 MiB flash layout. The original identity and profile offsets are kept.
pub const MARKER_START: u32 = 0x007f_c000;
const MARKER: [u8; 16] = *b"TailtecS3Direct1";
const FLASH_CAPACITY: usize = 0x0080_0000;

pub const IDENTITY_START: u32 = 0x007f_d000;
pub const PROFILES_START: u32 = 0x007f_e000;
pub const PROFILES_SECOND_SECTOR: u32 = 0x007f_f000;
pub const FLASH_END: u32 = 0x0080_0000;

#[repr(C, align(4))]
struct AlignedMarker([u8; MARKER.len()]);

#[derive(Clone, Copy, Debug)]
pub enum ReadError {
    Transient,
    Permanent,
}

impl From<FlashStorageError> for ReadError {
    fn from(error: FlashStorageError) -> Self {
        if matches!(
            error,
            FlashStorageError::IoError | FlashStorageError::IoTimeout
        ) {
            Self::Transient
        } else {
            Self::Permanent
        }
    }
}

pub enum LayoutError {
    Invalid,
    Read(ReadError),
}

pub fn validate(flash: &mut FlashStorage<'_>) -> Result<(), LayoutError> {
    if flash.capacity() != FLASH_CAPACITY {
        return Err(LayoutError::Invalid);
    }
    let mut marker = AlignedMarker([0; MARKER.len()]);
    flash
        .read_nor(MARKER_START, &mut marker.0)
        .map_err(|error| LayoutError::Read(error.into()))?;
    if marker.0 != MARKER {
        return Err(LayoutError::Invalid);
    }
    Ok(())
}

pub async fn retry_reads<S, T>(mut state: S, read: impl Fn(S) -> Result<T, S>) -> T {
    const INITIAL_DELAY: Duration = Duration::from_millis(100);
    const MAX_DELAY: Duration = Duration::from_secs(5);

    let mut delay = INITIAL_DELAY;
    loop {
        match read(state) {
            Ok(value) => return value,
            Err(retry) => state = retry,
        }
        Timer::after(delay).await;
        delay = delay.checked_mul(2).unwrap_or(MAX_DELAY).min(MAX_DELAY);
    }
}

#[cfg(target_arch = "xtensa")]
#[allow(
    unsafe_code,
    reason = "The ESP32-S3 ROM owns the legacy flash descriptor."
)]
pub fn prepare_rom_geometry(flash: &FlashStorage<'_>) {
    const CAPACITY: u32 = 0x0080_0000;

    // esp_rom_spiflash_legacy_data_t begins with esp_rom_spiflash_chip_t.
    // ESP-IDF's ESP32-S3 bootloader_flash_update_size updates this chip_size.
    #[repr(C)]
    struct RomFlashChip {
        device_id: u32,
        chip_size: u32,
        block_size: u32,
        sector_size: u32,
        page_size: u32,
        status_mask: u32,
    }

    unsafe extern "C" {
        static rom_spiflash_legacy_data: *mut RomFlashChip;
    }

    // On Heltec, direct boot leaves a 2 MiB ROM bound on the 8 MiB chip.
    // esp-storage reports the independent JEDEC capacity on ESP32-S3.
    if flash.capacity() != FLASH_CAPACITY {
        return;
    }

    critical_section::with(|_| {
        // SAFETY: ESP32-S3 exports the pointer to its initialized flash descriptor
        // and the public ROM header places chip_size after device_id. The application
        // uses CPU0 for flash access and interrupts are masked here. The exact 8 MiB
        // hardware RDID gives the replacement bound. All other ROM fields are preserved.
        unsafe {
            let chip = (&raw const rom_spiflash_legacy_data).read_volatile();
            // Limit the aligned 24-byte descriptor to ROM-owned SRAM, between
            // the CPU0 stack start and the end of the ROM SRAM region.
            if !(0x3fce_b710..=0x3fce_ffe8).contains(&chip.addr()) || !chip.is_aligned() {
                return;
            }
            let size = &raw mut (*chip).chip_size;
            let previous = size.read_volatile();
            if previous >= CAPACITY {
                return;
            }
            let block = (&raw const (*chip).block_size).read_volatile();
            let sector = (&raw const (*chip).sector_size).read_volatile();
            let page = (&raw const (*chip).page_size).read_volatile();
            // Geometry used by ESP-IDF's ESP32-S3 bootloader and by esp-storage.
            if (block, sector, page) == (0x10000, 0x1000, 0x100) {
                size.write_volatile(CAPACITY);
            }
        }
    });
}
