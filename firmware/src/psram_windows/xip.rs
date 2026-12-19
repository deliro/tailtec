use core::{hint::black_box, ptr::with_exposed_provenance};

use esp_hal::peripherals::MMU_TABLE;

use super::{DROM_START, MMU_PAGE_BYTES, USED_BYTES};

const FLASH_MAPPED_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy)]
struct Mapping {
    first_flash_page: usize,
    first_psram_page: u16,
    first_shadow_alias: usize,
    pages: usize,
}

#[derive(Clone, Copy)]
struct Range {
    start: usize,
    end: usize,
}

#[derive(Debug)]
enum Failure {
    RawRead,
    FlashAlias,
    PsramShadow,
    Remap,
}

impl Range {
    #[allow(
        unsafe_code,
        reason = "The direct-boot linker supplies aligned addresses for flash-mapped text and rodata."
    )]
    fn linked() -> Option<Self> {
        unsafe extern "C" {
            static _tailtec_xip_start: u32;
            static _tailtec_xip_end: u32;
        }

        let start = (&raw const _tailtec_xip_start).addr();
        let end = (&raw const _tailtec_xip_end).addr();
        let (first, last) = (start.checked_sub(DROM_START)?, end.checked_sub(DROM_START)?);
        if first == 0
            || first >= last
            || last > FLASH_MAPPED_BYTES
            || !first.is_multiple_of(MMU_PAGE_BYTES)
            || !last.is_multiple_of(MMU_PAGE_BYTES)
        {
            return None;
        }
        let first = first / MMU_PAGE_BYTES;
        let last = last / MMU_PAGE_BYTES;
        if !MMU_TABLE::regs()
            .entry_iter()
            .skip(first)
            .take(last.saturating_sub(first))
            .zip(first..last)
            .all(|(entry, physical)| usize::try_from(entry.read().bits()) == Ok(physical))
        {
            return None;
        }
        Some(Self { start, end })
    }

    const fn bytes(self) -> usize {
        self.end.saturating_sub(self.start)
    }
}

pub(super) fn relocate(arena: &'static mut [u8]) -> &'static mut [u8] {
    let Some(source) = Range::linked() else {
        esp_println::println!("TAILTEC XIP flash mapping unsupported");
        return arena;
    };
    let split = arena.len().saturating_sub(source.bytes());
    if split < USED_BYTES || !split.is_multiple_of(MMU_PAGE_BYTES) {
        esp_println::println!("TAILTEC XIP insufficient spare PSRAM");
        return arena;
    }
    let Ok(first_psram_page) = u16::try_from(split / MMU_PAGE_BYTES) else {
        return arena;
    };
    let (network, shadow) = arena.split_at_mut(split);
    let first_shadow_alias = shadow.as_mut_ptr().addr().saturating_sub(DROM_START) / MMU_PAGE_BYTES;
    let mapping = Mapping {
        first_shadow_alias,
        first_flash_page: source.start.saturating_sub(DROM_START) / MMU_PAGE_BYTES,
        first_psram_page,
        pages: source.bytes() / MMU_PAGE_BYTES,
    };
    let relocated = critical_section::with(|_| {
        let checksum = prepare_image(source, shadow)?;
        if remap_and_verify(mapping, source, checksum) {
            Ok(())
        } else {
            Err(Failure::Remap)
        }
    });
    if let Err(failure) = relocated {
        esp_println::println!("TAILTEC XIP verification failed {:?}, using flash", failure);
        return network;
    }
    esp_println::println!(
        "TAILTEC XIP verified bytes={} flash_page={} psram_page={}",
        source.bytes(),
        mapping.first_flash_page,
        mapping.first_psram_page,
    );
    network
}

#[allow(
    unsafe_code,
    reason = "Read the original flash image and copy it only into exclusive, unused PSRAM."
)]
fn prepare_image(source: Range, shadow: &'static mut [u8]) -> Result<u32, Failure> {
    unsafe extern "C" {
        fn _esp_rom_spiflash_read(address: u32, output: *mut u32, size: i32) -> u32;
        fn Cache_WriteBack_All();
        fn Cache_Invalidate_DCache_All();
    }

    const BLOCK_BYTES: usize = 512;
    const ROM_READ_BYTES: i32 = 512;
    let mut raw = [0u32; BLOCK_BYTES / size_of::<u32>()];

    // SAFETY: The linker bounds were checked against the direct-boot DROM
    // window and every member page was verified as a linear flash mapping.
    let original = unsafe {
        core::slice::from_raw_parts(with_exposed_provenance::<u8>(source.start), source.bytes())
    };
    let mut physical_offset = source.start.saturating_sub(DROM_START);
    for flash_block in original.chunks_exact(BLOCK_BYTES) {
        let address = u32::try_from(physical_offset).map_err(|_| Failure::RawRead)?;
        // SAFETY: The ROM reads one aligned block from inside the validated
        // image into the aligned stack buffer, using SPI1 instead of DROM.
        if unsafe { _esp_rom_spiflash_read(address, raw.as_mut_ptr(), ROM_READ_BYTES) } != 0 {
            return Err(Failure::RawRead);
        }
        for (word, bytes) in raw.iter().zip(flash_block.chunks_exact(size_of::<u32>())) {
            if word.to_le_bytes() != bytes {
                return Err(Failure::FlashAlias);
            }
        }
        physical_offset = physical_offset.saturating_add(BLOCK_BYTES);
    }
    shadow.copy_from_slice(original);

    // SAFETY: Before publishing the arena, write back its dirty lines and
    // invalidate DCache so validation observes PSRAM, not the just-written cache.
    unsafe {
        Cache_WriteBack_All();
        Cache_Invalidate_DCache_All();
    }
    for offset in (0..source.bytes()).step_by(size_of::<u32>()) {
        let flash = with_exposed_provenance::<u32>(source.start.saturating_add(offset));
        let copy = with_exposed_provenance::<u32>(shadow.as_ptr().addr().saturating_add(offset));
        // SAFETY: Both ranges are word aligned, validated and initialized. The
        // read must observe the external copy after write-back and invalidation.
        if unsafe { flash.read_volatile() != copy.read_volatile() } {
            return Err(Failure::PsramShadow);
        }
    }
    Ok(checksum_at(source.start, source.bytes()))
}

#[derive(Clone, Copy)]
enum Medium {
    Flash,
    Psram,
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "The shared instruction/data MMU changes while both caches are stopped."
)]
fn remap(mapping: Mapping, medium: Medium) -> bool {
    unsafe extern "C" {
        fn rom_Cache_Suspend_ICache() -> u32;
        fn rom_Cache_Suspend_DCache() -> u32;
        fn Cache_Resume_ICache(state: u32);
        fn Cache_Resume_DCache(state: u32);
        fn Cache_Invalidate_ICache_All();
        fn Cache_Invalidate_DCache_All();
    }

    // SAFETY: Only CPU0 runs, interrupts are masked, and all instructions,
    // MMU register addresses and saved cache state reside in IRAM/stack/ROM.
    unsafe {
        let i_auto = rom_Cache_Suspend_ICache();
        let d_auto = rom_Cache_Suspend_DCache();
        let entries = MMU_TABLE::regs()
            .entry_iter()
            .skip(mapping.first_flash_page)
            .take(mapping.pages);

        // Entry bit 15 selects external SRAM instead of the SPI flash chip.
        let flash_page = u32::try_from(mapping.first_flash_page).unwrap_or_default();
        let psram_page = u32::from(mapping.first_psram_page) | 0x8000;
        let first = match medium {
            Medium::Flash => flash_page,
            Medium::Psram => psram_page,
        };
        for (entry, physical) in entries.zip(first..) {
            entry.write(|w| w.bits(physical));
        }
        // Remove the writable shadow alias while it contains active IROM.
        // On rollback restore its pre-trial PSRAM mapping.
        let shadow = MMU_TABLE::regs()
            .entry_iter()
            .skip(mapping.first_shadow_alias)
            .take(mapping.pages);
        for (entry, physical) in shadow.zip(psram_page..) {
            let value = match medium {
                Medium::Flash => physical,
                Medium::Psram => physical | 0x4000,
            };
            entry.write(|w| w.bits(value));
        }
        let installed = MMU_TABLE::regs()
            .entry_iter()
            .skip(mapping.first_flash_page)
            .take(mapping.pages)
            .zip(first..)
            .all(|(entry, physical)| entry.read().bits() == physical);
        Cache_Resume_DCache(d_auto);
        Cache_Invalidate_DCache_All();
        Cache_Resume_ICache(i_auto);
        Cache_Invalidate_ICache_All();
        installed
    }
}

#[esp_hal::ram]
fn remap_and_verify(mapping: Mapping, source: Range, checksum: u32) -> bool {
    const INPUT: u32 = 0x4ab5_2739;
    let expected = probe(black_box(INPUT));
    let valid = remap(mapping, Medium::Psram)
        && checksum_at(source.start, source.bytes()) == checksum
        && probe(black_box(INPUT)) == expected;
    if valid {
        return true;
    }
    if remap(mapping, Medium::Flash) {
        return false;
    }

    // A failed hardware rollback cannot safely return to application text.
    // The startup watchdog resets the system to ROM's original flash mapping.
    loop {
        core::hint::spin_loop();
    }
}

#[inline(never)]
#[allow(
    unsafe_code,
    reason = "Prevent folding an IROM/DROM verification probe."
)]
fn probe(input: u32) -> u32 {
    static KEY: u32 = 0x85e2_3061;
    // SAFETY: KEY is initialized, static and read-only.
    input.rotate_left(13) ^ unsafe { (&raw const KEY).read_volatile() }
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "Observe actual reads from the initialized and validated flash/PSRAM mappings."
)]
fn checksum_at(start: usize, bytes: usize) -> u32 {
    let mut checksum: u32 = 0;
    for offset in (0..bytes).step_by(size_of::<u32>()) {
        let word = with_exposed_provenance::<u32>(start.saturating_add(offset));
        // SAFETY: The caller established the word-aligned, readable range.
        checksum =
            checksum.rotate_left(5).wrapping_mul(0x9e37_79b1) ^ unsafe { word.read_volatile() };
    }
    checksum
}
