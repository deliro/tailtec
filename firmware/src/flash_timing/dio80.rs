use core::ptr::with_exposed_provenance;

use esp_hal::peripherals::{MMU_TABLE, SPI0, SPI1};
use esp_hal::xtensa_lx::timer::get_cycle_count;

use super::{
    _esp_rom_spiflash_read, Cache_Invalidate_DCache_All, Cache_Resume_DCache, Cache_Resume_ICache,
    DIVIDE_BY_TWO, rom_Cache_Suspend_DCache, rom_Cache_Suspend_ICache, wait_for_spi,
};

const DROM_START: usize = 0x3c00_0000;
const DROM_BYTES: usize = 4 * 1024 * 1024;
const PAGE_BYTES: usize = 64 * 1024;
const FLASH_BYTES: usize = 8 * 1024 * 1024;
const GIGADEVICE_64_MBIT: u32 = 0x0017_40c8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Trial {
    Unsupported,
    ReadFailed,
    Verified {
        cycles_40: u32,
        cycles_selected: u32,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReadMode {
    DualIo,
    #[cfg(feature = "xiao-flash-qio80")]
    QuadIo,
}

impl ReadMode {
    const fn label(self) -> &'static str {
        match self {
            Self::DualIo => "DIO80",
            #[cfg(feature = "xiao-flash-qio80")]
            Self::QuadIo => {
                if cfg!(feature = "xiao-flash-qio40") {
                    "QIO40"
                } else {
                    "QIO80"
                }
            }
        }
    }

    const fn clock_mhz(self) -> u32 {
        match self {
            Self::DualIo => 80,
            #[cfg(feature = "xiao-flash-qio80")]
            Self::QuadIo => {
                if cfg!(feature = "xiao-flash-qio40") {
                    40
                } else {
                    80
                }
            }
        }
    }
}

pub fn cached_mode() -> (&'static str, u32) {
    let spi0 = SPI0::regs();
    let label = if spi0.ctrl().read().fread_qio().bit() {
        "QIO"
    } else {
        "DIO"
    };
    let mhz = if spi0.clock().read().clk_equ_sysclk().bit() {
        80
    } else {
        40
    };
    (label, mhz)
}

#[cfg(feature = "xiao-flash-qio80")]
pub fn preferred_mode(jedec: Option<u32>) -> ReadMode {
    #[cfg(feature = "xiao-flash-qio80")]
    if jedec == Some(GIGADEVICE_64_MBIT) {
        let status = critical_section::with(|_| quad_status());
        esp_println::println!("TAILTEC FLASH QUAD status2={:x?}", status);
        if status.is_some_and(|s| s & (1 << 1) != 0) {
            return ReadMode::QuadIo;
        }
    }
    ReadMode::DualIo
}

#[cfg(feature = "xiao-flash-qio80")]
#[allow(
    unsafe_code,
    reason = "The ROM sends the GigaDevice read-status-2 opcode."
)]
fn quad_status() -> Option<u32> {
    unsafe extern "C" {
        fn esp_rom_spiflash_read_user_cmd(output: *mut u32, command: u8) -> u32;
    }
    let mut status = 0;
    // SAFETY: SPI1 is idle, prior to PSRAM/radio/RTOS, and interrupts are
    // masked. Opcode 0x35 only reads SR2. The ROM writes the result in SRAM.
    if unsafe { esp_rom_spiflash_read_user_cmd(&raw mut status, 0x35) } == 0 {
        Some(status)
    } else {
        None
    }
}

pub fn try_enable(jedec: Option<u32>, mode: ReadMode) {
    let trial = critical_section::with(|_| validate_and_switch(jedec, mode));
    report(mode, trial);
    #[cfg(feature = "xiao-flash-qio80")]
    if mode == ReadMode::QuadIo && trial == Trial::ReadFailed {
        let fallback = critical_section::with(|_| validate_and_switch(jedec, ReadMode::DualIo));
        report(ReadMode::DualIo, fallback);
    }
}

fn report(mode: ReadMode, trial: Trial) {
    match trial {
        Trial::Unsupported => {
            esp_println::println!("TAILTEC FLASH CACHE {} unsupported", mode.label());
        }
        Trial::ReadFailed => {
            esp_println::println!("TAILTEC FLASH CACHE {} rolled back", mode.label());
        }
        Trial::Verified {
            cycles_40,
            cycles_selected,
        } => esp_println::println!(
            "TAILTEC FLASH CACHE {} bytes={} cold_cycles_40={} cold_cycles_selected={}",
            mode.label(),
            DROM_BYTES,
            cycles_40,
            cycles_selected,
        ),
    }
}

/// Sample the flash with the original ROM SPI1 command and dummy settings.
pub fn flash_id() -> Option<u32> {
    critical_section::with(|_| {
        let spi1 = SPI1::regs();
        spi1.cmd().write(|w| w.flash_rdid().set_bit());
        let start = get_cycle_count();
        while spi1.cmd().read().flash_rdid().bit() {
            if get_cycle_count().wrapping_sub(start) > 24_000 {
                return None;
            }
        }
        Some(spi1.w(0).read().buf().bits() & 0x00ff_ffff)
    })
}

fn validate_and_switch(jedec: Option<u32>, mode: ReadMode) -> Trial {
    // The divider-1 flash trial requires the 80 MHz MSPI parent. A
    // calibrated 80 MHz Octal PSRAM uses a 160 MHz parent instead.
    if SPI0::regs().core_clk_sel().read().core_clk_sel().bits() != 0 {
        return Trial::Unsupported;
    }
    let sram_clock = SPI0::regs().sram_clk().read().bits();
    let first_mismatch = MMU_TABLE::regs()
        .entry_iter()
        .take(DROM_BYTES / PAGE_BYTES)
        .zip(0_u32..)
        .map(|(entry, physical_page)| (entry.read().bits(), physical_page))
        .find(|(actual, expected)| actual != expected);
    esp_println::println!(
        "TAILTEC FLASH CACHE DIO80 check sram_clock=0x{:08x} jedec={:x?} mmu_mismatch={:x?}",
        sram_clock,
        jedec,
        first_mismatch,
    );
    if sram_clock != DIVIDE_BY_TWO || jedec != Some(GIGADEVICE_64_MBIT) || first_mismatch.is_some()
    {
        return Trial::Unsupported;
    }
    let Some(raw) = raw_flash_pass() else {
        return Trial::ReadFailed;
    };
    switch(raw, mode)
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "The ROM runs with caches suspended and only SPI0's volatile flash divider changes."
)]
fn switch(raw: FlashPass, mode: ReadMode) -> Trial {
    unsafe extern "C" {
        fn Cache_Invalidate_ICache_All();
    }

    let spi0 = SPI0::regs();
    #[cfg(feature = "xiao-flash-qio80")]
    let original = super::Config::read();
    let (before, cycles_40) = cold_flash_pass();
    // SAFETY: The caller runs prior to radio/RTOS, masks interrupts, and
    // verifies the 40 MHz flash/PSRAM setup. No PSRAM memory has been written.
    let i_auto = unsafe { rom_Cache_Suspend_ICache() };
    // SAFETY: Same suspended-cache protocol as the startup DIO configuration.
    let d_auto = unsafe { rom_Cache_Suspend_DCache() };
    wait_for_spi();
    // The parent runs at 80 MHz. The direct clock selection is the divider-1
    // setting used by esp-hal. SPI1 remains at 40 MHz for ROM reads and writes.
    if mode.clock_mhz() == 80 {
        spi0.clock().modify(|_, w| w.clk_equ_sysclk().set_bit());
    }
    #[cfg(feature = "xiao-flash-qio80")]
    if mode == ReadMode::QuadIo {
        select_quad();
    }
    // SAFETY: The clock register is set and idle before resuming the saved state.
    unsafe { Cache_Resume_DCache(d_auto) };
    let (after, cycles_selected) = cold_flash_pass();
    let ctrl = spi0.ctrl().read();
    let line_mode_matches = match mode {
        ReadMode::DualIo => ctrl.fread_dio().bit(),
        #[cfg(feature = "xiao-flash-qio80")]
        ReadMode::QuadIo => ctrl.fread_qio().bit(),
    };
    let clock = spi0.clock().read();
    let clock_matches = if mode.clock_mhz() == 80 {
        clock.clk_equ_sysclk().bit()
    } else {
        clock.bits() == DIVIDE_BY_TWO
    };
    let accepted = before == raw.mapped_checksum
        && before == after
        && cycles_selected < cycles_40
        && clock_matches
        && line_mode_matches
        && SPI1::regs().clock().read().bits() == DIVIDE_BY_TWO
        && spi0.sram_clk().read().bits() == DIVIDE_BY_TWO
        && raw_flash_pass() == Some(raw);

    if !accepted {
        // SAFETY: Discard any affected cache lines while restoring the previous
        // divider. The CPU still executes from IRAM and CPU1 remains stopped.
        unsafe {
            rom_Cache_Suspend_DCache();
            wait_for_spi();
            #[cfg(not(feature = "xiao-flash-qio80"))]
            spi0.clock().write(|w| w.bits(DIVIDE_BY_TWO));
            #[cfg(feature = "xiao-flash-qio80")]
            original.restore();
            Cache_Resume_DCache(d_auto);
            Cache_Invalidate_DCache_All();
        }
    }
    // SAFETY: The cache is resumed with the saved state. All future instruction
    // fetches need to use the clock setting validated by the cold DROM pass.
    unsafe {
        Cache_Resume_ICache(i_auto);
        Cache_Invalidate_ICache_All();
    }

    if accepted {
        Trial::Verified {
            cycles_40,
            cycles_selected,
        }
    } else {
        Trial::ReadFailed
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FlashPass {
    mapped_checksum: u32,
    total_checksum: u32,
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "The ROM reads initialized SPI1 flash into an aligned stack buffer."
)]
fn raw_flash_pass() -> Option<FlashPass> {
    const BLOCK_BYTES: usize = 512;
    const ROM_READ_BYTES: i32 = 512;
    let mut buffer = [0u32; BLOCK_BYTES / size_of::<u32>()];
    let mut total_checksum: u32 = 0;
    let mut mapped_checksum = 0;
    for offset in (0..FLASH_BYTES).step_by(BLOCK_BYTES) {
        let address = u32::try_from(offset).ok()?;
        // SAFETY: The caller has validated the 8 MiB flash layout, and this
        // bounded range remains inside it. The ROM writes exactly one block.
        if unsafe { _esp_rom_spiflash_read(address, buffer.as_mut_ptr(), ROM_READ_BYTES) } != 0 {
            return None;
        }
        for word in &buffer {
            total_checksum = total_checksum.rotate_left(5).wrapping_mul(0x9e37_79b1) ^ word;
        }
        if offset == DROM_BYTES.saturating_sub(BLOCK_BYTES) {
            mapped_checksum = total_checksum;
        }
    }
    Some(FlashPass {
        mapped_checksum,
        total_checksum,
    })
}

#[cfg(feature = "xiao-flash-qio80")]
#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "The ROM cache-mode helper only selects SPI0 cached command and phases."
)]
fn select_quad() {
    unsafe extern "C" {
        fn spi_cache_mode_switch(mode_bits: u32);
    }
    let spi0 = SPI0::regs();
    spi0.ctrl()
        .modify(|_, w| w.fread_dio().clear_bit().fread_qio().set_bit());
    // SAFETY: Single CPU, masked interrupts, both caches suspended. The
    // controller is idle and the QE bit was already enabled before this run.
    // The pinned S3 ROM selects the EBh command and its address/dummy phases
    // using QIO/FASTRD bits. It does not execute a flash-device command.
    unsafe { spi_cache_mode_switch(spi0.ctrl().read().bits()) };
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "Use validated read-only DROM mappings and observe uncached flash fills."
)]
fn cold_flash_pass() -> (u32, u32) {
    // SAFETY: DCache is running and the CPU has not written PSRAM. All
    // affected flash and PSRAM cache lines are clean.
    unsafe { Cache_Invalidate_DCache_All() };
    let start = get_cycle_count();
    let mut checksum = 0u32;
    for offset in (0..DROM_BYTES).step_by(size_of::<u32>()) {
        let p = with_exposed_provenance::<u32>(DROM_START.wrapping_add(offset));
        // SAFETY: The caller verifies every MMU page in this 4 MiB aligned
        // read-only range. This reads controller-mapped flash using SPI0.
        let word = unsafe { p.read_volatile() };
        checksum = checksum.rotate_left(5).wrapping_mul(0x9e37_79b1) ^ word;
    }
    (checksum, get_cycle_count().wrapping_sub(start))
}
