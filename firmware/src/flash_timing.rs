#[cfg(feature = "xiao-flash-dio80")]
pub mod dio80;

use esp_hal::peripherals::{EFUSE, EXTMEM, SPI0, SPI1, SYSTEM};
use esp_storage::FlashStorage;

use crate::flash_layout::{FLASH_END, MARKER_START, validate};

const DIO: u32 = 2;
const DIVIDE_BY_TWO: u32 = 0x0001_0001;
const PROBE_0: u32 = 0x4037_fabd;
const PROBE_1: u32 = 0x88e5_7c19;
const PROBE_2: u32 = 0xaf63_1e45;
const PROBE_3: u32 = 0x597a_0cd2;

#[repr(align(32))]
struct Probe([u32; 4]);

static MAPPED_PROBE: Probe = Probe([PROBE_0, PROBE_1, PROBE_2, PROBE_3]);

#[allow(
    unsafe_code,
    reason = "Read and switch the ESP32-S3 ROM-controlled flash buses during single-core startup."
)]
unsafe extern "C" {
    fn esp_rom_efuse_get_flash_gpio_info() -> u32;
    fn rom_Cache_Suspend_ICache() -> u32;
    fn rom_Cache_Suspend_DCache() -> u32;
    fn Cache_Resume_ICache(autoload: u32);
    fn Cache_Resume_DCache(autoload: u32);
    fn Cache_Invalidate_DCache_All();
    fn Cache_Invalidate_Addr(address: u32, size: u32) -> u32;
    fn _esp_rom_spiflash_read(address: u32, output: *mut u32, size: i32) -> u32;
    fn SPIMasterReadModeCnfig(mode: u32) -> u32;
    fn spi_common_set_dummy_output(mode: u32);
    static rom_spiflash_legacy_data: *const u8;
}

pub fn optimize(flash: &mut FlashStorage<'_>) -> bool {
    validate(flash).is_ok() && critical_section::with(|_| configure())
}

#[cfg(feature = "xiao-psram-windows")]
pub fn verify_dio40(flash: &mut FlashStorage<'_>) -> bool {
    let spi0 = SPI0::regs();
    let spi1 = SPI1::regs();
    spi0.ctrl().read().fread_dio().bit()
        && spi1.ctrl().read().fread_dio().bit()
        && spi0.core_clk_sel().read().core_clk_sel().bits() == 0
        && spi0.clock().read().bits() == DIVIDE_BY_TWO
        && spi1.clock().read().bits() == DIVIDE_BY_TWO
        && validate(flash).is_ok()
        && mapped_probe_matches()
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "Only ROM and IRAM run while the caches are suspended; all saved registers reside in stack RAM."
)]
fn configure() -> bool {
    let efuse = EFUSE::regs().rd_repeat_data3().read();
    let spi0 = SPI0::regs();
    let spi1 = SPI1::regs();
    let app_cpu = SYSTEM::regs().core_1_control_0().read();
    // SAFETY: The initialized ROM reads the default flash-pad eFuses.
    let default_flash_pads = unsafe { esp_rom_efuse_get_flash_gpio_info() } == 0;
    if efuse.flash_type().bit_is_set()
        || efuse.flash_ecc_en().bit_is_set()
        || spi0.core_clk_sel().read().core_clk_sel().bits() != 0
        || (app_cpu.control_core_1_clkgate_en().bit_is_set()
            && app_cpu.control_core_1_runstall().bit_is_clear()
            && app_cpu.control_core_1_reseting().bit_is_clear())
        || !default_flash_pads
        || !rom_uses_default_dummy_cycles()
    {
        return false;
    }

    let Some(before) = settings_fingerprint() else {
        return false;
    };
    let old_config = Config::read();

    let extmem = EXTMEM::regs();
    loop {
        let cache = extmem.cache_state().read();
        if cache.icache_state().bits() == 1 && cache.dcache_state().bits() == 1 {
            break;
        }
    }

    // The established Heltec configuration uses the default 80 MHz parent.
    // The DIO shim adjusts controller phase registers only. In the S3 rev0 ROM,
    // the public config_readmode can also change the flash device status.
    // SAFETY: Started before RTOS/radio, CPU1 is stopped and interrupts are
    // masked. The suspended interval uses only ROM, IRAM and stack SRAM.
    let (i_auto, d_auto, selected) = unsafe {
        let i_auto = rom_Cache_Suspend_ICache();
        let d_auto = rom_Cache_Suspend_DCache();
        wait_for_spi();
        spi0.clock().write(|w| w.bits(DIVIDE_BY_TWO));
        spi1.clock().write(|w| w.bits(DIVIDE_BY_TWO));
        let result = SPIMasterReadModeCnfig(DIO);
        spi_common_set_dummy_output(DIO);
        let selected = result == 0
            && spi0.ctrl().read().fread_dio().bit()
            && spi1.ctrl().read().fread_dio().bit()
            && spi0.clock().read().bits() == DIVIDE_BY_TWO
            && spi1.clock().read().bits() == DIVIDE_BY_TWO;
        (i_auto, d_auto, selected)
    };

    if selected && settings_fingerprint() == Some(before) {
        // SAFETY: DCache's original state belongs to this invocation. The
        // controller is idle and matches the selected DIO configuration.
        unsafe { Cache_Resume_DCache(d_auto) };
        if mapped_probe_matches() {
            // SAFETY: Both flash read paths matched their reference checks.
            unsafe { Cache_Resume_ICache(i_auto) };
            return true;
        }
        // SAFETY: Suspend DCache again before restoring the previous SPI state.
        unsafe { rom_Cache_Suspend_DCache() };
    }
    wait_for_spi();
    old_config.restore();
    // SAFETY: Controllers have their original values and the saved cache
    // states belong to the current suspension.
    unsafe {
        Cache_Resume_DCache(d_auto);
        Cache_Invalidate_DCache_All();
        Cache_Resume_ICache(i_auto);
    }
    false
}

#[esp_hal::ram]
fn wait_for_spi() {
    while SPI0::regs().fsm().read().st().bits() != 0 || SPI1::regs().fsm().read().st().bits() != 0 {
    }
}

#[allow(
    unsafe_code,
    reason = "The pinned ESP32-S3 ROM places its 24-byte flash chip descriptor and two dummy-byte values in reserved RAM."
)]
fn rom_uses_default_dummy_cycles() -> bool {
    // SAFETY: The exported pointer is read from ROM-owned RAM. Its target
    // and both offsets are checked against that reserved region.
    unsafe {
        let descriptor = (&raw const rom_spiflash_legacy_data).read_volatile();
        (0x3fce_b710..=0x3fce_ffe6).contains(&descriptor.addr())
            && descriptor.addr().trailing_zeros() >= 2
            && descriptor.add(24).read_volatile() == 0
            && descriptor.add(25).read_volatile() == 0
    }
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "ROM reads initialized flash into an aligned private stack buffer without writes."
)]
pub fn settings_fingerprint() -> Option<u32> {
    const BLOCK_BYTES: u32 = 256;
    let mut block = [0u32; (BLOCK_BYTES / 4) as usize];
    let mut hash = 0u32;
    for address in (MARKER_START..FLASH_END).step_by(BLOCK_BYTES as usize) {
        // SAFETY: The offsets and length are 4-byte aligned, the read is
        // within the validated geometry and block is an initialized RAM buffer.
        if unsafe { _esp_rom_spiflash_read(address, block.as_mut_ptr(), BLOCK_BYTES.cast_signed()) }
            != 0
        {
            return None;
        }
        for &word in &block {
            hash = hash.rotate_left(5).wrapping_mul(0x9e37_79b1) ^ word;
        }
    }
    Some(hash)
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "Observe genuine cached DROM reads instead of the constant folded source."
)]
pub fn mapped_probe_matches() -> bool {
    let probe = MAPPED_PROBE.0.as_ptr();
    // SAFETY: Each word is inside the aligned, fixed-size DROM sentinel.
    invalidate_mapped_probe()
        && unsafe {
            probe.read_volatile() == PROBE_0
                && probe.add(1).read_volatile() == PROBE_1
                && probe.add(2).read_volatile() == PROBE_2
                && probe.add(3).read_volatile() == PROBE_3
        }
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "Invalidate the occupied DROM cache line while DCache is enabled."
)]
fn invalidate_mapped_probe() -> bool {
    let Ok(address) = u32::try_from(MAPPED_PROBE.0.as_ptr().addr()) else {
        return false;
    };
    // SAFETY: The 32-byte aligned probe lives in DROM and occupies one
    // complete 32-byte line. DCache is active at each call.
    unsafe { Cache_Invalidate_Addr(address, 32) == 0 }
}

// The rev0 DIO ROM path alters CTRL on both controllers and the cached read
// command/phase on SPI0. RDSR in Wait_SPI_Idle uses the SPI1 command registers.
struct Config {
    spi0_ctrl: u32,
    spi0_clock: u32,
    spi0_user: u32,
    spi0_user1: u32,
    spi0_user2: u32,
    spi1_ctrl: u32,
    spi1_clock: u32,
    spi1_user: u32,
    spi1_user1: u32,
    spi1_user2: u32,
}

impl Config {
    fn read() -> Self {
        let spi0 = SPI0::regs();
        let spi1 = SPI1::regs();
        Self {
            spi0_ctrl: spi0.ctrl().read().bits(),
            spi0_clock: spi0.clock().read().bits(),
            spi0_user: spi0.user().read().bits(),
            spi0_user1: spi0.user1().read().bits(),
            spi0_user2: spi0.user2().read().bits(),
            spi1_ctrl: spi1.ctrl().read().bits(),
            spi1_clock: spi1.clock().read().bits(),
            spi1_user: spi1.user().read().bits(),
            spi1_user1: spi1.user1().read().bits(),
            spi1_user2: spi1.user2().read().bits(),
        }
    }

    #[esp_hal::ram]
    #[allow(
        unsafe_code,
        reason = "Restore previously read register values while both caches are stopped."
    )]
    fn restore(&self) {
        let spi0 = SPI0::regs();
        let spi1 = SPI1::regs();
        // SAFETY: This is the previous controller state, recorded during
        // this call. Both caches and interrupts remain suspended.
        unsafe {
            spi0.clock().write(|w| w.bits(self.spi0_clock));
            spi1.clock().write(|w| w.bits(self.spi1_clock));
            spi0.ctrl().write(|w| w.bits(self.spi0_ctrl));
            spi0.user().write(|w| w.bits(self.spi0_user));
            spi0.user1().write(|w| w.bits(self.spi0_user1));
            spi0.user2().write(|w| w.bits(self.spi0_user2));
            spi1.ctrl().write(|w| w.bits(self.spi1_ctrl));
            spi1.user().write(|w| w.bits(self.spi1_user));
            spi1.user1().write(|w| w.bits(self.spi1_user1));
            spi1.user2().write(|w| w.bits(self.spi1_user2));
        }
    }
}
