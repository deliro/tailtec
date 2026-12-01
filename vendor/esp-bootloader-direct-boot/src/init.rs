//! Hardware setup before the ESP32-S3 ESP-HAL runtime starts.

#[esp_hal::ram]
pub fn prepare_flash() {
    disable_flashboot_watchdog();
    unlock_flash();
}

/// The ROM arms the MWDT of TIMG0 in flash-boot mode. `esp_hal::init` only clears `wdt_en`, which
/// does not stop it while `wdt_flashboot_mod_en` is set.
///
/// See <https://github.com/espressif/esp-idf/blob/fff9895c82d744c7237be8847347bdd1b07c6643/components/bootloader_support/src/bootloader_init.c#L104-L111>.
#[inline(always)]
fn disable_flashboot_watchdog() {
    let timg0 = esp_hal::peripherals::TIMG0::regs();

    timg0
        .wdtwprotect()
        .write(|w| unsafe { w.wdt_wkey().bits(0x50D8_3AA1) });
    timg0
        .wdtconfig0()
        .modify(|_, w| w.wdt_flashboot_mod_en().clear_bit());
    timg0
        .wdtwprotect()
        .write(|w| unsafe { w.wdt_wkey().bits(0) });
}

/// esp-hal's flash driver writes without clearing the write protection bits of the flash chip.
///
/// See <https://github.com/espressif/esp-idf/blob/fff9895c82d744c7237be8847347bdd1b07c6643/components/bootloader_support/bootloader_flash/src/bootloader_flash.c#L716>.
#[inline(always)]
fn unlock_flash() {
    let result = unsafe { esp_rom_sys::rom::spiflash::esp_rom_spiflash_unlock() };
    debug_assert_eq!(
        result,
        esp_rom_sys::rom::spiflash::ESP_ROM_SPIFLASH_RESULT_OK,
        "unlocking the flash chip failed"
    );
}
