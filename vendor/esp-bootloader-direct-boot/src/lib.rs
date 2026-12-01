//! ESP32-S3 startup and linker layout for ROM direct boot.
//!
//! The ROM maps flash and jumps to `0x42000408` when it finds two consecutive magic
//! words `0xaedb041d` at flash offset `0x400`. The entry stub copies the RAM sections
//! from flash and starts the normal ESP-HAL runtime.
#![feature(asm_experimental_arch)]
#![no_std]

mod init;
mod xtensa;

#[unsafe(link_section = ".espressif.metadata")]
#[used]
#[unsafe(export_name = "bootloader.NAME")]
static BOOTLOADER_NAME: [u8; 11] = *b"DIRECT-BOOT";

/// Copies the RTC memory images, unless the chip woke up from deep sleep: RTC memory keeps its
/// contents then, and initialized RTC statics keep their values, as with the ESP-IDF bootloader.
///
/// Runs before `.bss` is zeroed, so this must not touch any statics.
///
/// See <https://github.com/espressif/esp-idf/blob/fff9895c82d744c7237be8847347bdd1b07c6643/components/bootloader_support/src/esp_image_format.c#L931-L970>.
#[inline(always)]
fn load_rtc_memory() {
    const RESET_REASON_CORE_DEEP_SLEEP: u32 = 5;

    unsafe extern "C" {
        static _direct_boot_rtc_copy_table_start: [u32; 3];
        static _direct_boot_rtc_copy_table_end: [u32; 3];
    }

    if esp_rom_sys::rom::rtc_get_reset_reason(0) == RESET_REASON_CORE_DEEP_SLEEP {
        return;
    }

    let mut entry = &raw const _direct_boot_rtc_copy_table_start;
    while entry < &raw const _direct_boot_rtc_copy_table_end {
        unsafe {
            let [mut src, mut dst, end] = entry.read();
            while dst < end {
                (dst as *mut u32).write_volatile((src as *const u32).read_volatile());
                src += 4;
                dst += 4;
            }
            entry = entry.add(1);
        }
    }
}

#[doc(hidden)]
pub mod __private {
    pub static LINK: u8 = 0;
}

/// Makes sure this crate is linked into the application.
///
/// rustc only links crates the application references. Without this, the linker would not find
/// the entry stub.
#[macro_export]
macro_rules! direct_boot {
    () => {
        #[used]
        static __ESP_BOOTLOADER_DIRECT_BOOT: &u8 = &$crate::__private::LINK;
    };
}
