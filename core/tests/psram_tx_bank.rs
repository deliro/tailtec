#![allow(
    clippy::disallowed_macros,
    reason = "The test asserts exact pool ownership and byte contents."
)]

extern crate self as esp_println;

#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => { let _ = core::format_args!($($arg)*); };
}

#[allow(clippy::panic, reason = "An attempted firmware reset fails the test.")]
fn reboot_without_psram(reason: &str) -> ! {
    panic!("{reason}");
}

#[path = "../../firmware/src/psram_windows/adaptive.rs"]
#[allow(
    clippy::redundant_pub_crate,
    reason = "The bank is nested one level deeper in the firmware."
)]
mod adaptive;
