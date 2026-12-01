// Verify firmware map recovery with timed authenticated HTTP/2 payloads.
#![allow(
    dead_code,
    reason = "The fixture only exercises autonomous map polling and policy."
)]
#![allow(
    clippy::disallowed_macros,
    clippy::unwrap_used,
    reason = "Host assertions use fixed HTTP/2 fixtures and check exact outcomes."
)]

extern crate self as esp_println;

#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => { let _ = core::format_args!($($arg)*); };
}

#[path = "firmware_map_refresh/fixture.rs"]
mod fixture;
#[path = "firmware_map_refresh/scenarios.rs"]
mod scenarios;

use fixture::{control, identity, memory};
