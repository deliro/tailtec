// Run the firmware encoder with real WireGuard sessions and TCP stacks.
#![allow(
    dead_code,
    reason = "The host harness calls only the firmware TCP data path."
)]
#![allow(
    clippy::disallowed_macros,
    clippy::panic,
    clippy::unwrap_used,
    reason = "Failed protocol fixtures should fail the host test."
)]

extern crate self as esp_println;

#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => { let _ = core::format_args!($($arg)*); };
}

#[path = "../../firmware/src/control/map.rs"]
mod map;
#[path = "../../firmware/src/network_status.rs"]
#[allow(
    unexpected_cfgs,
    reason = "The shared module tests the Heltec path in this host crate."
)]
mod network_status;
#[path = "../../firmware/src/socks5.rs"]
mod socks5;
#[path = "../../firmware/src/control/tunnel.rs"]
#[allow(
    unexpected_cfgs,
    reason = "The shared module has firmware-only feature declarations."
)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "The included firmware module normally lives one level below the test module."
)]
mod tunnel;

#[path = "tunnel_rekey/scenario.rs"]
mod scenario;
#[path = "tunnel_rekey/standins.rs"]
mod standins;

use standins::{control, derp, direct, identity, noise};
use tailtec_core::wireguard::Peer;
