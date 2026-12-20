//! A sans-I/O implementation of the WireGuard® protocol.
//!
//! This crate implements the complete WireGuard protocol logic — the
//! Noise IKpsk2 handshake, Tailscale's hybrid Noise IKhfs+psk2 handshake,
//! cookie-based DoS mitigation, transport data
//! encryption with replay protection, and the whitepaper §6 timer state
//! machine — without performing any I/O, taking any locks, reading any
//! clocks, or allocating any memory.
//!
//! # Design rules
//!
//! * **Sans-I/O**: the library never touches sockets or clocks. Callers feed
//!   in datagrams, buffers, the current time ([`Now`]) and entropy
//!   ([`EntropySource`]); the library hands back datagrams to send and
//!   plaintext that was received. This makes every protocol state — including
//!   every timer expiry — reachable and assertable from deterministic tests.
//! * **`#![no_std]`, no allocator**: all state lives in [`Tunnel`] (a plain
//!   value) and in caller-provided buffers. The crate does not link `alloc`,
//!   so it *cannot* allocate.
//! * Unsafe code is forbidden at the crate root. The optional ESP32-S3
//!   IRAM build permits the linker attributes on two scalar routines. The
//!   routines continue to use safe Rust.
//! * **Fallible inputs**: `clippy` forbids unchecked indexing and
//!   arithmetic, panicking operations and `unwrap` in the protocol code.
//! * **Defensive**: incoming data is authenticated before it is parsed any
//!   further or allowed to mutate state; plaintext is never written to the
//!   caller's buffer unless authentication succeeded; secret material is
//!   compared in constant time and wiped on drop (best effort, see
//!   [`crypto::ct`]).
//!
//! # Quick start
//!
//! See [`Tunnel`] for a complete two-peer example.
//!
//! WireGuard is a registered trademark of Jason A. Donenfeld. This crate is
//! an independent implementation of the published protocol.

#![no_std]
#![cfg_attr(
    all(target_arch = "xtensa", feature = "esp32s3-fast-rounds"),
    feature(asm_experimental_arch)
)]
#![cfg_attr(
    not(any(
        all(target_arch = "xtensa", feature = "esp32s3-hot-iram"),
        feature = "esp32s3-word-xor"
    )),
    forbid(unsafe_code)
)]
#![cfg_attr(
    any(
        all(target_arch = "xtensa", feature = "esp32s3-hot-iram"),
        feature = "esp32s3-word-xor"
    ),
    deny(unsafe_code)
)]

#[cfg(test)]
extern crate std;

pub mod consts;
mod cookie;
pub mod crypto;
mod entropy;
mod error;
mod kem;
mod keys;
pub mod message;
mod noise;
pub mod replay;
mod session;
pub mod testing;
mod time;
mod timers;
mod tunnel;

pub use cookie::{CookieChecker, HandshakeGate};
pub use crypto::chacha20::{ChaChaImpl, Scalar};
pub use entropy::{EntropyError, EntropySource};
pub use error::Error;
pub use keys::{PresharedKey, PublicKey, StaticSecret};
pub use message::{PacketKind, ip_packet_len, peek, peek_tailscale};
pub use noise::HandshakeProtocol;
pub use time::{Now, Tai64N, Ticks};
pub use tunnel::{
    Config, Encapsulated, PollOutput, Received, SendReason, Stats, Tunnel, padded_len,
    transport_datagram_len,
};
