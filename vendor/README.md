# Vendored crates

## esp-radio

`esp-radio` is from the crates.io `1.0.0-beta.1` package. The original package checksum recorded in `Cargo.lock` was `50247f4e91000fc87661e77254126c74acc4535f822ee247f7778807202dc938`. The package identifies upstream `esp-rs/esp-hal` revision `f769fcd27056b0837febe4209f3bae78ed764561` at path `esp-radio`.

The driver change in `src/wifi/mod.rs` adds a scoped limit on new station receive queue entries. Dropping the guard restores the configured capacity. The queue retains existing entries, and the access point keeps its standard admission behavior. The package's build and source files are retained. The upstream package declares `MIT OR Apache-2.0`.

## embassy-net

The crates.io package `0.9.1` identifies upstream `embassy-rs/embassy` revision `9328e65e0eac9e2ae9257e317d2d20a792ac69bc` at path `embassy-net`. The upstream archive SHA-256 is `347bc855bdbdf50ed9c5a1d80e8204badb0ba149b8732dde38e1e9708ed9d313`.

The patch in `src/tcp.rs` gives a socket a lease on static send storage, wakes the runner after an extension, and returns the storage on release or drop. The package declares `MIT OR Apache-2.0`. [Upstream MIT license](https://github.com/embassy-rs/embassy/blob/9328e65e0eac9e2ae9257e317d2d20a792ac69bc/LICENSE-MIT) and [upstream Apache 2.0 license](https://github.com/embassy-rs/embassy/blob/9328e65e0eac9e2ae9257e317d2d20a792ac69bc/LICENSE-APACHE).

## smoltcp

The crates.io package `0.13.1` identifies upstream `smoltcp-rs/smoltcp` revision `e347a1e2d3ac33c5ce2c0c114e24b85ae23c4897`. The upstream archive SHA-256 is `5f73d40463bba65efc9adc6370b56df76d563cc46e2482bba58351b4afb7535e`.

The patch in `src/socket/tcp.rs` and `src/storage/` makes the live TCP send ring extensible without copying queued bytes. The socket returns the extension after ACKs drain it, and the ring preserves queued sequence offsets for retransmission. The package's [0BSD license](smoltcp/LICENSE-0BSD.txt) is included.

## wireguard-sans-io

The crates.io package `1.0.0` identifies upstream `mjsabby/wireguard-sans-io` revision `1ea6cda4e88fe43e5e0d7e9d452c59a8c88a0a1f`. The upstream archive SHA-256 is `d4fc121e899ba74996f51ee00b16c12968d7570c83c64642e61bf7843cd21771`.

The patch in `src/crypto/poly1305.rs` keeps the block and key limbs in 32-bit registers until widening for multiplication. Products and accumulation retain their 64-bit precision. The upstream [MIT license](wireguard-sans-io/LICENSE-MIT) and [Apache 2.0 license](wireguard-sans-io/LICENSE-APACHE) are included.
