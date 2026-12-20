# mlkem-native source import

`upstream/` contains the unmodified portable C sources from [mlkem-native v2.0.0](https://github.com/pq-code-package/mlkem-native/releases/tag/v2.0.0), commit `d1b2fe782888bdb761a50336012923180be7f502`. The upstream license is included in `upstream/LICENSE`.

The import uses the [v2.0.0 source archive](https://codeload.github.com/pq-code-package/mlkem-native/tar.gz/refs/tags/v2.0.0), SHA-256 `76bf71771f09a25f30463218974ae10752d72bca34bbc470c7f6f8655f51d622`. It includes `LICENSE`, `mlkem/mlkem_native.{c,h}`, the top-level files in `mlkem/src/`, and the portable files in `mlkem/src/fips202/`. Cargo builds the upstream single compilation unit from these local sources.

`tailtec_mlkem_config.h` selects ML-KEM-768, serial FIPS-202, and the explicit-entropy API. It uses the official context and custom allocation hooks. Each handshake operation gets its own 32-byte-aligned, 14 KiB workspace from the caller's global allocator. The library wipes each temporary buffer before releasing it. Rust wipes and frees the entire workspace on every exit. The initiator retains only the seed between messages.

The FFI and workspace tests run under Miri with a RustCrypto stand-in for the three C calls. The command below uses Miri's x86-64 Linux target and software Keccak to avoid the unsupported Apple silicon intrinsics in the stand-in.

```sh
RUSTFLAGS='--cfg keccak_backend="soft"' MIRIFLAGS='-Zmiri-many-seeds=0..4' \
  cargo +nightly miri test --locked --target x86_64-unknown-linux-gnu \
    --manifest-path vendor/wireguard-sans-io/Cargo.toml --lib workspace
```
