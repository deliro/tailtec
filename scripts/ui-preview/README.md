# Tailtec UI previews

From the repository root, run the host fixtures and layout regression:

```sh
cargo test --locked --manifest-path scripts/ui-preview/Cargo.toml --target-dir target/ui-preview
cargo run --locked --manifest-path scripts/ui-preview/Cargo.toml --target-dir target/ui-preview -- target/ui-preview/output
cargo run --locked --manifest-path scripts/ui-preview/Cargo.toml --target-dir target/ui-preview --bin portal -- target/ui-preview/output
node scripts/ui-preview/test-mobile.mjs target/ui-preview/output
```

The OLED preview renders synthetic states with the firmware's frame renderer. Its
128×64 PGM files can be opened directly or converted to PNG with ImageMagick:

```sh
magick target/ui-preview/output/status-32-of-32.pgm target/ui-preview/output/status-32-of-32.png
magick target/ui-preview/output/status-32-of-32.pgm -scale 600% target/ui-preview/output/status-32-of-32-6x.png
```

The portal fixture renders the firmware's response using synthetic Wi-Fi
profiles and an in-memory socket. The Chromium test serves those responses on
loopback, checks the 320 and 390 CSS-pixel layouts, and submits two forms to the
local test server. It writes mobile PNG screenshots in the output directory.
Node.js and Chromium are required. Chromium is resolved from the macOS
Playwright cache.

Physical OLED legibility and a phone connected to the board's Wi-Fi setup
network require the hardware.
