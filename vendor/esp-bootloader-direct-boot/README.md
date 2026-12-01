# esp-bootloader-direct-boot

Tailtec vendors the experimental ESP32-S3 implementation from
[esp-hal revision 82ba2e95077fa9e799fc726cf2cbaf6ce1fcf35c](https://github.com/esp-rs/esp-hal/tree/82ba2e95077fa9e799fc726cf2cbaf6ce1fcf35c/esp-bootloader-direct-boot).
The upstream code is available under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).

This copy retains the ESP32-S3 startup path and is pinned to ESP-HAL 1.2.2
and esp-rom-sys 0.1.5 for Xtensa Rust 1.97. The linker uses the HAL 1.2.2 stack
and Wi-Fi placement while allowing Tailtec to allocate its heap in regular SRAM
and the unused 32 KiB of data cache. The startup stub copies initialized RAM and
calls the boot setup before entering the older HAL runtime, which already defines
`__init_data`.

The linker script confines the image to the first 4 MiB and leaves flash offsets
`0x8000..0x10000` available for the legacy partition table and NVS. Tailtec builds
a raw image with the magic words at offset `0x400` and installs it using its USB
flashing tools, which preserve that gap and the settings sectors during
migration and upgrades. The `DIS_DIRECT_BOOT` eFuse must be clear.
