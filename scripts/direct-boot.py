#!/usr/bin/env python3
"""Pack, install and recover Tailtec ESP32-S3 ROM direct boot images."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

SECTOR_SIZE = 0x1000
FLASH_SIZE = 0x800000
IMAGE_LIMIT = 0x400000
ROM_HEADER_OFFSET = 0x400
ROM_MAGIC = bytes.fromhex("1d04dbae1d04dbae")
ROM_ENTRY = 0x42000408
MARKER_OFFSET = 0x7FC000
TAIL_OFFSET = 0x7FD000
LEGACY_GAP_START = 0x8000
LEGACY_GAP_END = 0x10000
MARKER = b"TailtecS3Direct1".ljust(SECTOR_SIZE, b"\xff")
ERASED_SECTOR = b"\xff" * SECTOR_SIZE
ERASED_GAP = b"\xff" * (LEGACY_GAP_END - LEGACY_GAP_START)
# ESP-IDF partition table from firmware/partitions.csv, including MD5 and sector padding.
LEGACY_TABLE_SHA256 = "1ba87cef3b9180a10cc8d14a16006b7c58d5a8ecb6c6c4e054609c35cea6fd09"
ESPTOOL_VERSION = "4.14.0"
DEFAULT_BAUD = 230400
BACKUP_FORMAT = "tailtec-esp32s3-flash-v1"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def check_rom_header(image):
    if not ROM_HEADER_OFFSET + len(ROM_MAGIC) < len(image) <= IMAGE_LIMIT:
        raise ValueError("ROM image has an invalid size")
    if image[:ROM_HEADER_OFFSET] != b"\xff" * ROM_HEADER_OFFSET:
        raise ValueError("ROM image needs erased padding before offset 0x400")
    if image[ROM_HEADER_OFFSET:ROM_HEADER_OFFSET + len(ROM_MAGIC)] != ROM_MAGIC:
        raise ValueError("ROM image needs both ESP32-S3 magic words at offset 0x400")


def check_image(image):
    check_rom_header(image)
    if image[LEGACY_GAP_START:LEGACY_GAP_END] != ERASED_GAP or len(image) <= LEGACY_GAP_END:
        raise ValueError("ROM image needs an erased 0x8000..0x10000 gap followed by firmware")


def pack(elf, destination):
    with elf.open("rb") as source:
        header = source.read(28)
    if (len(header) != 28 or header[:7] != b"\x7fELF\x01\x01\x01"
            or struct.unpack_from("<HHII", header, 16) != (2, 94, 1, ROM_ENTRY)):
        raise ValueError("expected an Xtensa executable with ESP32-S3 ROM entry 0x42000408")
    if elf.resolve() == destination.resolve():
        raise ValueError("ELF input and ROM image output must use different paths")
    with tempfile.TemporaryDirectory() as work:
        raw = Path(work) / "offset-400.bin"
        subprocess.run(
            ["xtensa-esp32s3-elf-objcopy", "-O", "binary", "--gap-fill", "0xff", elf, raw],
            check=True,
        )
        with raw.open("rb") as source:
            image = b"\xff" * ROM_HEADER_OFFSET + source.read(IMAGE_LIMIT - ROM_HEADER_OFFSET + 1)
    check_image(image)
    output = tempfile.NamedTemporaryFile(dir=destination.parent, delete=False)
    temporary = Path(output.name)
    try:
        with output:
            os.fchmod(output.fileno(), 0o600)
            output.write(image)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, destination)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    print(f"{destination}: {len(image)} bytes, SHA-256 {sha256(image)}")


def legacy_s3_header(data, offset):
    return data[offset] == 0xE9 and data[offset + 12:offset + 14] == b"\x09\x00"


def known_legacy_table(data):
    return sha256(data[LEGACY_GAP_START:LEGACY_GAP_START + SECTOR_SIZE]) == LEGACY_TABLE_SHA256


def classify(data):
    if len(data) != FLASH_SIZE:
        raise ValueError("expected a complete 8 MiB flash dump")
    marker = data[MARKER_OFFSET:TAIL_OFFSET]
    if marker == MARKER:
        check_rom_header(data[:IMAGE_LIMIT])
        if data[LEGACY_GAP_START:LEGACY_GAP_END] != ERASED_GAP and not known_legacy_table(data):
            raise ValueError("unrecognized legacy reservation in direct boot flash")
        return "direct"
    if marker != ERASED_SECTOR:
        raise ValueError("unrecognized layout marker sector at 0x7fc000")
    if data.count(0xFF) == FLASH_SIZE:
        return "fresh"
    if legacy_s3_header(data, 0) and legacy_s3_header(data, LEGACY_GAP_END) and known_legacy_table(data):
        return "legacy"
    raise ValueError("unrecognized flash layout")


def save_backup(directory, data, mac, layout):
    directory.mkdir(mode=0o700)
    metadata = {
        "format": BACKUP_FORMAT,
        "mac": mac,
        "layout": layout,
        "sha256": sha256(data),
    }
    for filename, contents in (
        ("flash.bin", data),
        ("backup.json", (json.dumps(metadata, indent=2) + "\n").encode()),
    ):
        fd = os.open(directory / filename, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
    for path in (directory, directory.parent):
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    print(f"Verified pre-install backup saved in {directory}", flush=True)


def load_backup(directory):
    metadata = json.loads((directory / "backup.json").read_text())
    data = (directory / "flash.bin").read_bytes()
    if (not isinstance(metadata, dict)
            or metadata.get("format") != BACKUP_FORMAT
            or metadata.get("sha256") != sha256(data)
            or metadata.get("layout") != classify(data)):
        raise ValueError("unrecognized or damaged backup")
    return data, metadata.get("mac")


def check_board(esp, get_efuses):
    if esp.CHIP_NAME != "ESP32-S3":
        raise ValueError("expected an ESP32-S3")
    if esp.secure_download_mode:
        raise ValueError("secure download mode is enabled")
    efuses, _ = get_efuses(esp)
    for name in (
        "DIS_DIRECT_BOOT", "DIS_DOWNLOAD_MODE", "ENABLE_SECURITY_DOWNLOAD",
        "SECURE_BOOT_EN", "DIS_ICACHE", "DIS_DCACHE",
    ):
        field = efuses[name]
        if not field.is_readable() or field.fail or field.get_raw() != 0:
            raise ValueError(f"eFuse {name} prevents provisioning or could not be verified")
    crypt = efuses["SPI_BOOT_CRYPT_CNT"]
    if (not crypt.is_readable() or crypt.fail
            or bin(crypt.get_raw()).count("1") % 2):
        raise ValueError("flash encryption is enabled or could not be verified")
    mac = bytes(esp.read_mac())
    if len(mac) != 6 or mac in (b"\x00" * 6, b"\xff" * 6):
        raise ValueError("invalid factory MAC address")
    return mac.hex(":")


def read_flash(stub, label):
    print(f"Reading all 8 MiB of flash for {label}…", flush=True)
    # Bound the number of 4 KiB packets in flight through the USB-UART bridge.
    chunk_size = 4 * SECTOR_SIZE
    parts = []
    for offset in range(0, FLASH_SIZE, chunk_size):
        parts.append(stub.read_flash(offset, chunk_size))
        if (offset + chunk_size) % (1024 * 1024) == 0:
            print(f"  {(offset + chunk_size) // (1024 * 1024)}/8 MiB", flush=True)
    data = b"".join(parts)
    if len(data) != FLASH_SIZE:
        raise ValueError("incomplete flash read")
    if hashlib.md5(data).hexdigest() != stub.flash_md5sum(0, FLASH_SIZE):
        raise ValueError("full flash digest differs from the digest reported by the board")
    return data


def verify_readback(stub, expected):
    actual = read_flash(stub, "verification")
    if len(actual) != len(expected):
        raise ValueError("readback has the wrong size; keep the board in the downloader")
    if actual != expected:
        offset = next(index for index, (a, b) in enumerate(zip(actual, expected)) if a != b)
        raise ValueError(f"readback differs at 0x{offset:06x}; keep the board in the downloader")


def write_flash(writer, stub, regions, *, erase_all=False):
    inputs = []
    for address, data in regions:
        image = io.BytesIO(data)
        image.name = f"flash-{address:06x}.bin"
        inputs.append((address, image))
    # An interrupted transfer must not reopen the port without verifying the board.
    stub.WRITE_FLASH_ATTEMPTS = 1
    writer(stub, argparse.Namespace(
        addr_filename=inputs, chip="esp32s3", compress=True, no_compress=False,
        no_stub=False, force=False, flash_size="keep", flash_mode="keep",
        flash_freq="keep", encrypt=False, encrypt_files=None,
        ignore_flash_encryption_efuse_setting=False, erase_all=erase_all,
    ))


def write_direct_image(writer, stub, image, expected, *, write_marker, erase_all=False):
    size = (len(image) + SECTOR_SIZE - 1) // SECTOR_SIZE * SECTOR_SIZE
    image = image.ljust(size, b"\xff")
    regions = [(0, image[:LEGACY_GAP_START]), (LEGACY_GAP_END, image[LEGACY_GAP_END:])]
    if write_marker:
        regions.append((MARKER_OFFSET, MARKER))
    for address, data in regions:
        expected[address:address + len(data)] = data
    write_flash(writer, stub, regions, erase_all=erase_all)
    verify_readback(stub, expected)


def install(writer, stub, args, image, mac):
    previous = read_flash(stub, "preflight")
    layout = classify(previous)
    print(f"Preflight layout: {layout}", flush=True)
    save_backup(args.backup, previous, mac, layout)
    write_direct_image(writer, stub, image, bytearray(previous), write_marker=layout != "direct")
    print("Verified ROM image, layout marker and unchanged flash, including node settings.")


def install_erasing(writer, stub, image, mac):
    print(f"Erasing all flash on {mac} without a backup.", flush=True)
    write_direct_image(
        writer, stub, image, bytearray(b"\xff") * FLASH_SIZE,
        write_marker=True, erase_all=True,
    )
    print("Verified ROM image, layout marker and erased flash outside the written regions.")


def provision(args):
    try:
        import esptool
        from espefuse import get_efuses
        from esptool.cmds import write_flash as esp_write_flash
    except ImportError as error:
        raise ValueError("run with the Python environment containing esptool 4.14.0") from error
    if esptool.__version__ != ESPTOOL_VERSION:
        raise ValueError(f"expected esptool {ESPTOOL_VERSION}, got {esptool.__version__}")
    if args.baud < 115200:
        raise ValueError("UART baud must be at least 115200")
    if args.action != "restore":
        image = args.image.read_bytes()
        check_image(image)
        if args.action == "install" and args.backup.exists():
            raise ValueError("choose a new backup directory")
    else:
        image, backup_mac = load_backup(args.backup)

    try:
        with esptool.detect_chip(args.port, connect_mode=args.before) as rom:
            mac = check_board(rom, get_efuses)
            if args.action == "restore" and mac != backup_mac:
                raise ValueError("backup belongs to a different board")
            stub = rom if rom.IS_STUB else rom.run_stub()
            if stub.flash_id() >> 16 != 0x17:
                raise ValueError("expected exactly 8 MiB of JEDEC SPI flash")
            stub.flash_set_parameters(FLASH_SIZE)
            if args.baud > 115200:
                stub.change_baud(args.baud)
            if args.action == "install":
                install(esp_write_flash, stub, args, image, mac)
            elif args.action == "install-erasing":
                install_erasing(esp_write_flash, stub, image, mac)
            else:
                write_flash(esp_write_flash, stub, [(0, image)])
                verify_readback(stub, image)
                print("Verified restored flash against the original backup.")
    except esptool.FatalError as error:
        raise ValueError(str(error)) from error
    print("Board remains in the downloader. Press RST to boot.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    pack_cmd = commands.add_parser("pack", help="convert the direct boot ELF to raw flash bytes")
    pack_cmd.add_argument("elf", type=Path)
    pack_cmd.add_argument("image", type=Path)
    for name, help_text in (
        ("install", "back up the board, install or upgrade, and verify"),
        ("install-erasing", "erase all flash without a backup, install, and verify"),
        ("restore", "restore and verify the backup on its original board"),
    ):
        command = commands.add_parser(name, help=help_text, description=help_text)
        command.add_argument("--port", required=True)
        command.add_argument("--baud", type=int, default=DEFAULT_BAUD)
        command.add_argument("--before", choices=("default_reset", "no_reset"), default="default_reset")
        if name != "install-erasing":
            command.add_argument("--backup", required=True, type=Path)
        if name != "restore":
            command.add_argument("image", type=Path, help="packed ROM direct boot image")
        if name == "install-erasing":
            command.epilog = (
                "Use for a first installation only when all existing data may be lost. "
                "For a board already in the ROM downloader, use --before no_reset."
            )
    args = parser.parse_args()

    try:
        if args.action == "pack":
            pack(args.elf, args.image)
        else:
            provision(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
