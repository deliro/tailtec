import contextlib
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

SPEC = importlib.util.spec_from_file_location(
    "direct_boot", Path(__file__).with_name("direct-boot.py")
)
boot = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(boot)


def legacy_flash():
    table = b"".join(
        struct.pack("<HBBII16sI", 0x50AA, kind, subtype, offset, size, name, 0)
        for kind, subtype, offset, size, name in (
            (1, 2, 0x9000, 0x6000, b"nvs"),
            (0, 0, 0x10000, 0x7ED000, b"factory"),
            (1, 6, 0x7FD000, 0x1000, b"tailtec_identity"),
            (1, 6, 0x7FE000, 0x2000, b"wifi_profiles"),
        )
    )
    table += b"\xeb\xeb" + b"\xff" * 14 + hashlib.md5(table).digest()
    data = bytearray(b"\xff" * boot.FLASH_SIZE)
    data[0x8000:0x8000 + len(table)] = table
    for offset in (0, 0x10000):
        data[offset] = 0xE9
        data[offset + 12:offset + 14] = b"\x09\x00"
    data[0x9000:0x9004] = b"DATA"
    data[boot.TAIL_OFFSET:boot.TAIL_OFFSET + 4] = b"KEYS"
    data[0x7FFF00:0x7FFF04] = b"WIFI"
    return data


def raw_image(payload=b"application"):
    prefix = b"\xff" * boot.ROM_HEADER_OFFSET + boot.ROM_MAGIC
    return prefix.ljust(boot.LEGACY_GAP_END, b"\xff") + payload


def pack_elf(directory):
    elf = directory / "firmware.elf"
    ident = b"\x7fELF\x01\x01\x01".ljust(16, b"\x00")
    elf.write_bytes(ident + struct.pack("<HHII", 2, 94, 1, boot.ROM_ENTRY))
    return elf


def objcopy_image(command, *, check):
    Path(command[-1]).write_bytes(raw_image()[boot.ROM_HEADER_OFFSET:])


class Stub:
    def __init__(self, flash):
        self.flash = bytearray(flash)
        self.writes = []
        self.bad_digest = False

    def read_flash(self, offset, size):
        if size > 4 * boot.SECTOR_SIZE:
            raise ValueError("transfer window overflow")
        return bytes(self.flash[offset:offset + size])

    def flash_md5sum(self, offset, size):
        if self.bad_digest:
            return "0" * 32
        return hashlib.md5(self.flash[offset:offset + size]).hexdigest()

    @staticmethod
    def write(stub, args):
        if args.erase_all:
            stub.flash[:] = b"\xff" * boot.FLASH_SIZE
        for offset, image in args.addr_filename:
            data = image.read()
            assert offset % boot.SECTOR_SIZE == len(data) % boot.SECTOR_SIZE == 0
            stub.flash[offset:offset + len(data)] = data
            stub.writes.append(offset)


class DirectBootTest(unittest.TestCase):
    def test_pack_atomically_writes_private_image(self):
        for existing in (None, b"previous image"):
            with self.subTest(existing=existing), tempfile.TemporaryDirectory() as work:
                directory = Path(work)
                elf = pack_elf(directory)
                image = directory / "firmware.bin"
                if existing is not None:
                    image.write_bytes(existing)
                    image.chmod(0o644)

                replace = os.replace

                def check_and_replace(temporary, destination):
                    self.assertEqual(temporary.parent, directory)
                    self.assertNotEqual(temporary, image)
                    self.assertEqual(stat.S_IMODE(temporary.stat().st_mode), 0o600)
                    self.assertEqual(temporary.read_bytes(), raw_image())
                    self.assertEqual(image.read_bytes() if image.exists() else None, existing)
                    replace(temporary, destination)

                previous_umask = os.umask(0)
                try:
                    with patch.object(boot.subprocess, "run", side_effect=objcopy_image), \
                            patch.object(boot.os, "replace", side_effect=check_and_replace), \
                            contextlib.redirect_stdout(io.StringIO()):
                        boot.pack(elf, image)
                finally:
                    os.umask(previous_umask)

                self.assertEqual(image.read_bytes(), raw_image())
                self.assertEqual(stat.S_IMODE(image.stat().st_mode), 0o600)
                self.assertEqual(set(directory.iterdir()), {elf, image})

    def test_pack_failure_preserves_previous_image_and_removes_temporary_file(self):
        for operation in ("fsync", "replace"):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as work:
                directory = Path(work)
                elf = pack_elf(directory)
                image = directory / "firmware.bin"
                image.write_bytes(b"previous image")
                with patch.object(boot.subprocess, "run", side_effect=objcopy_image), patch.object(
                    boot.os, operation, side_effect=OSError("cannot write image")
                ), self.assertRaisesRegex(OSError, "cannot write image"):
                    boot.pack(elf, image)
                self.assertEqual(image.read_bytes(), b"previous image")
                self.assertEqual(set(directory.iterdir()), {elf, image})

    def test_rejects_invalid_images(self):
        valid = raw_image()
        boot.check_image(valid)
        for invalid in (
            valid[:6], b"x" + valid[1:], valid[:0x404] + b"xxxx" + valid[0x408:],
            valid[:0x8000] + b"x" + valid[0x8001:],
            valid.ljust(boot.IMAGE_LIMIT + 1, b"\xff"),
        ):
            with self.subTest(size=len(invalid)), self.assertRaises(ValueError):
                boot.check_image(invalid)

    def test_rejects_unknown_layouts(self):
        legacy = legacy_flash()
        self.assertEqual(boot.classify(legacy), "legacy")
        for offset in (0, 0x8004, 0x10000, boot.MARKER_OFFSET):
            altered = legacy.copy()
            altered[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                boot.classify(altered)
        unknown = bytearray(b"\xff" * boot.FLASH_SIZE)
        unknown[-1] = 0
        with self.assertRaises(ValueError):
            boot.classify(unknown)

    def test_fresh_install_migration_and_upgrade_preserve_reserved_flash(self):
        for layout, before in (("fresh", b"\xff" * boot.FLASH_SIZE), ("legacy", legacy_flash())):
            with self.subTest(layout=layout), tempfile.TemporaryDirectory() as work:
                stub = Stub(before)
                mac = "02:00:00:00:00:01"
                first = Path(work) / "first"
                with contextlib.redirect_stdout(io.StringIO()):
                    boot.install(Stub.write, stub, SimpleNamespace(backup=first), raw_image(), mac)
                self.assertEqual(stub.writes, [0, boot.LEGACY_GAP_END, boot.MARKER_OFFSET])
                self.assertEqual(boot.classify(stub.flash), "direct")
                self.assertEqual(boot.load_backup(first), (before, mac))
                self.assertEqual(stat.S_IMODE(first.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((first / "flash.bin").stat().st_mode), 0o600)

                stub.writes.clear()
                upgrade = Path(work) / "upgrade"
                with contextlib.redirect_stdout(io.StringIO()):
                    boot.install(
                        Stub.write, stub, SimpleNamespace(backup=upgrade), raw_image(b"update"), mac
                    )
                self.assertEqual(stub.writes, [0, boot.LEGACY_GAP_END])
                self.assertEqual(stub.flash[boot.LEGACY_GAP_START:boot.LEGACY_GAP_END],
                                 before[boot.LEGACY_GAP_START:boot.LEGACY_GAP_END])
                self.assertEqual(stub.flash[boot.TAIL_OFFSET:], before[boot.TAIL_OFFSET:])
                with (first / "flash.bin").open("ab") as output:
                    output.write(b"\xff")
                with self.assertRaisesRegex(ValueError, "damaged backup"):
                    boot.load_backup(first)

    def test_stops_before_write_if_preflight_digest_disagrees(self):
        stub = Stub(legacy_flash())
        stub.bad_digest = True
        with tempfile.TemporaryDirectory() as work, contextlib.redirect_stdout(io.StringIO()):
            backup = Path(work) / "backup"
            with self.assertRaisesRegex(ValueError, "full flash digest differs"):
                boot.install(Stub.write, stub, SimpleNamespace(backup=backup), raw_image(), "mac")
            self.assertFalse(backup.exists())
        self.assertEqual(stub.writes, [])

    def test_detects_readback_corruption(self):
        expected = legacy_flash()
        stub = Stub(expected)
        stub.flash[boot.TAIL_OFFSET] ^= 1
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "readback differs at 0x7fd000"):
                boot.verify_readback(stub, expected)

    def test_refuses_unsafe_board_configuration(self):
        class Field:
            fail = False

            def __init__(self, raw=0, readable=True):
                self.raw = raw
                self.readable = readable

            def is_readable(self):
                return self.readable

            def get_raw(self):
                return self.raw

        esp = SimpleNamespace(
            CHIP_NAME="ESP32-S3", secure_download_mode=False, read_mac=lambda: (2, 0, 0, 0, 0, 2)
        )
        defaults = dict.fromkeys((
            "DIS_DIRECT_BOOT", "DIS_DOWNLOAD_MODE", "ENABLE_SECURITY_DOWNLOAD",
            "SECURE_BOOT_EN", "DIS_ICACHE", "DIS_DCACHE", "SPI_BOOT_CRYPT_CNT",
        ), Field())
        self.assertEqual(boot.check_board(esp, lambda _: (defaults, None)), "02:00:00:00:00:02")
        for key, field in (
            ("DIS_DIRECT_BOOT", Field(1)),
            ("SECURE_BOOT_EN", Field(readable=False)),
            ("SPI_BOOT_CRYPT_CNT", Field(7)),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                changed = {**defaults, key: field}
                boot.check_board(esp, lambda _: (changed, None))

    def test_refuses_restore_on_a_different_board(self):
        writer = Mock()
        rom = MagicMock()
        with contextlib.redirect_stdout(io.StringIO()), tempfile.TemporaryDirectory() as work:
            backup = Path(work) / "backup"
            boot.save_backup(backup, legacy_flash(), "02:00:00:00:00:02", "legacy")
            args = SimpleNamespace(
                action="restore", port="test", before="default_reset", baud=230400, backup=backup
            )
            modules = {
                "esptool": SimpleNamespace(
                    __version__=boot.ESPTOOL_VERSION, detect_chip=lambda *a, **kw: rom,
                    FatalError=RuntimeError,
                ),
                "esptool.cmds": SimpleNamespace(write_flash=writer),
                "espefuse": SimpleNamespace(get_efuses=Mock()),
            }
            with patch.dict(sys.modules, modules), patch.object(
                boot, "check_board", return_value="02:00:00:00:00:03"
            ), self.assertRaisesRegex(ValueError, "different board"):
                boot.provision(args)
        writer.assert_not_called()
        rom.__enter__.return_value.run_stub.assert_not_called()

    def test_erasing_install_checks_preflight_and_replaces_unknown_layout(self):
        valid_image = raw_image()
        original = b"\x00" * boot.FLASH_SIZE
        stub = Stub(original)
        stub.flash_id = Mock(return_value=0x160000)
        stub.flash_set_parameters = Mock()
        rom = MagicMock()
        rom.__enter__.return_value.IS_STUB = False
        rom.__enter__.return_value.run_stub.return_value = stub
        writer = Mock(side_effect=Stub.write)
        detect_chip = Mock(return_value=rom)
        modules = {
            "esptool": SimpleNamespace(
                __version__=boot.ESPTOOL_VERSION, detect_chip=detect_chip, FatalError=RuntimeError,
            ),
            "esptool.cmds": SimpleNamespace(write_flash=writer),
            "espefuse": SimpleNamespace(get_efuses=Mock()),
        }
        with contextlib.redirect_stdout(io.StringIO()), tempfile.TemporaryDirectory() as work, \
                patch.dict(sys.modules, modules), patch.object(boot, "check_board") as check_board:
            image = Path(work) / "image.bin"
            args = SimpleNamespace(
                action="install-erasing", port="test", before="no_reset", baud=115200, image=image,
            )
            image.write_bytes(b"invalid")
            with self.assertRaisesRegex(ValueError, "ROM image has an invalid size"):
                boot.provision(args)
            detect_chip.assert_not_called()

            image.write_bytes(valid_image)
            check_board.side_effect = ValueError("eFuse DIS_DIRECT_BOOT prevents provisioning")
            with self.assertRaisesRegex(ValueError, "eFuse DIS_DIRECT_BOOT"):
                boot.provision(args)
            rom.__enter__.return_value.run_stub.assert_not_called()

            check_board.side_effect = None
            check_board.return_value = "01:02:03:04:05:06"
            with self.assertRaisesRegex(ValueError, "expected exactly 8 MiB"):
                boot.provision(args)
            writer.assert_not_called()
            self.assertEqual(stub.flash, original)

            stub.flash_id.return_value = 0x170000
            boot.provision(args)

        writer.assert_called_once()
        self.assertTrue(writer.call_args.args[1].erase_all)
        self.assertEqual(stub.writes, [0, boot.LEGACY_GAP_END, boot.MARKER_OFFSET])
        self.assertEqual(boot.classify(stub.flash), "direct")
        expected = bytearray(b"\xff" * boot.FLASH_SIZE)
        expected[:len(valid_image)] = valid_image
        expected[boot.MARKER_OFFSET:boot.TAIL_OFFSET] = boot.MARKER
        self.assertEqual(stub.flash, expected)


if __name__ == "__main__":
    unittest.main()
