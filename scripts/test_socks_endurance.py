import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPResponse
from ipaddress import IPv4Address
import importlib.util
import json
from pathlib import Path
import socket
from threading import Thread
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
import warnings

SPEC = importlib.util.spec_from_file_location("socks_endurance", Path(__file__).with_name("socks-endurance.py"))
SOAK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SOAK)


class StubJournal:
    def __init__(self):
        self.events = []

    def write(self, event, **data):
        self.events.append((event, data))


class EnduranceTests(unittest.TestCase):
    def test_each_failure_preserves_phase_deadline_and_socket_cleanup(self):
        stages = [
            ("tcp_connect", "connect", 1), ("method_send", "sendall", 1),
            ("method_reply", "recv", 1), ("connect_send", "sendall", 2),
            ("connect_reply", "recv", 2),
        ]
        args = SimpleNamespace(
            proxy=IPv4Address("192.0.2.1"), lan=IPv4Address("192.0.2.2"), socks_port=1080,
        )
        for index, (stage, method, call) in enumerate(stages):
            with self.subTest(stage=stage):
                connection = MagicMock()
                connection.getsockname.return_value = ("192.0.2.5", 40001)
                connection.recv.side_effect = [b"\x05\x00", bytes([5, 0, 0, 1]) + bytes(6)]
                operation = getattr(connection, method)
                responses = list(operation.side_effect or [None, None])
                responses[call - 1] = TimeoutError()
                operation.side_effect = responses
                with patch.object(SOAK.WIFI, "DeadlineSocket", return_value=connection) as create:
                    result, connected, _ = SOAK.transfer(
                        args, SimpleNamespace(port=8080), "short", 42,
                    )
                self.assertEqual(create.call_args.args[0], 42)
                self.assertEqual((result["ok"], result["phase"], result["error"], connected),
                                 (False, "connect", "TimeoutError", None))
                diagnostics = result["connect_diagnostics"]
                self.assertEqual((diagnostics["failed_substage"], diagnostics["source_port"]), (stage, 40001))
                self.assertEqual([row["stage"] for row in diagnostics["stages"]],
                                 [row[0] for row in stages[:index + 1]])
                connection.close.assert_called_once()

    def test_saved_profile_prompt_refuses_echoing_terminal_fallback(self):
        def fallback(*_):
            warnings.warn("unavailable", SOAK.getpass.GetPassWarning)
            self.fail("the profile prompt continued after echo was enabled")

        with patch.object(SOAK.sys.stdin, "isatty", return_value=True), patch.object(SOAK.getpass, "getpass", fallback):
            with self.assertRaisesRegex(ValueError, "could not hide"):
                SOAK.prompt_saved_profile()

    def test_uart_allowlist_keeps_typed_heap_and_drops_secret_lines(self):
        memory = SOAK.uart_event(
            b"TAILTEC MEMORY phase=tunnel-ready capacity=80000 used=36000 free=44000 peak_since_boot=45000 "
            b"allocated_since_boot=50000 freed_since_boot=14000 sp=0x3fcd1234"
        )
        self.assertEqual(memory, {"kind": "heap", "phase": "tunnel-ready", "capacity": 80000, "used": 36000,
                                  "free": 44000, "peak": 45000, "allocated": 50000, "freed": 14000})
        self.assertIsNone(SOAK.uart_event(b"TAILTEC REGISTER AUTH URL https://login.example/?secret=token"))
        self.assertIsNone(SOAK.uart_event(b"TAILTEC WIFI SSID home-private"))
        self.assertEqual(SOAK.uart_event(b"TAILTEC AUTO SOCKS RETRY secret=discard"), {"kind": "route_retry"})

    def test_uart_app_alive_matches_only_the_display_loop_marker(self):
        self.assertEqual(SOAK.uart_event(b"Tailtec: alive"), {"kind": "app_alive"})
        for line in (b"Tailtec: alive extra", b"log: Tailtec: alive", b"TAILTEC: alive", b"Tailtec: alive\x00"):
            with self.subTest(line=line):
                self.assertIsNone(SOAK.uart_event(line))

    def test_uart_control_and_recovery_evidence_redacts_unknown_reasons(self):
        cases = (
            (b"TAILTEC AUTO RETRY Noise EOF", {"kind": "control_retry", "reason": "Noise EOF"}),
            (b"TAILTEC AUTO RETRY Noise EOF secret=discard", {"kind": "control_retry"}),
            (b"TAILTEC MAP RETRY secret=discard", {"kind": "map_retry"}),
            (b"TAILTEC AUTO SOCKS RETRY SOCKS peer idle", {"kind": "route_retry", "reason": "SOCKS peer idle"}),
            (b"TAILTEC AUTO SOCKS RETRY direct discovery timeout",
             {"kind": "route_retry", "reason": "direct discovery timeout"}),
            (b"TAILTEC RETRY RECOVERY DHCP", {"kind": "recovery_retry", "reason": "DHCP"}),
            (b"TAILTEC ERROR RECOVERY profile=discard", {"kind": "recovery_error"}),
            (b"TAILTEC MAP PUBLISH TIMEOUT response", {"kind": "map_publish_response_timeout"}),
            (b"TAILTEC CONTROL stage=key elapsed_ms=12000 result=DNS",
             {"kind": "control_stage", "stage": "key", "elapsed_ms": 12000, "result": "DNS"}),
            (b"TAILTEC CONTROL stage=key elapsed_ms=25 result=DNS secret=discard",
             {"kind": "control_stage", "stage": "key", "elapsed_ms": 25}),
            (b"TAILTEC CONTROL stage=private elapsed_ms=25 result=ok", None),
        )
        for line, expected in cases:
            with self.subTest(line=line):
                self.assertEqual(SOAK.uart_event(line), expected)

    def test_uart_map_refresh_and_fault_evidence_keeps_only_fixed_reasons(self):
        cases = (
            (b"TAILTEC MAP TEST SILENCE START", {"kind": "map_test_silence_start"}),
            (b"TAILTEC MAP TEST TRANSPORT ABORT", {"kind": "map_test_transport_abort"}),
            (b"TAILTEC MAP TEST TRANSPORT ABORT trailing", None),
            (b"TAILTEC MAP REFRESH START Noise EOF", {"kind": "map_refresh_start", "reason": "Noise EOF"}),
            (b"TAILTEC MAP REFRESH START Noise reset", {"kind": "map_refresh_start", "reason": "Noise reset"}),
            (b"TAILTEC MAP REFRESH START map refresh", {"kind": "map_refresh_start", "reason": "map refresh"}),
            (b"TAILTEC MAP REFRESH START Noise EOF trailing", {"kind": "map_refresh_start"}),
            (b"TAILTEC MAP REFRESH START name@example.invalid", None),
            (b"TAILTEC MAP REFRESH START " + b"x" * 49, None),
            (b"TAILTEC MAP REFRESH TLS RSA RETRY", {"kind": "map_refresh_tls_rsa_retry"}),
            (b"TAILTEC MAP REFRESH TLS RSA RETRY trailing", None),
            (b"TAILTEC MAP REFRESH COMPLETE", {"kind": "map_refresh_complete"}),
            (b"TAILTEC ROUTE WIREGUARD REKEY DEFERRED", {"kind": "route_wireguard_rekey_deferred"}),
            (b"TAILTEC ROUTE WIREGUARD REKEY RECOVERED", {"kind": "route_wireguard_rekey_recovered"}),
        )
        for line, expected in cases:
            with self.subTest(line=line):
                self.assertEqual(SOAK.uart_event(line), expected)

    def test_uart_tls_guard_and_handshake_reasons_are_bounded(self):
        cases = (
            (b"TAILTEC TLS RSA MEMORY phase=control-rsa largest_region_free=19136",
             {"kind": "tls_rsa_memory", "phase": "control-rsa", "largest_region_free": 19136}),
            (b"TAILTEC TLS RSA MEMORY phase=derp-rsa largest_region_free=24575",
             {"kind": "tls_rsa_memory", "phase": "derp-rsa", "largest_region_free": 24575}),
            (b"TAILTEC TLS RSA MEMORY phase=control-rsa largest_region_free=24576", None),
            (b"TAILTEC TLS RSA MEMORY phase=private largest_region_free=1000", None),
            (b"TAILTEC TLS RSA MEMORY phase=derp-rsa largest_region_free=-1", None),
            (b"TAILTEC TLS RSA MEMORY phase=derp-rsa largest_region_free=1000 hidden", None),
            (b"TAILTEC TLS HANDSHAKE OutOfMemory",
             {"kind": "tls_handshake_error", "transport": "control", "reason": "OutOfMemory"}),
            (b"TAILTEC TLS HANDSHAKE InsufficientSpace",
             {"kind": "tls_handshake_error", "transport": "control", "reason": "InsufficientSpace"}),
            (b"TAILTEC TLS HANDSHAKE InvalidCertificate",
             {"kind": "tls_handshake_error", "transport": "control", "reason": "InvalidCertificate"}),
            (b"TAILTEC DERP TLS InvalidSignature",
             {"kind": "tls_handshake_error", "transport": "derp", "reason": "InvalidSignature"}),
            (b"TAILTEC DERP TLS InvalidSignature trailing", None),
            (b"TAILTEC TLS HANDSHAKE InvalidCertificate(secret)", None),
        )
        for line, expected in cases:
            with self.subTest(line=line):
                self.assertEqual(SOAK.uart_event(line), expected)

    def test_uart_rom_reset_reason_uses_known_codes_and_discards_other_fields(self):
        cases = (
            (b"rst:0x1 (POWERON)",
             {"kind": "reset_reason", "code": 1, "reason": "power_on_brownout_or_super_wdt"}),
            (b"rst:0x3 (RTC_SW_SYS_RST),boot:0x8 (SPI_FAST_FLASH_BOOT)",
             {"kind": "reset_reason", "code": 3, "reason": "system_software"}),
            (b"rst:0x10 (RTCWDT_RTC_RST)", {"kind": "reset_reason", "code": 16, "reason": "rtc_wdt"}),
            (b"rst:0xff (UNKNOWN)", None),
            (b"rst:0x3 (RTC_SW_SYS_RST) trailing", None),
            (b"rst:0x3 (RTC_SW_SYS_RST),boot:0x8 (PRIVATE)", None),
            (b"Saved PC:0x420c477b", None),
        )
        for line, expected in cases:
            with self.subTest(line=line):
                self.assertEqual(SOAK.uart_event(line), expected)

    def test_uart_rom_saved_pc_survives_fragmented_reads_and_preserves_classification(self):
        journal = StubJournal()
        monitor = SOAK.Monitor(MagicMock(), journal)
        chunks = [
            b"TAILTEC SOCKS SESSION AUTONOMOUS upload=2 download=3\r\nESP-ROM:esp32s3-20210327\r\nrs",
            b"t:0x10 (RTCWDT_RTC_RST),boot:0x8 (SPI_FAST_FLASH_BOOT)\r",
            b"\nSaved PC:0x420",
            b"C477B\r",
            b"\nSPIWP:0xee\r\nload:0x3fce2820,len:0x3c\r\nTAILTEC BOOT\r\n",
        ]

        def ready(*_):
            if not chunks:
                monitor.stop.set()
                return [], [], []
            return [monitor.port], [], []

        with patch.object(SOAK.select, "select", side_effect=ready), patch.object(SOAK.os, "read", side_effect=lambda *_: chunks.pop(0)):
            monitor.read()
        monitor.check()
        self.assertEqual(journal.events, [
            ("uart", {"kind": "session", "upload": 2, "download": 3}),
            ("uart", {"kind": "reset_reason", "code": 16, "reason": "rtc_wdt"}),
            ("uart", {"kind": "reset_saved_pc", "code": 16, "reason": "rtc_wdt", "pc": "0x420c477b"}),
            ("uart", {"kind": "boot"}),
        ])

    def test_uart_rom_saved_pc_requires_a_known_immediately_preceding_reset_and_code_address(self):
        reset = b"rst:0x10 (RTCWDT_RTC_RST)\n"
        pc = b"Saved PC:0x420c477b\n"
        discarded = (
            b"",
            b"rst:0xff (UNKNOWN)\n",
            b"rst:0x10 (RTCWDT_RTC_RST) extra\n",
            reset + b"\n",
            reset + b"TAILTEC BOOT\n",
            reset + b"rst:0xff (UNKNOWN)\n",
            reset + b"key=" + b"x" * 510 + b"\n",
            reset + b"A0: 0x420c477b A1: 0x3fcc0000\n",
            reset + b"Backtrace: 0x420c477b:0x3fcc0000\n",
            reset + b"body: Saved PC:0x420c477b\n",
            reset + b"Saved PC:0x420c477b secret=discard\n",
            reset + b"Saved PC:0x420c477b\x00\n",
            reset + b"Saved PC:0x420c477b\r\r\n",
            reset + b"Saved PC:0x420c477\n",
            reset + b"Saved PC:0x420c477b0\n",
            reset + b"Saved PC:0x3fcc0000\n",
            reset + b"Saved PC:0x40060000\n",
            reset + b"Saved PC:0x403e0000\n",
            reset + b"Saved PC:0x4200001f\n",
            reset + b"Saved PC:0x44000000\n",
        )
        payload = b"".join(prefix + pc for prefix in discarded)
        payload += reset + b"Saved PC:0x40041a76\n" + pc
        payload += reset + b"Saved PC:0x40378003\n"
        journal = StubJournal()
        monitor = SOAK.Monitor(MagicMock(), journal)
        with patch.object(SOAK.select, "select", return_value=([monitor.port], [], [])), \
                patch.object(SOAK.os, "read", side_effect=[payload[:513], payload[513:], b""]):
            monitor.read()
        with self.assertRaisesRegex(OSError, "UART evidence stream failed"):
            monitor.check()
        self.assertEqual([event.get("pc") for _, event in journal.events if "pc" in event],
                         ["0x40041a76", "0x40378003"])
        self.assertEqual({event["kind"] for _, event in journal.events}, {"reset_reason", "reset_saved_pc", "boot"})

    def test_uart_rom_reason_does_not_duplicate_firmware_boot(self):
        monitor = SOAK.Monitor(None, StubJournal())
        markers = (
            b"TAILTEC TCP TUNNEL DERP",
            b"rst:0x3 (RTC_SW_SYS_RST)",
            b"TAILTEC BOOT",
        )
        for when, marker in enumerate(markers, start=1):
            with patch.object(SOAK.time, "monotonic", return_value=when):
                monitor.accept(SOAK.uart_event(marker))

        before_boot = monitor.snapshot(1, 2)
        self.assertEqual(before_boot["last_route"], "derp")
        self.assertFalse(before_boot["reset_observed_during_run"])
        after_boot = monitor.snapshot(1, 3)
        self.assertEqual(after_boot["uart_counts"]["boot"], 1)
        self.assertEqual(after_boot["uart_counts"]["reset_reason"], 1)
        self.assertTrue(after_boot["reset_observed_during_run"])
        self.assertIsNone(after_boot["last_route"])

    def test_uart_derp_diagnostics_keep_only_fixed_reasons(self):
        cases = (
            (b"TAILTEC AUTO SOCKS RETRY DERP standby reconnect",
             {"kind": "route_retry", "reason": "DERP standby reconnect"}),
            (b"TAILTEC AUTO SOCKS RETRY DERP connect timeout",
             {"kind": "route_retry", "reason": "DERP connect timeout"}),
            (b"TAILTEC AUTO SOCKS RETRY DERP standby reconnect secret=discard", {"kind": "route_retry"}),
            (b"TAILTEC DERP TRANSPORT DOWN DERP header", {"kind": "derp_transport_down", "reason": "DERP header"}),
            (b"TAILTEC DERP TRANSPORT DOWN DERP queued write timeout",
             {"kind": "derp_transport_down", "reason": "DERP queued write timeout"}),
            (b"TAILTEC DERP TRANSPORT DOWN DERP header secret=discard", {"kind": "derp_transport_down"}),
            (b"TAILTEC DERP TRANSPORT DOWN arbitrary=discard", {"kind": "derp_transport_down"}),
            (b"TAILTEC DERP TRANSPORT DOWNGRADE DERP header", None),
            (b"TAILTEC DERP TRANSPORT RELEASED", {"kind": "derp_transport_released"}),
            (b"TAILTEC DERP TRANSPORT RELEASED secret=discard", None),
        )
        for line, expected in cases:
            with self.subTest(line=line):
                self.assertEqual(SOAK.uart_event(line), expected)

    def test_uart_keeps_known_autonomous_socks_arena_sizes(self):
        prefix = b"TAILTEC SOCKS OVERLAY TX bytes="
        for size in (16384, 17024, 24576, 25216, 30976, 31616):
            with self.subTest(size=size):
                line = prefix + str(size).encode("ascii")
                self.assertEqual(SOAK.uart_event(line), {"kind": "socks_overlay_tx", "bytes": size})
        for line in (
            prefix + b"9216",
            prefix + b"30977",
            prefix + b"030976",
            prefix + b"30976 token=private",
            b"TAILTEC SOCKS OVERLAY RX bytes=24576",
        ):
            with self.subTest(line=line):
                self.assertIsNone(SOAK.uart_event(line))

    def test_uart_socks_session_diagnostics_keep_only_fixed_reasons(self):
        prefix = b"TAILTEC SOCKS SESSION ERROR "
        for reason in (b"SOCKS client closed", b"SOCKS listen timeout", b"SOCKS handshake timeout",
                       b"SOCKS relay write", b"SOCKS idle timeout"):
            with self.subTest(reason=reason):
                self.assertEqual(SOAK.uart_event(prefix + reason),
                                 {"kind": "session_error", "reason": reason.decode()})
                self.assertEqual(SOAK.uart_event(prefix + reason + b" token=private"),
                                 {"kind": "session_error"})
        self.assertEqual(SOAK.uart_event(prefix + b"unlisted"), {"kind": "session_error"})

    def test_uart_records_transport_changes_without_leaking_suffixes(self):
        journal = StubJournal()
        monitor = SOAK.Monitor(None, journal)
        cases = (
            (b"TAILTEC TCP TUNNEL DERP", "derp", "derp", "derp"),
            (b"TAILTEC UDP STANDBY READY", "udp_standby_ready", "derp", "derp"),
            (b"TAILTEC TCP TUNNEL DIRECT REACQUIRED", "direct_reacquired", "direct", "direct"),
            (b"TAILTEC DERP TRANSPORT RELEASED", "derp_transport_released", "direct", "direct"),
            (b"TAILTEC TCP TUNNEL DERP FALLBACK", "derp_fallback", "derp", "derp"),
            (b"TAILTEC TCP TUNNEL DIRECT", "direct", "direct", "direct"),
        )
        for when, (marker, kind, route, last_route) in enumerate(cases, start=1):
            with self.subTest(marker=marker):
                self.assertIsNone(SOAK.uart_event(marker + b" secret=discard"))
                event = SOAK.uart_event(marker)
                self.assertEqual(event, {"kind": kind})
                with patch.object(SOAK.time, "monotonic", return_value=when):
                    monitor.accept(event)
                self.assertEqual(monitor.route, route)
                self.assertEqual(monitor.snapshot(when, when + 0.5)["last_route"], last_route)
        self.assertEqual(journal.events, [("uart", {"kind": kind}) for _, kind, _, _ in cases])

    def test_snapshot_bounds_uart_evidence_and_seeds_route_from_preflight(self):
        monitor = SOAK.Monitor(None, StubJournal())
        with patch.object(SOAK.time, "monotonic", side_effect=[9, 110, 111, 111, 112, 114]):
            monitor.accept({"kind": "direct"})
            monitor.accept({"kind": "heap", "phase": "tunnel-ready", "used": 100, "free": 900, "peak": 200})
            monitor.accept({"kind": "derp_fallback"})
            monitor.accept({"kind": "heap", "phase": "tunnel-ready", "used": 700, "free": 300, "peak": 800})
            monitor.accept({"kind": "watchdog"})
            monitor.accept({"kind": "direct_reacquired"})

        evidence = monitor.snapshot(10, 110, observed_through=113)
        self.assertEqual(evidence["last_route"], "direct")
        self.assertEqual(evidence["uart_counts"].get("direct", 0), 0)
        self.assertEqual(evidence["uart_counts"].get("derp_fallback", 0), 0)
        self.assertEqual(evidence["uart_final_quarter_counts"].get("derp_fallback", 0), 0)
        self.assertEqual(evidence["uart_after_finish_counts"], {"derp_fallback": 1, "heap": 1, "watchdog": 1})
        self.assertEqual(evidence["peak_heap_bytes"], 200)
        self.assertEqual(evidence["min_free_heap_bytes"], 900)
        self.assertTrue(evidence["reset_observed_during_run"])
        self.assertFalse(monitor.snapshot(10, 110)["reset_observed_during_run"])
        self.assertIsNone(monitor.snapshot(10, 112)["last_route"])

    def test_recovery_requires_new_down_and_up_after_the_uart_request(self):
        journal = StubJournal()
        monitor = SOAK.Monitor(None, journal)
        monitor.accept({"kind": "recovery_ok"})

        def write(data):
            self.assertEqual(data, b"R")
            monitor.accept({"kind": "wifi_down"})
            monitor.accept({"kind": "recovery_ok"})
            return 1

        monitor.port = SimpleNamespace(write=write)
        self.assertTrue(monitor.recover(time.monotonic() + 0.1)["ok"])
        monitor.port = SimpleNamespace(write=lambda _: 1)
        self.assertFalse(monitor.recover(time.monotonic() + 0.01)["ok"])
        self.assertEqual([entry[1]["kind"] for entry in journal.events],
                         ["recovery_ok", "wifi_down", "recovery_ok"])

    def test_reports_same_phase_growth_separately_from_recorded_peak(self):
        monitor = SOAK.Monitor(None, StubJournal())
        with patch.object(SOAK.time, "monotonic", side_effect=[0, 11, 12, 13, 88, 89, 90, 95]):
            monitor.accept({"kind": "heap", "phase": "preflight", "free": 1, "peak": 999})
            for level in (100, 105, 120, 130, 170, 175):
                monitor.accept({"kind": "heap", "phase": "tunnel-ready", "used": level,
                                "free": 1000 - level, "peak": 200})
            monitor.accept({"kind": "heap", "phase": "derp-tls-start", "free": 400, "peak": 600})
        evidence = monitor.snapshot(10, 110)
        self.assertEqual(evidence["min_free_heap_bytes"], 400)
        self.assertEqual(evidence["peak_heap_bytes"], 600)
        self.assertEqual(evidence["heap_used_by_phase"]["tunnel-ready"]["late_growth"], 65)

    def make_soak(self, *extra_args):
        args = SOAK.parse_args([
            "--port", "fixture-uart", "--proxy", "100.64.0.1", "--lan", "10.0.0.2",
            "--journal", "fixture.jsonl",
            "--duration", "10", "--round-interval", "2", "--recover-every", "0", "--browser-every", "0",
            *extra_args,
        ])
        journal = StubJournal()
        first = {"ok": True, "verified_monotonic_s": 100, "verified_wall_epoch_s": 1000}
        soak = SOAK.Soak(args, None, None, SOAK.Monitor(None, journal), journal, first)
        return args, soak

    def test_uses_short_probe_completion_and_requires_final_verification_at_deadline(self):
        args, soak = self.make_soak()
        short = {"kind": "short", "ok": True, "verified_bytes": 1024, "verified_monotonic_s": 103}
        bulk = {"kind": "download", "ok": True, "verified_bytes": 32768, "verified_monotonic_s": 109}
        with patch.object(SOAK, "mixed_round", return_value={
            "transfers": [bulk, short], "verified_socket_overlap_ms": 5, "ok": True,
        }):
            soak.perform("mixed")
        self.assertEqual(soak.last_verified, 103)
        soak.ok["mixed"] = 5
        soak.last_ok["mixed"] = 109
        soak.final_probe = {"ok": True, "verified_monotonic_s": 109.9, "verified_wall_epoch_s": 1010}
        self.assertIn("final_probe_at_or_after_deadline_missing", SOAK.conclude(args, soak, None)["anomalies"])
        soak.final_probe["verified_monotonic_s"] = 110
        soak.verified_probe(soak.final_probe)
        self.assertEqual(SOAK.conclude(args, soak, None)["status"], "pass")
        soak.final_probe["verified_wall_epoch_s"] = 1009.9999
        self.assertIn("required_duration_incomplete", SOAK.conclude(args, soak, None)["anomalies"])

    def test_fails_unjustified_skips_and_distinguishes_diagnostic_window(self):
        args, soak = self.make_soak()
        soak.ok["mixed"] = 3
        soak.last_ok["mixed"] = 109
        soak.final_probe = {"ok": True, "verified_monotonic_s": 110, "verified_wall_epoch_s": 1010}
        soak.recovery_windows = [(102, 103)]
        soak.record_skips("mixed", 102, 2)
        result = SOAK.conclude(args, soak, None)
        self.assertIn("unjustified_skipped_mixed", result["anomalies"])
        self.assertEqual(result["schedule"]["mixed"], {
            "expected": 5, "succeeded": 3, "failed": 0, "missed": 2, "missed_during_diagnostic_recovery": 1,
        })

    def test_daily_soak_accepts_route_changes_as_quarter_evidence(self):
        args, soak = self.make_soak("--duration", "86400")
        final_probe = {"ok": True, "verified_monotonic_s": soak.finish + 2, "verified_wall_epoch_s": 87402}
        soak.final_probe = final_probe
        with patch.object(SOAK.time, "monotonic", side_effect=[soak.start + 1, soak.finish - 2, soak.finish + 1]):
            soak.monitor.accept(SOAK.uart_event(b"TAILTEC TCP TUNNEL DIRECT REACQUIRED"))
            soak.monitor.accept(SOAK.uart_event(b"TAILTEC UDP STANDBY READY"))
            soak.monitor.accept(SOAK.uart_event(b"TAILTEC TCP TUNNEL DERP FALLBACK"))
        result = SOAK.conclude(args, soak, None)
        self.assertNotIn("no_first_quarter_uart_route_evidence", result["anomalies"])
        self.assertIn("no_final_quarter_uart_route_evidence", result["anomalies"])
        self.assertEqual(result["last_route"], "direct")
        self.assertEqual(result["uart_after_finish_counts"], {"derp_fallback": 1})

        args, soak = self.make_soak("--duration", "86400")
        soak.final_probe = final_probe
        with patch.object(SOAK.time, "monotonic", side_effect=[soak.start + 1, soak.finish, soak.finish + 2]):
            soak.monitor.accept(SOAK.uart_event(b"TAILTEC TCP TUNNEL DIRECT REACQUIRED"))
            soak.monitor.accept(SOAK.uart_event(b"TAILTEC TCP TUNNEL DERP FALLBACK"))
            soak.monitor.accept(SOAK.uart_event(b"TAILTEC RESET WATCHDOG"))
        result = SOAK.conclude(args, soak, None)
        self.assertNotIn("no_final_quarter_uart_route_evidence", result["anomalies"])
        self.assertEqual(result["last_route"], "derp")
        self.assertIn("board_reset_or_panic", result["anomalies"])
        self.assertIsNone(result["board_uptime_lower_bound_s"])

    def test_five_hour_default_enforces_full_coverage_without_claiming_a_day(self):
        default = SOAK.parse_args(["--port", "fixture-uart", "--proxy", "100.64.0.1", "--lan", "10.0.0.2",
                                   "--journal", "test.jsonl"])
        self.assertEqual(default.duration, 18000)
        args, soak = self.make_soak("--duration", str(default.duration))
        soak.final_probe = {"ok": True, "verified_monotonic_s": soak.finish,
                            "verified_wall_epoch_s": soak.wall_start + default.duration}
        soak.verified_probe(soak.final_probe)
        result = SOAK.conclude(args, soak, None)
        self.assertTrue(result["duration_complete"])
        self.assertTrue(result["final_probe_verified"])
        self.assertFalse(result["full_day_observed"])
        self.assertEqual(result["status"], "fail")
        for anomaly in ("no_verified_diagnostic_wifi_recovery", "no_verified_socket_overlap",
                        "no_verified_controlled_browser_load", "no_first_quarter_uart_session_evidence",
                        "no_final_quarter_uart_route_evidence", "insufficient_same_phase_heap_samples"):
            self.assertIn(anomaly, result["anomalies"])

    def test_browser_bursts_forward_tab_count_and_asset_mode(self):
        args, _ = self.make_soak()
        args.browser_tabs = 4
        args.browser_parallel_assets = True
        child = SimpleNamespace(returncode=1, communicate=lambda **_: ("{}", ""))
        with patch.object(SOAK.subprocess, "Popen") as spawn:
            spawn.return_value.__enter__.return_value = child
            SOAK.browser_check(args)
            command = spawn.call_args.args[0]
        self.assertEqual(command[command.index("--tabs") + 1], "4")
        self.assertNotIn("--serial-assets", command)

    def test_failed_browser_keeps_only_bounded_diagnostics(self):
        args, _ = self.make_soak()
        healthy = {
            "mode": "direct", "verified_all": True, "verified_asset_bytes": 134144,
            "browser_demand": {"active_requests": 0, "peak_outstanding_requests": 4},
            "origin": {"peak_open_sockets": 4},
            "probe": {"latency": {"count": 3, "p50_ms": 1, "p95_ms": 3}},
        }
        transfer = {
            "kind": "transfer", "tab": 0, "slot": 2, "origin": 1, "http_status": 200,
            "browser_requests": 1, "browser_finished": 0, "browser_failed": 1,
            "origin_started": 1, "origin_finished": 0, "origin_aborted": 1,
            "result_error": "fetch_failed", "network_error": "net::ERR_CONNECTION_RESET",
            "url": "https://private.test/token",
        }
        unknown = {**transfer, "slot": 3, "result_error": "https://private.test/token",
                   "network_error": "net::ERR_TOKEN_PRIVATE", "http_status": "private"}
        missing = {"kind": "document", "tab": 0, "origin": 0, "navigation_error": "net::ERR_TIMED_OUT"}
        failed = {
            **healthy, "mode": "socks5", "verified_all": False, "verified_asset_bytes": 101376,
            "deadline_reached": False,
            "origin": {"peak_open_sockets": 5, "requests_started": 8, "responses_finished": 7,
                       "responses_aborted": 1, "active_requests": 0, "socket_peers": {"private": 7}},
            "failed_routes": [transfer, unknown, missing, {**transfer, "tab": 99},
                              {**transfer, "kind": "private"}, *([None] * 3), transfer],
        }
        child = SimpleNamespace(returncode=0)
        with patch.object(SOAK.subprocess, "Popen") as spawn:
            spawn.return_value.__enter__.return_value = child
            child.communicate = lambda **_: (json.dumps({"scenarios": [healthy, failed]}), "")
            result = SOAK.browser_check(args)
            child.communicate = lambda **_: (json.dumps({"scenarios": [healthy, {
                **failed, "verified_all": True,
            }]}), "")
            positive = SOAK.browser_check(args)
        self.assertFalse(result["ok"])
        self.assertEqual(result["process_exit"], 0)
        self.assertTrue(positive["ok"])
        self.assertNotIn("diagnostics", positive["scenarios"][1])
        self.assertNotIn("diagnostics", result["scenarios"][0])
        diagnostics = result["scenarios"][1]["diagnostics"]
        self.assertEqual(diagnostics["origin"], {
            "requests_started": 8, "responses_finished": 7, "responses_aborted": 1, "active_requests": 0,
        })
        self.assertFalse(diagnostics["deadline_reached"])
        parsed, unclassified, no_receipt = diagnostics["failed_routes"]
        self.assertEqual(parsed, {
            "kind": "transfer", "tab": 0, "slot": 2, "origin": 1, "http_status": 200,
            "browser_requests": 1, "browser_finished": 0, "browser_failed": 1,
            "origin_started": 1, "origin_finished": 0, "origin_aborted": 1,
            "result": "fetch_failed", "network_error": "ERR_CONNECTION_RESET",
        })
        self.assertNotIn("http_status", unclassified)
        self.assertEqual(unclassified["network_error"], "other")
        self.assertEqual(unclassified["result"], "other")
        self.assertEqual(no_receipt["result"], "missing")
        self.assertEqual(no_receipt["navigation_error"], "ERR_TIMED_OUT")
        self.assertNotIn("private", json.dumps(diagnostics).lower())

    def held_report(self, size=8192):
        return [
            {"event": "established", "sessions": 24, "origins": 24, "seconds": 3.1},
            {"event": "verified", "sessions": 24, "bytes_each_direction_per_session": size,
             "seconds": 8.4, "aggregate_mbps": 0.37,
             "uploads": [SOAK.hashlib.sha256(SOAK.HOLD.pattern(flow, "upload", size)).hexdigest()
                         for flow in range(24)],
             "downloads": [SOAK.hashlib.sha256(SOAK.HOLD.pattern(flow, "download", size)).hexdigest()
                           for flow in range(24)]},
            {"event": "fresh_probe", "success": True, "seconds": 0.4, "attempts": 2},
        ]

    def run_held_report(self, args, report, returncode=0):
        stdout = "\n".join(map(json.dumps, report))
        child = SimpleNamespace(returncode=returncode, communicate=lambda **_: (stdout, ""))
        with patch.object(SOAK.subprocess, "Popen") as spawn:
            spawn.return_value.__enter__.return_value = child
            result = SOAK.held_check(args)
        return result, spawn.call_args.args[0]

    def test_held_load_requires_all_clients_origins_hashes_and_a_fresh_probe(self):
        args, _ = self.make_soak("--held-every", "4")
        full, command = self.run_held_report(args, self.held_report())
        self.assertEqual(command[command.index("--connections") + 1], "24")
        self.assertEqual(command[command.index("--size") + 1], "8192")
        self.assertTrue(full["ok"])
        self.assertEqual((full["connected_sessions"], full["accepted_origins"], full["verified_sessions"]), (24, 24, 24))
        self.assertEqual((full["upload_sha256_count"], full["download_sha256_count"]), (24, 24))
        self.assertEqual(full["verified_bytes"], 24 * 8192 * 2)
        self.assertNotIn(self.held_report()[1]["uploads"][0], json.dumps(full))

        for stage, field, value, error in (
            (0, "sessions", 23, "incomplete_held_barrier"),
            (0, "origins", 23, "incomplete_held_barrier"),
            (1, "uploads", self.held_report()[1]["uploads"][:-1], "incomplete_held_transfer"),
            (1, "downloads", ["0" * 64] * 24, "incomplete_held_transfer"),
            (2, "success", False, "missing_held_fresh_probe"),
        ):
            with self.subTest(field=field):
                report = self.held_report()
                report[stage][field] = value
                result, _ = self.run_held_report(args, report)
                self.assertEqual((result["ok"], result["error"]), (False, error))

    def test_held_hashes_must_match_the_flow_direction_and_size(self):
        args, _ = self.make_soak("--held-every", "4", "--held-kib", "4")
        full, _ = self.run_held_report(args, self.held_report(4096))
        self.assertTrue(full["ok"])

        wrong_hash = self.held_report(4096)
        wrong_hash[1]["uploads"][0] = "f" * 64
        wrong_flow = self.held_report(4096)
        uploads = wrong_flow[1]["uploads"]
        uploads[0], uploads[1] = uploads[1], uploads[0]
        wrong_direction = self.held_report(4096)
        verified = wrong_direction[1]
        verified["uploads"], verified["downloads"] = verified["downloads"], verified["uploads"]
        wrong_size = self.held_report(8192)
        wrong_size[1]["bytes_each_direction_per_session"] = 4096
        for mismatch, report in (
            ("digest", wrong_hash), ("flow", wrong_flow), ("direction", wrong_direction), ("size", wrong_size),
        ):
            with self.subTest(mismatch=mismatch):
                result, _ = self.run_held_report(args, report)
                self.assertEqual((result["ok"], result["error"]), (False, "incomplete_held_transfer"))

    def test_held_load_surfaces_child_failure_after_a_verified_transfer(self):
        args, _ = self.make_soak("--held-every", "4")
        report = self.held_report()[:2] + [{"event": "failed", "sessions": 24, "origins": 26}]
        result, _ = self.run_held_report(args, report, returncode=1)
        self.assertEqual((result["ok"], result["process_exit"], result["error"]), (False, 1, "held_process_failed"))
        self.assertEqual(result["verified_bytes"], 24 * 8192 * 2)
        self.assertNotIn("diagnostics", result)

    def test_held_failure_diagnostics_only_preserve_allowlisted_counts(self):
        args, _ = self.make_soak("--held-every", "4")
        private = "https://private.test/token"
        report = [{"event": "failed", "sessions": 16, "origins": 16, "diagnostics": {
            "phase": "barrier", "error": "timeout", "raw_error": private,
            "pending": {"socks_connect": 8, "socks_method": 1000, "tcp": True, "body": "4", private: 2},
            "failures": {"tcp": {"connection_refused": 1, private: 2}, "fin": {"value_error": -1},
                         "ready": private, private: {"os_error": 1}},
        }}]
        result, _ = self.run_held_report(args, report, returncode=1)
        self.assertEqual(result, {
            "ok": False, "process_exit": 1, "connected_sessions": 16, "accepted_origins": 16,
            "error": "held_process_failed", "diagnostics": {
                "phase": "barrier", "error": "timeout", "pending": {"socks_connect": 8},
                "failures": {"tcp": {"connection_refused": 1}},
            },
        })
        report[0]["diagnostics"]["error"] = private
        malformed, _ = self.run_held_report(args, report, returncode=1)
        self.assertNotIn("diagnostics", malformed)

    def test_held_load_reaps_a_timed_out_child(self):
        args, _ = self.make_soak("--held-every", "4")
        with patch.object(SOAK.subprocess, "Popen") as spawn:
            child = spawn.return_value.__enter__.return_value
            child.communicate.side_effect = [SOAK.subprocess.TimeoutExpired("socks-hold", 95), ("", "")]
            result = SOAK.held_check(args)
            child.kill.assert_called_once_with()
            self.assertEqual(child.communicate.call_count, 2)
        self.assertEqual(result, {"ok": False, "error": "held_process_deadline"})

    def test_enabled_held_schedule_requires_verified_operations_and_final_quarter(self):
        args, soak = self.make_soak("--held-every", "4")
        soak.ok["mixed"] = 5
        soak.last_ok["mixed"] = 109
        soak.final_probe = {"ok": True, "verified_monotonic_s": 110, "verified_wall_epoch_s": 1010}
        first = SOAK.conclude(args, soak, None)
        self.assertIn("missing_verified_held", first["anomalies"])
        self.assertEqual(first["schedule"]["held"]["expected"], 2)
        soak.ok["held"] = 1
        soak.last_ok["held"] = 104
        soak.recovery_windows = [(107, 109)]
        soak.record_skips("held", 108, 1)
        missed = SOAK.conclude(args, soak, None)
        self.assertIn("unjustified_skipped_held", missed["anomalies"])
        self.assertIn("missing_final_quarter_held", missed["anomalies"])
        soak.skipped.clear()
        soak.ok["held"] = 2
        soak.last_ok["held"] = 109
        self.assertEqual(SOAK.conclude(args, soak, None)["status"], "pass")

    def test_upload_verifies_receipt_of_a_full_matching_body(self):
        data = b"some deterministic bulk data"
        digest = SOAK.hashlib.sha256(data).digest()
        fixture = SimpleNamespace(paths={"upload": "/fixture/upload"}, payloads={"upload": data},
                                  hashes={"upload": digest}, port=9000)
        args = SimpleNamespace(proxy="192.0.2.1", lan="192.0.2.2", socks_port=1080)

        @contextmanager
        def connect(*_, deadline, observe):
            client, server = socket.socketpair()
            client.settimeout(1)
            server.settimeout(1)
            expected = [None]

            def respond():
                with server, server.makefile("rb") as incoming:
                    request = incoming.readline()
                    length = 0
                    for line in iter(incoming.readline, b"\r\n"):
                        if line.startswith(b"Content-Length: "):
                            length = int(line.split(b": ")[1])
                    expected[0] = (request, incoming.read(length))
                    server.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n" + digest)

            worker = Thread(target=respond)
            worker.start()
            with client:
                yield client
            worker.join(timeout=1)
            self.assertEqual(expected[0], (b"POST /fixture/upload HTTP/1.1\r\n", data))

        with patch.object(SOAK.WIFI, "socks_connect", connect):
            result, _, _ = SOAK.transfer(args, fixture, "upload", time.perf_counter() + 1)
        self.assertTrue(result["ok"])
        self.assertEqual(result["verified_bytes"], len(data))


class SocketpairOrigin:
    server_port = 9000

    def __init__(self, address, handler):
        self.handler = handler
        self.threads = []

    def serve_forever(self, _):
        pass

    def shutdown(self):
        pass

    def server_close(self):
        for thread in self.threads:
            thread.join(timeout=3)
            if thread.is_alive():
                raise AssertionError("origin failed to close")

    def connect(self):
        client, origin = socket.socketpair()

        def serve():
            with origin:
                self.handler(origin, None, self)

        thread = Thread(target=serve, daemon=True)
        self.threads.append(thread)
        thread.start()
        client.settimeout(2)
        return client


class UploadOriginTests(unittest.TestCase):
    size = 512 * 1024
    args = SimpleNamespace(proxy="127.0.0.1", lan="127.0.0.1", socks_port=1080,
                           upload_origin_progress=True, transfer_timeout=2)

    def setUp(self):
        server = patch.object(SOAK, "ThreadingHTTPServer", SocketpairOrigin)
        server.start()
        self.addCleanup(server.stop)

    def headers(self, fixture, key, *, length=None, extra=""):
        return (
            f"POST {fixture.paths['upload']} HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n"
            f"{SOAK.UPLOAD_ID_HEADER}: {key}\r\n"
            f"Content-Length: {self.size if length is None else length}\r\n{extra}\r\n"
        ).encode("ascii")

    def post(self, fixture, key, body=b"", *, end=False, **headers):
        with fixture.server.connect() as client:
            client.sendall(self.headers(fixture, key, **headers) + body)
            if end:
                client.shutdown(socket.SHUT_WR)
            with HTTPResponse(client) as response:
                response.begin()
                return response.status, response.read()

    def test_mixed_round_preserves_end_to_end_verification_and_excludes_request_details(self):
        with SOAK.Fixture("127.0.0.1", self.size, 2, track_uploads=True) as fixture:
            @contextmanager
            def connect(*_, deadline, observe):
                with fixture.server.connect() as connection:
                    yield connection

            with ThreadPoolExecutor(max_workers=2) as pool, patch.object(SOAK.WIFI, "socks_connect",
                                                                         connect):
                result = SOAK.mixed_round(self.args, fixture, pool, 2)
            self.assertTrue(result["ok"])
            upload, short = result["transfers"]
            self.assertEqual(upload["verified_bytes"], self.size)
            self.assertEqual(short["verified_bytes"], 1024)
            self.assertNotIn("upload_origin", short)
            self.assertEqual(fixture.pending_uploads, {})
            origin = upload["upload_origin"]
            self.assertTrue(origin["headers_received"])
            self.assertEqual(origin["body_bytes_read"], self.size)
            self.assertEqual(origin["body_read_result"], "complete")
            self.assertTrue(origin["sha256_matches"])
            self.assertEqual(origin["reply_status"], 200)
            self.assertTrue(origin["reply_write_attempted"])
            self.assertLessEqual(origin["first_body_read_ms"], origin["last_body_read_ms"])
            self.assertLessEqual(origin["last_body_read_ms"], origin["observed_ms"])
            for private in ("127.0.0.1", fixture.paths["upload"], SOAK.UPLOAD_ID_HEADER):
                self.assertNotIn(private, json.dumps(result))

    def test_partial_origin_read_when_local_send_returns_and_response_times_out(self):
        prefix = 19001

        upload = self.upload_with_dropped_reply(body_limit=prefix)
        self.assertEqual((upload["ok"], upload["phase"]), (False, "receive_response"))
        self.assertIn(upload["error"], {"timeout", "TimeoutError"})
        self.assertNotIn("verified_bytes", upload)
        origin = upload["upload_origin"]
        self.assertEqual(origin["body_bytes_read"], prefix)
        self.assertIsNone(origin["sha256_matches"])
        self.assertFalse(origin["reply_write_attempted"])

    def test_origin_write_can_complete_even_when_client_response_times_out(self):
        upload = self.upload_with_dropped_reply()
        self.assertEqual((upload["ok"], upload["phase"]), (False, "receive_response"))
        self.assertIn(upload["error"], {"timeout", "TimeoutError"})
        self.assertNotIn("verified_bytes", upload)
        origin = upload["upload_origin"]
        self.assertEqual(origin["body_bytes_read"], self.size)
        self.assertTrue(origin["sha256_matches"])
        self.assertTrue(origin["reply_write_completed"])

    def upload_with_dropped_reply(self, *, body_limit=None):
        with SOAK.Fixture("127.0.0.1", self.size, 2, track_uploads=True) as fixture:
            @contextmanager
            def connect(*_, deadline, observe):
                upstream, peer = socket.socketpair()
                with upstream, peer:
                    upstream.settimeout(max(0.01, deadline - time.perf_counter()))
                    yield SimpleNamespace(sendall=send, makefile=upstream.makefile)

            def send(data):
                if body_limit is not None and len(data) == self.size:
                    data = data[:body_limit]
                origin.sendall(data)

            with fixture.server.connect() as origin, patch.object(SOAK.WIFI, "socks_connect", connect):
                upload, _, _ = SOAK.transfer(self.args, fixture, "upload", time.perf_counter() + 0.3)
            self.assertEqual(fixture.pending_uploads, {})
        return upload

    def test_late_and_duplicate_headers_cannot_claim_another_upload(self):
        with SOAK.Fixture("127.0.0.1", self.size, 2, track_uploads=True) as fixture:
            late_key, late_progress = fixture.register_upload(time.perf_counter())
            late = fixture.finish_upload(late_key, late_progress)
            first_key, first = fixture.register_upload(time.perf_counter())
            second_key, second = fixture.register_upload(time.perf_counter())
            with ThreadPoolExecutor(max_workers=3) as pool:
                sockets = [
                    pool.submit(self.post, fixture, late_key),
                    pool.submit(self.post, fixture, first_key, fixture.payloads["upload"]),
                    pool.submit(self.post, fixture, second_key, b"another body", end=True),
                ]
                self.assertEqual([request.result()[0] for request in sockets], [404, 200, 422])
            self.assertEqual(self.post(fixture, first_key)[0], 404)
            self.assertEqual(late_progress.snapshot()["body_bytes_read"], 0)
            self.assertFalse(late["headers_received"])
            self.assertEqual(fixture.finish_upload(first_key, first)["body_bytes_read"], self.size)
            truncated = fixture.finish_upload(second_key, second)
            self.assertEqual(truncated["body_bytes_read"], len(b"another body"))
            self.assertEqual(truncated["body_read_result"], "eof")
            self.assertIsNone(truncated["sha256_matches"])
            self.assertEqual(fixture.pending_uploads, {})

    def test_body_timeout_records_partial_progress_and_closes_the_origin_connection(self):
        with SOAK.Fixture("127.0.0.1", self.size, 0.2, track_uploads=True) as fixture:
            key, progress = fixture.register_upload(time.perf_counter())
            with fixture.server.connect() as client:
                client.sendall(self.headers(fixture, key) + b"prefix")
                self.assertEqual(client.recv(16), b"")
            origin = fixture.finish_upload(key, progress)
            self.assertEqual(fixture.pending_uploads, {})
        self.assertEqual(origin["body_bytes_read"], len(b"prefix"))
        self.assertEqual(origin["body_read_result"], "timeout")
        self.assertIsNone(origin["sha256_matches"])
        self.assertFalse(origin["reply_write_attempted"])

    def test_rejects_invalid_framing_and_detects_a_full_body_with_the_wrong_sha(self):
        with SOAK.Fixture("127.0.0.1", self.size, 2, track_uploads=True) as fixture:
            key, progress = fixture.register_upload(time.perf_counter())
            self.assertEqual(self.post(fixture, key, extra=f"Content-Length: {self.size}\r\n")[0], 400)
            invalid = fixture.finish_upload(key, progress)
            self.assertEqual(invalid["body_read_result"], "invalid_framing")
            self.assertEqual(invalid["body_bytes_read"], 0)
            key, progress = fixture.register_upload(time.perf_counter())
            self.assertEqual(self.post(fixture, key, bytes(self.size))[0], 422)
            wrong = fixture.finish_upload(key, progress)
            self.assertEqual(wrong["body_read_result"], "complete")
            self.assertEqual(wrong["body_bytes_read"], self.size)
            self.assertFalse(wrong["sha256_matches"])

    def test_failed_reply_write_is_visible_after_sha_verification(self):
        with SOAK.Fixture("127.0.0.1", self.size, 2, track_uploads=True) as fixture:
            key, progress = fixture.register_upload(time.perf_counter())
            with patch.object(SOAK.BaseHTTPRequestHandler, "end_headers", side_effect=BrokenPipeError):
                with self.assertRaises(SOAK.HTTPException):
                    self.post(fixture, key, fixture.payloads["upload"])
            origin = fixture.finish_upload(key, progress)
        self.assertTrue(origin["sha256_matches"])
        self.assertEqual(origin["reply_status"], 200)
        self.assertTrue(origin["reply_write_attempted"])
        self.assertIs(origin["reply_write_completed"], False)


class HeldLoopbackTests(unittest.IsolatedAsyncioTestCase):
    async def run_held_barrier(self, *, truncate_method=False):
        sessions = []

        async def serve(reader, writer, index):
            origin = None
            try:
                self.assertEqual(await reader.readexactly(3), b"\x05\x01\x00")
                if index == 21 and truncate_method:
                    writer.write(b"\x05")
                    await writer.drain()
                    return
                if index <= 20:
                    writer.write(b"\x05\x00")
                    await writer.drain()
                    request = await reader.readexactly(10)
                    self.assertEqual(request[:8], b"\x05\x01\x00\x01\x7f\x00\x00\x01")
                    if index <= 16:
                        _, origin = await asyncio.open_connection("127.0.0.1", int.from_bytes(request[8:], "big"))
                        writer.write(b"\x05\x00\x00\x01" + bytes(6))
                        await writer.drain()
                self.assertEqual(await reader.read(), b"")
            finally:
                if origin is not None:
                    origin.close()
                    await origin.wait_closed()
                writer.close()
                await writer.wait_closed()

        def accept(reader, writer):
            sessions.append(asyncio.create_task(serve(reader, writer, len(sessions) + 1)))

        server = await asyncio.start_server(accept, "127.0.0.1", 0)
        args = SimpleNamespace(proxy="127.0.0.1", lan="127.0.0.1", socks_port=server.sockets[0].getsockname()[1],
                               held_kib=8, held_timeout=5)
        async with server:
            result = await asyncio.to_thread(SOAK.held_check, args)
            await asyncio.wait_for(asyncio.gather(*sessions), 2)
        return result

    async def test_held_barrier_timeout_attributes_all_stalled_sessions(self):
        result = await self.run_held_barrier()
        self.assertEqual(result, {
            "ok": False, "process_exit": 1, "connected_sessions": 16, "accepted_origins": 16,
            "error": "held_process_failed", "diagnostics": {
                "phase": "barrier", "error": "timeout",
                "pending": {"ready": 16, "origin_ready": 16, "socks_connect": 4, "socks_method": 4},
                "failures": {},
            },
        })

    async def test_held_barrier_failure_counts_incomplete_method_reply(self):
        result = await self.run_held_barrier(truncate_method=True)
        self.assertEqual((result["connected_sessions"], result["accepted_origins"]), (16, 16))
        self.assertEqual(result["error"], "held_process_failed")
        self.assertEqual(result["diagnostics"]["phase"], "barrier")
        self.assertEqual(result["diagnostics"]["error"], "incomplete_read")
        self.assertEqual(result["diagnostics"]["failures"], {"socks_method": {"incomplete_read": 1}})


if __name__ == "__main__":
    unittest.main()
