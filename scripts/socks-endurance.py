"""Run a timed Tailtec SOCKS5 soak and record verified traffic and UART evidence."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import fcntl
import getpass
import hashlib
from http.client import HTTPException, HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
from ipaddress import IPv4Address, IPv4Network
import json
from math import ceil
import os
from pathlib import Path
import re
import select
import signal
from socket import timeout as SocketTimeout
from statistics import median
import subprocess
import sys
import termios
from threading import Barrier, Condition, Event, Lock, Thread
import time
import tty
from urllib.parse import urlsplit
from uuid import uuid4
import warnings


SCRIPTS = Path(__file__).resolve().parent
WIFI_SPEC = importlib.util.spec_from_file_location("wifi_check", SCRIPTS / "wifi-check.py")
WIFI = importlib.util.module_from_spec(WIFI_SPEC)
WIFI_SPEC.loader.exec_module(WIFI)
HOLD_SPEC = importlib.util.spec_from_file_location("socks_hold", SCRIPTS / "socks-hold.py")
HOLD = importlib.util.module_from_spec(HOLD_SPEC)
HOLD_SPEC.loader.exec_module(HOLD)
PRIVATE_LAN = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
HELD_SESSIONS = 24
DEFAULT_SOAK_DURATION = 18000
ONE_DAY = 86400
HELD_FRESH_TIMEOUT = 15
MEMORY = re.compile(
    rb"TAILTEC MEMORY phase=(tunnel-start|tunnel-end|tunnel-ready|map-initial|map-update|control-rsa|derp-rsa) "
    rb"capacity=(\d{1,9}) used=(\d{1,9}) free=(\d{1,9}) peak_since_boot=(\d{1,9}) "
    rb"allocated_since_boot=(\d{1,12}) freed_since_boot=(\d{1,12}) sp=0x[0-9a-fA-F]{8}"
)
DERP_MEMORY = re.compile(rb"TAILTEC DERP TLS START free=(\d{1,9}) peak_since_boot=(\d{1,9})")
TLS_RSA_MEMORY = re.compile(rb"TAILTEC TLS RSA MEMORY phase=(control-rsa|derp-rsa) largest_region_free=([0-9]{1,5})")
TLS_HANDSHAKE_ERROR = re.compile(
    rb"TAILTEC (TLS HANDSHAKE|DERP TLS) "
    rb"(OutOfMemory|InsufficientSpace|InvalidCertificate|InvalidSignature|InvalidRecord|IoError)"
)
ROM_RESET = re.compile(
    rb"rst:0x([0-9a-fA-F]{1,2}) \([A-Z0-9_]{1,28}\)"
    rb"(?:,boot:0x[0-9a-fA-F]{1,2} \((?:SPI_FAST_FLASH_BOOT|DOWNLOAD\(USB/UART0\))\))?"
)
# ESP32-S3 SocResetReason codes. Only the fixed category reaches the journal.
ROM_RESET_REASONS = {
    0x01: "power_on_brownout_or_super_wdt", 0x03: "system_software", 0x05: "deep_sleep",
    0x07: "system_mwdt0", 0x08: "system_mwdt1", 0x09: "system_rtc_wdt",
    0x0B: "cpu_mwdt0", 0x0C: "cpu_software", 0x0D: "cpu_rtc_wdt",
    0x0F: "brownout", 0x10: "rtc_wdt", 0x11: "cpu_mwdt1", 0x12: "super_wdt",
    0x13: "clock_glitch", 0x14: "efuse_crc", 0x15: "usb_uart", 0x16: "usb_jtag",
    0x17: "power_glitch",
}
ROM_SAVED_PC = re.compile(rb"Saved PC:0x([0-9a-fA-F]{8})")
# ESP32-S3 mask ROM, instruction RAM and flash-mapped code windows.
ESP32_S3_CODE_RANGES = ((0x40000000, 0x40060000), (0x40374000, 0x403E0000), (0x42000020, 0x44000000))
SESSION = re.compile(rb"TAILTEC SOCKS SESSION AUTONOMOUS upload=(\d{1,9}) download=(\d{1,9})")
CONTROL = re.compile(
    rb"TAILTEC CONTROL stage=(key|map-initial|map-http|map-https|publish-http|publish-https) "
    rb"elapsed_ms=(\d{1,12}) result=(.{1,64})"
)
CONTROL_REASONS = frozenset({
    b"ok", b"time", b"key", b"DNS", b"TCP", b"timeout", b"TLS", b"TLS authentication",
    b"memory", b"identity", b"entropy", b"Roughtime quorum unavailable", b"Roughtime public key",
    b"key JSON", b"key format", b"legacy key format", b"HTTP encoding", b"HTTP response length",
    b"HTTP response limit", b"HTTP headers", b"HTTP status", b"HTTP read", b"HTTP write",
    b"HTTP flush", b"HTTP truncated", b"handshake initiation", b"handshake read",
    b"handshake rejected", b"handshake frame", b"handshake authentication",
    b"HTTP/2 I/O", b"HTTP/2 EOF", b"HTTP/2 reset", b"HTTP/2 GOAWAY", b"HTTP/2 closed",
    b"HTTP/2 protocol", b"HTTP/2 limit", b"HTTP/2 status", b"Noise EOF", b"Noise reset",
    b"Noise timeout", b"Noise record", b"map ended", b"map timeout", b"map stale",
    b"map result", b"map request", b"map length", b"map capacity", b"map invalid", b"map busy",
    b"map identity", b"map missing initial", b"map authorization", b"map expired",
})
MAP_REFRESH_REASONS = frozenset({
    b"map refresh", b"map ended", b"Noise EOF", b"Noise reset", b"Noise timeout",
    b"HTTP/2 EOF", b"HTTP/2 I/O", b"DNS", b"TCP", b"timeout", b"map timeout",
})
RECOVERY_REASONS = frozenset({b"profile", b"disconnect", b"association", b"DHCP", b"DNS", b"TCP", b"HTTP"})
SOCKS_SESSION_REASONS = frozenset({
    b"SOCKS listen", b"SOCKS listen timeout", b"SOCKS peer", b"SOCKS client closed",
    b"SOCKS handshake queue", b"SOCKS handshake memory", b"SOCKS handshake timeout",
    b"SOCKS request", b"SOCKS read", b"SOCKS write", b"SOCKS relay read", b"SOCKS relay write",
    b"SOCKS send closed", b"SOCKS idle timeout", b"SOCKS close", b"SOCKS close timeout",
})
DERP_TRANSPORT_REASONS = frozenset({
    b"DERP I/O ended", b"DERP I/O halted", b"DERP header", b"DERP read", b"DERP frame header",
    b"DERP frame length", b"DERP frame", b"DERP write length", b"HTTP write", b"DERP flush",
    b"DERP queued frame", b"DERP queued recipient", b"DERP queued frame kind",
    b"DERP queued authorization changed", b"DERP queued write timeout", b"DERP restarting",
    b"DERP peer gone", b"DERP peer", b"DERP handshake", b"DERP map", b"DERP map changed",
    b"DERP discovery", b"DERP discovery region", b"entropy", b"TCP tunnel policy", b"TCP tunnel packet",
})
ROUTE_REASONS = CONTROL_REASONS | DERP_TRANSPORT_REASONS | {
    b"SOCKS peer idle", b"direct discovery timeout", b"direct endpoint changed", b"direct peer",
    b"direct expired", b"direct map", b"direct policy", b"DERP expired", b"DERP timeout",
    b"DERP standby reconnect", b"DERP discovery timeout", b"DERP connect timeout", b"DERP DNS",
    b"DERP TCP", b"DERP TLS", b"DERP TLS authentication", b"DERP region", b"DERP peer discovery",
    b"DERP close", b"DERP close timeout", b"WireGuard timer", b"TCP tunnel encode",
    b"TCP tunnel map", b"TCP tunnel peer", b"tunnel closed",
}
ROUTE_STATUS = {
    "direct": "direct",
    "direct_reacquired": "direct",
    "derp": "derp",
    "derp_fallback": "derp",
}
# A ROM reset reason annotates the firmware boot without counting as another reset.
RESET_STATUS = {"boot", "watchdog", "panic"}
ROUTE_CLEARED_STATUS = RESET_STATUS | {"wifi_down", "control_retry", "route_retry"}
STATUS = {
    b"TAILTEC BOOT": "boot",
    b"TAILTEC RESET WATCHDOG": "watchdog",
    b"Tailtec: panic": "panic",
    b"Tailtec: alive": "app_alive",
    b"TAILTEC TCP TUNNEL DIRECT REACQUIRED": "direct_reacquired",
    b"TAILTEC TCP TUNNEL DERP FALLBACK": "derp_fallback",
    b"TAILTEC TCP TUNNEL DIRECT": "direct",
    b"TAILTEC TCP TUNNEL DERP": "derp",
    b"TAILTEC UDP STANDBY READY": "udp_standby_ready",
    b"TAILTEC DERP TRANSPORT RELEASED": "derp_transport_released",
    b"TAILTEC RECOVERY DOWN": "wifi_down",
    b"TAILTEC OK RECOVERY": "recovery_ok",
    b"TAILTEC OK RECOVERY DHCP": "autonomous_recovery_dhcp",
    b"TAILTEC OK BOOT DHCP": "boot_dhcp",
    b"TAILTEC OK WIFI SWITCH DHCP": "wifi_switch_dhcp",
    b"TAILTEC AUTO TIME OK": "control_time_ok",
    b"TAILTEC WIFI SWITCH AFTER CONTROL FAILURES": "control_wifi_switch",
    b"TAILTEC MAP KEEPALIVE": "map_keepalive",
    b"TAILTEC MAP PUBLISH TIMEOUT HTTP/2 settings": "map_publish_settings_timeout",
    b"TAILTEC MAP PUBLISH TIMEOUT response": "map_publish_response_timeout",
    b"TAILTEC MAP PUBLISH RETRY HTTPS": "map_publish_https_retry",
    b"TAILTEC MAP PUBLISH CONFIRMED BY LIVE MAP": "map_publish_confirmed",
    b"TAILTEC MAP LOCAL NETWORK UPDATED": "map_network_updated",
    b"TAILTEC DIAG MAP DROP": "diagnostic_map_drop",
    b"TAILTEC MAP REFRESH COMPLETE": "map_refresh_complete",
    b"TAILTEC MAP REFRESH TLS RSA RETRY": "map_refresh_tls_rsa_retry",
    b"TAILTEC MAP TEST SILENCE START": "map_test_silence_start",
    b"TAILTEC MAP TEST TRANSPORT ABORT": "map_test_transport_abort",
    b"TAILTEC ROUTE WIREGUARD REKEY DEFERRED": "route_wireguard_rekey_deferred",
    b"TAILTEC ROUTE WIREGUARD REKEY RECOVERED": "route_wireguard_rekey_recovered",
}


def uart_event(line):
    if line in STATUS:
        return {"kind": STATUS[line]}
    if match := re.fullmatch(rb"TAILTEC MAP REFRESH START(?: ([a-zA-Z0-9 /_-]{1,48}))?", line):
        event = {"kind": "map_refresh_start"}
        if match[1] in MAP_REFRESH_REASONS:
            event["reason"] = match[1].decode("ascii")
        return event
    if re.fullmatch(rb"TAILTEC BOARD PANIC [A-Za-z0-9_.-]{1,64} [0-9]{1,8}", line):
        return {"kind": "panic"}
    if match := ROM_RESET.fullmatch(line):
        code = int(match[1], 16)
        if code in ROM_RESET_REASONS:
            return {"kind": "reset_reason", "code": code, "reason": ROM_RESET_REASONS[code]}
        return None
    if match := TLS_RSA_MEMORY.fullmatch(line):
        largest_region_free = int(match[2])
        if largest_region_free < 24 * 1024:
            return {"kind": "tls_rsa_memory", "phase": match[1].decode("ascii"),
                    "largest_region_free": largest_region_free}
        return None
    if match := TLS_HANDSHAKE_ERROR.fullmatch(line):
        return {"kind": "tls_handshake_error", "transport": "control" if match[1] == b"TLS HANDSHAKE" else "derp",
                "reason": match[2].decode("ascii")}
    if match := MEMORY.fullmatch(line):
        return {
            "kind": "heap", "phase": match[1].decode("ascii"), "capacity": int(match[2]),
            "used": int(match[3]), "free": int(match[4]), "peak": int(match[5]),
            "allocated": int(match[6]), "freed": int(match[7]),
        }
    if match := DERP_MEMORY.fullmatch(line):
        return {"kind": "heap", "phase": "derp-tls-start", "free": int(match[1]), "peak": int(match[2])}
    if match := SESSION.fullmatch(line):
        return {"kind": "session", "upload": int(match[1]), "download": int(match[2])}
    if match := re.fullmatch(rb"TAILTEC SOCKS OVERLAY TX bytes=(16384|17024|24576|25216|30976|31616)", line):
        return {"kind": "socks_overlay_tx", "bytes": int(match[1])}
    if match := CONTROL.fullmatch(line):
        event = {"kind": "control_stage", "stage": match[1].decode("ascii"), "elapsed_ms": int(match[2])}
        if match[3] in CONTROL_REASONS:
            event["result"] = match[3].decode("ascii")
        return event
    if re.fullmatch(rb"TAILTEC SOCKS LISTEN (?:[0-9]{1,3}\.){3}[0-9]{1,3} [0-9]{1,5}", line):
        return {"kind": "listener"}
    for prefix, kind, allowed in (
        (b"TAILTEC ERROR RECOVERY ", "recovery_error", RECOVERY_REASONS),
        (b"TAILTEC RETRY RECOVERY ", "recovery_retry", RECOVERY_REASONS),
        (b"TAILTEC RETRY BOOT ", "boot_retry", RECOVERY_REASONS),
        (b"TAILTEC RETRY WIFI SWITCH ", "wifi_switch_retry", RECOVERY_REASONS),
        (b"TAILTEC SOCKS SESSION ERROR ", "session_error", SOCKS_SESSION_REASONS),
        (b"TAILTEC AUTO SOCKS RETRY ", "route_retry", ROUTE_REASONS),
        (b"TAILTEC DERP TRANSPORT DOWN ", "derp_transport_down", DERP_TRANSPORT_REASONS),
        (b"TAILTEC AUTO RETRY ", "control_retry", CONTROL_REASONS),
        (b"TAILTEC MAP RETRY ", "map_retry", CONTROL_REASONS),
    ):
        if line.startswith(prefix):
            event = {"kind": kind}
            reason = line.removeprefix(prefix)
            if reason in allowed:
                event["reason"] = reason.decode("ascii")
            return event
    return None


class Journal:
    def __init__(self, stream):
        self.stream = stream
        self.lock = Lock()

    def write(self, event, **data):
        with self.lock:
            record = {
                "event": event,
                "wall_time": datetime.now(timezone.utc).isoformat(),
                "monotonic_s": round(time.monotonic(), 6),
                **data,
            }
            self.stream.write(json.dumps(record, separators=(",", ":")) + "\n")
            self.stream.flush()
            os.fsync(self.stream.fileno())


class Monitor:
    def __init__(self, port, journal):
        self.port = port
        self.journal = journal
        self.condition = Condition()
        self.stop = Event()
        self.counts = Counter()
        self.observed = {}
        self.heaps = {}
        self.route = None
        self.route_history = []
        self.last_reset = None
        self.last_recovery_ok = None
        self.last_wifi_down = None
        self.exception = None
        self.thread = Thread(target=self.read, name="uart-monitor", daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join()

    def accept(self, event):
        now = time.monotonic()
        kind = event["kind"]
        self.journal.write("uart", **event)
        with self.condition:
            self.counts[kind] += 1
            self.observed.setdefault(kind, []).append(now)
            if kind in ROUTE_STATUS or kind in ROUTE_CLEARED_STATUS:
                self.route = ROUTE_STATUS.get(kind)
                self.route_history.append((now, self.route))
            if kind == "heap":
                sample = (now, event.get("used"), event["free"], event["peak"])
                self.heaps.setdefault(event["phase"], []).append(sample)
            elif kind in RESET_STATUS:
                self.last_reset = now
            elif kind == "wifi_down":
                self.last_wifi_down = now
            elif kind == "recovery_ok":
                self.last_recovery_ok = now
            self.condition.notify_all()

    def read(self):
        fragment = bytearray()
        oversized = False
        reset = None
        try:
            while not self.stop.is_set():
                if not select.select([self.port], [], [], 0.25)[0]:
                    continue
                chunk = os.read(self.port.fileno(), 4096)
                if not chunk:
                    raise OSError("UART closed")
                for byte in chunk:
                    if byte == 10:
                        line = b"" if oversized else bytes(fragment).removesuffix(b"\r")
                        event = uart_event(line)
                        # The ROM prints Saved PC immediately after its reset line, when available.
                        if reset is not None and (match := ROM_SAVED_PC.fullmatch(line)):
                            pc = int(match[1], 16)
                            if any(start <= pc < end for start, end in ESP32_S3_CODE_RANGES):
                                event = {**reset, "kind": "reset_saved_pc", "pc": f"0x{pc:08x}"}
                        reset = event if event and event["kind"] == "reset_reason" else None
                        if event:
                            self.accept(event)
                        fragment.clear()
                        oversized = False
                    elif len(fragment) >= 512:
                        oversized = True
                    elif not oversized:
                        fragment.append(byte)
        except (OSError, ValueError) as error:
            with self.condition:
                self.exception = error
                self.condition.notify_all()

    def check(self):
        if self.exception is not None:
            raise OSError("UART evidence stream failed") from self.exception

    def snapshot(self, start, finish, observed_through=None):
        if observed_through is None:
            observed_through = finish
        with self.condition:
            quarter = (finish - start) / 4
            counts = {kind: sum(start <= when <= finish for when in times) for kind, times in self.observed.items()}
            early = {kind: sum(start <= when <= start + quarter for when in times) for kind, times in self.observed.items()}
            late = {kind: sum(finish - quarter <= when <= finish for when in times) for kind, times in self.observed.items()}
            after_finish = {
                kind: count for kind, times in self.observed.items()
                if (count := sum(finish < when <= observed_through for when in times))
            }
            heaps = {
                phase: [sample for sample in samples if start <= sample[0] <= finish]
                for phase, samples in self.heaps.items()
            }
            all_samples = [sample for phase_samples in heaps.values() for sample in phase_samples]
            return {
                "uart_counts": counts, "uart_first_quarter_counts": early, "uart_final_quarter_counts": late,
                "uart_after_finish_counts": after_finish,
                "last_route": next((route for when, route in reversed(self.route_history) if when <= finish), None),
                "peak_heap_bytes": max((sample[3] for sample in all_samples), default=None),
                "min_free_heap_bytes": min((sample[2] for sample in all_samples), default=None),
                "heap_used_by_phase": {
                    phase: heap_trend(samples, start + quarter, finish - quarter)
                    for phase, samples in heaps.items()
                    if any(sample[1] is not None for sample in samples)
                },
                "reset_observed_during_run": any(counts.get(kind) or after_finish.get(kind) for kind in RESET_STATUS),
            }

    def recover(self, deadline):
        with self.condition:
            previous_errors = self.counts["recovery_error"]
            requested = time.monotonic()
            if self.port.write(b"R") != 1:
                raise OSError("Incomplete UART recovery request")
            while (now := time.monotonic()) < deadline:
                self.check()
                down, restored = self.last_wifi_down, self.last_recovery_ok
                if down is not None and restored is not None and requested <= down <= restored:
                    return {"ok": True, "wifi_down_ms": milliseconds(down - requested),
                            "wifi_up_ms": milliseconds(restored - requested)}
                if self.last_reset is not None and self.last_reset >= requested:
                    return {"ok": False, "error": "board_reset_during_recovery"}
                if self.counts["recovery_error"] > previous_errors:
                    return {"ok": False, "error": "uart_recovery_error"}
                self.condition.wait(min(0.5, deadline - now))
        return {"ok": False, "error": "no_ordered_wifi_down_and_recovery_ok_before_deadline"}


def heap_trend(samples, first_quarter_end, final_quarter_start):
    used = [value for _, value, _, _ in samples if value is not None]
    early = [value for when, value, _, _ in samples if when <= first_quarter_end and value is not None]
    late = [value for when, value, _, _ in samples if when >= final_quarter_start and value is not None]
    result = {"samples": len(used), "min": min(used), "max": max(used),
              "first_quarter_samples": len(early), "final_quarter_samples": len(late)}
    if len(early) >= 3 and len(late) >= 3:
        result["early_median"] = median(early)
        result["late_median"] = median(late)
        result["late_growth"] = result["late_median"] - result["early_median"]
    return result


def milliseconds(seconds):
    return round(seconds * 1000, 1)


@contextmanager
def open_uart(path, selected, *, passive=False):
    access, mode = (os.O_RDONLY, "rb") if passive else (os.O_RDWR, "r+b")
    with os.fdopen(os.open(path, access | os.O_NOCTTY), mode, buffering=0) as port:
        try:
            fcntl.flock(port, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise OSError("Cannot acquire exclusive endurance UART lock") from error
        previous = termios.tcgetattr(port)
        try:
            tty.setraw(port, termios.TCSANOW)
            raw = termios.tcgetattr(port)
            raw[4] = raw[5] = termios.B115200
            raw[6][termios.VMIN] = 0
            raw[6][termios.VTIME] = 0
            termios.tcsetattr(port, termios.TCSANOW, raw)
            if not passive:
                termios.tcflush(port, termios.TCIFLUSH)
            if selected:
                if WIFI.select_saved_network(port, selected):
                    raise ValueError("Could not select the saved profile")
                del selected
            yield port
        finally:
            termios.tcsetattr(port, termios.TCSANOW, previous)


UPLOAD_ID_HEADER = "X-Tailtec-Upload-Id"


class UploadProgress:
    def __init__(self, started, expected_bytes):
        self.started = started
        self.lock = Lock()
        self.fields = {
            "headers_received": False,
            "expected_body_bytes": expected_bytes,
            "body_bytes_read": 0,
            "first_body_read_ms": None,
            "last_body_read_ms": None,
            "body_read_result": None,
            "sha256_matches": None,
            "reply_status": None,
            "reply_write_attempted": False,
            "reply_write_completed": None,
        }

    def update(self, **fields):
        with self.lock:
            self.fields.update(fields)

    def read(self, size):
        with self.lock:
            elapsed = milliseconds(time.perf_counter() - self.started)
            if not self.fields["body_bytes_read"]:
                self.fields["first_body_read_ms"] = elapsed
            self.fields["body_bytes_read"] += size
            self.fields["last_body_read_ms"] = elapsed

    def snapshot(self):
        with self.lock:
            return {**self.fields, "observed_ms": milliseconds(time.perf_counter() - self.started)}


class Fixture:
    def __init__(self, host, size, timeout, *, track_uploads=False):
        self.paths = {kind: "/" + uuid4().hex + "/" + kind for kind in ("short", "download", "upload")}
        self.payloads = {
            kind: hashlib.shake_256(path.encode("ascii")).digest(1024 if kind == "short" else size)
            for kind, path in self.paths.items()
        }
        self.hashes = {kind: hashlib.sha256(body).digest() for kind, body in self.payloads.items()}
        self.pending_uploads = {}
        self.uploads_lock = Lock()
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                self.upload_deadline = time.perf_counter() + timeout
                self.request.settimeout(timeout)
                super().setup()

            def handle(self):
                try:
                    super().handle()
                except OSError:
                    # Avoid socketserver printing peer addresses for transport failures.
                    pass

            def do_GET(self):
                for kind in ("short", "download"):
                    if self.path == fixture.paths[kind]:
                        self.reply(200, fixture.payloads[kind])
                        return
                self.reply(404, b"")

            def do_POST(self):
                if self.path != fixture.paths["upload"]:
                    self.reply(404, b"")
                    return
                if track_uploads:
                    keys = self.headers.get_all(UPLOAD_ID_HEADER, [])
                    progress = fixture.claim_upload(keys[0]) if len(keys) == 1 else None
                    if progress is None:
                        self.reply(404, b"")
                    else:
                        self.read_upload(progress)
                    return
                payload = fixture.payloads["upload"]
                if self.headers.get("Content-Length") != str(len(payload)):
                    self.reply(400, b"")
                    return
                digest = hashlib.sha256(self.rfile.read(len(payload))).digest()
                self.reply(200 if digest == fixture.hashes["upload"] else 422, digest)

            def set_upload_timeout(self):
                remaining = self.upload_deadline - time.perf_counter()
                if remaining <= 0:
                    raise TimeoutError
                self.request.settimeout(remaining)

            def read_upload(self, progress):
                remaining = len(fixture.payloads["upload"])
                if (self.headers.get_all("Content-Length") != [str(remaining)]
                        or self.headers.get("Transfer-Encoding") is not None):
                    progress.update(body_read_result="invalid_framing")
                    self.reply(400, b"", progress)
                    return
                digest = hashlib.sha256()
                try:
                    while remaining:
                        self.set_upload_timeout()
                        chunk = self.rfile.read1(min(remaining, 65536))
                        if not chunk:
                            break
                        progress.read(len(chunk))
                        digest.update(chunk)
                        remaining -= len(chunk)
                except (TimeoutError, SocketTimeout):
                    progress.update(body_read_result="timeout")
                    return
                except OSError:
                    progress.update(body_read_result="read_error")
                    return
                digest = digest.digest()
                if remaining:
                    progress.update(body_read_result="eof")
                    self.reply(422, digest, progress)
                else:
                    matches = digest == fixture.hashes["upload"]
                    progress.update(body_read_result="complete", sha256_matches=matches)
                    self.reply(200 if matches else 422, digest, progress)

            def reply(self, status, body, progress=None):
                if progress is not None:
                    progress.update(reply_status=status)
                    try:
                        self.set_upload_timeout()
                    except TimeoutError:
                        return
                    progress.update(reply_write_attempted=True)
                try:
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if progress is not None:
                        self.set_upload_timeout()
                    self.wfile.write(body)
                except OSError:
                    if progress is not None:
                        progress.update(reply_write_completed=False)
                    return
                if progress is not None:
                    progress.update(reply_write_completed=True)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer((str(host), 0), Handler)
        self.thread = Thread(target=self.server.serve_forever, args=(0.1,), daemon=True)

    def register_upload(self, started):
        key = uuid4().hex
        progress = UploadProgress(started, len(self.payloads["upload"]))
        with self.uploads_lock:
            self.pending_uploads[key] = progress
        return key, progress

    def claim_upload(self, key):
        # Consume the key on first claim. A duplicate can never update these counters.
        with self.uploads_lock:
            progress = self.pending_uploads.pop(key, None)
            if progress is not None:
                progress.update(headers_received=True)
            return progress

    def finish_upload(self, key, progress):
        # Cut off late headers and snapshot without waiting for the origin thread.
        with self.uploads_lock:
            self.pending_uploads.pop(key, None)
            return progress.snapshot()

    @property
    def port(self):
        return self.server.server_port

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()


class ConnectDiagnostics:
    def __init__(self):
        self.stages = []
        self.source_port = None

    def __call__(self, stage=None, *, connection=None):
        if connection is not None:
            try:
                self.source_port = connection.getsockname()[1] or None
            except OSError:
                pass
        if stage is not None:
            self.stages.append((stage, time.monotonic()))

    def result(self, *, failed=False):
        mark = time.monotonic()
        return {
            "source_port": self.source_port,
            "failed_substage": self.stages[-1][0] if failed and self.stages else None,
            "stages": [
                {"stage": stage, "started_monotonic_s": round(started, 6),
                 "duration_ms": milliseconds(finished - started)}
                for (stage, started), finished in zip(
                    self.stages, [start for _, start in self.stages[1:]] + [mark],
                )
            ],
        }


def transfer(args, fixture, kind, deadline):
    started = time.perf_counter()
    upload = kind == "upload"
    key, progress = (None, None)
    if upload and getattr(args, "upload_origin_progress", False):
        key, progress = fixture.register_upload(started)
    phase = "connect"
    connected = None
    diagnostics = ConnectDiagnostics()
    connect_details = None
    try:
        with WIFI.socks_connect(
            args.proxy, None, args.socks_port, args.lan, fixture.port, deadline=deadline, observe=diagnostics
        ) as connection:
            connected = time.perf_counter()
            connect_details = diagnostics.result()
            phase = "send_request"
            data = fixture.payloads[kind]
            headers = (
                f"{'POST' if upload else 'GET'} {fixture.paths[kind]} HTTP/1.1\r\n"
                f"Host: {args.lan}:{fixture.port}\r\nConnection: close\r\n"
                + (f"Content-Length: {len(data)}\r\n" if upload else "")
                + (f"{UPLOAD_ID_HEADER}: {key}\r\n" if key is not None else "") + "\r\n"
            ).encode("ascii")
            connection.sendall(headers)
            if upload:
                connection.sendall(data)
            phase = "receive_response"
            expected = fixture.hashes[kind] if upload else data
            with HTTPResponse(connection) as response:
                response.begin()
                if response.status != 200 or response.length != len(expected):
                    raise ValueError("unexpected HTTP response")
                if response.read(len(expected)) != expected:
                    raise ValueError("fixture body mismatch")
            complete = time.perf_counter()
        result = {
            "kind": kind, "ok": True, "verified_bytes": len(data),
            "connect_ms": milliseconds(connected - started), "duration_ms": milliseconds(complete - started),
            "connect_diagnostics": connect_details,
            "verified_monotonic_s": time.monotonic(), "verified_wall_epoch_s": time.time(),
        }
    except (HTTPException, OSError, ValueError) as error:
        result = {"kind": kind, "ok": False, "phase": phase, "error": type(error).__name__,
                  "duration_ms": milliseconds(time.perf_counter() - started),
                  "connect_diagnostics": connect_details or diagnostics.result(failed=True)}
        complete = time.perf_counter()
    finally:
        if key is not None:
            origin = fixture.finish_upload(key, progress)
    if key is not None:
        result["upload_origin"] = origin
    return result, connected, complete


def mixed_round(args, fixture, pool, index):
    deadline = time.perf_counter() + args.transfer_timeout
    gate = Barrier(2, timeout=args.transfer_timeout)

    def worker(kind):
        gate.wait()
        return transfer(args, fixture, kind, deadline)

    bulk = "download" if index % 2 else "upload"
    futures = [pool.submit(worker, kind) for kind in (bulk, "short")]
    results = [future.result() for future in futures]
    overlap = 0
    if all(connected is not None for _, connected, _ in results):
        overlap = max(0, min(end for _, _, end in results) - max(start for _, start, _ in results))
    return {"ok": all(result["ok"] for result, _, _ in results),
            "verified_socket_overlap_ms": milliseconds(overlap),
            "transfers": [result for result, _, _ in results]}


def wait_for_proxy(args, fixture, monitor, deadline):
    attempts = 0
    while (now := time.perf_counter()) < deadline:
        monitor.check()
        attempts += 1
        result, _, _ = transfer(args, fixture, "short", min(deadline, now + args.transfer_timeout))
        if result["ok"]:
            return {"ok": True, "attempts": attempts, "probe": result}
        time.sleep(min(0.5, max(0, deadline - time.perf_counter())))
    return {"ok": False, "attempts": attempts}


BROWSER_NETWORK_ERRORS = frozenset({
    "ERR_ABORTED", "ERR_ADDRESS_UNREACHABLE", "ERR_CONNECTION_ABORTED", "ERR_CONNECTION_CLOSED",
    "ERR_CONNECTION_FAILED", "ERR_CONNECTION_REFUSED", "ERR_CONNECTION_RESET",
    "ERR_CONNECTION_TIMED_OUT", "ERR_CONTENT_LENGTH_MISMATCH", "ERR_EMPTY_RESPONSE",
    "ERR_FAILED", "ERR_HTTP2_PROTOCOL_ERROR", "ERR_INVALID_HTTP_RESPONSE",
    "ERR_INVALID_RESPONSE", "ERR_NAME_NOT_RESOLVED", "ERR_NETWORK_CHANGED",
    "ERR_PROXY_CONNECTION_FAILED", "ERR_SOCKS_CONNECTION_FAILED", "ERR_SOCKS_CONNECTION_HOST_UNREACHABLE",
    "ERR_TIMED_OUT",
})
BROWSER_RESULT_ERRORS = ("aborted", "fetch_failed", "http_error", "length_mismatch", "content_mismatch")


def browser_failure_diagnostics(case, tabs):
    def numbers(source, keys):
        return {key: source[key] for key in keys
                if type(source.get(key)) is int and 0 <= source[key] <= 65535}

    def network_error(value):
        code = value.removeprefix("net::") if isinstance(value, str) else ""
        return code if code in BROWSER_NETWORK_ERRORS else "other"

    diagnostics = {"origin": numbers(case["origin"], (
        "requests_started", "responses_finished", "responses_aborted", "active_requests",
    ))}
    if type(case.get("deadline_reached")) is bool:
        diagnostics["deadline_reached"] = case["deadline_reached"]
    routes = case.get("failed_routes")
    if not isinstance(routes, list):
        return diagnostics
    failures = diagnostics["failed_routes"] = []
    for route in routes[:tabs * 8]:
        if not isinstance(route, dict):
            continue
        kind, tab, slot, origin = (route.get(key) for key in ("kind", "tab", "slot", "origin"))
        if (kind not in ("document", "probe", "transfer") or
                type(tab) is not int or not 0 <= tab < tabs or
                type(origin) is not int or not 0 <= origin < 4):
            continue
        row = {"kind": kind, "tab": tab, "origin": origin}
        if kind != "document":
            if type(slot) is not int or not 0 <= slot < 7:
                continue
            row["slot"] = slot
        row.update(numbers(route, ("browser_requests", "browser_finished", "browser_failed",
                                   "origin_started", "origin_finished", "origin_aborted")))
        if type(route.get("http_status")) is int and 100 <= route["http_status"] <= 599:
            row["http_status"] = route["http_status"]
        code = route.get("result_error", "missing")
        row["result"] = code if code in (*BROWSER_RESULT_ERRORS, "missing") else "other"
        for key in ("network_error", "navigation_error"):
            if key in route:
                row[key] = network_error(route[key])
        failures.append(row)
    return diagnostics


def browser_check(args, live=False):
    endpoint = f"{args.proxy}:{args.socks_port}"
    common = ["--socks", endpoint, "--deadline-ms", str(args.browser_timeout * 1000)]
    if args.chrome:
        common.extend(["--chrome", args.chrome])
    if live:
        command = ["node", str(SCRIPTS / "browser-smoke.mjs"), *common, *args.https_url]
    else:
        command = [
            "node", str(SCRIPTS / "browser-bench.mjs"), *common, "--bind", str(args.lan),
            "--tabs", str(args.browser_tabs), "--transfer-kib", str(args.browser_transfer_kib),
        ]
        if not args.browser_parallel_assets:
            command.append("--serial-assets")
    with subprocess.Popen(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            stdout, _ = child.communicate(timeout=2 * args.browser_timeout + 35)
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
            child.terminate()
            try:
                child.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate()
            if isinstance(error, KeyboardInterrupt):
                raise
            return {"ok": False, "error": "browser_process_deadline"}
    try:
        report = json.loads(stdout)
        scenarios = report["scenarios"]
        result = []
        for case in scenarios:
            item = {"mode": case["mode"], "verified_all": case["verified_all"]}
            if live:
                item.update(pages=case["pages"], observed_network_errors=case["observed_network_errors"])
            else:
                item.update(verified_bytes=case["verified_asset_bytes"], demand=case["browser_demand"],
                            origin_peak=case["origin"]["peak_open_sockets"], latency=case["probe"]["latency"])
                if not item["verified_all"]:
                    item["diagnostics"] = browser_failure_diagnostics(case, args.browser_tabs)
            result.append(item)
        ok = child.returncode == 0 and len(result) == 2 and all(case["verified_all"] for case in result)
        return {"ok": ok, "process_exit": child.returncode, "scenarios": result}
    except (json.JSONDecodeError, KeyError, TypeError):
        return {"ok": False, "error": "invalid_browser_report", "process_exit": child.returncode}


def held_failure_diagnostics(event):
    diagnostics = event.get("diagnostics")
    if not isinstance(diagnostics, dict):
        return None
    phase, error = diagnostics.get("phase"), diagnostics.get("error")
    error_types = (*HOLD.FAILURE_TYPES, "other")
    if phase not in HOLD.FAILURE_PHASES or error not in error_types:
        return None

    def counts(values, keys):
        if not isinstance(values, dict):
            return {}
        return {key: values[key] for key in keys
                if type(values.get(key)) is int and 1 <= values[key] <= HOLD.MAX_FAILURE_COUNT}

    failures = {}
    raw_failures = diagnostics.get("failures")
    if isinstance(raw_failures, dict):
        for stage in HOLD.FAILURE_STAGES:
            by_type = counts(raw_failures.get(stage), error_types)
            if by_type:
                failures[stage] = by_type
    return {"phase": phase, "error": error,
            "pending": counts(diagnostics.get("pending"), HOLD.FAILURE_STAGES), "failures": failures}


def held_check(args):
    size = args.held_kib * 1024
    command = [
        sys.executable, str(SCRIPTS / "socks-hold.py"), "--proxy", str(args.proxy), "--lan", str(args.lan),
        "--port", str(args.socks_port), "--connections", str(HELD_SESSIONS), "--size", str(size),
        "--deadline", str(args.held_timeout), "--probe-deadline", str(HELD_FRESH_TIMEOUT),
    ]
    try:
        with subprocess.Popen(command, encoding="utf-8", errors="replace",
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
            try:
                stdout, _ = child.communicate(timeout=args.held_timeout + HELD_FRESH_TIMEOUT + 5)
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
                child.kill()
                child.communicate()
                if isinstance(error, KeyboardInterrupt):
                    raise
                return {"ok": False, "error": "held_process_deadline"}
    except OSError:
        return {"ok": False, "error": "held_process_io"}

    result = {"ok": False, "process_exit": child.returncode}
    try:
        events = [json.loads(line) for line in stdout.splitlines()]
    except json.JSONDecodeError:
        return {**result, "error": "invalid_held_report"}
    if not all(isinstance(event, dict) for event in events):
        return {**result, "error": "invalid_held_report"}

    def nonnegative_number(event, key):
        value = event.get(key)
        return type(value) in (float, int) and 0 <= value < float("inf")

    def expected_hashes(direction):
        return [hashlib.sha256(HOLD.pattern(flow, direction, size)).hexdigest() for flow in range(HELD_SESSIONS)]

    established = events[0] if events and events[0].get("event") == "established" else {}
    if (established.get("sessions") == HELD_SESSIONS and established.get("origins") == HELD_SESSIONS
            and nonnegative_number(established, "seconds")):
        result.update(connected_sessions=HELD_SESSIONS, accepted_origins=HELD_SESSIONS,
                      established_s=established["seconds"])
    elif child.returncode == 0:
        return {**result, "error": "incomplete_held_barrier"}

    verified = events[1] if len(events) >= 2 and events[1].get("event") == "verified" else {}
    uploads, downloads = verified.get("uploads"), verified.get("downloads")
    if (verified.get("sessions") == HELD_SESSIONS and verified.get("bytes_each_direction_per_session") == size
            and nonnegative_number(verified, "seconds") and nonnegative_number(verified, "aggregate_mbps")
            and uploads == expected_hashes("upload") and downloads == expected_hashes("download")):
        result.update(verified_sessions=HELD_SESSIONS, upload_sha256_count=len(uploads),
                      download_sha256_count=len(downloads), bytes_each_direction_per_session=size,
                      verified_bytes=2 * HELD_SESSIONS * size, transfer_s=verified["seconds"],
                      aggregate_mbps=verified["aggregate_mbps"])
    elif child.returncode == 0:
        return {**result, "error": "incomplete_held_transfer"}

    if child.returncode != 0:
        if events and events[-1].get("event") == "failed":
            failed = events[-1]
            for key, field in (("sessions", "connected_sessions"), ("origins", "accepted_origins")):
                count = failed.get(key)
                if field not in result and type(count) is int and 0 <= count <= HELD_SESSIONS:
                    result[field] = count
            diagnostics = held_failure_diagnostics(failed)
            if diagnostics is not None:
                result["diagnostics"] = diagnostics
        return {**result, "error": "held_process_failed"}
    fresh = events[2] if len(events) == 3 and events[2].get("event") == "fresh_probe" else {}
    attempts = fresh.get("attempts")
    if (fresh.get("success") is not True or type(attempts) is not int or attempts < 1
            or not nonnegative_number(fresh, "seconds")):
        return {**result, "error": "missing_held_fresh_probe"}
    return {**result, "ok": True, "fresh_probe_attempts": attempts, "fresh_probe_s": fresh["seconds"]}


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True, help="UART used for allowlisted firmware telemetry and R")
    parser.add_argument("--uart-only", action="store_true", help="passively record allowlisted UART events")
    parser.add_argument("--proxy", type=IPv4Address, metavar="ESP_IPV4")
    parser.add_argument("--socks-port", type=int, default=1080)
    parser.add_argument("--lan", type=IPv4Address, metavar="MAC_LAN_IPV4")
    parser.add_argument("--journal", type=Path, required=True, help="new private JSONL file, flushed on each event")
    parser.add_argument("--select-saved-profile", action="store_true",
                        help="prompt privately for the SSID of an already-saved network")
    parser.add_argument("--duration", type=int, default=DEFAULT_SOAK_DURATION,
                        help="minimum soak duration in seconds (default: 5 hours)")
    parser.add_argument("--round-interval", type=int, default=30, help="seconds between mixed rounds")
    parser.add_argument("--recover-every", type=int, default=3600, help="seconds between forced Wi-Fi breaks, 0 disables")
    parser.add_argument("--browser-every", type=int, default=900, help="seconds between controlled Chromium loads, 0 disables")
    parser.add_argument("--browser-tabs", type=int, default=1, help="tabs in each controlled Chromium load")
    parser.add_argument("--browser-parallel-assets", action="store_true",
                        help="start paced assets in parallel within each browser tab")
    parser.add_argument("--browser-transfer-kib", type=int, default=32, help="KiB per controlled browser transfer")
    parser.add_argument("--held-every", type=int, default=0,
                        help="seconds between verified 24-client held SOCKS loads, 0 disables")
    parser.add_argument("--held-kib", type=int, default=8, help="KiB per direction on each held SOCKS socket")
    parser.add_argument("--held-timeout", type=int, default=75,
                        help="seconds for held CONNECTs and transfers before the separate fresh probe")
    parser.add_argument("--https-every", type=int, default=3600, help="seconds between optional live HTTPS checks")
    parser.add_argument("--https-url", action="append", default=[], help="ordinary public HTTPS URL (up to four, repeatable)")
    parser.add_argument("--summary-every", type=int, default=300, help="seconds between interim summaries")
    parser.add_argument("--max-probe-gap", type=int, default=180, help="largest allowed seconds between verified SOCKS probes")
    parser.add_argument("--bulk-kib", type=int, default=128)
    parser.add_argument("--transfer-timeout", type=int, default=8)
    parser.add_argument("--upload-origin-progress", action="store_true",
                        help="record host origin progress for each mixed upload")
    parser.add_argument("--startup-timeout", type=int, default=90)
    parser.add_argument("--recovery-timeout", type=int, default=120, help="seconds for the full Wi-Fi and SOCKS restoration")
    parser.add_argument("--browser-timeout", type=int, default=12, help="seconds for each direct or SOCKS browser load")
    parser.add_argument("--chrome", help="Chromium executable if absent from the Playwright cache")
    parser.add_argument("--max-heap-growth", type=int, default=2048,
                        help="allowed increase in same-phase early-to-late median used heap")
    parser.add_argument("--min-free-heap", type=int, default=0, help="minimum free heap in recorded UART samples")
    args = parser.parse_args(argv)
    if args.uart_only:
        if args.select_saved_profile:
            parser.error("--uart-only cannot select a saved profile")
        if not 1 <= args.duration <= 604800:
            parser.error("--duration must be between 1 and 604800")
        return args
    if args.proxy is None or args.lan is None:
        parser.error("--proxy and --lan are required for a SOCKS5 soak")
    if not any(args.lan in network for network in PRIVATE_LAN):
        parser.error("--lan must be a reachable private IPv4 address on the Mac")
    for name, lower, upper in (
        ("socks_port", 1, 65535), ("duration", 1, 604800), ("round_interval", 1, 3600),
        ("recover_every", 0, 86400), ("browser_every", 0, 86400), ("https_every", 1, 86400),
        ("browser_tabs", 1, 8), ("browser_transfer_kib", 16, 2048),
        ("held_every", 0, 86400), ("held_kib", 1, 64), ("held_timeout", 1, 180),
        ("summary_every", 1, 86400), ("max_probe_gap", 1, 86400), ("bulk_kib", 16, 1024),
        ("transfer_timeout", 1, 120), ("startup_timeout", 1, 360),
        ("recovery_timeout", 1, 360), ("browser_timeout", 1, 60),
        ("max_heap_growth", 0, 512 * 1024), ("min_free_heap", 0, 512 * 1024),
    ):
        if not lower <= getattr(args, name) <= upper:
            parser.error(f"--{name.replace('_', '-')} must be between {lower} and {upper}")
    if len(args.https_url) > 4:
        parser.error("--https-url accepts at most four tabs")
    for value in args.https_url:
        url = urlsplit(value)
        if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
            parser.error("--https-url requires an ordinary HTTPS URL without credentials, query, or fragment")
    if args.max_probe_gap < args.round_interval:
        parser.error("--max-probe-gap must be at least --round-interval")
    if args.held_every >= args.duration:
        parser.error("--held-every must be shorter than --duration when enabled")
    return args


class Soak:
    def __init__(self, args, fixture, pool, monitor, journal, first_probe):
        self.args = args
        self.fixture = fixture
        self.pool = pool
        self.monitor = monitor
        self.journal = journal
        self.start = first_probe["verified_monotonic_s"]
        self.wall_start = first_probe["verified_wall_epoch_s"]
        self.finish = self.start + args.duration
        self.final_probe = None
        self.last_verified = self.start
        self.max_gap = 0
        self.rounds = 0
        self.bytes = Counter()
        self.ok = Counter()
        self.failed = Counter()
        self.skipped = Counter()
        self.justified_skips = Counter()
        self.last_ok = {}
        self.recovery_windows = []
        self.overlapping_rounds = 0
        self.max_recovery_ms = 0
        self.intervals = {
            "mixed": args.round_interval,
            "diagnostic_wifi_recovery": args.recover_every,
            "browser": args.browser_every,
            "held": args.held_every,
            "https": args.https_every if args.https_url else 0,
            "interim": args.summary_every,
        }

    def verified_probe(self, result):
        verified_at = result["verified_monotonic_s"]
        self.max_gap = max(self.max_gap, verified_at - self.last_verified)
        self.last_verified = verified_at

    def record_skips(self, kind, scheduled, count):
        if count <= 0 or kind == "interim":
            return
        self.skipped[kind] += count
        if kind == "mixed":
            interval = self.intervals[kind]
            self.justified_skips[kind] += sum(
                any(begin <= scheduled + index * interval < end for begin, end in self.recovery_windows)
                for index in range(count)
            )

    def schedule_summary(self):
        return {
            kind: {
                "expected": ceil(self.args.duration / interval) - (kind != "mixed"),
                "succeeded": self.ok[kind], "failed": self.failed[kind],
                "missed": self.skipped[kind], "missed_during_diagnostic_recovery": self.justified_skips[kind],
            }
            for kind, interval in self.intervals.items() if interval and kind != "interim"
        }

    def perform(self, kind):
        args = self.args
        if kind == "mixed":
            self.rounds += 1
            result = mixed_round(args, self.fixture, self.pool, self.rounds)
            for item in result["transfers"]:
                if item["ok"]:
                    self.bytes[item["kind"]] += item["verified_bytes"]
                    if item["kind"] == "short":
                        self.verified_probe(item)
            if result["verified_socket_overlap_ms"] > 0:
                self.overlapping_rounds += 1
            return {"round": self.rounds, **result}
        if kind == "diagnostic_wifi_recovery":
            started = time.perf_counter()
            requested = time.monotonic()
            deadline = started + args.recovery_timeout
            uart = self.monitor.recover(time.monotonic() + args.recovery_timeout)
            proxy = wait_for_proxy(args, self.fixture, self.monitor, deadline) if uart["ok"] else None
            recovered = bool(proxy and proxy["ok"])
            elapsed = milliseconds(time.perf_counter() - started)
            self.recovery_windows.append((requested, time.monotonic()))
            if recovered:
                self.verified_probe(proxy["probe"])
                self.max_recovery_ms = max(self.max_recovery_ms, elapsed)
            return {"ok": recovered, "uart": uart, "proxy": proxy, "duration_ms": elapsed}
        if kind == "held":
            started = time.monotonic()
            with self.monitor.condition:
                route_at_start = self.monitor.route
            result = held_check(args)
            completed = time.monotonic()
            with self.monitor.condition:
                route_at_end = self.monitor.route
            if "verified_bytes" in result:
                self.bytes["held"] += result["verified_bytes"]
            return {**result, "started_monotonic_s": round(started, 6), "completed_monotonic_s": round(completed, 6),
                    "last_uart_route_at_start": route_at_start, "last_uart_route_at_end": route_at_end}
        return browser_check(args, live=kind == "https")

    def snapshot(self):
        args = self.args
        final = self.final_probe if self.final_probe and self.final_probe["ok"] else None
        now = final["verified_monotonic_s"] if final else time.monotonic()
        monitor = self.monitor.snapshot(self.start, self.finish, observed_through=now)
        wall_now = final["verified_wall_epoch_s"] if final else time.time()
        elapsed, wall = now - self.start, wall_now - self.wall_start
        max_gap = max(self.max_gap, now - self.last_verified)
        anomalies = [f"{kind}_failure" for kind in sorted(self.failed)]
        if monitor["reset_observed_during_run"]:
            anomalies.append("board_reset_or_panic")
        if abs(elapsed - wall) > 15:
            anomalies.append("wall_monotonic_disagreement")
        if max_gap > args.max_probe_gap:
            anomalies.append("verified_probe_gap_exceeded")
        if monitor["min_free_heap_bytes"] is not None and monitor["min_free_heap_bytes"] < args.min_free_heap:
            anomalies.append("free_heap_below_threshold")
        for phase, trend in monitor["heap_used_by_phase"].items():
            if trend.get("late_growth", 0) > args.max_heap_growth:
                anomalies.append(f"heap_growth_{phase}")
        return {
            "elapsed_monotonic_s": round(elapsed, 3), "elapsed_wall_s": round(wall, 3),
            "required_duration_s": args.duration, "full_day_observed": bool(final and min(elapsed, wall) >= ONE_DAY),
            "duration_complete": bool(final and min(elapsed, wall) >= args.duration),
            "final_probe_verified": bool(final and now >= self.finish),
            "board_uptime_lower_bound_s": (
                round(self.last_verified - self.start, 3) if not monitor["reset_observed_during_run"] else None
            ),
            "ok": dict(self.ok), "failed": dict(self.failed), "schedule": self.schedule_summary(),
            "verified_bytes": dict(self.bytes), "mixed_rounds_with_socket_overlap": self.overlapping_rounds,
            "max_verified_probe_gap_s": round(max_gap, 3), "max_wifi_and_socks_recovery_ms": self.max_recovery_ms,
            "wifi_recovery_method": "Firmware diagnostic R. External access-point interruption was not controlled.",
            **monitor, "anomalies": anomalies,
        }

    def run(self):
        args = self.args
        due = {"mixed": self.start}
        intervals = self.intervals
        for kind, interval in intervals.items():
            if interval and kind != "mixed":
                due[kind] = self.start + interval
        finish = self.finish
        while True:
            self.monitor.check()
            kind = min(due, key=due.get)
            now = time.monotonic()
            if now >= finish:
                for name, scheduled in due.items():
                    if scheduled < finish:
                        self.record_skips(name, scheduled, ceil((finish - scheduled) / intervals[name]))
                break
            if due[kind] >= finish:
                time.sleep(min(0.25, finish - now))
                continue
            if now < due[kind]:
                time.sleep(min(0.25, due[kind] - now))
                continue
            interval = intervals[kind]
            scheduled = due[kind]
            missed = int((now - scheduled) // interval)
            due[kind] += (missed + 1) * interval
            self.record_skips(kind, scheduled, missed)
            scheduled += missed * interval
            if kind == "interim":
                output = self.snapshot()
                self.journal.write("interim", **output)
                print(json.dumps({"event": "interim", **output}), flush=True)
                continue
            self.journal.write("operation_started", operation=kind,
                               scheduled_elapsed_s=round(scheduled - self.start, 3))
            result = self.perform(kind)
            self.journal.write(kind, **result)
            (self.ok if result["ok"] else self.failed)[kind] += 1
            if result["ok"]:
                self.last_ok[kind] = time.monotonic()

        self.journal.write("operation_started", operation="final_probe", scheduled_elapsed_s=args.duration)
        self.final_probe, _, _ = transfer(args, self.fixture, "short", time.perf_counter() + args.transfer_timeout)
        self.journal.write("final_probe", **self.final_probe)
        if self.final_probe["ok"]:
            self.verified_probe(self.final_probe)
        self.monitor.check()


def conclude(args, soak, reason):
    summary = soak.snapshot()
    anomalies = summary["anomalies"]
    for name, schedule in summary["schedule"].items():
        if schedule["expected"] and not soak.ok[name]:
            anomalies.append(f"missing_verified_{name}")
        if schedule["missed"] > schedule["missed_during_diagnostic_recovery"]:
            anomalies.append(f"unjustified_skipped_{name}")
        if schedule["expected"] != schedule["succeeded"] + schedule["failed"] + schedule["missed"]:
            anomalies.append(f"incomplete_schedule_{name}")
        interval = soak.intervals[name]
        last_scheduled = (schedule["expected"] - (name == "mixed")) * interval
        if schedule["expected"] and last_scheduled >= args.duration * 0.75:
            if soak.last_ok.get(name, 0) < soak.start + args.duration * 0.75:
                anomalies.append(f"missing_final_quarter_{name}")
    if args.duration >= DEFAULT_SOAK_DURATION:
        if not soak.ok["diagnostic_wifi_recovery"]:
            anomalies.append("no_verified_diagnostic_wifi_recovery")
        if not soak.overlapping_rounds:
            anomalies.append("no_verified_socket_overlap")
        if not soak.ok["browser"]:
            anomalies.append("no_verified_controlled_browser_load")
        for quarter in ("first", "final"):
            samples = summary[f"uart_{quarter}_quarter_counts"]
            if not samples.get("session"):
                anomalies.append(f"no_{quarter}_quarter_uart_session_evidence")
            if not any(samples.get(kind) for kind in ROUTE_STATUS):
                anomalies.append(f"no_{quarter}_quarter_uart_route_evidence")
        if not any("late_growth" in trend for trend in summary["heap_used_by_phase"].values()):
            anomalies.append("insufficient_same_phase_heap_samples")
    if not summary["duration_complete"]:
        anomalies.append("required_duration_incomplete")
    if not summary["final_probe_verified"]:
        anomalies.append("final_probe_at_or_after_deadline_missing")
    return {**summary, "status": "pass" if reason is None and not anomalies else "fail",
            "stop_reason": reason, "anomalies": list(dict.fromkeys(anomalies))}


def prompt_saved_profile():
    if not sys.stdin.isatty():
        raise ValueError("--select-saved-profile requires an interactive terminal")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            ssid = getpass.getpass("SSID of an already-saved Wi-Fi profile: ")
        except getpass.GetPassWarning as error:
            raise ValueError("The terminal could not hide the saved profile name") from error
    return WIFI.saved_ssid(ssid)


def collect_uart(args, journal):
    with open_uart(args.port, None, passive=True) as port, Monitor(port, journal) as monitor:
        print(f"Tailtec UART collection started for {args.duration}s, journal {args.journal}", flush=True)
        deadline = time.monotonic() + args.duration
        while (remaining := deadline - time.monotonic()) > 0:
            monitor.check()
            monitor.stop.wait(min(remaining, 0.25))
    monitor.check()
    return 0


def run(args):
    selected = prompt_saved_profile() if args.select_saved_profile else None
    descriptor = os.open(args.journal, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream, ExitStack() as stack:
        journal = Journal(stream)
        if args.uart_only:
            return collect_uart(args, journal)
        soak = None
        reason = None
        configured = vars(args) | {"journal": str(args.journal), "proxy": str(args.proxy), "lan": str(args.lan)}
        journal.write("configuration", **configured)
        try:
            port = stack.enter_context(open_uart(args.port, selected))
            del selected
            monitor = stack.enter_context(Monitor(port, journal))
            fixture = stack.enter_context(Fixture(
                args.lan, args.bulk_kib * 1024, args.transfer_timeout, track_uploads=args.upload_origin_progress,
            ))
            pool = stack.enter_context(ThreadPoolExecutor(max_workers=2))
            preflight = wait_for_proxy(args, fixture, monitor, time.perf_counter() + args.startup_timeout)
            journal.write("proxy_preflight", **preflight)
            if not preflight["ok"]:
                raise OSError("Preflight could not verify SOCKS5 access to the Mac LAN fixture")
            first, _, _ = transfer(args, fixture, "short", time.perf_counter() + args.transfer_timeout)
            journal.write("first_probe", **first)
            if not first["ok"]:
                raise OSError("The first measured SOCKS5 probe failed")
            soak = Soak(args, fixture, pool, monitor, journal, first)
            journal.write("soak_started", duration_s=args.duration)
            print(f"Tailtec soak started for {args.duration}s, journal {args.journal}", flush=True)
            soak.run()
        except KeyboardInterrupt:
            reason = "interrupted"
        except (OSError, ValueError, RuntimeError) as error:
            reason = str(error)
        if soak is None:
            result = {"status": "fail", "stop_reason": reason or "preflight_failed", "full_day_observed": False}
        else:
            result = conclude(args, soak, reason)
        journal.write("final", **result)
        print(json.dumps({"event": "final", **result}), flush=True)
        return 0 if result["status"] == "pass" else 1


def interrupt(*_):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupt)
    try:
        sys.exit(run(parse_args(sys.argv[1:])))
    except (OSError, ValueError, argparse.ArgumentTypeError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
