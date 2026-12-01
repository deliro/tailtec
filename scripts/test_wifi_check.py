import hashlib
import importlib.util
import ipaddress
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import socket
import sys
from threading import Lock, Thread
from time import perf_counter
import unittest
from unittest.mock import Mock, patch


spec = importlib.util.spec_from_file_location("wifi_check", Path(__file__).with_name("wifi-check.py"))
wifi_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wifi_check)


class WifiStartupTest(unittest.TestCase):
    def test_boot_accepts_current_and_legacy_success_markers_after_dhcp(self):
        for marker in (b"TAILTEC OK BOOT DHCP", b"TAILTEC OK BOOT DHCP DNS TCP HTTP"):
            statuses = [b"TAILTEC BOOT", b"TAILTEC DHCP 192.0.2.1/24", marker]
            with self.subTest(marker=marker), redirect_stdout(StringIO()), patch.object(
                wifi_check, "read_status", side_effect=statuses,
            ):
                self.assertEqual(wifi_check.check_boot(None), 0)

    def test_diagnostic_recovery_waits_for_full_probe_marker(self):
        port = Mock()
        port.write.return_value = 1
        statuses = [
            b"TAILTEC RECOVERY DOWN", b"TAILTEC OK RECOVERY DHCP", b"TAILTEC OK RECOVERY",
        ]
        with redirect_stdout(StringIO()), patch.object(
            wifi_check, "read_status", side_effect=statuses,
        ) as read:
            self.assertEqual(wifi_check.check_recovery(port), 0)
            self.assertEqual(read.call_count, 3)
            port.write.assert_called_once_with(b"R")


class SocksAggregateTest(unittest.TestCase):
    peer = ipaddress.IPv4Address("100.64.0.1")
    lan = ipaddress.IPv4Address("192.0.2.9")
    size = 524288
    listener = b"TAILTEC SOCKS LISTEN 100.64.0.2 1080"
    measurement = (100, [(200, 900000100, "a" * 64), (300, 1000000100, "b" * 64)])

    def run_check(self, path, direction, *, wrong_count=False):
        uploaded, downloaded = (self.size, 0) if direction == "UPLOAD" else (0, self.size)
        statuses = [
            b"TAILTEC MAP ADDRESS 100.64.0.2/32", b"TAILTEC SOCKS STA 192.0.2.10",
            self.listener, self.listener,
            f"TAILTEC SOCKS SESSION FIRST upload={uploaded} download={downloaded}".encode(),
            self.listener,
            f"TAILTEC SOCKS SESSION SECOND upload={uploaded + wrong_count} download={downloaded}".encode(),
            b"TAILTEC SOCKS SESSION REUSED upload=8192 download=0", f"TAILTEC OK SOCKS {path}".encode(),
        ]
        peer_mode = "socks-direct" if path == "UDP" else "socks-derp"
        with (patch.object(wifi_check, "read_status", side_effect=statuses),
              patch.object(wifi_check, "start_control_check", return_value=None) as start,
              patch.object(wifi_check, "socks_aggregate_test", return_value=self.measurement) as measure,
              patch.object(wifi_check, "socks_goodput_test") as reuse):
            result = wifi_check.check_map(None, peer=self.peer, peer_mode=peer_mode, socks_lan=self.lan,
                                          socks_aggregate=(direction, self.size))
            self.assertEqual(start.call_args.args[1], b"A" if path == "UDP" else b"B")
            self.assertEqual(start.call_args.args[2], b"TAILTEC SOCKS READY")
            self.assertEqual(measure.call_args.args[-2:], (direction, self.size))
            self.assertEqual(reuse.call_args.args[-2:], (8192, "UPLOAD"))
            self.assertEqual(result, 0)

    def test_aggregate_waits_for_the_board_and_excludes_reused_bytes(self):
        for path, direction in (("UDP", "UPLOAD"), ("DERP", "DOWNLOAD")):
            with self.subTest(path=path, direction=direction):
                output = StringIO()
                with redirect_stdout(output):
                    self.run_check(path, direction)
                log = output.getvalue()
                self.assertIn(f"2STREAM AGGREGATE {path} {direction} streams=2 bytes=1048576 wall_ms=1000.000", log)
                self.assertIn(f"TAILTEC OK SOCKS {path}", log)

    def test_wrong_board_byte_count_suppresses_aggregate(self):
        output = StringIO()
        with redirect_stdout(output), self.assertRaisesRegex(ValueError, "объём параллельной сессии"):
            self.run_check("UDP", "UPLOAD", wrong_count=True)
        self.assertNotIn("2STREAM", output.getvalue())


class SocksBenchmarkTest(unittest.TestCase):
    address = ipaddress.IPv4Address("127.0.0.1")

    def test_socks_client_uses_os_routing_without_an_explicit_peer(self):
        proxy = ipaddress.IPv4Address("100.64.1.2")
        with patch.object(wifi_check.socket, "socket") as create:
            connection = wifi_check.open_socks_client(proxy, None, 1080)
        self.assertIs(connection, create.return_value)
        connection.bind.assert_not_called()
        connection.connect.assert_called_once_with(("100.64.1.2", 1080))

    def test_recovery_socket_bounds_fragmented_http_header(self):
        client, receiver = socket.socketpair()
        with receiver, wifi_check.DeadlineSocket(101, fileno=client.detach()) as connection:
            receiver.sendall(b"HTTP/1.1")
            with connection.makefile("rb") as reader, patch.object(
                wifi_check.time, "perf_counter", side_effect=(100, 102),
            ):
                with self.assertRaisesRegex(TimeoutError, "Истекло время"):
                    reader.readline()

    def run_benchmark(self, streams, short_streams, rounds, refused_at=(), finish_recovery_late=False,
                      trailing_at=()):
        output = StringIO()
        lock = Lock()
        calls = 0
        clock_shift = 0
        handlers = []
        threads = []

        class PairServer:
            server_port = 12345

            def __init__(self, address, handler):
                handlers.append((address, handler, self))

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                for thread in threads:
                    thread.join()

            def shutdown(self):
                pass

            def serve_forever(self, poll_interval):
                pass

        def connect(_proxy, _peer, _port, _target, _target_port, *, timeout, deadline=None):
            nonlocal calls, clock_shift
            with lock:
                calls += 1
                if calls in refused_at:
                    raise ConnectionRefusedError("test connection refused")
                if deadline is not None and finish_recovery_late:
                    clock_shift = timeout + 1
                address, handler, server = handlers[0]
                client, receiver = socket.socketpair()
                client.settimeout(timeout)
                trailing = calls in trailing_at
                if trailing:
                    # Prime the receive buffer so the HTTP parser can read past the body.
                    size = wifi_check.SOCKS_BENCHMARK_PROBE_BYTES
                    body = hashlib.shake_256(b"/short").digest(size)
                    headers = f"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n".encode()
                    receiver.sendall(headers + body + b"extra")
                    receiver.shutdown(socket.SHUT_WR)

                def respond():
                    with receiver:
                        if trailing:
                            with receiver.makefile("rb") as request:
                                while request.readline() not in (b"", b"\r\n"):
                                    pass
                        else:
                            handler(receiver, address, server)
                            receiver.shutdown(socket.SHUT_WR)
                        receiver.recv(1)

                thread = Thread(target=respond)
                threads.append(thread)
                thread.start()
                return client

        with (redirect_stdout(output),
              patch.object(wifi_check, "ThreadingHTTPServer", PairServer),
              patch.object(wifi_check, "socks_connect", side_effect=connect),
              patch.object(wifi_check.time, "perf_counter", side_effect=lambda: perf_counter() + clock_shift)):
            result = wifi_check.socks_benchmark(self.address, 1080, self.address, streams, short_streams, 8192, rounds, 2)
        return result, output.getvalue()

    def test_benchmark_checks_parallel_downloads_and_reopens_connection(self):
        result, output = self.run_benchmark(3, 1, 2)

        self.assertEqual(result, 0)
        for number in (1, 2):
            self.assertRegex(output, f"ROUND {number} SUMMARY attempted=3 ok=3 failed=0 "
                                     r"peak_active=[123] bytes=20480")
        self.assertIn("RECOVERY OK attempts=1", output)

    def test_benchmark_counts_failed_connect_and_retries_recovery(self):
        result, output = self.run_benchmark(2, 0, 1, refused_at=(2, 4))

        self.assertEqual(result, 1)
        self.assertIn("ROUND 1 SUMMARY attempted=2 ok=1 failed=1 peak_active=1 bytes=8192", output)
        self.assertIn("RECOVERY 1 path=/short FAIL connect", output)
        self.assertIn("RECOVERY OK attempts=2", output)

    def test_benchmark_rejects_valid_recovery_completed_after_deadline(self):
        result, output = self.run_benchmark(1, 0, 1, finish_recovery_late=True)

        self.assertEqual(result, 1)
        self.assertIn("RECOVERY 1 path=/short FAIL close", output)
        self.assertIn("RECOVERY FAIL attempts=1", output)
        self.assertNotIn("RECOVERY OK", output)

    def test_benchmark_rejects_bytes_buffered_after_http_body(self):
        result, output = self.run_benchmark(1, 1, 1, trailing_at=(2,))

        self.assertEqual(result, 1)
        self.assertIn("FAIL close: Получены лишние данные после HTTP-ответа.", output)
        self.assertIn("SUMMARY attempted=1 ok=0 failed=1", output)
        self.assertIn("RECOVERY OK attempts=1", output)

    def test_benchmark_cli_uses_node_address_and_skips_usb(self):
        argv = ["wifi-check.py", "--socks-benchmark", "100.64.1.2", "--socks-lan", "192.0.2.1",
                "--socks-streams", "12", "--socks-short-streams", "5"]
        with patch.object(sys, "argv", argv), patch.object(wifi_check, "socks_benchmark", return_value=0) as run:
            self.assertEqual(wifi_check.main(), 0)
        run.assert_called_once_with(ipaddress.IPv4Address("100.64.1.2"), 1080,
                                    ipaddress.IPv4Address("192.0.2.1"), 12, 5, 131072, 1, 25)
