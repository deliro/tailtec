"""Configure Wi-Fi, verify connectivity, or check the Tailscale control connection."""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack
import errno
import getpass
import hashlib
from http.client import HTTPException, HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import os
import re
import select
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import ssl
import stat
from statistics import median
import struct
import subprocess
import sys
import tempfile
import termios
from threading import Barrier, BrokenBarrierError, Thread
import time
import tty
from typing import NamedTuple, Optional


MAX_AUTH_URL = 1024
AUTH_URL_STATUS = b"TAILTEC REGISTER AUTH URL "
AUTH_URL_ORIGIN = b"https://login.tailscale.com/"
MAX_STATUS_LINE = len(AUTH_URL_STATUS) + MAX_AUTH_URL + 2
TCP_ECHO_BYTES = 128 * 1024
TCP_ECHO_BLOCK = 2048
TCP_RESET_BYTES = 8 * 1024
SOCKS_LAN_TIMEOUT = 90
SOCKS_REJECTIONS = {b"METHOD": 255, b"IPV6": 8, b"BIND": 7, b"DNS": 4, b"REFUSED": 5}
SOCKS_CONCURRENT_BYTES = 8 * 1024
SOCKS_CONCURRENT_SESSIONS = {b"FIRST": 2, b"SECOND": 3, b"REUSED": 1}
SOCKS_AGGREGATE_DEFAULT_BYTES = 512 * 1024
SOCKS_BENCHMARK_PROBE_BYTES = 4096
SOCKS_BENCHMARK_DEFAULT_BYTES = 128 * 1024
# The firmware names its two ordinary diagnostic sessions by their default use.
SOCKS_GOODPUT_DIRECTIONS = {b"LAN": "UPLOAD", b"DOMAIN": "DOWNLOAD"}
UDP_RX_PAYLOAD_BYTES = 1200
UDP_RX_OFFER_SECONDS = 3
UDP_RX_WARMUP_SEQUENCE = 0xFFFFFFFF
UDP_RX_WARMUP_ERRORS = {errno.ECONNREFUSED, errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ENOBUFS}
DARWIN_TCP_CONNECTION_INFO = 0x106
DARWIN_TCP_CONNECTION_COUNTERS = struct.Struct("=7Q")


# Debug representations of the pinned embedded-tls 0.19.0 error enums.
DERP_TLS_ERROR = re.compile(
    rb"TAILTEC DERP TLS (?:"
    rb"ConnectionClosed|Unimplemented|MissingHandshake|IoError|InternalError|InvalidRecord|"
    rb"UnknownContentType|InvalidNonceLength|InvalidTicketLength|UnknownExtensionType|InsufficientSpace|"
    rb"InvalidHandshake|InvalidCipherSuite|InvalidSignatureScheme|InvalidSignature|InvalidExtensionsLength|"
    rb"InvalidSessionIdLength|InvalidSupportedVersions|InvalidApplicationData|InvalidKeyShare|"
    rb"InvalidCertificate|InvalidCertificateEntry|InvalidCertificateRequest|InvalidPrivateKey|"
    rb"UnableToInitializeCryptoEngine|OutOfMemory|CryptoError|EncodeError|DecodeError|"
    rb"(?:HandshakeAborted|AbortHandshake)\((?:Warning|Fatal), "
    rb"(?:CloseNotify|UnexpectedMessage|BadRecordMac|RecordOverflow|HandshakeFailure|BadCertificate|"
    rb"UnsupportedCertificate|CertificateRevoked|CertificateExpired|CertificateUnknown|IllegalParameter|"
    rb"UnknownCa|AccessDenied|DecodeError|DecryptError|ProtocolVersion|InsufficientSecurity|InternalError|"
    rb"InappropriateFallback|UserCanceled|MissingExtension|UnsupportedExtension|UnrecognizedName|"
    rb"BadCertificateStatusResponse|UnknownPskIdentity|CertificateRequired|NoApplicationProtocol)\)|"
    rb"ParseError\((?:InsufficientBytes|InsufficientSpace|InvalidData)\)|"
    rb"Io\((?:Other|NotFound|PermissionDenied|ConnectionRefused|ConnectionReset|ConnectionAborted|"
    rb"NotConnected|AddrInUse|AddrNotAvailable|BrokenPipe|AlreadyExists|InvalidInput|InvalidData|"
    rb"TimedOut|Interrupted|Unsupported|OutOfMemory|WriteZero)\))"
)


def read_status(port, deadline, *, allow_auth_url=False):
    line = bytearray()
    while (remaining := deadline - time.monotonic()) > 0:
        if not select.select([port], [], [], remaining)[0]:
            break
        # Keep the deadline in effect even when a UART line arrives in fragments.
        byte = port.read(1)
        if not byte:
            raise OSError("USB-порт закрыт.")
        if byte == b"\n":
            if line in (b"Tailtec: panic", b"Tailtec: panic\r"):
                raise OSError("TAILTEC ERROR BOARD PANIC")
            if line.startswith(b"TAILTEC BOARD PANIC "):
                panic = re.fullmatch(rb"TAILTEC BOARD PANIC ([A-Za-z0-9_.-]{1,64}) ([0-9]{1,8})\r?", line)
                if not panic:
                    raise OSError("TAILTEC ERROR BOARD PANIC")
                file, number = (field.decode("ascii") for field in panic.groups())
                raise OSError(f"TAILTEC ERROR BOARD PANIC {file}:{number}")
            if (len(line) < MAX_STATUS_LINE and line.startswith(b"TAILTEC ")
                    and (allow_auth_url or not line.startswith(AUTH_URL_STATUS))):
                return bytes(line).strip()
            line.clear()
        elif len(line) < MAX_STATUS_LINE:
            line.extend(byte)
    raise TimeoutError("Плата не ответила в отведённое время.")


def check_recovery(port):
    if port.write(b"R") != 1:
        raise OSError("Неполная запись в USB-порт.")
    deadline = time.monotonic() + 360
    disconnected = False
    while True:
        status = read_status(port, deadline)
        if status == b"TAILTEC OK RECOVERY" and not disconnected:
            raise ValueError("Плата сообщила о восстановлении до подтверждения разрыва Wi-Fi.")
        print(status.decode("ascii", errors="replace"))
        if status.startswith(b"TAILTEC ERROR"):
            return 1
        if status == b"TAILTEC RECOVERY DOWN":
            disconnected = True
        if status == b"TAILTEC OK RECOVERY":
            return 0


def check_boot(port):
    print("Нажмите RST на плате.", flush=True)
    deadline = time.monotonic() + 360
    booted = False
    dhcp = False
    while True:
        status = read_status(port, deadline)
        if status == b"TAILTEC BOOT":
            booted = True
            dhcp = False
        if not booted:
            continue
        print(status.decode("ascii", errors="replace"))
        if status == b"TAILTEC BOOT NO PROFILES" or status.startswith(b"TAILTEC ERROR BOOT "):
            return 1
        if status.startswith(b"TAILTEC RETRY BOOT "):
            dhcp = False
        if status.startswith(b"TAILTEC DHCP "):
            dhcp = True
        if status in (b"TAILTEC OK BOOT DHCP", b"TAILTEC OK BOOT DHCP DNS TCP HTTP"):
            if not dhcp:
                raise ValueError("После перезапуска плата не подтвердила получение IPv4 по DHCP.")
            return 0


def wait_ready(port, command, ready_status, timeout_message, error_prefix=b"TAILTEC ERROR BOOT "):
    # Opening the USB port can reset the board. Give saved profiles time to reconnect.
    ready_deadline = time.monotonic() + 60
    while time.monotonic() < ready_deadline:
        if port.write(command) != len(command):
            raise OSError("Неполная запись в USB-порт.")
        deadline = min(time.monotonic() + 1, ready_deadline)
        try:
            while (status := read_status(port, deadline)) != ready_status:
                if status.startswith(error_prefix) or status.startswith(b"TAILTEC ERROR BOOT "):
                    return status
                if command == b"S" and status == b"TAILTEC BOOT NO PROFILES":
                    return b"TAILTEC ERROR WIFI PROFILE profile not saved"
        except TimeoutError:
            continue
        break
    else:
        raise TimeoutError(timeout_message)

def start_control_check(port, command, ready_status, timeout_message, suffix=b""):
    error = wait_ready(port, command, ready_status, timeout_message)
    if error:
        return error
    payload = int(time.time()).to_bytes(8, "big") + suffix
    if port.write(payload) != len(payload):
        raise OSError("Неполная запись в USB-порт.")


def saved_ssid(value):
    ssid = value.encode("utf-8")
    if not 1 <= len(ssid) <= 32 or b"\x00" in ssid:
        raise argparse.ArgumentTypeError("Ожидается SSID длиной 1–32 байта UTF-8.")
    return ssid.ljust(32, b"\x00")


def select_saved_network(port, ssid):
    error_prefix = b"TAILTEC ERROR WIFI PROFILE "
    success_prefix = b"TAILTEC OK WIFI PROFILE "
    error = wait_ready(
        port,
        b"S",
        b"TAILTEC WIFI PROFILE READY",
        "Плата не подтвердила готовность выбрать сохранённую сеть.",
        error_prefix,
    )
    if error:
        valid_errors = {error_prefix + b"setup active", error_prefix + b"profile not saved"}
        print((error if error in valid_errors else b"TAILTEC ERROR BOOT").decode("ascii"))
        return 1
    if port.write(ssid) != len(ssid):
        raise OSError("Неполная запись в USB-порт.")
    deadline = time.monotonic() + 90
    while True:
        status = read_status(port, deadline)
        if status == b"TAILTEC BOOT":
            print("TAILTEC ERROR WIFI PROFILE board restarted")
            return 1
        if status.startswith(error_prefix):
            reason = status.removeprefix(error_prefix)
            if reason not in {b"SSID", b"UART", b"storage", b"profile not saved", b"disconnect",
                              b"association", b"DHCP", b"DNS", b"TCP", b"HTTP"}:
                status = error_prefix.rstrip()
            print(status.decode("ascii"))
            return 1
        if status.startswith(success_prefix):
            address = ipaddress.IPv4Address(status.removeprefix(success_prefix).decode("ascii"))
            print(f"TAILTEC OK WIFI PROFILE {address}")
            return 0


def check_control_key(port):
    boot_error = start_control_check(
        port,
        b"K",
        b"TAILTEC CONTROL READY",
        "Плата не подтвердила готовность получить ключ Tailscale по Wi-Fi.",
    )
    if boot_error:
        print(boot_error.decode("ascii", errors="replace"))
        return 1
    deadline = time.monotonic() + 40
    while True:
        status = read_status(port, deadline)
        if status.startswith((b"TAILTEC CONTROL ", b"TAILTEC TLS ", b"TAILTEC ERROR CONTROL ", b"TAILTEC OK CONTROL ")):
            print(status.decode("ascii", errors="replace"))
        if status == b"TAILTEC OK CONTROL KEY":
            return 0
        if status.startswith(b"TAILTEC ERROR CONTROL "):
            return 1


def check_control_noise(port):
    boot_error = start_control_check(
        port,
        b"N",
        b"TAILTEC NOISE READY",
        "Плата не подтвердила готовность выполнить рукопожатие Noise по Wi-Fi.",
    )
    if boot_error:
        print("TAILTEC ERROR BOOT")
        return 1
    public_diagnostic = re.compile(
        rb"TAILTEC NOISE (?:MACHINE PUBLIC KEY SHA256|NODE PUBLIC KEY SHA256|HANDSHAKE HASH) [0-9a-f]{64}"
    )
    error_prefix = b"TAILTEC ERROR NOISE"
    deadline = time.monotonic() + 90
    while True:
        status = read_status(port, deadline)
        if status == b"TAILTEC OK NOISE":
            print(status.decode("ascii"))
            return 0
        if status == error_prefix or status.startswith(error_prefix + b" "):
            reason = status[len(error_prefix) + 1 :]
            if reason not in {
                b"Wi-Fi", b"UART", b"time", b"identity", b"key", b"DNS", b"TCP", b"timeout",
                b"entropy", b"handshake initiation", b"HTTP write", b"HTTP flush",
                b"HTTP read", b"HTTP truncated", b"HTTP headers", b"HTTP status",
                b"HTTP upgrade", b"HTTP response limit", b"handshake read",
                b"handshake rejected", b"handshake frame", b"handshake authentication",
            }:
                status = error_prefix
            print(status.decode("ascii"))
            return 1
        if public_diagnostic.fullmatch(status):
            print(status.decode("ascii"))


def tcp_echo_transfer(local, peer, port, *, reset=False):
    count = TCP_RESET_BYTES if reset else TCP_ECHO_BYTES
    outgoing = hashlib.sha256()
    incoming = hashlib.sha256()
    deadline = time.monotonic() + 75

    def wait_timeout(connection):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Превышено время проверки TCP echo.")
        connection.settimeout(min(15, remaining))

    started = time.monotonic()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.bind((str(peer), 0))
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        wait_timeout(connection)
        connection.connect((str(local), port))
        for counter in range(count // TCP_ECHO_BLOCK):
            payload = hashlib.shake_256(counter.to_bytes(4, "big")).digest(TCP_ECHO_BLOCK)
            outgoing.update(payload)
            wait_timeout(connection)
            connection.sendall(payload)
            offset = 0
            while offset < len(payload):
                wait_timeout(connection)
                data = connection.recv(len(payload) - offset)
                if not data:
                    raise ValueError("Плата закрыла TCP до возврата всех байтов.")
                if data != payload[offset:offset + len(data)]:
                    raise ValueError("Ответ TCP echo отличается от отправленных байтов.")
                incoming.update(data)
                offset += len(data)
        if reset:
            # Zero linger discards the connection with a TCP reset instead of FIN.
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        else:
            connection.shutdown(socket.SHUT_WR)
            wait_timeout(connection)
            if connection.recv(1):
                raise ValueError("Плата вернула лишние данные TCP echo.")
    if incoming.digest() != outgoing.digest():
        raise ValueError("Контрольные суммы переданных и полученных данных TCP echo различаются.")
    return incoming.hexdigest(), int((time.monotonic() - started) * 1000)


def read_exact_tcp(connection, size):
    result = bytearray()
    while len(result) < size:
        part = connection.recv(size - len(result))
        if not part:
            raise ValueError("Неожиданный EOF от SOCKS5.")
        result.extend(part)
    return bytes(result)


class DeadlineSocket(socket.socket):
    def __init__(self, deadline, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.deadline = deadline

    def update_timeout(self):
        remaining = self.deadline - time.perf_counter()
        if remaining <= 0:
            raise TimeoutError("Истекло время контрольного запроса.")
        self.settimeout(remaining)

    def connect(self, address):
        self.update_timeout()
        return super().connect(address)

    def sendall(self, data):
        self.update_timeout()
        return super().sendall(data)

    def recv(self, size):
        self.update_timeout()
        return super().recv(size)

    def recv_into(self, buffer):
        # HTTPResponse's file reads use recv_into for each read from the socket.
        self.update_timeout()
        return super().recv_into(buffer)


def open_socks_client(local, peer, proxy_port, timeout=25, *, deadline=None, observe=None):
    if deadline is None:
        connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    else:
        connection = DeadlineSocket(deadline, socket.AF_INET, socket.SOCK_STREAM)
    try:
        connection.settimeout(timeout)
        if peer is not None:
            connection.bind((str(peer), 0))
        try:
            connection.connect((str(local), proxy_port))
        finally:
            if observe is not None:
                observe(connection=connection)
        return connection
    except (OSError, KeyboardInterrupt):
        connection.close()
        raise


def socks_select_no_auth(connection, *, observe=None):
    if observe is not None:
        observe("method_send")
    connection.sendall(b"\x05\x01\x00")
    if observe is not None:
        observe("method_reply")
    if read_exact_tcp(connection, 2) != b"\x05\x00":
        raise ValueError("Плата не приняла метод SOCKS5 без аутентификации.")


def socks_request(target, target_port, command=1):
    if isinstance(target, ipaddress.IPv4Address):
        address = b"\x01" + target.packed
    elif isinstance(target, ipaddress.IPv6Address):
        address = b"\x04" + target.packed
    else:
        hostname = target.encode("ascii")
        address = bytes([3, len(hostname)]) + hostname
    return bytes((5, command, 0)) + address + target_port.to_bytes(2, "big")


def socks_connect(local, peer, proxy_port, target, target_port, *, timeout=25, deadline=None, observe=None):
    if observe is not None:
        observe("tcp_connect")
    connection = open_socks_client(local, peer, proxy_port, timeout, deadline=deadline, observe=observe)
    try:
        socks_select_no_auth(connection, observe=observe)
        if observe is not None:
            observe("connect_send")
        connection.sendall(socks_request(target, target_port))
        if observe is not None:
            observe("connect_reply")
        reply = read_exact_tcp(connection, 10)
        if reply[:1] != b"\x05" or reply[2:4] != b"\x00\x01":
            raise ValueError("Некорректный ответ SOCKS5 CONNECT.")
        if reply[1]:
            raise ValueError(f"Плата отклонила SOCKS5 CONNECT с кодом {reply[1]}.")
        return connection
    except (OSError, ValueError, KeyboardInterrupt):
        connection.close()
        raise


def socks_rejection_test(local, peer, proxy_port, lan, case):
    code = SOCKS_REJECTIONS[case]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as closed_port:
        if case == b"REFUSED":
            # Reserve the port without listening. The controlled LAN host sends a TCP RST.
            closed_port.bind((str(lan), 0))
        with open_socks_client(local, peer, proxy_port) as connection:
            if case == b"METHOD":
                connection.sendall(b"\x05\x01\x02")
                expected = bytes((5, code))
            else:
                socks_select_no_auth(connection)
                if case == b"IPV6":
                    request = socks_request(ipaddress.IPv6Address("2001:db8::1"), 80)
                elif case == b"BIND":
                    request = socks_request(lan, 80, command=2)
                elif case == b"DNS":
                    request = socks_request("tailtec-no-such.invalid", 80)
                else:
                    request = socks_request(lan, closed_port.getsockname()[1])
                connection.sendall(request)
                expected = bytes((5, code, 0, 1, 0, 0, 0, 0, 0, 0))
            reply = read_exact_tcp(connection, len(expected))
            if reply != expected:
                raise ValueError(f"SOCKS5 вернул {reply.hex(' ')} вместо {expected.hex(' ')}.")
            if connection.recv(1):
                raise ValueError("SOCKS5 оставил неожиданное содержимое после отказа.")
    print(f"TAILTEC SOCKS CLIENT REJECTED {case.decode('ascii')} code={code}")


def socks_expect_capacity_refusal(local, peer, proxy_port, attempt):
    try:
        with open_socks_client(local, peer, proxy_port, timeout=6):
            raise ValueError("Плата приняла лишнее соединение при занятых слотах SOCKS5.")
    except ConnectionRefusedError:
        print(f"TAILTEC SOCKS CLIENT {attempt} REFUSED")


def socks_concurrent_test(local, peer, proxy_port, lan, station):
    class Listener(ThreadingTCPServer):
        daemon_threads = True

        def verify_request(self, request, address):
            return address[0] == str(station)

    class Echo(BaseRequestHandler):
        def handle(self):
            self.request.settimeout(30)
            while data := self.request.recv(TCP_ECHO_BLOCK):
                self.request.sendall(data)

    def exchange(connection, name):
        data = hashlib.shake_256(name.encode("ascii")).digest(SOCKS_CONCURRENT_BYTES)
        connection.sendall(data)
        if read_exact_tcp(connection, len(data)) != data:
            raise ValueError("Ответ параллельной сессии SOCKS5 нарушил целостность.")

    def close_write(connection):
        connection.shutdown(socket.SHUT_WR)
        if connection.recv(1):
            raise ValueError("Получены лишние данные после FIN параллельной сессии.")

    with Listener((str(lan), 0), Echo) as listener, ThreadPoolExecutor() as threads:
        server = threads.submit(listener.serve_forever, 0.05)
        target = (local, peer, proxy_port, lan, listener.server_address[1])
        try:
            with socks_connect(*target) as first, socks_connect(*target) as second:
                exchange(first, "first before capacity")
                exchange(second, "second before capacity")
                socks_expect_capacity_refusal(local, peer, proxy_port, "THIRD")
                exchange(first, "first after refusal")
                exchange(second, "second after refusal")
                close_write(first)
                deadline = time.monotonic() + 6
                while True:
                    try:
                        reused = socks_connect(*target, timeout=6)
                        break
                    except ConnectionRefusedError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.05)
                with reused:
                    exchange(reused, "reused")
                    exchange(second, "second during reuse")
                    close_write(reused)
                close_write(second)
        finally:
            listener.shutdown()
            server.result()
    print("TAILTEC SOCKS CLIENT TWO ACTIVE SLOT REUSED")


def read_http_status(response):
    first_line = response.readline(256)
    match = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?\r\n", first_line)
    if not match:
        raise ValueError("Нет корректного HTTP-ответа через SOCKS5.")
    remaining = 4096
    while remaining > 0:
        header = response.readline(remaining + 1)
        if header == b"\r\n":
            return int(match[1])
        if not header.endswith(b"\r\n"):
            break
        remaining -= len(header)
    raise ValueError("Некорректные или слишком длинные HTTP-заголовки через SOCKS5.")


class SocksBenchmarkTransfer(NamedTuple):
    started: float
    connected: Optional[float]
    first_body: Optional[float]
    finished: Optional[float]
    closed: float
    received: int
    error: Optional[str]


def socks_benchmark(proxy, proxy_port, lan, streams, short_streams, size, rounds, timeout):
    payloads = {
        path: hashlib.shake_256(path.encode("ascii")).digest(length)
        for path, length in (("/short", SOCKS_BENCHMARK_PROBE_BYTES), ("/download", size))
    }
    hashes = {path: hashlib.sha256(data).digest() for path, data in payloads.items()}

    class DownloadServer(ThreadingHTTPServer):
        request_queue_size = max(5, streams)

    class DownloadHandler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(timeout)
            super().setup()

        def do_GET(self):
            payload = payloads.get(self.path)
            if payload is None:
                self.send_error(404)
                return
            try:
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
            except OSError:
                # The client records failure if the connection ends mid-transfer.
                pass

        def log_message(self, format, *args):
            pass

    def transfer(path, target_port, *, deadline=None):
        started = time.perf_counter()
        connected = None
        phase = "connect"
        try:
            with socks_connect(proxy, None, proxy_port, lan, target_port, timeout=timeout,
                               deadline=deadline) as connection:
                connected = time.perf_counter()
                phase = "http"
                connection.sendall(f"GET {path} HTTP/1.1\r\nHost: {lan}\r\nConnection: close\r\n\r\n".encode("ascii"))
                with HTTPResponse(connection) as response:
                    response.begin()
                    expected = len(payloads[path])
                    if response.status != 200 or response.length != expected:
                        raise ValueError(f"HTTP {response.status}, Content-Length {response.length}, expected {expected}")
                    # Keep the header reader open through EOF. It may already
                    # hold bytes after the declared body.
                    reader = response.fp
                    first = reader.read(1)
                    first_body = time.perf_counter()
                    phase = "body"
                    digest = hashlib.sha256(first)
                    received = len(first)
                    while received < expected and (data := reader.read(min(expected - received, 64 * 1024))):
                        digest.update(data)
                        received += len(data)
                    finished = time.perf_counter()
                    if received != expected or digest.digest() != hashes[path]:
                        raise ValueError(f"Проверка тела ответа не пройдена ({received}/{expected} байт).")
                    phase = "close"
                    connection.shutdown(socket.SHUT_WR)
                    if reader.read(1):
                        raise ValueError("Получены лишние данные после HTTP-ответа.")
            closed = time.perf_counter()
            if deadline is not None and closed > deadline:
                raise TimeoutError("Истекло время контрольного запроса.")
            return SocksBenchmarkTransfer(started, connected, first_body, finished, closed, received, None)
        except (HTTPException, OSError, ValueError) as error:
            return SocksBenchmarkTransfer(started, connected, None, None, time.perf_counter(), 0, f"{phase}: {error}")

    def report(label, path, result):
        if result.error is not None:
            print(f"TAILTEC SOCKS BENCHMARK {label} path={path} FAIL {result.error}")
        else:
            elapsed = result.finished - result.started
            print(f"TAILTEC SOCKS BENCHMARK {label} path={path} OK bytes={result.received} "
                  f"connect_ms={(result.connected - result.started) * 1000:.1f} "
                  f"ttfb_ms={(result.first_body - result.started) * 1000:.1f} "
                  f"elapsed_ms={elapsed * 1000:.1f} mbps={result.received * 8 / elapsed / 1e6:.3f}")

    def run(target_port):
        baseline = transfer("/short", target_port)
        report("BASELINE", "/short", baseline)
        if baseline.error is not None:
            return 1

        success = True
        paths = ["/download"] * (streams - short_streams) + ["/short"] * short_streams
        with ThreadPoolExecutor(max_workers=streams) as pool:
            for number in range(1, rounds + 1):
                started = []
                gate = Barrier(streams, action=lambda: started.append(time.perf_counter()), timeout=timeout)

                def worker(path):
                    gate.wait()
                    return transfer(path, target_port)

                tasks = {pool.submit(worker, path): (index, path) for index, path in enumerate(paths, 1)}
                results = []
                for task in as_completed(tasks):
                    index, path = tasks[task]
                    try:
                        result = task.result()
                    except BrokenBarrierError as error:
                        raise TimeoutError("Параллельные запросы не готовы к запуску.") from error
                    results.append(result)
                    report(f"ROUND {number} STREAM {index}", path, result)

                completed = [result for result in results if result.error is None]
                success &= len(completed) == streams
                wall = max(result.closed for result in results) - started[0]
                total_bytes = sum(result.received for result in completed)
                # Track overlap across successful CONNECTs, including streams that later fail.
                events = sorted(
                    event for result in results if result.connected is not None
                    for event in ((result.connected, 1), (result.closed, -1))
                )
                active = peak = 0
                for _, change in events:
                    active += change
                    peak = max(peak, active)
                latency = ""
                if completed:
                    connect = sorted((result.connected - result.started) * 1000 for result in completed)
                    ttfb = sorted((result.first_body - result.started) * 1000 for result in completed)
                    p95_index = (95 * len(completed) - 1) // 100
                    latency = (f" connect_p50_ms={median(connect):.1f} connect_p95_ms={connect[p95_index]:.1f}"
                               f" ttfb_p50_ms={median(ttfb):.1f} ttfb_p95_ms={ttfb[p95_index]:.1f}")
                print(f"TAILTEC SOCKS BENCHMARK ROUND {number} SUMMARY "
                      f"attempted={streams} ok={len(completed)} failed={streams - len(completed)} peak_active={peak} "
                      f"bytes={total_bytes} wall_ms={wall * 1000:.1f} mbps={total_bytes * 8 / wall / 1e6:.3f}{latency}")

        recovery_started = time.perf_counter()
        recovery_deadline = recovery_started + timeout
        attempts = 0
        while (now := time.perf_counter()) < recovery_deadline:
            attempts += 1
            recovery = transfer("/short", target_port, deadline=min(recovery_deadline, now + 5))
            report(f"RECOVERY {attempts}", "/short", recovery)
            if recovery.error is None:
                print(f"TAILTEC SOCKS BENCHMARK RECOVERY OK attempts={attempts} "
                      f"elapsed_ms={(recovery.closed - recovery_started) * 1000:.1f}")
                return 0 if success else 1
            if (remaining := recovery_deadline - time.perf_counter()) > 0:
                time.sleep(min(remaining, 0.25))
        print(f"TAILTEC SOCKS BENCHMARK RECOVERY FAIL attempts={attempts}")
        return 1

    with DownloadServer((str(lan), 0), DownloadHandler) as listener:
        server = Thread(target=listener.serve_forever, args=(0.05,), daemon=True)
        server.start()
        try:
            return run(listener.server_port)
        finally:
            listener.shutdown()
            server.join()


def socks_lan_test(local, peer, proxy_port, lan, station, *, recovery=False):
    pattern = hashlib.shake_256(b"tailtec-socks5-lan-v1").digest(TCP_ECHO_BYTES)
    digest = hashlib.sha256(pattern).hexdigest()
    fin_marker = b"TAILTEC SOCKS LAN FIN\r\n"
    with tempfile.TemporaryDirectory(prefix="tailtec-lan-tls-") as directory:
        cert = os.path.join(directory, "cert.pem")
        key = os.path.join(directory, "key.pem")
        generated = subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "1",
             "-subj", "/CN=tailtec-lan-test", "-addext", f"subjectAltName=IP:{lan}",
             "-keyout", key, "-out", cert],
            capture_output=True, text=True,
        )
        if generated.returncode:
            raise ValueError(f"Не удалось создать сертификат стенда. {generated.stderr.strip()}")
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert, key)
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.load_verify_locations(cafile=cert)

    def echo(listener):
        phase = "приём соединения"
        try:
            connection, address = listener.accept()
            with connection:
                if address[0] != str(station):
                    raise ValueError("Неожиданный исходящий STA-адрес платы.")
                connection.settimeout(SOCKS_LAN_TIMEOUT)
                phase = "рукопожатие TLS"
                with server.wrap_socket(connection, server_side=True, suppress_ragged_eofs=False) as tls:
                    phase = "приём данных"
                    data = read_exact_tcp(tls, len(pattern))
                    if data != pattern:
                        raise ValueError("Получены повреждённые данные.")
                    phase = "отправка эхо"
                    tls.sendall(data)
                    phase = "close_notify"
                    with tls.unwrap() as plain:
                        # Send the final marker only after the proxy forwards the client's TCP FIN.
                        phase = "ожидание FIN клиента"
                        if plain.recv(1):
                            raise ValueError("Получены данные после закрытия TLS.")
                        phase = "отправка контрольной строки и FIN"
                        plain.sendall(fin_marker)
                        plain.shutdown(socket.SHUT_WR)
        except (OSError, ValueError) as error:
            raise ValueError(f"Сервер LAN TLS ({phase}) — {error}") from error

    def exchange(connection):
        # The server may finish sendall before DERP delivers the queued echo to the client.
        connection.settimeout(SOCKS_LAN_TIMEOUT)
        phase = "рукопожатие TLS"
        try:
            with client.wrap_socket(connection, server_hostname=str(lan), suppress_ragged_eofs=False) as tls:
                if recovery:
                    phase = "проверка второго соединения"
                    socks_expect_capacity_refusal(local, peer, proxy_port, "SECOND")
                phase = "отправка данных"
                for offset in range(0, len(pattern), TCP_ECHO_BLOCK):
                    tls.sendall(pattern[offset:offset + TCP_ECHO_BLOCK])
                phase = "проверка эхо"
                if read_exact_tcp(tls, len(pattern)) != pattern:
                    raise ValueError("Получены повреждённые данные.")
                phase = "close_notify"
                with tls.unwrap() as plain:
                    phase = "проверка TCP FIN"
                    plain.shutdown(socket.SHUT_WR)
                    if read_exact_tcp(plain, len(fin_marker)) != fin_marker or plain.recv(1):
                        raise ValueError("Сервер не подтвердил корректное закрытие TCP.")
        except (OSError, ValueError) as error:
            raise ValueError(f"Клиент LAN TLS ({phase}) — {error}") from error

    started = time.monotonic()
    with socket.create_server((str(lan), 0), backlog=1) as listener:
        listener.settimeout(25)
        echoed = None
        try:
            with (ThreadPoolExecutor(max_workers=1) as worker,
                  socks_connect(local, peer, proxy_port, lan, listener.getsockname()[1]) as connection):
                echoed = worker.submit(echo, listener)
                exchange(connection)
        except (OSError, ValueError) as error:
            if echoed is not None and (server_error := echoed.exception()) is not None:
                raise ValueError(f"{error}\n{server_error}") from error
            raise
        echoed.result()
    elapsed_ms = int((time.monotonic() - started) * 1000)
    case = "RECOVERY" if recovery else "LAN"
    print(f"TAILTEC SOCKS CLIENT {case} TLS TCP-FIN bytes={len(pattern)} sha256={digest} elapsed_ms={elapsed_ms}")


def mac_tcp_counters(connection):
    if sys.platform != "darwin":
        return None
    # netinet/tcp.h places the seven aligned uint64_t counters after 56 bytes.
    counters_offset = 56
    try:
        info = connection.getsockopt(socket.IPPROTO_TCP, DARWIN_TCP_CONNECTION_INFO,
                                     counters_offset + DARWIN_TCP_CONNECTION_COUNTERS.size)
        tx_packets, tx_bytes, tx_retransmit_bytes, rx_packets, rx_bytes, rx_out_of_order_bytes, tx_retransmit_packets = (
            DARWIN_TCP_CONNECTION_COUNTERS.unpack_from(info, counters_offset)
        )
    except (OSError, struct.error):
        return None
    return (f"tx_packets={tx_packets} tx_bytes={tx_bytes} tx_retransmit_packets={tx_retransmit_packets} "
            f"tx_retransmit_bytes={tx_retransmit_bytes} rx_packets={rx_packets} rx_bytes={rx_bytes} "
            f"rx_out_of_order_bytes={rx_out_of_order_bytes}")


def socks_goodput_test(local, peer, proxy_port, lan, station, size, direction):
    pattern = hashlib.shake_256(f"tailtec-socks5-goodput-v1-{direction}".encode("ascii")).digest(size)
    expected = hashlib.sha256(pattern).digest()

    def send_payload(connection):
        connection.sendall(pattern)
        connection.shutdown(socket.SHUT_WR)

    with socket.create_server((str(lan), 0), backlog=1) as listener:
        listener.settimeout(25)
        with socks_connect(local, peer, proxy_port, lan, listener.getsockname()[1]) as client:
            server, address = listener.accept()
            with server, ThreadPoolExecutor(max_workers=1) as worker:
                if address[0] != str(station):
                    raise ValueError("Неожиданный исходящий STA-адрес платы.")
                sender, receiver = (client, server) if direction == "UPLOAD" else (server, client)
                sender.settimeout(SOCKS_LAN_TIMEOUT)
                receiver.settimeout(SOCKS_LAN_TIMEOUT)
                sent = worker.submit(send_payload, sender)
                # Measure between delivery of the first and last payload bytes.
                # Both TCP connections and the SOCKS5 exchange are already established.
                first = read_exact_tcp(receiver, 1)
                started = time.perf_counter_ns()
                rest = read_exact_tcp(receiver, size - 1)
                elapsed_ns = time.perf_counter_ns() - started
                counters = (mac_tcp_counters(client), mac_tcp_counters(server))
                received = hashlib.sha256(first)
                received.update(rest)
                if received.digest() != expected:
                    raise ValueError("Повреждены данные замера скорости SOCKS5.")
                sent.result()
                if receiver.recv(1):
                    raise ValueError("После данных замера скорости SOCKS5 получены лишние байты.")
                receiver.shutdown(socket.SHUT_WR)
                if sender.recv(1):
                    raise ValueError("Противоположный поток замера скорости SOCKS5 содержит данные.")
    return elapsed_ns, received.hexdigest(), counters


def socks_aggregate_test(local, peer, proxy_port, lan, station, direction, size):
    started_ns = []
    gate = Barrier(5, action=lambda: started_ns.append(time.perf_counter_ns()), timeout=10)

    def send(connection, data):
        gate.wait()
        connection.sendall(data)
        connection.shutdown(socket.SHUT_WR)
        if connection.recv(1):
            raise ValueError("Обратный поток параллельного замера SOCKS5 содержит данные.")

    def receive(connection, expected):
        gate.wait()
        first = read_exact_tcp(connection, 1)
        first_ns = time.perf_counter_ns()
        rest = read_exact_tcp(connection, size - 1)
        last_ns = time.perf_counter_ns()
        received = hashlib.sha256(first)
        received.update(rest)
        if received.digest() != expected:
            raise ValueError("Повреждены данные параллельного замера SOCKS5.")
        if connection.recv(1):
            raise ValueError("После параллельного замера SOCKS5 получены лишние байты.")
        connection.shutdown(socket.SHUT_WR)
        return first_ns, last_ns, received.hexdigest()

    with ExitStack() as sockets, ThreadPoolExecutor(max_workers=4) as workers:
        readers = []
        writers = []
        for stream in (1, 2):
            pattern = hashlib.shake_256(
                f"tailtec-socks5-aggregate-v1-{direction}-{stream}".encode("ascii")
            ).digest(size)
            listener = sockets.enter_context(socket.create_server((str(lan), 0), backlog=1))
            listener.settimeout(25)
            client = sockets.enter_context(socks_connect(local, peer, proxy_port, lan, listener.getsockname()[1]))
            accepted, address = listener.accept()
            server = sockets.enter_context(accepted)
            listener.close()
            if address[0] != str(station):
                raise ValueError("Неожиданный исходящий STA-адрес платы.")
            sender, receiver = (client, server) if direction == "UPLOAD" else (server, client)
            sender.settimeout(SOCKS_LAN_TIMEOUT)
            receiver.settimeout(SOCKS_LAN_TIMEOUT)
            readers.append((receiver, hashlib.sha256(pattern).digest()))
            writers.append((sender, pattern))
        try:
            received = [workers.submit(receive, *arguments) for arguments in readers]
            sent = [workers.submit(send, *arguments) for arguments in writers]
            gate.wait()
            observations = [transfer.result() for transfer in received]
            for transfer in sent:
                transfer.result()
        except BrokenBarrierError as error:
            raise TimeoutError("Потоки параллельного замера SOCKS5 не готовы.") from error
    return started_ns[0], observations


def report_socks_aggregate(path, direction, size, measurement):
    start_ns, observations = measurement
    path = path.decode("ascii")
    for stream, (first_ns, last_ns, digest) in enumerate(observations, 1):
        elapsed_ns = last_ns - first_ns
        mbps = (size - 1) * 8000 / elapsed_ns
        print(f"TAILTEC SOCKS 2STREAM FLOW {path} {direction} stream={stream} bytes={size} "
              f"timed_bytes={size - 1} elapsed_ms={elapsed_ns / 1e6:.3f} mbps={mbps:.3f} sha256={digest}")
    wall_ns = max(last_ns for _, last_ns, _ in observations) - start_ns
    received_bytes = size * len(observations)
    print(f"TAILTEC SOCKS 2STREAM AGGREGATE {path} {direction} streams={len(observations)} "
          f"bytes={received_bytes} wall_ms={wall_ns / 1e6:.3f} mbps={received_bytes * 8000 / wall_ns:.3f}")


def socks_domain_test(local, peer, proxy_port):
    hostname = "example.com"
    with socks_connect(local, peer, proxy_port, hostname, 443) as connection:
        context = ssl.create_default_context()
        with context.wrap_socket(connection, server_hostname=hostname, suppress_ragged_eofs=False) as tls:
            tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n".encode("ascii"))
            with tls.makefile("rb") as response:
                status = read_http_status(response)
                if not 200 <= status < 400:
                    raise ValueError(f"Проверка HTTPS через SOCKS5 получила статус {status}.")
                if response.read(1):
                    raise ValueError("Сервер вернул тело в ответ на HTTPS HEAD.")
            # Complete the mutual TLS close_notify before ending the TCP write half.
            with tls.unwrap() as plain:
                plain.shutdown(socket.SHUT_WR)
                if plain.recv(1):
                    raise ValueError("Сервер вернул данные после закрытия TLS.")
    print(f"TAILTEC SOCKS CLIENT DOMAIN HTTPS status={status}")


def udp_rx_test(uart, local, peer, service_port, token, mbps):
    payload_tail = bytes(UDP_RX_PAYLOAD_BYTES - len(token) - 4)
    packets_per_second = mbps * 1e6 / (UDP_RX_PAYLOAD_BYTES * 8)
    count = round(packets_per_second * UDP_RX_OFFER_SECONDS)

    def datagram(sequence):
        return token + sequence.to_bytes(4, "big") + payload_tail

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        sender.settimeout(1)
        sender.bind((str(peer), 0))
        sender.connect((str(local), service_port))
        warmup = datagram(UDP_RX_WARMUP_SEQUENCE)
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            try:
                if sender.send(warmup) != UDP_RX_PAYLOAD_BYTES:
                    raise OSError("Не весь разминочный UDP-пакет передан ядру.")
            except OSError as error:
                if error.errno not in UDP_RX_WARMUP_ERRORS:
                    raise
            try:
                status = read_status(uart, min(deadline, time.monotonic() + 0.2))
            except TimeoutError:
                continue
            if status == b"TAILTEC UDP RX WARM":
                break
            if status == b"TAILTEC BOOT" or status.startswith(b"TAILTEC ERROR UDP RX"):
                raise ValueError(status.decode("ascii"))
        else:
            raise TimeoutError("Плата не получила разминочный UDP-пакет.")

        started = time.perf_counter()
        for sequence in range(count):
            delay = started + sequence / packets_per_second - time.perf_counter()
            if delay > 0:
                time.sleep(delay)
            if sender.send(datagram(sequence)) != UDP_RX_PAYLOAD_BYTES:
                raise OSError("Не весь измерительный UDP-пакет передан ядру.")
        elapsed = time.perf_counter() - started
    sent_mbps = (count - 1) * UDP_RX_PAYLOAD_BYTES * 8 / elapsed / 1e6
    print(f"TAILTEC UDP RX CLIENT sent_packets={count} sent_bytes={count * UDP_RX_PAYLOAD_BYTES} "
          f"elapsed_ms={elapsed * 1000:.3f} offered_mbps={sent_mbps:.3f}")
    return count


def check_map(port, *, watch=False, peer=None, peer_mode=None, tcp_port=0, tcp_recovery=False,
              socks_lan=None, socks_negative=False, socks_concurrent=False, socks_goodput=None,
              socks_aggregate=None, udp_port=7001, udp_rx_mbps=8):
    socks_concurrent = socks_concurrent or socks_aggregate is not None
    tcp_path = {"tcp-direct": b"UDP", "tcp-derp": b"DERP"}.get(peer_mode)
    socks_path = {"socks-direct": b"UDP", "socks-derp": b"DERP"}.get(peer_mode)
    udp_rx = peer_mode == "udp-rx"

    watch = watch or peer is not None
    if peer is None:
        command, label = (b"W" if watch else b"M"), b"MAP"
        success = None if watch else b"TAILTEC OK MAP"
        suffix = b""
    else:
        command, label, success = {
            "direct": (b"D", b"DIRECT", b"TAILTEC OK DIRECT"),
            "derp": (b"P", b"DERP", b"TAILTEC OK TUNNEL DERP"),
            "paths": (b"F", b"PATHS", b"TAILTEC OK TUNNEL PATHS"),
            "udp-rx": (b"U", b"UDP RX", None),
            "tcp-direct": (b"I" if tcp_recovery else b"E", b"TCP", None),
            "tcp-derp": (b"J" if tcp_recovery else b"H", b"TCP", None),
            "socks-direct": (b"A" if socks_concurrent else (b"Q" if socks_negative else b"Y"), b"SOCKS", None),
            "socks-derp": (b"B" if socks_concurrent else (b"V" if socks_negative else b"Z"), b"SOCKS", None),
        }[peer_mode]
        suffix = peer.packed
        if tcp_path is not None or socks_path is not None:
            suffix += tcp_port.to_bytes(2, "big")
        elif udp_rx:
            udp_rx_token = os.urandom(16)
            suffix += udp_port.to_bytes(2, "big") + udp_rx_token
    ready = b"TAILTEC " + label + b" READY"
    boot_error = start_control_check(
        port,
        command,
        ready,
        "Плата не подтвердила готовность к диагностике tailnet по Wi-Fi.",
        suffix,
    )
    if boot_error:
        print("TAILTEC ERROR BOOT")
        return 1

    diagnostic = re.compile(
        rb"TAILTEC MAP (?:"
        rb"CONTROL TIME (?:PRESENT|ABSENT)|"
        rb"HEAP total=[0-9]+ used_before=[0-9]+ used_after=[0-9]+ peak_since_boot=[0-9]+ retained=[0-9]+|"
        rb"(?:SNAPSHOT|UPDATE) bytes=[0-9]+ peers=[0-9]+ derp_regions=[0-9]+ rules=[0-9]+)"
    )
    memory_diagnostic = re.compile(
        rb"TAILTEC MEMORY phase=[a-z0-9-]{1,40} capacity=[0-9]+ used=[0-9]+ free=[0-9]+ "
        rb"peak_since_boot=[0-9]+ allocated_since_boot=[0-9]+ freed_since_boot=[0-9]+ sp=0x[0-9a-f]{8}"
    )
    heap_probe = re.compile(
        rb"TAILTEC MEMORY PROBE phase=derp-rsa largest_u8_request=[0-9]+ "
        rb"largest_region_free=[0-9]+ attempts=[0-9]+ heap_counters_probe_affected=1"
    )
    map_tls_markers = (b"TAILTEC MAP TRANSPORT TLS", b"TAILTEC MAP PUBLICATION TLS")
    address_prefix = b"TAILTEC MAP ADDRESS "
    error_prefix = b"TAILTEC ERROR " + label
    deadline = time.monotonic() + (310 if watch else 160)
    retry_prefix = b"TAILTEC MAP RETRY "
    errors = {
        b"Wi-Fi", b"UART", b"time", b"identity", b"key", b"DNS", b"TCP", b"TLS",
        b"TLS authentication", b"timeout", b"memory", b"entropy", b"handshake initiation",
        b"HTTP flush", b"HTTP response limit", b"HTTP read", b"HTTP truncated", b"HTTP write",
        b"handshake read", b"handshake rejected", b"handshake frame", b"handshake authentication",
        b"HTTP headers", b"HTTP status", b"HTTP upgrade", b"Noise record", b"HTTP/2 I/O",
        b"HTTP/2 protocol", b"HTTP/2 limit", b"HTTP/2 status", b"HTTP/2 closed",
        b"map request", b"map timeout", b"map result", b"map ended", b"map length",
        b"map capacity", b"map invalid", b"map missing initial", b"map identity", b"map expired",
        b"map stale", b"map busy", b"Noise EOF", b"Noise reset", b"Noise timeout", b"HTTP/2 EOF",
        b"HTTP/2 reset", b"HTTP/2 GOAWAY",
        b"peer address", b"direct map", b"direct peer", b"direct bind", b"direct timeout",
        b"direct DHCP", b"direct discovery", b"direct entropy", b"direct policy", b"direct candidates", b"direct initiate",
        b"direct timer", b"direct expired", b"direct encode", b"direct send",
        b"direct discovery key", b"direct session changed",
        b"DERP region", b"DERP peer", b"DERP map", b"DERP connect timeout", b"DERP peer timeout",
        b"DERP DNS", b"DERP IPv4", b"DERP TCP", b"DERP TLS", b"DERP TLS authentication",
        b"DERP HTTP truncated", b"DERP HTTP headers", b"DERP HTTP limit", b"DERP HTTP status",
        b"DERP HTTP upgrade", b"DERP greeting", b"DERP server info", b"DERP frame length",
        b"DERP map changed", b"DERP frame", b"DERP restarting", b"DERP peer gone", b"DERP policy",
        b"DERP WireGuard send", b"DERP write length", b"DERP flush", b"DERP header", b"DERP read",
        b"DERP HTTP flush", b"DERP HTTP read", b"DERP HTTP request", b"DERP authentication", b"DERP key",
        b"DERP discovery", b"DERP discovery region", b"DERP peer discovery", b"DERP session changed",
        b"DERP close", b"DERP close timeout",
        b"TCP port", b"TCP local address", b"TCP policy", b"TCP timeout", b"TCP listen", b"TCP peer",
        b"TCP read", b"TCP write", b"TCP limit", b"TCP empty", b"TCP close", b"tunnel closed",
        b"TCP reset expected", b"TCP STA DNS",
        b"SOCKS DHCP", b"SOCKS rejected", b"SOCKS policy", b"SOCKS listen", b"SOCKS listen timeout",
        b"SOCKS handshake timeout", b"SOCKS DNS name", b"SOCKS idle timeout", b"SOCKS read",
        b"SOCKS write", b"SOCKS close", b"SOCKS close timeout", b"SOCKS input", b"SOCKS interface",
        b"SOCKS rejection mismatch", b"SOCKS peer", b"SOCKS port", b"SOCKS relay buffer",
        b"SOCKS relay read", b"SOCKS relay write", b"SOCKS send closed",
        b"TCP tunnel port", b"TCP tunnel peer", b"TCP tunnel policy", b"TCP tunnel map",
        b"TCP tunnel packet", b"TCP tunnel encode", b"direct endpoint changed", b"direct discovery timeout",
        b"direct receive", b"direct packet",
        b"UDP RX parameters", b"direct UDP timeout", b"direct UDP empty sample",
    }
    expected_paths = (b"TAILTEC TUNNEL PATH UDP", b"TAILTEC TUNNEL PATH DERP", b"TAILTEC TUNNEL PATH UDP")
    paths = []
    received_snapshot = False
    assigned_ipv4 = set()
    echoed = False
    reset_at = None
    reset_confirmed = False
    dns_ok = False
    first_endpoint = None
    socks_station = None
    socks_cases = (b"LAN", b"DOMAIN")
    if socks_negative:
        socks_cases += (*SOCKS_REJECTIONS, b"RECOVERY")
    socks_endpoint = None
    socks_transferred = 0
    socks_confirmed = 0
    goodput_measurement = None
    concurrent_listeners = 0
    concurrent_confirmed = set()
    aggregate_measurement = None
    udp_sent = None
    while True:
        try:
            status = read_status(port, deadline)
        except KeyboardInterrupt:
            if not watch:
                raise
            if port.write(b"X") != 1:
                raise OSError("Неполная запись в USB-порт.")
            deadline = time.monotonic() + 5
            continue
        if status == b"TAILTEC BOOT":
            print(f"{error_prefix.decode('ascii')} board restarted")
            return 1
        if (status in map_tls_markers or memory_diagnostic.fullmatch(status)
                or heap_probe.fullmatch(status)
                or re.fullmatch(rb"TAILTEC SOCKS OVERLAY RX bytes=[0-9]+", status)
                or re.fullmatch(
                    rb"TAILTEC DIRECT PROFILE encode_packets=[0-9]+ encode_bytes=[0-9]+ encode_us=[0-9]+ "
                    rb"decode_packets=[0-9]+ decode_bytes=[0-9]+ decode_us=[0-9]+ "
                    rb"send_blocked=[0-9]+ send_us=[0-9]+", status)):
            print(status.decode("ascii"))
            continue
        if udp_rx:
            listener = re.fullmatch(rb"TAILTEC UDP RX LISTEN ([0-9.]+) ([0-9]{1,5})", status)
            if listener:
                local = ipaddress.IPv4Address(listener[1].decode("ascii"))
                if udp_sent is not None or local not in assigned_ipv4 or local == peer or int(listener[2]) != udp_port:
                    raise ValueError("Плата сообщила неожиданный адрес замера UDP.")
                print(status.decode("ascii"))
                try:
                    udp_sent = udp_rx_test(port, local, peer, udp_port, udp_rx_token, udp_rx_mbps)
                except (OSError, ValueError, KeyboardInterrupt):
                    port.write(b"X")
                    raise
                continue
            result = re.fullmatch(rb"TAILTEC OK UDP RX packets=([0-9]+) bytes=([0-9]+) elapsed_us=([0-9]+)", status)
            if result:
                packets, size, elapsed_us = map(int, result.groups())
                if (udp_sent is None or not 2 <= packets <= udp_sent or elapsed_us == 0
                        or size != packets * UDP_RX_PAYLOAD_BYTES):
                    raise ValueError("Плата не подтвердила объём и время замера UDP.")
                received_mbps = (size - UDP_RX_PAYLOAD_BYTES) * 8 / elapsed_us
                loss_pct = 100 * (udp_sent - packets) / udp_sent
                print(status.decode("ascii"))
                print(f"TAILTEC UDP RX GOODPUT received_mbps={received_mbps:.3f} loss_pct={loss_pct:.3f}")
                return 0
        if tcp_path is not None or socks_path is not None:
            if re.fullmatch(
                rb"TAILTEC TCP (?:"
                rb"QUEUE rx_copy_packets=[0-9]+ rx_copy_bytes=[0-9]+ rx_full_drops=[0-9]+ "
                rb"rx_policy_drops=[0-9]+ rx_peak_slots=[0-9]+ tx_in_place_packets=[0-9]+ "
                rb"tx_in_place_bytes=[0-9]+ tx_backpressure_polls=[0-9]+ tx_peak_slots=[0-9]+(?: rx_backpressure_polls=[0-9]+)?|"
                rb"HEAP free_before=[0-9]+ free_ready=(?:None|Some\([0-9]+\)) "
                rb"free_after=[0-9]+ peak_since_boot=[0-9]+)",
                status,
            ):
                print(status.decode("ascii"))
                continue
        if socks_path is not None:
            sta = re.fullmatch(rb"TAILTEC SOCKS STA ([0-9.]+)", status)
            if sta:
                socks_station = ipaddress.IPv4Address(sta[1].decode("ascii"))
                print(status.decode("ascii"))
                continue
            listener = re.fullmatch(rb"TAILTEC SOCKS LISTEN ([0-9.]+) ([0-9]{1,5})", status)
            if listener:
                local = ipaddress.IPv4Address(listener[1].decode("ascii"))
                listen_port = int(listener[2])
                endpoint = (local, listen_port)
                if (socks_station is None or local not in assigned_ipv4
                        or local == peer or not 1 <= listen_port <= 65535
                        or (tcp_port and listen_port != tcp_port)
                        or (socks_endpoint is not None and socks_endpoint != endpoint)):
                    raise ValueError("Плата сообщила неожиданный адрес или порт SOCKS5.")
                socks_endpoint = endpoint
                print(status.decode("ascii"))
                if socks_concurrent:
                    concurrent_listeners += 1
                    if concurrent_listeners == 2:
                        try:
                            if socks_aggregate is None:
                                socks_concurrent_test(local, peer, listen_port, socks_lan, socks_station)
                            else:
                                aggregate_measurement = socks_aggregate_test(
                                    local, peer, listen_port, socks_lan, socks_station, *socks_aggregate,
                                )
                        except (OSError, ValueError, KeyboardInterrupt):
                            port.write(b"X")
                            raise
                    elif concurrent_listeners == 3 and socks_aggregate is not None:
                        if b"FIRST" not in concurrent_confirmed:
                            raise ValueError("Плата открыла повторный слот до завершения первой сессии.")
                        try:
                            # The existing UART mode requires one final reuse probe.
                            # Its data and time are outside the aggregate sample.
                            socks_goodput_test(
                                local, peer, listen_port, socks_lan, socks_station, SOCKS_CONCURRENT_BYTES, "UPLOAD",
                            )
                        except (OSError, ValueError, KeyboardInterrupt):
                            port.write(b"X")
                            raise
                    elif concurrent_listeners > 3:
                        raise ValueError("Плата открыла лишний слушающий слот SOCKS5.")
                    continue
                if socks_confirmed != socks_transferred or socks_transferred >= len(socks_cases):
                    raise ValueError("Плата открыла слушающий слот SOCKS5 вне ожидаемого этапа.")
                case = socks_cases[socks_transferred]
                try:
                    if socks_goodput is not None:
                        goodput_measurement = socks_goodput_test(
                            local, peer, listen_port, socks_lan, socks_station,
                            socks_goodput, SOCKS_GOODPUT_DIRECTIONS[case],
                        )
                    elif case in (b"LAN", b"RECOVERY"):
                        socks_lan_test(local, peer, listen_port, socks_lan, socks_station,
                                       recovery=case == b"RECOVERY")
                    elif case == b"DOMAIN":
                        socks_domain_test(local, peer, listen_port)
                    else:
                        socks_rejection_test(local, peer, listen_port, socks_lan, case)
                except (OSError, ValueError, KeyboardInterrupt):
                    port.write(b"X")
                    raise
                socks_transferred += 1
                continue
            stats = re.fullmatch(
                rb"TAILTEC SOCKS SESSION (LAN|DOMAIN|RECOVERY|FIRST|SECOND|REUSED) "
                rb"upload=([0-9]+) download=([0-9]+)", status
            )
            rejected = re.fullmatch(rb"TAILTEC SOCKS REJECTED ([A-Z0-9]+) code=([0-9]+)", status)
            if stats or rejected:
                if socks_concurrent:
                    if not stats or stats[1] in concurrent_confirmed or stats[1] not in SOCKS_CONCURRENT_SESSIONS:
                        raise ValueError("Плата подтвердила неожиданную параллельную сессию SOCKS5.")
                    if socks_aggregate is None:
                        size = SOCKS_CONCURRENT_BYTES * SOCKS_CONCURRENT_SESSIONS[stats[1]]
                        expected = (size, size)
                    elif stats[1] == b"REUSED":
                        expected = (SOCKS_CONCURRENT_BYTES, 0)
                    else:
                        direction, size = socks_aggregate
                        expected = (size, 0) if direction == "UPLOAD" else (0, size)
                    if tuple(map(int, stats.groups()[1:])) != expected:
                        raise ValueError("Плата не подтвердила объём параллельной сессии SOCKS5.")
                    concurrent_confirmed.add(stats[1])
                    print(status.decode("ascii"))
                    continue
                if socks_confirmed >= socks_transferred:
                    raise ValueError("Плата подтвердила ещё не начатый этап SOCKS5.")
                case = socks_cases[socks_confirmed]
                if socks_goodput is not None:
                    direction = SOCKS_GOODPUT_DIRECTIONS[case]
                    expected = (socks_goodput, 0) if direction == "UPLOAD" else (0, socks_goodput)
                    if not stats or stats[1] != case or tuple(map(int, stats.groups()[1:])) != expected:
                        raise ValueError("Плата не подтвердила объём замера скорости SOCKS5.")
                    elapsed_ns, digest, counters = goodput_measurement
                    timed_bytes = socks_goodput - 1
                    mbps = timed_bytes * 8000 / elapsed_ns
                    path = socks_path.decode("ascii")
                    print(f"TAILTEC SOCKS GOODPUT {path} {direction} "
                          f"bytes={socks_goodput} timed_bytes={timed_bytes} elapsed_ms={elapsed_ns / 1e6:.3f} "
                          f"mbps={mbps:.3f} sha256={digest} board_upload={expected[0]} board_download={expected[1]}")
                    for leg, info in zip(("TAILNET", "LAN"), counters):
                        if info is not None:
                            print(f"TAILTEC SOCKS TCP_INFO {path} {direction} {leg} {info}")
                    socks_confirmed += 1
                    continue
                if stats:
                    minimum = 1 if case == b"DOMAIN" else TCP_ECHO_BYTES
                    if stats[1] != case or min(int(stats[2]), int(stats[3])) < minimum:
                        raise ValueError("Плата не подтвердила объём передачи через SOCKS5.")
                elif rejected[1] != case or int(rejected[2]) != SOCKS_REJECTIONS.get(case):
                    raise ValueError("Плата не подтвердила ожидаемый код отказа SOCKS5.")
                socks_confirmed += 1
                print(status.decode("ascii"))
                continue
            if status.startswith(b"TAILTEC OK SOCKS "):
                complete = (concurrent_listeners == 3 and concurrent_confirmed == SOCKS_CONCURRENT_SESSIONS.keys()
                            if socks_concurrent else socks_confirmed == len(socks_cases))
                if status != b"TAILTEC OK SOCKS " + socks_path or not complete:
                    raise ValueError("Плата не подтвердила все этапы проверки SOCKS5.")
                if socks_aggregate is not None:
                    report_socks_aggregate(socks_path, *socks_aggregate, aggregate_measurement)
                print(status.decode("ascii"))
                return 0
        if tcp_path is not None:
            if status == b"TAILTEC TCP STA DNS OK" and tcp_recovery:
                print(status.decode("ascii"))
                dns_ok = True
                continue
            if status == f"TAILTEC TCP RESET bytes={TCP_RESET_BYTES}".encode("ascii") and tcp_recovery:
                if reset_at is None or reset_confirmed:
                    raise ValueError("Плата сообщила о неожиданном сбросе TCP.")
                reset_confirmed = True
                print(status.decode("ascii"))
                continue
            listen = re.fullmatch(rb"TAILTEC TCP LISTEN ([0-9.]+) ([0-9]{1,5})", status)
            if listen:
                local = ipaddress.IPv4Address(listen[1].decode("ascii"))
                listen_port = int(listen[2])
                endpoint = (local, listen_port)
                if (echoed or local not in assigned_ipv4 or local == peer or not 1 <= listen_port <= 65535
                        or (tcp_port and listen_port != tcp_port)
                        or (reset_at is not None and (not reset_confirmed or first_endpoint != endpoint))):
                    raise ValueError("Плата сообщила неожиданный адрес или порт TCP echo.")
                print(status.decode("ascii"))
                reset = tcp_recovery and reset_at is None
                if reset_confirmed:
                    restored_ms = int((time.monotonic() - reset_at) * 1000)
                    print(f"TAILTEC TCP RECONNECT ready_ms={restored_ms}")
                try:
                    digest, milliseconds = tcp_echo_transfer(local, peer, listen_port, reset=reset)
                except (OSError, ValueError, KeyboardInterrupt):
                    port.write(b"X")
                    raise
                label_out = "RESET" if reset else tcp_path.decode("ascii")
                count = TCP_RESET_BYTES if reset else TCP_ECHO_BYTES
                print(f"TAILTEC TCP CLIENT {label_out} bytes={count} "
                      f"sha256={digest} elapsed_ms={milliseconds}")
                if reset:
                    first_endpoint = endpoint
                    reset_at = time.monotonic()
                else:
                    echoed = True
                continue
            if status.startswith(b"TAILTEC OK TCP "):
                expected = b"TAILTEC OK TCP " + tcp_path + f" bytes={TCP_ECHO_BYTES}".encode("ascii")
                if not echoed or status != expected or (tcp_recovery and (not reset_confirmed or not dns_ok)):
                    raise ValueError("Плата не подтвердила все этапы проверки TCP echo.")
                print(status.decode("ascii"))
                return 0
        if status == success:
            if peer_mode == "paths" and tuple(paths) != expected_paths:
                raise ValueError("Плата не подтвердила последовательность UDP, DERP, UDP.")
            print(status.decode("ascii"))
            return 0
        if peer_mode == "paths" and status in expected_paths:
            paths.append(status)
            if tuple(paths) != expected_paths[:len(paths)]:
                raise ValueError("Плата сообщила о неожиданном переходе между UDP и DERP.")
        if peer is not None:
            if status in {
                b"TAILTEC DIRECT STUN", b"TAILTEC DIRECT DISCOVERY", b"TAILTEC DIRECT HANDSHAKE",
                b"TAILTEC DIRECT ECHO REQUEST",
                b"TAILTEC DERP START", b"TAILTEC DERP ADDRESS MAP IPV4", b"TAILTEC DERP ADDRESS DNS A",
                b"TAILTEC DERP TCP OPEN", b"TAILTEC DERP HTTP UPGRADED", b"TAILTEC DERP SERVER INFO VERIFIED",
                b"TAILTEC DERP TLS CERTIFICATE", b"TAILTEC DERP TLS CERTIFICATE VERIFIED",
                b"TAILTEC DERP AUTHENTICATED", b"TAILTEC DERP DISCOVERY", b"TAILTEC DERP WG",
                b"TAILTEC MAP LOCAL NETWORK UPDATED", b"TAILTEC TUNNEL PATH UDP", b"TAILTEC TUNNEL PATH DERP",
                b"TAILTEC TCP TUNNEL DIRECT", b"TAILTEC TCP TUNNEL DERP", b"TAILTEC BENCH OVERLAY",
            } or DERP_TLS_ERROR.fullmatch(status) or re.fullmatch(
                rb"TAILTEC (?:DIRECT CANDIDATES [0-9]+|DERP (?:"
                rb"HEAP used=[0-9]+ free=[0-9]+ peak_since_boot=[0-9]+|BEFORE TLS BUFFER free=[0-9]+|"
                rb"TLS START free=[0-9]+ peak_since_boot=[0-9]+|TLS RSA MEMORY free=[0-9]+|TLS VERIFIED free=[0-9]+))",
                status,
            ):
                print(status.decode("ascii"))
        if status == b"TAILTEC MAP STOPPED" and watch:
            print(status.decode("ascii"))
            return 0 if received_snapshot and peer is None else 1
        if status == b"TAILTEC MAP KEEPALIVE" and watch:
            print(status.decode("ascii"))
        if status == error_prefix or status.startswith(error_prefix + b" "):
            reason = status[len(error_prefix) + 1 :]
            if reason not in errors:
                status = error_prefix
            print(status.decode("ascii"))
            return 1
        if watch and status.startswith(retry_prefix) and status.removeprefix(retry_prefix) in errors:
            print(status.decode("ascii"))
        if diagnostic.fullmatch(status):
            received_snapshot |= status.startswith(b"TAILTEC MAP SNAPSHOT ")
            print(status.decode("ascii"))
        if status.startswith(address_prefix):
            raw_address = status.removeprefix(address_prefix)
            if re.fullmatch(rb"[0-9a-fA-F:.]+/[0-9]{1,3}", raw_address):
                try:
                    address = ipaddress.ip_interface(raw_address.decode("ascii"))
                except ValueError:
                    continue
                if address.version == 4 and address.network.prefixlen == 32:
                    assigned_ipv4.add(address.ip)
                print(f"TAILTEC MAP ADDRESS {address}")


def validate_auth_url(url):
    if (not url.startswith(AUTH_URL_ORIGIN)
            or not len(AUTH_URL_ORIGIN) < len(url) <= MAX_AUTH_URL
            or any(not 0x21 <= byte <= 0x7E or byte in b'\\"<>' for byte in url)):
        raise ValueError("Некорректная ссылка входа Tailscale.")
    return url


def read_auth_url(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid != os.geteuid() or info.st_nlink != 1):
            raise ValueError("Файл ссылки входа должен принадлежать вам и иметь права 0600.")
        return validate_auth_url(source.read(MAX_AUTH_URL + 2).removesuffix(b"\n"))


def write_auth_url(path, url):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "wb") as output:
        os.fchmod(output.fileno(), 0o600)
        output.write(url + b"\n")


def register_board(port, followup, output_path):
    boot_error = start_control_check(
        port,
        b"G",
        b"TAILTEC REGISTER READY",
        "Плата не подтвердила готовность к регистрации в Tailscale.",
        len(followup).to_bytes(2, "big") + followup,
    )
    if boot_error:
        print("TAILTEC ERROR BOOT")
        return 1

    error_prefix = b"TAILTEC ERROR REGISTER"
    # The firmware allows 30 s to fetch the key and up to two 85 s network
    # attempts. Leave time for reading the USB request and sending the result.
    deadline = time.monotonic() + 215
    while True:
        status = read_status(port, deadline, allow_auth_url=True)
        if status == b"TAILTEC BOOT":
            print("TAILTEC ERROR REGISTER board restarted")
            return 1
        if status.startswith(AUTH_URL_STATUS):
            url = validate_auth_url(status.removeprefix(AUTH_URL_STATUS))
            if output_path is not None:
                write_auth_url(output_path, url)
                print("Ссылка входа Tailscale сохранена в локальный файл с правами 0600.")
                return 0
            if sys.stdout.isatty():
                print(url.decode("ascii"))
                return 0
            if url == followup:
                print("Tailscale ожидает завершения входа в браузере.")
                return 1
            raise ValueError("Получена новая ссылка входа. Укажите новый файл через --auth-url-file.")
        if status == b"TAILTEC OK REGISTER AUTHORIZED":
            print(status.decode("ascii"))
            return 0
        if status == b"TAILTEC REGISTER PENDING APPROVAL":
            print(status.decode("ascii"))
            return 1
        if status == error_prefix or status.startswith(error_prefix + b" "):
            reason = status[len(error_prefix) + 1 :]
            if reason not in {
                b"Wi-Fi", b"UART", b"time", b"identity", b"followup", b"key", b"DNS", b"TCP", b"TLS",
                b"TLS authentication", b"timeout", b"memory", b"entropy", b"handshake initiation",
                b"HTTP flush", b"HTTP response limit", b"HTTP read", b"HTTP truncated", b"HTTP write",
                b"handshake read", b"handshake rejected", b"handshake frame", b"handshake authentication",
                b"HTTP headers", b"HTTP status", b"HTTP upgrade", b"Noise record", b"HTTP/2 I/O",
                b"HTTP/2 protocol", b"HTTP/2 limit", b"HTTP/2 status", b"HTTP/2 closed", b"HTTP/2 timeout",
                b"registration result", b"registration timeout", b"registration request", b"registration response",
                b"tailnet lock signature required", b"node key expired", b"rejected",
            }:
                status = error_prefix
            print(status.decode("ascii"))
            return 1


def read_profile():
    if not sys.stdin.isatty():
        raise ValueError("Запустите утилиту в интерактивном Терминале.")
    ssid = input("Имя сети 2,4 ГГц: ").encode()
    password = getpass.getpass("Пароль WPA2: ").encode()
    hex_key = len(password) == 64 and not password.lower().strip(b"0123456789abcdef")
    if not 1 <= len(ssid) <= 32 or not (8 <= len(password) <= 63 or hex_key) or b"\x00" in ssid + password:
        raise ValueError("Ожидается SSID 1–32 байта и пароль WPA2 длиной 8–63 байта или 64 шестнадцатеричных знака.")
    return ssid.ljust(32, b"\x00") + password.ljust(64, b"\x00")


def send_profile(port, payload):
    # Opening the port can reset a board. Wait for its receiver before sending secrets.
    for _ in range(15):
        if port.write(b"?") != 1:
            raise OSError("Неполная запись в USB-порт.")
        deadline = time.monotonic() + 1
        try:
            while read_status(port, deadline) != b"TAILTEC READY":
                pass
        except TimeoutError:
            continue
        if port.write(payload) != len(payload):
            raise OSError("Неполная запись в USB-порт.")
        return
    raise TimeoutError("Нет ответа от диагностической прошивки.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", help="путь к последовательному USB-порту платы")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--recovery", action="store_true", help="проверить восстановление Wi-Fi после разрыва")
    mode.add_argument("--boot", action="store_true", help="проверить подключение после нажатия RST")
    mode.add_argument("--control-key", action="store_true", help="проверить получение ключа Tailscale по HTTPS")
    mode.add_argument("--control-noise", action="store_true", help="проверить рукопожатие Noise с Tailscale")
    mode.add_argument("--register", action="store_true", help="зарегистрировать ноду в Tailscale")
    mode.add_argument("--map", action="store_true", help="получить сводку начальной карты Tailscale")
    mode.add_argument("--map-watch", action="store_true", help="следить за обновлениями карты Tailscale")
    mode.add_argument("--direct-peer", type=ipaddress.IPv4Address, metavar="TAILNET_IPV4",
                      help="проверить прямой WireGuard до IPv4-адреса ноды")
    mode.add_argument("--derp-peer", type=ipaddress.IPv4Address, metavar="TAILNET_IPV4",
                      help="проверить WireGuard через DERP до IPv4-адреса ноды")
    mode.add_argument("--path-peer", type=ipaddress.IPv4Address, metavar="TAILNET_IPV4",
                      help="проверить переход между прямым WireGuard и DERP")
    mode.add_argument("--tcp-peer", type=ipaddress.IPv4Address, metavar="TAILNET_IPV4",
                      help="проверить TCP echo с этого IPv4-адреса tailnet")
    mode.add_argument("--udp-rx-peer", type=ipaddress.IPv4Address, metavar="TAILNET_IPV4",
                      help="измерить приём UDP через прямой WireGuard с этого IPv4-адреса tailnet")
    mode.add_argument("--socks-peer", type=ipaddress.IPv4Address, metavar="TAILNET_IPV4",
                      help="проверить SOCKS5 с этого IPv4-адреса tailnet")
    mode.add_argument("--socks-benchmark", type=ipaddress.IPv4Address, metavar="TAILNET_IPV4",
                      help="замерить автономный SOCKS5 на этом IPv4-адресе ноды без USB")
    parser.add_argument("--socks-lan", type=ipaddress.IPv4Address, metavar="LAN_IPV4",
                        help="локальный IPv4-адрес Mac для временного тестового сервера")
    parser.add_argument("--socks-path", choices=("direct", "derp"), help="путь проверки SOCKS5")
    parser.add_argument("--socks-port", type=int, metavar="PORT", help="порт SOCKS5, разрешённый политикой tailnet")
    socks_mode = parser.add_mutually_exclusive_group()
    socks_mode.add_argument("--socks-negative", action="store_true",
                            help="после обычных проверок SOCKS5 проверить отказы и повторное подключение")
    socks_mode.add_argument("--socks-concurrent", action="store_true",
                            help="проверить две одновременные сессии SOCKS5 и повторное использование слота")
    socks_mode.add_argument("--socks-goodput", type=int, metavar="BYTES",
                            help="измерить полезную скорость TCP через SOCKS5 с этим объёмом в каждом направлении")
    socks_mode.add_argument("--socks-aggregate", choices=("upload", "download"),
                            help="измерить суммарную скорость двух одновременных потоков SOCKS5")
    parser.add_argument("--socks-aggregate-bytes", type=int, metavar="BYTES",
                        help="объём на один поток при --socks-aggregate, по умолчанию 512 КиБ")
    parser.add_argument("--socks-streams", type=int, metavar="N",
                        help="число параллельных запросов при --socks-benchmark, по умолчанию 8")
    parser.add_argument("--socks-short-streams", type=int, metavar="N",
                        help="сколько параллельных запросов скачивают 4 КиБ вместо основного объёма")
    parser.add_argument("--socks-benchmark-bytes", type=int, metavar="BYTES",
                        help="объём длинного запроса при --socks-benchmark, по умолчанию 128 КиБ")
    parser.add_argument("--socks-benchmark-rounds", type=int, metavar="N",
                        help="число раундов при --socks-benchmark, по умолчанию 1")
    parser.add_argument("--socks-benchmark-timeout", type=int, metavar="SEC",
                        help="таймаут бездействия SOCKS5 и длительность повторных проб, по умолчанию 25 секунд")
    parser.add_argument("--tcp-path", choices=("direct", "derp"), help="путь проверки TCP echo")
    parser.add_argument("--tcp-port", type=int, metavar="PORT", help="порт TCP echo, разрешённый политикой tailnet")
    parser.add_argument("--tcp-recovery", action="store_true", help="прервать TCP echo, переподключиться и проверить DNS STA")
    parser.add_argument("--udp-rx-port", type=int, metavar="PORT", help="порт UDP, разрешённый политикой tailnet")
    parser.add_argument("--udp-rx-mbps", type=float, metavar="MBPS", help="скорость отправки UDP, по умолчанию 8 Мбит/с")
    parser.add_argument("--auth-url-file", help="создать локальный файл для ссылки входа")
    parser.add_argument("--followup-file", help="прочитать сохранённую ссылку входа и проверить регистрацию")
    parser.add_argument("--wifi-profile", "--use-saved-network", type=saved_ssid, metavar="SSID",
                        help="выбрать сохранённую Wi-Fi-сеть до перезапуска или разрыва")
    args = parser.parse_args()
    if args.socks_peer is None and (
            args.socks_negative or args.socks_concurrent or any(
                value is not None for value in (args.socks_path, args.socks_goodput, args.socks_aggregate)
            )):
        parser.error("Диагностические опции SOCKS5 требуют --socks-peer.")
    if args.socks_benchmark is None and any(
        value is not None for value in (args.socks_streams, args.socks_short_streams, args.socks_benchmark_bytes,
                                        args.socks_benchmark_rounds, args.socks_benchmark_timeout)
    ):
        parser.error("Опции замера автономного SOCKS5 требуют --socks-benchmark.")
    socks_active = args.socks_peer is not None or args.socks_benchmark is not None
    if socks_active and args.socks_lan is None:
        parser.error("--socks-peer и --socks-benchmark требуют --socks-lan с локальным IPv4-адресом.")
    if not socks_active and (args.socks_lan is not None or args.socks_port is not None):
        parser.error("--socks-lan и --socks-port требуют --socks-peer или --socks-benchmark.")
    if args.socks_port is not None and not 1 <= args.socks_port <= 65535:
        parser.error("--socks-port должен быть в диапазоне 1–65535.")
    if args.socks_goodput is not None and args.socks_goodput < 2:
        parser.error("--socks-goodput требует объём не менее 2 байт.")
    if args.socks_aggregate_bytes is not None and (
            args.socks_aggregate is None or not SOCKS_CONCURRENT_BYTES <= args.socks_aggregate_bytes <= 2 * 1024 * 1024):
        parser.error("--socks-aggregate-bytes задаёт 8 КиБ–2 МиБ на поток при --socks-aggregate.")
    socks_aggregate = ((args.socks_aggregate.upper(), args.socks_aggregate_bytes or SOCKS_AGGREGATE_DEFAULT_BYTES)
                       if args.socks_aggregate else None)
    if args.tcp_peer is None and (args.tcp_port is not None or args.tcp_path is not None or args.tcp_recovery):
        parser.error("--tcp-port, --tcp-path и --tcp-recovery используются с --tcp-peer.")
    if args.tcp_port is not None and not 1 <= args.tcp_port <= 65535:
        parser.error("--tcp-port должен быть в диапазоне 1–65535.")
    if args.udp_rx_peer is None and (args.udp_rx_port is not None or args.udp_rx_mbps is not None):
        parser.error("--udp-rx-port и --udp-rx-mbps используются с --udp-rx-peer.")
    if args.udp_rx_port is not None and not 1 <= args.udp_rx_port <= 65535:
        parser.error("--udp-rx-port должен быть в диапазоне 1–65535.")
    if args.udp_rx_mbps is not None and not 0.1 <= args.udp_rx_mbps <= 24:
        parser.error("--udp-rx-mbps должен быть в диапазоне 0.1–24.")
    if args.boot and args.wifi_profile is not None:
        parser.error("--wifi-profile нельзя использовать с --boot.")
    if not args.register and (args.auth_url_file is not None or args.followup_file is not None):
        parser.error("--auth-url-file и --followup-file используются с --register.")
    if args.register and args.auth_url_file is None and args.followup_file is None and not sys.stdout.isatty():
        parser.error("Укажите --auth-url-file или запустите --register в интерактивном терминале.")
    if args.socks_benchmark is not None:
        if args.wifi_profile is not None:
            parser.error("--wifi-profile задаётся только для режимов через USB.")
        defaults = (
            ("socks_streams", 8, 1, 32),
            ("socks_short_streams", 0, 0, args.socks_streams if args.socks_streams is not None else 8),
            ("socks_benchmark_bytes", SOCKS_BENCHMARK_DEFAULT_BYTES, 4096, 16 * 1024 * 1024),
            ("socks_benchmark_rounds", 1, 1, 100),
            ("socks_benchmark_timeout", 25, 1, 120),
        )
        values = []
        for option, default, minimum, maximum in defaults:
            value = getattr(args, option)
            if value is None:
                value = default
            if not minimum <= value <= maximum:
                parser.error(f"--{option.replace('_', '-')} должен быть в диапазоне {minimum}–{maximum}.")
            values.append(value)
        return socks_benchmark(args.socks_benchmark, args.socks_port or 1080, args.socks_lan, *values)

    if args.port is None:
        parser.error("--port требуется для проверок через USB.")

    followup = read_auth_url(args.followup_file) if args.followup_file is not None else b""
    peer_mode, peer = next(
        ((name, address) for name, address in (
            ("paths", args.path_peer), ("derp", args.derp_peer), ("direct", args.direct_peer),
            ("udp-rx", args.udp_rx_peer),
            ("tcp-" + (args.tcp_path or "direct"), args.tcp_peer),
            ("socks-" + (args.socks_path or "direct"), args.socks_peer),
        ) if address is not None),
        (None, None),
    )
    control_check = any((args.control_key, args.control_noise, args.register, args.map, args.map_watch))
    needs_credentials = not (args.boot or control_check or peer is not None or args.wifi_profile is not None)
    payload = read_profile() if needs_credentials else None

    with os.fdopen(os.open(args.port, os.O_RDWR | os.O_NOCTTY), "r+b", buffering=0) as port:
        previous = termios.tcgetattr(port)
        try:
            tty.setraw(port)
            attrs = termios.tcgetattr(port)
            attrs[4] = attrs[5] = termios.B115200
            attrs[6][termios.VMIN] = 0
            attrs[6][termios.VTIME] = 0
            termios.tcsetattr(port, termios.TCSANOW, attrs)
            termios.tcflush(port, termios.TCIFLUSH)
            if args.wifi_profile is not None:
                result = select_saved_network(port, args.wifi_profile)
                if result:
                    return result
                if args.recovery:
                    return check_recovery(port)
                if not control_check and peer is None:
                    return 0
            if args.control_key:
                return check_control_key(port)
            if args.control_noise:
                return check_control_noise(port)
            if args.register:
                return register_board(port, followup, args.auth_url_file)
            if args.map or args.map_watch or peer is not None:
                return check_map(
                    port, watch=args.map_watch, peer=peer, peer_mode=peer_mode,
                    tcp_port=args.socks_port or args.tcp_port or 0, tcp_recovery=args.tcp_recovery,
                    socks_lan=args.socks_lan, socks_negative=args.socks_negative,
                    socks_concurrent=args.socks_concurrent, socks_goodput=args.socks_goodput,
                    socks_aggregate=socks_aggregate, udp_port=args.udp_rx_port or 7001, udp_rx_mbps=args.udp_rx_mbps or 8,
                )
            if payload is None:
                return check_boot(port)
            send_profile(port, payload)
            deadline = time.monotonic() + 90
            while True:
                status = read_status(port, deadline)
                print(status.decode("ascii", errors="replace"))
                if status.startswith(b"TAILTEC ERROR"):
                    return 1
                if status == b"TAILTEC OK DHCP DNS TCP HTTP":
                    if args.recovery:
                        return check_recovery(port)
                    return 0
                if status.startswith(b"TAILTEC OK "):
                    raise ValueError("Прошивка не подтвердила все проверки DHCP, DNS, TCP и HTTP.")
        finally:
            termios.tcsetattr(port, termios.TCSANOW, previous)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, termios.error) as error:
        sys.exit(str(error))
    except EOFError:
        sys.exit("Ввод реквизитов Wi-Fi прерван.")
    except KeyboardInterrupt:
        sys.exit(130)
