#!/usr/bin/env python3
"""Collect or replay held and independent fresh SOCKS5 challenges around a map fault."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
from secrets import token_bytes
from socketserver import BaseRequestHandler, ThreadingTCPServer
from struct import Struct
import sys
from threading import Event, Lock, Thread
from time import monotonic, perf_counter, sleep


def load_module(name, relative_path):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parent / relative_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


SOAK = load_module("map_continuity_endurance", "socks-endurance.py")
REPLAY = load_module("map_continuity_replay", "map-continuity/replay.py")
ORIGIN_ID = Struct("!I")
CHALLENGE_BYTES = 32
DIGEST_BYTES = 32


def open_journal(path):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    return os.fdopen(descriptor, "w", encoding="utf-8")


def collect_uart(args):
    with open_journal(args.journal) as stream, SOAK.open_uart(args.port, None) as port:
        journal = SOAK.Journal(stream)
        journal.write("monitor_started")
        with SOAK.Monitor(port, journal) as monitor:
            deadline = monotonic() + args.duration
            try:
                while monotonic() < deadline:
                    monitor.check()
                    sleep(min(0.25, max(0, deadline - monotonic())))
            except KeyboardInterrupt:
                pass
        monitor.check()
        journal.write("monitor_stopped")


class Origin(ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, lan, request_timeout):
        self.request_timeout = request_timeout
        self.identity_lock = Lock()
        self.connections = 0
        super().__init__((str(lan), 0), EchoConnection)

    @property
    def port(self):
        return self.server_address[1]

    def connection_id(self):
        with self.identity_lock:
            self.connections += 1
            return ORIGIN_ID.pack(self.connections)


class EchoConnection(BaseRequestHandler):
    def handle(self):
        identity = self.server.connection_id()
        self.request.settimeout(self.server.request_timeout)
        try:
            while True:
                challenge = SOAK.WIFI.read_exact_tcp(self.request, CHALLENGE_BYTES)
                self.request.sendall(identity + hashlib.sha256(identity + challenge).digest())
        except (OSError, ValueError):
            return


def challenge(connection, timeout, expected_identity=None):
    connection.deadline = perf_counter() + timeout
    payload = token_bytes(CHALLENGE_BYTES)
    connection.sendall(payload)
    response = SOAK.WIFI.read_exact_tcp(connection, ORIGIN_ID.size + DIGEST_BYTES)
    identity = response[:ORIGIN_ID.size]
    if response[ORIGIN_ID.size:] != hashlib.sha256(identity + payload).digest():
        raise ValueError("invalid origin challenge response")
    if expected_identity is not None and identity != expected_identity:
        raise ValueError("origin connection changed")
    return identity


def connect(args, origin, diagnostics):
    return SOAK.WIFI.socks_connect(
        args.proxy, None, args.socks_port, args.lan, origin.port,
        deadline=perf_counter() + args.connect_timeout, observe=diagnostics,
    )


def held_flow(args, origin, flow, stop, ready, journal):
    if stop.wait(flow * 0.125):
        return
    diagnostics = SOAK.ConnectDiagnostics()
    phase, details, started = "connect", None, None
    try:
        with connect(args, origin, diagnostics) as connection:
            details = diagnostics.result()
            journal.write("held_connect", flow=flow, connect_diagnostics=details)
            phase, sequence, identity = "heartbeat", 0, None
            while not stop.is_set():
                started = monotonic()
                identity = challenge(connection, args.heartbeat_timeout, identity)
                journal.write("held_heartbeat", flow=flow, sequence=sequence,
                              origin_connection=ORIGIN_ID.unpack(identity)[0],
                              started_monotonic_s=round(started, 6),
                              verified_monotonic_s=round(monotonic(), 6))
                ready.set()
                sequence += 1
                stop.wait(args.interval)
    except (OSError, ValueError) as error:
        journal.write("held_failure", flow=flow, at=monotonic(), phase=phase,
                      started_monotonic_s=round(started, 6) if started is not None else None,
                      error=type(error).__name__, connect_diagnostics=details or diagnostics.result(failed=True))


def fresh_probes(args, origin, stop, ready, journal):
    attempt = 0
    while not stop.is_set():
        attempt += 1
        started = monotonic()
        diagnostics = SOAK.ConnectDiagnostics()
        phase, details, error = "connect", None, None
        try:
            with connect(args, origin, diagnostics) as connection:
                details = diagnostics.result()
                phase = "heartbeat"
                challenge(connection, args.heartbeat_timeout)
        except (OSError, ValueError) as failure:
            error = type(failure).__name__
        journal.write("fresh_probe", attempt=attempt, ok=error is None,
                      phase=phase, error=error, started_monotonic_s=round(started, 6),
                      finished_monotonic_s=round(monotonic(), 6),
                      connect_diagnostics=details or diagnostics.result(failed=True))
        if error is None:
            ready.set()
        stop.wait(args.interval)


def collect_markers(args, uart, ready, journal, opened_at):
    deadline = monotonic() + args.wait
    polling = Event()
    armed = triggered = complete = False
    while monotonic() < deadline:
        if not armed and all(lane.is_set() for lane in ready):
            journal.write("armed")
            armed = True
        position = uart.tell()
        line = uart.readline()
        if not line.endswith(b"\n"):
            uart.seek(position)
            polling.wait(0.025)
            continue
        row = json.loads(line)
        if row.get("event") != "uart" or row["monotonic_s"] < opened_at:
            continue
        kind, reason = row.get("kind"), row.get("reason")
        is_trigger = (
            kind == "map_refresh_start" if args.mode == "soft"
            else kind == "control_retry" and reason in REPLAY.EXPIRY_REASONS
        )
        if is_trigger and not triggered:
            journal.write("trigger", observed_monotonic_s=row["monotonic_s"])
            triggered = True
            deadline = monotonic() + args.after
        if triggered and kind == "map_refresh_complete" and not complete:
            journal.write(kind, observed_monotonic_s=row["monotonic_s"])
            complete = True
    if not triggered:
        journal.write("trigger_missing")


def collect_traffic(args):
    stop = Event()
    ready = [Event() for _ in range(args.connections + 1)]
    with args.uart_journal.open("rb") as uart, open_journal(args.traffic) as stream, (
            Origin(args.lan, args.connect_timeout + args.heartbeat_timeout)
    ) as origin:
        journal = SOAK.Journal(stream)
        opened_at = monotonic()
        journal.write("monitoring", format_version=2, held_connections=args.connections, mode=args.mode)
        server = Thread(target=origin.serve_forever, args=(0.1,), daemon=True)
        server.start()
        try:
            with ThreadPoolExecutor(args.connections + 1) as pool:
                tasks = [
                    pool.submit(held_flow, args, origin, flow, stop, ready[flow], journal)
                    for flow in range(args.connections)
                ]
                tasks.append(pool.submit(fresh_probes, args, origin, stop, ready[-1], journal))
                try:
                    collect_markers(args, uart, ready, journal, opened_at)
                finally:
                    stop.set()
                for task in tasks:
                    task.result()
        finally:
            origin.shutdown()
            server.join()
        journal.write("summary")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="command", required=True)
    replay = modes.add_parser("replay", help="evaluate two completed evidence journals")
    REPLAY.add_arguments(replay)
    uart = modes.add_parser("uart", help="capture allowlisted UART to a new private journal")
    uart.add_argument("--port", type=Path, required=True)
    uart.add_argument("--journal", type=Path, required=True)
    uart.add_argument("--duration", type=int, default=360)
    traffic = modes.add_parser("collect", help="collect challenge evidence to a new private journal")
    traffic.add_argument("--proxy", type=IPv4Address, required=True)
    traffic.add_argument("--lan", type=IPv4Address, required=True)
    traffic.add_argument("--uart-journal", type=Path, required=True)
    traffic.add_argument("--traffic", type=Path, required=True)
    traffic.add_argument("--mode", required=True, choices=("soft", "expiry"))
    traffic.add_argument("--connections", type=int, required=True)
    traffic.add_argument("--socks-port", type=int, default=1080)
    traffic.add_argument("--wait", type=int, default=240)
    traffic.add_argument("--after", type=int, default=45)
    traffic.add_argument("--interval", type=float, default=0.5)
    traffic.add_argument("--connect-timeout", type=int, default=8)
    traffic.add_argument("--heartbeat-timeout", type=int, default=4)
    args = parser.parse_args()
    if args.command == "replay":
        return REPLAY.run(args, replay)
    if args.command == "uart":
        if not 1 <= args.duration <= 900:
            parser.error("--duration must be between 1 and 900 seconds")
        collect_uart(args)
    else:
        if not (2 <= args.connections <= 23 and 1 <= args.socks_port <= 65535):
            parser.error("use 2–23 held flows and a valid port")
        if not (1 <= args.wait <= 600 and 1 <= args.after <= 180 and 0.25 <= args.interval <= 5):
            parser.error("use a bounded trigger wait, post-trigger capture, and sample interval")
        if not (1 <= args.connect_timeout <= 30 and 1 <= args.heartbeat_timeout <= 12):
            parser.error("use bounded connect and heartbeat timeouts")
        collect_traffic(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
