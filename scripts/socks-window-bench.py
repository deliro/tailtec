#!/usr/bin/env python3
"""Measure changing directional demand over already-open ESP32 SOCKS5 sessions."""

import argparse
import asyncio
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import socket
import statistics
import struct
import time
from uuid import uuid4

HOLD_SPEC = spec_from_file_location("socks_hold", Path(__file__).with_name("socks-hold.py"))
HOLD = module_from_spec(HOLD_SPEC)
HOLD_SPEC.loader.exec_module(HOLD)

SESSIONS = 24
MAX_BODY = 4 * 1024 * 1024
IDENTITY = struct.Struct("!16sH")
REQUEST = struct.Struct("!cI")
CHUNK = 16 * 1024
SLOW_CHUNK = 2048
ECHO_BYTES = 48
SURVIVOR_BYTES = 2048
DIGEST_BYTES = 32
SOCKS_PROTOCOL = "SOCKS5/no-auth/IPv4/CONNECT"
SLOW_FLOW = 20
INTERACTIVE_FLOWS = (2, 9, 17)
HEARTBEAT_FLOWS = (0, 5, 11)
UPLOAD = (b"E", b"U", b"S", b"P")
DOWNLOAD = (b"E", b"D", b"P")
TRANSFER_COMMAND = {"upload": b"U", "download": b"D"}


def payload(nonce, flow, sequence, direction, size):
    key = IDENTITY.pack(nonce, flow) + struct.pack("!I", sequence) + direction
    return hashlib.shake_256(b"tailtec-adaptive-bench-v1/" + key).digest(size)


async def send(writer, body):
    for offset in range(0, len(body), CHUNK):
        writer.write(body[offset:offset + CHUNK])
        await writer.drain()


async def receive(reader, size, pause=0, slow_reads=None, gate=None):
    began = None
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        if gate is not None:
            await gate.wait()
        if pause:
            await asyncio.sleep(pause)
        chunk = await reader.read(min(remaining, SLOW_CHUNK if pause else CHUNK))
        if not chunk:
            raise EOFError(f"{remaining} of {size} body bytes missing")
        now = time.monotonic()
        if began is None:
            began = now
        if slow_reads is not None:
            slow_reads.append((now, len(chunk)))
        remaining -= len(chunk)
        digest.update(chunk)
    return digest.digest(), (began, now)


def require_equal(actual, expected):
    if actual != expected:
        raise ValueError(f"payload or receipt mismatch ({actual.hex()} != {expected.hex()})")


class Session:
    def __init__(self, bench, number):
        self.bench = bench
        self.number = number
        self.sequence = 0
        self.request_lock = asyncio.Lock()
        self.last_confirmed = None
        self.writer = None
        self.probes = []
        self.slow_reads = []
        self.slow_verified_bytes = 0
        self.origin_peer = None
        self.client_stage = "CONNECT"
        self.origin_stage = "accept"
        self.origin_writer = None
        self.closed_s = None
        self.origin_closed_s = None
        self.gate = asyncio.Event()
        self.gate.set()
        self.pressure_direction = None
        self.reverse_receipts = []

    def body(self, sequence, direction, size):
        return payload(self.bench.nonce.bytes, self.number, sequence, direction, size)

    async def connect(self, port):
        self.reader, self.writer = await HOLD.socks_connect(
            (str(self.bench.args.proxy), self.bench.args.port), self.bench.args.lan, port,
            receive_buffer=self.bench.receive_buffer,
        )
        self.client_source = self.writer.get_extra_info("sockname")
        self.client_stage = "origin identity"
        self.writer.write(IDENTITY.pack(self.bench.nonce.bytes, self.number))
        await self.writer.drain()
        require_equal(await self.reader.readexactly(1), b"R")
        self.last_confirmed = time.monotonic()
        self.client_stage = "established"
        if self.bench.receive_buffer is not None:
            self.writer.transport.set_write_buffer_limits(high=CHUNK, low=4096)

    async def request(self, command, size):
        # A late bulk flow can share its reader with the keepalive between phases.
        async with self.request_lock:
            return await self.exchange(command, size)

    async def exchange(self, command, size):
        self.client_stage = command.decode()
        sequence = self.sequence
        self.sequence += 1
        sent = time.monotonic()
        self.writer.write(REQUEST.pack(command, size))
        if command in UPLOAD:
            body = self.body(sequence, b"up", size)
            upload = hashlib.sha256(body).digest()
            await send(self.writer, body)
            if command != b"P":
                require_equal(await self.reader.readexactly(DIGEST_BYTES), upload)
        if command in DOWNLOAD:
            await self.writer.drain()
            download, data_times = await receive(
                self.reader, size, gate=self.gate if self.pressure_direction == "download" else None,
            )
            expected = hashlib.sha256(self.body(sequence, b"down", size)).digest()
            require_equal(download, expected)
            if command != b"P":
                self.writer.write(download)
                await self.writer.drain()
        if command != b"P":
            require_equal(await self.reader.readexactly(1), b"K")
        confirmed = time.monotonic()
        self.last_confirmed = confirmed
        self.client_stage = "established"
        result = {"flow": self.number, "sequence": sequence, "request_started_s": sent,
                  "confirmed_s": confirmed, "request_seconds": confirmed - sent,
                  "upload_verified_bytes": size if command in UPLOAD else 0,
                  "download_verified_bytes": size if command in DOWNLOAD else 0}
        if command in (b"E", b"U", b"S"):
            result["upload_sha256"] = upload.hex()
        if command in (b"E", b"D"):
            result["download_sha256"] = download.hex()
            result["download_first_byte_s"], result["download_last_byte_s"] = data_times
        if command == b"U":
            result["upload_first_byte_s"], result["upload_last_byte_s"] = self.upload_times
        return result

    async def serve(self, reader, writer):
        sequence = 0
        writer.write(b"R")
        await writer.drain()
        while True:
            self.origin_stage = "await command"
            first = await reader.read(1)
            if not first:
                return
            command, size = REQUEST.unpack(first + await reader.readexactly(REQUEST.size - 1))
            if command == b"F" and 1 <= size <= self.bench.max_body:
                # The origin sends its unique reply only after the client's FIN.
                require_equal(await reader.read(1), b"")
                await send(writer, self.body(sequence, b"down", size))
                writer.write_eof()
                return
            if command in (b"X", b"Y") and 1 <= size <= self.bench.max_body:
                await self.duplex(reader, writer, sequence, size, command == b"Y")
                return
            if command not in (*UPLOAD, b"D") or not 1 <= size <= self.bench.max_body:
                raise ValueError(f"invalid {command!r} request size {size}")
            self.origin_stage = command.decode()
            if command in UPLOAD:
                slow = command == b"S"
                upload, data_times = await receive(
                    reader, size, self.bench.args.slow_delay_ms / 1000 if slow else 0,
                    self.slow_reads if slow else None,
                    self.gate if self.pressure_direction == "upload" else None,
                )
                require_equal(upload, hashlib.sha256(self.body(sequence, b"up", size)).digest())
                if command != b"P":
                    writer.write(upload)
                if command == b"U":
                    self.upload_times = data_times
                if slow:
                    self.slow_verified_bytes += size
            if command in DOWNLOAD:
                body = self.body(sequence, b"down", size)
                await send(writer, body)
                if command != b"P":
                    require_equal(await reader.readexactly(DIGEST_BYTES), hashlib.sha256(body).digest())
            if command != b"P":
                writer.write(b"K")
            await writer.drain()
            sequence += 1

    async def duplex(self, reader, writer, sequence, size, send_bulk):
        bulk_direction = b"down" if self.pressure_direction == "download" else b"up"
        body = self.body(sequence, bulk_direction, size)
        if send_bulk:
            heavy = send(writer, body)
        else:
            async def verify_bulk():
                digest, _ = await receive(reader, size, gate=self.gate)
                require_equal(digest, hashlib.sha256(body).digest())

            heavy = verify_bulk()

        async def reverse_frames():
            frame = 0
            while True:
                key = b"reverse" + struct.pack("!I", frame)
                expected = self.body(sequence, key, SURVIVOR_BYTES)
                if send_bulk:
                    require_equal(await reader.readexactly(len(expected)), expected)
                    self.reverse_receipts.append(time.monotonic())
                else:
                    await send(writer, expected)
                    await asyncio.sleep(.2)
                frame += 1

        tasks = [asyncio.create_task(heavy), asyncio.create_task(reverse_frames())]
        try:
            await asyncio.gather(*tasks)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def start_duplex(self, direction, size):
        command = b"X" if direction == "upload" else b"Y"
        self.writer.write(REQUEST.pack(command, size))
        await self.writer.drain()
        await self.duplex(self.reader, self.writer, self.sequence, size, direction == "upload")

    async def ping(self, stop, interval, offset, command=b"P"):
        await wait_for_stop(stop, offset)
        while not stop.is_set():
            result = await self.request(command, ECHO_BYTES)
            self.probes.append((result["request_started_s"], result["confirmed_s"]))
            await wait_for_stop(stop, max(0, result["request_started_s"] + interval - time.monotonic()))

    async def keepalive(self, stop, interval):
        while not stop.is_set():
            remaining = self.last_confirmed + interval - time.monotonic()
            await wait_for_stop(stop, remaining)
            if stop.is_set():
                return
            if self.request_lock.locked():
                await wait_for_stop(stop, interval / 4)
            elif time.monotonic() >= self.last_confirmed + interval:
                result = await self.request(b"P", ECHO_BYTES)
                self.probes.append((result["request_started_s"], result["confirmed_s"]))

    async def slow_write(self, stop):
        while not stop.is_set():
            await self.request(b"S", self.bench.args.slow_size)


async def wait_for_stop(stop, seconds):
    if seconds > 0:
        try:
            await asyncio.wait_for(stop.wait(), seconds)
        except asyncio.TimeoutError:
            pass


def percentile(samples, p):
    if not samples:
        return None
    ordered = sorted(samples)
    index = (len(ordered) - 1) * p
    lo = int(index)
    return ordered[lo] + (ordered[min(lo + 1, len(ordered) - 1)] - ordered[lo]) * (index - lo)


def probe_stats(sessions, began, ended):
    samples = []
    gaps = []
    complete_gaps = []
    by_flow = []
    for session in sessions:
        completed = [(sent, confirmed) for sent, confirmed in session.probes if began <= confirmed <= ended]
        samples.extend((confirmed - sent) * 1000 for sent, confirmed in completed)
        marks = [began, *(confirmed for _, confirmed in completed), ended]
        gap = max((last - first) * 1000 for first, last in zip(marks, marks[1:]))
        gaps.append(gap)
        internal = [(last - first) * 1000 for first, last in zip(marks[1:-1], marks[2:-1])]
        complete_gaps.extend(internal)
        by_flow.append({"flow": session.number, "samples": len(completed), "max_interresponse_ms": gap,
                        "max_complete_interresponse_ms": max(internal, default=None)})
    return {
        "rtt_samples": len(samples),
        "rtt_p50_ms": statistics.median(samples) if samples else None,
        "rtt_p95_ms": percentile(samples, .95),
        "max_interresponse_ms": max(gaps, default=None),
        "max_complete_interresponse_ms": max(complete_gaps, default=None),
        "per_flow": by_flow,
    }


class Bench:
    def __init__(self, args):
        self.args = args
        self.nonce = uuid4()
        self.sessions = [Session(self, number) for number in range(SESSIONS + 1)]
        self.origins = set()
        self.origin_errors = []
        self.rejected_sources = []
        self.max_body = max(SURVIVOR_BYTES, args.slow_size, args.size, args.competitor_size)
        self.stage = "listener"
        self.receive_buffer = None
        self.expected_disconnects = set()

    def output(self, event, **fields):
        row = {"event": event, "trial": self.args.label, "run_id": self.nonce.hex,
               "monotonic_s": time.monotonic(), **fields}
        print(json.dumps(row, separators=(",", ":")), flush=True)

    def accept(self, reader, writer):
        peer = writer.get_extra_info("peername")
        if not peer or peer[0] != str(self.args.station):
            self.rejected_sources.append(peer[0] if peer else None)
            writer.close()
            return
        task = asyncio.create_task(self.serve_origin(reader, writer, peer))
        self.origins.add(task)
        task.add_done_callback(self.origins.discard)

    async def serve_origin(self, reader, writer, peer):
        session = None
        try:
            nonce, flow = IDENTITY.unpack(await reader.readexactly(IDENTITY.size))
            if nonce != self.nonce.bytes or not 0 <= flow < len(self.sessions):
                raise ValueError("invalid connection identity")
            candidate = self.sessions[flow]
            if candidate.origin_peer is not None:
                raise ValueError(f"duplicate flow {flow}")
            session = candidate
            session.origin_peer = peer
            session.origin_writer = writer
            if self.receive_buffer is not None:
                writer.transport.set_write_buffer_limits(high=CHUNK, low=4096)
            elif flow == SLOW_FLOW:
                writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
            await session.serve(reader, writer)
        except asyncio.CancelledError:
            writer.transport.abort()
            raise
        except (ValueError, OSError, EOFError) as error:
            if session is not None:
                if session.number not in self.expected_disconnects or isinstance(error, ValueError):
                    self.origin_errors.append({"flow": session.number, "stage": session.origin_stage,
                                               "error": str(error)})
            else:
                self.origin_errors.append({"source": peer, "stage": "identify", "error": str(error)})
            writer.transport.abort()
        finally:
            if session is not None:
                session.origin_closed_s = time.monotonic()
            writer.close()

    async def exercise(self, port):
        started = time.monotonic()
        initial = self.sessions[:-1]
        self.stage = "establish"
        for session in initial:
            await session.connect(port)
            await asyncio.sleep(self.args.pace_ms / 1000)
        self.output("established", protocol=SOCKS_PROTOCOL, proxy=[str(self.args.proxy), self.args.port],
                    lan_listener=[str(self.args.lan), port],
                    settings={key: value for key, value in vars(self.args).items()
                              if key not in ("proxy", "lan", "station", "label", "port")},
                    connections=[{"flow": item.number, "client_source": item.client_source, "origin_source": item.origin_peer}
                                 for item in initial], seconds=time.monotonic() - started)

        stop = asyncio.Event()
        slow = self.sessions[SLOW_FLOW]
        first, second = self.args.bulk_flows
        interactive = [self.sessions[flow] for flow in INTERACTIVE_FLOWS]
        heartbeat = [self.sessions[flow] for flow in HEARTBEAT_FLOWS]
        busy = {*interactive, *heartbeat, slow}
        quiet = [session for session in initial if session not in busy]

        async def bulk_phases():
            self.stage = "warm-up"
            began = time.monotonic()
            await asyncio.sleep(self.args.warmup_ms / 1000)
            ended = time.monotonic()
            self.output("warmup", interactive=probe_stats(interactive, began, ended),
                        heartbeat=probe_stats(heartbeat, began, ended))
            for flow, direction in ((first, "download"), (second, "download"), (first, "upload"), (second, "upload")):
                self.stage = f"flow {flow} {direction}"
                command = b"D" if direction == "download" else b"U"
                measurement = await self.sessions[flow].request(command, self.args.size)
                began, ended = measurement["request_started_s"], measurement["confirmed_s"]
                first_byte = measurement[f"{direction}_first_byte_s"]
                last_byte = measurement[f"{direction}_last_byte_s"]
                transfer = last_byte - first_byte
                self.output(
                    "bulk", direction=direction, payload_bytes=self.args.size, **measurement,
                    transfer_seconds=transfer,
                    transfer_mbps=self.args.size * 8 / transfer / 1e6 if transfer else None,
                    request_mbps=self.args.size * 8 / measurement["request_seconds"] / 1e6,
                    interactive=probe_stats(interactive, began, ended), heartbeat=probe_stats(heartbeat, began, ended),
                    slow_origin_bytes=sum(size for when, size in slow.slow_reads if began <= when <= ended),
                )
                await asyncio.sleep(self.args.gap_ms / 1000)
            self.stage = "finish background tasks"
            stop.set()
            return time.monotonic()

        activity_started = time.monotonic()
        activity = [asyncio.create_task(bulk_phases()), asyncio.create_task(slow.slow_write(stop))]
        for group, interval in ((interactive, self.args.interactive_ms), (heartbeat, self.args.heartbeat_ms)):
            for offset, session in enumerate(group):
                activity.append(asyncio.create_task(session.ping(stop, interval / 1000,
                                                               interval * offset / (len(group) * 1000))))
        interval = self.args.quiet_keepalive_ms / 1000
        for offset, session in enumerate(quiet):
            stagger = interval * offset / (len(quiet) * 8)
            activity.append(asyncio.create_task(session.keepalive(stop, interval + stagger)))
        try:
            activity_ended, *_ = await asyncio.gather(*activity)
        finally:
            for task in activity:
                task.cancel()
            await asyncio.gather(*activity, return_exceptions=True)

        self.output("activity", seconds=activity_ended - activity_started,
                    interactive=probe_stats(interactive, activity_started, activity_ended),
                    heartbeat=probe_stats(heartbeat, activity_started, activity_ended),
                    quiet_keepalives_verified=sum(len(session.probes) for session in quiet),
                    slow_origin_bytes=sum(size for when, size in slow.slow_reads if when <= activity_ended))
        self.stage = "survivors"
        survivors = await asyncio.gather(*(item.request(b"E", SURVIVOR_BYTES) for item in initial))
        self.output("survivors", seconds=time.monotonic() - started, verified=len(survivors),
                    bytes_each_direction=SURVIVOR_BYTES, results=survivors, slow_verified_upload_bytes=slow.slow_verified_bytes)
        for session in initial:
            session.writer.close()
        self.stage = "fresh CONNECT"
        fresh = self.sessions[-1]
        await asyncio.sleep(self.args.fresh_wait_ms / 1000)
        probe_started = time.monotonic()
        await fresh.connect(port)
        result = await fresh.request(b"E", SURVIVOR_BYTES)
        self.output("fresh", protocol=SOCKS_PROTOCOL, origin_source=fresh.origin_peer, client_source=fresh.client_source,
                    seconds=time.monotonic() - probe_started, **result)
        if self.origin_errors:
            raise ValueError("unexpected origin errors")
        self.output("complete", seconds=time.monotonic() - started, rejected_sources=self.rejected_sources)

    async def run(self):
        if self.receive_buffer is None:
            listener = await asyncio.start_server(self.accept, str(self.args.lan), 0, limit=4096)
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.receive_buffer)
                sock.bind((str(self.args.lan), 0))
                listener = await asyncio.start_server(self.accept, sock=sock, limit=4096)
            except BaseException:
                sock.close()
                raise
        port = listener.sockets[0].getsockname()[1]
        async with listener:
            try:
                await asyncio.wait_for(self.exercise(port), self.args.deadline)
            except Exception as error:
                self.output("failed", stage=self.stage, error=repr(error), origin_errors=self.origin_errors,
                            rejected_sources=self.rejected_sources,
                            connected=[item.number for item in self.sessions if item.origin_peer is not None],
                            active=[{"flow": item.number, "client": item.client_stage, "origin": item.origin_stage}
                                    for item in self.sessions if item.client_stage != "established" and item.writer])
                raise
            finally:
                for session in self.sessions:
                    if session.writer is not None:
                        session.writer.transport.abort()
                origins = list(self.origins)
                for task in origins:
                    task.cancel()
                await asyncio.gather(*origins, return_exceptions=True)


def trace_record(line):
    match = re.search(r"TAILTEC SOCKS TX (EVENT|BANK) ([^\r\n]+)", line)
    if match is None:
        match = re.search(r"TAILTEC BENCH (IMPAIRMENT) ([^\r\n]+)", line)
    if match is None:
        return None
    fields = {}
    for key, value in re.findall(r"(\w+)=([\w-]+)", match[2]):
        fields[key] = int(value) if key != "run_id" and value.isdigit() else value
    required = {
        "EVENT": {"event", "id", "port", "dir", "block", "base", "capacity", "forwarded", "queued", "ms"},
        "BANK": {"total", "free", "used", "takes", "returns", "ms"},
        "IMPAIRMENT": {"cause", "state", "run_id"},
    }[match[1]]
    if required - fields.keys():
        return None
    return {"kind": match[1], **fields}


class Trace:
    def __init__(self, path, output):
        self.file = path.open("rb")
        self.file.seek(0, 2)
        self.output = output
        self.rows = []

    def poll(self):
        while True:
            offset = self.file.tell()
            line = self.file.readline()
            if not line.endswith(b"\n"):
                self.file.seek(offset)
                return
            row = trace_record(line.decode(errors="replace"))
            if row:
                row.update(observed_s=time.monotonic(), index=len(self.rows))
                self.rows.append(row)
                self.output("uart", record=row)

    async def wait(self, name, predicate, timeout):
        deadline = time.monotonic() + timeout
        while True:
            self.poll()
            for record in self.rows:
                if predicate(record):
                    return record
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"UART evidence missing: {name}")
            await asyncio.sleep(min(0.05, remaining))


class AdaptiveBench(Bench):
    def __init__(self, args):
        super().__init__(args)
        count = args.connections if args.scenario == "idle" else args.pool_blocks + 2
        self.sessions = [Session(self, number) for number in range(max(4, count + 1))]
        self.receive_buffer = args.receive_buffer if args.uart_log else None
        self.trace = None

    async def run(self):
        if self.args.uart_log:
            self.trace = Trace(self.args.uart_log, self.output)
        try:
            await super().run()
        finally:
            if self.trace:
                self.trace.file.close()

    async def bounded(self, operation, label, timeout=None):
        try:
            return await asyncio.wait_for(operation, timeout or self.args.phase_timeout)
        except asyncio.TimeoutError as error:
            raise TimeoutError(f"{label} exceeded its deadline") from error

    async def admit(self, session, port):
        started = time.monotonic()
        await self.bounded(session.connect(port), f"flow {session.number} CONNECT")
        self.output("connect", flow=session.number, client_source=session.client_source,
                    origin_source=session.origin_peer, started_s=started, confirmed_s=session.last_confirmed)
        if self.trace:
            row = await self.trace.wait(
                f"flow {session.number} connect port {session.client_source[1]}",
                lambda row: row.get("event") == "connect" and row["port"] == session.client_source[1]
                and row["observed_s"] >= started,
                self.args.trace_timeout,
            )
            session.relay_id = row["id"]

    def matches(self, row, session, event, direction):
        return (row.get("event") == event and row.get("id") == session.relay_id
                and row["port"] == session.client_source[1] and row["dir"] in (direction, "both"))

    async def event(self, session, name, direction, after=-1, test=lambda row: True, timeout=None):
        return await self.trace.wait(
            f"flow {session.number} port {session.client_source[1]} id {session.relay_id} {direction} {name}",
            lambda row: row["index"] > after and self.matches(row, session, name, direction) and test(row),
            timeout or self.args.trace_timeout,
        )

    async def bank(self, label):
        self.trace.poll()
        boundary = len(self.trace.rows)
        return await self.trace.wait(
            f"{label} balanced bank snapshot",
            lambda row: row["kind"] == "BANK" and row["index"] >= boundary
            and row["total"] == self.args.pool_blocks and not row["used"]
            and row["free"] == row["total"] and row["takes"] == row["returns"],
            self.args.trace_timeout,
        )

    async def probe(self, session, phase):
        result = await self.bounded(session.request(b"E", SURVIVOR_BYTES), f"{phase} flow {session.number}")
        self.output(phase, **result)
        return result

    async def finish(self, session):
        async def half_close():
            size = SURVIVOR_BYTES
            began = time.monotonic()
            session.writer.write(REQUEST.pack(b"F", size))
            await session.writer.drain()
            session.writer.write_eof()
            fin = time.monotonic()
            reply = await session.reader.readexactly(size)
            require_equal(reply, session.body(session.sequence, b"down", size))
            require_equal(await session.reader.read(1), b"")
            session.closed_s = time.monotonic()
            session.writer.close()
            self.output("fin", flow=session.number, started_s=began, fin_s=fin,
                        eof_s=session.closed_s, download_verified_bytes=size,
                        download_sha256=hashlib.sha256(reply).hexdigest())

        await self.bounded(half_close(), f"flow {session.number} FIN and reply")

    async def phase(self, session, direction, size, phase="bulk"):
        result = await session.request(TRANSFER_COMMAND[direction], size)
        self.output(phase, direction=direction, **result)
        return result

    async def grant(self, session, direction, after=-1):
        return await self.event(
            session, "grant", direction, after,
            lambda row: isinstance(row["block"], int) and row["capacity"] > row["base"],
        )

    async def release(self, session, direction, grant):
        release = await self.event(
            session, "release", direction, grant["index"],
            lambda row: row["block"] == grant["block"],
        )
        if release["base"] != release["capacity"]:
            raise ValueError(f"release did not restore base capacity: {release}")
        return release

    async def idle(self, port):
        sessions = self.sessions[:self.args.connections]
        self.stage = "idle admission"
        for session in sessions:
            await self.admit(session, port)
            await asyncio.sleep(self.args.pace_ms / 1000)
        self.stage = "idle hold"
        began = time.monotonic()
        self.output("idle_started", connections=len(sessions), started_s=began)
        await asyncio.sleep(self.args.idle_seconds)
        self.stage = "idle verification"
        self.output("idle_ended", started_s=began, seconds=time.monotonic() - began)
        await asyncio.gather(*(self.probe(session, "idle_verified") for session in sessions))
        await asyncio.gather(*(self.finish(session) for session in sessions))
        await self.admit(self.sessions[len(sessions)], port)
        await self.probe(self.sessions[len(sessions)], "recovery")
        await self.finish(self.sessions[len(sessions)])

    async def live(self, session, port, direction, splice, retain=False, size=None):
        self.stage = f"live {direction} admission"
        await self.admit(session, port)
        probe = await self.probe(session, "initial_probe")
        await asyncio.sleep(self.args.idle_seconds)
        bank = await self.bank("before bulk")
        before = await self.event(session, "connect", direction,
                                  test=lambda row: row["capacity"] == row["base"])
        self.trace.poll()
        if any(self.matches(row, session, event, direction) and row["index"] > before["index"]
               for row in self.trace.rows for event in ("grant", "splice")):
            raise ValueError(f"flow {session.number}: borrowed TX or entered splice before bulk")
        self.output("base", flow=session.number, record=before, bank=bank, **{
            key: probe[key] for key in ("upload_verified_bytes", "download_verified_bytes")})

        self.stage = f"live {direction} grant and verified bulk"
        bulk = asyncio.create_task(self.bounded(self.phase(session, direction, size or self.args.size),
                                                 f"live {direction} bulk"))
        try:
            grant = await self.grant(session, direction, before["index"])
            peak = await self.event(
                session, "peak", direction, grant["index"],
                lambda row: row["block"] == grant["block"] and row["queued"] > row["base"],
            )
            result = await bulk
        finally:
            bulk.cancel()
            await asyncio.gather(bulk, return_exceptions=True)
        self.output("grant_verified", flow=session.number, grant=grant, peak=peak,
                    verified_bytes=result[f"{direction}_verified_bytes"], confirmed_s=result["confirmed_s"])
        self.stage = f"live {direction} return"
        release = await self.release(session, direction, grant)
        if not grant["index"] < peak["index"] < release["index"]:
            raise ValueError(f"queue proof was outside the first lease: {grant}, {peak}, {release}")
        bank = await self.bank("after release before FIN")
        self.output("release_verified", flow=session.number, record=release, bank=bank,
                    verified_bytes=result[f"{direction}_verified_bytes"], confirmed_s=result["confirmed_s"])
        if splice:
            attach = await self.event(session, "splice", direction, release["index"])
            self.output("splice_verified", flow=session.number, record=attach)
        await self.probe(session, "same_socket_probe")
        if not retain:
            await self.finish(session)
        if not splice and self.args.splice == "occupied":
            self.trace.poll()
            if any(self.matches(row, session, "splice", direction) for row in self.trace.rows):
                raise ValueError(f"flow {session.number}: splice attached while occupied")

    def pause_on_grant(self, session, direction, grant):
        session.gate.clear()
        paused = time.monotonic()
        self.output("receiver_paused", flow=session.number, direction=direction, paused_s=paused, grant=grant)
        return paused

    async def pause_receiver(self, session, direction):
        grant = await self.grant(session, direction)
        paused = self.pause_on_grant(session, direction, grant)
        draining = await self.trace.wait(
            f"flow {session.number} {direction} draining block {grant['block']} after receiver pause",
            lambda row: row["index"] > grant["index"] and row.get("block") == grant["block"]
            and ((self.matches(row, session, "draining", direction) and row["queued"] > row["base"]
                  and row["observed_s"] >= paused)
                 or any(self.matches(row, session, event, direction) for event in ("release", "timeout"))),
            self.args.trace_timeout,
        )
        if draining["event"] != "draining":
            raise ValueError(f"lease ended before there was proof of backpressure: {draining}")
        self.output("receiver_backpressured", flow=session.number, paused_s=paused, record=draining)
        return grant, draining

    def resume_receiver(self, session):
        session.gate.set()
        self.output("receiver_resumed", flow=session.number, direction=session.pressure_direction)

    async def recovery(self, port, session):
        self.stage = "fresh recovery"
        started = time.monotonic()
        deadline = started + self.args.fault_timeout
        # A failed attempt can own its SOCKS identity, so every retry uses a fresh one.
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("no verified fresh CONNECT after fault")
            try:
                await self.bounded(self.admit(session, port), "fresh recovery admission", min(remaining, 3))
                await self.bounded(self.probe(session, "recovery"), "fresh recovery probe", remaining)
                break
            except (OSError, EOFError) as error:
                self.output("recovery_attempt_failed", flow=session.number, error=repr(error))
                if session.writer:
                    session.writer.transport.abort()
                self.expected_disconnects.add(session.number)
                session = Session(self, len(self.sessions))
                self.sessions.append(session)
                await asyncio.sleep(min(remaining, 0.25))
        await self.finish(session)

    async def fault(self, port):
        session, fresh = self.sessions[:2]
        direction = self.args.direction
        self.stage = "fault admission"
        await self.admit(session, port)
        await self.probe(session, "initial_probe")
        session.pressure_direction = direction
        operation = (session.start_duplex(direction, self.args.size) if self.args.reverse_progress
                     else self.phase(session, direction, self.args.size))
        task = asyncio.create_task(operation)
        try:
            self.stage = "fault backpressure"
            grant, draining = await self.pause_receiver(session, direction)
            self.expected_disconnects.add(session.number)
            self.stage = f"fault {self.args.scenario}"
            if self.args.scenario == "stalled":
                timeout = await self.trace.wait(
                    f"flow {session.number} {direction} end of draining block {grant['block']}",
                    lambda row: row["index"] > draining["index"] and row.get("block") == grant["block"]
                    and any(self.matches(row, session, event, direction) for event in ("timeout", "release")),
                    self.args.fault_timeout,
                )
                if timeout["event"] != "timeout":
                    raise ValueError(f"stalled lease returned before its timeout: {timeout}")
                if self.args.reverse_progress:
                    receipts = [mark for mark in session.reverse_receipts
                                if draining["observed_s"] < mark <= timeout["observed_s"]]
                    marks = [draining["observed_s"], *receipts, timeout["observed_s"]]
                    gap = max(last - first for first, last in zip(marks, marks[1:]))
                    if len(receipts) < 2 or gap > self.args.reverse_gap:
                        raise ValueError(f"opposite direction had {len(receipts)} receipts with a gap of "
                                         f"{gap:.3f}s during draining")
                    self.output("reverse_progress", flow=session.number, blocked_direction=direction,
                                first_confirmed_s=receipts[0], last_confirmed_s=receipts[-1],
                                max_gap_s=gap, verified_bytes=len(receipts) * SURVIVOR_BYTES)
            elif self.args.scenario == "rst":
                origin = session.origin_writer
                origin.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                                            struct.pack("ii", 1, 0))
                origin.transport.abort()
                self.output("origin_reset", flow=session.number)
            else:
                self.trace.poll()
                boundary = len(self.trace.rows)
                self.output("impairment_ready", flow=session.number, direction=direction,
                            cause=self.args.impairment_kind, fault_timeout=self.args.fault_timeout)
                down = await self.impairment("down", boundary)
            self.resume_receiver(session)
            try:
                result = await self.bounded(task, "fault must interrupt original CONNECT", self.args.fault_timeout)
            except TimeoutError:
                raise
            except (OSError, EOFError) as error:
                self.output("fault_observed", flow=session.number, error=repr(error))
            else:
                raise ValueError(f"affected flow completed normally: {result}")
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            session.writer.transport.abort()
        if self.args.scenario == "tunnel":
            await self.impairment("up", down["index"] + 1)
        await self.recovery(port, fresh)

    async def impairment(self, state, boundary):
        return await self.trace.wait(
            f"external {self.args.impairment_kind} {state} attestation for this run",
            lambda row: row["kind"] == "IMPAIRMENT" and row["index"] >= boundary
            and row["run_id"] == self.nonce.hex and row["cause"] == self.args.impairment_kind
            and row["state"] == state,
            self.args.fault_timeout,
        )

    async def competitor(self, session, direction, stop, results):
        while not stop.is_set():
            result = await self.bounded(self.phase(session, direction, self.args.competitor_size,
                                                   phase="competitor_receipt"), "competitor receipt")
            results.append(result)

    async def acquire_holders(self, holders, direction):
        by_id = {holder.relay_id: holder for holder in holders}
        grants = {}
        paused = {}
        draining = set()
        limit = time.monotonic() + self.args.trace_timeout
        cursor = len(self.trace.rows)
        while time.monotonic() < limit:
            self.trace.poll()
            for record in self.trace.rows[cursor:]:
                holder = by_id.get(record.get("id"))
                if holder is None or record["port"] != holder.client_source[1] or record["dir"] != direction:
                    continue
                event = record["event"]
                if event == "grant" and record["capacity"] > record["base"] and isinstance(record["block"], int):
                    grants[holder] = record
                    paused[holder] = self.pause_on_grant(holder, direction, record)
                elif holder in grants and record["block"] == grants[holder]["block"]:
                    if (event == "draining" and record["queued"] > record["base"]
                            and record["observed_s"] >= paused[holder]):
                        draining.add(holder)
                        self.output("receiver_backpressured", flow=holder.number,
                                    paused_s=paused[holder], record=record)
                    if event in ("release", "timeout"):
                        del grants[holder]
                        draining.discard(holder)
                        self.resume_receiver(holder)
                elif event == "splice":
                    raise ValueError(f"holder {holder.number} entered splice before the bank saturated")
            cursor = len(self.trace.rows)
            if len(draining) == len(holders):
                result = [grants[holder] for holder in holders]
                if len({grant["block"] for grant in result}) != len(holders):
                    raise ValueError(f"holders did not occupy distinct blocks: {result}")
                return result
            await asyncio.sleep(.025)
        proved = sorted(holder.number for holder in draining)
        raise TimeoutError(f"no simultaneous bank-wide backpressure; proved current leases on flows {proved}")

    async def contention(self, port):
        direction = self.args.direction
        holders = self.sessions[:self.args.pool_blocks]
        challenger, interactive = self.sessions[self.args.pool_blocks:self.args.pool_blocks + 2]
        self.stage = "contention holder admission"
        for session in [*holders, interactive]:
            await self.admit(session, port)
            await self.probe(session, "initial_probe")
        for holder in holders:
            holder.pressure_direction = direction
        stop = asyncio.Event()
        receipts = []
        began = time.monotonic()
        tasks = [asyncio.create_task(self.bounded(self.phase(holder, direction, self.args.size, phase="holder_receipt"),
                                                  f"holder {holder.number} verified body"))
                 for holder in holders]
        tasks.append(asyncio.create_task(interactive.ping(stop, 0.25, 0, command=b"E")))
        try:
            self.stage = "contention bank saturation"
            grants = await self.acquire_holders(holders, direction)
            saturated = max(grant["observed_s"] for grant in grants)
            self.output("pool_saturated", grants=grants, saturated_s=saturated)

            self.stage = "contention base progress"
            await self.admit(challenger, port)
            await self.probe(challenger, "competitor_initial_probe")
            competition = asyncio.create_task(self.competitor(challenger, direction, stop, receipts))
            tasks.append(competition)
            waiting = await self.event(challenger, "wait", direction,
                                       test=lambda row: row["capacity"] == row["base"])
            async def receipt_after(mark):
                while True:
                    for receipt in receipts:
                        if receipt["confirmed_s"] > mark:
                            return receipt
                    if competition.done():
                        await competition
                    await asyncio.sleep(0.01)

            receipt = await self.bounded(receipt_after(waiting["observed_s"]),
                                         "verified competitor bytes while waiting for a block")
            self.trace.poll()
            if any(row.get("event") == "release" and row["index"] > grant["index"]
                   and row["id"] == grant["id"] and row["block"] == grant["block"]
                   for row in self.trace.rows for grant in grants):
                raise ValueError("holder released its block before the competitor's base receipt")
            self.output("competitor_base_verified", wait=waiting, **receipt)

            self.stage = "contention reuse"
            self.resume_receiver(holders[0])
            returned = await self.release(holders[0], direction, grants[0])
            reused = await self.grant(challenger, direction, returned["index"])
            if reused["block"] != returned["block"]:
                raise ValueError(f"expected reuse of block {returned['block']}, got {reused['block']}")
            self.output("block_reused", returned=returned, granted=reused, waited_s=reused["observed_s"]
                        - waiting["observed_s"], node_waited_ms=reused["ms"] - waiting["ms"])
            for holder in holders[1:]:
                self.resume_receiver(holder)
            await self.bounded(receipt_after(reused["observed_s"]), "verified competitor body after block reuse")
            stop.set()
            await self.bounded(asyncio.gather(*tasks), "contention bodies and probes", self.args.phase_timeout)
            await self.release(challenger, direction, reused)
            ended = time.monotonic()
            self.output("contention_summary", interactive=probe_stats([interactive], began, ended),
                        competitor=probe_stats_from_receipts(receipts, waiting["observed_s"], ended))
            for session in [*holders, challenger, interactive]:
                await self.probe(session, "same_socket_probe")
                await self.finish(session)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def exercise(self, port):
        started = time.monotonic()
        self.output("started", scenario=self.args.scenario, protocol=SOCKS_PROTOCOL, port=port,
                    direction=self.args.direction, settings={key: str(value) for key, value in vars(self.args).items()})
        if self.trace:
            self.stage = "initial bank"
            initial_bank = await self.bank("initial")
        if self.args.scenario == "idle":
            await self.idle(port)
        elif self.args.scenario == "live":
            owner = None
            if self.args.splice == "occupied":
                owner = self.sessions[-1]
                await self.live(owner, port, "download", True, retain=True)
                self.output("splice_occupied", flow=owner.number)
            directions = TRANSFER_COMMAND if self.args.direction == "both" else (self.args.direction,)
            for session, direction in zip(self.sessions, directions):
                await self.live(session, port, direction, self.args.splice == "require")
                if direction == "upload" and self.args.direction == "both":
                    await self.bank("between directions")
            if owner:
                await self.probe(owner, "splice_owner_probe")
                await self.finish(owner)
        elif self.args.scenario == "contention":
            owner = None
            if self.args.splice == "occupied":
                owner = self.sessions[-1]
                await self.live(owner, port, "download", True, retain=True, size=1024 * 1024)
                self.output("splice_occupied", flow=owner.number)
            await self.contention(port)
            if owner:
                await self.probe(owner, "splice_owner_probe")
                await self.finish(owner)
        else:
            await self.fault(port)
        if self.trace:
            self.stage = "final bank"
            final_bank = await self.bank("final")
            if final_bank["ms"] < initial_bank["ms"] or final_bank["takes"] < initial_bank["takes"]:
                raise ValueError(f"bank counters or uptime went backwards between {initial_bank} and {final_bank}")
            grants = sum(row.get("event") == "grant"
                         for row in self.trace.rows[initial_bank["index"] + 1:final_bank["index"]])
            if final_bank["takes"] - initial_bank["takes"] < grants:
                raise ValueError(f"bank did not account for all {grants} observed grants")
            self.output("bank_balanced", initial=initial_bank, final=final_bank,
                        observed_grants=grants,
                        grants=final_bank["takes"] - initial_bank["takes"],
                        returns=final_bank["returns"] - initial_bank["returns"])
        if self.origin_errors:
            raise ValueError("unexpected origin errors")
        self.output("complete", seconds=time.monotonic() - started)


def probe_stats_from_receipts(receipts, began, ended):
    marks = [began, *(r["confirmed_s"] for r in receipts if began <= r["confirmed_s"] <= ended), ended]
    return {"receipts": len(marks) - 2,
            "max_interresponse_ms": 1000 * max(last - first for first, last in zip(marks, marks[1:]))}


def flows(value):
    return tuple(int(item) for item in value.split(",")) if value else ()


def options(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, epilog="Requires Python 3.9 or later.")
    parser.add_argument("--proxy", type=IPv4Address, required=True, help="node tailnet IPv4")
    parser.add_argument("--port", type=int, default=1080)
    parser.add_argument("--lan", type=IPv4Address, required=True, help="benchmark host LAN IPv4")
    parser.add_argument("--station", type=IPv4Address, required=True, help="expected node LAN IPv4")
    parser.add_argument("--label", default="unlabeled")
    parser.add_argument("--scenario", choices=("mixed", "idle", "live", "contention", "stalled", "rst", "tunnel"),
                        default="mixed", help="mixed keeps the original fixed 24-flow benchmark")
    parser.add_argument("--size", type=int,
                        help="bytes in each bulk phase (mixed 256 KiB, live 1 MiB, pressure 4 MiB)")
    parser.add_argument("--direction", choices=("upload", "download", "both"),
                        help="live defaults to both, pressure defaults to download")
    parser.add_argument("--splice", choices=("observe", "require", "occupied"), default="observe",
                        help="occupied keeps a verified splice owner open in live or contention")
    parser.add_argument("--uart-log", type=Path,
                        help="follow an existing, externally captured USB log from its current end")
    parser.add_argument("--trace-timeout", type=float, default=8, help="deadline for each UART observation, seconds")
    parser.add_argument("--phase-timeout", type=float, default=40, help="deadline for each exchange, seconds")
    parser.add_argument("--fault-timeout", type=float, default=35, help="deadline for fault and recovery, seconds")
    parser.add_argument("--pool-blocks", type=int, default=8, help="expected number of adaptive TX blocks")
    parser.add_argument("--receive-buffer", type=int, default=8192,
                        help="TCP receive buffer configured before handshake for UART scenarios")
    parser.add_argument("--competitor-size", type=int, default=128 * 1024,
                        help="bytes per competitor body during contention")
    parser.add_argument("--reverse-progress", action="store_true",
                        help="verify ongoing opposite-direction frames while a stalled TX is draining")
    parser.add_argument("--reverse-gap", type=float, default=3, help="maximum reverse progress gap in seconds")
    parser.add_argument("--impairment-kind", choices=("tunnel", "wifi"), default="tunnel",
                        help="external fault cause to attest in the log for the tunnel scenario")
    parser.add_argument("--connections", type=int, default=32, help="number of simultaneous CONNECTs in idle mode")
    parser.add_argument("--idle-seconds", type=float, help="idle 60 seconds, live 10 seconds")
    parser.add_argument("--slow-size", type=int, default=128 * 1024)
    parser.add_argument("--bulk-flows", type=flows, default=(22, 23),
                        help="comma-separated zero-based bulk flow IDs, e.g. 23,22")
    parser.add_argument("--pace-ms", type=int, default=125)
    parser.add_argument("--warmup-ms", type=int, default=2200)
    parser.add_argument("--gap-ms", type=int, default=750)
    parser.add_argument("--fresh-wait-ms", type=int, default=750)
    parser.add_argument("--interactive-ms", type=int, default=1200)
    parser.add_argument("--heartbeat-ms", type=int, default=300)
    parser.add_argument("--quiet-keepalive-ms", type=int, default=35000)
    parser.add_argument("--slow-delay-ms", type=int, default=75)
    parser.add_argument("--deadline", type=float, default=220, help="deadline in seconds for a complete run")
    args = parser.parse_args(argv)
    if args.size is None:
        args.size = {"mixed": 256 * 1024, "idle": SURVIVOR_BYTES, "live": 1024 * 1024}.get(args.scenario, MAX_BODY)
    if args.direction is None:
        args.direction = "both" if args.scenario == "live" else "download"
    if args.idle_seconds is None:
        args.idle_seconds = 60 if args.scenario == "idle" else 10
    if args.scenario not in ("mixed", "idle") and not args.uart_log:
        parser.error(f"{args.scenario} requires --uart-log")
    if args.uart_log and args.scenario == "mixed":
        parser.error("--uart-log requires an adaptive or idle scenario")
    if args.direction == "both" and args.scenario not in ("idle", "live", "mixed"):
        parser.error("pressure scenarios take one --direction per run")
    if args.splice != "observe" and not (
        args.scenario == "live" or (args.splice == "occupied" and args.scenario == "contention")
    ):
        parser.error("--splice requires live, or occupied in contention")
    if args.reverse_progress and args.scenario != "stalled":
        parser.error("--reverse-progress requires the stalled scenario")
    if args.scenario == "live" and args.size < 1024 * 1024:
        parser.error("live requires at least 1 MiB per bulk phase")
    if not (1 <= args.connections <= 256 and 1 <= args.pool_blocks <= 32
            and 1024 <= args.receive_buffer <= 65536 and 1 <= args.competitor_size <= MAX_BODY):
        parser.error("expected a bounded connection count, block count and receive/body buffer")
    if not 0 <= args.idle_seconds < float("inf") or any(
        not 0 < timeout < float("inf")
        for timeout in (args.phase_timeout, args.trace_timeout, args.fault_timeout, args.reverse_gap)
    ):
        parser.error("expected a nonnegative idle duration and positive phase, trace and fault deadlines")
    if not (1 <= args.port <= 65535 and 1 <= args.size <= MAX_BODY and 1 <= args.slow_size <= MAX_BODY):
        parser.error(f"expected a valid port and 1–{MAX_BODY} bytes per payload")
    reserved = {SLOW_FLOW, *INTERACTIVE_FLOWS, *HEARTBEAT_FLOWS}
    if len(set(args.bulk_flows)) != 2 or len(args.bulk_flows) != 2 or any(
        flow in reserved or flow not in range(SESSIONS) for flow in args.bulk_flows
    ):
        parser.error("expected two distinct zero-based bulk flow IDs outside the background roles")
    waits = (args.pace_ms, args.warmup_ms, args.gap_ms, args.fresh_wait_ms)
    intervals = (args.interactive_ms, args.heartbeat_ms, args.quiet_keepalive_ms, args.slow_delay_ms)
    if min(waits) < 0 or min(intervals) <= 0 or not 0 < args.deadline < float("inf"):
        parser.error("expected nonnegative setup and phase waits, and positive intervals and deadline")
    return args


async def run_bench(args):
    bench = Bench(args) if args.scenario == "mixed" else AdaptiveBench(args)
    await bench.run()


if __name__ == "__main__":
    asyncio.run(run_bench(options()))
