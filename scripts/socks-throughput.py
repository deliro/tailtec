#!/usr/bin/env python3
"""Measure verified directional application goodput through the autonomous SOCKS5 proxy."""

import argparse
import asyncio
from collections import Counter
from datetime import datetime, timezone
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
from ipaddress import IPv4Address
import json
from pathlib import Path
from statistics import median
import struct
import time
from uuid import uuid4


HOLD_SPEC = spec_from_file_location("socks_hold", Path(__file__).with_name("socks-hold.py"))
HOLD = module_from_spec(HOLD_SPEC)
HOLD_SPEC.loader.exec_module(HOLD)

DIRECTIONS = ("upload", "download")
HEADER = struct.Struct("!16sH")
CHUNK = 65536
MAX_FLOWS = 24


def stamps():
    return {"utc": datetime.now(timezone.utc).isoformat(), "monotonic_s": time.monotonic()}


def emit(event, **fields):
    print(json.dumps({"event": event, **stamps(), **fields}, separators=(",", ":")), flush=True)


def new_flow(nonce, index, size):
    seed = b"tailtec-directional-goodput-v1/" + HEADER.pack(nonce, index)
    data = hashlib.shake_256(seed).digest(size)
    return data, hashlib.sha256(data).digest()


async def receive_body(reader, size, result, prefix):
    digest = hashlib.sha256()
    while result[prefix + "_received_bytes"] < size:
        left = size - result[prefix + "_received_bytes"]
        chunk = await reader.read(min(CHUNK, left))
        if not chunk:
            raise EOFError(f"premature {prefix} EOF")
        if result[prefix + "_received_bytes"] == 0:
            result[prefix + "_first_byte_monotonic_s"] = time.monotonic()
        result[prefix + "_received_bytes"] += len(chunk)
        digest.update(chunk)
    result[prefix + "_last_byte_monotonic_s"] = time.monotonic()
    return digest.digest()


async def send_with_eof(writer, data):
    for offset in range(0, len(data), CHUNK):
        writer.write(data[offset:offset + CHUNK])
        await writer.drain()
    writer.write_eof()


async def expect_eof(reader, item):
    if await reader.read(1):
        raise ValueError(f"unexpected bytes after {item}")


def check_hash(actual, expected):
    if actual != expected:
        raise ValueError(f"SHA-256 mismatch ({actual.hex()})")


def note_error(result, key, stage, error):
    result[key] = {
        "type": type(error).__name__, "stage": stage, "detail": str(error)[:160],
        **stamps(),
    }


class Wave:
    def __init__(self, options, direction, count, size, trial):
        self.options = options
        self.direction = direction
        self.count = count
        self.size = size
        self.trial = trial
        self.nonce = uuid4()
        bodies = [new_flow(self.nonce.bytes, index, size) for index in range(count)]
        self.payloads, self.digests = zip(*bodies)
        self.results = [
            {
                "flow": index, "sha256_expected": digest.hex(),
                "client_received_bytes": 0, "origin_received_bytes": 0,
                "ok": False,
            }
            for index, digest in enumerate(self.digests)
        ]
        self.origin_done = [asyncio.Event() for _ in self.results]
        self.ready = 0
        self.release = asyncio.Event()
        self.released_at = None
        self.expired = False
        self.closing = False
        self.clients = []
        self.origins = set()
        self.writers = []
        self.rejected_sources = Counter()
        self.unassociated_origin_errors = []
        self.excess_origin_connections = 0
        self.origin_port = None

    def accept(self, reader, writer):
        if self.closing:
            writer.close()
            return
        peer = writer.get_extra_info("peername")
        if not peer or peer[0] != str(self.options.station):
            source = peer[0] if peer else None
            if source not in self.rejected_sources and len(self.rejected_sources) >= MAX_FLOWS:
                source = "other"
            self.rejected_sources[source] += 1
            writer.close()
            return
        # Allow diagnostic connections without keeping an unbounded number of
        # unidentified sockets or failed tasks alive during a wave.
        if self.expired or len(self.origins) >= 2 * self.count:
            self.excess_origin_connections += 1
            writer.close()
            return
        task = asyncio.create_task(self.serve(reader, writer, peer))
        self.origins.add(task)
        self.writers.append(writer)

    def expire(self):
        self.expired = True
        for task in (*self.clients, *self.origins):
            if not task.done():
                task.cancel()

    async def serve(self, reader, writer, peer):
        stage = "identify_flow"
        result = None
        error = None
        try:
            nonce, index = HEADER.unpack(await reader.readexactly(HEADER.size))
            if nonce != self.nonce.bytes or index >= self.count:
                raise ValueError("unknown wave or flow")
            candidate = self.results[index]
            if "origin_peer" in candidate:
                raise ValueError("duplicate flow identifier")
            result = candidate
            result["origin_peer"] = peer[0]
            result["origin_source_port"] = peer[1]
            stage = "origin_ready"
            writer.write(b"R")
            await writer.drain()
            if self.options.mode == "held":
                stage = "release"
                await self.release.wait()
            result["origin_data_stage_monotonic_s"] = time.monotonic()
            if self.direction == "upload":
                stage = "receive_body"
                digest = await receive_body(reader, self.size, result, "origin")
                result["origin_sha256"] = digest.hex()
                check_hash(digest, self.digests[index])
                stage = "receive_body_end"
                await expect_eof(reader, "body")
                stage = "send_receipt"
                await send_with_eof(writer, digest)
            else:
                stage = "send_body"
                await send_with_eof(writer, self.payloads[index])
                stage = "receive_receipt"
                digest = await reader.readexactly(32)
                result["origin_receipt_sha256"] = digest.hex()
                check_hash(digest, self.digests[index])
                stage = "receive_receipt_end"
                await expect_eof(reader, "receipt")
            result["origin_verified_monotonic_s"] = time.monotonic()
        except asyncio.CancelledError:
            if not self.expired:
                raise
            error = asyncio.TimeoutError()
        except (EOFError, OSError, ValueError) as raised:
            error = raised
        finally:
            if error is not None:
                if result is not None:
                    note_error(result, "origin_error", stage, error)
                else:
                    self.unassociated_origin_errors.append({"stage": stage, "type": type(error).__name__})
            if result is not None:
                self.origin_done[index].set()
            if result is not None and "origin_verified_monotonic_s" in result:
                writer.close()
            else:
                writer.transport.abort()

    async def client(self, index):
        result = self.results[index]
        stage = "tcp_connect"
        writer = None

        def observe(next_stage, stream):
            nonlocal stage
            stage = next_stage
            if stage == "socks_method":
                self.writers.append(stream)
                result["client_source_port"] = stream.get_extra_info("sockname")[1]

        try:
            if self.options.pace_ms:
                await asyncio.sleep(index * self.options.pace_ms / 1000)
            result["client_started_monotonic_s"] = time.monotonic()
            reader, writer = await HOLD.socks_connect(
                (str(self.options.proxy), self.options.port), self.options.lan, self.origin_port, observe=observe,
            )
            result["socks_connected_monotonic_s"] = time.monotonic()
            stage = "origin_ready"
            writer.write(HEADER.pack(self.nonce.bytes, index))
            await writer.drain()
            if await reader.readexactly(1) != b"R":
                raise ValueError("origin readiness response rejected")
            self.ready += 1
            if self.options.mode == "held":
                stage = "release"
                if self.ready == self.count:
                    self.released_at = time.monotonic()
                    self.release.set()
                await self.release.wait()
            result["client_data_stage_monotonic_s"] = time.monotonic()
            if self.direction == "upload":
                stage = "send_body"
                await send_with_eof(writer, self.payloads[index])
                stage = "receive_receipt"
                digest = await reader.readexactly(32)
                result["client_receipt_sha256"] = digest.hex()
                check_hash(digest, self.digests[index])
                stage = "receive_receipt_end"
                await expect_eof(reader, "receipt")
            else:
                stage = "receive_body"
                digest = await receive_body(reader, self.size, result, "client")
                result["client_sha256"] = digest.hex()
                check_hash(digest, self.digests[index])
                stage = "receive_body_end"
                await expect_eof(reader, "body")
                stage = "send_receipt"
                await send_with_eof(writer, digest)
            stage = "verify_origin"
            await self.origin_done[index].wait()
            if "origin_verified_monotonic_s" not in result:
                raise ValueError("origin reported an incomplete transfer")
            result["client_verified_monotonic_s"] = time.monotonic()
            result["ok"] = True
        except asyncio.CancelledError:
            if not self.expired:
                raise
            note_error(result, "client_error", stage, asyncio.TimeoutError())
        except (EOFError, OSError, ValueError) as error:
            note_error(result, "client_error", stage, error)
        finally:
            if writer is not None:
                if result["ok"]:
                    writer.close()
                else:
                    writer.transport.abort()
            result["client_finished_monotonic_s"] = time.monotonic()

    async def run(self):
        listener = await asyncio.start_server(self.accept, str(self.options.lan), 0)
        self.origin_port = listener.sockets[0].getsockname()[1]
        emit(
            "wave_started", wave_id=self.nonce.hex, direction=self.direction, flows=self.count,
            bytes_per_flow=self.size, trial=self.trial, mode=self.options.mode, origin_port=self.origin_port,
        )
        started = stamps()
        timer = asyncio.get_running_loop().call_later(self.options.deadline, self.expire)
        try:
            self.clients = [asyncio.create_task(self.client(index)) for index in range(self.count)]
            await asyncio.gather(*self.clients)
            finished = stamps()
        finally:
            timer.cancel()
            self.closing = True
            listener.close()
            # Close the listener before cancelling workers, then wait for the
            # workers to close their sockets before waiting on the server.
            for task in (*self.clients, *self.origins):
                if not task.done():
                    task.cancel()
            outcomes = await asyncio.gather(*self.clients, *self.origins, return_exceptions=True)
            # A task cancelled before it starts cannot close its writer.
            for writer in self.writers:
                if not writer.is_closing():
                    writer.transport.abort()
            try:
                await asyncio.wait_for(asyncio.gather(*(
                    writer.wait_closed() for writer in self.writers
                ), return_exceptions=True), 1)
            except asyncio.TimeoutError:
                for writer in self.writers:
                    writer.transport.abort()
            await listener.wait_closed()
        for result in outcomes:
            if isinstance(result, BaseException) and not isinstance(result, asyncio.CancelledError):
                raise result
        return self.report(started, finished)

    def report(self, started, finished):
        ok = sum(result["ok"] for result in self.results)
        verified_bytes = ok * self.size
        started_at = started["monotonic_s"]
        finished_at = finished["monotonic_s"]
        wall_seconds = finished_at - started_at
        receiver = "origin" if self.direction == "upload" else "client"
        release_seconds = finished_at - self.released_at if self.released_at is not None else None
        return {
            "wave_id": self.nonce.hex, "direction": self.direction, "flows": self.count,
            "trial": self.trial, "mode": self.options.mode, "bytes_per_flow": self.size,
            "attempted": self.count, "socks_connected": sum(
                "socks_connected_monotonic_s" in result for result in self.results
            ),
            "origins_identified": sum("origin_peer" in result for result in self.results),
            "ready": self.ready, "ok": ok, "failed": self.count - ok,
            "verified_bytes": verified_bytes,
            "observed_receiver_bytes": sum(result[receiver + "_received_bytes"] for result in self.results),
            "started_utc": started["utc"], "finished_utc": finished["utc"],
            "started_monotonic_s": started_at, "finished_monotonic_s": finished_at,
            "wall_seconds": wall_seconds, "wall_mbps": verified_bytes * 8e-6 / wall_seconds,
            "released_monotonic_s": self.released_at, "release_seconds": release_seconds,
            "release_mbps": verified_bytes * 8e-6 / release_seconds if release_seconds else None,
            "rejected_origin_sources": dict(self.rejected_sources),
            "unassociated_origin_errors": self.unassociated_origin_errors,
            "excess_origin_connections": self.excess_origin_connections,
            "results": self.results,
        }


async def run(options):
    counts = tuple(options.flows)
    directions = DIRECTIONS if options.direction == "both" else (options.direction,)
    size = options.kib * 1024
    emit(
        "configuration", label=options.label, proxy=str(options.proxy), socks_port=options.port,
        lan=str(options.lan), expected_station=str(options.station), flows=counts, directions=directions,
        bytes_per_flow=size, rounds=options.rounds, deadline_seconds=options.deadline,
        cooloff_seconds=options.cooloff, pace_ms=options.pace_ms, mode=options.mode,
        stream_end="TCP half-close after body and after SHA-256 receipt",
        timing="application bytes verified by receiver and acknowledged; excludes idle between waves",
    )
    waves = {(direction, count): [] for direction in directions for count in counts}
    for trial in range(1, options.rounds + 1):
        order = counts if trial % 2 else counts[::-1]
        for count in order:
            for direction in (directions if trial % 2 else directions[::-1]):
                if trial != 1 or count != counts[0] or direction != directions[0]:
                    await asyncio.sleep(options.cooloff)
                report = await Wave(options, direction, count, size, trial).run()
                waves[direction, count].append((report["ok"], report["wall_mbps"]))
                emit("wave_finished", **report)
    complete = True
    for (direction, count), cases in waves.items():
        verified, rates = zip(*cases)
        attempted = count * len(cases)
        ok = sum(verified)
        complete = complete and ok == attempted
        emit(
            "summary", direction=direction, flows=count, waves=len(cases),
            complete_waves=verified.count(count), attempted=attempted, ok=ok, failed=attempted - ok,
            median_wall_mbps=median(rates), all_wall_mbps=rates,
        )
    return complete


def options_from(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", required=True)
    parser.add_argument("--proxy", required=True, type=IPv4Address, help="tailnet IPv4 address of the node")
    parser.add_argument("--port", default=1080, type=int)
    parser.add_argument("--lan", required=True, type=IPv4Address, help="local IPv4 address reachable by the node")
    parser.add_argument("--station", required=True, type=IPv4Address, help="expected Wi-Fi IPv4 address of the node")
    parser.add_argument("--flows", nargs="+", type=int, default=[1, 4, 8, 16, MAX_FLOWS])
    parser.add_argument("--kib", type=int, default=128)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--deadline", type=float, default=50)
    parser.add_argument("--cooloff", type=float, default=4)
    parser.add_argument("--pace-ms", type=float, default=0, help="optional spacing between TCP starts")
    parser.add_argument("--direction", choices=("both", *DIRECTIONS), default="both")
    parser.add_argument("--mode", choices=("wall", "held"), default="wall",
                        help="start as each flow is ready, or wait for the entire wave")
    options = parser.parse_args(argv)
    if not 1 <= options.port <= 65535 or not 1 <= options.rounds <= 10 or not 1 <= options.kib <= 4096:
        parser.error("port 1–65535, rounds 1–10, KiB per flow 1–4096")
    if len(options.flows) != len(set(options.flows)) or any(not 1 <= n <= MAX_FLOWS for n in options.flows):
        parser.error(f"choose distinct flow counts from 1–{MAX_FLOWS}")
    if not 1 <= options.deadline <= 600 or not 0 <= options.cooloff <= 60 or not 0 <= options.pace_ms <= 500:
        parser.error("deadline 1–600 s, cooloff 0–60 s, TCP spacing 0–500 ms")
    if options.lan == options.station:
        parser.error("LAN origin and ESP station addresses must differ")
    return options


def main():
    options = options_from()
    try:
        return 0 if asyncio.run(run(options)) else 1
    except KeyboardInterrupt:
        emit("interrupted", label=options.label)
        raise SystemExit(130) from None


if __name__ == "__main__":
    raise SystemExit(main())
