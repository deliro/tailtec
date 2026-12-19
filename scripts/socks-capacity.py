#!/usr/bin/env python3
"""Verify sustained SOCKS5 capacity and recovery against controlled LAN origins."""

import argparse
import asyncio
from collections import Counter
from dataclasses import dataclass
import errno
from importlib.util import module_from_spec, spec_from_file_location
from ipaddress import IPv4Address
import json
from pathlib import Path
import struct
from time import monotonic
from uuid import uuid4

HOLD_SPEC = spec_from_file_location("socks_hold", Path(__file__).with_name("socks-hold.py"))
HOLD = module_from_spec(HOLD_SPEC)
HOLD_SPEC.loader.exec_module(HOLD)

BLOCK_BYTES = 512
LANE = struct.Struct("!I")
GET = b"GET /fresh HTTP/1.1\r\nHost: tailtec-capacity\r\nConnection: close\r\n\r\n"


@dataclass(frozen=True)
class Timing:
    sustained: float = 60
    progress: float = 15
    interval: float = 3
    overflow: float = 8
    admission: float = 15
    admission_pace: float = 0.125
    recovery: float = 15
    round_settle: float = 0


LOCAL_ERRNOS = {errno.EACCES, errno.EADDRINUSE, errno.EADDRNOTAVAIL, errno.EBADF,
                errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENETDOWN,
                errno.ENOMEM, errno.EPERM}


class ConnectFailure(OSError):
    def __init__(self, phase, outcome, reason):
        super().__init__(reason)
        self.diagnostic = {"phase": phase, "outcome": outcome, "reason": reason}


class ConnectAttempt:
    def __init__(self):
        self.phase = "tcp"
        self.tcp_established = False
        self.reply_bytes = 0
        self.admitted_at = None

    def failure(self, outcome, reason):
        return ConnectFailure(self.phase, outcome, reason)

    async def read_reply(self, reader, size):
        received = bytearray()
        while len(received) < size:
            part = await reader.read(size - len(received))
            if not part:
                outcome = "protocol_error" if self.reply_bytes else "peer_closed"
                raise self.failure(outcome, "SOCKS reply ended before completion")
            self.reply_bytes += len(part)
            received.extend(part)
        return received

    async def open(self, proxy, lan, port):
        writer = None
        try:
            reader, writer = await asyncio.open_connection(*proxy)
            self.tcp_established = True
            self.phase = "method_send"
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            self.phase = "method_reply"
            method = await self.read_reply(reader, 2)
            if method == b"\x05\xff":
                raise self.failure("node_refused", "SOCKS server refused the offered method")
            if method != b"\x05\x00":
                raise self.failure("protocol_error", "unexpected SOCKS method reply")

            self.phase = "connect_send"
            writer.write(b"\x05\x01\x00\x01" + lan.packed + struct.pack("!H", port))
            await writer.drain()
            self.phase = "connect_reply"
            self.reply_bytes = 0
            version, reply, reserved, kind = await self.read_reply(reader, 4)
            if version != 5 or reserved or reply > 8 or kind not in (1, 3, 4):
                raise self.failure("protocol_error", "invalid SOCKS CONNECT reply")
            if kind == 3:
                size, = await self.read_reply(reader, 1)
                if not size:
                    raise self.failure("protocol_error", "empty SOCKS reply domain")
            else:
                size = 4 if kind == 1 else 16
            await self.read_reply(reader, size + 2)
            if reply:
                if reply in (7, 8):
                    outcome = "protocol_error"
                elif reply in (1, 2):
                    outcome = "node_refused"
                else:
                    outcome = "origin_error"
                raise self.failure(outcome, f"SOCKS CONNECT reply {reply}")
            self.admitted_at = monotonic()
            self.phase = "application"
            return reader, writer
        except ConnectFailure:
            raise
        except OSError as error:
            outcome = "local_error" if error.errno in LOCAL_ERRNOS else "transport_error"
            raise self.failure(outcome, errno.errorcode.get(error.errno, type(error).__name__)) from error
        finally:
            if writer is not None and self.admitted_at is None:
                writer.close()


class Origin:
    def __init__(self, bench, fails=False):
        self.bench = bench
        self.fails = fails
        self.tasks = set()
        self.peers = Counter()
        self.active_lanes = set()
        self.gets = 0
        self.last_accepted_at = None

    async def start(self):
        self.listener = await asyncio.start_server(self.accept, str(self.bench.args.lan), 0)
        self.port = self.listener.sockets[0].getsockname()[1]

    def accept(self, reader, writer):
        peer = writer.get_extra_info("peername")[0]
        self.peers[peer] += 1
        self.last_accepted_at = monotonic()
        task = asyncio.create_task(self.serve(reader, writer, peer))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def serve(self, reader, writer, peer):
        try:
            if peer != str(self.bench.args.expect_peer):
                return
            marker = await asyncio.wait_for(reader.readexactly(1), self.bench.timing.admission)
            if marker == b"G":
                rest = await asyncio.wait_for(reader.readexactly(len(GET) - 1), self.bench.timing.admission)
                if marker + rest != GET:
                    raise ValueError("unexpected HTTP request")
                self.gets += 1
                if not self.fails:
                    writer.write(self.bench.response)
                    await asyncio.wait_for(writer.drain(), self.bench.timing.recovery)
                return
            if marker != b"L" or self.fails:
                raise ValueError("unexpected stream marker")
            identity = await asyncio.wait_for(reader.readexactly(LANE.size), self.bench.timing.admission)
            number, = LANE.unpack(identity)
            if number >= self.bench.args.connections or number in self.active_lanes:
                raise ValueError("invalid or duplicate lane identity")
            self.active_lanes.add(number)
            try:
                writer.write(b"R")
                await asyncio.wait_for(writer.drain(), self.bench.timing.admission)
                await self.relay_blocks(number, reader, writer)
            finally:
                self.active_lanes.remove(number)
        except (OSError, EOFError, asyncio.TimeoutError):
            # The client measures network failures and verifies any data it receives.
            pass
        except ValueError as error:
            self.bench.origin_error = str(error)
        finally:
            writer.close()

    async def relay_blocks(self, number, reader, writer):
        sequence = 0
        timing = self.bench.timing
        timeout = timing.admission + timing.progress + len(self.bench.lanes) * timing.admission_pace
        while True:
            upload = await asyncio.wait_for(reader.readexactly(BLOCK_BYTES), timeout)
            if upload != self.bench.block(number, sequence, "up"):
                raise ValueError(f"upload mismatch on lane {number}, block {sequence}")
            writer.write(self.bench.block(number, sequence, "down"))
            await asyncio.wait_for(writer.drain(), timing.progress)
            timeout = timing.progress
            sequence += 1

    async def close(self):
        self.listener.close()
        await self.listener.wait_closed()
        tasks = tuple(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


class Lane:
    def __init__(self, number):
        self.number = number
        self.stop = asyncio.Event()
        self.writer = None
        self.task = None
        self.blocks = []
        self.ready = False
        self.closed = None
        self.attempt = ConnectAttempt()

    async def admit(self, bench):
        await asyncio.sleep(self.number * bench.timing.admission_pace)
        try:
            await asyncio.wait_for(self.handshake(bench), bench.timing.admission)
        except asyncio.TimeoutError as error:
            raise self.attempt.failure("unconfirmed_timeout", "admission deadline exceeded") from error

    async def handshake(self, bench):
        self.reader, self.writer = await self.attempt.open(bench.proxy, bench.args.lan, bench.origin.port)
        self.attempt.phase = "origin_receipt"
        self.writer.write(b"L" + LANE.pack(self.number))
        await self.writer.drain()
        if await self.reader.readexactly(1) != b"R":
            raise ValueError(f"missing origin receipt for lane {self.number}")
        self.ready = True

    async def exchange(self, bench, sequence):
        self.writer.write(bench.block(self.number, sequence, "up"))
        await self.writer.drain()
        body = await self.reader.readexactly(BLOCK_BYTES)
        if body != bench.block(self.number, sequence, "down"):
            raise ValueError(f"download mismatch on lane {self.number}, block {sequence}")

    async def run(self, bench):
        timing = bench.timing
        due = bench.started + timing.interval * self.number / len(bench.lanes)
        try:
            while not self.stop.is_set():
                try:
                    await asyncio.wait_for(self.stop.wait(), max(0, due - monotonic()))
                except asyncio.TimeoutError:
                    pass
                if self.stop.is_set():
                    break
                last = self.blocks[-1] if self.blocks else bench.started
                remaining = last + timing.progress - monotonic()
                await asyncio.wait_for(self.exchange(bench, len(self.blocks)), remaining)
                self.blocks.append(monotonic())
                due = max(due + timing.interval, monotonic())
        finally:
            self.close()

    def close(self):
        if self.writer is not None and self.closed is None:
            self.closed = monotonic()
            self.writer.close()

    def max_gap(self, started, end):
        points = [started, *(confirmed for confirmed in self.blocks if confirmed <= end), end]
        return max(right - left for left, right in zip(points, points[1:]))

    def report(self, started, end):
        blocks = sum(confirmed <= end for confirmed in self.blocks)
        return {
            "lane": self.number, "admitted": self.ready, "closed": self.closed is not None,
            "verified_blocks": blocks,
            "verified_bytes_each_direction": blocks * BLOCK_BYTES,
            "max_gap_s": round(self.max_gap(started, end), 3),
        }


class Round:
    def __init__(self, args, timing):
        self.args = args
        self.timing = timing
        self.proxy = (str(args.proxy), args.port)
        self.nonce = uuid4().hex
        self.lanes = [Lane(number) for number in range(args.connections)]
        self.origin = Origin(self)
        self.failed_origin = Origin(self, fails=True)
        self.origin_error = None
        self.started = None
        self.pending_extra = None
        body = self.block(len(self.lanes), 0, "http")
        self.response = (b"HTTP/1.1 200 OK\r\nConnection: close\r\n" +
                         f"Content-Length: {len(body)}\r\n\r\n".encode() + body)

    def block(self, lane, sequence, direction):
        return HOLD.pattern(lane, f"{self.nonce}/{sequence}/{direction}", BLOCK_BYTES)

    async def hold_until(self, delay, lanes):
        timer = asyncio.create_task(asyncio.sleep(delay))
        try:
            done, _ = await asyncio.wait([timer, *(lane.task for lane in lanes)],
                                         return_when=asyncio.FIRST_COMPLETED)
            for lane in lanes:
                if lane.task in done:
                    try:
                        lane.task.result()
                    except Exception as error:
                        raise ValueError(f"lane {lane.number} stopped: {type(error).__name__}: {error}") from error
                    raise ValueError(f"lane {lane.number} stopped unexpectedly")
            if self.origin_error:
                raise ValueError(self.origin_error)
        finally:
            timer.cancel()
            await asyncio.gather(timer, return_exceptions=True)

    async def overflow(self):
        accepted = sum(self.origin.peers.values())
        attempt = ConnectAttempt()
        started = monotonic()
        self.pending_extra = asyncio.create_task(self.http(self.origin, attempt))
        try:
            await asyncio.wait_for(asyncio.shield(self.pending_extra), self.timing.overflow)
        except asyncio.TimeoutError:
            diagnostic = {"phase": attempt.phase, "outcome": "pending", "reason": "overflow window elapsed"}
        except ConnectFailure as error:
            diagnostic = error.diagnostic
        except (OSError, EOFError) as error:
            diagnostic = {"phase": attempt.phase, "outcome": "transport_error", "reason": type(error).__name__}
        else:
            diagnostic = {"phase": attempt.phase, "outcome": "admitted", "reason": "extra request completed"}
        origin_accepts = sum(self.origin.peers.values()) - accepted
        if attempt.admitted_at is not None or origin_accepts:
            diagnostic = {**diagnostic, "outcome": "admitted", "reason": "extra connection reached SOCKS or origin"}
        return attempt, {
            **diagnostic, "elapsed_s": round(monotonic() - started, 3),
            "tcp_established": attempt.tcp_established, "origin_accepts": origin_accepts,
        }

    async def http(self, origin, attempt=None):
        attempt = attempt or ConnectAttempt()
        reader, writer = await attempt.open(self.proxy, self.args.lan, origin.port)
        try:
            writer.write(GET)
            await writer.drain()
            return await reader.readexactly(len(self.response))
        finally:
            writer.close()

    async def fresh(self, origin, started):
        deadline = started + self.timing.recovery
        attempts = 0
        request_count = origin.gets
        while monotonic() < deadline:
            attempts += 1
            try:
                response = await asyncio.wait_for(self.http(origin), deadline - monotonic())
            except (OSError, EOFError, asyncio.TimeoutError) as error:
                closed_without_body = (
                    isinstance(error, ConnectionResetError)
                    or isinstance(error, asyncio.IncompleteReadError) and not error.partial
                )
                if origin.fails and origin.gets == request_count + 1 and closed_without_body:
                    return {"attempts": attempts, "elapsed_s": round(monotonic() - started, 3),
                            "outcome": "origin_closed_after_get"}
                await asyncio.sleep(min(0.1, max(0, deadline - monotonic())))
                continue
            if origin.fails or response != self.response or origin.gets <= request_count:
                raise ValueError("unexpected controlled origin response")
            return {"attempts": attempts, "elapsed_s": round(monotonic() - started, 3),
                    "verified_body_bytes": BLOCK_BYTES}
        raise TimeoutError("fresh request exceeded recovery deadline")

    async def resume_extra(self, attempt, released, accepted):
        response = await asyncio.wait_for(self.pending_extra, self.timing.recovery)
        if (response != self.response or self.origin.gets != 1
                or sum(self.origin.peers.values()) != accepted + 1
                or attempt.admitted_at < released or self.origin.last_accepted_at < released):
            raise ValueError("the original extra request did not reach the origin after release")
        return {"attempts": 1, "elapsed_s": round(monotonic() - released, 3),
                "verified_body_bytes": BLOCK_BYTES, "same_request": True}

    def record_sustained(self, report, end, complete):
        elapsed = round(end - self.started, 3)
        report["lanes"] = [lane.report(self.started, end) for lane in self.lanes]
        progressing = sum(
            bool(lane.blocks) and lane.closed is None and lane.max_gap(self.started, end) <= self.timing.progress
            for lane in self.lanes
        )
        if complete:
            report["sustained_window"] = "complete"
            report["sustained_seconds"] = elapsed
            report["simultaneously_progressing"] = progressing
        else:
            report["sustained_window"] = "partial"
            report["partial_window"] = {"elapsed_s": elapsed, "progressing": progressing}

    async def measure(self, report):
        report["phase"] = "admission"
        admission = await asyncio.gather(*(lane.admit(self) for lane in self.lanes), return_exceptions=True)
        report["admitted"] = sum(lane.ready for lane in self.lanes)
        report["admission_tcp_established"] = sum(lane.attempt.tcp_established for lane in self.lanes)
        report["admission_errors"] = {
            lane.number: error.diagnostic if isinstance(error, ConnectFailure) else {
                "phase": lane.attempt.phase, "outcome": "origin_receipt_error", "reason": type(error).__name__,
            }
            for lane, error in zip(self.lanes, admission) if error is not None
        }
        if report["admitted"] != len(self.lanes):
            raise ValueError("not all lanes received a CONNECT and origin receipt")
        report["phase"] = "sustained"
        self.started = monotonic()
        for lane in self.lanes:
            lane.task = asyncio.create_task(lane.run(self))
        await self.hold_until(self.timing.sustained, self.lanes)
        self.record_sustained(report, monotonic(), complete=True)
        if report["simultaneously_progressing"] != len(self.lanes):
            raise ValueError("one or more lanes did not progress throughout the sustained interval")

        report["phase"] = "overflow"
        extra, report["overflow"] = await self.overflow()
        overflow_outcome = report["overflow"]["outcome"]
        if overflow_outcome == "admitted":
            raise ValueError("the extra CONNECT was admitted before a slot was released")
        if overflow_outcome not in ("pending", "node_refused"):
            raise ValueError("the extra CONNECT failed without a confirmed node refusal")
        await self.hold_until(0, self.lanes)
        if self.origin.active_lanes != set(range(len(self.lanes))):
            raise ValueError("origin lost a lane during overflow")

        report["phase"] = "release_one"
        retired, *survivors = self.lanes
        accepted_before_release = sum(self.origin.peers.values())
        retired.stop.set()
        await asyncio.wait_for(asyncio.shield(retired.task), self.timing.progress)
        report["released_lane"] = retired.number
        if overflow_outcome == "pending":
            report["overflow"]["outcome"] = "wait_unconfirmed"
            try:
                report["fresh_after_release"] = await self.resume_extra(extra, retired.closed, accepted_before_release)
            except ConnectFailure as error:
                report["extra_after_release"] = error.diagnostic
                raise
            except (OSError, EOFError, ValueError, asyncio.TimeoutError) as error:
                report["extra_after_release"] = {
                    "phase": extra.phase, "outcome": "failed", "reason": type(error).__name__,
                }
                raise
            report["overflow"].update(
                outcome="end_to_end_wait_verified", reason="the same pending request succeeded after release",
            )
        else:
            report["fresh_after_release"] = await self.fresh(self.origin, retired.closed)

        report["phase"] = "failed_origin"
        report["failed_origin"] = await self.fresh(self.failed_origin, monotonic())
        healthy_start = monotonic()
        report["healthy_after_failed_origin"] = await self.fresh(self.origin, healthy_start)
        await self.hold_until(self.timing.progress, survivors)
        report["survivors_progressing"] = sum(
            bool(lane.blocks) and lane.blocks[-1] >= healthy_start for lane in survivors
        )
        if report["survivors_progressing"] != len(survivors):
            raise ValueError("one or more surviving lanes did not continue")
        if self.origin.active_lanes != {lane.number for lane in survivors}:
            raise ValueError("origin does not have exactly the surviving lanes")
        expected = str(self.args.expect_peer)
        if (set(self.origin.peers) != {expected} or set(self.failed_origin.peers) != {expected}
                or self.failed_origin.gets != 1):
            raise ValueError("origin receipts did not match the expected node peer")
        report["phase"] = "complete"
        report["verified"] = True

    async def run(self):
        report = {"connections": len(self.lanes), "phase": "setup", "verified": False,
                  "admitted": 0, "simultaneously_progressing": 0}
        try:
            await self.origin.start()
            await self.failed_origin.start()
            await self.measure(report)
        except (OSError, EOFError, ValueError, asyncio.TimeoutError) as error:
            report["error"] = f"{type(error).__name__}: {error}"
        finally:
            report["origin_peers"] = dict(self.origin.peers)
            report["failed_origin_peers"] = dict(self.failed_origin.peers)
            if self.started is not None and "lanes" not in report:
                self.record_sustained(report, monotonic(), complete=False)
            for lane in self.lanes:
                lane.stop.set()
            tasks = [lane.task for lane in self.lanes if lane.task]
            if self.pending_extra is not None:
                tasks.append(self.pending_extra)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            for lane in self.lanes:
                lane.close()
            for origin in (self.origin, self.failed_origin):
                if hasattr(origin, "listener"):
                    await origin.close()
        return report


async def run(args):
    timing = Timing(admission_pace=args.admission_pace_ms / 1000, round_settle=args.round_settle)
    print(json.dumps({"event": "start", "connections": args.connections, "rounds": 3,
                      "expected_peer": str(args.expect_peer), "block_bytes": BLOCK_BYTES,
                      "timing_s": timing.__dict__}), flush=True)
    successes = 0
    for number in range(1, 4):
        if number > 1 and timing.round_settle:
            await asyncio.sleep(timing.round_settle)
        result = await Round(args, timing).run()
        successes += result["verified"]
        print(json.dumps({"event": "round", "round": number, **result}), flush=True)
    print(json.dumps({"event": "final", "connections": args.connections,
                      "rounds_passed": successes, "verified": successes == 3}), flush=True)
    return successes == 3


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="Requires Python 3.9 or later.")
    parser.add_argument("--proxy", type=IPv4Address, required=True, help="tailnet IPv4 address of the node")
    parser.add_argument("--port", type=int, default=1080)
    parser.add_argument("--lan", type=IPv4Address, required=True, help="local address for the controlled origins")
    parser.add_argument("--expect-peer", type=IPv4Address, required=True, help="node IPv4 as seen by both origins")
    parser.add_argument("--connections", type=int, required=True)
    parser.add_argument("--admission-pace-ms", type=int, default=int(Timing.admission_pace * 1000),
                        help="delay between lane starts in milliseconds (0–3000, default 125)")
    parser.add_argument("--round-settle", type=float, default=Timing.round_settle,
                        help="seconds between rounds for the node to retire closed sessions (0–60, default 0)")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or not 1 <= args.connections <= 256:
        parser.error("expected a valid port and 1–256 connections")
    if args.lan.is_unspecified or args.expect_peer.is_unspecified or args.proxy.is_unspecified:
        parser.error("explicit addresses are required")
    if not 0 <= args.admission_pace_ms <= 3000:
        parser.error("--admission-pace-ms must be between 0 and 3000")
    if not 0 <= args.round_settle <= 60:
        parser.error("--round-settle must be between 0 and 60")
    raise SystemExit(0 if asyncio.run(run(args)) else 1)


if __name__ == "__main__":
    main()
