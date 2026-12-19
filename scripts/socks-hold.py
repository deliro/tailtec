#!/usr/bin/env python3
"""Hold every SOCKS CONNECT open, then verify simultaneous transfers both ways."""

import argparse
import asyncio
from collections import Counter, defaultdict
from contextlib import contextmanager
import hashlib
from ipaddress import IPv4Address
import json
import socket
import struct
import time


FAILURE_PHASES = ("barrier", "hold", "transfer", "fresh_probe")
FAILURE_STAGES = (
    "pace", "tcp", "socks_method", "socks_connect", "ready", "body", "fin",
    "origin_ready", "origin_body", "origin_fin",
)
FAILURE_TYPES = {
    "timeout": (TimeoutError, asyncio.TimeoutError),
    "incomplete_read": asyncio.IncompleteReadError,
    "connection_refused": ConnectionRefusedError,
    "connection_reset": ConnectionResetError,
    "broken_pipe": BrokenPipeError,
    "os_error": OSError,
    "value_error": ValueError,
    "cancelled": asyncio.CancelledError,
}
MAX_FAILURE_COUNT = 999


def failure_type(error):
    for name, kinds in FAILURE_TYPES.items():
        if isinstance(error, kinds):
            return name
    return "other"


def pattern(flow, direction, size):
    return hashlib.shake_256(f"tailtec-hold-v1/{direction}/{flow}".encode()).digest(size)


async def socks_connect(proxy, lan, port, *, observe=None, receive_buffer=None):
    if receive_buffer is None:
        reader, writer = await asyncio.open_connection(*proxy)
    else:
        # Set the receive window before SYN and before asyncio starts reading.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setblocking(False)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer)
            await asyncio.get_running_loop().sock_connect(sock, proxy)
            reader, writer = await asyncio.open_connection(sock=sock, limit=4096)
        except BaseException:
            sock.close()
            raise
    try:
        if observe is not None:
            observe("socks_method", writer)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        if await reader.readexactly(2) != b"\x05\x00":
            raise OSError("SOCKS method negotiation failed")
        if observe is not None:
            observe("socks_connect", writer)
        writer.write(b"\x05\x01\x00\x01" + lan.packed + struct.pack("!H", port))
        await writer.drain()
        version, reply, _, kind = await reader.readexactly(4)
        if (version, reply, kind) != (5, 0, 1):
            raise OSError(f"SOCKS connect failed, reply={reply}, address_type={kind}")
        await reader.readexactly(6)
    except BaseException:
        writer.close()
        raise
    return reader, writer


async def transfer(reader, writer, data, expected):
    async def send():
        writer.write(data)
        await writer.drain()

    sender = asyncio.create_task(send())
    receiver = asyncio.create_task(reader.readexactly(len(expected)))
    try:
        _, payload = await asyncio.gather(sender, receiver)
    finally:
        for task in (sender, receiver):
            if not task.done():
                task.cancel()
        await asyncio.gather(sender, receiver, return_exceptions=True)
    received = hashlib.sha256(payload).hexdigest()
    if received != hashlib.sha256(expected).hexdigest():
        raise ValueError("relay payload did not match the expected SHA-256")
    return received


async def close_connection(reader, writer):
    writer.write_eof()
    if await reader.read(1):
        raise ValueError("unexpected payload after transfer")
    writer.close()
    await writer.wait_closed()


async def run(args):
    proxy = (str(args.proxy), args.port)
    release = asyncio.Event()
    all_ready = asyncio.Event()
    origin_tasks = set()
    target_hashes = {}
    pending_stages = {}
    failures = defaultdict(Counter)
    phase = "barrier"
    clients_ready = 0
    origins_accepted = 0
    started = time.monotonic()

    def check_barrier():
        if clients_ready >= args.connections and origins_accepted >= args.connections:
            all_ready.set()

    @contextmanager
    def track_stage(initial_stage):
        task = asyncio.current_task()

        def advance(stage, _writer=None):
            pending_stages[task] = stage

        advance(initial_stage)
        try:
            yield advance
        except asyncio.CancelledError:
            # Retain the stage when a deadline cancels the measurement.
            raise
        except Exception as error:
            failures[pending_stages.pop(task)][failure_type(error)] += 1
            raise
        else:
            del pending_stages[task]

    async def serve(reader, writer):
        with track_stage("origin_ready") as advance:
            try:
                await release.wait()
                advance("origin_body")
                flow = struct.unpack("!I", await reader.readexactly(4))[0]
                size = args.size if flow < args.connections else 1024
                download, upload = pattern(flow, "download", size), pattern(flow, "upload", size)
                target_hashes[flow] = await transfer(reader, writer, download, upload)
                advance("origin_fin")
                await close_connection(reader, writer)
            finally:
                writer.close()

    def accept(reader, writer):
        nonlocal origins_accepted
        origins_accepted += 1
        check_barrier()
        origin_tasks.add(asyncio.create_task(serve(reader, writer)))

    listener = await asyncio.start_server(accept, str(args.lan), 0)
    lan_port = listener.sockets[0].getsockname()[1]

    async def client(flow, initial=True):
        nonlocal clients_ready
        with track_stage("pace") as advance:
            if initial:
                await asyncio.sleep(flow * args.pace_ms / 1000)
            advance("tcp")
            reader, writer = await socks_connect(proxy, args.lan, lan_port, observe=advance)
            try:
                advance("ready")
                if initial:
                    clients_ready += 1
                    check_barrier()
                await release.wait()
                advance("body")
                size = args.size if initial else 1024
                upload, download = pattern(flow, "upload", size), pattern(flow, "download", size)
                writer.write(struct.pack("!I", flow))
                received = await transfer(reader, writer, upload, download)
                advance("fin")
                await close_connection(reader, writer)
                return received
            finally:
                writer.close()

    async def measure(initial):
        nonlocal phase
        # Surface a failed client immediately without releasing any live stream.
        barrier = asyncio.create_task(all_ready.wait())
        try:
            done, _ = await asyncio.wait([barrier, *initial], return_when=asyncio.FIRST_COMPLETED)
            for task in done - {barrier}:
                task.result()
            if not barrier.done():
                raise OSError("a client exited before the CONNECT barrier")
        finally:
            barrier.cancel()
        print(json.dumps({
            "event": "established", "sessions": clients_ready, "origins": origins_accepted,
            "seconds": round(time.monotonic() - started, 3),
        }), flush=True)
        phase = "hold"
        await asyncio.sleep(args.hold_ms / 1000)
        phase = "transfer"
        began = time.monotonic()
        release.set()
        client_hashes = await asyncio.gather(*initial)
        await asyncio.gather(*tuple(origin_tasks))
        elapsed = time.monotonic() - began
        if len(target_hashes) != args.connections:
            raise ValueError("incomplete origin hash results")
        print(json.dumps({
            "event": "verified", "sessions": args.connections,
            "bytes_each_direction_per_session": args.size, "seconds": round(elapsed, 3),
            "aggregate_mbps": round(args.size * args.connections * 16 / elapsed / 1e6, 3),
            "uploads": [target_hashes[flow] for flow in range(args.connections)],
            "downloads": client_hashes,
        }), flush=True)

    async def fresh_probe():
        attempts = 0
        while True:
            attempts += 1
            previous = origin_tasks.copy()
            try:
                await client(args.connections, initial=False)
            except (OSError, asyncio.IncompleteReadError):
                unsuccessful = origin_tasks - previous
                for task in unsuccessful:
                    task.cancel()
                await asyncio.gather(*unsuccessful, return_exceptions=True)
                for task in unsuccessful:
                    pending_stages.pop(task, None)
                origin_tasks.difference_update(unsuccessful)
                await asyncio.sleep(0.05)
                continue
            await asyncio.gather(*(origin_tasks - previous))
            return attempts

    async with listener:
        initial = [asyncio.create_task(client(flow)) for flow in range(args.connections)]
        try:
            await asyncio.wait_for(measure(initial), args.deadline)
            phase = "fresh_probe"
            fresh = time.monotonic()
            attempts = await asyncio.wait_for(fresh_probe(), args.probe_deadline)
            print(json.dumps({
                "event": "fresh_probe", "success": True, "attempts": attempts,
                "seconds": round(time.monotonic() - fresh, 3),
            }), flush=True)
        except BaseException as error:
            pending = Counter(pending_stages.values())
            diagnostics = {
                "phase": phase,
                "error": failure_type(error),
                "pending": {stage: min(count, MAX_FAILURE_COUNT) for stage, count in pending.items()},
                "failures": {
                    stage: {kind: min(count, MAX_FAILURE_COUNT) for kind, count in counts.items()}
                    for stage, counts in failures.items()
                },
            }
            for task in initial + list(origin_tasks):
                task.cancel()
            await asyncio.gather(*initial, *origin_tasks, return_exceptions=True)
            print(json.dumps({
                "event": "failed", "sessions": clients_ready, "origins": origins_accepted,
                "diagnostics": diagnostics,
            }), flush=True)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="Requires Python 3.9 or later.")
    parser.add_argument("--proxy", type=IPv4Address, required=True, help="tailnet IPv4 address of the node")
    parser.add_argument("--lan", type=IPv4Address, required=True, help="this host’s IPv4 address on the node’s Wi-Fi network")
    parser.add_argument("--port", type=int, default=1080)
    parser.add_argument("--connections", type=int, required=True)
    parser.add_argument("--size", type=int, default=32768)
    parser.add_argument("--pace-ms", type=int, default=125, help="delay between connection starts (0 for a burst, default 125)")
    parser.add_argument("--hold-ms", type=int, default=750, help="wait after all CONNECTs before sending data (default 750)")
    parser.add_argument("--deadline", type=int, default=90)
    parser.add_argument("--probe-deadline", type=int, default=8)
    args = parser.parse_args()
    if not 1 <= args.connections <= 64 or not 1 <= args.size <= 4 * 1024 * 1024:
        parser.error("expected 1–64 connections and 1–4194304 bytes per direction")
    if not 1 <= args.port <= 65535 or min(args.deadline, args.probe_deadline) < 1 or min(args.pace_ms, args.hold_ms) < 0:
        parser.error("expected a valid port, positive deadlines, and nonnegative pacing and hold times")
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
