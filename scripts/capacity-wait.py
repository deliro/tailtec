#!/usr/bin/env python3
"""Measure the first ordinary Chromium navigation across a 24-tunnel SOCKS barrier."""

import argparse
import asyncio
import hashlib
import importlib.util
from ipaddress import IPv4Address
import json
from pathlib import Path
import secrets
import struct
import time

HERE = Path(__file__).resolve().parent
HOLD = importlib.util.spec_from_file_location("hold", HERE / "socks-hold.py")
hold = importlib.util.module_from_spec(HOLD)
HOLD.loader.exec_module(hold)
HELD_COUNT = 24
PAYLOAD_BYTES = 1024
RELEASE_TOLERANCE_MS = 500


async def close(writer):
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 2)
    except asyncio.TimeoutError:
        writer.transport.abort()
    except OSError:
        pass


def emit(label, stage, kind, **fields):
    print(json.dumps({"run": label, "stage": stage, "event": kind, "wall_time_ns": time.time_ns(),
                      "monotonic_ns": time.monotonic_ns(), **fields}), flush=True)


async def run_stage(args, stage, release_after):
    began = time.monotonic()
    now = lambda: round((time.monotonic() - began) * 1000)
    write = lambda kind, **fields: emit(args.label, stage, kind, host_ms=now(), **fields)
    nonce = secrets.token_hex(24)
    marker = secrets.token_hex(32)
    marker_hash = hashlib.sha256(marker.encode()).hexdigest()
    page_path = f"/{nonce}/page"
    body = ("<!doctype html><meta charset=utf-8><link rel=icon href=data:,>"
            f"<main>{marker}</main><script>tailtecCapacityDocument(document.querySelector('main').textContent)</script>").encode()
    use_proxy = release_after is not None
    expected_http_peer = args.origin_peer if use_proxy else args.lan
    # Chromium implicitly bypasses PAC for numeric loopback URLs. The test relay
    # maps this reserved name to its local origin.
    fixture_host = "tailtec-fixture.invalid" if args.lan.is_loopback and use_proxy else args.lan
    origins = {}
    origin_closed = {}
    origin_receipts = {}
    origin_accepted = 0
    rejected_peers = set()
    origin_errors = {}
    client_errors = {}
    origin_tasks = set()
    accepted_writers = set()
    pending = []
    clients = {}
    client_verified = set()
    http_requests = []
    chrome_events = []
    demand = asyncio.get_running_loop().create_future()
    process = None
    pipe = None
    released = None
    demand_ms = None
    release_requested_ms = None
    origin_release_seen_ms = None
    survivors = 0
    fresh_verified = False
    phase = "listeners"

    def increment(counters, key):
        counters[key] = counters.get(key, 0) + 1

    def receipt(flow, round_number):
        key = (flow, round_number)
        if key not in origin_receipts:
            origin_receipts[key] = asyncio.Event()
        return origin_receipts[key]

    def state():
        return {
            "socks_connected": len(clients), "origin_accepted": origin_accepted,
            "origin_identified": len(origins),
            "origin_verified": sum(event.is_set() for event in origin_receipts.values()),
            "client_verified": len(client_verified),
            "origin_errors": dict(origin_errors), "client_errors": dict(client_errors),
        }

    def all_held_alive():
        return len(clients) == HELD_COUNT and all(
            not reader.at_eof() and not writer.is_closing() and not origin_closed[flow].is_set()
            for flow, (reader, writer) in clients.items()
        )

    def packet(flow, round_number, direction):
        return hold.pattern(f"{nonce}/{flow}/{round_number}", direction, PAYLOAD_BYTES)

    async def serve_hold(reader, writer):
        flow = None
        try:
            if writer.get_extra_info("peername")[0] != str(args.origin_peer):
                peer = writer.get_extra_info("peername")[0]
                increment(origin_errors, "peer_mismatch")
                if len(rejected_peers) < 4 and peer not in rejected_peers:
                    rejected_peers.add(peer)
                    write("held_origin_peer_mismatch", observed_peer=peer, expected_peer=str(args.origin_peer))
                return
            header = await reader.read(1)
            while header:
                received_flow, round_number = struct.unpack("!IB", header + await reader.readexactly(4))
                if (received_flow > HELD_COUNT or round_number > 1 or
                        (flow is None and received_flow in origins) or (flow is not None and received_flow != flow)):
                    raise ValueError("invalid held session identity")
                flow = received_flow
                if flow not in origins:
                    origins[flow] = writer
                    origin_closed[flow] = asyncio.Event()
                await hold.transfer(reader, writer, packet(flow, round_number, "down"), packet(flow, round_number, "up"))
                receipt(flow, round_number).set()
                header = await reader.read(1)
            writer.write_eof()
            await writer.drain()
        except (OSError, ValueError, asyncio.IncompleteReadError) as error:
            increment(origin_errors, type(error).__name__)
        finally:
            if flow is not None:
                origin_closed[flow].set()
            await close(writer)
            accepted_writers.discard(writer)

    def accept_hold(reader, writer):
        nonlocal origin_accepted
        origin_accepted += 1
        accepted_writers.add(writer)
        task = asyncio.create_task(serve_hold(reader, writer))
        origin_tasks.add(task)
        task.add_done_callback(origin_tasks.discard)

    async def serve_page(reader, writer):
        try:
            request_line = await asyncio.wait_for(reader.readline(), 3)
            if not request_line.startswith(f"GET {page_path} HTTP/".encode()):
                return
            while line := await asyncio.wait_for(reader.readline(), 3):
                if line == b"\r\n":
                    break
            peer_verified = writer.get_extra_info("peername")[0] == str(expected_http_peer)
            http_requests.append({"ms": now(), "peer_verified": peer_verified})
            write("origin_document_request", peer_verified=peer_verified, sequence=len(http_requests))
            if peer_verified:
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                             b"Cache-Control: no-store\r\nConnection: close\r\n"
                             + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
                await writer.drain()
        except (OSError, ValueError, asyncio.TimeoutError):
            pass
        finally:
            await close(writer)
            accepted_writers.discard(writer)

    def accept_page(reader, writer):
        accepted_writers.add(writer)
        task = asyncio.create_task(serve_page(reader, writer))
        origin_tasks.add(task)
        task.add_done_callback(origin_tasks.discard)

    async def proof(flow, round_number, stream):
        reader, writer = stream
        writer.write(struct.pack("!IB", flow, round_number))
        digest = await hold.transfer(reader, writer, packet(flow, round_number, "up"), packet(flow, round_number, "down"))
        client_verified.add((flow, round_number))
        await receipt(flow, round_number).wait()
        return digest

    async def open_client(flow, round_number):
        try:
            stream = await hold.socks_connect((str(args.proxy), args.port), args.lan, held_port)
        except (OSError, asyncio.IncompleteReadError) as error:
            increment(client_errors, "SocksConnect" + type(error).__name__)
            raise
        clients[flow] = stream
        try:
            return await proof(flow, round_number, stream)
        except (OSError, ValueError, asyncio.IncompleteReadError) as error:
            increment(client_errors, "HeldProof" + type(error).__name__)
            raise

    async def collect_browser():
        nonlocal demand_ms
        try:
            while line := await process.stdout.readline():
                info = json.loads(line)
                kind = info.pop("kind")
                write(kind, **info)
                chrome_events.append((kind, info))
                if kind == "document_request" and not demand.done():
                    demand_ms = now()
                    demand.set_result(time.monotonic())
        finally:
            if not demand.done():
                demand.set_result(None)

    async def release_one():
        nonlocal released, release_requested_ms, origin_release_seen_ms
        heard = await asyncio.wait_for(asyncio.shield(demand), 16)
        if heard is None:
            raise RuntimeError("no Chromium document demand")
        await asyncio.sleep(max(0, heard + release_after - time.monotonic()))
        if not all_held_alive():
            raise RuntimeError("a held tunnel closed before the scheduled release")
        released = 0
        release_requested_ms = now()
        write("release_one", flow=released, remaining=HELD_COUNT - 1,
              delay_ms=release_requested_ms - demand_ms, scheduled_delay_ms=round(release_after * 1000))
        await close(clients.pop(released)[1])
        await asyncio.wait_for(origin_closed[released].wait(), 8)
        origin_release_seen_ms = now()
        write("released_origin_observed", flow=released)

    held = guard = origin = None
    write("stage_started", release_after_s=release_after, expected_origin_peer=str(expected_http_peer))
    try:
        if use_proxy:
            held = await asyncio.start_server(accept_hold, str(args.lan), 0)
        guard = await asyncio.start_server(lambda _reader, writer: writer.close(), "127.0.0.1", 0)
        guard_port = guard.sockets[0].getsockname()[1]
        origin = await asyncio.start_server(accept_page, str(args.lan), 0)
        if use_proxy:
            phase = "held_barrier"
            held_port = held.sockets[0].getsockname()[1]
            ready = 0
            async def prefill(flow):
                nonlocal ready
                await asyncio.sleep(flow * args.pace_ms / 1000)
                digest = await open_client(flow, 0)
                ready += 1
                if ready in (1, 8, 16, HELD_COUNT):
                    write("held_progress", bidirectionally_verified=ready, **state())
                return digest
            pending = [asyncio.create_task(prefill(flow)) for flow in range(HELD_COUNT)]
            try:
                hashes = await asyncio.wait_for(asyncio.gather(*pending), 16)
            finally:
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
            if set(origins) != set(range(HELD_COUNT)) or origin_errors or not all_held_alive():
                raise RuntimeError("incomplete held barrier")
            write("held_barrier_verified", sessions=len(hashes), origin_sessions=len(origins),
                  sha256=hashlib.sha256("".join(hashes).encode()).hexdigest())
        port = origin.sockets[0].getsockname()[1]
        phase = "chromium"
        timeout = args.browser_seconds if use_proxy else min(10, args.browser_seconds)
        process = await asyncio.create_subprocess_exec(
            "node", str(HERE / "capacity-wait/navigate.mjs"), f"http://{fixture_host}:{port}{page_path}", marker_hash,
            f"{args.proxy}:{args.port}" if use_proxy else "", str(timeout), str(guard_port), args.chrome or "",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
        pipe = asyncio.create_task(collect_browser())
        pending = [pipe, asyncio.create_task(process.wait())]
        if use_proxy:
            pending.append(asyncio.create_task(release_one()))
        await asyncio.wait_for(asyncio.gather(*pending), timeout + 20)
        if process.returncode:
            raise RuntimeError("Chromium host failed")
        if use_proxy:
            # Chrome has closed, leaving one free slot while the 23 originals stay connected.
            phase = "fresh_probe"
            fresh = await asyncio.wait_for(open_client(HELD_COUNT, 0), 10)
            phase = "survivors"
            surviving_flows = sorted(flow for flow in clients if flow != HELD_COUNT)
            hashes = await asyncio.wait_for(asyncio.gather(*[
                proof(flow, 1, clients[flow]) for flow in surviving_flows
            ]), 10)
            fresh_verified = receipt(HELD_COUNT, 0).is_set()
            survivors = sum(receipt(flow, 1).is_set() for flow in surviving_flows)
            if survivors != HELD_COUNT - 1 or not fresh_verified or origin_errors:
                raise RuntimeError("incomplete survivor or fresh proof")
            write("held_survivors_verified", sessions=survivors,
                  sha256=hashlib.sha256("".join(hashes).encode()).hexdigest())
            write("fresh_probe_verified", sha256=fresh, held_survivors=survivors)
        result = next((e for kind, e in chrome_events if kind == "browser_result"), {})
        requests = [e for kind, e in chrome_events if kind == "document_request"]
        reply = next((e for kind, e in chrome_events if kind == "navigate_reply"), {})
        first = requests[0] if requests else {}
        first_failure = next((e for kind, e in chrome_events if kind == "document_request_error" and
                              e["request_id"] == first.get("request_id")), {})
        verified = result.get("verified", False)
        verified_first = (verified and result["request_id"] == first.get("request_id") and
                          result["loader_id"] == first.get("loader_id") == reply.get("loader_id"))
        peer_verified = bool(http_requests) and all(record["peer_verified"] for record in http_requests)
        valid = bool(requests) and (not http_requests or peer_verified) and (not verified or bool(http_requests))
        delay_ms = None
        if use_proxy:
            scheduled_delay_ms = round(release_after * 1000)
            delay_ms = release_requested_ms - demand_ms
            release_on_time = scheduled_delay_ms - 1 <= delay_ms <= scheduled_delay_ms + RELEASE_TOLERANCE_MS
            valid = valid and release_on_time and (not http_requests or http_requests[0]["ms"] >= release_requested_ms)
        result = {"valid": valid, "verified": verified, "verified_first_request": verified_first,
                  "document_attempts": len(requests), "first_request_error": first_failure.get("error"),
                  "origin_document_requests": len(http_requests), "origin_peer_verified": peer_verified,
                  "release_delay_ms": delay_ms, "release_requested_ms": release_requested_ms,
                  "release_origin_observed_ms": origin_release_seen_ms,
                  "survivors_verified": survivors, "fresh_probe_verified": fresh_verified}
        write("stage_result", **result)
        return result
    except (OSError, RuntimeError, ValueError, asyncio.IncompleteReadError, asyncio.TimeoutError) as error:
        write("phase_failed", phase=phase, reason=type(error).__name__, **state())
        raise
    finally:
        # New asyncio versions wait for accepted transports as well as listeners.
        # Shut down our connections before awaiting Server.wait_closed().
        servers = [server for server in (held, guard, origin) if server]
        for server in servers:
            server.close()
        writers = {*accepted_writers, *(writer for _, writer in clients.values())}
        for writer in writers:
            writer.close()
        for task in origin_tasks | set(pending):
            task.cancel()
        if process and process.returncode is None:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), 3)
            except asyncio.TimeoutError:
                process.kill()
                await asyncio.wait_for(process.wait(), 2)
        cleanup = [*origin_tasks, *pending, *(close(writer) for writer in writers),
                   *(server.wait_closed() for server in servers)]
        try:
            await asyncio.wait_for(asyncio.gather(*cleanup, return_exceptions=True), 3)
        except asyncio.TimeoutError:
            for writer in writers:
                writer.transport.abort()
            write("cleanup_deadline", phase=phase)


async def run(args):
    stages = [("direct", None), ("short", args.short_seconds), ("long", args.long_seconds)]
    for name, release_after in stages:
        if args.stage not in ("all", name):
            continue
        try:
            result = await run_stage(args, name, release_after)
        except (OSError, RuntimeError, ValueError, asyncio.IncompleteReadError, asyncio.TimeoutError) as error:
            emit(args.label, name, "harness_failed", reason=type(error).__name__,
                 detail=str(error) if type(error) is RuntimeError else None)
            return 1
        if not result["valid"] or ((name != "long" or args.require_original) and
                                   not result["verified_first_request"]):
            return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy", required=True, type=IPv4Address)
    parser.add_argument("--port", type=int, default=1080)
    parser.add_argument("--lan", required=True, type=IPv4Address)
    parser.add_argument("--origin-peer", required=True, type=IPv4Address, help="proxy egress address seen by the LAN fixtures")
    parser.add_argument("--label", default="measurement", help="identifier included in JSONL receipts")
    parser.add_argument("--require-original", action="store_true",
                        help="require the long stage to verify the original Chromium navigation")
    parser.add_argument("--stage", choices=("all", "direct", "short", "long"), default="all")
    parser.add_argument("--chrome", help="installed Chrome for Testing binary, default matches browser-bench.mjs")
    parser.add_argument("--pace-ms", type=int, default=100)
    parser.add_argument("--short-seconds", type=float, default=2)
    parser.add_argument("--long-seconds", type=float, default=15)
    parser.add_argument("--browser-seconds", type=int, default=45)
    args = parser.parse_args()
    if not 1 <= len(args.label) <= 32 or any(not (char.isascii() and (char.isalnum() or char in "_-"))
                                            for char in args.label):
        parser.error("--label must use 1–32 ASCII letters, digits, underscores or hyphens")
    if not (1 <= args.port <= 65535 and 0 <= args.pace_ms <= 500 and 0 < args.short_seconds < 8 and
            args.short_seconds < args.long_seconds <= 25 and args.long_seconds + 5 <= args.browser_seconds <= 90):
        parser.error("invalid pacing, port, release times or browser deadline")
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
