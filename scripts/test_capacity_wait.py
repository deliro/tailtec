#!/usr/bin/env python3
"""Exercise the harness with a local 24-slot SOCKS relay and both admission policies."""

import asyncio
import json
import os
from pathlib import Path
import shlex
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

HERE = Path(__file__).resolve().parent
BROWSER_INTEGRATION = sys.platform == "darwin" and os.environ.get("TAILTEC_BROWSER_INTEGRATION") == "1"


def loopback_chromium(directory):
    binary = os.environ.get("TAILTEC_CHROME") or subprocess.check_output([
        "node", "--input-type=module", "-e",
        "import { findChromium } from './browser-bench.mjs'; console.log(findChromium())",
    ], cwd=HERE, text=True).strip()
    profile = """(version 1) (allow default) (deny network*)
    (allow network-inbound (local ip "localhost:*"))
    (allow network-outbound (remote ip "localhost:*"))
    (allow network-inbound (local unix-socket))
    (allow network-outbound (remote unix-socket))
    (allow network-bind (local unix-socket))"""
    launcher = Path(directory) / "chrome-loopback"
    launcher.write_text(f"#!/bin/sh\nexec /usr/bin/sandbox-exec -p {shlex.quote(profile)} "
                        f'{shlex.quote(binary)} --no-sandbox "$@"\n')
    launcher.chmod(0o700)
    return launcher


async def run(drop, corrupt_last=False, executable=None):
    capacity = asyncio.Semaphore(24)
    active = set()
    unexpected_hosts = []
    hold_connections = 0

    async def copy(source, target, corrupt=False):
        while data := await source.read(16384):
            if corrupt:
                data = bytes((data[0] ^ 1,)) + data[1:]
                corrupt = False
            target.write(data)
            await target.drain()
        if not target.is_closing():
            target.write_eof()

    async def serve(reader, writer):
        nonlocal hold_connections
        upstream = None
        acquired = False
        try:
            greeting = await reader.readexactly(3)
            assert greeting == b"\x05\x01\x00"
            writer.write(b"\x05\x00")
            await writer.drain()
            header = await reader.readexactly(4)
            assert header[:3] == b"\x05\x01\x00"
            if header[-1] == 1:
                host = socket.inet_ntoa(await reader.readexactly(4))
            else:
                assert header[-1] == 3
                host = (await reader.readexactly((await reader.readexactly(1))[0])).decode()
            if host not in ("127.0.0.1", "tailtec-fixture.invalid"):
                unexpected_hosts.append(host)
                return
            port = struct.unpack("!H", await reader.readexactly(2))[0]
            if host == "127.0.0.1":
                hold_connections += 1
            corrupt = corrupt_last and hold_connections == 24
            if drop:
                try:
                    await asyncio.wait_for(capacity.acquire(), 0.65)
                except asyncio.TimeoutError:
                    writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    return
            else:
                await capacity.acquire()
            acquired = True
            incoming, upstream = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            await asyncio.gather(copy(reader, upstream), copy(incoming, writer, corrupt))
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            if upstream:
                upstream.close()
            writer.close()
            if acquired:
                capacity.release()

    def connect(reader, writer):
        task = asyncio.create_task(serve(reader, writer))
        active.add(task)
        task.add_done_callback(active.discard)

    async with await asyncio.start_server(connect, "127.0.0.1", 0) as proxy:
        port = proxy.sockets[0].getsockname()[1]
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-B", str(HERE / "capacity-wait.py"), "--label", "loopback",
            "--lan", "127.0.0.1", "--proxy", "127.0.0.1",
            "--origin-peer", "127.0.0.1", "--port", str(port), "--short-seconds", "0.25", "--long-seconds", "1.8",
            "--browser-seconds", "9", "--pace-ms", "5",
            *(('--chrome', str(executable)) if executable else ()),
            *(('--stage', 'short') if corrupt_last else ()),
            *(('--require-original',) if drop else ()),
            stdout=asyncio.subprocess.PIPE,
        )
        try:
            output, _ = await asyncio.wait_for(process.communicate(), 8 if corrupt_last else 25)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()
            raise
        events = [json.loads(line) for line in output.splitlines()]
        if corrupt_last:
            failed = next(e for e in events if e["event"] == "phase_failed")
            assert process.returncode == 1
            assert failed["phase"] == "held_barrier"
            assert failed["socks_connected"] == 24
            assert 16 <= failed["client_verified"] <= 23
            assert failed["client_errors"] == {"HeldProofValueError": 1}
            assert events[-1]["event"] == "harness_failed"
            return
        assert process.returncode == int(drop), events[-1]
        results = {e["stage"]: e for e in events if e["event"] == "stage_result"}
        assert not unexpected_hosts, unexpected_hosts
        assert results["direct"]["verified_first_request"]
        assert results["short"]["verified_first_request"]
        assert results["long"]["verified_first_request"] != drop
        if drop:
            assert results["long"]["first_request_error"]
            assert results["long"]["verified"]
            assert results["long"]["document_attempts"] >= 2
            attempts = [event for event in events if event["stage"] == "long" and event["event"] == "document_request"]
            assert len({event["loader_id"] for event in attempts}) >= 2
            assert len({event["request_id"] for event in attempts}) >= 2
        for stage in ("short", "long"):
            assert results[stage]["survivors_verified"] == 23
            assert results[stage]["fresh_probe_verified"]
            releases = [event for event in events if event["stage"] == stage and event["event"] == "release_one"]
            assert len(releases) == 1 and releases[0]["remaining"] == 23
            scheduled_ms = 250 if stage == "short" else 1800
            assert scheduled_ms - 1 <= results[stage]["release_delay_ms"] <= scheduled_ms + 500
    await asyncio.wait_for(asyncio.gather(*active), 3)


class CapacityWaitTest(unittest.TestCase):
    def test_barrier_reports_bad_payload_and_closes_accepted_connections(self):
        asyncio.run(run(False, corrupt_last=True))

    @unittest.skipUnless(BROWSER_INTEGRATION, "set TAILTEC_BROWSER_INTEGRATION=1 on Mac to run Chromium")
    def test_chromium_distinguishes_waiting_from_automatic_reload(self):
        with TemporaryDirectory(prefix="tailtec-capacity-test-") as directory:
            executable = loopback_chromium(directory)
            asyncio.run(run(False, executable=executable))
            asyncio.run(run(True, executable=executable))


if __name__ == "__main__":
    unittest.main()
