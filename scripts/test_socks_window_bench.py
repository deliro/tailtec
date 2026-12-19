"""Loopback regression tests for the adaptive SOCKS5 measurement."""

import asyncio
from contextlib import redirect_stdout
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
import json
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
import time
from unittest import IsolatedAsyncioTestCase

SPEC = spec_from_file_location("socks_window_bench", Path(__file__).with_name("socks-window-bench.py"))
HARNESS = module_from_spec(SPEC)
SPEC.loader.exec_module(HARNESS)


class Relay:
    def __init__(self, stall=False, stall_at_flow=None, trace=None, omit=None, substitute=False, corrupt=False,
                 pressure=False, force_timeout=False, stale_peak=False):
        self.stall = stall
        self.stall_at_flow = stall_at_flow
        self.connects = 0
        self.tasks = set()
        self.trace = trace
        self.omit = omit
        self.substitute = substitute
        self.corrupt = corrupt
        self.pressure = pressure
        self.force_timeout = force_timeout
        self.stale_peak = stale_peak
        self.takes = 0
        self.returns = 0

    def record(self, values):
        with self.trace.open("a") as out:
            print(values, file=out)

    def tx(self, event, flow, port, direction, forwarded=0, expanded=False):
        if self.trace is None or self.omit == event:
            return
        if self.substitute and event == "release":
            # Same source port with wrong relay ID, and then the converse.
            self.tx_line(event, flow + 100, port, direction, forwarded, expanded)
            self.tx_line(event, flow, port + 1, direction, forwarded, expanded)
        else:
            self.tx_line(event, flow, port, direction, forwarded, expanded)

    def tx_line(self, event, flow, port, direction, forwarded, expanded):
        capacity = 73728 if expanded else 8192
        queued = 9000 if event in ("peak", "draining") else 0
        block = "0" if event in ("grant", "peak", "draining", "release", "timeout") else "none"
        self.record(f"DEBUG TAILTEC SOCKS TX EVENT event={event} id={flow + 1} port={port} dir={direction} "
                    f"block={block} base=8192 capacity={capacity} forwarded={forwarded} queued={queued} "
                    f"ms={int(time.monotonic() * 1000)}")

    async def snapshots(self):
        while True:
            used = self.takes - self.returns
            total = 1 if self.pressure else 8
            self.record(f"TAILTEC SOCKS TX BANK total={total} free={total - used} used={used} "
                        f"takes={self.takes} returns={self.returns} ms={int(time.monotonic() * 1000)}")
            await asyncio.sleep(.025)

    def accept(self, reader, writer):
        task = asyncio.create_task(self.serve(reader, writer))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def serve(self, reader, writer):
        origin_writer = None
        pipes = []
        try:
            assert await reader.readexactly(3) == b"\x05\x01\x00"
            writer.write(b"\x05\x00")
            await writer.drain()
            request = await reader.readexactly(10)
            assert request[:8] == b"\x05\x01\x00\x01\x7f\x00\x00\x01"
            flow = self.connects
            self.connects += 1
            port = writer.get_extra_info("peername")[1]
            if self.pressure:
                writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)
                writer.transport.set_write_buffer_limits(high=8192, low=4096)
            if self.stall:
                await reader.read()
                return
            origin_reader, origin_writer = await asyncio.open_connection("127.0.0.1", int.from_bytes(request[8:], "big"))
            for direction in ("upload", "download"):
                self.tx("connect", flow, port, direction)
            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            await writer.drain()

            async def pipe(source, sink, direction, stall_after_ready=False):
                forwarded = 0
                competitor_granted = False
                competitor_released = False
                while True:
                    chunk = await source.read(4096)
                    if not chunk:
                        sink.write_eof()
                        return
                    previous = forwarded
                    forwarded += len(chunk)
                    if self.pressure and direction == "download":
                        if flow == 0 and previous < 65536 <= forwarded:
                            self.takes += 1
                            self.tx("grant", flow, port, direction, forwarded, expanded=True)
                            await asyncio.sleep(.15)
                            self.tx("draining", flow, port, direction, forwarded, expanded=True)
                            if self.force_timeout:
                                await asyncio.sleep(.5)
                                if self.force_timeout == "after_release":
                                    self.tx("release", flow, port, direction, forwarded)
                                self.tx("timeout", flow, port, direction, forwarded, expanded=True)
                                self.returns += 1
                                writer.transport.abort()
                                origin_writer.transport.abort()
                                return
                        elif flow == 2 and forwarded >= 65536:
                            if previous < 65536:
                                self.tx("wait", flow, port, direction, forwarded)
                            elif self.takes == self.returns and not competitor_granted:
                                self.takes += 1
                                self.tx("grant", flow, port, direction, forwarded, expanded=True)
                                competitor_granted = True
                            elif competitor_granted and not competitor_released and forwarded >= 384 * 1024:
                                self.returns += 1
                                self.tx("release", flow, port, direction, forwarded)
                                competitor_released = True
                    elif self.trace is not None and not self.pressure and previous < 65536 <= forwarded:
                        self.takes += 1
                        self.tx("grant", flow, port, direction, forwarded, expanded=True)
                        if not self.stale_peak:
                            self.tx("peak", flow, port, direction, forwarded, expanded=True)
                        if self.corrupt:
                            chunk = bytes([chunk[0] ^ 1]) + chunk[1:]
                    await asyncio.sleep(0.001)
                    sink.write(chunk)
                    await sink.drain()
                    if self.pressure and flow == 0 and direction == "download" and previous < 2**20 <= forwarded:
                        self.returns += 1
                        self.tx("release", flow, port, direction, forwarded)
                    elif self.trace is not None and not self.pressure and previous < 1024 * 1024 <= forwarded:
                        self.returns += 1
                        self.tx("release", flow, port, direction, forwarded)
                        if self.stale_peak:
                            self.tx("grant", flow, port, direction, forwarded, expanded=True)
                            self.tx("peak", flow, port, direction, forwarded, expanded=True)
                        self.tx("splice", flow, port, direction, forwarded)
                    if stall_after_ready:
                        await asyncio.Future()

            pipes = [asyncio.create_task(pipe(reader, origin_writer, "upload")),
                     asyncio.create_task(pipe(origin_reader, writer, "download", flow == self.stall_at_flow))]
            await asyncio.gather(*pipes)
        except (OSError, EOFError):
            pass
        finally:
            for task in pipes:
                task.cancel()
            await asyncio.gather(*pipes, return_exceptions=True)
            if origin_writer is not None:
                origin_writer.close()
            writer.close()


class BenchTests(IsolatedAsyncioTestCase):
    async def execute(self, *, stall=False, stall_at_flow=None, station="127.0.0.1", deadline="8"):
        relay = Relay(stall, stall_at_flow)
        socket = await asyncio.start_server(relay.accept, "127.0.0.1", 0)
        args = HARNESS.options([
            "--proxy", "127.0.0.1", "--lan", "127.0.0.1", "--station", station,
            "--port", str(socket.sockets[0].getsockname()[1]), "--pace-ms", "0", "--size", "98304",
            "--slow-size", "8192", "--slow-delay-ms", "10", "--warmup-ms", "65", "--gap-ms", "15",
            "--interactive-ms", "14", "--heartbeat-ms", "9", "--quiet-keepalive-ms", "70",
            "--deadline", deadline, "--fresh-wait-ms", "50",
        ])
        output = StringIO()
        error = None
        async with socket:
            try:
                with redirect_stdout(output):
                    try:
                        await HARNESS.Bench(args).run()
                    except (asyncio.TimeoutError, OSError, asyncio.IncompleteReadError) as raised:
                        error = raised
            finally:
                remaining = tuple(relay.tasks)
                for task in remaining:
                    task.cancel()
                await asyncio.gather(*remaining, return_exceptions=True)
        return [json.loads(line) for line in output.getvalue().splitlines()], error, relay.connects

    async def test_all_flows_preserve_data_and_identity_when_bulk_flow_changes(self):
        events, error, connects = await self.execute()
        self.assertIsNone(error)
        self.assertEqual(connects, 25)
        connections = events[0]["connections"]
        self.assertEqual([item["flow"] for item in connections], list(range(24)))
        self.assertEqual(len({tuple(item["origin_source"]) for item in connections}), 24)
        bulk = [event for event in events if event["event"] == "bulk"]
        self.assertEqual([(event["flow"], event["direction"]) for event in bulk],
                         [(22, "download"), (23, "download"), (22, "upload"), (23, "upload")])
        for event in bulk:
            self.assertGreater(event["transfer_seconds"], 0)
            self.assertLess(event["transfer_seconds"], event["request_seconds"])
            self.assertGreater(event["interactive"]["rtt_samples"], 0)
            self.assertGreater(event["heartbeat"]["rtt_samples"], 0)
        activity = next(item for item in events if item["event"] == "activity")
        self.assertGreater(activity["quiet_keepalives_verified"], 0)
        self.assertGreater(activity["heartbeat"]["max_complete_interresponse_ms"], 0)
        survivors = next(item for item in events if item["event"] == "survivors")
        self.assertEqual(survivors["verified"], 24)
        for direction in ("upload", "download"):
            self.assertEqual(len({item[direction + "_sha256"] for item in survivors["results"]}), 24)
        self.assertGreater(survivors["slow_verified_upload_bytes"], 0)
        fresh = next(item for item in events if item["event"] == "fresh")
        self.assertEqual(fresh["flow"], 24)
        self.assertEqual(fresh["origin_source"][0], "127.0.0.1")
        self.assertEqual(events[-1]["event"], "complete")

    async def test_wrong_origin_source_fails_early(self):
        events, error, _ = await self.execute(station="127.0.0.2")
        self.assertIsNotNone(error)
        self.assertEqual(events[-1]["event"], "failed")
        self.assertEqual(events[-1]["rejected_sources"], ["127.0.0.1"])
        self.assertEqual(events[-1]["connected"], [])

    async def test_socks_stall_is_bounded(self):
        events, error, _ = await self.execute(stall=True, deadline="0.1")
        self.assertIsInstance(error, asyncio.TimeoutError)
        self.assertEqual(events[-1]["stage"], "establish")

    async def test_stalled_open_flow_cleans_up_all_sockets(self):
        events, error, connects = await self.execute(stall_at_flow=22, deadline="0.6")
        self.assertIsInstance(error, asyncio.TimeoutError)
        self.assertEqual(connects, 24)
        self.assertEqual(events[-1]["stage"], "flow 22 download")
        self.assertEqual(len(events[-1]["connected"]), 24)

    async def execute_adaptive(self, *, scenario="live", extra=(), subprocess=False, **relay_options):
        with TemporaryDirectory() as work:
            trace = Path(work) / "monitor.log"
            trace.touch()
            relay = Relay(trace=trace if scenario != "idle" else None, **relay_options)
            server = await asyncio.start_server(relay.accept, "127.0.0.1", 0)
            argv = [
                "--proxy", "127.0.0.1", "--lan", "127.0.0.1", "--station", "127.0.0.1",
                "--port", str(server.sockets[0].getsockname()[1]), "--pace-ms", "0", "--scenario", scenario,
                "--connections", "32", "--idle-seconds", "0.06", "--deadline", "8",
                "--trace-timeout", "0.7", "--phase-timeout", "4", "--receive-buffer", "65536",
                *(("--uart-log", str(trace)) if scenario != "idle" else ()), *extra,
            ]
            snapshots = asyncio.create_task(relay.snapshots()) if relay.trace else None
            output = StringIO()
            error = None
            async with server:
                try:
                    if subprocess:
                        process = await asyncio.create_subprocess_exec(
                            sys.executable, "-B", HARNESS.__file__, *argv,
                            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                        )
                        stdout, stderr = await asyncio.wait_for(process.communicate(), 10)
                        output.write(stdout.decode())
                        if process.returncode:
                            error = RuntimeError(stderr.decode())
                    else:
                        with redirect_stdout(output):
                            try:
                                await HARNESS.run_bench(HARNESS.options(argv))
                            except (TimeoutError, OSError, EOFError, ValueError) as raised:
                                error = raised
                finally:
                    tasks = tuple(relay.tasks) + ((snapshots,) if snapshots else ())
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
            return [json.loads(line) for line in output.getvalue().splitlines()], error, relay.connects

    async def test_live_requires_grant_peak_release_then_same_socket_bytes_and_fin(self):
        events, error, connects = await self.execute_adaptive(extra=("--splice", "require"))
        self.assertIsNone(error)
        self.assertEqual(connects, 2)
        for flow, direction in enumerate(("upload", "download")):
            rows = {event["event"]: event for event in events if event.get("flow") == flow}
            before, after = rows["base"]["record"], rows["release_verified"]["record"]
            grant = rows["grant_verified"]["grant"]
            self.assertEqual((before["id"], after["id"]), (grant["id"], grant["id"]))
            self.assertEqual(grant["port"], rows["connect"]["client_source"][1])
            self.assertEqual(grant["dir"], direction)
            self.assertEqual(after["block"], grant["block"])
            self.assertGreater(rows["grant_verified"]["peak"]["queued"], grant["base"])
            self.assertEqual(rows["release_verified"]["verified_bytes"], 1024 * 1024)
            self.assertEqual(rows["release_verified"]["bank"]["used"], 0)
            self.assertLess(after["observed_s"], rows["same_socket_probe"]["request_started_s"])
            self.assertLess(rows["same_socket_probe"]["confirmed_s"], rows["fin"]["fin_s"])
        self.assertEqual(events[-1]["event"], "complete")

    async def test_live_rejects_missing_peak(self):
        events, error, _ = await self.execute_adaptive(omit="peak", extra=("--direction", "download"))
        self.assertIsInstance(error, TimeoutError)
        self.assertIn("download peak", events[-1]["error"])

    async def test_live_rejects_peak_from_recycled_lease_on_same_socket(self):
        events, error, _ = await self.execute_adaptive(stale_peak=True, extra=("--direction", "download"))
        self.assertIsInstance(error, ValueError)
        self.assertIn("outside the first lease", events[-1]["error"])

    async def test_live_rejects_release_from_other_connection(self):
        events, error, _ = await self.execute_adaptive(substitute=True, extra=("--direction", "download"))
        self.assertIsInstance(error, TimeoutError)
        self.assertIn("download release", events[-1]["error"])

    async def test_live_rejects_corruption_even_with_adaptive_trace(self):
        events, error, _ = await self.execute_adaptive(corrupt=True, extra=("--direction", "download"))
        self.assertIsInstance(error, ValueError)
        self.assertIn("payload or receipt mismatch", events[-1]["error"])

    async def test_idle_uses_each_original_socket_at_requested_capacity(self):
        events, error, connects = await self.execute_adaptive(scenario="idle")
        self.assertIsNone(error)
        self.assertEqual(connects, 33)
        probes = [row for row in events if row["event"] == "idle_verified"]
        self.assertEqual({row["flow"] for row in probes}, set(range(32)))
        self.assertEqual(len({row["upload_sha256"] for row in probes}), 32)
        self.assertEqual(len({row["download_sha256"] for row in probes}), 32)

    async def test_contention_checks_base_receipt_before_reusing_the_same_block(self):
        events, error, _ = await self.execute_adaptive(
            scenario="contention", pressure=True, subprocess=True,
            extra=("--pool-blocks", "1", "--size", "1048576", "--trace-timeout", "2"),
        )
        self.assertIsNone(error, events[-1])
        rows = {event["event"]: event for event in events}
        base = rows["competitor_base_verified"]
        reuse = rows["block_reused"]
        self.assertGreater(base["download_verified_bytes"], 0)
        self.assertLess(base["confirmed_s"], reuse["returned"]["observed_s"])
        self.assertEqual(reuse["returned"]["block"], reuse["granted"]["block"])
        self.assertNotEqual(reuse["returned"]["id"], reuse["granted"]["id"])
        self.assertEqual(rows["bank_balanced"]["grants"], 2)

    async def test_stalled_ack_checks_opposite_progress_and_fresh_connect(self):
        events, error, connects = await self.execute_adaptive(
            scenario="stalled", pressure=True, force_timeout=True,
            extra=("--pool-blocks", "1", "--size", "1048576", "--fault-timeout", "3", "--reverse-progress"),
        )
        self.assertIsNone(error, events[-1])
        self.assertEqual(connects, 2)
        rows = {event["event"]: event for event in events}
        self.assertGreater(rows["reverse_progress"]["verified_bytes"], 0)
        self.assertEqual(rows["fault_observed"]["flow"], 0)
        self.assertEqual(rows["recovery"]["flow"], 1)
        self.assertEqual(rows["bank_balanced"]["returns"], 1)

    async def test_stalled_ack_rejects_timeout_after_the_block_returned(self):
        events, error, _ = await self.execute_adaptive(
            scenario="stalled", pressure=True, force_timeout="after_release",
            extra=("--pool-blocks", "1", "--size", "1048576", "--fault-timeout", "3"),
        )
        self.assertIsInstance(error, ValueError)
        self.assertIn("stalled lease returned before its timeout", events[-1]["error"])

    async def test_bank_rejects_unread_snapshot_from_before_phase_boundary(self):
        with TemporaryDirectory() as work:
            path = Path(work) / "monitor.log"
            path.touch()
            args = HARNESS.options([
                "--proxy", "127.0.0.1", "--lan", "127.0.0.1", "--station", "127.0.0.1",
                "--scenario", "live", "--uart-log", str(path), "--trace-timeout", ".1",
            ])
            bench = HARNESS.AdaptiveBench(args)
            bench.trace = HARNESS.Trace(path, lambda *args, **kwargs: None)
            try:
                # The balanced sample predates the boundary but has yet to be read.
                Relay(trace=path).record("TAILTEC SOCKS TX BANK total=8 free=8 used=0 takes=0 returns=0 ms=1")
                with self.assertRaisesRegex(TimeoutError, "final balanced bank snapshot"):
                    await bench.bank("final")
            finally:
                bench.trace.file.close()


if __name__ == "__main__":
    import unittest

    unittest.main()
