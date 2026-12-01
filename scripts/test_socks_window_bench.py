"""Loopback regression tests for the adaptive SOCKS5 measurement."""

import asyncio
from contextlib import redirect_stdout
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
import json
from pathlib import Path
from unittest import IsolatedAsyncioTestCase

SPEC = spec_from_file_location("socks_window_bench", Path(__file__).with_name("socks-window-bench.py"))
HARNESS = module_from_spec(SPEC)
SPEC.loader.exec_module(HARNESS)


class Relay:
    def __init__(self, stall=False, stall_at_flow=None):
        self.stall = stall
        self.stall_at_flow = stall_at_flow
        self.connects = 0
        self.tasks = set()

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
            if self.stall:
                await reader.read()
                return
            origin_reader, origin_writer = await asyncio.open_connection("127.0.0.1", int.from_bytes(request[8:], "big"))
            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            await writer.drain()

            async def pipe(source, sink, stall_after_ready=False):
                while True:
                    chunk = await source.read(4096)
                    if not chunk:
                        sink.write_eof()
                        return
                    await asyncio.sleep(0.001)
                    sink.write(chunk)
                    await sink.drain()
                    if stall_after_ready:
                        await asyncio.Future()

            pipes = [asyncio.create_task(pipe(reader, origin_writer)),
                     asyncio.create_task(pipe(origin_reader, writer, flow == self.stall_at_flow))]
            await asyncio.gather(*pipes)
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


if __name__ == "__main__":
    import unittest

    unittest.main()
