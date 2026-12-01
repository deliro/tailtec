"""Loopback tests for the directional SOCKS5 throughput sweep."""

import asyncio
from contextlib import redirect_stdout
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
import json
from pathlib import Path
from unittest import IsolatedAsyncioTestCase


SPEC = spec_from_file_location("socks_throughput", Path(__file__).with_name("socks-throughput.py"))
HARNESS = module_from_spec(SPEC)
SPEC.loader.exec_module(HARNESS)


class Relay:
    def __init__(self, fault=None, trailing=None):
        self.fault = fault
        self.trailing = trailing
        self.tasks = []
        self.writers = []

    def accept(self, reader, writer):
        self.tasks.append(asyncio.create_task(self.serve(reader, writer)))
        self.writers.append(writer)

    async def serve(self, reader, writer):
        origin = None
        upstream = None
        try:
            assert await reader.readexactly(3) == b"\x05\x01\x00"
            writer.write(b"\x05\x00")
            await writer.drain()
            request = await reader.readexactly(10)
            assert request[:8] == b"\x05\x01\x00\x01\x7f\x00\x00\x01"
            source, origin = await asyncio.open_connection("127.0.0.1", int.from_bytes(request[8:], "big"))
            self.writers.append(origin)
            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            await writer.drain()
            header = await reader.readexactly(HARNESS.HEADER.size)
            _, flow = HARNESS.HEADER.unpack(header)
            origin.write(header)
            await origin.drain()
            ready = await source.read(1)
            if not ready:
                return
            writer.write(ready)
            await writer.drain()
            if self.fault and flow == 0:
                chunk = await source.readexactly(1024)
                if self.fault == "corrupt":
                    writer.write(bytes([chunk[0] ^ 1]) + chunk[1:])
                    await writer.drain()
                else:
                    writer.write(chunk)
                    await writer.drain()
                    if self.fault == "stall":
                        await reader.read()
                    return
            trailing_direction, delivery = self.trailing if flow == 0 and self.trailing else (None, None)
            upstream = asyncio.create_task(self.pipe(
                reader, origin, delivery if trailing_direction == "upload" else None,
            ))
            await self.pipe(source, writer, delivery if trailing_direction == "download" else None)
            await upstream
        finally:
            if upstream is not None:
                upstream.cancel()
                await asyncio.gather(upstream, return_exceptions=True)
            if origin is not None:
                origin.close()
            writer.close()

    @staticmethod
    async def pipe(source, sink, trailing=None):
        if trailing == "combined":
            received = await source.read()
            sink.write(received + b"extra")
            await sink.drain()
        else:
            while chunk := await source.read(4096):
                sink.write(chunk)
                await sink.drain()
            if trailing == "split":
                # Deliver the suffix after the declared message can be read.
                await asyncio.sleep(0.02)
                sink.write(b"extra")
                await sink.drain()
            if trailing == "withhold_eof":
                await asyncio.Future()
        sink.write_eof()


class ThroughputTests(IsolatedAsyncioTestCase):
    async def execute(self, *overrides, fault=None, trailing=None, wrong_source=False):
        relay = Relay(fault, trailing)
        server = await asyncio.start_server(relay.accept, "127.0.0.1", 0)
        args = HARNESS.options_from([
            "--proxy", "127.0.0.1", "--lan", "127.0.0.1", "--station", "127.0.0.2",
            "--port", str(server.sockets[0].getsockname()[1]), "--label", "loopback",
            "--cooloff", "0", "--deadline", "2", "--kib", "16", *overrides,
        ])
        if not wrong_source:
            args.station = args.lan
        output = StringIO()
        try:
            with redirect_stdout(output):
                complete = await HARNESS.run(args)
        finally:
            server.close()
            for task in relay.tasks:
                if not task.done():
                    task.cancel()
            results = await asyncio.gather(*relay.tasks, return_exceptions=True)
            for writer in relay.writers:
                writer.transport.abort()
            await asyncio.gather(*(writer.wait_closed() for writer in relay.writers), return_exceptions=True)
            await server.wait_closed()
        for result in results:
            if isinstance(result, BaseException) and not isinstance(result, asyncio.CancelledError):
                raise result
        return complete, [json.loads(line) for line in output.getvalue().splitlines()]

    async def test_matrix_verifies_all_flows_and_preserves_timing(self):
        counts = (1, 4, 8, 16, 24)
        for mode in ("wall", "held"):
            with self.subTest(mode=mode):
                complete, journal = await self.execute("--mode", mode)
                self.assertTrue(complete)
                waves = [row for row in journal if row["event"] == "wave_finished"]
                self.assertEqual([(row["flows"], row["direction"]) for row in waves],
                                 [(count, direction) for count in counts for direction in ("upload", "download")])
                hashes = set()
                for row in waves:
                    count = row["flows"]
                    self.assertEqual((row["ok"], row["ready"], row["origins_identified"]), (count,) * 3)
                    self.assertEqual(row["verified_bytes"], count * 16384)
                    self.assertEqual(row["observed_receiver_bytes"], row["verified_bytes"])
                    self.assertGreater(row["wall_mbps"], 0)
                    self.assertEqual(len({flow["origin_source_port"] for flow in row["results"]}), count)
                    receiver, sender = ("origin", "client") if row["direction"] == "upload" else ("client", "origin")
                    for flow in row["results"]:
                        digest = flow["sha256_expected"]
                        self.assertNotIn(digest, hashes)
                        hashes.add(digest)
                        self.assertEqual(flow["origin_peer"], "127.0.0.1")
                        self.assertEqual(flow[receiver + "_sha256"], digest)
                        self.assertEqual(flow[sender + "_receipt_sha256"], digest)
                        first = flow[receiver + "_first_byte_monotonic_s"]
                        self.assertLessEqual(first, flow[receiver + "_last_byte_monotonic_s"])
                        if mode == "held":
                            self.assertLessEqual(row["released_monotonic_s"], first)
                    if mode == "held":
                        self.assertGreaterEqual(row["release_mbps"], row["wall_mbps"])
                    else:
                        self.assertIsNone(row["release_mbps"])

    async def test_incomplete_or_corrupt_flow_keeps_other_results_and_counts(self):
        for fault, error, received in (
            ("stall", "TimeoutError", 1024),
            ("truncate", "EOFError", 1024),
            ("corrupt", "ValueError", 16384),
        ):
            with self.subTest(fault=fault):
                complete, journal = await self.execute(
                    "--direction", "download", "--flows", "2", "--deadline", "1", fault=fault,
                )
                self.assertFalse(complete)
                wave, summary = journal[-2:]
                self.assertEqual((wave["ok"], summary["failed"]), (1, 1))
                self.assertEqual(wave["verified_bytes"], 16384)
                self.assertEqual(wave["observed_receiver_bytes"], 16384 + received)
                flow = wave["results"][0]
                self.assertEqual(flow["client_received_bytes"], received)
                self.assertEqual(flow["client_error"]["stage"], "receive_body")
                self.assertEqual(flow["client_error"]["type"], error)

    async def test_valid_prefix_with_trailing_bytes_is_rejected(self):
        for direction, reverse_direction, receiver, sender in (
            ("upload", "download", "origin", "client"),
            ("download", "upload", "client", "origin"),
        ):
            for item, end, wire_direction, digest_field in (
                ("body", receiver, direction, receiver + "_sha256"),
                ("receipt", sender, reverse_direction, sender + "_receipt_sha256"),
            ):
                for delivery in ("combined", "split"):
                    with self.subTest(direction=direction, item=item, delivery=delivery):
                        complete, journal = await self.execute(
                            "--direction", direction, "--flows", "2", "--kib", "129",
                            trailing=(wire_direction, delivery),
                        )
                        self.assertFalse(complete)
                        wave, summary = journal[-2:]
                        self.assertEqual((wave["ok"], summary["failed"]), (1, 1))
                        self.assertEqual(wave["verified_bytes"], 129 * 1024)
                        self.assertEqual(wave["observed_receiver_bytes"], 2 * 129 * 1024)
                        flow = wave["results"][0]
                        self.assertEqual(flow[digest_field], flow["sha256_expected"])
                        error = flow[end + "_error"]
                        self.assertEqual(error["stage"], f"receive_{item}_end")
                        self.assertEqual(error["detail"], f"unexpected bytes after {item}")

    async def test_full_body_without_eof_times_out(self):
        complete, journal = await self.execute(
            "--direction", "download", "--flows", "1", "--deadline", "1",
            trailing=("download", "withhold_eof"),
        )
        self.assertFalse(complete)
        wave = journal[-2]
        self.assertEqual(wave["verified_bytes"], 0)
        flow = wave["results"][0]
        self.assertEqual(flow["client_received_bytes"], 16384)
        self.assertEqual(flow["client_sha256"], flow["sha256_expected"])
        self.assertEqual(flow["client_error"]["stage"], "receive_body_end")
        self.assertEqual(flow["client_error"]["type"], "TimeoutError")

    async def test_held_wave_rejects_wrong_source_before_release(self):
        complete, journal = await self.execute("--flows", "1", "--mode", "held", wrong_source=True)
        self.assertFalse(complete)
        self.assertEqual(journal[-1]["event"], "summary")
        for row in (event for event in journal if event["event"] == "wave_finished"):
            self.assertEqual(row["rejected_origin_sources"], {"127.0.0.1": 1})
            self.assertEqual((row["ok"], row["ready"], row["origins_identified"]), (0, 0, 0))
            self.assertEqual(row["results"][0]["client_error"]["stage"], "origin_ready")
            self.assertIsNone(row["released_monotonic_s"])
