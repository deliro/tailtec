"""Regression tests for the SOCKS full-duplex hold harness."""

import asyncio
import hashlib
import importlib.util
from pathlib import Path
import unittest


SPEC = importlib.util.spec_from_file_location("socks_hold", Path(__file__).with_name("socks-hold.py"))
HARNESS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HARNESS)


class BackpressuredStream:
    def __init__(self):
        self.data = b""
        self.written = asyncio.Event()
        self.reading = asyncio.Event()

    def write(self, data):
        self.data = data
        self.written.set()

    async def drain(self):
        await self.reading.wait()

    async def readexactly(self, size):
        self.reading.set()
        await self.written.wait()
        return self.data[:size]


class HoldTransferTests(unittest.IsolatedAsyncioTestCase):
    async def test_bidirectional_writers_can_drain_under_backpressure(self):
        outbound = BackpressuredStream()
        inbound = BackpressuredStream()
        up = b"u" * (4 * 1024 * 1024)
        down = b"d" * len(up)
        hashes = await asyncio.wait_for(asyncio.gather(
            HARNESS.transfer(inbound, outbound, up, down),
            HARNESS.transfer(outbound, inbound, down, up),
        ), 1)
        self.assertEqual(hashes, [hashlib.sha256(down).hexdigest(), hashlib.sha256(up).hexdigest()])


if __name__ == "__main__":
    unittest.main()
