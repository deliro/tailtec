"""Loopback and clock tests for continuous two-way SOCKS5 load."""

import asyncio
from contextlib import redirect_stdout
from datetime import datetime, timezone
from importlib.util import module_from_spec, spec_from_file_location
from io import BytesIO, StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
from test_socks_throughput import Relay

SPEC = spec_from_file_location("socks_saturation", HERE / "socks-saturation.py")
SATURATION = module_from_spec(SPEC)
SPEC.loader.exec_module(SATURATION)


def utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def config(**fields):
    return {
        "event": "configuration", "proxy": "127.0.0.1", "lan": "127.0.0.1", "socks_port": 1080,
        "duration": 120, "held_every": 20, "recover_every": 30, "held_timeout": 4,
        "recovery_timeout": 6, "browser_timeout": 2, "transfer_timeout": 5, **fields,
    }


class Recorder:
    def __init__(self):
        self.rows = []

    def write(self, event, **fields):
        self.rows.append({"event": event, **fields})


class CommandLineTests(TestCase):
    def test_saturation_events_use_the_command_line_event_loop(self):
        async def lane(runner, _name, state):
            runner.change_activity(state, 1)
            await runner.stop.wait()
            runner.change_activity(state, -1)
            state.totals["verified_bytes"] = state.size

        with TemporaryDirectory() as directory, redirect_stdout(StringIO()):
            journal = Path(directory) / "saturation.jsonl"
            args = [
                "--proxy", "127.0.0.1", "--lan", "127.0.0.1", "--station", "127.0.0.2",
                "--journal", str(journal), "--duration", "0.25",
                "--upload-flows", "1", "--download-flows", "1", "--min-lane-occupancy", "0.01",
            ]
            with patch.object(SATURATION.Saturation, "lane", lane), patch.object(SATURATION.THROUGHPUT, "emit"):
                status = SATURATION.main(args)
            rows = [json.loads(line) for line in journal.read_text().splitlines()]

        self.assertEqual(status, 0)
        self.assertEqual(rows[-1]["stop_reason"], "duration_complete")
        self.assertFalse(any(row["event"] == "worker_error" for row in rows))


class ScheduleTests(TestCase):
    def setUp(self):
        self.origin = 1760000000
        self.recorder = Recorder()
        self.watcher = SATURATION.Endurance(BytesIO(), 3)
        for event in (config(), {"event": "first_probe", "ok": True, "verified_wall_epoch_s": self.origin,
                                "verified_monotonic_s": -18000}, {"event": "soak_started"}):
            self.watcher.consume(event, None, None)

    def operation(self, name, elapsed, scheduled=None):
        self.watcher.consume({
            "event": "operation_started", "operation": name,
            "scheduled_elapsed_s": elapsed if scheduled is None else scheduled,
            "wall_time": utc(self.origin + elapsed), "monotonic_s": 99_999_999,
        }, {"upload": 0, "download": 0}, self.recorder)

    def finish(self, name, elapsed):
        self.watcher.consume({"event": name, "ok": True, "wall_time": utc(self.origin + elapsed)},
                             None, self.recorder)

    def reserve(self, elapsed):
        return self.watcher.reserved(self.origin + elapsed, 2)

    def test_schedule_uses_utc_and_only_reserves_held_and_recovery(self):
        self.operation("mixed", 5)
        self.assertEqual(self.reserve(6), ())
        self.assertEqual(self.reserve(17.9), ())
        self.assertEqual(self.reserve(18), ("held_scheduled",))
        self.operation("held", 20)
        self.assertEqual(self.reserve(20), ("held_running",))
        self.finish("held", 21)
        self.assertEqual(self.reserve(22), ())
        self.assertEqual(self.reserve(28), ("diagnostic_wifi_recovery_scheduled",))
        self.operation("diagnostic_wifi_recovery", 30)
        self.assertEqual(self.reserve(35), ("diagnostic_wifi_recovery_running",))
        self.assertEqual(self.reserve(38.5), ("held_scheduled",))

    def test_known_browser_can_delay_reservation_but_pause_is_bounded(self):
        self.operation("browser", 13)
        self.assertEqual(self.reserve(14), ())
        self.assertEqual(self.reserve(18), ("held_scheduled",))
        self.assertIn("held_scheduled", self.reserve(26))
        self.finish("browser", 29)
        self.assertIn("held_scheduled", self.reserve(31))
        self.assertNotIn("held_scheduled", self.reserve(37))

    def test_recovery_keeps_coincident_held_slot_reserved_through_handoff(self):
        self.watcher.consume(config(recover_every=20, recovery_timeout=60), None, None)
        self.assertEqual(self.reserve(18), ("held_scheduled", "diagnostic_wifi_recovery_scheduled"))
        self.operation("diagnostic_wifi_recovery", 20)
        self.assertEqual(self.reserve(34), ("held_scheduled", "diagnostic_wifi_recovery_running"))
        self.finish("diagnostic_wifi_recovery", 35)
        self.assertEqual(self.reserve(35.1), ("held_scheduled",))
        self.operation("held", 35.2, scheduled=20)
        self.assertEqual(self.reserve(35.3), ("held_running",))
        self.finish("held", 37)
        self.assertEqual(self.reserve(37), ())

    def test_late_attach_reserves_overdue_held_slot_blocked_by_browser(self):
        self.operation("browser", 19)
        self.assertEqual(self.reserve(26), ("held_scheduled",))
        self.finish("browser", 27)
        self.assertEqual(self.reserve(27.1), ("held_scheduled",))

    def test_partial_line_is_processed_once_on_completion(self):
        packet = json.dumps({"event": "operation_started", "operation": "held",
                             "scheduled_elapsed_s": 20, "wall_time": utc(self.origin + 20)}).encode()
        follower = self.watcher
        follower.stream = BytesIO(packet)
        self.assertTrue(follower.read({}, self.recorder))
        self.assertFalse(self.recorder.rows)
        follower.stream.seek(0, 2)
        follower.stream.write(b"\n")
        follower.stream.seek(0)
        self.assertTrue(follower.read({}, self.recorder))
        self.assertTrue(follower.read({}, self.recorder))
        self.assertEqual(len(self.recorder.rows), 1)
        self.assertEqual(self.reserve(20), ("held_running",))

    def test_eligible_occupancy_excludes_reserved_wall(self):
        state = SATURATION.Direction(2, 128, 0)
        state.change(0, 2)
        state.change(3, -2)
        state.reserved = True
        state.change(8, 2)
        state.reserved = False
        item = state.snapshot(10, wall=10, eligible=5)
        self.assertEqual(item["active_wall_s"], 5)
        self.assertEqual(item["lane_occupancy_fraction"], 0.5)
        self.assertEqual(item["eligible_active_wall_s"], 5)
        self.assertEqual(item["eligible_lane_occupancy_fraction"], 1)

    def test_evicted_history_is_unknown_but_keeps_latest_prior_counts(self):
        activity = SATURATION.Activity(limit=2)
        activity.record(1, {"upload": 1})
        activity.record(2, {"upload": 2})
        activity.record(3, {"upload": 0})
        self.assertIsNone(activity.at(0.9))
        self.assertEqual(activity.at(1.5), {"upload": 1})
        self.assertEqual(activity.at(2.5), {"upload": 2})
        self.assertEqual(activity.at(3), {"upload": 0})


class FinalDrainTests(IsolatedAsyncioTestCase):
    async def run_drain_case(self, starts_after_close):
        journal = BytesIO()
        endurance = SATURATION.Endurance(journal, lateness=3)
        origin = time.time() - 26
        for event in (config(), {"event": "first_probe", "ok": True, "verified_wall_epoch_s": origin},
                      {"event": "soak_started"}):
            endurance.consume(event, None, None)
        options = SimpleNamespace(duration=0.25, progress_every=1, drain=0.25, min_lane_occupancy=0.8,
                                  upload_flows=1, download_flows=1, upload_kib=1, download_kib=1)
        recorder = Recorder()
        upload_closed = asyncio.Event()

        def append_held_results():
            position = journal.tell()
            journal.seek(0, 2)
            started = datetime.now(timezone.utc).isoformat()
            journal.write(json.dumps({"event": "operation_started", "operation": "held",
                                      "scheduled_elapsed_s": 20, "wall_time": started}).encode() + b"\n")
            journal.write(json.dumps({"event": "held", "ok": True,
                                      "wall_time": datetime.now(timezone.utc).isoformat()}).encode() + b"\n")
            journal.seek(position)

        class DelayedCleanup(SATURATION.Saturation):
            async def lane(self, name, state):
                self.change_activity(state, 1)
                await self.stop.wait()
                if name == "download":
                    await upload_closed.wait()
                    if not starts_after_close:
                        append_held_results()
                self.change_activity(state, -1)
                state.totals["verified_bytes"] = state.size
                if name == "upload":
                    upload_closed.set()
                elif starts_after_close:
                    append_held_results()

        status = await DelayedCleanup(options, recorder, endurance).run()
        return status, recorder.rows

    async def test_final_drain_retains_overlap_when_start_and_finish_arrive_together(self):
        status, rows = await self.run_drain_case(starts_after_close=False)
        self.assertEqual(status, 1)
        start = next(row for row in rows if row["event"] == "endurance_operation_started")
        self.assertEqual(start["bulk_in_flight"], {"upload": 0, "download": 1})
        self.assertTrue(any(row["event"] == "endurance_operation_finished" for row in rows))
        self.assertEqual(rows[-1]["reserved_starts_observed_with_bulk"], 1)
        self.assertIn("reserved_start_observed_with_bulk", rows[-1]["anomalies"])

    async def test_final_drain_records_no_overlap_when_operation_starts_after_close(self):
        status, rows = await self.run_drain_case(starts_after_close=True)
        self.assertEqual(status, 0)
        start = next(row for row in rows if row["event"] == "endurance_operation_started")
        self.assertEqual(start["bulk_in_flight"], {"upload": 0, "download": 0})
        self.assertEqual(rows[-1]["reserved_starts_observed_with_bulk"], 0)


class LoopbackTests(IsolatedAsyncioTestCase):
    async def execute(self, *, trailing=None, extra_args=()):
        relay = Relay(trailing=trailing)
        server = await asyncio.start_server(relay.accept, "127.0.0.1", 0)
        args = SATURATION.parse_args([
            "--proxy", "127.0.0.1", "--lan", "127.0.0.1", "--station", "127.0.0.2",
            "--port", str(server.sockets[0].getsockname()[1]), "--journal", "not-written.jsonl",
            "--download-flows", "2", "--upload-flows", "1", "--upload-kib", "32", "--download-kib", "64",
            "--duration", "0.6", "--deadline", "0.15", "--drain", "0.1", "--retry-delay", "0.1",
            "--progress-every", "0.25", *extra_args,
        ])
        args.station = args.lan
        args.mode = "wall"
        args.pace_ms = 0
        recorder = Recorder()
        started = time.monotonic()
        try:
            with patch.object(SATURATION.THROUGHPUT, "emit", recorder.write):
                result = await SATURATION.Saturation(args, recorder, None).run()
        finally:
            server.close()
            for task in relay.tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*relay.tasks, return_exceptions=True)
            for writer in relay.writers:
                writer.transport.abort()
            await asyncio.gather(*(writer.wait_closed() for writer in relay.writers), return_exceptions=True)
            await server.wait_closed()
        return result, recorder.rows, time.monotonic() - started

    async def test_rolling_lanes_verify_both_directions_and_report_full_wall(self):
        status, rows, _ = await self.execute()
        self.assertEqual(status, 0)
        final = rows[-1]
        self.assertEqual(final["stop_reason"], "duration_complete")
        self.assertGreaterEqual(final["wall_s"], 0.6)
        for direction, item in final["directions"].items():
            self.assertGreater(item["ok"], 1, direction)
            self.assertEqual(item["verified_bytes"], item["ok"] * item["bytes_per_flow"])
            self.assertEqual(item["active_now"], 0)
            self.assertAlmostEqual(item["full_wall_mbps"], item["verified_bytes"] * 8e-6 / final["wall_s"], delta=0.2)
            self.assertGreater(item["lane_occupancy_fraction"], 0.6)
            self.assertGreaterEqual(item["eligible_lane_occupancy_fraction"], 0.8)
            self.assertEqual(item["eligible_lane_occupancy_fraction"], item["lane_occupancy_fraction"])
        progress = [row for row in rows if row["event"] == "progress"]
        self.assertGreaterEqual(len(progress), 2)
        self.assertTrue(any(all(item["active_now"] for item in row["directions"].values()) for row in progress))

    async def test_receiver_evidence_requires_actual_time_overlap(self):
        runner = SATURATION.Saturation(None, Recorder(), None)
        upload, download = SATURATION.Direction(1, 128, 0), SATURATION.Direction(1, 256, 0)
        runner.directions = {"upload": upload, "download": download}
        runner.verify_overlap("upload", upload, {"origin_first_byte_monotonic_s": 2,
                                                "origin_last_byte_monotonic_s": 4})
        overlap = runner.verify_overlap("download", download, {"client_first_byte_monotonic_s": 3,
                                                               "client_last_byte_monotonic_s": 5})
        self.assertEqual(overlap, 1000)
        self.assertEqual(download.totals["completions_overlapping_verified_other_direction"], 1)
        self.assertEqual(runner.verify_overlap("download", download, {"client_first_byte_monotonic_s": 4,
                                                                     "client_last_byte_monotonic_s": 5}), 0)

    async def test_occupancy_threshold_is_part_of_acceptance(self):
        status, rows, _ = await self.execute(extra_args=("--min-lane-occupancy", "1"))
        self.assertEqual(status, 1)
        final = rows[-1]
        self.assertTrue(final["underloaded_directions"])
        self.assertEqual(final["anomalies"], [])
        self.assertTrue(all(item["verified_bytes"] for item in final["directions"].values()))

    async def test_eof_fault_counts_observed_bytes_and_limits_retries(self):
        status, rows, elapsed = await self.execute(
            trailing=("download", "withhold_eof"),
            extra_args=("--failure-limit", "2", "--duration", "10"),
        )
        self.assertEqual(status, 1)
        self.assertLess(elapsed, 2)
        final = rows[-1]
        self.assertIn(final["stop_reason"],
                      {"download_consecutive_failure_limit", "upload_consecutive_failure_limit"})
        download = final["directions"]["download"]
        self.assertEqual(download["verified_bytes"], 0)
        self.assertGreater(download["observed_receiver_bytes"], 0)
        self.assertEqual(download["observed_receiver_bytes"], download["unverified_receiver_bytes"])
        self.assertLessEqual(download["attempted"], 4)

    async def test_stop_retires_only_unfinished_flows_and_keeps_partial_evidence(self):
        status, rows, elapsed = await self.execute(
            trailing=("download", "withhold_eof"), extra_args=("--deadline", "10", "--duration", "0.3"),
        )
        self.assertEqual(status, 1)
        self.assertLess(elapsed, 2)
        final = rows[-1]
        self.assertEqual(final["stop_reason"], "duration_complete")
        download = final["directions"]["download"]
        self.assertEqual((download["attempted"], download["retired"], download["failed"]), (2, 2, 0))
        self.assertGreater(download["observed_receiver_bytes"], 0)
