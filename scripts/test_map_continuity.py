"""Test the hardware evidence rules without serial or network access."""

import importlib.util
from io import BytesIO
import json
from pathlib import Path
import socket
import sys
from threading import Event, Thread
from types import SimpleNamespace
import unittest


def load(filename, name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


CONTINUITY = load("map-continuity.py", "map_continuity")
REPLAY = CONTINUITY.REPLAY


def event(event_name, when, **fields):
    return dict(event=event_name, monotonic_s=when, **fields)


def uart(kind, when, **fields):
    return event("uart", when, kind=kind, **fields)


def observed(name, when):
    return event(name, when + 0.01, observed_monotonic_s=when)


def heartbeat(flow, sequence, start, end):
    return event("held_heartbeat", end + 0.01, flow=flow, sequence=sequence,
                 origin_connection=flow + 100, started_monotonic_s=start, verified_monotonic_s=end)


def fresh(sequence, start, end, *, ok=True):
    return event("fresh_probe", end + 0.01, attempt=sequence, ok=ok,
                 started_monotonic_s=start, finished_monotonic_s=end)


def ordered(rows):
    return sorted(rows, key=lambda row: row["monotonic_s"])


def stock():
    serial = [
        event("monitor_started", 1),
        uart("map_test_silence_start", 10),
        uart("control_retry", 130, reason="map stale"),
        uart("heap", 140, phase="map-initial"),
        event("monitor_stopped", 160),
    ]
    traffic = [
        event("monitoring", 2, mode="expiry", held_connections=2),
        event("armed", 9),
        observed("trigger", 130),
        fresh(1, 4, 5),
        fresh(2, 131, 135, ok=False),
        fresh(3, 141, 142),
        event("summary", 155, passed=False),
    ]
    for flow in range(2):
        traffic.extend([
            event("held_connect", 3, flow=flow),
            heartbeat(flow, 0, 4, 5),
            heartbeat(flow, 1, 127, 128),
            event("held_failure", 135.1, flow=flow, at=135),
        ])
    return ordered(traffic), serial


def abort():
    serial = [
        event("monitor_started", 1),
        uart("map_keepalive", 9.9),
        uart("map_test_transport_abort", 10),
        uart("map_refresh_start", 11, reason="Noise EOF"),
        uart("map_refresh_complete", 13),
        event("monitor_stopped", 20),
    ]
    traffic = [
        event("monitoring", 2, mode="soft", held_connections=23),
        event("armed", 8),
        observed("trigger", 11),
        observed("map_refresh_complete", 13),
        fresh(1, 4, 5),
        fresh(2, 11.2, 12.2),
        fresh(3, 14.0, 14.3),
        event("summary", 19, passed=True),
    ]
    for flow in range(23):
        traffic.extend([
            event("held_connect", 3, flow=flow),
            heartbeat(flow, 0, 7, 7.5),
            heartbeat(flow, 1, 9.2, 9.5),
            heartbeat(flow, 2, 10.8, 11.2),
            heartbeat(flow, 3, 12.0, 12.5),
            heartbeat(flow, 4, 13.1, 13.5),
        ])
    return ordered(traffic), serial


class ReplayTests(unittest.TestCase):
    def stock(self, traffic, serial):
        return REPLAY.evaluate(ordered(traffic), ordered(serial), "expiry", "silence", 2, None)

    def abort(self, traffic, serial, max_gap=3):
        return REPLAY.evaluate(ordered(traffic), ordered(serial), "soft", "abort", 23, max_gap)

    def test_hard_expiry_requires_an_independent_failure_wholly_inside_blackout(self):
        traffic, serial = stock()
        self.assertEqual(self.stock(traffic, serial)["verdict"], "passed")
        failing = next(row for row in traffic if row.get("ok") is False)
        for start in (129, 130):
            with self.subTest(start=start):
                failing["started_monotonic_s"] = start
                replay = self.stock(traffic, serial)
                self.assertEqual(replay["verdict"], "insufficient_evidence")
                self.assertIn("no_fresh_failure_entirely_inside_blackout", replay["insufficient_evidence"])

    def test_a_probe_started_before_restoration_cannot_establish_recovery(self):
        traffic, serial = stock()
        restoring = next(row for row in traffic if row.get("attempt") == 3)
        for start in (139, 140):
            with self.subTest(start=start):
                restoring["started_monotonic_s"] = start
                replay = self.stock(traffic, serial)
                self.assertEqual(replay["verdict"], "insufficient_evidence")
                self.assertIn("missing_fresh_success_started_after_completion", replay["insufficient_evidence"])
                self.assertIsNone(replay["first_fresh_success_started_after_completion"])

    def test_held_and_fresh_replies_crossing_expiry_are_detected(self):
        traffic, serial = stock()
        traffic.append(heartbeat(1, 2, 129, 131))
        traffic.append(fresh(4, 145, 146))
        early = next(row for row in traffic if row.get("attempt") == 1)
        early.update(finished_monotonic_s=130.5, monotonic_s=130.51)
        failure = next(row for row in traffic if row["event"] == "held_failure")
        failure["started_monotonic_s"] = 129
        replay = self.stock(traffic, serial)
        self.assertEqual(replay["verdict"], "failed")
        self.assertIn("original_held_stream_verified_at_or_after_expiry", replay["violations"])
        self.assertIn("fresh_reply_verified_inside_blackout", replay["violations"])
        self.assertEqual(replay["fresh_exchanges"]["spans_start"]["successes"], 1)
        self.assertEqual(replay["held_flows"][1]["challenges"]["spans_start"]["successes"], 1)
        self.assertEqual(replay["held_flows"][0]["challenges"]["spans_start"]["failures"], 1)

    def test_abort_passes_with_per_flow_progress_and_bounded_success_gaps(self):
        traffic, serial = abort()
        replay = self.abort(traffic, serial)
        self.assertEqual(replay["verdict"], "passed")
        self.assertEqual(replay["longest_held_verification_gap_across_refresh_ms"], 1700)
        self.assertEqual(replay["longest_held_verification_gap_from_injection_ms"], 1700)
        self.assertEqual(replay["held_flows"][0]["verified_in_interval"], 2)
        self.assertEqual(replay["held_flows"][0]["challenges"]["spans_start"]["successes"], 1)
        self.assertEqual(replay["first_fresh_success_entirely_inside"]["sequence"], 2)
        self.assertEqual(self.abort(traffic, serial, max_gap=1)["verdict"], "failed")

    def test_soft_refresh_requires_a_fresh_success_wholly_inside(self):
        traffic, serial = abort()
        sample = next(row for row in traffic if row.get("attempt") == 2)
        for start, end in ((10.8, 12.2), (11, 12.2), (11.2, 13), (12, 12), (11.2, 13.1)):
            with self.subTest(start=start, end=end):
                sample.update(started_monotonic_s=start, finished_monotonic_s=end, monotonic_s=end + 0.01)
                replay = self.abort(traffic, serial)
                self.assertEqual(replay["verdict"], "insufficient_evidence")
                self.assertIn("no_fresh_success_entirely_inside_refresh", replay["insufficient_evidence"])
                self.assertEqual(replay["violations"], [])
                self.assertIsNone(replay["first_fresh_success_entirely_inside"])

    def test_receipt_exactly_at_refresh_start_is_not_held_progress(self):
        traffic, serial = abort()
        for row in traffic:
            if row.get("flow") == 22 and row.get("sequence") == 2:
                row.update(verified_monotonic_s=11, monotonic_s=11.01)
            if row.get("flow") == 22 and row.get("sequence") == 3:
                row.update(started_monotonic_s=12.5, verified_monotonic_s=13.05, monotonic_s=13.06)
        replay = self.abort(traffic, serial)
        self.assertEqual(replay["verdict"], "insufficient_evidence")
        self.assertEqual(replay["held_flows"][22]["verified_in_interval"], 0)
        self.assertIn("held_stream_without_verified_progress_during_refresh", replay["insufficient_evidence"])
        self.assertEqual(replay["violations"], [])

    def test_abort_inadequate_sampling_reports_exact_flow_evidence(self):
        traffic, serial = abort()
        for row in traffic:
            if row.get("flow") == 22 and row.get("sequence") == 2:
                row.update(started_monotonic_s=10.8, verified_monotonic_s=10.9, monotonic_s=10.91)
            if row.get("flow") == 22 and row.get("sequence") == 3:
                row.update(started_monotonic_s=12.5, verified_monotonic_s=13.05, monotonic_s=13.06)
        replay = self.abort(traffic, serial)
        self.assertEqual(replay["verdict"], "insufficient_evidence")
        self.assertIn("held_stream_without_verified_progress_during_refresh", replay["insufficient_evidence"])
        self.assertEqual(replay["held_flows"][22]["verified_in_interval"], 0)
        self.assertEqual(replay["held_flows"][22]["challenges"]["spans_end"]["successes"], 1)

    def test_abort_rejects_late_arming_untyped_trigger_and_reboot(self):
        traffic, serial = abort()
        armed = next(row for row in traffic if row["event"] == "armed")
        armed["monotonic_s"] = 10.5
        serial[3].pop("reason")
        serial.append(uart("boot", 16))
        replay = self.abort(traffic, serial)
        self.assertEqual(replay["verdict"], "failed")
        self.assertIn("node_reset_observed", replay["violations"])
        self.assertIn("expected_one_armed_event_before_injection", replay["insufficient_evidence"])
        self.assertIn("unverified_trigger_reason", replay["insufficient_evidence"])

    def test_abort_rejects_a_duplicate_fault_and_changed_origin(self):
        traffic, serial = abort()
        serial.append(uart("map_test_transport_abort", 10.1))
        self.assertIn("expected_one_injected_fault", self.abort(traffic, serial)["insufficient_evidence"])
        sample = next(row for row in traffic if row.get("sequence") == 3)
        sample["origin_connection"] += 1
        with self.assertRaisesRegex(REPLAY.InvalidEvidence, "changed or reused"):
            self.abort(traffic, serial)


class TrafficTests(unittest.TestCase):
    def test_collector_pairs_uart_markers_from_its_own_window(self):
        rows = [
            uart("map_refresh_start", 2),
            uart("map_refresh_start", 4, reason="Noise reset"),
            uart("map_refresh_complete", 5),
        ]
        serial = BytesIO("".join(json.dumps(row) + "\n" for row in rows).encode())
        records = []
        journal = SimpleNamespace(write=lambda name, **fields: records.append((name, fields)))
        ready = Event()
        ready.set()
        CONTINUITY.collect_markers(SimpleNamespace(mode="soft", wait=1, after=0.01),
                                   serial, [ready], journal, opened_at=3)
        self.assertEqual(records, [
            ("armed", {}),
            ("trigger", {"observed_monotonic_s": 4}),
            ("map_refresh_complete", {"observed_monotonic_s": 5}),
        ])

    def test_origin_verifies_repeated_challenges_on_one_unchanged_socket(self):
        class ClientSocket(socket.socket):
            pass

        client, origin = socket.socketpair()
        identity = CONTINUITY.ORIGIN_ID.pack(101)
        server = SimpleNamespace(request_timeout=1, connection_id=lambda: identity)
        responder = Thread(target=CONTINUITY.EchoConnection, args=(origin, None, server))
        with origin, ClientSocket(fileno=client.detach()) as connection:
            connection.settimeout(1)
            responder.start()
            self.assertEqual(CONTINUITY.challenge(connection, 1), identity)
            self.assertEqual(CONTINUITY.challenge(connection, 1, identity), identity)
            with self.assertRaisesRegex(ValueError, "origin connection changed"):
                CONTINUITY.challenge(connection, 1, CONTINUITY.ORIGIN_ID.pack(102))
        responder.join(2)
        self.assertFalse(responder.is_alive())


if __name__ == "__main__":
    unittest.main()
