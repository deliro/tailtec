#!/usr/bin/env python3
"""Keep both directions of the Tailtec SOCKS5 proxy under verified bulk load."""

import argparse
import asyncio
from collections import Counter, deque
from contextlib import ExitStack
from datetime import datetime, timezone
from importlib.util import module_from_spec, spec_from_file_location
from ipaddress import IPv4Address
import json
from math import floor, isfinite
import os
from pathlib import Path
import signal
import stat
import sys
import time


SCRIPTS = Path(__file__).resolve().parent
SPEC = spec_from_file_location("saturation_throughput", SCRIPTS / "socks-throughput.py")
THROUGHPUT = module_from_spec(SPEC)
SPEC.loader.exec_module(THROUGHPUT)
POLL = 0.1
TEARDOWN = 1.5
RESERVED = {"held": "held_every", "diagnostic_wifi_recovery": "recover_every"}


class Recorder:
    def __init__(self, stream):
        self.stream = stream

    def write(self, event, **fields):
        row = json.dumps({"event": event, **THROUGHPUT.stamps(), **fields}, separators=(",", ":"))
        self.stream.write(row + "\n")
        if event in {"progress", "final"}:
            print(row, flush=True)


class Activity:
    """Keep a bounded history of flow counts in the journal's wall clock."""

    def __init__(self, limit=8192):
        self.samples = deque(maxlen=limit)
        self.previous = None
        self.clock_reversed = False

    def record(self, epoch, counts):
        if self.samples and epoch < self.samples[-1][0]:
            self.clock_reversed = True
            return
        if len(self.samples) == self.samples.maxlen:
            self.previous = self.samples[0]
        self.samples.append((epoch, counts))

    def at(self, epoch):
        if self.clock_reversed or (self.previous is not None and epoch < self.previous[0]):
            return None
        for recorded_at, counts in reversed(self.samples):
            if recorded_at <= epoch:
                return counts
        return self.previous[1] if self.previous else dict.fromkeys(THROUGHPUT.DIRECTIONS, 0)


class Endurance:
    """Follow the canonical append-only journal, projecting its UTC schedule locally."""

    def __init__(self, stream, lateness):
        self.stream = stream
        self.lateness = lateness
        self.config = {}
        self.origin = None
        self.started = False
        self.finished = False
        self.handled = {}
        self.pending = {}
        self.operations = {}
        self.limits = {}
        self.deferred_until = {}
        self.mixed_seen_under_load = None
        self.reserved_starts_with_bulk = 0
        self.reserved_starts_unresolved = 0

    def consume(self, event, active, recorder, activity_at=None):
        kind = event.get("event")
        if kind == "configuration":
            self.config = event
            browser_limit = 2 * event["browser_timeout"] + 40
            self.limits = {"held": event["held_timeout"] + 20,
                           "diagnostic_wifi_recovery": event["recovery_timeout"],
                           "mixed": event["transfer_timeout"], "browser": browser_limit, "https": browser_limit}
        elif kind == "first_probe" and event.get("ok"):
            self.origin = event["verified_wall_epoch_s"]
        elif kind == "soak_started":
            self.started = True
        elif kind == "final":
            self.finished = True
        elif kind == "operation_started":
            operation = event.get("operation")
            if operation in self.limits:
                began = datetime.fromisoformat(event["wall_time"]).timestamp()
                self.operations[operation] = began, began + self.limits[operation]
            if operation in RESERVED:
                self.handled[operation] = event["scheduled_elapsed_s"]
                self.pending[operation] = began
                if recorder:
                    counts = activity_at(began) if activity_at else active
                    if counts is None:
                        self.reserved_starts_unresolved += 1
                    elif any(counts.values()):
                        self.reserved_starts_with_bulk += 1
                    recorder.write("endurance_operation_started", operation=operation,
                                   endurance_wall_time=event["wall_time"],
                                   scheduled_elapsed_s=event["scheduled_elapsed_s"], bulk_in_flight=counts)
            elif operation == "mixed":
                self.mixed_seen_under_load = active if recorder else None
        elif kind in RESERVED:
            self.pending.pop(kind, None)
            if recorder:
                recorder.write("endurance_operation_finished", operation=kind, ok=event.get("ok"),
                               endurance_wall_time=event.get("wall_time"))
        if kind in self.operations:
            finished = datetime.fromisoformat(event["wall_time"]).timestamp()
            began, _ = self.operations[kind]
            self.operations[kind] = began, finished
            for op, (due, until) in self.deferred_until.items():
                self.deferred_until[op] = due, min(until, max(due, finished - self.origin) + self.lateness)
        if kind == "mixed" and recorder:
            short = next((item for item in event["transfers"] if item["kind"] == "short"), None)
            if short:
                recorder.write("endurance_short", round=event["round"], ok=short["ok"],
                               duration_ms=short["duration_ms"], connect_ms=short.get("connect_ms"),
                               verified_wall_epoch_s=short.get("verified_wall_epoch_s"),
                               endurance_wall_time=event.get("wall_time"),
                               bulk_in_flight_at_start_observation=self.mixed_seen_under_load,
                               bulk_in_flight_at_finish_observation=active)
            self.mixed_seen_under_load = None

    def read(self, active=None, recorder=None, activity_at=None):
        # Bound work per poll and leave an incomplete trailing line for the next poll.
        beginning = self.stream.tell()
        for _ in range(512):
            position = self.stream.tell()
            line = self.stream.readline(256 * 1024)
            if not line.endswith(b"\n"):
                if len(line) == 256 * 1024:
                    raise ValueError("endurance journal line exceeds 256 KiB")
                self.stream.seek(position)
                return True
            event = json.loads(line)
            if not isinstance(event, dict):
                raise ValueError("endurance journal event must be a JSON object")
            self.consume(event, active, recorder, activity_at)
            if position + len(line) - beginning >= 1024 * 1024:
                break
        return False

    def validate(self, options, epoch):
        if not self.started or self.finished or self.origin is None:
            raise ValueError("endurance journal must contain an active soak")
        if (self.config.get("proxy"), self.config.get("lan"), self.config.get("socks_port")) != (
            str(options.proxy), str(options.lan), options.port
        ):
            raise ValueError("endurance journal has different SOCKS or LAN endpoints")
        if not isfinite(self.origin) or not 0 <= epoch - self.origin < self.config["duration"]:
            raise ValueError("endurance schedule is outside its configured wall window")

    def reserved(self, epoch, lead):
        if self.finished:
            return ()
        elapsed = epoch - self.origin
        reasons = []
        for kind, interval_key in RESERVED.items():
            interval = self.config[interval_key]
            due = floor((elapsed + lead) / interval) * interval if interval else 0
            if 0 < due < self.config["duration"] and due > self.handled.get(kind, 0):
                previous_due, late = self.deferred_until.get(kind, (0, 0))
                if previous_due != due:
                    late = due + self.lateness
                # A previously observed operation can still be blocking this
                # slot when the reader attaches after its nominal start.
                blocked_until = max(
                    (end - self.origin for op, (begin, end) in self.operations.items()
                     if op != kind and begin <= self.origin + late and end >= self.origin + due - lead),
                    default=due,
                )
                late = max(late, min(blocked_until, due + max(self.limits.values())) + self.lateness)
                if elapsed <= late:
                    self.deferred_until[kind] = (due, late)
                    reasons.append(kind + "_scheduled")
            observed = self.pending.get(kind)
            if observed is not None and -lead <= epoch - observed <= self.limits[kind] + 2:
                reasons.append(kind + "_running")
        return tuple(reasons)


class Direction:
    def __init__(self, lanes, kib, started):
        self.lanes = lanes
        self.size = kib * 1024
        self.active = 0
        self.occupied = 0
        self.lane_seconds = 0
        self.reserved = False
        self.eligible_occupied = 0
        self.eligible_lane_seconds = 0
        self.changed = started
        self.verified_receiver_intervals = deque(maxlen=THROUGHPUT.MAX_FLOWS)
        self.max_verified_receiver_overlap_s = 0
        self.totals = Counter(attempted=0, ok=0, failed=0, retired=0, verified_bytes=0,
                              observed_receiver_bytes=0, unverified_receiver_bytes=0,
                              completions_overlapping_verified_other_direction=0)

    def change(self, now, step):
        elapsed = now - self.changed
        if self.active:
            self.occupied += elapsed
            self.lane_seconds += self.active * elapsed
            if not self.reserved:
                self.eligible_occupied += elapsed
                self.eligible_lane_seconds += self.active * elapsed
        self.changed = now
        self.active += step

    def snapshot(self, now, wall, eligible):
        self.change(now, 0)
        return {
            "flows": self.lanes, "bytes_per_flow": self.size, "active_now": self.active,
            **self.totals, "active_wall_s": round(self.occupied, 3),
            "active_wall_fraction": round(self.occupied / wall, 6),
            "lane_occupancy_fraction": round(self.lane_seconds / (wall * self.lanes), 6),
            "eligible_active_wall_s": round(self.eligible_occupied, 3),
            "eligible_active_wall_fraction": round(self.eligible_occupied / eligible, 6) if eligible else 0,
            "eligible_lane_occupancy_fraction": round(
                self.eligible_lane_seconds / (eligible * self.lanes), 6
            ) if eligible else 0,
            "max_verified_receiver_overlap_ms": round(self.max_verified_receiver_overlap_s * 1000, 3),
            "full_wall_mbps": round(self.totals["verified_bytes"] * 8e-6 / wall, 6),
        }


class Saturation:
    def __init__(self, options, recorder, endurance):
        self.options = options
        self.recorder = recorder
        self.endurance = endurance
        self.admit = asyncio.Event()
        self.stop = asyncio.Event()
        self.reason = None
        self.stop_requested_at = None
        self.inflight = {}
        self.pause = ()
        self.pause_started = None
        self.pause_total = 0
        self.directions = {}
        self.wave_number = 0
        self.ends = None
        self.previous_snapshot = None
        self.activity = Activity() if endurance else None
        self.wall_offset = None
        self.coordination_failed = False

    def request_stop(self, reason):
        if self.reason is None:
            self.reason = reason
            self.stop_requested_at = time.monotonic()
        self.stop.set()
        self.admit.set()

    def set_pause(self, reasons, now):
        if reasons == self.pause:
            return
        if reasons and not self.pause:
            self.pause_started = now
            self.admit.clear()
        elif self.pause and not reasons:
            self.pause_total += now - self.pause_started
            self.pause_started = None
            if not self.stop.is_set():
                self.admit.set()
        if bool(reasons) != bool(self.pause):
            for state in self.directions.values():
                state.change(now, 0)
                state.reserved = bool(reasons)
        self.pause = reasons
        self.recorder.write("admission", reasons=reasons, bulk_in_flight=self.active())

    def active(self):
        return {name: state.active for name, state in self.directions.items()}

    def change_activity(self, state, step):
        state.change(time.monotonic(), step)
        if self.activity:
            self.activity.record(datetime.now(timezone.utc).timestamp(), self.active())

    def observe_endurance(self):
        if not self.endurance or self.coordination_failed:
            return None
        epoch = time.time()
        try:
            if abs(epoch - time.monotonic() - self.wall_offset) > 2 or self.activity.clock_reversed:
                raise ValueError("wall clock changed during coordination")
            if not self.endurance.read(self.active(), self.recorder, self.activity.at):
                raise ValueError("endurance journal reader fell behind")
        except (OSError, ValueError, KeyError, TypeError) as error:
            self.fail_coordination(error)
            return None
        return epoch

    def fail_coordination(self, error):
        self.coordination_failed = True
        self.request_stop("coordination_error")
        self.recorder.write("coordination_error", detail=str(error))

    async def wait_workers(self, tasks, timeout):
        deadline = time.monotonic() + timeout
        while tasks:
            self.observe_endurance()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            _, tasks = await asyncio.wait(tasks, timeout=min(POLL, remaining))
        return tasks

    def expire(self):
        for wave, retired_at in self.inflight.items():
            if retired_at is None:
                self.inflight[wave] = time.monotonic()
                wave.expire()

    def verify_overlap(self, name, state, flow):
        receiver = "origin" if name == "upload" else "client"
        began = flow[receiver + "_first_byte_monotonic_s"]
        finished = flow[receiver + "_last_byte_monotonic_s"]
        other = self.directions["download" if name == "upload" else "upload"]
        overlap = max((min(finished, end) - max(began, start)
                       for start, end in other.verified_receiver_intervals), default=0)
        state.verified_receiver_intervals.append((began, finished))
        if overlap > 0:
            state.totals["completions_overlapping_verified_other_direction"] += 1
            state.max_verified_receiver_overlap_s = max(state.max_verified_receiver_overlap_s, overlap)
        return round(max(overlap, 0) * 1000, 3)

    async def lane(self, name, state):
        consecutive_failures = 0
        while not self.stop.is_set():
            await self.admit.wait()
            if self.stop.is_set():
                break
            if time.monotonic() >= self.ends:
                self.request_stop("duration_complete")
                break
            self.wave_number += 1
            wave = THROUGHPUT.Wave(self.options, name, 1, state.size, self.wave_number)
            self.inflight[wave] = None
            state.totals["attempted"] += 1
            self.change_activity(state, 1)
            try:
                row = await wave.run()
            finally:
                self.change_activity(state, -1)
                retired_at = self.inflight.pop(wave)
            flow = row["results"][0]
            errors = [flow[key] for key in ("client_error", "origin_error") if key in flow]
            retired = retired_at is not None and bool(errors) and all(
                error["type"] == "TimeoutError" and error["monotonic_s"] >= retired_at for error in errors
            )
            overlap = None
            state.totals["verified_bytes"] += row["verified_bytes"]
            state.totals["observed_receiver_bytes"] += row["observed_receiver_bytes"]
            state.totals["unverified_receiver_bytes"] += row["observed_receiver_bytes"] - row["verified_bytes"]
            if row["ok"]:
                state.totals["ok"] += 1
                consecutive_failures = 0
                overlap = self.verify_overlap(name, state, flow)
            elif retired:
                state.totals["retired"] += 1
            else:
                state.totals["failed"] += 1
                consecutive_failures += 1
            self.recorder.write("wave_finished", retired=retired and not row["ok"],
                               verified_other_direction_receiver_overlap_ms=overlap, **row)
            if consecutive_failures >= self.options.failure_limit:
                self.request_stop(name + "_consecutive_failure_limit")
            elif not row["ok"] and not retired:
                try:
                    await asyncio.wait_for(self.stop.wait(), self.options.retry_delay)
                except asyncio.TimeoutError:
                    pass

    def snapshot(self, started, now):
        wall = max(now - started, 1e-9)
        paused = self.pause_total
        if self.pause_started is not None:
            paused += now - self.pause_started
        eligible = max(wall - paused, 0)
        directions = {name: state.snapshot(now, wall, eligible) for name, state in self.directions.items()}
        previous, bytes_before = self.previous_snapshot or (started, {})
        window = max(now - previous, 1e-9)
        for name, item in directions.items():
            verified = item["verified_bytes"] - bytes_before.get(name, 0)
            item["window_verified_bytes"] = verified
            item["window_mbps"] = round(verified * 8e-6 / window, 6)
        self.previous_snapshot = now, {name: item["verified_bytes"] for name, item in directions.items()}
        return {
            "wall_s": round(wall, 3), "reserved_wall_s": round(paused, 3), "eligible_wall_s": round(eligible, 3),
            "admission_window_s": round((self.stop_requested_at or now) - started, 3),
            "drain_wall_s": round(now - (self.stop_requested_at or now), 3),
            "window_s": round(window, 3), "directions": directions,
        }

    async def run(self):
        options = self.options
        started = time.monotonic()
        self.wall_offset = time.time() - started
        self.ends = started + options.duration
        next_progress = started + options.progress_every
        self.directions = {
            name: Direction(getattr(options, name + "_flows"), getattr(options, name + "_kib"), started)
            for name in THROUGHPUT.DIRECTIONS
        }

        async def worker(name, state):
            try:
                await self.lane(name, state)
            except Exception as error:
                self.request_stop(name + "_worker_error")
                self.recorder.write("worker_error", direction=name, detail=str(error), error=type(error).__name__)

        tasks = [asyncio.create_task(worker(name, state))
                 for name, state in self.directions.items() for _ in range(state.lanes)]
        self.admit.set()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, self.request_stop, "interrupted")
        try:
            while not self.stop.is_set():
                now = time.monotonic()
                if now >= self.ends:
                    self.request_stop("duration_complete")
                    break
                if self.endurance:
                    epoch = self.observe_endurance()
                    if epoch is None:
                        break
                    self.set_pause(self.endurance.reserved(epoch, options.drain + TEARDOWN), now)
                    if self.pause_started is not None and now - self.pause_started >= options.drain:
                        self.expire()
                if now >= next_progress:
                    self.recorder.write("progress", **self.snapshot(started, now))
                    next_progress += (floor((now - next_progress) / options.progress_every) + 1) * options.progress_every
                try:
                    await asyncio.wait_for(self.stop.wait(), min(POLL, self.ends - now))
                except asyncio.TimeoutError:
                    pass
        except (OSError, ValueError, KeyError, TypeError) as error:
            self.fail_coordination(error)
        finally:
            self.stop.set()
            self.admit.set()
            unfinished = await self.wait_workers(tasks, options.drain)
            if unfinished:
                self.expire()
                unfinished = await self.wait_workers(unfinished, TEARDOWN)
            if unfinished:
                self.reason = "teardown_timeout"
                for task in unfinished:
                    task.cancel()
            outcomes = await asyncio.gather(*tasks, return_exceptions=True)
            # Read rows appended before the last wave closed, including any
            # operation that both started and ended between polling ticks.
            self.observe_endurance()
            for outcome in outcomes:
                if isinstance(outcome, Exception):
                    self.reason = "worker_error"
                    self.recorder.write("worker_error", detail=str(outcome), error=type(outcome).__name__)
            for sig in (signal.SIGINT, signal.SIGTERM):
                loop.remove_signal_handler(sig)
        result = self.snapshot(started, time.monotonic())
        anomalies = []
        underloaded = []
        for name, item in result["directions"].items():
            if not item["verified_bytes"]:
                anomalies.append(name + "_no_verified_bytes")
            if item["failed"]:
                anomalies.append(name + "_transfer_failure")
            if item["eligible_lane_occupancy_fraction"] < options.min_lane_occupancy:
                underloaded.append(name)
        overlap_starts = self.endurance.reserved_starts_with_bulk if self.endurance else 0
        unresolved_starts = self.endurance.reserved_starts_unresolved if self.endurance else 0
        if overlap_starts:
            anomalies.append("reserved_start_observed_with_bulk")
        if unresolved_starts or self.coordination_failed:
            anomalies.append("incomplete_endurance_observation")
        complete = self.reason == "duration_complete" and not anomalies and not underloaded
        self.recorder.write(
            "final", status="pass" if complete else "fail", stop_reason=self.reason,
            underloaded_directions=underloaded, min_lane_occupancy=options.min_lane_occupancy,
            anomalies=anomalies, reserved_starts_observed_with_bulk=overlap_starts,
            reserved_starts_unresolved=unresolved_starts, **result,
        )
        return 0 if complete else 130 if self.reason == "interrupted" else 1


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy", required=True, type=IPv4Address, help="tailnet IPv4 of the node")
    parser.add_argument("--port", "--socks-port", default=1080, type=int, help="SOCKS5 port")
    parser.add_argument("--lan", required=True, type=IPv4Address, help="local origin IPv4 reachable from the node")
    parser.add_argument("--station", required=True, type=IPv4Address, help="expected source IPv4 of the node at the origin")
    parser.add_argument("--journal", required=True, type=Path, help="new private JSONL evidence file")
    parser.add_argument("--endurance-journal", type=Path, help="existing active socks-endurance.py journal")
    parser.add_argument("--duration", required=True, type=float, help="seconds of admission before final bounded drain")
    parser.add_argument("--download-flows", default=4, type=int)
    parser.add_argument("--upload-flows", default=2, type=int)
    parser.add_argument("--download-kib", default=256, type=int)
    parser.add_argument("--upload-kib", default=128, type=int)
    parser.add_argument("--deadline", default=60, type=float, help="seconds allowed per bulk flow")
    parser.add_argument("--drain", default=0.5, type=float, help="seconds for existing flows to finish after admission closes")
    parser.add_argument("--max-start-lag", default=15, type=float, help="seconds to reserve after a scheduled endurance start")
    parser.add_argument("--failure-limit", default=5, type=int, help="maximum consecutive failed attempts per lane")
    parser.add_argument("--retry-delay", default=1, type=float, help="seconds between failed attempts in one lane")
    parser.add_argument("--progress-every", default=60, type=float, help="seconds between cumulative progress reports")
    parser.add_argument("--min-lane-occupancy", default=0.8, type=float,
                        help="minimum occupied share of lanes in each direction outside reservations")
    args = parser.parse_args(argv)
    for name, lower, upper in (
        ("port", 1, 65535), ("duration", 0.25, 604800), ("deadline", 0.1, 600),
        ("download_flows", 1, THROUGHPUT.MAX_FLOWS), ("upload_flows", 1, THROUGHPUT.MAX_FLOWS),
        ("upload_kib", 1, 4096), ("download_kib", 1, 4096), ("drain", 0.1, 3),
        ("max_start_lag", 1, 180), ("failure_limit", 1, 20), ("retry_delay", 0.1, 30),
        ("progress_every", 0.25, 86400), ("min_lane_occupancy", 0.01, 1),
    ):
        if not lower <= getattr(args, name) <= upper:
            parser.error(f"--{name.replace('_', '-')} must be between {lower} and {upper}")
    if args.download_flows + args.upload_flows > THROUGHPUT.MAX_FLOWS:
        parser.error(f"combined bulk flow limit is {THROUGHPUT.MAX_FLOWS}")
    if args.lan == args.station:
        parser.error("LAN origin and expected ESP station addresses must differ")
    return args


def attach(path, options, stack):
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    stream = stack.enter_context(os.fdopen(descriptor, "rb"))
    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        raise ValueError("endurance journal must be a regular file")
    endurance = Endurance(stream, options.max_start_lag)
    deadline = time.monotonic() + 5
    while not endurance.read():
        if time.monotonic() >= deadline:
            raise ValueError("endurance journal bootstrap exceeded 5 seconds")
    endurance.validate(options, time.time())
    return endurance


def main(argv=None):
    args = parse_args(argv)
    try:
        with ExitStack() as stack:
            endurance = attach(args.endurance_journal, args, stack) if args.endurance_journal else None
            descriptor = os.open(args.journal, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            stream = stack.enter_context(os.fdopen(descriptor, "w", encoding="utf-8", buffering=1))
            recorder = Recorder(stream)
            recorder.write("configuration", **{key: str(value) if isinstance(value, (Path, IPv4Address))
                                               else value for key, value in vars(args).items()})
            args.mode = "wall"
            args.pace_ms = 0
            # Route events from this loaded copy of the throughput harness into the evidence file.
            THROUGHPUT.emit = recorder.write

            async def run():
                # Python 3.9 binds Event to its loop when the Event is constructed.
                return await Saturation(args, recorder, endurance).run()

            return asyncio.run(run())
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
