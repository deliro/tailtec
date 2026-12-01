#!/usr/bin/env python3
"""Recompute a map fault verdict from allowlisted UART and proxy evidence."""

from collections import defaultdict
from dataclasses import dataclass
import json
from math import isfinite
from pathlib import Path


WATCHDOG_SECONDS = 120
SILENCE_REFRESH_SECONDS = 75
TIMING_TOLERANCE_SECONDS = 1
EXPIRY_REASONS = {"map stale", "map expired"}
ABORT_REASONS = {"Noise EOF", "Noise reset", "HTTP/2 EOF"}
RESET_MARKERS = {"boot", "watchdog", "panic", "boot_dhcp"}


class InvalidEvidence(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise InvalidEvidence(message)


def number(value):
    require(type(value) in (float, int) and isfinite(value) and value >= 0,
            "invalid timestamp in evidence")
    return value


def at(row):
    return number(row.get("monotonic_s"))


def ms(seconds):
    return round(seconds * 1000, 3)


def read_jsonl(path):
    with path.open(encoding="utf-8") as source:
        rows = [json.loads(line) for line in source]
    require(all(isinstance(row, dict) and isinstance(row.get("event"), str) for row in rows),
            "invalid evidence row")
    require(all(at(left) <= at(right) for left, right in zip(rows, rows[1:])),
            "journal timestamps are out of order")
    return rows


def index(rows, key):
    indexed = defaultdict(list)
    for row in rows:
        indexed[row.get(key)].append(row)
    return indexed


@dataclass(frozen=True)
class Exchange:
    sequence: int
    start: float
    end: float
    ok: bool


def exchanges(rows, id_key, end_key, first_id, closed_at):
    result = []
    for expected, row in enumerate(rows, first_id):
        sequence = row.get(id_key)
        start = number(row.get("started_monotonic_s"))
        end = number(row.get(end_key))
        ok = True if id_key == "sequence" else row.get("ok")
        require(type(sequence) is int and sequence == expected and type(ok) is bool,
                "missing or duplicate exchange sequence")
        require((not result or result[-1].end <= start) and start <= end <= at(row) <= closed_at,
                "inconsistent exchange interval")
        result.append(Exchange(sequence, start, end, ok))
    return result


def classify(exchange, start, end):
    if exchange.end <= start:
        return "before"
    if exchange.start >= end:
        return "after"
    if exchange.start < start:
        return "spans_both" if exchange.end >= end else "spans_start"
    return "spans_end" if exchange.end >= end else "inside"


def entirely_inside(exchange, start, end):
    return start < exchange.start < exchange.end < end


def exchange_counts(exchanges, start, end):
    counts = {
        name: {"successes": 0, "failures": 0}
        for name in ("before", "spans_start", "inside", "spans_end", "spans_both", "after")
    }
    for exchange in exchanges:
        counts[classify(exchange, start, end)]["successes" if exchange.ok else "failures"] += 1
    return counts


def first_after(exchanges, boundary):
    return next((item for item in exchanges if item.start > boundary and item.ok), None)


def describe(exchange, start):
    if exchange is None:
        return None
    return {
        "sequence": exchange.sequence,
        "start_from_trigger_ms": ms(exchange.start - start),
        "finish_from_trigger_ms": ms(exchange.end - start),
    }


def latest_before(exchanges, boundary):
    return next((item for item in reversed(exchanges) if item.end < boundary and item.ok), None)


def max_gap(exchanges, first, last):
    if first is None or last is None:
        return None
    covered = [item.end for item in exchanges if first.sequence <= item.sequence <= last.sequence]
    return ms(max(right - left for left, right in zip(covered, covered[1:])))


def expiry(row):
    return row.get("kind") in {"control_retry", "map_retry", "route_retry"} and row.get("reason") in EXPIRY_REASONS


def initial_map(row):
    return row.get("kind") == "heap" and row.get("phase") == "map-initial"


def evaluate(traffic, uart, mode, fault, min_held, max_gap_seconds):
    by_event = index(traffic, "event")
    require(len(by_event["monitoring"]) == len(by_event["summary"]) == 1,
            "the traffic recording must have one start and one closing summary")
    require(traffic[-1]["event"] == "summary", "traffic recording continues after its summary")
    opened = by_event["monitoring"][0]
    closed = by_event["summary"][0]
    format_version = opened.get("format_version")
    require(format_version is None or format_version == 2, "unsupported traffic journal format")
    require(opened.get("mode") == mode, "recorded traffic mode differs from replay mode")
    count = opened.get("held_connections")
    require(type(count) is int and 2 <= count <= 23, "invalid held stream count")
    launched_at, closed_at = at(opened), at(closed)
    require(launched_at < closed_at, "invalid traffic recording window")

    probe_rows = by_event["fresh_probe"]
    probes = exchanges(probe_rows, "attempt", "finished_monotonic_s", 1, closed_at)
    for kind in ("held_connect", "held_heartbeat", "held_failure"):
        require(all(type(row.get("flow")) is int and 0 <= row["flow"] < count
                    for row in by_event[kind]), "invalid held stream index")
    connects = index(by_event["held_connect"], "flow")
    heartbeats = index(by_event["held_heartbeat"], "flow")
    failures = index(by_event["held_failure"], "flow")
    flow_data = []
    identities = set()
    for flow in range(count):
        require(len(connects[flow]) <= 1 and len(failures[flow]) <= 1,
                "invalid lifecycle for held stream")
        rows = heartbeats[flow]
        if rows:
            identity = rows[0].get("origin_connection")
            require(type(identity) is int and identity > 0 and identity not in identities
                    and all(row.get("origin_connection") == identity for row in rows),
                    "held stream changed or reused its origin connection")
            identities.add(identity)
        samples = exchanges(rows, "sequence", "verified_monotonic_s", 0, closed_at)
        failure = failures[flow][0] if failures[flow] else None
        failure_time = number(failure.get("at")) if failure else None
        failed_start = failure.get("started_monotonic_s") if failure else None
        if failure is not None:
            require(failure_time <= at(failure) <= closed_at, "invalid held failure timestamp")
            require(not samples or samples[-1].end < failure_time, "held stream progressed after failure")
        failed_challenge = None
        if failed_start is not None:
            failed_start = number(failed_start)
            require((not samples or samples[-1].end <= failed_start) and failed_start <= failure_time,
                    "inconsistent held failure interval")
            failed_challenge = Exchange(len(samples), failed_start, failure_time, False)
        if samples:
            require(connects[flow] and at(connects[flow][0]) <= samples[0].start,
                    "held challenge started before the connection record")
        flow_data.append((flow, samples, failure_time, failed_challenge))

    uart_started = [row for row in uart if row["event"] == "monitor_started"]
    require(len(uart_started) == 1 and at(uart_started[0]) <= launched_at,
            "UART must be recording when the proxy measurement starts")
    uart_stopped = [row for row in uart if row["event"] == "monitor_stopped"]
    require(len(uart_stopped) <= 1, "UART recording has multiple stop events")
    uart_records = [row for row in uart if row["event"] == "uart" and at(row) <= closed_at]
    markers = [row for row in uart_records if launched_at <= at(row)]
    preflight = []
    if count < min_held:
        preflight.append("insufficient_held_stream_count")
    if at(uart[-1]) < closed_at or (uart_stopped and at(uart_stopped[0]) < closed_at):
        preflight.append("uart_observation_ended_before_traffic")
    fault_kind = {"silence": "map_test_silence_start", "abort": "map_test_transport_abort"}[fault]
    faults = [row for row in uart_records if row.get("kind") in
              {"map_test_silence_start", "map_test_transport_abort"}]
    fault_at = at(faults[0]) if len(faults) == 1 and faults[0].get("kind") == fault_kind else None
    armed = by_event["armed"]
    armed_at = at(armed[0]) if len(armed) == 1 else None
    if fault_at is None:
        preflight.append("expected_one_injected_fault")
    if armed_at is None or fault_at is None or not launched_at <= armed_at < fault_at:
        preflight.append("expected_one_armed_event_before_injection")
    if armed_at is not None and (
            not any(item.end <= armed_at and item.ok for item in probes)
            or any(not samples or samples[0].end > armed_at for _, samples, _, _ in flow_data)):
        preflight.append("armed_without_verified_held_and_fresh_baselines")
    triggers = [
        row for row in markers
        if (row.get("kind") == "map_refresh_start" if mode == "soft"
            else row.get("kind") == "control_retry" and row.get("reason") in EXPIRY_REASONS)
    ]
    trigger = triggers[0] if len(triggers) == 1 else None
    trigger_at = at(trigger) if trigger else None
    if trigger_at is None or fault_at is None or not fault_at < trigger_at:
        preflight.append("expected_one_trigger_after_injection")
    if trigger_at is None or len(by_event["trigger"]) != 1 or (
            by_event["trigger"][0].get("observed_monotonic_s") != trigger_at):
        preflight.append("traffic_trigger_does_not_match_uart")

    result = {
        "mode": mode, "fault": fault, "held_streams": count, "minimum_held_streams": min_held,
        "armed_monotonic_s": armed_at, "fault_monotonic_s": fault_at, "trigger_monotonic_s": trigger_at,
        "trigger_reason": None, "operation_ms": None, "fresh_exchanges": None, "held_flows": [],
    }
    if trigger_at is None or fault_at is None or trigger_at <= fault_at:
        return finish(result, preflight, [])
    delay = trigger_at - fault_at
    result["trigger_after_fault_ms"] = ms(delay)
    aborted = fault == "abort"
    allowed_reasons = ABORT_REASONS if aborted else (
        {"map refresh"} if mode == "soft" else EXPIRY_REASONS
    )
    reason = trigger.get("reason")
    if reason in allowed_reasons:
        result["trigger_reason"] = reason
    legacy_silence = format_version is None and fault == "silence" and mode == "soft" and reason is None
    if reason not in allowed_reasons and not legacy_silence:
        preflight.append("unverified_trigger_reason")
    if aborted:
        reference = next((at(row) for row in reversed(markers)
                          if row.get("kind") == "map_keepalive" and at(row) <= fault_at), None)
        if reference is None:
            preflight.append("missing_accepted_frame_before_abort")
        if delay >= WATCHDOG_SECONDS:
            preflight.append("abort_did_not_trigger_before_watchdog")
    else:
        reference = fault_at
        expected_delay = SILENCE_REFRESH_SECONDS if mode == "soft" else WATCHDOG_SECONDS
        if abs(delay - expected_delay) > TIMING_TOLERANCE_SECONDS:
            preflight.append("unexpected_trigger_timing")
    if mode == "soft":
        completions = [row for row in markers if row.get("kind") == "map_refresh_complete"]
        if len(completions) != 1 or not trigger_at < at(completions[0]):
            return finish(result, preflight + ["expected_one_refresh_completion_after_trigger"], [])
        end = at(completions[0])
        if len(by_event["map_refresh_complete"]) != 1 or (
                by_event["map_refresh_complete"][0].get("observed_monotonic_s") != end):
            preflight.append("traffic_completion_does_not_match_uart")
    else:
        end = next((at(row) for row in markers if at(row) > trigger_at and initial_map(row)), None)
        if end is None:
            return finish(result, preflight + ["authenticated_initial_map_missing_after_expiry"], [])

    result["operation_ms"] = ms(end - trigger_at)
    result["completion_monotonic_s"] = end
    result["fresh_exchanges"] = exchange_counts(probes, trigger_at, end)
    first_post = first_after(probes, end)
    result["first_fresh_success_started_after_completion"] = describe(first_post, trigger_at)
    inside_failure = next((item for item in probes if not item.ok
                           and entirely_inside(item, trigger_at, end)), None)
    result["first_fresh_failure_entirely_inside"] = describe(inside_failure, trigger_at)
    if not any(item.ok and item.end < trigger_at for item in probes):
        preflight.append("missing_fresh_baseline")
    if first_post is None:
        preflight.append("missing_fresh_success_started_after_completion")

    violations = []
    relevant = [row for row in markers if armed_at is not None and at(row) >= armed_at]
    if any(row.get("kind") in RESET_MARKERS for row in relevant):
        violations.append("node_reset_observed")
    if mode == "soft":
        inside_success = next((item for item in probes if item.ok
                               and entirely_inside(item, trigger_at, end)), None)
        result["first_fresh_success_entirely_inside"] = describe(inside_success, trigger_at)
        if inside_success is None:
            preflight.append("no_fresh_success_entirely_inside_refresh")
        headroom = reference + WATCHDOG_SECONDS - end if reference is not None else None
        result["original_watchdog_headroom_ms"] = ms(headroom) if headroom is not None else None
        if headroom is not None and headroom <= 0:
            violations.append("refresh_exhausted_original_watchdog")
        if any(expiry(row) or initial_map(row) for row in relevant):
            violations.append("hard_map_expiry_or_new_generation")
        if any(row.get("kind") == "map_keepalive" and fault_at < at(row) < end for row in relevant):
            preflight.append("intervening_keepalive_before_refresh_completion")
        if any(not item.ok for item in probes):
            violations.append("fresh_probe_failed")
        evaluate_soft(result, flow_data, fault_at, trigger_at, end, max_gap_seconds, preflight, violations)
    else:
        if inside_failure is None:
            preflight.append("no_fresh_failure_entirely_inside_blackout")
        if any(item.ok and trigger_at <= item.end < end for item in probes):
            violations.append("fresh_reply_verified_inside_blackout")
        evaluate_expiry(result, flow_data, trigger_at, end, preflight, violations)
    return finish(result, preflight, violations)


def evaluate_soft(result, flow_data, fault_at, trigger_at, end, max_gap_seconds, preflight, violations):
    result["maximum_allowed_success_gap_ms"] = ms(max_gap_seconds)
    gaps = []
    for flow, samples, failure_time, failed_challenge in flow_data:
        pre_fault = latest_before(samples, fault_at)
        pre_refresh = latest_before(samples, trigger_at)
        post = first_after(samples, end)
        counts = held_exchange_counts(samples, failed_challenge, trigger_at, end)
        verified_in_interval = sum(
            trigger_at < item.end < end and item.start < item.end for item in samples
        )
        gap = max_gap(samples, pre_refresh, post)
        fault_gap = max_gap(samples, pre_fault, post)
        if fault_gap is not None:
            gaps.append(fault_gap)
        result["held_flows"].append({
            "flow": flow, "challenges": counts, "verified_in_interval": verified_in_interval,
            "first_success_started_after_completion": describe(post, trigger_at),
            "longest_verification_gap_across_refresh_ms": gap,
            "longest_verification_gap_from_injection_ms": fault_gap,
            "failure_from_trigger_ms": ms(failure_time - trigger_at) if failure_time is not None else None,
            "failed_challenge": describe(failed_challenge, trigger_at),
        })
        if failure_time is not None:
            violations.append("held_stream_failed")
        if not pre_fault or not post:
            preflight.append("held_stream_missing_baseline_or_post_completion_challenge")
        if verified_in_interval == 0:
            preflight.append("held_stream_without_verified_progress_during_refresh")
        if fault_gap is not None and fault_gap > ms(max_gap_seconds):
            violations.append("held_verification_gap_exceeded")
    result["longest_held_verification_gap_from_injection_ms"] = max(gaps, default=None)
    refresh_gaps = [flow["longest_verification_gap_across_refresh_ms"] for flow in result["held_flows"]
                    if flow["longest_verification_gap_across_refresh_ms"] is not None]
    result["longest_held_verification_gap_across_refresh_ms"] = max(refresh_gaps, default=None)


def evaluate_expiry(result, flow_data, start, end, preflight, violations):
    for flow, samples, failure_time, failed_challenge in flow_data:
        result["held_flows"].append({
            "flow": flow, "challenges": held_exchange_counts(samples, failed_challenge, start, end),
            "failure_from_trigger_ms": ms(failure_time - start) if failure_time is not None else None,
            "failed_challenge": describe(failed_challenge, start),
        })
        if not latest_before(samples, start) or failure_time is None or not start <= failure_time < end:
            preflight.append("held_stream_missing_baseline_or_failure_inside_blackout")
        if any(item.end >= start for item in samples):
            violations.append("original_held_stream_verified_at_or_after_expiry")


def held_exchange_counts(samples, failed_challenge, start, end):
    recorded = samples if failed_challenge is None else samples + [failed_challenge]
    return exchange_counts(recorded, start, end)


def finish(result, preflight, violations):
    result["insufficient_evidence"] = sorted(set(preflight))
    result["violations"] = sorted(set(violations))
    result["verdict"] = "failed" if violations else "insufficient_evidence" if preflight else "passed"
    return result


def add_arguments(parser):
    parser.add_argument("--traffic", required=True, type=Path)
    parser.add_argument("--uart-journal", required=True, type=Path)
    parser.add_argument("--mode", required=True, choices=("soft", "expiry"))
    parser.add_argument("--fault", required=True, choices=("silence", "abort"))
    parser.add_argument("--max-gap", type=float, help="maximum observed held heartbeat gap in seconds")
    parser.add_argument("--min-held", type=int)


def run(args, parser):
    if args.mode == "soft" and (args.max_gap is None or not isfinite(args.max_gap) or args.max_gap <= 0):
        parser.error("--mode soft needs a positive --max-gap")
    if args.fault == "abort" and args.mode != "soft":
        parser.error("--fault abort requires --mode soft")
    minimum = args.min_held if args.min_held is not None else (23 if args.mode == "soft" else 2)
    if not (2 <= minimum <= 23) or (args.fault == "abort" and minimum != 23):
        parser.error("use 2–23 as the minimum held count and 23 for abort")
    try:
        result = evaluate(read_jsonl(args.traffic), read_jsonl(args.uart_journal),
                          args.mode, args.fault, minimum, args.max_gap)
    except InvalidEvidence as error:
        print(json.dumps({"verdict": "invalid_evidence", "error": str(error)}))
        return 2
    except (OSError, ValueError, TypeError, OverflowError):
        print(json.dumps({"verdict": "invalid_evidence", "error": "cannot read evidence journals"}))
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["verdict"] == "passed" else 1
