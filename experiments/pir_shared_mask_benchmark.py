"""Benchmark for the experimental N-server shared-mask PIR component.

Loopback only. Measures correctness, wire bytes and latency on the real
generic retrieval path, plus an empirical collusion probe (subset-XOR
index recovery) with a positive control (the old 2-server pair, whose
mask XOR is the one-hot target). The probe is a regression check, not a
privacy proof; no privacy/ZK/maturity claim. Metadata and timing
channels are out of scope. Threshold pre-registered in
experiments/IDEAS-INVENTORY-2026-12-11.md before implementation.

Usage: PYTHONPATH=src python3 experiments/pir_shared_mask_benchmark.py
           [--check] [--output PATH]
"""
from __future__ import annotations

import argparse
import asyncio
from itertools import combinations
import json
import math
from pathlib import Path
import secrets
import statistics
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from anonlab.cli import write_output_text  # noqa: E402
from anonlab.pir_rpc import (  # noqa: E402
    AuthenticatedPirRpcServer,
    ExperimentalPirAbort,
    PirRpcEndpoint,
    augment_records_experimental,
    make_experimental_shared_masks,
    retrieve_experimental_pir_shared_mask,
)
from anonlab.pir_two_server import make_query_pair  # noqa: E402

DATA_BYTES = 32
TAG_BYTES = 16
EPOCH = 7
SIZES = (64, 1024, 4096)
SERVER_COUNTS = (3, 4, 5, 8)
RETRIEVALS = 20


def collusion_probe(server_count: int, trials: int = 2000) -> dict:
    """Max subset-XOR index recovery over proper subsets of size >= 2."""
    target = 5
    one_hot = (1 << target).to_bytes(2, "little")
    subsets = [s for r in range(2, server_count)
               for s in combinations(range(server_count), r)]
    recovered = {s: 0 for s in subsets}
    for _ in range(trials):
        masks = make_experimental_shared_masks(
            16, target, server_count=server_count)
        for subset in subsets:
            combined = bytearray(2)
            for pos in subset:
                for i, value in enumerate(masks[pos]):
                    combined[i] ^= value
            recovered[subset] += bytes(combined) == one_hot
    control = sum(
        bytes(a ^ b for a, b in zip(*make_query_pair(16, target))) == one_hot
        for _ in range(trials))
    return {
        "server_count": server_count,
        "trials": trials,
        "subsets": len(subsets),
        "max_subset_recovery": max(recovered.values()),
        "positive_control_old_pair_recovery": control,
    }


async def _benchmark_size(item_count: int) -> list[dict]:
    records = tuple(
        bytes((i * 31 + j * 7) % 256 for j in range(DATA_BYTES))
        for i in range(item_count))
    authority_key = secrets.token_bytes(32)
    augmented = augment_records_experimental(
        records, epoch=EPOCH, authority_key=authority_key)
    keys = [secrets.token_bytes(32) for _ in range(max(SERVER_COUNTS))]
    kw = dict(max_requests_per_second=500.0, request_burst=500)
    servers = [
        await AuthenticatedPirRpcServer(
            augmented, server_id=f"bench-{i}", shared_key=keys[i], **kw
        ).start()
        for i in range(max(SERVER_COUNTS))
    ]
    endpoints = tuple(
        PirRpcEndpoint(f"bench-{i}", "127.0.0.1", servers[i].port, keys[i])
        for i in range(max(SERVER_COUNTS)))
    pinned = servers[0].snapshot_sha256
    rows = []
    try:
        for count in SERVER_COUNTS:
            latencies_ms = []
            correct = 0
            result = None
            for trial in range(RETRIEVALS):
                target = (trial * 997) % item_count
                start = time.perf_counter()
                result = await retrieve_experimental_pir_shared_mask(
                    endpoints[:count], item_count, target, epoch=EPOCH,
                    authority_key=authority_key, data_bytes=DATA_BYTES,
                    expected_snapshot_sha256=pinned, timeout_seconds=5)
                latencies_ms.append((time.perf_counter() - start) * 1000)
                correct += result.record == records[target]
            assert result is not None
            rows.append({
                "item_count": item_count,
                "server_count": count,
                "retrievals": RETRIEVALS,
                "correct": correct,
                "query_bytes_per_server": result.query_bytes_per_server,
                "response_bytes_per_server": result.response_bytes_per_server,
                "total_bytes": count * (result.query_bytes_per_server
                                        + result.response_bytes_per_server),
                "latency_median_ms": round(statistics.median(latencies_ms), 3),
                "latency_p95_ms": round(
                    sorted(latencies_ms)[math.ceil(0.95 * len(latencies_ms)) - 1], 3),
            })
        # Abort probe: one faulty replica of 4, flip one data bit.
        aborted = 0
        if item_count == SIZES[0]:
            size = DATA_BYTES + TAG_BYTES
            delta = (1).to_bytes(size, "little")
            for pos in range(4):
                orig = servers[pos]._reference.answer
                servers[pos]._reference.answer = (
                    lambda q, o=orig: bytes(
                        x ^ y for x, y in zip(o(q), delta, strict=True)))
                for target in (0, 1, 32, 63):
                    try:
                        await retrieve_experimental_pir_shared_mask(
                            endpoints[:4], item_count, target, epoch=EPOCH,
                            authority_key=authority_key,
                            data_bytes=DATA_BYTES,
                            expected_snapshot_sha256=pinned, timeout_seconds=5)
                    except ExperimentalPirAbort:
                        aborted += 1
                servers[pos]._reference.answer = orig
            rows.append({"abort_probe": {"trials": 16, "aborted": aborted}})
    finally:
        await asyncio.gather(*(s.close() for s in servers))
    return rows


async def run() -> dict:
    configs: list[dict] = []
    abort = None
    for item_count in SIZES:
        for row in await _benchmark_size(item_count):
            if "abort_probe" in row:
                abort = row["abort_probe"]
            else:
                configs.append(row)
    return {
        "benchmark": "experimental shared-mask PIR (loopback)",
        "data_bytes": DATA_BYTES,
        "tag_bytes": TAG_BYTES,
        "configs": configs,
        "collusion_probes": [collusion_probe(4), collusion_probe(5)],
        "abort_probe": abort,
        "claims": "none: no privacy/ZK/maturity claim; probe is empirical",
    }


def check(report: dict) -> list[str]:
    failures = []
    total = sum(c["retrievals"] for c in report["configs"])
    correct = sum(c["correct"] for c in report["configs"])
    if (correct, total) != (240, 240):
        failures.append(f"correctness {correct}/{total} != 240/240")
    for c in report["configs"]:
        query = math.ceil(c["item_count"] / 8)
        if c["query_bytes_per_server"] != query:
            failures.append(f"query bytes {c} != {query}")
        if c["response_bytes_per_server"] != DATA_BYTES + TAG_BYTES:
            failures.append(f"response bytes {c}")
        if c["total_bytes"] != c["server_count"] * (query + 48):
            failures.append(f"total bytes {c}")
        if c["latency_p95_ms"] > 250:
            failures.append(f"p95 {c['latency_p95_ms']}ms > 250ms {c}")
    big = [c for c in report["configs"]
           if c["item_count"] == 4096 and c["server_count"] == 8][0]
    if big["latency_median_ms"] > 100:
        failures.append(f"median n=4096 N=8 {big['latency_median_ms']}ms > 100ms")
    for probe in report["collusion_probes"]:
        if probe["max_subset_recovery"] > 3:
            failures.append(f"subset recovery {probe}")
        if probe["positive_control_old_pair_recovery"] != probe["trials"]:
            failures.append(f"positive control {probe}")
    if report["abort_probe"] != {"trials": 16, "aborted": 16}:
        failures.append(f"abort probe {report['abort_probe']}")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="exit nonzero if pre-registered thresholds fail")
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    report = asyncio.run(run())
    text = json.dumps(report, indent=2) + "\n"
    if args.output:
        write_output_text(args.output, text)
    print(text, end="")
    failures = check(report)
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    if failures:
        print("VERDICT: FAILED pre-registered threshold", file=sys.stderr)
        return 1 if args.check else 0
    print("VERDICT: PASSED pre-registered threshold", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
