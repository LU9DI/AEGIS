"""Cost benchmark: two-server XOR PIR vs plain encrypted fetch (roadmap item 6).

Roadmap item 6 in ``docs/ROADMAP.md``: "Benchmark any application-specific
FHE use against PIR/plain encrypted fetch; no generic FHE claim for
full-page browsing."

No FHE backend exists in this repo (and none is added here), so this
harness measures the two baselines any future FHE proposal must beat,
on identical synthetic databases:

1. Two-server XOR PIR (``anonlab.pir_two_server``, measured locally):
   each of two non-colluding replicas receives a uniform random bitmask
   of ceil(N/8) bytes and returns one record-sized XOR answer. Neither
   replica learns the index (assuming non-collusion).
2. Plain encrypted fetch (analytic model, constants stated below):
   one server, client sends the index in an encrypted request and
   receives the record encrypted. Cheapest in bytes/CPU, but the
   server learns exactly which record was fetched.
3. Full-database download (analytic): client downloads every record;
   the server learns nothing about the index, at N x record bytes.

Pre-registered hypotheses (written before first run):

H1. Correctness: every measured PIR retrieval returns the exact record.
H2. Wire bytes match the analytic formulas exactly for PIR
    (up = 2*ceil(N/8), down = 2*R); plain fetch is always fewer total
    bytes than PIR, and PIR is always fewer total bytes than full
    download for N >= 16 (crossover is at small N, computed exactly).
H3. Server work: PIR expected XOR volume is N*R/2 bytes per replica
    (half the mask bits set on average), i.e. a factor ~N/2 over the
    O(R) plain fetch; measured local PIR time grows with N*R
    (monotone across the grid's diagonal, ratio reported, not hidden).
H4. The privacy premium is therefore quantified, not asserted:
    PIR buys index-hiding from each single replica at ~2x download,
    ceil(N/8)-byte uploads to two replicas, and O(N*R) server work.
    Any FHE/single-server-PIR proposal must report against these
    numbers at the same (N, R) before claiming an advantage.

Honesty bounds: local in-process timing of the unoptimized Python
reference implementation (byte-at-a-time XOR loop); no network, no
TLS, no WAN latency, no FHE measurement. Plain-fetch/full-download
figures are analytic with the explicit constants below, not measured
transfers. Synthetic data only, pinned seed.

Run:
    PYTHONPATH=src python experiments/pir_cost_benchmark.py \
        --output experiments/pir-cost-benchmark-v0.27.json
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import random
import statistics
import sys
import time
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from anonlab.cli import write_output_text  # noqa: E402
from anonlab.pir_two_server import PirReferenceServer, retrieve_two_server_pir  # noqa: E402

# Analytic plain-fetch model constants (stated, not measured):
# request = encrypted index request incl. framing/headers allowance;
# response overhead = AEAD tag (16) + record header/framing allowance.
PLAIN_REQUEST_BYTES = 128
PLAIN_RESPONSE_OVERHEAD_BYTES = 32
FULL_DOWNLOAD_REQUEST_BYTES = 128


@dataclass(frozen=True)
class CostConfig:
    seed: int = 20261211
    item_counts: tuple[int, ...] = (16, 256, 1024, 4096)
    record_bytes: tuple[int, ...] = (256, 4096, 16384)
    repeats: int = 5


def analytic_costs(item_count: int, record_bytes: int) -> dict[str, Any]:
    """Exact wire/work formulas for the three retrieval strategies."""
    if item_count < 1 or record_bytes < 1:
        raise ValueError("item_count and record_bytes must be positive")
    mask = (item_count + 7) // 8
    pir = {
        "upload_bytes": 2 * mask,
        "download_bytes": 2 * record_bytes,
        "servers": 2,
        "expected_server_xor_bytes_per_replica": item_count * record_bytes / 2,
        "server_learns_index": False,
        "assumption": "two non-colluding replicas with identical databases",
    }
    plain = {
        "upload_bytes": PLAIN_REQUEST_BYTES,
        "download_bytes": record_bytes + PLAIN_RESPONSE_OVERHEAD_BYTES,
        "servers": 1,
        "server_work_bytes": record_bytes,
        "server_learns_index": True,
        "assumption": "single server; encrypted channel hides content, not the requested index",
    }
    full = {
        "upload_bytes": FULL_DOWNLOAD_REQUEST_BYTES,
        "download_bytes": item_count * record_bytes,
        "servers": 1,
        "server_work_bytes": item_count * record_bytes,
        "server_learns_index": False,
        "assumption": "client downloads the whole database",
    }
    for entry in (pir, plain, full):
        entry["total_bytes"] = entry["upload_bytes"] + entry["download_bytes"]
    return {"pir_two_server": pir, "plain_encrypted_fetch": plain, "full_download": full}


def measure_pir(item_count: int, record_bytes: int, *, seed: int, repeats: int) -> dict[str, Any]:
    rng = random.Random(seed + item_count * 100003 + record_bytes)
    records = tuple(rng.randbytes(record_bytes) for _ in range(item_count))
    server_a, server_b = PirReferenceServer(records), PirReferenceServer(records)
    target = rng.randrange(item_count)
    times_ms: list[float] = []
    correct = 0
    query_bytes = response_bytes = 0
    for rep in range(repeats):
        start = time.perf_counter()
        transfer = retrieve_two_server_pir(
            server_a, server_b, target, rng=random.Random(seed + rep),
            allow_insecure_rng_for_testing=True
        )
        times_ms.append((time.perf_counter() - start) * 1000.0)
        correct += transfer.record == records[target]
        query_bytes, response_bytes = (
            transfer.query_bytes_per_server,
            transfer.response_bytes_per_server,
        )
    return {
        "repeats": repeats,
        "correct": correct,
        "measured_query_bytes_per_server": query_bytes,
        "measured_response_bytes_per_server": response_bytes,
        "median_ms": statistics.median(times_ms),
        "min_ms": min(times_ms),
        "max_ms": max(times_ms),
    }


def run_benchmark(config: CostConfig = CostConfig()) -> dict[str, Any]:
    cells: list[dict[str, Any]] = []
    for item_count in config.item_counts:
        for record_bytes in config.record_bytes:
            if item_count * record_bytes > 64 * 1024 * 1024:
                continue  # reference implementation database cap
            costs = analytic_costs(item_count, record_bytes)
            measured = measure_pir(
                item_count, record_bytes, seed=config.seed, repeats=config.repeats
            )
            pir, plain, full = (
                costs["pir_two_server"],
                costs["plain_encrypted_fetch"],
                costs["full_download"],
            )
            cells.append(
                {
                    "item_count": item_count,
                    "record_bytes": record_bytes,
                    "database_bytes": item_count * record_bytes,
                    "costs": costs,
                    "measured_pir": measured,
                    "wire_matches_analytic": (
                        2 * measured["measured_query_bytes_per_server"] == pir["upload_bytes"]
                        and 2 * measured["measured_response_bytes_per_server"]
                        == pir["download_bytes"]
                    ),
                    "pir_total_vs_plain_ratio": pir["total_bytes"] / plain["total_bytes"],
                    "pir_total_vs_full_ratio": pir["total_bytes"] / full["total_bytes"],
                    "pir_server_work_vs_plain_factor": (
                        pir["expected_server_xor_bytes_per_replica"] / plain["server_work_bytes"]
                    ),
                }
            )
    # Exact crossover: smallest N where PIR total < full-download total (R=4096).
    crossover = next(
        n
        for n in range(1, 100000)
        if analytic_costs(n, 4096)["pir_two_server"]["total_bytes"]
        < analytic_costs(n, 4096)["full_download"]["total_bytes"]
    )
    diagonal_pairs = {(256, 256), (256, 4096), (4096, 4096)}
    diagonal = [c for c in cells if (c["item_count"], c["record_bytes"]) in diagonal_pairs]
    return {
        "experiment": "pir_two_server_vs_plain_encrypted_fetch_cost",
        "roadmap_item": 6,
        "seed": config.seed,
        "model_constants": {
            "plain_request_bytes": PLAIN_REQUEST_BYTES,
            "plain_response_overhead_bytes": PLAIN_RESPONSE_OVERHEAD_BYTES,
            "full_download_request_bytes": FULL_DOWNLOAD_REQUEST_BYTES,
        },
        "cells": cells,
        "summary": {
            "all_correct": all(
                c["measured_pir"]["correct"] == c["measured_pir"]["repeats"] for c in cells
            ),
            "all_wire_matches_analytic": all(c["wire_matches_analytic"] for c in cells),
            "plain_always_fewer_bytes_than_pir": all(
                c["costs"]["plain_encrypted_fetch"]["total_bytes"]
                < c["costs"]["pir_two_server"]["total_bytes"]
                for c in cells
            ),
            "pir_always_fewer_bytes_than_full_in_grid": all(
                c["costs"]["pir_two_server"]["total_bytes"]
                < c["costs"]["full_download"]["total_bytes"]
                for c in cells
            ),
            "crossover_n_at_record_4096": crossover,
            "diagonal_median_ms": {
                f"N={c['item_count']},R={c['record_bytes']}": c["measured_pir"]["median_ms"]
                for c in sorted(diagonal, key=lambda c: c["database_bytes"])
            },
        },
        "fhe_note": (
            "No FHE backend exists in this repo and none was measured. "
            "These PIR/plain-fetch numbers are the baselines a future "
            "application-specific FHE proposal must beat at equal (N, R); "
            "no generic FHE claim for full-page browsing is made."
        ),
        "bounds": (
            "Local in-process timing of the unoptimized Python reference "
            "implementation; no network/TLS/WAN. Plain-fetch and "
            "full-download figures are analytic with stated constants."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--repeats", type=int, default=CostConfig.repeats)
    args = parser.parse_args()
    result = run_benchmark(CostConfig(repeats=args.repeats))
    text = json.dumps(result, indent=2, sort_keys=True)
    if args.output:
        write_output_text(args.output, text)
    print(json.dumps(result["summary"], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
