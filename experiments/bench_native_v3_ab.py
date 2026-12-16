#!/usr/bin/env python3
"""Interleaved A/B: native answer kernel v2 vs v3, in-process.

Pre-registered in AEGIS-PIR-ALTERNATIVES-2026-12-15.md: PASS iff v3
median >= 1.15x v2 in BOTH runs (n=1,920 calls/kernel/run,
alternating order per round, byte-identical vs plain path asserted,
same table/masks). Run:
  PYTHONPATH=src python3 experiments/bench_native_v3_ab.py
"""
from __future__ import annotations
import ctypes, json, os, secrets, statistics, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from bench_two_node_pir import make_records  # noqa: E402
from anonlab.pir_two_server import PirReferenceServer  # noqa: E402

N, R, CALLS, RUNS = 10_000, 1024, 1920, 2


def main():
    records = make_records(N, R)
    plain = PirReferenceServer(records)
    native = PirReferenceServer(records)
    native.precompute_native_blocks(5)
    lib, _table, blocks, width, words, table_addr = native._native
    out = ctypes.create_string_buffer(words * 8)
    out_addr = ctypes.addressof(out)
    masks = [secrets.token_bytes((N + 7) // 8) for _ in range(64)]
    kernels = {"v2": lib.aegis_pir_answer_subset_v2,
               "v3": lib.aegis_pir_answer_subset_v3}
    for name, fn in kernels.items():  # byte-identical vs plain
        for mask in masks[:8]:
            fn(table_addr, mask + bytes(8), out_addr, blocks, width, words)
            assert ctypes.string_at(out_addr, R) == plain.answer(mask), name
    result = {"n": N, "record_bytes": R, "calls_per_kernel": CALLS,
              "loadavg_start": os.getloadavg(), "runs": []}
    for run in range(RUNS):
        times = {"v2": [], "v3": []}
        rounds = CALLS // 240
        for rnd in range(rounds):
            order = ["v2", "v3"] if rnd % 2 == 0 else ["v3", "v2"]
            for name in order:
                fn = kernels[name]
                for i in range(240):
                    mask = masks[(rnd * 240 + i) % len(masks)] + bytes(8)
                    t = time.perf_counter_ns()
                    fn(table_addr, mask, out_addr, blocks, width, words)
                    times[name].append(time.perf_counter_ns() - t)
        v2 = statistics.median(times["v2"]) / 1e6
        v3 = statistics.median(times["v3"]) / 1e6
        result["runs"].append({"run": run + 1, "v2_p50_ms": round(v2, 4),
                               "v3_p50_ms": round(v3, 4),
                               "speedup": round(v2 / v3, 4)})
    result["loadavg_end"] = os.getloadavg()
    result["criterion"] = "v3 >= 1.15x v2 median in both runs"
    result["pass"] = all(r["speedup"] >= 1.15 for r in result["runs"])
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
