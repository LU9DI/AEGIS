#!/usr/bin/env python3
"""Interleaved A/B: native answer v2 vs v2_par (2 and 4 threads).

Pre-registered in AEGIS-PIR-PARALLEL-ANSWER-2026-12-15.md: PASS iff
par4 median >= 1.50x v2 in BOTH runs (n=1,920 calls/kernel/run,
alternating order per round, byte-identical vs plain asserted, same
table/masks). par2 is secondary/reported only. Run:
  PYTHONPATH=src python3 experiments/bench_native_par_ab.py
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
    lib.aegis_pir_answer_subset_v2_par.argtypes = (
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p]
        + [ctypes.c_int] * 4)
    lib.aegis_pir_answer_subset_v2_par.restype = None
    out = ctypes.create_string_buffer(words * 8)
    out_addr = ctypes.addressof(out)
    masks = [secrets.token_bytes((N + 7) // 8) for _ in range(64)]

    def call(name, mask):
        if name == "v2":
            lib.aegis_pir_answer_subset_v2(
                table_addr, mask, out_addr, blocks, width, words)
        else:
            lib.aegis_pir_answer_subset_v2_par(
                table_addr, mask, out_addr, blocks, width, words,
                int(name[3:]))

    for name in ("v2", "par2", "par4"):  # byte-identical vs plain
        for mask in masks[:8]:
            call(name, mask + bytes(8))
            assert ctypes.string_at(out_addr, R) == plain.answer(mask), name
    result = {"n": N, "record_bytes": R, "calls_per_kernel": CALLS,
              "cpus": os.cpu_count(), "loadavg_start": os.getloadavg(),
              "runs": []}
    names = ["v2", "par2", "par4"]
    for run in range(RUNS):
        times = {name: [] for name in names}
        rounds = CALLS // 240
        for rnd in range(rounds):
            order = names if rnd % 2 == 0 else names[::-1]
            for name in order:
                for i in range(240):
                    mask = masks[(rnd * 240 + i) % len(masks)] + bytes(8)
                    t = time.perf_counter_ns()
                    call(name, mask)
                    times[name].append(time.perf_counter_ns() - t)
        med = {name: statistics.median(times[name]) / 1e6
               for name in names}
        result["runs"].append({
            "run": run + 1,
            **{f"{name}_p50_ms": round(med[name], 4) for name in names},
            "par2_speedup": round(med["v2"] / med["par2"], 4),
            "par4_speedup": round(med["v2"] / med["par4"], 4)})
    result["loadavg_end"] = os.getloadavg()
    result["criterion"] = "par4 >= 1.50x v2 median in both runs"
    result["pass"] = all(r["par4_speedup"] >= 1.50
                         for r in result["runs"])
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
