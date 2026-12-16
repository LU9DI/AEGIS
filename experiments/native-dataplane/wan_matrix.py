#!/usr/bin/env python3
"""Paired WAN-emulation matrix for wan_harness (userspace proxy, NOT netem/WAN).

Presets:
  grid     rate {10,100,500} x RTT {20,50,150}ms x loss {0,.5,1,5,10,20}%
           arms direct(hops0)/C(hops1)/B(hops3), mode=recovery, paired seed
  recovery extreme-loss modes baseline/recovery/multipath vs paired direct
  quick    smoke subset
  outliers the 8 grid cells outside 99.6-100.3% in #191 (see doc
           correction), interleaved reps: arm order rotates per rep,
           seed paired per rep, ratio = median of per-rep ratios
Transfer size ~2s at shaped rate, clamped [2MiB, 64MiB]; frame 16KiB
(32KiB at 500 Mb/s). Output: markdown table + JSON lines file.
"""
import argparse, json, statistics, subprocess, sys

def run(binary, rate, rtt, loss, hops, mode, seed):
    nbytes = int(min(max(rate * 1e6 / 8 * 2, 2 * 1024**2), 64 * 1024**2))
    frame = 32768 if rate >= 500 else 16384
    cmd = [binary, f"--rate-mbps={rate}", f"--rtt-ms={rtt}", f"--loss-pct={loss}",
           f"--hops={hops}", f"--mode={mode}", f"--bytes={nbytes}",
           f"--frame={frame}", f"--seed={seed}"]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if out.returncode != 0:
        raise RuntimeError(f"{cmd} -> {out.returncode} {out.stderr} {out.stdout}")
    return json.loads(out.stdout.strip().splitlines()[-1])

OUTLIER_CELLS = [(10, 20, 10), (10, 20, 20), (100, 20, 0), (100, 20, 1),
                 (500, 20, 10), (500, 50, 10), (500, 150, 10), (500, 150, 20)]

def rotated_arms(rep):
    """Arm order rotated per rep so host contention is not arm-confounded."""
    arms = [0, 1, 3]
    k = rep % len(arms)
    return arms[k:] + arms[:k]

def median_ratio(arm_goodputs, direct_goodputs):
    """Median of per-rep paired ratios (%), not ratio of medians."""
    return statistics.median(100 * a / d for a, d in zip(arm_goodputs, direct_goodputs))

def median_run(binary, rate, rtt, loss, hops, mode, reps):
    runs = [run(binary, rate, rtt, loss, hops, mode, 42 + i) for i in range(reps)]
    med = dict(runs[0])
    for k in ("goodput_mbps", "lat_p50_ms", "lat_p95_ms", "lat_p99_ms",
              "drain_ms", "cpu_pct_one_core", "wall_s"):
        med[k] = statistics.median(r[k] for r in runs)
    med["retx"] = statistics.median(r["retx"] for r in runs)
    med["verify_fail"] = sum(r["verify_fail"] for r in runs)
    med["reps"] = reps
    return med

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default="./wan_harness")
    ap.add_argument("--preset", choices=["grid", "recovery", "quick", "outliers"], default="grid")
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--json-out", default="")
    a = ap.parse_args()
    rows = []
    if a.preset == "grid":
        cells = [(rate, rtt, loss) for rate in (10, 100, 500)
                 for rtt in (20, 50, 150) for loss in (0, 0.5, 1, 5, 10, 20)]
        arms = [(0, "direct"), (1, "C-1hop"), (3, "B-3hop")]
        print("| Mb/s | RTT ms | loss % | direct | C 1-hop | C %dir | B 3-hop | B %dir | C p50/p95/p99 ms | B p99 | C CPU% |")
        print("|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|")
        for rate, rtt, loss in cells:
            res = {}
            for hops, name in arms:
                res[name] = median_run(a.binary, rate, rtt, loss, hops, "recovery", a.reps)
                rows.append(res[name])
            d, c, b = res["direct"], res["C-1hop"], res["B-3hop"]
            print(f"| {rate} | {rtt} | {loss} | {d['goodput_mbps']:.1f} | {c['goodput_mbps']:.1f} | "
                  f"{100*c['goodput_mbps']/d['goodput_mbps']:.1f}% | {b['goodput_mbps']:.1f} | "
                  f"{100*b['goodput_mbps']/d['goodput_mbps']:.1f}% | "
                  f"{c['lat_p50_ms']:.0f}/{c['lat_p95_ms']:.0f}/{c['lat_p99_ms']:.0f} | "
                  f"{b['lat_p99_ms']:.0f} | {c['cpu_pct_one_core']:.0f} |", flush=True)
    elif a.preset == "recovery":
        cells = [(100, 50, 10), (100, 50, 20), (100, 150, 20),
                 (500, 50, 10), (500, 150, 20), (10, 150, 20)]
        print("| Mb/s | RTT | loss% | direct(rec) | baseline | recovery | multipath | rec %dir | base drain ms | rec drain | multi drain | rec p99 | base p99 |")
        print("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for rate, rtt, loss in cells:
            d = median_run(a.binary, rate, rtt, loss, 0, "recovery", a.reps)
            res = {m: median_run(a.binary, rate, rtt, loss, 1, m, a.reps)
                   for m in ("baseline", "recovery", "multipath")}
            rows += [d, *res.values()]
            print(f"| {rate} | {rtt} | {loss} | {d['goodput_mbps']:.1f} | "
                  f"{res['baseline']['goodput_mbps']:.1f} | {res['recovery']['goodput_mbps']:.1f} | "
                  f"{res['multipath']['goodput_mbps']:.1f} | "
                  f"{100*res['recovery']['goodput_mbps']/d['goodput_mbps']:.1f}% | "
                  f"{res['baseline']['drain_ms']:.0f} | {res['recovery']['drain_ms']:.0f} | "
                  f"{res['multipath']['drain_ms']:.0f} | {res['recovery']['lat_p99_ms']:.0f} | "
                  f"{res['baseline']['lat_p99_ms']:.0f} |", flush=True)
    elif a.preset == "outliers":
        reps = max(a.reps, 3)
        print("| Mb/s | RTT ms | loss % | direct reps | C reps | C med ratio% (min-max) | B reps | B med ratio% (min-max) |")
        print("|---:|---:|---:|---|---|---|---|---|")
        for rate, rtt, loss in OUTLIER_CELLS:
            per = {0: [], 1: [], 3: []}
            for rep in range(reps):
                for hops in rotated_arms(rep):
                    r = run(a.binary, rate, rtt, loss, hops, "recovery", 42 + rep)
                    per[hops].append(r); rows.append(r)
            d = [r["goodput_mbps"] for r in per[0]]
            cells = []
            for hops in (1, 3):
                g = [r["goodput_mbps"] for r in per[hops]]
                ratios = [100 * x / y for x, y in zip(g, d)]
                cells.append("/".join(f"{x:.1f}" for x in g))
                cells.append(f"{median_ratio(g, d):.1f} ({min(ratios):.1f}-{max(ratios):.1f})")
            print(f"| {rate} | {rtt} | {loss} | " + "/".join(f"{x:.1f}" for x in d) +
                  f" | {cells[0]} | {cells[1]} | {cells[2]} | {cells[3]} |", flush=True)
    else:
        for rate, rtt, loss in [(100, 50, 1), (100, 50, 20)]:
            for hops in (0, 1, 3):
                r = run(a.binary, rate, rtt, loss, hops, "recovery", 42)
                rows.append(r); print(json.dumps(r), flush=True)
    if a.json_out:
        with open(a.json_out, "w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")
    bad = sum(r["verify_fail"] for r in rows)
    print(f"\nrows={len(rows)} verify_fail_total={bad} "
          f"transport={rows[0]['transport']} impair={rows[0]['impair']}", file=sys.stderr)
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
