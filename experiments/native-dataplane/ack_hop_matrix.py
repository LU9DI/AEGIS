#!/usr/bin/env python3
"""Paired e2e-ACK vs hop-local-ACK matrix for wan_harness (median of reps).

Cells: 100 Mb/s x RTT 50/150 ms x loss 0/5/20%, plus 500 Mb/s cells
50/5 and 150/20. Arms per cell, same seed: direct (hops=0), C e2e
(hops=1), C hop (hops=1 --ack=hop), B e2e (hops=3), B hop (hops=3
--ack=hop). Hop mode splits RTT/loss across links (per-link loss
compounded to the paired end-to-end loss). lat_rx_* is first-send to
receiver arrival in every arm; lat_* (sender ACK) is first-link only
in hop mode and must not be compared across ack scopes.
Usage: python3 ack_hop_matrix.py --binary ./wan_harness [--reps 3]
Prints one JSON line per run, then a markdown table of medians.
"""
import argparse, json, statistics, subprocess, sys

ARMS = [("direct", ["--hops=0"]), ("C-e2e", ["--hops=1"]),
        ("C-hop", ["--hops=1", "--ack=hop"]), ("B-e2e", ["--hops=3"]),
        ("B-hop", ["--hops=3", "--ack=hop"])]
CELLS = [(100, 50, 0), (100, 50, 5), (100, 50, 20), (100, 150, 0),
         (100, 150, 5), (100, 150, 20), (500, 50, 5), (500, 150, 20)]

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--binary", required=True)
    ap.add_argument("--reps", type=int, default=3); a = ap.parse_args()
    rows = {}
    for rate, rtt, loss in CELLS:
        nbytes = 33554432 if rate == 500 else 8388608
        frame = 32768 if rate == 500 else 16384
        for name, extra in ARMS:
            runs = []
            for rep in range(a.reps):
                cmd = [a.binary, f"--rate-mbps={rate}", f"--rtt-ms={rtt}",
                       f"--loss-pct={loss}", f"--bytes={nbytes}",
                       f"--frame={frame}", f"--seed={42 + rep}"] + extra
                out = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
                r = json.loads(out.stdout.strip().splitlines()[-1]); r["arm"] = name
                print(json.dumps(r), flush=True)
                assert r["complete"] == 1 and r["verify_fail"] == 0, r
                runs.append(r)
            med = {k: statistics.median([r[k] for r in runs]) for k in
                   ("goodput_mbps", "lat_rx_p50_ms", "lat_rx_p95_ms",
                    "lat_rx_p99_ms", "drain_ms", "cpu_pct_one_core",
                    "retx", "relay_retx", "relay_buffer_drops")}
            rows[(rate, rtt, loss, name)] = med
    print("\n| Mb/s | RTT | loss% | arm | goodput | %direct | rx p50 | rx p95 | rx p99 | drain ms | CPU% | retx tx/relay |")
    print("|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---|")
    for rate, rtt, loss in CELLS:
        d = rows[(rate, rtt, loss, "direct")]["goodput_mbps"]
        for name, _ in ARMS:
            m = rows[(rate, rtt, loss, name)]
            print(f"| {rate} | {rtt} | {loss} | {name} | {m['goodput_mbps']:.1f} | "
                  f"{100*m['goodput_mbps']/d:.1f}% | {m['lat_rx_p50_ms']:.0f} | "
                  f"{m['lat_rx_p95_ms']:.0f} | {m['lat_rx_p99_ms']:.0f} | "
                  f"{m['drain_ms']:.0f} | {m['cpu_pct_one_core']:.0f} | "
                  f"{m['retx']:.0f}/{m['relay_retx']:.0f} |")
    return 0

if __name__ == "__main__":
    sys.exit(main())
