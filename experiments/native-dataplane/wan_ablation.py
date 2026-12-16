#!/usr/bin/env python3
"""Etapa-3 paired ablation (LABELLED userspace emulation, NOT WAN/netem).

Arms, same seed/cell, interleaved with rotating order, AEAD on:
  direct  hops=0 plain paired denominator
  A       current: hops=3 nested AES-256-GCM, e2e ACK, recovery mode
  C       discovery (PIR control-only, simulated --discovery-ms in wall)
          + 1-hop bulk
  D-miss  discovery + cache miss + 1-hop bulk (wire = C; Rust engine
          NOT run here, see B)
  D-hit   discovery + cache hit: local AEAD open, wire_bulk_bytes=0,
          reported separately, never averaged with miss
  B       Rust current (experiments/native-dataplane/rust): now speaks
          the wan-v1 pairable interface (wan_arm_contract.py): same JSON
          row, --selftest probe, exit-3 NOT_RUN refusal. It still cannot
          reproduce userspace GE/jitter, so in THIS emulation it stays
          NOT_RUN (probed if --rust-binary given); it pairs for real
          under external impairment via wan_two_host_operator.sh /
          netem (--impair=off). Never paired against impaired arms here.

Impairment: Gilbert-Elliott burst loss (fwd+rev) + asymmetric uniform
jitter (fwd != rev). Gates per cell (median of per-rep paired ratios):
  Gate A throughput >= 95% of paired direct (miss arms; hit separate)
  Gate B lat_rx p50 and p95 ratio <= 1.05 vs paired direct
  Gate C privacy/integrity 100%: verify_fail == 0 every run, tamper
         selftest PASS, D-hit wire_bulk_bytes == 0. 1-hop is NOT
         anonymous (NON-CLAIMS unchanged); PIR is control/discovery
         only, bulk is the encrypted data plane.
Real WAN needs two operator hosts (see wan_ablation_operator.sh).
"""
import argparse, json, statistics, subprocess, sys

CELLS = [  # rate, rtt, ge_p, ge_r, ge_loss_bad, jit_fwd, jit_rev
    (100, 50, 0.02, 0.20, 0.90, 8, 2),
    (100, 150, 0.02, 0.20, 0.90, 15, 5),
    (500, 50, 0.01, 0.30, 0.80, 5, 20),
    (10, 50, 0.05, 0.25, 0.95, 10, 3),
]
ARMS = ["direct", "A", "C", "D-miss", "D-hit"]

def arm_args(arm, cell, seed, nbytes, frame, discovery_ms):
    rate, rtt, p, r, lb, jf, jr = cell
    base = [f"--rate-mbps={rate}", f"--rtt-ms={rtt}", f"--bytes={nbytes}",
            f"--frame={frame}", f"--seed={seed}", "--loss-model=ge",
            f"--ge-p={p}", f"--ge-r={r}", "--ge-loss-good=0.001",
            f"--ge-loss-bad={lb}", f"--jitter-fwd-ms={jf}",
            f"--jitter-rev-ms={jr}", "--mode=recovery"]
    if arm == "direct":
        return base + ["--hops=0"]
    if arm == "A":
        return base + ["--hops=3"]
    if arm == "C":
        return base + ["--hops=1", f"--discovery-ms={discovery_ms}"]
    if arm == "D-miss":
        return base + ["--hops=1", f"--discovery-ms={discovery_ms}", "--cache=miss"]
    return base + ["--hops=1", f"--discovery-ms={discovery_ms}", "--cache=hit"]

def run(binary, args):
    out = subprocess.run([binary, *args], capture_output=True, text=True, timeout=180)
    if out.returncode != 0:
        raise RuntimeError(f"{args} -> {out.returncode} {out.stderr} {out.stdout}")
    return json.loads(out.stdout.strip().splitlines()[-1])

def med_ratio(num, den):
    return statistics.median(a / b for a, b in zip(num, den))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default="./wan_harness")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--discovery-ms", type=float, default=25)
    ap.add_argument("--rust-binary", default="")
    ap.add_argument("--json-out", default="")
    a = ap.parse_args()
    st = run(a.binary, ["--selftest"])
    assert st["selftest"] == "PASS" and st["tamper_rejected"] == 1, st
    rows, summary = [], []
    print("| Mb/s | RTT | GE mean% | jit f/r | arm | goodput med | %direct med (min-max) | "
          "rx p50 ratio | rx p95 ratio | verify_fail | GateA>=95 | GateB<=1.05 |")
    print("|---:|---:|---:|---|---|---:|---|---:|---:|---:|---|---|")
    for cell in CELLS:
        rate, rtt = cell[0], cell[1]
        nbytes = int(min(max(rate * 1e6 / 8 * 2, 2 * 1024**2), 64 * 1024**2))
        frame = 32768 if rate >= 500 else 16384
        per = {arm: [] for arm in ARMS}
        for rep in range(a.reps):
            order = ARMS[rep % len(ARMS):] + ARMS[:rep % len(ARMS)]
            for arm in order:
                r = run(a.binary, arm_args(arm, cell, 42 + rep, nbytes, frame, a.discovery_ms))
                r["arm"] = arm; per[arm].append(r); rows.append(r)
        d = per["direct"]
        for arm in ARMS[1:]:
            rs = per[arm]
            ratios = [100 * x["goodput_mbps"] / y["goodput_mbps"] for x, y in zip(rs, d)]
            p50 = med_ratio([x["lat_rx_p50_ms"] for x in rs], [y["lat_rx_p50_ms"] for y in d])
            p95 = med_ratio([x["lat_rx_p95_ms"] for x in rs], [y["lat_rx_p95_ms"] for y in d])
            vf = sum(x["verify_fail"] for x in rs)
            gate_a = statistics.median(ratios) >= 95
            gate_b = p50 <= 1.05 and p95 <= 1.05
            summary.append({"cell": cell, "arm": arm, "ratio_med": statistics.median(ratios),
                            "p50_ratio": p50, "p95_ratio": p95, "verify_fail": vf,
                            "gate_a": gate_a, "gate_b": gate_b,
                            "wire_bulk_bytes": rs[0].get("wire_bulk_bytes")})
            print(f"| {rate} | {rtt} | {rs[0]['ge_mean_loss_pct']:.2f} | {cell[5]}/{cell[6]} | {arm} | "
                  f"{statistics.median(x['goodput_mbps'] for x in rs):.1f} | "
                  f"{statistics.median(ratios):.1f} ({min(ratios):.1f}-{max(ratios):.1f}) | "
                  f"{p50:.3f} | {p95:.3f} | {vf} | {'PASS' if gate_a else 'FAIL'} | "
                  f"{'PASS' if gate_b else 'FAIL'} |", flush=True)
    if a.rust_binary:
        sys.path.insert(0, __file__.rsplit("/", 1)[0])
        from wan_arm_contract import probe_rust, run_b_arm
        probe = probe_rust(a.rust_binary)
        print(f"B rust-current: interface probe {probe['status']} "
              f"({probe.get('reason', 'wan-v1 selftest PASS')}); NOT_RUN in "
              "userspace GE cells by design -- pair under external netem/WAN "
              "with wan_two_host_operator.sh (--impair=off).")
        if probe["status"] == "READY":
            refusal = run_b_arm(a.rust_binary, "probe", 0, 100, 50, 1 << 20,
                                16384, impair="userspace")
            print(f"B userspace-impairment refusal check: {refusal.get('status')} "
                  "(expected NOT_RUN, no unpaired row emitted)")
    else:
        print("B rust-current: NOT_RUN (no --rust-binary; no cargo/rustc in "
              "this VM. Interface is wan-v1 pairable under external "
              "impairment -- see wan_two_host_operator.sh).")
    gate_c = all(s["verify_fail"] == 0 for s in summary) and \
        all(s["wire_bulk_bytes"] == 0 for s in summary if s["arm"] == "D-hit")
    print(f"Gate C privacy/integrity: {'PASS' if gate_c else 'FAIL'} "
          f"(verify_fail=0 all arms, tamper selftest PASS, D-hit wire_bulk_bytes=0; "
          f"1-hop not anonymous, PIR control-only)")
    if a.json_out:
        with open(a.json_out, "w") as f:
            json.dump({"rows": rows, "summary": summary, "gate_c": gate_c}, f, indent=1)
    return 0

if __name__ == "__main__":
    sys.exit(main())
