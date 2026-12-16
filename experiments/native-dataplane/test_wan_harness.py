#!/usr/bin/env python3
"""Standalone checks for wan_harness (not in tests/: CI pins that count).

Builds the C harness in a temp dir and asserts: AEAD selftest (nested
roundtrip + tamper rejected), paired direct/C completion with zero
verify failures under loss, and recovery beats baseline goodput at
20% loss. Requires cc + OpenSSL headers; skips cleanly if absent.
Run: python3 experiments/native-dataplane/test_wan_harness.py
"""
import json, shutil, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

def run(binary, *args):
    out = subprocess.run([str(binary), *args], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, (args, out.stdout, out.stderr)
    return json.loads(out.stdout.strip().splitlines()[-1])

def main():
    if not shutil.which("cc") or not Path("/usr/include/openssl/evp.h").exists():
        print("SKIP: cc/OpenSSL headers absent"); return 0
    with tempfile.TemporaryDirectory() as td:
        binary = Path(td) / "wan_harness"
        subprocess.run(["cc", "-O2", "-Wall", "-Werror", "-o", str(binary),
                        str(HERE / "wan_harness.c"), "-lcrypto", "-lpthread", "-lm"],
                       check=True, capture_output=True, text=True)
        st = run(binary, "--selftest")
        assert st["selftest"] == "PASS" and st["tamper_rejected"] == 1, st
        common = ["--rate-mbps=100", "--rtt-ms=50", "--bytes=4194304"]
        direct = run(binary, *common, "--loss-pct=5", "--hops=0")
        c_arm = run(binary, *common, "--loss-pct=5", "--hops=1")
        b_arm = run(binary, *common, "--loss-pct=5", "--hops=3")
        for r in (direct, c_arm, b_arm):
            assert r["complete"] == 1 and r["verify_fail"] == 0, r
            assert r["impair"] == "userspace-proxy", r
        base = run(binary, *common, "--loss-pct=20", "--hops=1", "--mode=baseline")
        rec = run(binary, *common, "--loss-pct=20", "--hops=1", "--mode=recovery")
        assert rec["goodput_mbps"] > base["goodput_mbps"], (base, rec)
        assert rec["drain_ms"] < base["drain_ms"], (base, rec)
        hop_c = run(binary, *common, "--loss-pct=20", "--hops=1", "--ack=hop")
        hop_b = run(binary, *common, "--loss-pct=20", "--hops=3", "--ack=hop")
        for r, links in ((hop_c, 2), (hop_b, 4)):
            assert r["complete"] == 1 and r["verify_fail"] == 0, r
            assert r["ack_scope"] == "hop" and r["links"] == links, r
            assert r["relay_retx"] > 0 and r["relay_verify_fail"] == 0, r
            assert r["lat_rx_p95_ms"] > 0, r
        print(f"PASS hop-ack C/B at 20% loss (relay_retx {hop_c['relay_retx']}/"
              f"{hop_b['relay_retx']}, rx p95 {hop_c['lat_rx_p95_ms']:.0f}/"
              f"{hop_b['lat_rx_p95_ms']:.0f} ms)")
        ge = run(binary, *common, "--hops=1", "--loss-model=ge",
                 "--jitter-fwd-ms=8", "--jitter-rev-ms=2", "--discovery-ms=25")
        assert ge["complete"] == 1 and ge["verify_fail"] == 0, ge
        assert ge["loss_model"] == "ge" and 8.0 < ge["ge_mean_loss_pct"] < 8.6, ge
        assert ge["jitter_fwd_ms"] == 8 and ge["jitter_rev_ms"] == 2, ge
        assert ge["drop_loss"] > 0 and ge["ge_bad_fwd_pkts"] > 0, ge
        hit = run(binary, *common, "--hops=1", "--cache=hit", "--discovery-ms=25")
        assert hit["complete"] == 1 and hit["verify_fail"] == 0, hit
        assert hit["cache"] == "hit" and hit["wire_bulk_bytes"] == 0, hit
        print(f"PASS GE burst+jitter asym (mean {ge['ge_mean_loss_pct']:.2f}% loss, "
              f"drop {ge['drop_loss']}) + cache-hit local (wire_bulk_bytes=0)")
        print(f"PASS selftest + paired arms (C {c_arm['goodput_mbps']:.1f} vs direct "
              f"{direct['goodput_mbps']:.1f} Mb/s) + recovery>baseline at 20% loss "
              f"({rec['goodput_mbps']:.1f} vs {base['goodput_mbps']:.1f} Mb/s)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
