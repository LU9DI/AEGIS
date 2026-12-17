#!/usr/bin/env python3
"""Standalone checks for wan_harness (not in tests/: CI pins that count).

Builds the C harness in a temp dir and asserts: AEAD selftest (nested
roundtrip + tamper rejected), paired direct/C completion with zero
verify failures under loss, and recovery beats baseline goodput at
20% loss. Requires cc + OpenSSL headers; skips cleanly if absent.
Run: python3 experiments/native-dataplane/test_wan_harness.py
"""
import json, shutil, socket, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent

def run(binary, *args):
    out = subprocess.run([str(binary), *args], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, (args, out.stdout, out.stderr)
    return json.loads(out.stdout.strip().splitlines()[-1])

def split_tail_ack_loss(binary, td):
    """Regression (lossy-mobile block0): rx received 3496/3496 dup10 but
    tx complete=0/validity false -- every final ACK was eaten by a
    gemodel bad-state burst longer than the rx 2s post-complete grace,
    rx exited, tx retransmitted to a dead port until the script killed
    it. Here an AF_UNIX proxy drops ACKs with cum==total for 4s (> old
    grace); both sides must still complete (rx stays ACKing dups, tx
    FIN teardown ends rx promptly). Fail-closed: complete still means
    tx acked==total and rx received==total."""
    total, drop_s = 50, 4.0
    paths = {k: str(Path(td) / f"tail-{k}.sock") for k in ("rx", "proxy", "tx")}
    common = ["--impair=off", "--transport=unix", "--rate-mbps=10",
              "--rtt-ms=80", f"--bytes={total * 1200}", "--frame=1200",
              "--hops=0", "--mode=baseline", "--seed=20261217"]
    rx = subprocess.Popen([str(binary), "--role=rx",
                           f"--bind-path={paths['rx']}", *common],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.5)
    proxy = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    proxy.bind(paths["proxy"]); proxy.settimeout(0.2)
    state = {"first_final": None, "tx_addr": None, "dropped": 0}
    deadline = time.time() + 30
    def pump():
        while time.time() < deadline:
            try: data, addr = proxy.recvfrom(65536)
            except socket.timeout: continue
            except OSError: return
            if data[:4] == b"ACK1":
                if struct.unpack("<I", data[4:8])[0] == total:
                    if state["first_final"] is None:
                        state["first_final"] = time.time()
                    if time.time() - state["first_final"] < drop_s:
                        state["dropped"] += 1; continue
                if state["tx_addr"]: proxy.sendto(data, state["tx_addr"])
            else:
                state["tx_addr"] = addr
                try: proxy.sendto(data, paths["rx"])
                except OSError: pass  # rx gone: old-bug signature
    threading.Thread(target=pump, daemon=True).start()
    tx = subprocess.run([str(binary), "--role=tx", f"--bind-path={paths['tx']}",
                         f"--peer-path={paths['proxy']}", *common],
                        capture_output=True, text=True, timeout=20)
    rx_out, rx_err = rx.communicate(timeout=40)
    assert state["dropped"] > 0, state  # burst really happened
    txj = json.loads(tx.stdout.strip().splitlines()[-1])
    rxj = json.loads(rx_out.strip().splitlines()[-1])
    assert tx.returncode == 0 and txj["complete"] == 1, (txj, tx.stderr)
    assert rx.returncode == 0 and rxj["complete"] == 1, (rxj, rx_err)
    assert rxj["received"] == total and rxj["dup"] > 0, rxj
    print(f"PASS split tail final-ACK burst {drop_s:.0f}s "
          f"(dropped {state['dropped']} final ACKs, rx dup {rxj['dup']}, "
          f"both complete)")

def split_ack_spoof(binary, td):
    """Authenticated ACK (ACK2 HMAC, opt-in): an AF_UNIX proxy injects
    forged ACKs claiming cum==total (legacy ACK1 downgrade + ACK2 with
    zero tag) straight at tx while forwarding real traffic. Fail-closed:
    forged ACKs must be rejected/counted (ack_auth_fail>0), never applied;
    tx completes only via genuine rx ACK2s. Legacy default unchanged."""
    total = 50
    paths = {k: str(Path(td) / f"spoof-{k}.sock") for k in ("rx", "proxy", "tx")}
    common = ["--impair=off", "--transport=unix", "--rate-mbps=10",
              "--rtt-ms=80", f"--bytes={total * 1200}", "--frame=1200",
              "--hops=1", "--mode=recovery", "--seed=20261217",
              "--ack-auth=hmac"]
    rx = subprocess.Popen([str(binary), "--role=rx",
                           f"--bind-path={paths['rx']}", *common],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.5)
    proxy = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    proxy.bind(paths["proxy"]); proxy.settimeout(0.2)
    forged1 = b"ACK1" + struct.pack("<I", total) + bytes(128)
    forged2 = b"ACK2" + struct.pack("<I", total) + bytes(128) + bytes(16)
    state = {"tx_addr": None, "injected": 0, "real_ack2": 0}
    deadline = time.time() + 30
    def pump():
        while time.time() < deadline:
            try: data, addr = proxy.recvfrom(65536)
            except socket.timeout: continue
            except OSError: return
            if data[:4] in (b"ACK1", b"ACK2"):
                if data[:4] == b"ACK2" and len(data) == 152:
                    state["real_ack2"] += 1
                if state["tx_addr"]: proxy.sendto(data, state["tx_addr"])
            else:
                state["tx_addr"] = addr
                try: proxy.sendto(data, paths["rx"])
                except OSError: pass
                for f in (forged1, forged2):  # spoof burst per data pkt
                    try: proxy.sendto(f, addr); state["injected"] += 1
                    except OSError: pass  # tx done/unlinked
    threading.Thread(target=pump, daemon=True).start()
    tx = subprocess.run([str(binary), "--role=tx", f"--bind-path={paths['tx']}",
                         f"--peer-path={paths['proxy']}", *common],
                        capture_output=True, text=True, timeout=20)
    rx_out, rx_err = rx.communicate(timeout=40)
    txj = json.loads(tx.stdout.strip().splitlines()[-1])
    rxj = json.loads(rx_out.strip().splitlines()[-1])
    assert state["injected"] > 0 and state["real_ack2"] > 0, state
    assert tx.returncode == 0 and txj["complete"] == 1, (txj, tx.stderr)
    assert txj["ack_auth"] == "hmac-sha256-128" and txj["ack_bytes"] == 152, txj
    assert txj["ack_auth_fail"] > 0, txj  # forged rejected, not applied
    assert rx.returncode == 0 and rxj["received"] == total, (rxj, rx_err)
    print(f"PASS split ACK spoof rejected (injected {state['injected']} forged, "
          f"ack_auth_fail {txj['ack_auth_fail']}, genuine ACK2 {state['real_ack2']}, "
          f"both complete)")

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
        assert st["ack_auth_ok"] == 1, st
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
        auth = run(binary, *common, "--loss-pct=20", "--hops=3",
                   "--ack=hop", "--ack-auth=hmac")
        assert auth["complete"] == 1 and auth["verify_fail"] == 0, auth
        assert auth["ack_auth"] == "hmac-sha256-128" and auth["ack_bytes"] == 152, auth
        assert auth["ack_auth_fail"] == 0 and hop_b["ack_bytes"] == 136, (auth, hop_b)
        print(f"PASS hop-ack HMAC auth (goodput {auth['goodput_mbps']:.1f} vs "
              f"legacy {hop_b['goodput_mbps']:.1f} Mb/s, ack 152 vs 136 B)")
        split_ack_spoof(binary, td)
        split_tail_ack_loss(binary, td)
        print(f"PASS selftest + paired arms (C {c_arm['goodput_mbps']:.1f} vs direct "
              f"{direct['goodput_mbps']:.1f} Mb/s) + recovery>baseline at 20% loss "
              f"({rec['goodput_mbps']:.1f} vs {base['goodput_mbps']:.1f} Mb/s)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
