"""Abort-channel probe on the real two-server PIR path, n=8 exact.

Thresholds fixed BEFORE running (Claude brief): FAIL (leak) if any exact
difference in P(abort|index) across indices under a malicious server-B
strategy; probe INVALID if the deliberately leaky positive control is not
detected. Client aborts iff recovered record != expected record (integrity
check). Enumerate all 256 masks per index through PirReferenceServer.
Strategies: tamper response iff mask bit0 set; corrupt row 0 of B's copy;
stale snapshot (row 0 old value). Positive control: B flips iff mask bit
equals target bit pattern known to control (deliberate leak).
No privacy/ZK claim beyond this observable/model.
"""
from __future__ import annotations
import sys
from fractions import Fraction
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from anonlab.pir_two_server import PirReferenceServer

N = 8
RECORDS = tuple(bytes([i + 1]) * 4 for i in range(N))

def _abort_probs(strategy):
    probs = []
    for target in range(N):
        aborts = 0
        for mask in range(256):
            qa, qb = mask, mask ^ (1 << target)
            a = PirReferenceServer(RECORDS).answer(bytes([qa]))
            recs = list(RECORDS)
            if strategy == "corrupt_row0":
                recs[0] = bytes([255]) * 4
            if strategy == "stale_snapshot":
                recs[0] = bytes([99]) * 4
            b = bytearray(PirReferenceServer(tuple(recs)).answer(bytes([qb])))
            if strategy == "tamper_mask_bit0" and qb & 1:
                b[0] ^= 1
            if strategy == "positive_control" and target == 0:
                b[0] ^= 1
            recovered = bytes(x ^ y for x, y in zip(a, b))
            aborts += recovered != RECORDS[target]
        probs.append(Fraction(aborts, 256))
    return probs

def probe():
    out = {}
    for s in ("tamper_mask_bit0", "corrupt_row0", "stale_snapshot",
              "positive_control"):
        p = _abort_probs(s)
        out[s] = dict(p_abort=[str(x) for x in p],
                      spread=str(max(p) - min(p)), leak=max(p) != min(p))
    out["leak_found"] = any(v["leak"] for k, v in out.items()
                            if k != "positive_control")
    out["control_detected"] = out["positive_control"]["leak"]
    out["verdict"] = ("INVALID" if not out["control_detected"]
                      else "FALHOU" if out["leak_found"] else "PASSOU")
    return out

if __name__ == "__main__":
    import json; print(json.dumps(probe(), indent=2))
