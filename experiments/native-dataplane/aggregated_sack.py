#!/usr/bin/env python3
"""Aggregated SACK for compact 1-hop bulk (reverse-path slice).

#197 modelled ACK collapse on a thin reverse path and derived an
aggregation factor k, but only as arithmetic (ACK_WIRE_BYTES=96 param).
#198 implemented compact forward framing (72 B overhead). This slice
implements the missing reverse half as a real codec on that framing:

  SACK payload 12 B: cumulative base uint32 | 64-bit bitmap of
  seqs [base, base+64) received above the cumulative point.
  Carried as a compact frame flags=1 (AEAD, header=AAD, implicit
  nonce), so wire = 48 IP/UDP + 8 hdr + 12 payload + 16 tag = 84 B,
  emitted once per k received frames (k from #197 ack_plan gates:
  reverse utilisation <= 50%, ACK interval <= RTT/10), not per frame.

Sender side decodes SACKs (replay/tamper rejected by CompactReceiver)
and derives exactly-acked seqs and holes (retransmit candidates)
inside the bitmap window; seqs >= base+64 are unknown, never assumed.

Paired emulation (labelled model, NOT WAN/netem, no hosts/cost):
same fwd cell 500 Mb/s, PMTU 1280, RTT 150 ms, thin reverse
{5,10,20} Mb/s; arm A legacy ACK-per-frame 96 B (#197 param) vs
arm B aggregated compact SACK 84 B/k. If reverse demand exceeds the
reverse link, forward rate is throttled proportionally (ACK-clock
model assumption, stated). Cache hit separate, never averaged.
No 95%-of-surface, WAN or ZK claim; two-host campaign (#196, Lucas
hosts/cost) must measure real reverse bytes.
"""
import argparse, hashlib, json, struct, sys
import compact_framing as c
from middlebox_pmtu_probe import ack_plan, ACK_WIRE_BYTES

FLAG_SACK = 1
BITMAP_BITS = 64
SACK_PAYLOAD = 4 + BITMAP_BITS // 8            # 12
SACK_WIRE = c.IP_UDP + c.HEADER_LEN + SACK_PAYLOAD + c.TAG_LEN  # 84


class SackTracker:
    """Receiver-side received-set -> (base, bitmap). Base = first hole."""
    def __init__(self):
        self.base = 0
        self.bitmap = 0
        self.since_emit = 0

    def observe(self, seq):
        if seq < self.base:
            return
        off = seq - self.base
        if off >= BITMAP_BITS:
            return  # beyond window: sender re-SACKs after base advances
        self.bitmap |= 1 << off
        while self.bitmap & 1:
            self.bitmap >>= 1
            self.base += 1
        self.since_emit += 1

    def due(self, k):
        return self.since_emit >= k

    def payload(self):
        self.since_emit = 0
        return struct.pack(">IQ", self.base, self.bitmap)


class SackChannel:
    """SACK sender (bulk receiver) + decoder (bulk sender), AEAD both."""
    def __init__(self, key, salt, epoch=0):
        self.tx = c.CompactSender(key, salt, epoch)
        self.rx = c.CompactReceiver(key, salt, epoch)
        self.tracker = SackTracker()

    def emit(self):
        return self.tx.encode(self.tracker.payload(), flags=FLAG_SACK)

    def decode(self, frame):
        if len(frame) < c.HEADER_LEN or frame[0] & 0x0F != FLAG_SACK:
            raise ValueError("not a SACK frame")
        _, pt = self.rx.decode(frame)  # replay/tamper/epoch fail closed
        if len(pt) != SACK_PAYLOAD:
            raise ValueError("bad SACK payload length")
        base, bitmap = struct.unpack(">IQ", pt)
        acked = set(range(base)) | {base + i for i in range(BITMAP_BITS)
                                    if bitmap >> i & 1}
        top = max(acked) if acked else base - 1
        holes = {s for s in range(base, top + 1) if s not in acked}
        return {"base": base, "bitmap": bitmap, "acked": acked,
                "holes": holes}


def paired_emulation(rev_mbps_list=(5.0, 10.0, 20.0), fwd_mbps=500.0,
                     pmtu=1280, rtt_ms=150.0):
    rows = {}
    for rev in rev_mbps_list:
        plan = ack_plan(fwd_mbps, pmtu, rev, rtt_ms, ack_bytes=SACK_WIRE)
        pps = fwd_mbps * 1e6 / (8.0 * pmtu)
        arms = {}
        for name, ack_bytes, k in (("legacy_ack_per_frame", ACK_WIRE_BYTES, 1),
                                   ("aggregated_sack", SACK_WIRE, plan["k"])):
            if k is None:
                arms[name] = {"gate": "FAIL", "reason": plan.get("reason")}
                continue
            rev_needed = pps / k * ack_bytes * 8 / 1e6
            throttle = min(1.0, rev / rev_needed) if rev_needed else 1.0
            arms[name] = {
                "k": k, "ack_wire_bytes": ack_bytes,
                "rev_needed_mbps": round(rev_needed, 2),
                "rev_util": round(rev_needed / rev, 3),
                "ack_interval_ms": round(1000.0 * k / pps, 3),
                "fwd_throttle_factor_model": round(throttle, 4),
                "ack_bytes_per_fwd_MiB": round(
                    ack_bytes / k / (pmtu - c.OVERHEAD_COMPACT) * 2**20)}
        rows[str(rev)] = {"plan": plan, "arms": arms}
    ok = all(r["arms"]["aggregated_sack"].get("rev_util", 9) <= 0.50
             and r["arms"]["aggregated_sack"].get("ack_interval_ms", 9e9)
             <= rtt_ms / 10 for r in rows.values())
    return {"model": "paired emulation, NOT WAN/netem; ACK-clock throttle "
                     "assumption stated in module docstring",
            "cell": {"fwd_mbps": fwd_mbps, "pmtu": pmtu, "rtt_ms": rtt_ms},
            "sack_wire_bytes": SACK_WIRE, "by_rev_mbps": rows,
            "gate": "PASS" if ok else "FAIL",
            "cache_hit": "wire_bulk_bytes==0, separate, never averaged"}


def run():
    key = hashlib.sha256(b"aegis-sack-test-key").digest()
    salt = hashlib.sha256(b"sack-salt").digest()[:12]
    ch = SackChannel(key, salt)
    holes_true = {3, 7, 40}
    for s in range(64):
        if s not in holes_true:
            ch.tracker.observe(s)
    frame = ch.emit()
    dec = ch.decode(frame)
    tamper_rejected = 0
    for i in range(len(frame)):
        bad = bytearray(frame); bad[i] ^= 1
        try:
            SackChannel(key, salt).decode(bytes(bad))
        except Exception:
            tamper_rejected += 1
    try:
        ch.decode(frame); replay_rejected = False
    except Exception:
        replay_rejected = True
    emu = paired_emulation()
    gate = ("PASS" if dec["holes"] == holes_true
            and tamper_rejected == len(frame) and replay_rejected
            and emu["gate"] == "PASS" else "FAIL")
    return {"sack_wire_bytes": SACK_WIRE, "holes_exact": sorted(dec["holes"]),
            "tamper": {"rejected": tamper_rejected, "trials": len(frame)},
            "replay_rejected": replay_rejected, "emulation": emu,
            "gate": gate}


def selftest():
    r = run()
    assert r["gate"] == "PASS", r
    print("aggregated_sack selftest PASS", json.dumps(
        {k: r[k] for k in ("sack_wire_bytes", "holes_exact", "gate")}))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        selftest()
    else:
        print(json.dumps(run(), indent=2))


if __name__ == "__main__":
    main()
