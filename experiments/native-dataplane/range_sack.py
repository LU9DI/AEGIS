#!/usr/bin/env python3
"""Range-SACK + scaled replay window: unblock the BDP window (#199/#198).

Gap found by composing the merged slices (dedupe: no range/block SACK
in experiments/native-dataplane on main ec5a95b, PRs #195-#199):
#199 SACK bitmap covers only [base, base+64); SackTracker.observe
drops seqs beyond it. #198 replay window is 1024: a retransmitted
hole arriving >1024 seqs behind the top is rejected as stale even if
never received. So exact recovery caps in-flight at 64 frames.
Cell 500 Mb/s, RTT 150 ms, PMTU 1280: BDP = 9,375,000 B = 7,325
wire frames; 64 frames/RTT = 4.37 Mb/s = 0.87% of the cell. The
forward/reverse codecs pass their gates only because neither sized
the window to the BDP.

This slice (model/codec, NOT WAN/netem, no hosts/cost):
  receiver tracker: interval set of received seqs above cumulative
    base, no 64 cap; base advances over filled holes exactly.
  range-SACK codec flags=2 on #198 framing: payload = base uint32 |
    nblocks uint8 | blocks (offset uint16, len uint16)*, offset/len
    relative to base, window <= 65535. Wire = 48+8+(5+4n)+16.
    Blocks capped at 32: extra ranges are omitted, never merged --
    seqs beyond the last reported block are UNKNOWN to the sender,
    never assumed acked; holes are exact inside the covered span.
  scaled replay receiver: same AEAD/header/AAD as #198, replay
    bitmap 16384 seqs (2 KiB int) so a BDP-window hole retransmit
    is accepted exactly once; replay/tamper/wrong-epoch/stale
    (>16384 behind top) still fail closed. Retransmit = identical
    encoded frame bytes (same seq/nonce/plaintext, no re-encrypt).
  aggregation: k chosen from actual SACK wire so reverse util
    <= 50% at the thin-reverse rate (extends #197/#199 rule to
    variable wire); ACK interval must stay <= RTT/10.

Pre-registered gate (paired, same traces):
  old tracker stalls (base < N after hole fill) on N=8192 hole trace
  while range tracker reaches base=N; range hole retransmit after
  8191 later frames accepted once, its replay rejected; tamper
  100% rejected; iid loss 0.1%/1% seeded: holes exact in covered
  span, no false ack, k keeps reverse util <=50% and interval
  <=RTT/10 at rev 5 Mb/s; window 8192 >= BDP frames 7325.
No 95%-of-surface/WAN/ZK claim; 1-hop bulk not anonymous vs relay;
PIR control-only; cache hit separate. Two-host campaign (#196,
Lucas hosts/cost) must measure real window/reverse bytes.
"""
import argparse, hashlib, json, math, random, struct, sys
import compact_framing as c
from aggregated_sack import SackTracker

FLAG_RANGE_SACK = 2
MAX_BLOCKS = 32
REPLAY_WINDOW_BDP = 16384
WINDOW_FRAMES = 8192
CELL = dict(fwd_mbps=500.0, rtt_ms=150.0, pmtu=1280, rev_mbps=5.0)


class RangeTracker:
    """Received-set as sorted disjoint intervals above cumulative base."""
    def __init__(self):
        self.base = 0
        self.iv = []  # [start, end) sorted, disjoint, start > base

    def observe(self, seq):
        if seq < self.base:
            return
        if seq == self.base:
            self.base += 1
            while self.iv and self.iv[0][0] == self.base:
                self.base = self.iv.pop(0)[1]
            return
        lo, hi = seq, seq + 1
        out, placed = [], False
        for s, e in self.iv:
            if e < lo:
                out.append([s, e])
            elif hi < s:
                if not placed:
                    out.append([lo, hi]); placed = True
                out.append([s, e])
            else:  # overlap/adjacent: merge
                lo, hi = min(lo, s), max(hi, e)
        if not placed:
            out.append([lo, hi])
        self.iv = out
        while self.iv and self.iv[0][0] == self.base:
            self.base = self.iv.pop(0)[1]

    def blocks(self, cap=MAX_BLOCKS):
        return [(s - self.base, e - s) for s, e in self.iv[:cap]
                if s - self.base <= 0xFFFF and e - s <= 0xFFFF]

    def payload(self, cap=MAX_BLOCKS):
        bl = self.blocks(cap)
        return struct.pack(">IB", self.base, len(bl)) + b"".join(
            struct.pack(">HH", o, n) for o, n in bl)


def decode_payload(pt):
    if len(pt) < 5:
        raise ValueError("short range-sack payload")
    base, n = struct.unpack(">IB", pt[:5])
    if len(pt) != 5 + 4 * n or n > MAX_BLOCKS:
        raise ValueError("bad range-sack length/blocks")
    blocks, prev_end = [], 0
    for i in range(n):
        off, ln = struct.unpack(">HH", pt[5 + 4 * i:9 + 4 * i])
        if ln == 0 or off <= prev_end and blocks or (not blocks and off == 0):
            raise ValueError("non-canonical block")  # gap before each block
        blocks.append((off, ln)); prev_end = off + ln
    acked = set(range(base))
    for off, ln in blocks:
        acked.update(range(base + off, base + off + ln))
    top = base + prev_end - 1 if blocks else base - 1
    holes = {s for s in range(base, top + 1) if s not in acked}
    return {"base": base, "blocks": blocks, "acked": acked,
            "holes": holes, "covered_top": top}


class RangeSackChannel:
    def __init__(self, key, salt, epoch=0):
        self.tx = c.CompactSender(key, salt, epoch)
        self.rx = c.CompactReceiver(key, salt, epoch)
        self.tracker = RangeTracker()

    def emit(self):
        return self.tx.encode(self.tracker.payload(), flags=FLAG_RANGE_SACK)

    def decode(self, frame):
        if len(frame) < c.HEADER_LEN or frame[0] & 0x0F != FLAG_RANGE_SACK:
            raise ValueError("not a range-SACK frame")
        _, pt = self.rx.decode(frame)  # replay/tamper/epoch fail closed
        return decode_payload(pt)


class ScaledReplayReceiver:
    """#198 decode semantics, replay window sized to the BDP window."""
    def __init__(self, key, salt, epoch=0, window=REPLAY_WINDOW_BDP):
        assert len(key) == 32 and len(salt) == 12
        self.key, self.salt, self.epoch, self.window = key, salt, epoch, window
        self.top, self.seen = -1, 0

    def _nonce(self, seq):
        low = int.from_bytes(self.salt[8:], "little") ^ seq
        return self.salt[:8] + low.to_bytes(4, "little")

    def decode(self, frame):
        if len(frame) < c.HEADER_LEN + c.TAG_LEN:
            raise ValueError("truncated frame")
        hdr, body = frame[:c.HEADER_LEN], frame[c.HEADER_LEN:]
        ver_flags, epoch, seq, stream_id = struct.unpack(">BBIH", hdr)
        if ver_flags >> 4 != c.VERSION:
            raise ValueError("bad version")
        if epoch != self.epoch:
            raise ValueError("wrong epoch")
        if seq <= self.top - self.window:
            raise ValueError("stale seq below replay window")
        if seq <= self.top and (self.seen >> (self.top - seq)) & 1:
            raise ValueError("replay")
        pt = c.aead_decrypt(self.key, self._nonce(seq), body, hdr)
        if seq > self.top:  # commit only after AEAD verifies
            shift = seq - self.top
            self.seen = ((self.seen << shift) | 1) if shift < self.window else 1
            self.seen &= (1 << self.window) - 1
            self.top = seq
        else:
            self.seen |= 1 << (self.top - seq)
        return seq, stream_id, pt


def sack_wire(nblocks):
    return c.IP_UDP + c.HEADER_LEN + 5 + 4 * nblocks + c.TAG_LEN


def aggregation_k(wire, fwd_mbps=500.0, pmtu=1280, rev_mbps=5.0,
                  max_util=0.5):
    """Smallest k: (fwd_pps/k)*wire*8 <= max_util*rev. Interval checked by caller."""
    fwd_pps = fwd_mbps * 1e6 / 8 / pmtu
    return max(1, math.ceil(fwd_pps * wire * 8 / (max_util * rev_mbps * 1e6)))


def run():
    key = hashlib.sha256(b"aegis-range-sack-test-key").digest()
    salt = hashlib.sha256(b"range-sack-epoch-salt").digest()[:12]
    n, hole = WINDOW_FRAMES, 3
    # paired trace: all seqs except hole, then hole retransmit
    old, new = SackTracker(), RangeTracker()
    for s in range(n):
        if s != hole:
            old.observe(s); new.observe(s)
    ch = RangeSackChannel(key, salt)
    ch.tracker = new
    frame = ch.emit()
    dec = RangeSackChannel(key, salt).decode(frame)
    old.observe(hole); new.observe(hole)
    # scaled replay: hole frame arrives after 8191 later frames
    tx = c.CompactSender(key, salt)
    frames = [tx.encode(b"x" * 64) for _ in range(n)]  # seq = index
    rx = ScaledReplayReceiver(key, salt)
    for s in range(n):
        if s != hole:
            rx.decode(frames[s])
    seq_hole, _, _ = rx.decode(frames[hole])  # identical retransmit bytes
    try:
        rx.decode(frames[hole]); replay_rejected = False
    except ValueError:
        replay_rejected = True
    # old #198 receiver rejects that same late hole as stale (paired)
    rx_old = c.CompactReceiver(key, salt)
    for s in range(n):
        if s != hole:
            try: rx_old.decode(frames[s])
            except ValueError: pass
    try:
        rx_old.decode(frames[hole]); old_late_hole = "accepted"
    except ValueError as e:
        old_late_hole = str(e)
    # tamper on range-SACK frame
    rej = trials = 0
    for pos in range(len(frame)):
        bad = bytearray(frame); bad[pos] ^= 1; trials += 1
        try: RangeSackChannel(key, salt).decode(bytes(bad))
        except ValueError: rej += 1
    # iid loss cells, seeded: exactness + reverse aggregation
    cells = {}
    for p in (0.001, 0.01):
        rng = random.Random(20261217)
        lost = {s for s in range(n) if rng.random() < p}
        tr = RangeTracker()
        for s in range(n):
            if s not in lost:
                tr.observe(s)
        d = decode_payload(tr.payload())
        wire = sack_wire(len(d["blocks"]))
        k = aggregation_k(wire, rev_mbps=CELL["rev_mbps"])
        fwd_pps = CELL["fwd_mbps"] * 1e6 / 8 / CELL["pmtu"]
        cells[str(p)] = {
            "lost": len(lost), "blocks_total": len(tr.iv),
            "blocks_reported": len(d["blocks"]), "sack_wire": wire,
            "holes_exact_in_span": d["holes"] == {s for s in lost
                                                  if s <= d["covered_top"]},
            "false_ack": len(d["acked"] & lost),
            "k": k, "ack_interval_ms": round(k / fwd_pps * 1000, 3),
            "rev_util": round(fwd_pps / k * wire * 8 /
                              (CELL["rev_mbps"] * 1e6), 3)}
    bdp_frames = math.ceil(CELL["fwd_mbps"] * 1e6 / 8 *
                           CELL["rtt_ms"] / 1000 / CELL["pmtu"])
    old_cap_mbps = 64 * CELL["pmtu"] * 8 / (CELL["rtt_ms"] / 1000) / 1e6
    gate = (old.base < n and new.base == n and dec["holes"] == {hole}
            and seq_hole == hole and replay_rejected
            and "stale" in old_late_hole and rej == trials
            and WINDOW_FRAMES >= bdp_frames
            and all(v["holes_exact_in_span"] and v["false_ack"] == 0
                    and v["rev_util"] <= 0.5
                    and v["ack_interval_ms"] <= CELL["rtt_ms"] / 10
                    for v in cells.values()))
    return {"model": "codec+paired traces, NOT WAN/netem",
            "cell": CELL, "bdp_frames": bdp_frames,
            "old_window_cap_frames": 64,
            "old_cap_mbps": round(old_cap_mbps, 2),
            "old_cap_pct_of_cell": round(old_cap_mbps / CELL["fwd_mbps"] * 100, 2),
            "old_tracker_base_after_fill": old.base,
            "range_tracker_base_after_fill": new.base,
            "range_sack_wire_1block": len(frame) + c.IP_UDP,
            "late_hole_scaled": "accepted once", "late_hole_old198": old_late_hole,
            "replay_rejected": replay_rejected,
            "tamper": {"trials": trials, "rejected": rej},
            "iid_cells": cells, "gate": "PASS" if gate else "FAIL",
            "non_claims": ["not WAN", "not 95% of surface proven", "no ZK",
                           "1-hop not anonymous vs relay", "PIR control-only"],
            "cache_hit": {"wire_bulk_bytes": 0, "reported": "SEPARATE"}}


def selftest():
    r = run()
    assert r["gate"] == "PASS", r
    assert r["old_tracker_base_after_fill"] < WINDOW_FRAMES
    print("selftest PASS", json.dumps(
        {k: r[k] for k in ("bdp_frames", "old_cap_mbps",
                           "old_tracker_base_after_fill", "gate")}))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    print(json.dumps(run(), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
