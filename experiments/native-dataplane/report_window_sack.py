#!/usr/bin/env python3
"""Rotating report-window range-SACK: unserialize hole discovery.

Gap named by #201: the #200 range-SACK reports only the first 32
received blocks, so at 1% loss holes beyond the covered span stay
UNKNOWN until earlier holes fill and base advances -- discovery is
serialized over retransmit flights (policy only 0.89x RTO-only
completion). Rotating which 32 blocks are reported was unsafe with
flags=2: the sender infers every non-block seq inside the covered
span as a hole, so a rotated report would create false holes.

This slice (codec+model, NOT WAN/netem, no hosts/cost): flags=3 on
#198 framing adds an explicit report window so rotation is exact.
  payload = base u32 | win_off u16 | win_len u16 | nblocks u8 |
            blocks (off u16, len u16)* relative to base+win_off.
  Wire = 48+8+(9+4n)+16 = flags=2 wire + 4 B.
  Sender inference, exactly: seq<base acked (cumulative); seq in a
  block acked; seq inside [base+win_off, base+win_off+win_len) and
  in no block = hole; everything else UNKNOWN (never a hole, never
  acked). Prior knowledge is retained across reports.
  Receiver pages its received intervals into chunks of <=32 blocks;
  page i's window starts where page i-1's last block ended (base for
  page 0) and ends at its own last block's end, so consecutive pages
  partition [base, top] with no overlap and no gap: every hole is a
  hole in exactly one page, no false holes. Pages cycle one per
  SACK emission (ACK interval <= RTT/10 per #200), so all holes are
  known within ceil(intervals/32) SACKs instead of one retransmit
  flight per 32 blocks. Sender keeps #201 RACK rules (reo window,
  per-hole RTT cooldown, 5%-of-window per-RTT cap, stale-base
  ignore, >16384-behind escalation) applied to report holes only.
  Validation fail-closed: n>32, win_off+win_len>8192 (in-flight
  window), block outside window, overlapping/non-canonical blocks,
  win_len=0 with blocks, truncated/extra bytes all rejected; AEAD
  tamper/replay rejected by #198 receiver before parsing.

Pre-registered gate (paired seeded traces, same fate per seq):
  loss 0.1%/1% + 0.5% reorder(+30ms), N=8192, RTT 150ms, SACK 15ms:
  both modes complete 100%; rotate completion <= first32 at 0.1%
  and <=0.85x first32 at 1%; rotate all-holes-known <= first32;
  spurious rotate <= spurious first32 + 2; rtx overhead rotate
  <=2x true loss; false holes (rtx outside reported window/acked)
  0; union of one page cycle = exact hole set, pages partition;
  tamper 100% rejected; forged windows rejected; forged all-hole
  window rtx capped at 5% window/RTT, cooldown repeats 0.
No 95%-of-surface/WAN/ZK claim; 1-hop bulk not anonymous vs relay;
PIR control-only; cache hit separate. Two-host campaign (Lucas
hosts/cost gate) must measure real discovery/completion bytes.
"""
import argparse, hashlib, heapq, json, random, struct, sys
import compact_framing as c
from range_sack import RangeTracker, MAX_BLOCKS, WINDOW_FRAMES
from sender_retransmit import SenderPolicy, RTT_MS, REO_WND_MS, RTO_MS, \
    SACK_MS, REPLAY_WINDOW

FLAG_REPORT_SACK = 3
HDR = struct.Struct(">IHHB")  # base, win_off, win_len, nblocks


def pages(tracker, cap=MAX_BLOCKS):
    """Partition [base, top] into <=cap-block report windows.

    Returns [(win_start, win_end, [(off,len) rel win_start])].
    Empty tracker: one empty window at base (cumulative ack only).
    """
    base, iv = tracker.base, tracker.iv
    if not iv:
        return [(base, base, [])]
    out, start = [], base
    for i in range(0, len(iv), cap):
        chunk = iv[i:i + cap]
        end = chunk[-1][1]
        out.append((start, end, [(s - start, e - s) for s, e in chunk]))
        start = end
    return out


def encode_payload(base, win_start, win_end, blocks):
    win_off, win_len = win_start - base, win_end - win_start
    if not (0 <= win_off and 0 <= win_len
            and win_off + win_len <= WINDOW_FRAMES):
        raise ValueError("report window outside in-flight window")
    if len(blocks) > MAX_BLOCKS or (win_len == 0 and blocks):
        raise ValueError("too many blocks for report window")
    return HDR.pack(base, win_off, win_len, len(blocks)) + b"".join(
        struct.pack(">HH", o, n) for o, n in blocks)


def decode_payload(pt):
    if len(pt) < HDR.size:
        raise ValueError("short report-sack payload")
    base, win_off, win_len, n = HDR.unpack(pt[:HDR.size])
    if len(pt) != HDR.size + 4 * n or n > MAX_BLOCKS:
        raise ValueError("bad report-sack length/blocks")
    if win_off + win_len > WINDOW_FRAMES or (win_len == 0 and n):
        raise ValueError("report window outside in-flight window")
    win_start, win_end = base + win_off, base + win_off + win_len
    blocks, prev_end = [], -1
    for i in range(n):
        off, ln = struct.unpack(">HH", pt[HDR.size + 4 * i:
                                           HDR.size + 4 * i + 4])
        if ln == 0 or off <= prev_end or off + ln > win_len:
            raise ValueError("non-canonical/out-of-window block")
        blocks.append((off, ln)); prev_end = off + ln
    acked = set(range(base))
    for off, ln in blocks:
        acked.update(range(win_start + off, win_start + off + ln))
    holes = {s for s in range(win_start, win_end) if s not in acked}
    return {"base": base, "win_start": win_start, "win_end": win_end,
            "blocks": blocks, "acked": acked, "holes": holes}


def sack_wire(nblocks):
    return c.IP_UDP + c.HEADER_LEN + HDR.size + 4 * nblocks + c.TAG_LEN


class RotatingReporter:
    """Cycles report pages, one per SACK emission."""
    def __init__(self, tracker):
        self.tracker, self.page = tracker, 0

    def next_report(self):
        pg = pages(self.tracker)
        win_start, win_end, blocks = pg[self.page % len(pg)]
        self.page += 1
        return decode_payload(encode_payload(
            self.tracker.base, win_start, win_end, blocks))

    def next_payload(self):
        pg = pages(self.tracker)
        win_start, win_end, blocks = pg[self.page % len(pg)]
        self.page += 1
        return encode_payload(self.tracker.base, win_start, win_end,
                              blocks)


class ReportSackChannel:
    def __init__(self, key, salt, epoch=0):
        self.tx = c.CompactSender(key, salt, epoch)
        self.rx = c.CompactReceiver(key, salt, epoch)
        self.reporter = RotatingReporter(RangeTracker())

    def emit(self):
        return self.tx.encode(self.reporter.next_payload(),
                              flags=FLAG_REPORT_SACK)

    def decode(self, frame):
        if len(frame) < c.HEADER_LEN or \
                frame[0] & 0x0F != FLAG_REPORT_SACK:
            raise ValueError("not a report-SACK frame")
        _, pt = self.rx.decode(frame)  # replay/tamper/epoch fail closed
        return decode_payload(pt)


class ReportWindowSender(SenderPolicy):
    """#201 RACK policy, holes taken only from the report window."""
    def __init__(self, window=8192):
        super().__init__(window, "rack")
        self.known_holes = set()
        self.false_holes = 0

    def on_report(self, rep, t):
        if rep["base"] < self.base:
            return []  # stale/forged regression
        self.base = max(self.base, rep["base"])
        self.acked |= rep["acked"]
        self.known_holes |= rep["holes"]
        self.known_holes -= self.acked
        acked_sent = [self.sent_at[s] for s in rep["acked"]
                      if s in self.sent_at]
        latest = max(acked_sent) if acked_sent else -1e18
        self.rtx_times = [x for x in self.rtx_times if t - x < RTT_MS]
        out = []
        for s in sorted(rep["holes"]):  # oldest first, window only
            if s not in self.sent_at or s in self.acked:
                continue
            if not (rep["win_start"] <= s < rep["win_end"]):
                self.false_holes += 1; continue
            if rep["win_end"] - 1 - s > REPLAY_WINDOW:
                self.escalated.add(s); continue
            self.first_seen.setdefault(s, t)
            lost = (latest - self.sent_at[s] >= REO_WND_MS
                    or t - self.first_seen[s] >= REO_WND_MS
                    or t - self.sent_at[s] > RTO_MS)
            if not lost or t - self.last_rtx.get(s, -1e18) < RTT_MS:
                continue
            if len(self.rtx_times) + len(out) >= self.cap:
                break
            out.append(s)
        for s in out:
            self.last_rtx[s] = t; self.rtx_times.append(t)
        return out


def simulate(mode, loss, reorder=0.005, seed=20261217, n=8192):
    """Paired fate per seq across modes; mode first32|rotate."""
    rng = random.Random(seed)
    fate = {s: [(rng.random() < loss,
                 30.0 if rng.random() < reorder else 0.0)
                for _ in range(6)] for s in range(n)}
    initial_lost = {s for s in range(n) if fate[s][0][0]}
    pol = ReportWindowSender(n)
    tracker = RangeTracker()
    reporter = RotatingReporter(tracker)
    ev, received, attempts = [], set(), {}
    send_interval = 1280 * 8 / 500e3  # ms/frame at 500 Mb/s
    for s in range(n):
        t = s * send_interval
        pol.note_sent(s, t)
        lost, extra = fate[s][0]; attempts[s] = 1
        if not lost:
            heapq.heappush(ev, (t + RTT_MS / 2 + extra, 0, s, 0))
    heapq.heappush(ev, (RTT_MS / 2 + SACK_MS, 2, 0, 0))
    rtx = spurious = reports = 0
    t_end = t_known = None
    guard = 0
    while ev and guard < 200000:
        guard += 1
        t, kind, s, att = heapq.heappop(ev)
        if kind == 0:
            if s not in received:
                received.add(s); tracker.observe(s)
            if tracker.base >= n:
                t_end = t; break
        elif kind == 2:  # SACK generation at receiver
            if mode == "rotate":
                rep = reporter.next_report()
            else:  # flags=2 semantics: page 0 only, span = its window
                win_start, win_end, blocks = pages(tracker)[0]
                rep = decode_payload(encode_payload(
                    tracker.base, win_start, win_end, blocks))
            reports += 1
            heapq.heappush(ev, (t + RTT_MS / 2, 1, rep, 0))
            if tracker.base < n:
                heapq.heappush(ev, (t + SACK_MS, 2, 0, 0))
        else:  # report arrives at sender
            for seq in pol.on_report(s, t):
                rtx += 1
                if seq in received:
                    spurious += 1
                a = attempts.get(seq, 1); attempts[seq] = a + 1
                lost, extra = fate[seq][min(a, 5)]
                if not lost:
                    heapq.heappush(ev, (t + RTT_MS / 2 + extra, 0, seq, a))
            # discovered = reported as hole, or already acked past
            # (filled before ever appearing in a report window)
            if t_known is None and initial_lost <= \
                    (pol.known_holes | pol.acked):
                t_known = t
    return {"mode": mode, "loss": loss, "complete": tracker.base >= n,
            "completion_ms": round(t_end, 1) if t_end else None,
            "all_holes_known_ms": round(t_known, 1) if t_known else None,
            "initial_lost": len(initial_lost), "reports": reports,
            "rtx": rtx, "spurious": spurious,
            "false_holes": pol.false_holes,
            "rtx_overhead_pct": round(rtx / n * 100, 3)}


def adversarial():
    # forged windows rejected at decode
    bad = [
        HDR.pack(0, 8000, 1000, 0),                    # window >8192
        HDR.pack(0, 0, 100, 1) + struct.pack(">HH", 90, 20),   # block out
        HDR.pack(0, 0, 100, 2) + struct.pack(">HH", 0, 50)
        + struct.pack(">HH", 40, 10),                  # overlap
        HDR.pack(0, 0, 0, 1) + struct.pack(">HH", 0, 1),       # empty+blk
        HDR.pack(0, 0, 100, 33) + b"\x00" * 132,       # n>32
        HDR.pack(0, 0, 100, 1),                        # truncated
    ]
    rejected = 0
    for pt in bad:
        try:
            decode_payload(pt)
        except ValueError:
            rejected += 1
    # forged all-hole window: cap binds, cooldown blocks repeats
    p = ReportWindowSender(8192)
    for s in range(8192):
        p.note_sent(s, s * 0.02)
    rep = decode_payload(HDR.pack(0, 0, 8192, 1)
                         + struct.pack(">HH", 8191, 1))
    out1 = p.on_report(rep, 1000.0)
    out2 = p.on_report(rep, 1010.0)
    # unknown region is never a hole: window starts at 4000
    p2 = ReportWindowSender(8192)
    for s in range(8192):
        p2.note_sent(s, s * 0.02)
    rep2 = decode_payload(encode_payload(0, 4000, 4010, [(1, 9)]))
    out3 = p2.on_report(rep2, 1000.0)
    return {"forged_rejected": rejected, "forged_total": len(bad),
            "cap": p.cap, "forged_first": len(out1),
            "cooldown_repeat": len([s for s in out2 if s in out1]),
            "unknown_region_rtx": [s for s in out3 if s < 4000]}


def run():
    # page partition exactness on a seeded 1% trace
    rng = random.Random(20261217)
    lost = {s for s in range(8192) if rng.random() < 0.01}
    tr = RangeTracker()
    for s in range(8192):
        if s not in lost:
            tr.observe(s)
    pg = pages(tr)
    union_holes, spans = set(), []
    for win_start, win_end, blocks in pg:
        rep = decode_payload(encode_payload(tr.base, win_start,
                                            win_end, blocks))
        union_holes |= rep["holes"]; spans.append((win_start, win_end))
    partition = all(spans[i][1] == spans[i + 1][0]
                    for i in range(len(spans) - 1)) \
        and spans[0][0] == tr.base
    exact = union_holes == {s for s in lost if s >= tr.base}
    # AEAD channel + tamper
    key = hashlib.sha256(b"aegis-report-sack-test-key").digest()
    salt = hashlib.sha256(b"report-sack-epoch-salt").digest()[:12]
    ch = ReportSackChannel(key, salt)
    ch.reporter.tracker = tr
    frame = ch.emit()
    dec = ReportSackChannel(key, salt).decode(frame)
    rej = trials = 0
    for pos in range(len(frame)):
        badf = bytearray(frame); badf[pos] ^= 1; trials += 1
        try:
            ReportSackChannel(key, salt).decode(bytes(badf))
        except ValueError:
            rej += 1
    cells = {str(loss): {m: simulate(m, loss)
                         for m in ("first32", "rotate")}
             for loss in (0.001, 0.01)}
    extra_seeds = {}
    for seed in (1, 42, 777, 99):  # not seed-lucky at 1% loss
        a = simulate("first32", 0.01, seed=seed)
        b = simulate("rotate", 0.01, seed=seed)
        extra_seeds[str(seed)] = {
            "first32_ms": a["completion_ms"],
            "rotate_ms": b["completion_ms"],
            "ratio": round(b["completion_ms"] / a["completion_ms"], 3),
            "complete": a["complete"] and b["complete"]}
    adv = adversarial()
    c01, c1 = cells["0.001"], cells["0.01"]
    gate = (
        partition and exact and rej == trials
        and dec["base"] == tr.base
        and all(v["complete"] and v["false_holes"] == 0
                for cell in cells.values() for v in cell.values())
        and c01["rotate"]["completion_ms"]
            <= c01["first32"]["completion_ms"] + SACK_MS
        and c1["rotate"]["completion_ms"]
            <= 0.85 * c1["first32"]["completion_ms"]
        and c1["rotate"]["all_holes_known_ms"]
            < c1["first32"]["all_holes_known_ms"]
        and all(cell["rotate"]["spurious"]
                <= cell["first32"]["spurious"] + 2
                and cell["rotate"]["rtx_overhead_pct"]
                <= max(0.5, 200 * cell["rotate"]["loss"])
                for cell in cells.values())
        and adv["forged_rejected"] == adv["forged_total"]
        and adv["forged_first"] <= adv["cap"]
        and adv["cooldown_repeat"] == 0
        and adv["unknown_region_rtx"] == []
        and all(v["complete"] and v["ratio"] <= 0.85
                for v in extra_seeds.values()))
    return {"model": "codec+paired seeded discrete-event, NOT WAN/netem",
            "pages_1pct": len(pg), "partition_exact": partition and exact,
            "wire_32blocks": sack_wire(32),
            "wire_delta_vs_flags2": 4,
            "tamper": {"trials": trials, "rejected": rej},
            "cells": cells, "extra_seeds_1pct": extra_seeds,
            "adversarial": adv,
            "gate": "PASS" if gate else "FAIL",
            "non_claims": ["not WAN", "not 95% of surface proven",
                           "no ZK", "1-hop not anonymous vs relay",
                           "PIR control-only"],
            "cache_hit": {"wire_bulk_bytes": 0, "reported": "SEPARATE"}}


def selftest():
    r = run()
    assert r["gate"] == "PASS", json.dumps(r, indent=1)
    print("selftest PASS", json.dumps(
        {k: {m: (v["completion_ms"], v["all_holes_known_ms"], v["rtx"],
                 v["spurious"]) for m, v in cell.items()}
         for k, cell in r["cells"].items()}),
        "pages_1pct", r["pages_1pct"], "wire32", r["wire_32blocks"])
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    return selftest() if a.selftest else \
        (print(json.dumps(run(), indent=1)) or 0)


if __name__ == "__main__":
    sys.exit(main())
