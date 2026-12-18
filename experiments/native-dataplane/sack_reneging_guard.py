#!/usr/bin/env python3
"""Opt-in SACK-reneging guard (retention until cumulative ACK, clean-room).

Gap: AEGIS has aggregated/range SACK, RACK, an authenticated ACK
(HMAC), and (queued night36) an optimistic-ACK guard that proves
receipt *at ACK time*.  None of them covers what happens next: a
receiver -- hostile, buggy, or simply memory-pressured -- can SACK
segments beyond a hole and then drop them ("reneging", the failure
RFC 2018 warns senders about).  A sender that discards its retransmit
copy on SACK, as RACK-style loss recovery invites it to, then has no
copy left when the hole fills and the cumulative point stalls at the
reneged segment: recovery degrades to a stall timeout plus an
application-level re-fetch, or a reset.  The night36 gate doc names
this explicitly as out of its scope ("does not prove ... that the
receiver will not renege").

This module is a standalone decision/state machine, clean-room, not a
wire format and not wired into sender/RACK/TLP/pir_rpc:

* Default ``off`` = legacy exact (labelled): SACKed segments are
  discarded from the retransmit buffer immediately, a later SACK that
  no longer lists them is ignored, and the reneged segments are
  reported as ``unrecoverable`` once the cumulative point reaches
  them -- the sender has nothing left to retransmit.
* Enabled: a SACKed segment is *retained* until the cumulative ACK
  covers it.  If a segment that was SACKed disappears from
  ``confirm_withdrawals`` consecutive later SACKs while still above
  the cumulative point, reneging is confirmed for it: the guard asks
  the caller to retransmit the retained copy, counts a strike, and
  after ``strike_limit`` confirmed reneging events it withdraws SACK
  trust (``sack_credit_allowed=False``: SACK becomes a hint only and
  no longer frees flight credit; cumulative ACKs still work, so the
  guard cannot deadlock the connection).  A segment that reappears in
  a SACK before confirmation resets its withdrawal counter, so a
  single reordered/truncated ACK is not treated as reneging.
* Retention is capped (``max_retained_segments`` /
  ``max_retained_bytes``).  At the cap the guard stops granting SACK
  credit instead of growing memory without bound -- a receiver that
  SACKs everything and never advances the cumulative point can pin at
  most the cap.
* Fail-closed: enabling requires ``authenticated_ack=True`` (without
  it an on-path attacker could forge SACK withdrawals to force
  retransmits and SACK distrust).  Invalid config/inputs, SACK or
  cumulative points beyond what was sent, non-contiguous
  registration, and clock regression raise ``ValueError``.

The paired model is a seeded emulation (labelled) -- not WAN, not
netem, no hosts.  No WAN/95%/ZK/anonymity claim.
"""
import argparse
import json
import math
import random
from dataclasses import dataclass, field


@dataclass(frozen=True)
class SackRenegingConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    confirm_withdrawals: int = 2
    strike_limit: int = 2
    max_retained_segments: int = 4096
    max_retained_bytes: int = 8 * 1024 * 1024
    max_tracked_segments: int = 65536

    def validate(self):
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be bool")
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "enabling the SACK-reneging guard requires "
                "authenticated_ack=True: forged SACK withdrawals must "
                "not be able to force retransmits or SACK distrust")
        for name, lo, hi in (
                ("confirm_withdrawals", 1, 16),
                ("strike_limit", 1, 100),
                ("max_retained_segments", 1, 1 << 20),
                ("max_retained_bytes", 1, 1 << 31),
                ("max_tracked_segments", 1, 1 << 24)):
            v = getattr(self, name)
            if not isinstance(v, int) or isinstance(v, bool) \
                    or not lo <= v <= hi:
                raise ValueError(f"{name} out of range [{lo}, {hi}]")


@dataclass(frozen=True)
class SackDecision:
    cumulative_acked: int          # segments newly covered cumulatively
    sack_credited: tuple           # newly SACKed, flight credit granted
    retransmit: tuple              # retained seqs to retransmit now
    reneged: tuple                 # seqs confirmed reneged in this ACK
    unrecoverable: tuple           # legacy: discarded, now needed, gone
    retained_segments: int
    retained_bytes: int
    sack_credit_allowed: bool
    sack_trusted: bool
    strikes: int
    reason: str


class SackRenegingGuard:
    """Sender-side retention / reneging-detection state machine.

    Segments are registered contiguously from 0 with their sizes.
    ``on_ack(cumulative, sack_blocks, now_ms)`` where ``cumulative``
    is the count of contiguous segments ACKed (next expected seq) and
    ``sack_blocks`` is an iterable of ``(start, end)`` half-open ranges
    above the cumulative point.
    """

    def __init__(self, config=None):
        self.config = config or SackRenegingConfig()
        self.config.validate()
        self._sizes = {}            # seq -> size, tracked (not yet freed)
        self._next_seq = 0
        self._cumulative = 0
        self._sacked = set()        # currently believed SACKed (retained)
        self._discarded_sacked = set()  # legacy: SACKed then discarded
        self._withdrawals = {}      # seq -> consecutive missing SACKs
        self._reneged_pending = set()   # confirmed, awaiting retransmit ack
        self._strikes = 0
        self._sack_trusted = True
        self._last_now = None

    # -- registration -------------------------------------------------
    def register_sent(self, seq, size):
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            raise ValueError("seq must be a non-negative int")
        if not isinstance(size, int) or isinstance(size, bool) \
                or not 1 <= size <= 1 << 24:
            raise ValueError("size out of range")
        if seq != self._next_seq:
            raise ValueError(
                f"non-contiguous registration: expected "
                f"{self._next_seq}, got {seq}")
        if len(self._sizes) >= self.config.max_tracked_segments:
            raise ValueError("tracked-segment cap reached")
        self._sizes[seq] = size
        self._next_seq += 1

    def _retained(self):
        if not self.config.enabled:
            return 0, 0
        return len(self._sacked), sum(self._sizes[s] for s in self._sacked
                                       if s in self._sizes)

    # -- ACK processing ------------------------------------------------
    def on_ack(self, cumulative, sack_blocks, now_ms):
        cfg = self.config
        if not isinstance(cumulative, int) or isinstance(cumulative, bool) \
                or cumulative < 0:
            raise ValueError("cumulative must be a non-negative int")
        if not isinstance(now_ms, (int, float)) \
                or isinstance(now_ms, bool) or not math.isfinite(now_ms) \
                or now_ms < 0:
            raise ValueError("now_ms must be finite and non-negative")
        if self._last_now is not None and now_ms < self._last_now:
            raise ValueError("clock regression")
        self._last_now = now_ms
        blocks = []
        for b in sack_blocks:
            try:
                start, end = b
            except (TypeError, ValueError):
                raise ValueError("sack block must be a (start, end) pair")
            if not all(isinstance(x, int) and not isinstance(x, bool)
                       for x in (start, end)) or start < 0 or end <= start:
                raise ValueError("invalid sack block range")
            blocks.append((start, end))

        if not cfg.enabled:
            return self._on_ack_legacy(cumulative, blocks)
        return self._on_ack_guarded(cumulative, blocks)

    def _expand(self, blocks, cumulative):
        seqs = set()
        for start, end in blocks:
            if end > self._next_seq:
                raise ValueError("sack block beyond highest segment sent")
            for s in range(max(start, cumulative), end):
                seqs.add(s)
        return seqs

    def _on_ack_legacy(self, cumulative, blocks):
        # Legacy exact: cumulative may even run past what was sent in
        # some stacks; here it is clamped to what exists, SACKed data
        # is discarded at once, withdrawals are ignored.
        newly = 0
        unrecoverable = []
        if cumulative > self._cumulative:
            for s in range(self._cumulative,
                           min(cumulative, self._next_seq)):
                if s in self._discarded_sacked:
                    unrecoverable.append(s)
                self._sizes.pop(s, None)
                self._discarded_sacked.discard(s)
                newly += 1
            self._cumulative = max(self._cumulative, cumulative)
        sacked_now = set()
        for start, end in blocks:
            for s in range(max(start, self._cumulative),
                           min(end, self._next_seq)):
                sacked_now.add(s)
        credited = tuple(sorted(s for s in sacked_now
                                if s not in self._discarded_sacked
                                and s in self._sizes))
        for s in credited:
            self._discarded_sacked.add(s)
            self._sizes.pop(s, None)   # copy discarded on SACK
        return SackDecision(
            cumulative_acked=newly, sack_credited=credited,
            retransmit=(), reneged=(),
            unrecoverable=tuple(unrecoverable),
            retained_segments=0, retained_bytes=0,
            sack_credit_allowed=True, sack_trusted=True, strikes=0,
            reason="legacy_off")

    def _on_ack_guarded(self, cumulative, blocks):
        cfg = self.config
        if cumulative > self._next_seq:
            raise ValueError("cumulative ACK beyond highest segment sent")
        sacked_now = self._expand(blocks, cumulative)

        if cumulative < self._cumulative:
            # Stale reordered ACK: no-op, and crucially not counted as
            # a withdrawal observation.
            n, b = self._retained()
            return SackDecision(
                cumulative_acked=0, sack_credited=(), retransmit=(),
                reneged=(), unrecoverable=(), retained_segments=n,
                retained_bytes=b,
                sack_credit_allowed=self._sack_trusted,
                sack_trusted=self._sack_trusted, strikes=self._strikes,
                reason="stale_ack")

        newly_cumulative = 0
        for s in range(self._cumulative, cumulative):
            self._sizes.pop(s, None)
            self._sacked.discard(s)
            self._withdrawals.pop(s, None)
            self._reneged_pending.discard(s)
            newly_cumulative += 1
        self._cumulative = cumulative

        # Withdrawal accounting for previously SACKed, still retained.
        # Only an informative ACK (one carrying SACK blocks) counts as
        # a withdrawal observation: an empty/dupack/truncated ACK is
        # not evidence the receiver dropped anything.  Cost: if the
        # receiver reneges on *everything* and SACKs nothing, detection
        # waits for an informative ACK or the cumulative stall.
        reneged = []
        if not blocks:
            n, b = self._retained()
            return SackDecision(
                cumulative_acked=newly_cumulative, sack_credited=(),
                retransmit=(), reneged=(), unrecoverable=(),
                retained_segments=n, retained_bytes=b,
                sack_credit_allowed=self._sack_trusted,
                sack_trusted=self._sack_trusted, strikes=self._strikes,
                reason="uninformative_ack")
        for s in sorted(self._sacked):
            if s in sacked_now:
                self._withdrawals.pop(s, None)
            elif s not in self._reneged_pending:
                self._withdrawals[s] = self._withdrawals.get(s, 0) + 1
                if self._withdrawals[s] >= cfg.confirm_withdrawals:
                    reneged.append(s)
        for s in reneged:
            self._sacked.discard(s)
            self._withdrawals.pop(s, None)
            self._reneged_pending.add(s)
        if reneged:
            self._strikes += 1
            if self._strikes >= cfg.strike_limit:
                self._sack_trusted = False

        # New SACK credit, subject to trust and the retention cap.
        retained_n, retained_b = self._retained()
        credited = []
        cap_hit = False
        for s in sorted(sacked_now):
            if s in self._sacked or s in self._reneged_pending \
                    or s not in self._sizes:
                continue
            if not self._sack_trusted:
                continue
            if retained_n + 1 > cfg.max_retained_segments or \
                    retained_b + self._sizes[s] > cfg.max_retained_bytes:
                cap_hit = True
                continue
            self._sacked.add(s)
            retained_n += 1
            retained_b += self._sizes[s]
            credited.append(s)

        reason = "ok"
        if reneged:
            reason = "reneging_confirmed"
        elif cap_hit:
            reason = "retention_cap"
        elif not self._sack_trusted and sacked_now:
            reason = "sack_distrusted"
        return SackDecision(
            cumulative_acked=newly_cumulative,
            sack_credited=tuple(credited),
            retransmit=tuple(sorted(reneged)),
            reneged=tuple(sorted(reneged)), unrecoverable=(),
            retained_segments=retained_n, retained_bytes=retained_b,
            sack_credit_allowed=self._sack_trusted and not cap_hit,
            sack_trusted=self._sack_trusted, strikes=self._strikes,
            reason=reason)


# ----------------------------------------------------------------------
# Paired seeded model (emulation, labelled not-WAN)
# ----------------------------------------------------------------------

def _blocks(received, cumulative):
    blocks, start = [], None
    for s in sorted(x for x in received if x >= cumulative):
        if start is None:
            start = prev = s
        elif s == prev + 1:
            prev = s
        else:
            blocks.append((start, prev + 1))
            start = prev = s
    if start is not None:
        blocks.append((start, prev + 1))
    return blocks


def _run_trial(rng, *, enabled, reneging, truncate_sack_p=0.0, reorder_ack_p=0.0,
               segments=240, window=32, seg_bytes=1200,
               loss_p=0.03, renege_p=0.1, stall_ms=1000.0, rwnd=64):
    """Round-based bulk transfer driven through the real guard.

    Each round sends up to ``window`` pending segments and takes one
    RTT.  Lost segments are requeued next round.  A reneging receiver
    SACKs segments beyond the hole, then drops each with prob
    ``renege_p``; the drop is visible only as absence from later
    SACKs.  Legacy has no copy of a reneged segment: when the
    cumulative point reaches it the transfer pays ``stall_ms`` and an
    application re-fetch re-creates the segment.  The guard retains
    the copy and retransmits it on confirmed withdrawal.
    ``truncate_sack_p`` models SACK-block truncation (ACK size /
    block-count limits): only the first SACK block is reported with
    that probability, so segments in later blocks *appear* withdrawn
    (false-positive pressure on the withdrawal detector).  A fully
    empty ACK is uninformative by design and never counts.
    ``reorder_ack_p`` replays the previous ACK (same cumulative,
    older/smaller SACK set) with that probability -- the classic
    false-withdrawal source the confirmation count must absorb.
    """
    guard = SackRenegingGuard(SackRenegingConfig(
        enabled=enabled, authenticated_ack=enabled))
    for s in range(segments):
        guard.register_sent(s, seg_bytes)
    rtt_ms = 60.0 * math.exp(rng.gauss(0.0, 0.5))
    received = set()
    dropped_after_sack = set()     # receiver reneged on these
    renege_decided = set()         # reneging decided once, at 1st SACK
    pending = list(range(segments))  # sender queue (unsent/retransmit)
    in_flight_credited = set()     # SACK-credited, out of the window
    cumulative = 0
    time_ms = 0.0
    rounds = 0
    refetches = 0
    spurious_retransmits = 0
    reneged_total = 0
    peak_retained_bytes = 0
    retained_byte_rounds = 0
    sent_total = 0
    rto_retransmits = 0
    rounds_since_progress = 0
    last_cumulative = 0
    prev_ack = None

    while cumulative < segments and rounds < 10000:
        rounds += 1
        time_ms += rtt_ms
        # Send one window of pending segments not already credited.
        batch, rest = [], []
        for s in pending:
            if len(batch) < window and s not in in_flight_credited \
                    and s < cumulative + rwnd:
                batch.append(s)
            else:
                rest.append(s)
        pending = rest
        sent_total += len(batch)
        for s in batch:
            if rng.random() < loss_p:
                pending.insert(0, s)       # lost: requeue next round
            else:
                received.add(s)
                dropped_after_sack.discard(s)
        while cumulative in received:
            cumulative += 1
        blocks = _blocks(received, cumulative)
        # Reneging happens after this SACK is emitted.
        will_drop = set()
        if reneging:
            for s in list(received):
                if s > cumulative and s not in renege_decided:
                    renege_decided.add(s)
                    if rng.random() < renege_p:
                        will_drop.add(s)
        truncate = rng.random() < truncate_sack_p
        ack_blocks = blocks[:1] if truncate else blocks
        ack_cumulative = cumulative
        if prev_ack is not None and rng.random() < reorder_ack_p:
            ack_cumulative, ack_blocks = prev_ack
        prev_ack = (cumulative, blocks)
        decision = guard.on_ack(ack_cumulative, ack_blocks, time_ms)
        peak_retained_bytes = max(peak_retained_bytes,
                                  decision.retained_bytes)
        retained_byte_rounds += decision.retained_bytes
        for s in decision.sack_credited:
            in_flight_credited.add(s)
        for s in decision.reneged:
            reneged_total += 1
            in_flight_credited.discard(s)
            if s in received:
                spurious_retransmits += 1   # receiver still had it
        for s in reversed(decision.retransmit):
            if s not in pending:
                pending.insert(0, s)   # retransmits go first
        # Legacy discovery: cumulative reached a discarded segment the
        # receiver no longer has.  (The guard reports it via
        # unrecoverable only when a later cumulative ACK covers it,
        # which never arrives -- so the stall is modelled here from
        # receiver state, which is exactly the sender's blind spot.)
        if not enabled and cumulative < segments \
                and cumulative in dropped_after_sack:
            refetches += 1
            time_ms += stall_ms + rtt_ms    # stall + app re-fetch RTT
            dropped_after_sack.discard(cumulative)
            if cumulative not in pending:
                pending.insert(0, cumulative)
        for s in will_drop:
            received.discard(s)
            dropped_after_sack.add(s)
            if enabled:
                # Guard still holds the copy; it will see the
                # withdrawal in later SACKs.  Nothing to do here.
                pass
            else:
                in_flight_credited.discard(s)
        # Segments cumulatively ACKed leave the credited set.
        in_flight_credited = {s for s in in_flight_credited
                              if s >= cumulative}
        # RTO fallback (both arms): no cumulative progress for 3
        # rounds retransmits the hole segment.  This is also the
        # escape from the guard's informative-ACK rule when a
        # receiver reneges on everything and SACKs nothing.
        if cumulative > last_cumulative:
            last_cumulative = cumulative
            rounds_since_progress = 0
        else:
            rounds_since_progress += 1
        if cumulative < segments and rounds_since_progress >= 3:
            rounds_since_progress = 0
            rto_retransmits += 1
            in_flight_credited.discard(cumulative)
            if cumulative not in pending:
                pending.insert(0, cumulative)
        if not batch and not pending and cumulative < segments:
            pending.append(cumulative)
    return {
        "time_ms": time_ms, "rounds": rounds, "refetches": refetches,
        "reneged_confirmed": reneged_total,
        "spurious_retransmits": spurious_retransmits,
        "peak_retained_bytes": peak_retained_bytes,
        "retained_byte_rounds": retained_byte_rounds,
        "sent_total": sent_total, "rto_retransmits": rto_retransmits,
        "completed": cumulative >= segments,
    }


def _summary(rows, key):
    vals = sorted(r[key] for r in rows)
    n = len(vals)
    return {"mean": round(sum(vals) / n, 2),
            "p50": round(vals[n // 2], 2),
            "p95": round(vals[min(n - 1, int(n * 0.95))], 2)}


def run_model(seed=20261218, trials=4000):
    arms = {}
    for name, kw in (
            ("reneging_legacy", dict(enabled=False, reneging=True)),
            ("reneging_guard", dict(enabled=True, reneging=True)),
            ("honest_legacy", dict(enabled=False, reneging=False)),
            ("honest_guard", dict(enabled=True, reneging=False)),
            ("truncate_guard", dict(enabled=True, reneging=False,
                                truncate_sack_p=0.3)),
            ("truncate_guard_heavy", dict(enabled=True, reneging=False,
                                      truncate_sack_p=0.7)),
            ("reorder_guard", dict(enabled=True, reneging=False,
                                   reorder_ack_p=0.3)),
            ("reorder_guard_heavy", dict(enabled=True, reneging=False,
                                         reorder_ack_p=0.7)),
    ):
        rows = [_run_trial(random.Random(seed * 100000 + i), **kw)
                for i in range(trials)]
        arms[name] = {
            "time_ms": _summary(rows, "time_ms"),
            "refetches": _summary(rows, "refetches"),
            "reneged_confirmed": _summary(rows, "reneged_confirmed"),
            "spurious_retransmits": _summary(rows,
                                              "spurious_retransmits"),
            "peak_retained_bytes": _summary(rows, "peak_retained_bytes"),
            "retained_byte_rounds": _summary(rows,
                                             "retained_byte_rounds"),
            "sent_total": _summary(rows, "sent_total"),
            "rto_retransmits": _summary(rows, "rto_retransmits"),
            "completed_frac": round(
                sum(r["completed"] for r in rows) / trials, 4),
        }
    return {"seed": seed, "trials_per_arm": trials,
            "label": "seeded emulation, not WAN, no hosts",
            "params": {"segments": 240, "window": 32, "seg_bytes": 1200,
                       "loss_p": 0.03, "renege_p": 0.1, "rwnd": 64,
                       "stall_ms": 1000.0,
                       "rtt": "lognormal median 60ms sigma 0.5"},
            "arms": arms}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=20261218)
    ap.add_argument("--trials", type=int, default=4000)
    args = ap.parse_args()
    print(json.dumps(run_model(args.seed, args.trials), indent=2))
