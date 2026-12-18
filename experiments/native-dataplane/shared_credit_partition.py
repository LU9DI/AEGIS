"""Opt-in dynamic partition of a shared receiver-credit budget across
streams (clean-room, seeded model, not WAN).

Gap: receiver credit is per-stream with a fixed legacy window, and the
queued autotuning slice (night28) caps each stream at a *static* equal
share of a total memory budget (``fair_cap = budget // streams``).  A
static share wastes the budget under skewed demand: with 16 registered
streams and 15 idle, the one bulk stream is capped at 1/16 of the
receiver memory while 15/16 sits unused, so its window (and therefore
its throughput ceiling, window/RTT) is capped far below what the
receiver already budgeted.  DRR (night34) and the urgency scheduler
(night44) schedule *egress* frames; neither decides how a shared
receiver-memory budget is split as *credit* among streams, and the
window-update coalescing in main only batches the grants.  This module
is that decision only: given per-stream demand and receiver-observed
consumption, compute a target credit allocation and how much new
credit may be granted now.  It does not send, schedule, retransmit, or
touch sender/RACK/TLP/framing/pir_rpc (no wiring).

Semantics
---------
Default ``enabled=False`` is the exact legacy, labelled: every
registered stream's target is the fixed legacy per-stream window,
demand/evidence/budget are ignored, no authentication is required, and
the total may exceed the budget (that is what the legacy does).

Enabled requires ``authenticated_control=True`` at construction and
every register/unregister/demand signal must be authenticated (demand
is exactly what a peer inflates to hoard receiver memory; otherwise
raise + count, state intact).  Authentication proves origin, not
honesty, so demand is additionally capped by *receiver-observed*
consumption evidence: ``effective_demand <= floor +
evidence_multiplier * observed_consumed_last_epoch``.  The observed
consumption is local receiver state, never a peer claim.

Allocation: each registered stream is guaranteed a floor
(``min(floor_bytes, budget // n)``, shrunk and flagged when the floors
alone exceed the budget) up to its effective demand; the remaining
budget is water-filled proportionally to excess effective demand,
capped at effective demand and at ``max_stream_bytes``.  Idle streams'
shares are therefore borrowed by streams that can use them.

Credit is never revoked (night28 principle): if a stream's
outstanding granted credit exceeds its new target after others wake,
the excess is reported as ``over_allocation_bytes`` and simply drains
as the application consumes; no new grant is issued to it until it is
back under target.  Grants are additionally hard-capped by budget
headroom (``budget - total_outstanding``), floor deficits first, so
total outstanding never exceeds the budget through new grants -- which
means a waking stream's floor *allocation* is guaranteed but its
floor *grant* can wait for borrowed credit to drain.  That reclaim
latency, the evidence ramp punishing fast demand churn, and demand
inflation are measured in the paired model, not hidden.

No WAN/95%/ZK/anonymity claim: seeded emulation of credit epochs
(1 epoch = 1 RTT) on one receiver.  PIR stays discovery/metadata with
bulk on the encrypted one-hop data plane, untouched.
"""
from __future__ import annotations

import json
import random
import statistics
from dataclasses import dataclass, field

KIB = 1024
MIB = 1024 * KIB


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


@dataclass
class PartitionConfig:
    enabled: bool = False
    authenticated_control: bool = False
    total_budget_bytes: int = 16 * MIB
    floor_bytes: int = 64 * KIB
    max_stream_bytes: int = 8 * MIB
    legacy_stream_bytes: int = 64 * KIB
    max_streams: int = 64
    evidence_multiplier: int = 4

    def __post_init__(self):
        for name in ("enabled", "authenticated_control"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be bool")
        for name in ("total_budget_bytes", "floor_bytes",
                     "max_stream_bytes", "legacy_stream_bytes",
                     "max_streams", "evidence_multiplier"):
            v = getattr(self, name)
            if not _is_int(v) or v < 1:
                raise ValueError(f"{name} must be an int >= 1")
        if self.floor_bytes > self.max_stream_bytes:
            raise ValueError("floor_bytes must be <= max_stream_bytes")
        if self.floor_bytes > self.total_budget_bytes:
            raise ValueError("floor_bytes must be <= total_budget_bytes")
        if self.enabled and not self.authenticated_control:
            raise ValueError(
                "enabling shared credit partition requires "
                "authenticated_control=True (fail closed)")


@dataclass(frozen=True)
class Allocation:
    stream_id: int
    target_bytes: int
    grantable_bytes: int
    outstanding_bytes: int
    over_allocation_bytes: int
    effective_demand_bytes: int
    floor_bytes: int
    floor_shrunk: bool


@dataclass
class _Stream:
    demand_bytes: int = 0
    observed_consumed_bytes: int = 0
    outstanding_bytes: int = 0


@dataclass
class SharedCreditPartition:
    config: PartitionConfig = field(default_factory=PartitionConfig)
    _streams: dict = field(default_factory=dict)
    rejected_unauthenticated: int = 0
    rejected_invalid: int = 0
    demand_clipped: int = 0
    grants_issued_bytes: int = 0
    over_allocation_bytes_seen: int = 0

    @property
    def enabled(self) -> bool:
        return self.config.enabled

    def _require_auth(self, authenticated) -> None:
        if not isinstance(authenticated, bool):
            self.rejected_invalid += 1
            raise ValueError("authenticated must be bool")
        if self.enabled and not authenticated:
            self.rejected_unauthenticated += 1
            raise ValueError(
                "unauthenticated control signal refused (fail closed)")

    def _stream(self, stream_id) -> _Stream:
        if not _is_int(stream_id) or stream_id < 0:
            self.rejected_invalid += 1
            raise ValueError("stream_id must be an int >= 0")
        if stream_id not in self._streams:
            self.rejected_invalid += 1
            raise ValueError(f"stream {stream_id} not registered")
        return self._streams[stream_id]

    def register(self, stream_id: int, authenticated: bool = False) -> None:
        self._require_auth(authenticated)
        if not _is_int(stream_id) or stream_id < 0:
            self.rejected_invalid += 1
            raise ValueError("stream_id must be an int >= 0")
        if stream_id in self._streams:
            self.rejected_invalid += 1
            raise ValueError(f"stream {stream_id} already registered")
        if len(self._streams) >= self.config.max_streams:
            self.rejected_invalid += 1
            raise ValueError("max_streams reached (fail closed)")
        self._streams[stream_id] = _Stream()

    def unregister(self, stream_id: int,
                   authenticated: bool = False) -> None:
        self._require_auth(authenticated)
        st = self._stream(stream_id)
        if st.outstanding_bytes > 0:
            self.rejected_invalid += 1
            raise ValueError(
                "cannot unregister with outstanding credit; drain first "
                "(credit is never revoked)")
        del self._streams[stream_id]

    def update_demand(self, stream_id: int, demand_bytes: int,
                      observed_consumed_bytes: int = 0,
                      authenticated: bool = False) -> None:
        """Demand signal (authenticated control) + receiver-observed
        consumption last epoch (local state, not a peer claim)."""
        self._require_auth(authenticated)
        st = self._stream(stream_id)
        for name, v in (("demand_bytes", demand_bytes),
                        ("observed_consumed_bytes",
                         observed_consumed_bytes)):
            if not _is_int(v) or v < 0:
                self.rejected_invalid += 1
                raise ValueError(f"{name} must be an int >= 0")
        if demand_bytes > self.config.max_stream_bytes:
            self.demand_clipped += 1
            demand_bytes = self.config.max_stream_bytes
        st.demand_bytes = demand_bytes
        st.observed_consumed_bytes = observed_consumed_bytes

    def note_consumed(self, stream_id: int, consumed_bytes: int) -> None:
        """Receiver-local: application consumed granted credit."""
        st = self._stream(stream_id)
        if not _is_int(consumed_bytes) or consumed_bytes < 0:
            self.rejected_invalid += 1
            raise ValueError("consumed_bytes must be an int >= 0")
        if consumed_bytes > st.outstanding_bytes:
            self.rejected_invalid += 1
            raise ValueError("consumed exceeds outstanding credit")
        st.outstanding_bytes -= consumed_bytes

    def outstanding(self, stream_id: int) -> int:
        return self._stream(stream_id).outstanding_bytes

    def total_outstanding(self) -> int:
        return sum(s.outstanding_bytes for s in self._streams.values())

    def _effective_demand(self, st: _Stream) -> int:
        cfg = self.config
        evidence_cap = cfg.floor_bytes + \
            cfg.evidence_multiplier * st.observed_consumed_bytes
        return min(st.demand_bytes, cfg.max_stream_bytes, evidence_cap)

    @staticmethod
    def _water_fill(remaining: int, wants: dict) -> dict:
        """Proportional distribution of `remaining` capped at wants."""
        got = {sid: 0 for sid in wants}
        active = {sid: w for sid, w in wants.items() if w > 0}
        while remaining > 0 and active:
            total_want = sum(active.values())
            progressed = False
            for sid in sorted(active):
                if remaining <= 0:
                    break
                share = max(1, remaining * active[sid] // total_want)
                give = min(share, active[sid] - got[sid], remaining)
                if give > 0:
                    got[sid] += give
                    remaining -= give
                    progressed = True
            active = {sid: w for sid, w in active.items()
                      if got[sid] < w}
            if not progressed:
                break
        return got

    def allocate(self) -> dict:
        """Pure preview: target + grantable per stream.  No state change."""
        cfg = self.config
        ids = sorted(self._streams)
        if not ids:
            return {}
        if not self.enabled:
            out = {}
            for sid in ids:
                st = self._streams[sid]
                target = cfg.legacy_stream_bytes
                out[sid] = Allocation(
                    stream_id=sid, target_bytes=target,
                    grantable_bytes=max(0, target - st.outstanding_bytes),
                    outstanding_bytes=st.outstanding_bytes,
                    over_allocation_bytes=max(
                        0, st.outstanding_bytes - target),
                    effective_demand_bytes=st.demand_bytes,
                    floor_bytes=target, floor_shrunk=False)
            return out

        n = len(ids)
        floor_eff = min(cfg.floor_bytes, cfg.total_budget_bytes // n)
        floor_shrunk = floor_eff < cfg.floor_bytes
        eff = {sid: self._effective_demand(self._streams[sid])
               for sid in ids}
        base = {sid: min(eff[sid], floor_eff) for sid in ids}
        remaining = cfg.total_budget_bytes - sum(base.values())
        excess_wants = {sid: eff[sid] - base[sid] for sid in ids}
        excess = self._water_fill(max(0, remaining), excess_wants)
        target = {sid: base[sid] + excess[sid] for sid in ids}

        # Grants hard-capped by budget headroom; floor deficits first.
        headroom = max(0, cfg.total_budget_bytes
                       - self.total_outstanding())
        desired = {sid: max(0, target[sid]
                            - self._streams[sid].outstanding_bytes)
                   for sid in ids}
        floor_desired = {
            sid: min(desired[sid],
                     max(0, floor_eff
                         - self._streams[sid].outstanding_bytes))
            for sid in ids}
        grant = {sid: 0 for sid in ids}
        for tier in (floor_desired,
                     {sid: desired[sid] - floor_desired[sid]
                      for sid in ids}):
            if headroom <= 0:
                break
            if sum(tier.values()) <= headroom:
                for sid in ids:
                    grant[sid] += tier[sid]
                headroom -= sum(tier.values())
            else:
                scaled = self._water_fill(headroom, tier)
                for sid in ids:
                    grant[sid] += scaled[sid]
                headroom = 0

        return {sid: Allocation(
            stream_id=sid, target_bytes=target[sid],
            grantable_bytes=grant[sid],
            outstanding_bytes=self._streams[sid].outstanding_bytes,
            over_allocation_bytes=max(
                0, self._streams[sid].outstanding_bytes - target[sid]),
            effective_demand_bytes=eff[sid],
            floor_bytes=floor_eff, floor_shrunk=floor_shrunk)
            for sid in ids}

    def issue_grants(self) -> dict:
        """Apply grantable credit: outstanding grows, never revoked."""
        allocs = self.allocate()
        grants = {}
        for sid, a in allocs.items():
            if a.grantable_bytes:
                self._streams[sid].outstanding_bytes += a.grantable_bytes
                self.grants_issued_bytes += a.grantable_bytes
            if a.over_allocation_bytes:
                self.over_allocation_bytes_seen = max(
                    self.over_allocation_bytes_seen,
                    a.over_allocation_bytes)
            grants[sid] = a.grantable_bytes
        return grants


# ---------------------------------------------------------------- model
# Paired seeded emulation, labelled, not WAN.  1 epoch = 1 RTT (50 ms
# nominal, only used to label rates).  Per epoch a backlogged stream
# delivers min(outstanding_credit, app_cap_epoch); delivered bytes are
# consumed by the receiver application and free credit.  Demand signal
# = min(max_stream, 2 * app_cap_epoch) (sender wants ~2 RTT of credit),
# except the inflater scenario.  Identical pre-generated workloads in
# every arm; arms differ only in the credit-allocation policy.

def _run_arm(arm: str, budget: int, phases: list,
             max_stream: int = 8 * MIB) -> dict:
    """phases: list of (epochs, [app_cap_epoch per stream],
    [demand per stream] or None)."""
    n = len(phases[0][1])
    part = None
    if arm in ("dynamic", "dynamic_no_evidence", "legacy"):
        part = SharedCreditPartition(PartitionConfig(
            enabled=arm != "legacy",
            authenticated_control=arm != "legacy",
            total_budget_bytes=budget, max_stream_bytes=max_stream,
            evidence_multiplier=10 ** 9
            if arm == "dynamic_no_evidence" else 4))
        for sid in range(n):
            part.register(sid, authenticated=arm != "legacy")
    outstanding = [0] * n          # static / oracle arms
    delivered = [0] * n
    delivered_by_epoch = []
    max_total_outstanding = 0
    epoch = 0
    for epochs, app_caps, demands in phases:
        for _ in range(epochs):
            if demands is None:
                dem = [min(max_stream, 2 * c) for c in app_caps]
            else:
                dem = list(demands)
            if arm == "static":
                # Static equal share (night28 fair_cap style), capped
                # at demand, never revoked: top up only.
                share = budget // n
                for sid in range(n):
                    outstanding[sid] = max(outstanding[sid],
                                           min(share, dem[sid]))
                window = list(outstanding)
            elif arm == "oracle":
                # Upper bound only: instant reclaim, allocation
                # proportional to app need, same budget.
                needs = [min(dem[sid], 2 * app_caps[sid])
                         for sid in range(n)]
                total_need = sum(needs) or 1
                window = [min(needs[sid],
                              budget * needs[sid] // total_need
                              if total_need > budget else needs[sid])
                          for sid in range(n)]
                outstanding = list(window)
            else:
                for sid in range(n):
                    part.update_demand(
                        sid, dem[sid],
                        observed_consumed_bytes=(
                            delivered_by_epoch[-1][sid]
                            if delivered_by_epoch else 0),
                        authenticated=arm != "legacy")
                part.issue_grants()
                window = [part.outstanding(sid) for sid in range(n)]
            max_total_outstanding = max(max_total_outstanding,
                                        sum(window))
            epoch_delivered = [min(window[sid], app_caps[sid])
                               for sid in range(n)]
            for sid in range(n):
                delivered[sid] += epoch_delivered[sid]
                if part is not None:
                    if epoch_delivered[sid]:
                        part.note_consumed(sid, epoch_delivered[sid])
                else:
                    outstanding[sid] -= epoch_delivered[sid]
            delivered_by_epoch.append(epoch_delivered)
            epoch += 1
    return {"delivered": delivered,
            "total_delivered": sum(delivered),
            "delivered_by_epoch": delivered_by_epoch,
            "max_total_outstanding": max_total_outstanding,
            "epochs": epoch}


def _median(rows, key):
    return statistics.median(r[key] for r in rows)


def run_paired_model(seed: int = 20261218, trials: int = 40) -> dict:
    rng = random.Random(seed)
    arms = ("legacy", "static", "dynamic", "oracle")
    skew = {a: [] for a in arms}
    wake = {a: [] for a in arms}
    inflate = {a: [] for a in arms + ("dynamic_no_evidence",)}
    churn_fast = {a: [] for a in arms}
    churn_slow = {a: [] for a in arms}
    equal = {a: [] for a in arms}

    for _ in range(trials):
        j = lambda base: int(base * rng.uniform(0.8, 1.2))  # noqa: E731
        # S1 skew: 16 registered, 1 bulk, 15 near-idle, 40 epochs.
        caps = [j(2 * MIB)] + [j(16 * KIB) for _ in range(15)]
        for a in arms:
            r = _run_arm(a, 16 * MIB, [(40, caps, None)])
            skew[a].append({"bulk": r["delivered"][0],
                            "total": r["total_delivered"]})
        # S2 wake/reclaim: budget 4 MiB; 10 epochs bulk alone, then
        # all 16 want 512 KiB/epoch for 20 epochs.
        caps1 = [j(2 * MIB)] + [0] * 15
        caps2 = [j(512 * KIB) for _ in range(16)]
        for a in arms:
            r = _run_arm(a, 4 * MIB,
                         [(10, caps1, None), (20, caps2, None)])
            wake[a].append({
                "waking_first5": sum(sum(e[1:]) for e in
                                     r["delivered_by_epoch"][10:15]),
                "phase2_total": sum(sum(e) for e in
                                    r["delivered_by_epoch"][10:]),
                "max_outstanding": r["max_total_outstanding"]})
        # S3 demand inflation: 1 slow inflater demanding 8 MiB,
        # 7 legit streams; budget 8 MiB, 30 epochs.
        caps = [j(64 * KIB)] + [j(512 * KIB) for _ in range(7)]
        dem = [8 * MIB] + [1 * MIB] * 7
        for a in inflate:
            r = _run_arm(a, 8 * MIB, [(30, caps, dem)])
            inflate[a].append({"legit": sum(r["delivered"][1:]),
                               "inflater": r["delivered"][0]})
        # S4 churn: 8 streams, 2 hot (2 MiB/epoch), rotation period
        # 1 epoch (fast) vs 8 epochs (slow); budget 8 MiB, 32 epochs.
        for period, store in ((1, churn_fast), (8, churn_slow)):
            phases = []
            for e in range(32):
                hot = {(2 * (e // period)) % 8,
                       (2 * (e // period) + 1) % 8}
                caps = [j(2 * MIB) if sid in hot else 0
                        for sid in range(8)]
                phases.append((1, caps, None))
            for a in arms:
                r = _run_arm(a, 8 * MIB, phases)
                store[a].append({"total": r["total_delivered"]})
        # S5 equal demand sanity: 8 x 512 KiB/epoch, budget 8 MiB.
        caps = [j(512 * KIB) for _ in range(8)]
        for a in arms:
            r = _run_arm(a, 8 * MIB, [(30, caps, None)])
            equal[a].append({"total": r["total_delivered"]})

    def summ(store, keys):
        return {a: {k: _median(rows, k) for k in keys}
                for a, rows in store.items()}

    return {
        "label": "seeded emulation, 1 epoch = 1 RTT, not WAN",
        "seed": seed, "trials": trials,
        "skew_16streams_1bulk_40epochs": summ(skew, ("bulk", "total")),
        "wake_reclaim_budget4MiB": summ(
            wake, ("waking_first5", "phase2_total", "max_outstanding")),
        "demand_inflation": summ(inflate, ("legit", "inflater")),
        "churn_rotate1epoch": summ(churn_fast, ("total",)),
        "churn_rotate8epochs": summ(churn_slow, ("total",)),
        "equal_demand": summ(equal, ("total",)),
    }


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
