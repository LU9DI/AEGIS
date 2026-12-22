#!/usr/bin/env python3
"""Anti-Sybil admission: peer < group < pool < global token buckets.

Extends the C4 hierarchical peer+group bucket (experiments/c4-admission)
to the case it declared unresolved: Sybil identities spread over MANY
groups. The fix is not a bigger group bucket; it is a pool split:

- Registered groups (operator cohort) share the registered pool
  (default 90% of total rate), each group capped at pool/G_reg.
- Every unregistered group -- however many an attacker invents --
  shares ONE probation pool (default 10%). Creating identities or
  groups cannot multiply that pool.

Formal bound (any window T, any number of identities/groups):
  unregistered admissions <= probation_rate*T + burst_pool + 1
  total admissions        <= total_rate*T + burst_global + 1
  one registered group    <= (registered_rate/G_reg)*T + burst_group + 1

Declared residual: an attacker who obtains g *registered* groups gets
up to g/G_reg of the registered pool. Bounding g needs identity cost
at registration (PoW, invite, stake, Privacy Pass tokens -- design
follow-up, not implemented here). Tracked peer/group state is capped;
beyond the cap new identities are rejected with signal, so Sybil
cannot grow memory without bound. No WAN/ZK claim.
"""
from __future__ import annotations


class _Bucket:
    __slots__ = ("rate", "burst", "tokens", "updated")

    def __init__(self, rate: float, burst: float, now: float):
        self.rate, self.burst = rate, float(burst)
        self.tokens, self.updated = float(burst), now

    def refill(self, now: float) -> None:
        if now > self.updated:
            self.tokens = min(self.burst,
                              self.tokens + self.rate * (now - self.updated))
            self.updated = now


class AdmissionController:
    """All-or-nothing debit across peer/group/pool/global buckets."""

    def __init__(self, registered_groups, total_rate: float = 150.0,
                 probation_fraction: float = 0.10, burst: int = 8,
                 max_tracked_peers: int = 4096,
                 max_tracked_groups: int = 1024, now: float = 0.0):
        if not registered_groups:
            raise ValueError("registered cohort must be non-empty")
        if not 0.0 < probation_fraction < 1.0:
            raise ValueError("probation_fraction must be in (0, 1)")
        self.registered = frozenset(registered_groups)
        self.total_rate = float(total_rate)
        self.probation_rate = total_rate * probation_fraction
        self.registered_rate = total_rate - self.probation_rate
        self.group_rate = self.registered_rate / len(self.registered)
        self.burst = burst
        self.max_tracked_peers = max_tracked_peers
        self.max_tracked_groups = max_tracked_groups
        self._global = _Bucket(total_rate, burst, now)
        self._pools = {
            "registered": _Bucket(self.registered_rate, burst, now),
            "probation": _Bucket(self.probation_rate, burst, now),
        }
        self._groups: dict[str, _Bucket] = {}
        self._peers: dict[str, _Bucket] = {}
        self.rejected_state_cap = 0

    def _group_bucket(self, group: str, now: float) -> _Bucket | None:
        bucket = self._groups.get(group)
        if bucket is None:
            if len(self._groups) >= self.max_tracked_groups:
                return None
            # Unregistered groups get no individual rate guarantee;
            # the probation pool bucket is the binding constraint.
            rate = self.group_rate if group in self.registered \
                else self.probation_rate
            bucket = self._groups[group] = _Bucket(rate, self.burst, now)
        return bucket

    def admit(self, peer: str, group: str, now: float) -> bool:
        """True = admitted (all buckets debited). False = explicit
        rejection; nothing is debited, nothing dropped silently."""
        group_bucket = self._group_bucket(group, now)
        peer_bucket = self._peers.get(peer)
        if peer_bucket is None:
            if len(self._peers) >= self.max_tracked_peers:
                self.rejected_state_cap += 1
                return False
            peer_bucket = self._peers[peer] = _Bucket(
                self.group_rate, self.burst, now)
        if group_bucket is None:
            self.rejected_state_cap += 1
            return False
        pool = self._pools["registered" if group in self.registered
                           else "probation"]
        buckets = (peer_bucket, group_bucket, pool, self._global)
        for bucket in buckets:
            bucket.refill(now)
        if all(bucket.tokens >= 1.0 for bucket in buckets):
            for bucket in buckets:
                bucket.tokens -= 1.0
            return True
        return False
