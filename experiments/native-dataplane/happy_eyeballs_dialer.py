#!/usr/bin/env python3
"""Opt-in Happy-Eyeballs-style address racing for the relay dialer.

Gap: the queue hardens an established connection (RACK/TLP/RTO/BBR/
CUBIC, ACK authentication, CID rotation, AEAD key update, blind-RST
guard) and PIR discovery, but nothing covers *connection establishment
to a multi-address endpoint*: when a relay is reachable at several
addresses (e.g. IPv6 + IPv4, or two transports for the same relay)
and the first address is blackholed (packets dropped, no refusal),
a sequential dialer waits the full connect timeout before trying
the next address.  One dead address family therefore costs seconds
before any of the data-plane work above even starts.  This is the
role RFC 8305 (Happy Eyeballs v2) plays for dual-stack TCP; this
module is a clean-room scheduling/decision function in that spirit,
not a dialer: it computes attempt start offsets and, given per-
address outcomes, which attempt wins and what was contacted.

Privacy constraints (declared, enforced fail-closed):

* Racing widens the contacted surface: every extra attempt is a
  probe an observer (or the endpoint) can see, and parallel probes
  are trivially correlatable with each other.  So racing is only
  allowed across addresses that carry the *same pinned relay
  identity* (``identity`` equal to ``pinned_identity`` for every
  candidate).  Racing distinct relays to "pick the fastest" is
  refused: that would leak client presence/timing to relays that
  never serve the connection and is a different, unreviewed policy.
* No payload before authentication: enabling requires
  ``authenticated_handshake=True`` (the winner must prove the pinned
  identity before any payload byte; losers are aborted and receive
  zero payload bytes by construction in this model).  Without an
  authenticated handshake, racing would let a fast impostor address
  win -- fail-closed instead.
* Attempt budget: at most ``max_attempts`` candidates are ever
  started, and at most ``max_parallel`` are in flight; extra
  candidates beyond the budget are never contacted (not silently
  queued past the cap).

Semantics:

* Default ``off`` = legacy exact: strictly sequential attempts, each
  given the full ``connect_timeout_ms``; a refusal (fast failure)
  advances immediately, a blackhole costs the whole timeout.
* Enabled: attempt ``i`` starts at ``i * stagger_ms`` (default
  250 ms, RFC 8305's recommended connection-attempt delay) unless a
  winner already connected or all earlier attempts failed fast, in
  which case the next attempt starts immediately on the failure
  (RFC 8305: do not wait out the stagger after a definitive error).
  First authenticated success wins; still-pending attempts are
  counted as contacted-and-aborted.
* A blackholed attempt fails at ``start + connect_timeout_ms``;
  overall failure is declared when every started attempt has failed
  and no candidates remain within budget.

Fail-closed: empty/duplicate candidate lists, identity mismatch or
missing pinned identity when enabled, ``authenticated_handshake``
not set when enabled, out-of-range stagger/timeout/budgets, and
invalid outcome latencies raise ``ValueError``.  No wiring into
sender/RACK/TLP/pir_rpc or any real dialer; standalone experiment,
default off.  The paired model below is a seeded emulation of
connect latencies -- not WAN, not a measurement of any real relay.
"""
import argparse
import json
import math
import random
import statistics
from dataclasses import dataclass

# Outcome kinds for one address attempt.
CONNECTED = "connected"    # handshake completed after latency_ms
REFUSED = "refused"        # definitive fast failure after latency_ms
BLACKHOLE = "blackhole"    # no answer; fails at connect timeout


@dataclass(frozen=True)
class Candidate:
    address: str
    identity: str  # pinned relay identity this address claims


@dataclass(frozen=True)
class Outcome:
    kind: str
    latency_ms: float = 0.0  # ignored for BLACKHOLE


@dataclass(frozen=True)
class DialResult:
    connected: bool
    winner: str | None
    elapsed_ms: float
    attempts_started: int
    endpoints_contacted: int  # == attempts_started; kept explicit (surface)
    payload_bytes_to_losers: int = 0


@dataclass(frozen=True)
class HappyEyeballsConfig:
    enabled: bool = False
    pinned_identity: str = ""
    authenticated_handshake: bool = False
    stagger_ms: float = 250.0
    connect_timeout_ms: float = 3000.0
    max_attempts: int = 4
    max_parallel: int = 2

    def validate(self, candidates):
        if not candidates:
            raise ValueError("no candidates")
        addrs = [c.address for c in candidates]
        if len(set(addrs)) != len(addrs):
            raise ValueError("duplicate candidate addresses")
        if any(not c.address for c in candidates):
            raise ValueError("empty candidate address")
        if self.connect_timeout_ms <= 0:
            raise ValueError("connect_timeout_ms must be positive")
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        if self.max_parallel < 1:
            raise ValueError("max_parallel must be >= 1")
        if not self.enabled:
            return
        # Fail-closed privacy/authentication gates for racing.
        if not self.pinned_identity:
            raise ValueError("racing requires a pinned_identity")
        if not self.authenticated_handshake:
            raise ValueError(
                "racing requires authenticated_handshake "
                "(no payload to an unauthenticated winner)")
        if any(c.identity != self.pinned_identity for c in candidates):
            raise ValueError(
                "racing across distinct relay identities is refused; "
                "all candidates must carry the pinned identity")
        if not (10.0 <= self.stagger_ms <= 2000.0):
            raise ValueError("stagger_ms out of range [10, 2000]")
        if self.stagger_ms >= self.connect_timeout_ms:
            raise ValueError("stagger_ms must be < connect_timeout_ms")


def _check_outcomes(candidates, outcomes):
    if len(outcomes) != len(candidates):
        raise ValueError("outcomes must align 1:1 with candidates")
    for o in outcomes:
        if o.kind not in (CONNECTED, REFUSED, BLACKHOLE):
            raise ValueError(f"unknown outcome kind {o.kind!r}")
        if o.kind != BLACKHOLE and o.latency_ms < 0:
            raise ValueError("negative outcome latency")


def simulate(candidates, outcomes, config):
    """Deterministic schedule simulation for one dial.

    Returns a DialResult.  Legacy (disabled) is exact sequential
    behaviour; enabled races with the stagger/parallel/budget rules
    declared in the module docstring.
    """
    config.validate(candidates)
    _check_outcomes(candidates, outcomes)
    budget = min(len(candidates), config.max_attempts)
    timeout = config.connect_timeout_ms

    if not config.enabled:
        elapsed = 0.0
        for i in range(budget):
            o = outcomes[i]
            if o.kind == CONNECTED and o.latency_ms <= timeout:
                return DialResult(True, candidates[i].address,
                                  elapsed + o.latency_ms, i + 1, i + 1)
            elapsed += timeout if o.kind == BLACKHOLE else min(
                o.latency_ms, timeout)
        return DialResult(False, None, elapsed, budget, budget)

    # Event-driven race.  Events: attempt start (scheduled), attempt
    # resolution (connect/refuse/blackhole-timeout).
    starts = {}       # idx -> start time
    resolved = {}     # idx -> (time, kind)
    next_idx = 0
    pending = set()
    now = 0.0
    next_start_at = 0.0
    last_failure_at = None

    def start(i, t):
        starts[i] = t
        pending.add(i)
        o = outcomes[i]
        if o.kind == BLACKHOLE or o.latency_ms > timeout:
            resolved[i] = (t + timeout, BLACKHOLE)
        else:
            resolved[i] = (t + o.latency_ms, o.kind)

    while True:
        # Start attempts that are due and within the parallel cap.
        while (next_idx < budget and len(pending) < config.max_parallel
               and next_start_at <= now):
            start(next_idx, now)
            next_idx += 1
            next_start_at = now + config.stagger_ms
        if not pending:
            if next_idx >= budget:
                fail_at = last_failure_at if last_failure_at is not None else now
                return DialResult(False, None, fail_at,
                                  len(starts), len(starts))
            # All started attempts failed fast: start next immediately.
            now = max(now, last_failure_at or now)
            next_start_at = now
            continue
        # Advance to the next interesting instant: earliest resolution
        # or next scheduled start (if a parallel slot is free).
        next_res_t = min(resolved[i][0] for i in pending)
        advance = next_res_t
        if next_idx < budget and len(pending) < config.max_parallel:
            advance = min(advance, next_start_at)
        now = max(now, advance)
        # Resolve everything due at `now`; a connect wins outright.
        due = sorted(i for i in pending if resolved[i][0] <= now)
        for i in due:
            if resolved[i][1] == CONNECTED:
                return DialResult(True, candidates[i].address, now,
                                  len(starts), len(starts))
        for i in due:
            pending.discard(i)
            last_failure_at = resolved[i][0]
        if due and not pending and next_idx < budget:
            # Definitive failure of everything in flight: do not wait
            # out the remaining stagger (RFC 8305).
            next_start_at = min(next_start_at, now)


def _pct(values, q):
    if not values:
        return None
    s = sorted(values)
    return s[min(len(s) - 1, int(q * len(s)))]


def _summarise(results):
    ok = [r for r in results if r.connected]
    lat = [r.elapsed_ms for r in ok]
    return {
        "success_rate": round(len(ok) / len(results), 4) if results else None,
        "connect_p50_ms": round(_pct(lat, 0.50), 1) if lat else None,
        "connect_p95_ms": round(_pct(lat, 0.95), 1) if lat else None,
        "mean_attempts_started": round(
            statistics.fmean(r.attempts_started for r in results), 3),
        "extra_endpoints_rate": round(
            sum(1 for r in results if r.endpoints_contacted > 1)
            / len(results), 4),
    }


def run_paired_model(seed=20261218, trials=4000):
    """Seeded paired emulation (NOT WAN): same outcome streams are fed
    to the legacy sequential dialer and to the racing dialer.

    Scenarios (2 addresses, same pinned identity):
      blackhole_first -- addr0 blackholed, addr1 healthy lognormal
                         (median 60 ms).  The headline case.
      healthy_first   -- both healthy; racing should gain ~nothing and
                         pay extra probes when addr0 is slower than
                         the stagger.  Honest negative.
      slow_first      -- addr0 alive but slow (median 900 ms),
                         addr1 healthy (median 60 ms).
      both_blackhole  -- failure declaration time; racing must not
                         declare success and its gain is bounded by
                         one stagger, not a timeout.
      refused_first   -- addr0 refuses fast (5 ms); legacy already
                         advances immediately, racing gains ~0.
      healthy_both_slow -- both healthy but median 200 ms, near the
                         stagger: racing fires the second probe in a
                         large share of dials for a small latency
                         gain.  The surface-cost negative.
    """
    rng = random.Random(seed)
    ident = "relay-pinned-identity"
    cands = [Candidate("addr0", ident), Candidate("addr1", ident)]
    legacy = HappyEyeballsConfig(enabled=False)
    racing = HappyEyeballsConfig(
        enabled=True, pinned_identity=ident, authenticated_handshake=True)

    def healthy(median_ms):
        return Outcome(CONNECTED, rng.lognormvariate(math.log(median_ms), 0.5))

    scenarios = {
        "blackhole_first": lambda: [Outcome(BLACKHOLE), healthy(60)],
        "healthy_first": lambda: [healthy(60), healthy(60)],
        "slow_first": lambda: [healthy(900), healthy(60)],
        "both_blackhole": lambda: [Outcome(BLACKHOLE), Outcome(BLACKHOLE)],
        "refused_first": lambda: [Outcome(REFUSED, 5.0), healthy(60)],
        "healthy_both_slow": lambda: [healthy(200), healthy(200)],
    }
    out = {"seed": seed, "trials": trials, "label":
           "seeded paired emulation of connect latencies, not WAN",
           "scenarios": {}}
    for name, gen in scenarios.items():
        streams = [gen() for _ in range(trials)]
        leg = [simulate(cands, s, legacy) for s in streams]
        rac = [simulate(cands, s, racing) for s in streams]
        out["scenarios"][name] = {
            "legacy_sequential": _summarise(leg),
            "racing": _summarise(rac),
            "mean_fail_elapsed_ms": {
                "legacy": round(statistics.fmean(
                    r.elapsed_ms for r in leg if not r.connected), 1)
                if any(not r.connected for r in leg) else None,
                "racing": round(statistics.fmean(
                    r.elapsed_ms for r in rac if not r.connected), 1)
                if any(not r.connected for r in rac) else None,
            },
        }
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seed", type=int, default=20261218)
    ap.add_argument("--trials", type=int, default=4000)
    args = ap.parse_args()
    print(json.dumps(run_paired_model(args.seed, args.trials),
                     indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
