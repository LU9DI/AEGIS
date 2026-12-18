"""Opt-in range-merge planner for bulk fetch (gap coalescing).

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc, no wire format, no I/O, no cryptography: the caller already knows
which byte ranges of an object it needs (e.g. chunks missing from the local
cache on the one-hop bulk path) and asks this module only how to group them
into fetch requests.

Problem: fetching each missing chunk as its own request pays a full
per-request cost (RTT/queueing/server turnaround) per chunk, even when two
needed ranges sit a few KiB apart; fetching the gap bytes instead can be
cheaper than another round trip. Neighbours bound other things: write
batching/window-update coalescing (main) coalesce what the *sender* emits,
the control-frame policer (night45) coalesces control frames, hedged
requests (night60) duplicate a slow request, prefetch admission (night62)
decides whether to fetch speculatively at all, directory cache (night69)
avoids repeat lookups. None decides the *fetch plan geometry*: which needed
ranges to merge across a gap, trading wasted gap bytes against saved
requests. Grep of the night1-71 manifests for
``range.?merge|range.?coalesc|gap.?merge`` finds no slice (only substring
false positives); no slice implements it.

Decision, when enabled (fail-closed):
- Construction requires ``authenticated_control=True`` and every ``plan``
  call requires ``authenticated=True`` plus the caller's bandwidth and
  per-request overhead estimates. Those estimates drive the merge
  threshold, so forged/stale feedback must not silently widen it:
  unauthenticated calls are refused, counted, and produce no plan.
- Overlapping/adjacent ranges always merge (zero waste). A positive gap
  ``g`` merges iff all of: ``g <= min(max_gap_bytes, bandwidth *
  request_overhead)`` (gap transfer time no worse than the request it
  saves), cumulative waste ratio ``waste/(useful+waste) <=
  max_waste_ratio`` after merging, and merged span ``<= max_span_bytes``
  (bounds head-of-line delay and cache pollution from one giant fetch).
- Malformed ranges/estimates/config raise ValueError when enabled.

Default ``enabled=False`` is exact legacy: one fetch per requested range,
in the order given, every input ignored (including malformed config and
estimates), no counters kept.

Known costs, modelled below: gap bytes are real bandwidth and cache
pollution; the threshold is only as good as the bandwidth/overhead
estimates (a stale 25x bandwidth estimate makes merging strictly slower
than legacy); with high request parallelism the per-request cost is
amortised and the benefit shrinks toward the waste; and a merged fetch
delays the last useful byte behind gap bytes (head-of-line). Estimates
must come from measured path feedback, not from this file. This plans
range geometry only: it does not fetch, cache, schedule, or authenticate
anything itself.
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass


@dataclass(frozen=True)
class Plan:
    fetches: tuple = ()
    kind: str = "legacy"  # legacy | merged | refused
    useful_bytes: int = 0
    gap_bytes: int = 0

    @property
    def requests(self) -> int:
        return len(self.fetches)

    @property
    def fetched_bytes(self) -> int:
        return sum(end - start for start, end in self.fetches
                   if isinstance(start, int) and isinstance(end, int))


def _is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


class RangeMergePlanner:
    def __init__(self, enabled=False, authenticated_control=False,
                 max_gap_bytes=256 * 1024, max_waste_ratio=0.5,
                 max_span_bytes=8 * 1024 * 1024):
        self.enabled = bool(enabled)
        self.max_gap_bytes = max_gap_bytes
        self.max_waste_ratio = max_waste_ratio
        self.max_span_bytes = max_span_bytes
        self.plans = 0
        self.refused = 0
        self.requests_saved = 0
        self.gap_bytes_total = 0
        if not self.enabled:
            return  # legacy: config ignored entirely, even malformed
        if authenticated_control is not True:
            raise ValueError("enabling requires authenticated_control=True")
        if not _is_int(max_gap_bytes) or max_gap_bytes < 0:
            raise ValueError("max_gap_bytes must be a non-negative int")
        if (isinstance(max_waste_ratio, bool)
                or not isinstance(max_waste_ratio, (int, float))
                or not math.isfinite(max_waste_ratio)
                or not 0 <= max_waste_ratio < 1):
            raise ValueError("max_waste_ratio must be finite in [0, 1)")
        if not _is_int(max_span_bytes) or max_span_bytes <= 0:
            raise ValueError("max_span_bytes must be a positive int")

    def plan(self, ranges, authenticated=False, bandwidth_bps=None,
             request_overhead_s=None):
        if not self.enabled:
            try:
                fetches = tuple(ranges)
            except TypeError:
                fetches = ()
            return Plan(fetches=fetches, kind="legacy")
        if authenticated is not True:
            self.refused += 1
            return Plan(fetches=(), kind="refused")
        for name, val in (("bandwidth_bps", bandwidth_bps),
                          ("request_overhead_s", request_overhead_s)):
            if (isinstance(val, bool) or not isinstance(val, (int, float))
                    or not math.isfinite(val)):
                raise ValueError(f"{name} must be a finite number")
        if bandwidth_bps <= 0:
            raise ValueError("bandwidth_bps must be > 0")
        if request_overhead_s < 0:
            raise ValueError("request_overhead_s must be >= 0")
        try:
            items = list(ranges)
        except TypeError:
            raise ValueError("ranges must be an iterable of (start, end)")
        clean = []
        for item in items:
            try:
                start, end = item
            except (TypeError, ValueError):
                raise ValueError("each range must be a (start, end) pair")
            if not _is_int(start) or not _is_int(end) or not 0 <= start < end:
                raise ValueError("ranges need int 0 <= start < end")
            clean.append((start, end))
        clean.sort()
        threshold = min(self.max_gap_bytes,
                        bandwidth_bps * request_overhead_s)
        fetches = []
        useful = gap_total = 0
        cur_start = cur_end = cur_useful = cur_waste = None
        for start, end in clean:
            if cur_start is None:
                cur_start, cur_end = start, end
                cur_useful, cur_waste = end - start, 0
                continue
            if start <= cur_end:  # overlap/adjacent: zero-waste merge
                if end > cur_end:
                    cur_useful += end - max(start, cur_end)
                    cur_end = end
                continue
            gap = start - cur_end
            new_waste = cur_waste + gap
            new_useful = cur_useful + (end - start)
            if (gap <= threshold
                    and end - cur_start <= self.max_span_bytes
                    and new_waste / (new_useful + new_waste)
                    <= self.max_waste_ratio):
                cur_waste = new_waste
                cur_useful = new_useful
                cur_end = end
            else:
                fetches.append((cur_start, cur_end))
                useful += cur_useful
                gap_total += cur_waste
                cur_start, cur_end = start, end
                cur_useful, cur_waste = end - start, 0
        if cur_start is not None:
            fetches.append((cur_start, cur_end))
            useful += cur_useful
            gap_total += cur_waste
        self.plans += 1
        self.requests_saved += len(clean) - len(fetches)
        self.gap_bytes_total += gap_total
        return Plan(fetches=tuple(fetches), kind="merged",
                    useful_bytes=useful, gap_bytes=gap_total)


def _gen_ranges(rng, n, chunk, gap_mean):
    ranges, pos = [], 0
    for _ in range(n):
        ranges.append((pos, pos + chunk))
        pos += chunk + int(rng.expovariate(1.0 / gap_mean))
    return ranges


def _time_s(requests, fetched_bytes, bw, overhead, concurrency=8):
    # Declared model: up to `concurrency` requests in flight, each wave
    # pays overhead once; bytes transfer serially at bw. Higher
    # parallelism shrinks the merge benefit toward the gap waste.
    waves = -(-requests // concurrency) if requests else 0
    return waves * overhead + fetched_bytes / bw


def run_paired_model(seed=20261218):
    """Seeded paired model, labelled emulation -- not WAN evidence."""
    chunk = 64 * 1024
    scenarios = {
        # name: (n, gap_mean, true_bw, true_overhead, est_bw, est_overhead)
        "clustered_high_rtt": (200, 32 * 1024, 25e6, 0.080, 25e6, 0.080),
        "sparse_large_gaps": (200, 4 * 1024 * 1024, 25e6, 0.080, 25e6, 0.080),
        "low_rtt_slow_link": (200, 32 * 1024, 1e6, 0.002, 1e6, 0.002),
        "stale_estimate": (200, 32 * 1024, 1e6, 0.005, 25e6, 0.080),
        "quiet_few_ranges": (5, 4 * 1024 * 1024, 25e6, 0.080, 25e6, 0.080),
    }
    out = {}
    for name, (n, gap_mean, bw, oh, est_bw, est_oh) in scenarios.items():
        rng = random.Random(f"{seed}:{name}")
        ranges = _gen_ranges(rng, n, chunk, gap_mean)
        useful = sum(e - s for s, e in ranges)
        planner = RangeMergePlanner(enabled=True, authenticated_control=True)
        plan = planner.plan(ranges, authenticated=True,
                            bandwidth_bps=est_bw, request_overhead_s=est_oh)
        legacy_t = _time_s(len(ranges), useful, bw, oh)
        merged_t = _time_s(plan.requests, plan.fetched_bytes, bw, oh)
        out[name] = {
            "ranges": len(ranges), "fetches": plan.requests,
            "useful_bytes": useful, "gap_bytes": plan.gap_bytes,
            "legacy_s": round(legacy_t, 4), "merged_s": round(merged_t, 4),
            "ratio": round(merged_t / legacy_t, 4) if legacy_t else 1.0,
        }
    return out


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
