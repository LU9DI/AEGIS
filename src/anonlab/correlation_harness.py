"""Deterministic, pre-registered SYNTHETIC traffic-correlation harness (#165).

Synthetic and labelled as such: results measure this generator + baseline
only. They are NOT evidence of anonymity or resistance to a real observer,
and no arm may be declared "resistant" from this harness.

Routine design decisions (recorded for GPT review in #171):
- Client/session-level metrics (top-1/top-k, false pairing, calibration),
  not per-message accuracy (MOCHA lesson).
- Delay-aware statistical baseline: known exponential delay distribution,
  cover events flow-merged into candidate egress flows (MixMatch lesson),
  so extra cover events are not counted as mismatches.
- Group-disjoint splits: calibration clients and evaluation clients are
  disjoint groups; open-world egress distractors have no ingress match.
- Four cover arms from #165; threshold arm records activation transitions
  (abrupt activation can itself leak low occupancy).
Stdlib only, no I/O, no secrets; same seed+config => same digest.
"""
from __future__ import annotations

import hashlib
import json
import math
import random
from dataclasses import asdict, dataclass
from enum import Enum


class CoverArm(str, Enum):
    NONE = "none"
    FIXED = "fixed"
    ADAPTIVE_SMOOTHED = "adaptive_smoothed"
    THRESHOLD = "threshold"


@dataclass(frozen=True)
class HarnessConfig:
    seed: int = 11
    arm: CoverArm = CoverArm.NONE
    n_clients: int = 12          # evaluation clients (concurrency regime)
    n_calibration_clients: int = 8  # group-disjoint from evaluation
    n_open_world: int = 4        # egress flows with no ingress counterpart
    events_per_client: int = 12
    mean_delay: float = 1.0      # known to the baseline (delay-aware)
    cover_rate: float = 0.5      # cover events per real event (fixed arm)
    threshold_k: int = 8         # hypothesis only, not k-anonymity proof
    top_k: int = 3

    def validate(self) -> None:
        if min(self.n_clients, self.n_calibration_clients,
               self.events_per_client, self.top_k) < 1:
            raise ValueError("counts must be >= 1")
        if self.n_open_world < 0 or self.mean_delay <= 0 or self.cover_rate < 0:
            raise ValueError("invalid delay/cover/open-world parameter")
        if self.top_k > self.n_clients + self.n_open_world:
            raise ValueError("top_k exceeds candidate count")


# Pre-registered grid: fixed before looking at any results.
PREREGISTERED = {
    "label": "synthetic",
    "seeds": [11, 29, 47],
    "arms": [a.value for a in CoverArm],
    "concurrency_clients": [4, 12, 32],  # low / medium / high
    "hypothesis": "cover arms change client-level top-1 vs none; "
                  "threshold arm leaks via activation transitions",
    "stopping_rule": "full grid, no seed/arm dropped for unfavourable result",
    "claim_guard": "no resistance/anonymity claim from synthetic data",
}


def _ingress(rng: random.Random, n: int) -> list[float]:
    t, out = 0.0, []
    for _ in range(n):
        t += rng.expovariate(1.0)
        out.append(t)
    return out


def _cover_count(cfg: HarnessConfig, occupancy: int) -> tuple[int, bool]:
    """(cover events per flow, cover active) for the arm at this occupancy."""
    base = cfg.cover_rate * cfg.events_per_client
    if cfg.arm is CoverArm.NONE:
        return 0, False
    if cfg.arm is CoverArm.FIXED:
        return round(base), True
    if cfg.arm is CoverArm.ADAPTIVE_SMOOTHED:
        # Smooth ramp in occupancy: no abrupt on/off edge to observe.
        frac = occupancy / (occupancy + cfg.threshold_k)
        return round(base * (1.5 - frac)), True
    active = occupancy < cfg.threshold_k  # THRESHOLD: abrupt by design
    return (round(base), True) if active else (0, False)


def _generate(cfg: HarnessConfig, group: str, n_clients: int, rng):
    """Return (ingress per client, merged egress candidates, truth, cost)."""
    ingress = [_ingress(rng, cfg.events_per_client) for _ in range(n_clients)]
    egress, cover_total, transitions, prev_active = [], 0, 0, None
    horizon = max((max(e) for e in ingress), default=0.0) + 5 * cfg.mean_delay
    for i, events in enumerate(ingress):
        # Occupancy varies deterministically so threshold edges can occur.
        occupancy = max(1, n_clients - (i % max(2, n_clients // 2)))
        n_cover, active = _cover_count(cfg, occupancy)
        if prev_active is not None and active != prev_active:
            transitions += 1
        prev_active = active
        real = [t + rng.expovariate(1.0 / cfg.mean_delay) for t in events]
        # Flow merging: cover is indistinguishable inside the egress flow.
        cover = sorted(rng.uniform(0.0, horizon) for _ in range(n_cover))
        cover_total += n_cover
        egress.append(sorted(real + cover))
    truth = list(range(n_clients))
    for _ in range(cfg.n_open_world):  # open-world distractors, truth = -1
        egress.append(sorted(_ingress(rng, cfg.events_per_client)))
    order = list(range(len(egress)))
    rng.shuffle(order)  # candidate order must not leak identity
    shuffled = [egress[j] for j in order]
    inv = {old: new for new, old in enumerate(order)}
    truth = [inv[t] for t in truth]
    cost = {"cover_events": cover_total,
            "real_events": n_clients * cfg.events_per_client,
            "activation_transitions": transitions}
    return ingress, shuffled, truth, cost


def _score(ingress: list[float], egress: list[float], mean_delay: float) -> float:
    """Delay-aware log-likelihood: each ingress event matched to the first
    egress event at/after it under the known exponential delay pdf.
    Unmatched ingress events pay a fixed penalty; surplus egress (merged
    cover) events are ignored, not penalised."""
    import bisect
    total = 0.0
    for t in ingress:
        j = bisect.bisect_left(egress, t)
        if j == len(egress):
            total += -10.0
        else:
            d = egress[j] - t
            total += -math.log(mean_delay) - d / mean_delay
    return total  # total log-likelihood: softmax confidence stays calibrated


TEMPERATURE_GRID = (0.25, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 4.0)


def _fit_temperature(cfg, ingress, egress, truth) -> float:
    """Fit softmax temperature by NLL on the calibration group ONLY.

    Group-disjoint from evaluation, so evaluation ECE is out-of-sample
    w.r.t. this fit. Deterministic grid; ties keep the smaller T.
    """
    all_scores = [[_score(ev, cand, cfg.mean_delay) for cand in egress]
                  for ev in ingress]
    best_t, best_nll = 1.0, None
    for t in TEMPERATURE_GRID:
        nll = 0.0
        for scores, truth_idx in zip(all_scores, truth):
            m = max(scores)
            log_z = m / t + math.log(sum(math.exp((x - m) / t) for x in scores))
            nll += log_z - scores[truth_idx] / t
        if best_nll is None or nll < best_nll - 1e-12:
            best_t, best_nll = t, nll
    return best_t


def _evaluate(cfg, ingress, egress, truth, temperature: float = 1.0):
    per_client = []
    for i, events in enumerate(ingress):
        scores = [_score(events, cand, cfg.mean_delay) for cand in egress]
        ranking = sorted(range(len(egress)), key=lambda j: (-scores[j], j))
        rank = ranking.index(truth[i]) + 1
        m = max(scores)
        weights = [math.exp((s - m) / temperature) for s in scores]
        confidence = weights[ranking[0]] / sum(weights)
        per_client.append({
            "client": i, "rank": rank, "top1": rank == 1,
            "topk": rank <= cfg.top_k, "false_pairing": rank != 1,
            "confidence": round(confidence, 6),
        })
    return per_client


def _calibration(per_client: list[dict], bins: int = 5) -> dict:
    """Expected calibration error of top-1 confidence vs correctness."""
    ece, n = 0.0, len(per_client)
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        members = [c for c in per_client
                   if lo <= c["confidence"] < hi or (b == bins - 1 and c["confidence"] == 1.0)]
        if members:
            acc = sum(c["top1"] for c in members) / len(members)
            conf = sum(c["confidence"] for c in members) / len(members)
            ece += len(members) / n * abs(acc - conf)
    return {"ece": round(ece, 6), "bins": bins}


def run_experiment(cfg: HarnessConfig) -> dict:
    cfg.validate()
    # Group-disjoint: calibration group generated (and reserved) separately;
    # evaluation clients never appear in it. Baseline is analytic, so the
    # calibration group fits ONLY the softmax temperature (see below).
    rng_cal = random.Random(f"{cfg.seed}:{cfg.arm.value}:calibration")
    cal_in, cal_out, cal_truth, _ = _generate(
        cfg, "calibration", cfg.n_calibration_clients, rng_cal)
    rng_eval = random.Random(f"{cfg.seed}:{cfg.arm.value}:evaluation")
    ev_in, ev_out, ev_truth, cost = _generate(
        cfg, "evaluation", cfg.n_clients, rng_eval)
    temperature = _fit_temperature(cfg, cal_in, cal_out, cal_truth)
    per_client = _evaluate(cfg, ev_in, ev_out, ev_truth, temperature)
    uncalibrated = _evaluate(cfg, ev_in, ev_out, ev_truth, 1.0)
    n = len(per_client)
    report = {
        "label": "synthetic",
        "resistance_claim": False,
        "config": {**asdict(cfg), "arm": cfg.arm.value},
        "groups": {"calibration_clients": cfg.n_calibration_clients,
                   "evaluation_clients": cfg.n_clients,
                   "open_world_distractors": cfg.n_open_world,
                   "group_disjoint": True, "temperature_fitted_on": "calibration_only"},
        "metrics_per_client": per_client,
        "aggregate": {
            "top1_rate": round(sum(c["top1"] for c in per_client) / n, 6),
            "topk_rate": round(sum(c["topk"] for c in per_client) / n, 6),
            "false_pairing_rate": round(
                sum(c["false_pairing"] for c in per_client) / n, 6),
            "mean_rank": round(sum(c["rank"] for c in per_client) / n, 6),
            **_calibration(per_client),
            "ece_uncalibrated": _calibration(uncalibrated)["ece"],
            "calibration_temperature": temperature,
        },
        "cost": {**cost,
                 "bandwidth_overhead_ratio": round(
                     cost["cover_events"] / max(1, cost["real_events"]), 6),
                 "mean_added_latency": cfg.mean_delay},
        "interpretation": "synthetic generator+baseline measurement only; "
                          "not anonymity or observer-resistance evidence",
    }
    canonical = json.dumps(report, sort_keys=True, separators=(",", ":"))
    report["digest"] = hashlib.sha256(canonical.encode()).hexdigest()
    return report


def run_preregistered() -> list[dict]:
    return [run_experiment(HarnessConfig(seed=s, arm=CoverArm(a), n_clients=c))
            for s in PREREGISTERED["seeds"] for a in PREREGISTERED["arms"]
            for c in PREREGISTERED["concurrency_clients"]]


if __name__ == "__main__":
    for r in run_preregistered():
        c, m = r["config"], r["aggregate"]
        print(f"synthetic seed={c['seed']} arm={c['arm']} clients={c['n_clients']} "
              f"top1={m['top1_rate']} topk={m['topk_rate']} ece={m['ece']} "
              f"digest={r['digest'][:12]}")
