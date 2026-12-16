"""Phase-prior flattening pricing: pre-warm vs padding.
Pre-registered in experiments/AEGIS-PIR-PHASE-PRIOR-FLATTEN-2026-12-15.md
(02a7967). Measurement only; 95% FAILED, nothing adopted."""
from __future__ import annotations
import bisect, json, math, os, random, sys
from pathlib import Path
import numpy as np
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    BackupSwapHintClient, EpochExhausted as BSEpochExhausted,
    HintMiss, bucket_answer)
from anonlab.pir_hint_mpprs_cache import CachedHintClient  # noqa: E402
from anonlab.pir_hint_mpprs import EpochExhausted  # noqa: E402

N, C, REC, H, Q, CAP = 10_000, 100, 32, 2_000, 20_000, 2_048
M = N // C
SEEDS = (161803, 141421)


def zipf_targets(rng, q, alpha=1.2):
    cdf, acc = [], 0.0
    for r in range(N):
        acc += (r + 1) ** -alpha
        cdf.append(acc)
    return [bisect.bisect_left(cdf, rng.random() * acc)
            for _ in range(q)]


def phase_auc(is_real):
    """AUC of score=-slot index for user-real vs other slots."""
    idx = np.arange(len(is_real), dtype=float)
    pos, neg = -idx[is_real], -idx[~is_real]
    if not len(pos) or not len(neg):
        return None
    # Mann-Whitney via ranks (scores distinct: no ties)
    order = np.argsort(np.concatenate([pos, neg]))
    ranks = np.empty(len(order), float)
    ranks[order] = np.arange(1, len(order) + 1)
    a = (ranks[:len(pos)].sum()
         - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))
    return round(float(a), 4)


def windows(labels):
    """labels: bool array user-real per slot in phase."""
    n = len(labels)
    def frac(a, b):
        seg = labels[a:min(b, n)]
        return round(float(seg.mean()), 4) if len(seg) else None
    d = Q // 10
    out = {"first100": frac(0, 100), "first500": frac(0, 500),
           "first2000": frac(0, 2000), "decile0": frac(0, d),
           "decile9": frac(9 * d, 10 * d)}
    if out["first100"] is not None and out["decile9"]:
        out["ratio_first100_decile9"] = round(
            out["first100"] / out["decile9"], 3)
    return out


def run(seed, records, mode, param):
    extra_b = param if mode == "prewarm" else (
        12_000 if mode == "padding" else 0)
    client = BackupSwapHintClient(
        records, chunks=C, hints=H, backups=Q + extra_b, servers=4,
        rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True, single_sided=True,
        authenticate_answers=True, fast_client_layout=True)
    w = CachedHintClient(client, capacity=CAP,
                         rng=random.Random(seed + 31337),
                         allow_insecure_rng_for_testing=True)
    obs = []          # True iff observable slot is user-real
    user = []         # True iff user slot is real (cache miss)
    misses = pads = prewarm_slots = prewarm_hits = 0
    cache_after_prewarm = None
    exhausted_at = None

    def finish(p, expect):
        answers = [tuple(bucket_answer(
            records, chunk_size=M, bucket=b) for b in pair)
            for pair in client.server_buckets(p)]
        got = w.finish_request(p, answers)
        assert got == records[expect], "inexact answer"

    def slot(x, is_user):
        nonlocal misses
        try:
            p = w.begin_request(x)
        except HintMiss:
            misses += 1
            return False
        kind = w.last_kind
        finish(p, x)
        obs.append(bool(is_user and kind == "real"))
        if is_user:
            user.append(kind == "real")
        return True

    def pad_slot(rng):
        nonlocal misses, pads
        for _ in range(10_000):
            idx = rng.randrange(N)
            if client.pos[idx]:
                break
        try:
            p = client.begin_query(idx)
        except HintMiss:
            misses += 1
            return
        answers = [tuple(bucket_answer(
            records, chunk_size=M, bucket=b) for b in pair)
            for pair in client.server_buckets(p)]
        assert client.finish_query(p, answers) == records[idx]
        pads += 1
        obs.append(False)

    targets = zipf_targets(random.Random(seed + 777), Q)
    try:
        if mode == "prewarm":
            synth = zipf_targets(random.Random(seed + 555), param)
            for x in synth:
                before = w.hits
                if slot(x, is_user=False):
                    prewarm_slots += 1
                    prewarm_hits += w.hits - before
            cache_after_prewarm = len(w.cache)
        pad_rng = random.Random(seed + 999)
        for i, x in enumerate(targets):
            if mode == "padding":
                r_i = 0.09 + 0.44 * math.exp(-i / 700)
                exp_pads = max(0.0, r_i / param - 1)
                k = int(exp_pads) + (pad_rng.random()
                                     < exp_pads % 1)
                for _ in range(k):
                    pad_slot(pad_rng)
            slot(x, is_user=True)
    except (EpochExhausted, BSEpochExhausted):
        exhausted_at = len(user)

    obs_a, user_a = np.array(obs, bool), np.array(user, bool)
    extra = len(obs) - len(user)
    return {
        "mode": mode, "param": param,
        "user_slots": len(user), "user_real": int(user_a.sum()),
        "observable_slots": len(obs), "extra_queries": extra,
        "extra_pct_of_Q": round(100 * extra / Q, 2),
        "backups_declared_extra": extra_b,
        "pads": pads, "prewarm_slots": prewarm_slots,
        "prewarm_hit_rate": (round(prewarm_hits / prewarm_slots, 4)
                             if prewarm_slots else None),
        "cache_after_prewarm": cache_after_prewarm,
        "misses_no_query": misses, "exhausted_at_user_slot":
            exhausted_at,
        "phase_auc_observable": phase_auc(obs_a),
        "phase_auc_user": phase_auc(user_a),
        "windows_user": windows(user_a),
        "windows_observable": windows(obs_a),
    }


def main():
    only = os.environ.get("BENCH_ONLY", "")
    configs = [("baseline", 0), ("prewarm", 500),
               ("prewarm", 2000), ("prewarm", 5000),
               ("padding", 0.20), ("padding", 0.15)]
    for seed in SEEDS:
        rng = random.Random(seed)
        records = [rng.randbytes(REC) for _ in range(N)]
        for mode, param in configs:
            tag = f"{seed}:{mode}{param}"
            if only and only not in tag:
                continue
            out = run(seed, records, mode, param)
            print(f"seed={seed} config={mode}{param} "
                  f"loadavg={tuple(round(v,2) for v in os.getloadavg())}",
                  flush=True)
            print(json.dumps(out), flush=True)


if __name__ == "__main__":
    main()
