"""Claude multi-query attacks: lineage / exclusion /
epoch-boundary / pool-depletion. Pre-registered in
experiments/AEGIS-PIR-CLAUDE-MULTIQUERY-ATTACKS-2026-12-15.md
(83951a8, correction 4c533f8). Adversary features are
swap-invariant (unlabeled partition + vector + slot order);
labels/targets/origin/backup are scoring ground truth only.
Measurement only; 95% FAILED."""
from __future__ import annotations
import bisect, json, os, random, sys
from collections import defaultdict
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
SEEDS = (314159, 271828)
HOT = (1 << 10) - 1
COLD = sum(1 << ch for ch in range(90, 100))


def auc_ci(pos, neg):
    pos, neg = np.asarray(pos, float), np.asarray(neg, float)
    n1, n0 = len(pos), len(neg)
    if not n1 or not n0:
        return None
    x = np.concatenate([pos, neg])
    order = np.argsort(x, kind="mergesort")
    ranks = np.empty(len(x), float)
    sx = x[order]
    i = 0
    while i < len(x):  # average ranks for ties
        j = i
        while j + 1 < len(x) and sx[j + 1] == sx[i]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2 + 1
        i = j + 1
    a = (ranks[:n1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0)
    q1, q2 = a / (2 - a), 2 * a * a / (1 + a)
    var = (a * (1 - a) + (n1 - 1) * (q1 - a * a)
           + (n0 - 1) * (q2 - a * a)) / (n1 * n0)
    se = var ** 0.5
    return {"auc": round(float(a), 4), "n1": n1, "n0": n0,
            "ci95": [round(max(0.0, a - 1.96 * se), 4),
                     round(min(1.0, a + 1.96 * se), 4)]}


def targets_for(seed, alpha, q):
    rng = random.Random(seed + 777)
    if alpha is None:
        return [rng.randrange(N) for _ in range(q)]
    cdf, acc = [], 0.0
    for r in range(N):
        acc += (r + 1) ** -alpha
        cdf.append(acc)
    return [bisect.bisect_left(cdf, rng.random() * acc)
            for _ in range(q)]


def pool_snapshot(client):
    masks = [b[0] for b in client.backups]
    if not masks:
        return None
    hot = np.mean([(m & HOT).bit_count() for m in masks]) / 10
    cold = np.mean([(m & COLD).bit_count() for m in masks]) / 10
    ch0 = np.mean([m & 1 for m in masks])
    return {"remaining": len(masks), "hot_incl": round(float(hot), 4),
            "cold_incl": round(float(cold), 4),
            "chunk0_incl": round(float(ch0), 4),
            "eligible_chunk0_frac": round(float(1 - ch0), 4)}


def run_epoch(seed, records, targets, q):
    client = BackupSwapHintClient(
        records, chunks=C, hints=H, backups=q, servers=4,
        rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True, single_sided=True,
        authenticate_answers=True, fast_client_layout=True)
    w = CachedHintClient(client, capacity=CAP,
                         rng=random.Random(seed + 31337),
                         allow_insecure_rng_for_testing=True)
    log, provenance, snapshots = [], {}, {0: pool_snapshot(client)}
    misses = 0
    exhausted_at = None
    for i, x in enumerate(targets):
        if i and i % (q // 10) == 0:
            snapshots[i // (q // 10)] = pool_snapshot(client)
        try:
            p = w.begin_request(x)
        except HintMiss:
            misses += 1
            continue
        except (EpochExhausted, BSEpochExhausted):
            exhausted_at = i
            break
        kind = w.last_kind
        pir_target = p.target
        origin = provenance.get(p.hint_id, (-1, "initial"))
        cx = pir_target // M
        a_mask = next(b[0] for b in reversed(client.backups)
                      if not (b[0] >> cx) & 1)
        rmask = 0
        for ch in p.real:
            rmask |= 1 << ch
        answers = [tuple(bucket_answer(
            records, chunk_size=M, bucket=b) for b in pair)
            for pair in client.server_buckets(p)]
        got = w.finish_request(p, answers)
        assert got == records[x], "inexact answer"
        log.append({"slot": i, "kind": kind, "pir": pir_target,
                    "cx": cx, "rmask": rmask, "vec": p.vector,
                    "origin": origin[0], "origin_kind": origin[1],
                    "a_mask": a_mask})
        provenance[p.hint_id] = (len(log) - 1, kind)
    return log, misses, exhausted_at, snapshots


def pair_features(log, pairs):
    if not pairs:
        return {k: np.array([]) for k in
                ("max_inter", "total_matches", "aligned_matches",
                 "max_cell_matches")}
    V = np.array([e["vec"] for e in log], dtype=np.uint8)
    R = np.array([[bool((e["rmask"] >> ch) & 1)
                   for ch in range(C)] for e in log])
    T = np.array([t for t, _ in pairs])
    U = np.array([u for _, u in pairs])
    a = np.array([(log[t]["rmask"] & log[u]["rmask"]).bit_count()
                  for t, u in pairs], float)
    eq = V[T] == V[U]
    m = {}
    for name, bt, bu in (("rr", R[T], R[U]), ("rj", R[T], ~R[U]),
                         ("jr", ~R[T], R[U]), ("jj", ~R[T], ~R[U])):
        m[name] = (eq & bt & bu).sum(axis=1).astype(float)
    return {"max_inter": np.maximum(a, 50 - a),
            "total_matches": eq.sum(axis=1).astype(float),
            "aligned_matches": np.maximum(m["rr"] + m["jj"],
                                          m["rj"] + m["jr"]),
            "max_cell_matches": np.maximum(
                np.maximum(m["rr"], m["rj"]),
                np.maximum(m["jr"], m["jj"]))}


def lag_matched_negatives(log, positives, seed, reject):
    """Same u, lag drawn from positive-lag distribution."""
    rng = random.Random(seed + 4242)
    lags = [u - t for t, u in positives]
    negs = []
    for t, u in positives:
        for _ in range(20):
            tp = u - rng.choice(lags)
            if tp >= 0 and tp != t and not reject(tp, u):
                negs.append((tp, u))
                break
    return negs


def pair_attack(log, positives, seed, reject):
    negatives = lag_matched_negatives(log, positives, seed, reject)
    pf, nf = pair_features(log, positives), \
        pair_features(log, negatives)
    return {"n_pos": len(positives), "n_neg": len(negatives),
            **{k: auc_ci(pf[k], nf[k]) for k in pf}}


def analyze(seed, log, misses, exhausted_at, snapshots, q):
    rng = random.Random(seed + 999)
    n = len(log)
    kinds = np.array([e["kind"] == "real" for e in log])
    decile = np.array([min(e["slot"] // (q // 10), 9) for e in log])
    # --- single-slot invariant features
    V = np.array([e["vec"] for e in log], dtype=np.int64)
    R = np.array([[bool((e["rmask"] >> ch) & 1)
                   for ch in range(C)] for e in log])
    low10_mask = V <= 9
    feats = {
        "low10": low10_mask.sum(axis=1).astype(float),
        "low5": (V <= 4).sum(axis=1).astype(float),
        "neg_coord_sum": -V.sum(axis=1).astype(float),
        "hot_asym": np.abs(2 * R[:, :10].sum(axis=1) - 10).astype(float),
        "side_low_asym": np.abs(
            (low10_mask & R).sum(axis=1)
            - (low10_mask & ~R).sum(axis=1)).astype(float),
        "bucket_imbalance": sum(
            np.abs(2 * R[:, s * 25:(s + 1) * 25].sum(axis=1) - 25)
            for s in range(4)).astype(float),
    }
    origin_kind = [e["origin_kind"] for e in log]
    labels = {
        "real_vs_dummy": kinds,
        "origin_real_vs_other": np.array(
            [k == "real" for k in origin_kind]),
        "promoted_vs_initial": np.array(
            [k != "initial" for k in origin_kind]),
        "decile9_vs_decile0": None,  # subset below
    }
    single = {}
    for lname, lab in labels.items():
        if lab is None:
            m = (decile == 0) | (decile == 9)
            lab = decile[m] == 9
            single[lname] = {f: auc_ci(feats[f][m][lab],
                                       feats[f][m][~lab])
                             for f in feats}
        else:
            single[lname] = {f: auc_ci(feats[f][lab], feats[f][~lab])
                             for f in feats}
    # --- epoch-boundary dummy rate (ground truth)
    slots = np.array([e["slot"] for e in log])
    boundary = {}
    for w_ in (100, 500, 2000):
        m = slots < w_
        boundary[f"real_frac_first{w_}"] = \
            round(float(kinds[m].mean()), 4) if m.sum() else None
    boundary["real_frac_by_decile"] = [
        round(float(kinds[decile == d].mean()), 4)
        if (decile == d).sum() else None for d in range(10)]
    # --- lineage pairs
    lineage_pos = [(e["origin"], u) for u, e in enumerate(log)
                   if e["origin"] >= 0]
    lineage = pair_attack(log, lineage_pos, seed,
                          reject=lambda tp, u: False)
    # --- exclusion: same-record pairs
    by_rec = defaultdict(list)
    for idx, e in enumerate(log):
        by_rec[e["pir"]].append(idx)
    same_rec = [(t, u) for idxs in by_rec.values()
                for i, t in enumerate(idxs) for u in idxs[i + 1:]
                if u - t <= 5000]
    if len(same_rec) > 20_000:
        same_rec = rng.sample(same_rec, 20_000)
    exclusion_rec = pair_attack(
        log, same_rec, seed,
        reject=lambda tp, u: log[tp]["pir"] == log[u]["pir"])
    # same-chunk, different record (sampled)
    by_chunk = defaultdict(list)
    for idx, e in enumerate(log):
        by_chunk[e["cx"]].append(idx)
    same_chunk, tries = [], 0
    while len(same_chunk) < 20_000 and tries < 200_000:
        tries += 1
        idxs = by_chunk[rng.randrange(C)]
        if len(idxs) < 2:
            continue
        t, u = sorted(rng.sample(idxs, 2))
        if u - t <= 5000 and log[t]["pir"] != log[u]["pir"]:
            same_chunk.append((t, u))
    exclusion_chunk = pair_attack(
        log, same_chunk, seed,
        reject=lambda tp, u: log[tp]["cx"] == log[u]["cx"])
    # --- exclusion k=4 groups
    groups = [idxs[:4] for idxs in by_rec.values() if len(idxs) >= 4]
    full = (1 << C) - 1

    def max_align(idxs):
        best, oracle = 0, full
        for bits in range(16):
            inter = full
            for j, idx in enumerate(idxs):
                side = log[idx]["rmask"] if (bits >> j) & 1 \
                    else full ^ log[idx]["rmask"]
                inter &= side
            best = max(best, inter.bit_count())
        for idx in idxs:
            oracle &= full ^ log[idx]["rmask"]
        return best, oracle.bit_count()

    g_stats = [max_align(g) for g in groups]
    ctrl = [[rng.randrange(n) for _ in range(4)]
            for _ in range(len(groups))]
    c_stats = [max_align(g)[0] for g in ctrl]
    lineage_in_group = np.mean([
        any(log[u]["origin"] in g[:j] for j, u in enumerate(g))
        for g in groups]) if groups else None
    k4 = {"n_groups": len(groups),
          "max_align_auc": auc_ci([s[0] for s in g_stats], c_stats),
          "group_max_align_mean": round(float(np.mean(
              [s[0] for s in g_stats])), 3) if groups else None,
          "control_max_align_mean": round(float(np.mean(c_stats)), 3)
          if groups else None,
          "labeled_oracle_j_inter_mean": round(float(np.mean(
              [s[1] for s in g_stats])), 3) if groups else None,
          "frac_groups_with_lineage_pair":
              round(float(lineage_in_group), 4)
              if groups else None}
    # --- pool-depletion drift (ground truth + adversary proxy)
    drift = {}
    for d in range(10):
        es = [e for e in log if min(e["slot"] // (q // 10), 9) == d]
        if not es:
            continue
        drift[d] = {
            "promoted_a_chunk0_incl": round(float(np.mean(
                [e["a_mask"] & 1 for e in es])), 4),
            "promoted_a_hot_incl": round(float(np.mean(
                [(e["a_mask"] & HOT).bit_count() for e in es])) / 10, 4),
            "promoted_a_cold_incl": round(float(np.mean(
                [(e["a_mask"] & COLD).bit_count() for e in es])) / 10, 4),
            "adv_hot_asym_mean": round(float(
                feats["hot_asym"][decile == d].mean()), 3),
            "adv_low10_mean": round(float(
                feats["low10"][decile == d].mean()), 3),
        }
    return {"slots_completed": n, "misses_no_query": misses,
            "exhausted_at": exhausted_at,
            "real": int(kinds.sum()), "dummy": int((~kinds).sum()),
            "boundary": boundary, "single_slot_auc": single,
            "lineage_pairs": lineage,
            "exclusion_same_record": exclusion_rec,
            "exclusion_same_chunk": exclusion_chunk,
            "exclusion_k4": k4, "pool_drift_by_decile": drift,
            "pool_snapshots": snapshots}


def main():
    q = int(os.environ.get("BENCH_Q", Q))
    only = os.environ.get("BENCH_ONLY", "")
    for seed in SEEDS:
        rng = random.Random(seed)
        records = [rng.randbytes(REC) for _ in range(N)]
        for name, alpha in (("zipf1.2+cache", 1.2),
                            ("uniform+cache", None)):
            if only and only not in f"{seed}:{name}":
                continue
            log, misses, exhausted, snaps = run_epoch(
                seed, records, targets_for(seed, alpha, q), q)
            out = analyze(seed, log, misses, exhausted, snaps, q)
            print(f"seed={seed} config={name} q={q} "
                  f"loadavg={tuple(round(v, 2) for v in os.getloadavg())}")
            print(json.dumps(out, indent=1, default=str))


if __name__ == "__main__":
    main()
