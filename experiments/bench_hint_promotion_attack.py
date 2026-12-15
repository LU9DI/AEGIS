"""Promotion support-intersection / co-occurrence / timing attack.
Pre-registered experiments/AEGIS-PIR-GEMINI-CONSULT-ATTACK-2026-12-15.md
"""
import random, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_backup_swap import BackupSwapHintClient, bucket_answer, EpochExhausted as BSEpochExhausted, HintMiss
from anonlab.pir_hint_mpprs_cache import CachedHintClient
from anonlab.pir_hint_mpprs import EpochExhausted

N, C, H, B, Q = 10_000, 100, 2_000, 20_000, 20_000

def run(seed):
    rng = random.Random(seed)
    records = [rng.randbytes(32) for _ in range(N)]
    client = BackupSwapHintClient(records, chunks=C, hints=H, backups=B,
        servers=4, rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True, single_sided=True)
    w = CachedHintClient(client, capacity=2048, rng=random.Random(seed + 2),
        allow_insecure_rng_for_testing=True)
    weights = [1.0 / (i + 1) ** 1.2 for i in range(N)]
    targets = rng.choices(range(N), weights=weights, k=Q)
    log = []  # kind, pir_target, cx, Rmask, Jmask, vector, origin_slot
    provenance = {}  # hint_id -> origin slot
    reuse = []  # (origin_slot, lag, origin_kind)
    top1 = 0
    for t, target in enumerate(targets):
        try:
            p = w.begin_request(target)
        except (EpochExhausted, BSEpochExhausted, HintMiss):
            break
        kind = w.last_kind
        pir_target = target if kind == "real" else w._pending_obj.target
        if kind == "real" and target == 0:
            top1 += 1
        origin = provenance.get(p.hint_id)
        if origin is not None:
            reuse.append((origin, t - origin, log[origin][0]))
        rmask = 0
        for ch in p.real:
            rmask |= 1 << ch
        log.append((kind, pir_target, pir_target // client.chunk_size,
                    rmask, ((1 << C) - 1) ^ rmask, p.vector, origin))
        answers = [tuple(bucket_answer(records, chunk_size=client.chunk_size,
                                       bucket=b) for b in pair)
                   for pair in client.server_buckets(p)]
        w.finish_request(p, answers)
        provenance[p.hint_id] = t
    return log, reuse, top1

def attack_a(log, seed):
    rng = random.Random(seed + 99)
    W = 200
    sample = [t for t in range(W, len(log) - W) if t % 28 == 0]
    out = {}
    for name, sign in (("future", 1), ("past", -1)):
        exact = top10 = 0
        for t in sample:
            jt = log[t][4]
            cand = [c for c in range(C) if jt >> c & 1]
            scores = {c: 0 for c in cand}
            for k in range(1, W + 1):
                _, _, _, r, j, _, _ = log[t + sign * k]
                ri, ji = (r & jt).bit_count(), (j & jt).bit_count()
                for c in cand:
                    scores[c] += (ri - ji) if (r >> c & 1) else (ji - ri)
            ranked = sorted(cand, key=lambda c: (-scores[c], c))
            exact += ranked[0] == log[t][2]
            top10 += log[t][2] in ranked[:10]
        out[name] = (exact / len(sample), top10 / len(sample), len(sample))
    return out

def attack_b(log):
    W = 1000
    sample = [t for t in range(0, len(log) - W, 20)]
    detected = precise = reused = 0
    lags = []
    for t in sample:
        kind, x, cx = log[t][0], log[t][1], log[t][2]
        x_local = x % 100
        true_reuse = next((u for u in range(t + 1, t + W + 1)
                           if log[u][6] == t), None)
        first_match = next((u for u in range(t + 1, t + W + 1)
                            if log[u][5][cx] == x_local), None)
        reused += true_reuse is not None
        if true_reuse is not None:
            lags.append(true_reuse - t)
        if first_match is not None:
            detected += 1
            precise += first_match == true_reuse
    lags.sort()
    return dict(sample=len(sample), reused_within_W=reused / len(sample),
                first_match_rate=detected / len(sample),
                precision=precise / detected if detected else 0,
                median_lag=lags[len(lags) // 2] if lags else None)

def attack_c(log, reuse):
    by_kind = {"real": [], "dummy": []}
    for origin, lag, kind in reuse:
        by_kind[kind].append(lag)
    origins = {"real": 0, "dummy": 0}
    for kind, *_ in log:
        origins[kind] += 1
    res = {}
    for kind, lags in by_kind.items():
        lags.sort()
        res[kind] = dict(origins=origins[kind], reused=len(lags),
            never=1 - len(lags) / origins[kind],
            median=lags[len(lags) // 2] if lags else None,
            within1000=sum(l <= 1000 for l in lags) / origins[kind])
    # AUC P(real lag < dummy lag) over reused pairs, sampled exact via ranks
    import bisect
    d = sorted(by_kind["dummy"])
    auc = sum(bisect.bisect_left(d, l) + 0.5 * (bisect.bisect_right(d, l)
              - bisect.bisect_left(d, l)) for l in by_kind["real"]) \
        / (len(by_kind["real"]) * len(d))
    res["auc_real_lag_lt_dummy"] = round(auc, 4)
    return res

for seed in (20261215, 777):
    log, reuse, top1 = run(seed)
    kinds = {k: sum(1 for e in log if e[0] == k) for k in ("real", "dummy")}
    print(f"seed={seed} slots={len(log)} kinds={kinds} "
          f"top1_real_frac={top1 / max(kinds['real'],1):.4f}")
    print(" A support-intersection:", attack_a(log, seed))
    print(" B known-target coord-match:", attack_b(log))
    print(" C reuse timing:", attack_c(log, reuse))
