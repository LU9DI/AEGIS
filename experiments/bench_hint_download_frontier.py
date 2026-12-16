"""Download frontier bench. Pre-registered in
AEGIS-PIR-HINT-DOWNLOAD-FRONTIER-2026-12-15.md (319dbde):
labeled-k candidate/entropy vs down=8-k, bucket-size posterior
audit of unlabeled design, same fixture/seeds. Measurement
only; k>=1 is privacy degradation, nothing adopted."""
from __future__ import annotations

import math
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    BackupSwapHintClient, EpochExhausted, HintMiss, bucket_answer)
from bench_hint_leakage_zk import LinkAdversary  # noqa: E402

N, C, REC, H, S, Q = 10_000, 100, 1024, 2_000, 4, 20_000
M = N // C
PER = C // S
def log_c(n, k):
    return (math.lgamma(n + 1) - math.lgamma(k + 1)
            - math.lgamma(n - k + 1)) if 0 <= k <= n else -1e18


def size_posterior(pairs):
    """Posterior over target group given unlabeled size pairs.
    R = random 50-subset of 99 non-target chunks (24 in target
    group, 25 elsewhere); enumerate label combinations."""
    like = [0.0] * S
    for mask in range(1 << S):
        r = [pairs[g][(mask >> g) & 1] for g in range(S)]
        if sum(r) != C // 2:
            continue
        for g in range(S):
            if r[g] > PER - 1:
                continue
            lp = log_c(PER - 1, r[g]) + sum(
                log_c(PER, r[h]) for h in range(S) if h != g) \
                - log_c(C - 1, C // 2)
            like[g] += math.exp(lp)
    tot = sum(like)
    return [x / tot for x in like] if tot else [1 / S] * S


def run(seed: int) -> dict:
    rng = random.Random(seed)
    records = [rng.randbytes(REC) for _ in range(N)]
    client = BackupSwapHintClient(
        records, chunks=C, hints=H, backups=Q, servers=S,
        rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True, single_sided=True)
    adv_all, adv_one = LinkAdversary(C, 0), LinkAdversary(PER, 0)
    targets = [rng.randrange(N) for _ in range(Q)]
    answered = misses = exact_all = exact_one = guess4 = 0
    cand = [0.0] * (S + 1)
    post_true = post_max = argmax_ok = 0.0
    post0_true, n0_true, post0_false, n0_false = 0.0, 0, 0.0, 0
    for x in targets:
        try:
            p = client.begin_query(x)
        except HintMiss:
            misses += 1
            continue
        except EpochExhausted:
            break
        buckets = client.server_buckets(p)
        answers = [tuple(bucket_answer(records, chunk_size=M,
                                        bucket=b) for b in pair)
                   for pair in buckets]
        assert client.finish_query(p, answers) == records[x]
        answered += 1
        exact_all += adv_all.observe(p.vector) == x
        exact_one += adv_one.observe(p.vector[:PER]) == x
        junk = [ch for ch in range(C) if ch not in p.real]
        for k in range(S + 1):
            cand_chunks = sum(1 for ch in junk if ch < k * PER) \
                + (S - k) * PER
            cand[k] += cand_chunks * M
        guess4 += (min(junk) * M == x)  # first candidate record
        pairs = [tuple(sorted(len(b) for b in pair))
                 for pair in buckets]
        post = size_posterior(pairs)
        g = (x // M) // PER
        post_true += post[g]
        post_max += max(post)
        argmax_ok += max(range(S), key=lambda i: post[i]) == g
        # single-server-0 view: posterior from group-0 pair only
        r0 = pairs[0]
        # P(pair | cx in g0): R0 ~ Hypergeom(99,24,50) folded
        # P(pair | cx not g0): R0 ~ Hypergeom(99,25,50) folded
        def folded(pop_in):
            pr = 0.0
            for r in set(r0):
                if 0 <= r <= pop_in and C // 2 - r <= C - 1 - pop_in:
                    pr += math.exp(log_c(pop_in, r)
                                   + log_c(C - 1 - pop_in, C // 2 - r)
                                   - log_c(C - 1, C // 2))
            return pr
        l_in, l_out = folded(PER - 1), folded(PER)
        post_g0 = l_in / (l_in + 3 * l_out)  # prior 1/4 vs 3/4
        if g == 0:
            post0_true += post_g0
            n0_true += 1
        else:
            post0_false += post_g0
            n0_false += 1
    frontier = {f"k{k}_down{8-k}": dict(
        candidate_records=round(cand[k] / answered, 1),
        entropy_loss_bits=round(
            math.log2(N / (cand[k] / answered)), 4))
        for k in range(S + 1)}
    return dict(seed=seed, answered=answered, misses=misses,
                recovery_all=exact_all / answered,
                recovery_one=exact_one / answered,
                guess_k4_rate=round(guess4 / answered, 6),
                frontier=frontier,
                size_post_true=round(post_true / answered, 4),
                size_post_max=round(post_max / answered, 4),
                size_argmax_acc=round(argmax_ok / answered, 4),
                size_post_g0_when_true=round(
                    post0_true / max(n0_true, 1), 4),
                size_post_g0_when_false=round(
                    post0_false / max(n0_false, 1), 4))


if __name__ == "__main__":
    for seed in (20261215, 777):
        print(run(seed))
