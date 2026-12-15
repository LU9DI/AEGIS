"""Answer-authenticity bench. Pre-registered in
AEGIS-PIR-ANSWER-AUTHENTICITY-2026-12-15.md (2ce0bbe):
fixture N=10,000x1KiB C=100 H=2,000 B=Q=20,000 single-sided
+ cache2048, Zipf alpha1.2, honest auth / 1% tamper auth /
honest flag-off control, 2 seeds."""
from __future__ import annotations
import bisect, random, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    AnswerAuthenticityError, BackupSwapHintClient,
    EpochExhausted, HintMiss, bucket_answer)
from anonlab.pir_hint_mpprs_cache import CachedHintClient  # noqa: E402
from bench_hint_leakage_zk import LinkAdversary  # noqa: E402

N, C, REC, H, S, Q, ALPHA = 10_000, 100, 1024, 2_000, 4, 20_000, 1.2
M = N // C
SEEDS = (111013, 222017)
CDF, _acc = [], 0.0
for r in range(N):
    _acc += (r + 1) ** -ALPHA; CDF.append(_acc)

def run(seed, records, targets, *, auth, tamper):
    c = BackupSwapHintClient(records, chunks=C, hints=H, backups=Q,
        servers=S, rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True, single_sided=True,
        authenticate_answers=auth)
    w = CachedHintClient(c, capacity=2048,
        rng=random.Random(seed + 31337),
        allow_insecure_rng_for_testing=True)
    state = w.state_bytes()
    trng = random.Random(seed + 999)
    adv_all, adv_one = LinkAdversary(C, 0), LinkAdversary(C // S, 0)
    answered = misses = done = exact_all = exact_one = 0
    injected = detected = wrong = 0
    t0 = time.perf_counter()
    for x in targets:
        try:
            p = w.begin_request(x)
        except HintMiss:
            misses += 1; done += 1; continue
        except EpochExhausted:
            break
        answers = [[bytearray(bucket_answer(
            records, chunk_size=M, bucket=b)) for b in pair]
            for pair in c.server_buckets(p)]
        hit_tamper = tamper and trng.random() < 0.01
        if hit_tamper:
            s = trng.randrange(S)
            answers[s][1 if p.bucket_flip[s] else 0][
                trng.randrange(REC)] ^= 1 << trng.randrange(8)
            injected += 1
        answers = [tuple(bytes(b) for b in pair) for pair in answers]
        try:
            got = w.finish_request(p, answers)
        except AnswerAuthenticityError:
            detected += 1; done += 1; continue
        if got != records[x]:
            wrong += 1
        exact_all += adv_all.observe(p.vector) == x
        exact_one += adv_one.observe(p.vector[:C // S]) == x
        answered += 1; done += 1
    cache_poisoned = sum(1 for k, v in w.cache.items()
                         if v != records[k])
    return dict(seed=seed, auth=auth, tamper=tamper,
        completion=round(done / Q, 5), answered=answered,
        misses=misses, injected=injected, detected=detected,
        wrong_returned=wrong, cache_poisoned=cache_poisoned,
        hit_rate=round(w.hits / Q, 4),
        recovery_all=round(exact_all / max(answered, 1), 5),
        recovery_one=round(exact_one / max(answered, 1), 5),
        down=8, total_down=8.5,
        state_mib=round(state / 2**20, 3),
        online_ms_q=round((time.perf_counter() - t0) / Q * 1000, 4),
        backups_left=len(c.backups))

if __name__ == "__main__":
    for seed in SEEDS:
        rng = random.Random(seed)
        records = [rng.randbytes(REC) for _ in range(N)]
        trng = random.Random(seed + 777)
        targets = [bisect.bisect_left(CDF, trng.random() * _acc)
                   for _ in range(Q)]
        for auth, tamper in ((True, False), (True, True),
                             (False, False)):
            print(run(seed, records, targets,
                      auth=auth, tamper=tamper), flush=True)
