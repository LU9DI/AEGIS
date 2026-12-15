# AEGIS PIR parallel answer — pre-registration (2026-12-15, PR #156)

Context: HOF-20261215-04 GPT reply still pending on Holy-Of-Holies
issue #8 (last comment is the consultation itself, 7746330383);
proceeding on own evaluation (AEGIS-PIR-ALTERNATIVES-2026-12-15.md).
Kernel v3, framed-overhead and batch-surface slices already FAILED
their pre-registered bars. Highest-value remaining no-model-change
alternative: parallel answer threads per node. 95%-of-direct bar:
unchanged, still FAILED; this slice does not claim to reach it
(answer scan alone ~0.085 ms vs whole 95% budget ~0.023 ms).

## Criterion registered BEFORE measurement

- Change: `aegis_pir_answer_subset_v2_par` in pir_native.c — same
  table/queries/answers/model as v2; blocks partitioned across a
  persistent worker pool (caller participates), per-worker partial
  XOR reduced at the end. Opt-in only
  (`precompute_native_blocks(..., answer_threads=N)`, default 1 =
  current v2 path) and only wired if the criterion passes;
  otherwise library changes reverted, bench+doc kept (precedent:
  v3/overhead slices).
- Resource disclosure: uses N threads per node vs 1 for v2 and for
  the direct baseline; any speedup is per-node-latency at N× thread
  budget, not efficiency parity. Concurrent parallel answers on one
  process serialize on the pool (v2 is reentrant); fork re-inits
  the pool by pid check.
- Fixture unchanged: N=10,000 x 1 KiB, width 5, same table/masks,
  byte-identical answers vs plain path asserted for par2 and par4.
- Primary: in-process interleaved A/B v2 vs par4, alternating order,
  n=1,920 calls/kernel/run, two full runs, none discarded, load
  recorded (`experiments/bench_native_par_ab.py`).
  PASS iff par4 median >= 1.50x v2 in BOTH runs.
- Secondary (reported, no claim): par2 median both runs; framed
  two-node vs `direct_framed` only if primary passes.

## Result v1 (spin-wait pool) — FAILED, kept as evidence

`bench_native_par_ab.py`, 4 CPUs, loadavg ~1.11/1.40/1.38 start,
byte-identical asserted: run1 v2 0.0859 ms, par2 0.0521 (1.65x),
par4 1.9916 ms (0.043x); run2 v2 0.0889, par2 0.0712 (1.25x),
par4 0.0621 (1.43x). Criterion (par4 >=1.50x both runs): **FAILED**.
Mechanism: workers busy-spin (50k pauses) and caller spins on
completion, burning the contended 4-vCPU box; par4 run1 median
~2 ms is scheduler pathology, not scan cost.

## Variant v2 registered BEFORE measuring (same criterion, no bar change)

Replace spin-wait with pure condvar wait (workers sleep until seq
changes; caller sleeps until done count reaches threads-1, last
worker broadcasts). Same fixture/bench/criterion: PASS iff par4
median >= 1.50x v2 in BOTH runs. If v2 also fails, library changes
reverted like v3/overhead; no third variant in this slice.

## Result v2 (condvar pool) — FAILED; library reverted

Same bench, loadavg ~0.99/1.33/1.35, byte-identical asserted,
native exactness+concurrency tests passed before revert: run1 v2
0.0887 ms, par2 0.1212 (0.73x), par4 0.1283 (0.69x); run2 v2
0.0861, par2 0.1298 (0.66x), par4 0.1221 (0.71x). Criterion:
**FAILED** both variants. Condvar wake+completion adds ~40 us,
more than the ~64 us of scan par4 could save at this fixture;
spin-wait avoids wake cost but burns contended cores. Parallel
answer at N=10,000x1KiB on this box is not a win either way; no
speedup claimed, `answer_threads` not shipped, library/test
changes reverted (bench kept, needs the reverted symbol to rerun,
same precedent as kernel v3). Re-proposing needs a larger fixture
where scan >> wake cost, or dedicated cores, with a new
pre-registered criterion. 95% bar: still **FAILED**, unchanged.
Next blockers unchanged (Lucas): surface, IT preprocessing/hint,
computational single-server, node/memory budgets; GPT reply to
HOF-20261215-04 still pending at slice end.
