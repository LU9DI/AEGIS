# PIR tail diagnosis + materialized bucket parities (Claude consult, pre-registered 2026-12-15)

Incorporates Claude's reply. Standing state unchanged: hints
IT backup-swap single-sided, download 8 records/q, measured
attack leakage ~0, cache skew, packed backup storage RSS
-46% (d7c4ca8/5fe59d7, local, push credential-blocked).
95% surface-speed goal FAILED, metric not swapped; baseline
4 servers XOR + ZK parity (separate Byzantine consensus);
mPPRS threshold-1 not adopted. Nothing here changes model,
default, or adoption status; no 95%/ZK/joint-IT claim.

## Evaluation of Claude's mechanisms

1. Mirror-hedged min-of-k: INAPPLICABLE to PIR as-is. The
   record is XOR of all 4 servers' real-bucket answers; no
   single response suffices and there is no redundancy to
   race. Adopting it would need a threshold/redundant-share
   redesign (model change, Lucas decision). Measured only as
   hedged-direct control: the fair direct baseline can hedge
   (any replica answers), PIR cannot — that asymmetry is
   part of the honest tail gap, not a PIR optimization.
2. Materialized bucket parities, O(1) server lookup/epoch:
   infeasible over the real query space by counting. A
   server bucket = subset of its 25 chunks x coord in
   [0,100) per chunk: sum_k C(25,k) 100^k ~ 101^25 entries
   x 1 KiB. Restricting to epoch-fixed coords/partition to
   make it materializable repeats coords/partitions across
   queries (linkage; privacy change, unmeasured). So this
   slice measures it only as an ORACLE CEILING: answers for
   the exact bench query sequence precomputed server-side
   (dry-run clone, same seed/targets), storage/build priced
   per distinct bucket. If even the oracle ceiling does not
   move end-to-end tail, server compute is not the
   bottleneck and the mechanism is dead without redesign.
3. Striping 2 buckets/server, <=100 Mbps, uniform random
   assignment: already 2 buckets/server; reassigning chunks
   to servers per query changes each server's view (privacy
   re-analysis required) and download stays 8 KiB/q
   (0.64 ms serialization at 100 Mbps vs direct 0.08 ms).
   Deferred, not measured here.
4. Client memory layout/prefetch/hot ring: deferred until
   component regression shows client begin/finish share.
Attacks required before any adoption of 2/3/4 (not run here,
no protocol change): hint-lineage overlap, exclusion-set
intersection, epoch-boundary dummy rate, pool-depletion
drift; classifier AUC CI must contain 0.5.
ZK PQ: Merkle opening is hash-only authenticity if verifier
is client-only (NOT ZK; cf. existing opt-in hash list,
32 B/record state vs root+~log2(N) hashes download/q —
pricing is a later slice); batch STARK/Binius deferred,
window/rollback semantics explicit before any claim.
Relative criterion arithmetic: ratio >=0.95 iff
T_direct >= 19 * Delta, Delta = T_pir - T_direct, same
quantile. Any regime claim must be RTT-qualified; loopback
failure does not get relabelled.

## Pre-registration (before measuring)

Fixture: N=10,000x1KiB, C=100, H=2,000, S=4, single-sided
backup-swap + answer authenticity, seeds 20261215/777
(records/targets/client rng as prior benches). Transport,
identical for all variants: 4 server processes (fork,
loopback TCP, TCP_NODELAY, persistent conns, length-prefixed
framing, server service_ns in response header). Variants
interleaved per query index, rotating order, same targets:
(a) PIR-compute: bucket XOR computed server-side (~12-13
records/bucket, 2 buckets/server, down 8 KiB/q);
(b) PIR-lookup oracle ceiling: same bytes/protocol, server
dict lookup of precomputed bucket answer (100% hits
required; entries/build time/storage priced);
(c) direct: 1 conn, 4 B index -> 1 KiB (index-revealing);
(d) hedged-direct control: direct to all 4 replicas,
min-of-4 completion (drain after timing, disclosed).
Warmup 100, n=1,500/run, 2 runs, none discarded, loadavg
recorded. Exact record required every PIR/direct answer.

Measurements: per query client begin/encode, per-server
send->complete RTT and server service time, max-of-4,
client finish, total. Tail diagnosis: pooled per-server
CDF vs observed max-of-4 CDF vs iid prediction
F_max = F_pooled^4 (predicted max quantile p =
F_pooled^-1(p^(1/4))); pooled percentile at observed max
p50/p95 (iid predicts 84.1/98.7); mean pairwise per-server
RTT correlation (common-mode check); OLS total ~ begin +
max + finish (coefficients, R^2, variance shares) and
max ~ mean-of-4 + spread.
Bars: materialized ceiling is "useful" iff lookup improves
end-to-end p95 >=10% AND server service p95 >=50%, both
runs; else conclude server compute is not the tail
bottleneck / not worth storage. Prediction: service is
tens of us, e2e p95 gain <10% (FAIL usefulness).
95%: direct/PIR p50 and p95 ratios + Delta and 19*Delta
reported; expected FAIL on loopback; no claim either way
beyond measured regime.

## Result (2026-12-15, loadavg ~1.5/1.8/1.6, 4 CPUs, exact every answer)

`python3 experiments/bench_hint_tail_materialized.py`, n=1,500/run
+100 warmup, seeds 20261215/777, total = begin+max-of-4+finish
(selector overhead between phases excluded, disclosed):

| variant | p50 ms | p95 ms |
|---|---|---|
| PIR compute | 0.303 / 0.301 | 0.434 / 0.481 |
| PIR lookup (oracle ceiling) | 0.293 / 0.287 | 0.426 / 0.459 |
| direct (1 conn) | 0.054 / 0.054 | 0.089 / 0.101 |
| hedged-direct min-of-4 control | 0.046 / 0.046 | 0.068 / 0.080 |

- Materialized ceiling: FAIL usefulness bar both runs. E2E p95
  gain 1.9%/4.4% (<10%), service p95 gain 7.6%/9.6% (<50%),
  though service p50 drops 23-25us -> 10-13us. Oracle price:
  1,600 entries/server, 12.5 MiB for 1,600 queries, ~1.0 s
  dry-run build; real space ~101^25 entries. Server compute
  is not the tail bottleneck; mechanism dead as-is.
- Tail diagnosis: per-server RTT p50 80-90us / p95 147-149us
  vs service p50 23-25us (transport+scheduling dominates
  per-server time). Observed max-of-4 p50 0.102/0.102 ms,
  p95 0.192/0.207 ms, below iid F^4 prediction
  (0.110/0.123, 0.217/0.245): mean pairwise per-server RTT
  correlation 0.38/0.39 (common-mode, 5 processes/4 CPUs
  loopback). Pooled percentile at observed max p95 = 98.0/
  98.2 (iid predicts 98.7; Claude's max-of-4 diagnosis
  directionally confirmed, correlation softens it here).
- Components (compute): mean begin 0.081 + max-RTT 0.134-0.138
  + finish 0.122-0.127 ms — client begin/finish is ~60% of
  mean total, but max-of-4 carries 89-99% of variance
  (OLS identity by construction, R2=1; variance shares are
  the content). Next slice candidate is Claude #4 client
  layout/profile of begin+finish (promotion scan, pos sets,
  hash verify), pre-registered separately; not adopted.
- Hedged-direct control: p95 gain 23%/21% vs direct — tail
  reduction available to the fair baseline that PIR cannot
  use without a redundancy redesign (model decision).
- 95%: ratio direct/PIR p50 0.178/0.181, p95 0.204/0.211,
  loopback FAIL. Delta p50 0.247-0.249 ms => T_direct >=
  4.69-4.73 ms needed for 0.95 at p50; Delta p95
  0.346-0.379 ms => >=6.56-7.21 ms at p95. Regime-qualified
  arithmetic only; no 95% claim, metric unchanged.
- Limits: loopback, shared 4 CPUs, Python servers/client,
  fixed-delay WAN not measured here; lookup oracle knows
  future queries (ceiling only). No model/default change;
  attacks/ZK-PQ items above remain open pre-adoption gates.
  Tests: backup-swap+packed+authenticity 16 OK (no lib change).
