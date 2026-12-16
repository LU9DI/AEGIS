# PIR late-epoch eligible-scan tail — pre-registration

Date: 2026-12-15. Baseline preserved: 4 servers, XOR, ZK
parity goal open, single-sided download 8, 95% surface
FAILED, metric unchanged. No threshold-1/Piano/aggregator,
no model/default/wire change; measurement only, no library
code change in this slice.

## Motivation

O(1)-promotion slice (AEGIS-PIR-CLIENT-O1-PROMOTION) FAILed
its bar and named next candidate (a): "price late-epoch
scan tail before any promotion redesign". Single-sided
finish scans backups from the end for the first whose
A-side excludes target chunk cx, then pop(idx) memmoves
the suffix. Early epoch eligible fraction ~0.5, scan is
geometric mean ~2. Unmeasured: whether skew depletes
eligible backups near the end of the list so scan length
(and finish tail) grows late-epoch. Known adjacent facts:
no-cache Zipf alpha=1.2 exhausts eligibility at ~66%
epoch (DOWN8-ZIPF-CACHE); cache+uniform-dummy restores
completion >=99.99%. Scan length itself was never priced
in either config.

## Pre-registration (before measuring)

Bench `experiments/bench_hint_scan_tail.py`. Fixture as
DOWN8-ZIPF-CACHE / O1-PROMOTION: N=10,000x1 KiB seeded,
C=100, H=2,000, B=Q=20,000, S=4, single-sided,
fast_client_layout=True, authenticate_answers=True.
Configs: (1) uniform targets, no cache (control);
(2) Zipf alpha=1.2, no cache (exposure context);
(3) Zipf alpha=1.2 + cache2048/uniform-dummy (standing
candidate). Two new seeds 555013/666017, exact answer
asserted every slot. Per slot, before finish (outside
finish timing): scan length = distance from end of
backups to first eligible for the actual PIR target chunk
(dummy target on cache hit), eligible fraction for cx,
backups remaining. Finish wall ns timed around
finish_query/finish_request only. Reported per config/
seed: completion, exhausted_at, scan mean/p50/p95/p99/
max overall and by epoch decile (slot/Q), finish
p50/p95 by first vs last decile, loadavg.

Decision criterion (declared now): a promotion redesign
(e.g. eligible stacks without the O(1) slot array that
FAILed, or scan-from-end replacement) is warranted iff
config (3), either seed, shows any of: scan p99 >= 100,
scan max >= 1,000, last-decile finish p95 >= 1.5x
first-decile finish p95, or completion < 99.9%.
Otherwise candidate (a) closes: scan tail is not a
finish bottleneck in the standing config and no redesign
is justified by this regime. Config (2) is reported as
exposure context only; its known exhaustion does not by
itself trigger redesign (cache+dummy is the standing
mitigation). Prediction: config (3) scan p99 < 20 and
finish deciles flat; config (2) scan grows large before
exhaustion. 95% FAILED regardless; no privacy claim
(joint multi-query IT still unproven).

## Result (bench_hint_scan_tail.py, pre-reg 54969e1)

Loadavg 3.1-4.7 (host contention; finish p95 noisy, scan
lengths are exact counts and carry the verdict). Exact
every answered slot, both seeds.

| config | completion | scan mean | scan p50/p95/p99 | scan max | finish p50/p95 us |
|---|---|---|---|---|---|
| uniform | 1.0 / 1.0 | 1.03/1.01 | 0-1/4/6 | 14/15 | 65-67/124-126 |
| zipf1.2 no-cache | 0.671/0.674 | 2481/2387 | ~2100/6100/6450 | 6574/6520 | 312-388/821-1154 |
| zipf1.2+cache | 1.0/0.99995 | 1.02/1.01 | 1/4/6 | 13/21 | 62-68/99-134 |

- Standing config (3): NO redesign trigger fires, either
  seed. Scan p99=6 (bar 100), max 13/21 (bar 1,000),
  last-decile finish p95 <= first-decile (97.7 vs 134.0;
  95.4 vs 77.5 us, ratio 1.23 < 1.5), completion
  >=99.995%. Scan distribution is indistinguishable from
  the uniform control in every decile: uniform dummy
  targets keep the backup-list suffix mixed, so the
  eligible scan stays geometric p~0.5 all epoch.
  Candidate (a) CLOSES for the standing config; no
  promotion redesign justified by this regime, and the
  O(1)-promotion FAIL needs no revisit on scan grounds.
- Exposure priced (config 2, context only): without
  dummy uniformization the scan tail is not a late-epoch
  effect but immediate and epoch-wide — decile-0 scan
  p50 already ~333, rising to p50 ~4,200 by decile 4 as
  ineligible-for-hot-chunk backups accumulate at the list
  end and are re-scanned every hot query; finish p50
  5-6x uniform before the known eligibility exhaustion
  at ~67% epoch. Any future config that drops the cache/
  dummy, changes dummy distribution, or serves skewed
  real-only traffic reopens BOTH exhaustion and this
  scan/finish blow-up; that dependency is now priced,
  not assumed.
- Limits: Python prototype, one fixture (B=Q, alpha=1.2,
  cache2048), finish timings under contention (ratios
  only), dummy targets uniform over covered records as
  implemented. No library change; tests fast-layout +
  cache-backup-swap + backup-swap 23 OK. 95% FAILED,
  metric/model unchanged, nothing adopted.
