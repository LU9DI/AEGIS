# PIR client O(1) lookup/promotion slice — pre-registration

Date: 2026-12-15. Baseline: 4 servers, XOR, ZK parity goal,
download 8 records/query (single-sided), 95% surface FAILED,
metric unchanged. No threshold-1/Piano/aggregator. Opt-in
only, default off; no wire/download/distribution change
claimed beyond disclosure below.

## Motivation (profile of current fast layout, before change)

Fixture of bench_hint_client_layout.py (N=10,000, C=100,
REC=1024, H=2,000, single-sided, auth, fast on, seeded):
begin ~26 us, finish ~84 us mean. cProfile: list.remove
102k calls (51/query) is the largest finish component;
pos lists are cache-scattered. Two super-constant costs
remain in fast mode:
(a) pos burn: list.remove(hint_id) scans the containing
    list (mean length ~10.2) — O(k) per coord, 51 coords.
(b) single-sided promotion: linear scan from end of
    backups for first eligible + list.pop(idx) memmove —
    O(B) worst/average in backups remaining; grows with
    epoch length and bites late-epoch tail when the
    eligible fraction drops.

## Change (representation only, new opt-in flag)

`o1_promotion=True` requires `fast_client_layout=True`:
1. Flat slot array `array('i')` size H*C: slot[h*C+ch] =
   index of h in pos[record]. Burn = swap-remove O(1)
   per coord; promotion append records its slot O(1).
   pos contents as sets unchanged; begin uniform-index
   choice distribution unchanged (order irrelevant).
2. Per-chunk eligible stacks `array('i')` of backup ids
   (A-side excludes chunk) + id->index flat array.
   Promotion pops ids until alive (amortized O(1); each
   id popped from a given stack once), swap-removes the
   backup/sides/id at that index O(1). Double-sided path
   unchanged (already pop-from-end).
Selection disclosure: promoted backup becomes highest-id
alive eligible instead of last-in-list eligible; backups
are iid and the choice depends only on secret client
state + target chunk, as before. Joint multi-query IT
remains unproven; no privacy proof claimed from this.
Extra RAM disclosed, state_bytes formula unchanged:
slot array 4*H*C B; stacks 4*B*C/2 B; id arrays ~12*B B.
Build cost O(B*C/2 + H*C) extra.

## Pre-registered bar (before measuring the change)

Bench experiments/bench_hint_o1_promotion.py, paired same
targets, interleaved blocks, exact every query, seeds
7 and 777, loadavg reported:
- Large-B fixture (standard fixture but B=60,000):
  finish mean AND p95 cut >=10% vs fast layout without
  o1_promotion, both seeds. (This is where O(B) pop/scan
  is priced; standard B=2,900 memmove is small.)
- Standard fixture (B=2,900): begin+finish mean
  regression <=3% both seeds (no-regression guard);
  production SystemRandom reported secondary.
- Loopback e2e, same transport/framing for fast vs
  fast+o1 vs direct: disclosed secondary only (prior
  e2e was stall-dominated); not a pass bar, and 95%
  ratio reported as-is, expected FAILED.
- Tests: exact single/double, auth fail-closed
  no-mutation, exhaustion, state parity, from_stream,
  apply_update, flag guard, pos-set invariant vs
  recomputation after many queries, eligible-stack
  invariant. Existing fast-layout/backup-swap suites pass.
If bar fails: code reverted, findings + diff preserved,
no retroactive metric swap.

## Result: bar FAIL both fixtures — code reverted

`python3 experiments/bench_hint_o1_promotion.py` (bench
needs experiments/o1-promotion-iter1.patch re-applied to
rerun), n=2,000 paired/seed after 100 warmup, exact every
query, loadavg ~1.4-3.1 (means stall-contaminated, p50
consistent):
- Standard B=2,900 finish p50 68.2/65.0 -> 86.0/82.5 us
  (+26/+27%); total mean gain -10.4/+25.7% (stall noise,
  disclosed, not promoted). No-regression guard FAIL.
- Large B=60,000 finish p50 67.3/70.3 -> 85.4/87.1 us
  (+27/+24%); finish mean gain -38.0/-25.8%, p95
  -20.4/-20.1%. Bar (>=10% mean and p95) FAIL.
- Production rng secondary: finish p50 64.1 -> 81.0 us.
- E2E same transport (seed 7, n=1,000): fast mean
  0.681 ms p50 0.360; fast+o1 mean 0.678 p50 0.385;
  direct mean 0.131 p50 0.039. Ratio direct/PIR p50
  0.101, p95 0.157. 95% FAILED, metric unchanged.
Diagnosis: the 51-iteration Python swap-remove loop
(slot arithmetic + array('i') accesses) costs ~+18 us
p50 vs C-level list.remove scans (mean list length
~10); asymptotic O(1) loses to constant factors in
Python at this scale. Promotion O(B) also did not
price: fast finish p50 at B=60,000 (67-70 us) equals
B=2,900 (65-68 us) — pointer memmove is ~free here;
the late-epoch eligible-scan tail (eligible fraction
<<0.5) was not priced by this fixture and remains the
only unmeasured regime. Tests while code present:
44 OK (4 new). Per pre-registration, code + tests
REVERTED; diff preserved at
experiments/o1-promotion-iter1.patch. No retroactive
metric swap. Next slice candidates: (a) price
late-epoch scan tail before any promotion redesign;
(b) finish-loop reduction in C-level primitives
(e.g. batch pos maintenance) under new
pre-registration; transport/max-of-4 remains the
dominant term for the 95% surface.
