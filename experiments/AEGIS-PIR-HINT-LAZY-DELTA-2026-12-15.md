# PIR hint lazy-delta updates + O(1) eligibility (2026-12-15)

Standing construction unchanged: IT backup-swap hints, single-sided
variant, unlabeled buckets, down=8 records/query, 4 servers XOR.
Baseline 11/12 preserved; 95% surface goal still FAILED; no privacy
claim beyond previously measured attacks (joint IT unproven);
threshold>1/mPPRS not adopted. Push of this branch attempted once
2026-12-15: failed, no credentials (`could not read Username`);
no retry, work stays local pending authorized route.

## Problem (measured code, not conjecture)

`BackupSwapHintClient.apply_update` scans all B backups per update
(O(B), B=Q=20k at fixture scale) and rebuilds the list, although
only backups whose coord in the updated chunk matches are touched
(expected B/chunk_size = 200). Single-sided `begin_query`
eligibility is an `any(...)` scan over backups: expected ~2, but
O(B) per call near epoch exhaustion / adversarial chunk skew,
repeatable on every failed begin. Update-heavy workloads (the
realistic regime for a browser index) pay O(B) per record change.

## Design (pre-registered before implementing)

- Lazy backup deltas: `apply_update` eagerly XORs delta into
  regular hints containing the record (existing `pos` index,
  O(touched hints)) and accumulates `delta_by_record[index] ^= delta`
  in a dict. Backups are never scanned. On promotion in
  `finish_query`, the promoted side parity XORs the accumulated
  delta of each side coordinate (C/2 dict lookups) before XORing
  the retrieved record. Correct by XOR-linearity: side parity then
  equals XOR of current side records; promoted hint is thereafter
  maintained eagerly via `pos`. Double updates accumulate; an
  update reverting a record cancels. Return value becomes hints
  touched (backups no longer touched; documented API change, no
  in-repo caller uses it).
- Eligibility counts: `eligible[cx]` = #backups with cx not in A,
  maintained on promotion pop; single-sided `begin_query` checks
  O(1). Selection in `finish_query` unchanged (last eligible,
  expected scan ~2, worst O(B) once per promotion — disclosed).
- Costs disclosed, not hidden: delta map holds one entry per
  distinct updated record per epoch (rec_len bytes + key packed;
  Python dict overhead larger); `state_bytes()` packed formula
  unchanged and does NOT include the delta map — bench reports
  entries separately. No wire/privacy change: deltas are local
  client state, query vectors/distribution identical.

## Pre-registered criteria (fixture N=10000 C=100 REC=1024 H=2000
B=20000 single-sided, seeds 101/202, Q=20000 queries interleaved
with U=5000 updates to random records, same-run legacy-scan
replica as comparator)

PASS iff both seeds:
1. exact = 100% of answered; miss <= 0.1%; completion >= 99.9%.
2. update p50 >= 10x faster than legacy O(B) scan replica timed
   same run on same B.
3. finish_query p50 with U=5000 accumulated deltas <= 1.5x
   finish p50 of no-update control, same seed/fixture.
4. link+diff recovery <= 1% both views (regression, unchanged
   distribution predicted).
5. Existing backup-swap tests pass + new tests: double update,
   update-before-promotion of side record, update after
   promotion, single-sided exhaustion by eligibility count.

FAIL on any criterion => keep code only if exactness holds and
report failure; no adoption claim either way (standing down8
unchanged; this is client CPU, not download/95%).

## Result (2026-12-15, bench_hint_lazy_delta.py, pre-reg f905c71)

PASS both seeds. Seed 101: completion 1.0, answered 19999/20000,
miss 0.005%, exact (asserted), recovery 0.0/0.0, update p50
0.0142ms vs legacy replica 4.8625ms (342x), finish p50 0.0884 vs
control 0.0823ms (1.07x), delta entries 3136. Seed 202: answered
19997, miss 0.015%, recovery 0.0/0.0, update 0.0143 vs 4.7968ms
(335x), finish 0.0905 vs 0.0837ms (1.08x), delta entries 3212.
Packed state 2.07MiB at this fixture, delta map excluded as
pre-registered (3136-3212 entries x ~1KiB packed + Python overhead).
Limits: Python prototype, synthetic fixture, legacy comparator is
a same-run replica of the old scan (not old binary), finish scan
for last-eligible backup still expected ~2/worst O(B), joint IT
still unproven, down=8 and 95% FAILED unchanged. Client-CPU slice
only; nothing adopted beyond standing construction.
