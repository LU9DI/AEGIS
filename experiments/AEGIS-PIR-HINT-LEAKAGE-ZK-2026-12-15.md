# AEGIS hint multi-query leakage + PQ/ZK parity (2026-12-15, PR #156)

Scope: advance the two blockers named in
`AEGIS-PIR-95-ALTERNATIVES-DEEP-2026-12-15.md` (c) multi-query
leakage proof, (d) PQ ZK parity instantiation. No aggregator, no
Piano/single-server (Lucas decision, baseline break), no metric
swap, 95% surface remains FAILED and unclaimed. Adversary: passive
server(s) observing query vectors over time; targets uniform;
client RNG secret (SystemRandom guard already in module). Protected:
target index per query, incl. equality/repeat pattern. Trust:
non-collusion is NOT assumed for the all-4 view; single-server view
reported separately because baseline non-collusion must be checked
for whether it even helps.

## Leakage analysis (derivation, before measurement)

Construction recap (`pir_hint_multiserver.py`): query vector V =
hint indices with coordinate cx=chunk(x) replaced by pool draw r;
self-refresh sets hint[cx]=r, pool[cx] += x.

1. **Hint-reuse linkability + diff reveals target (main flaw).**
   V equals the refreshed hint verbatim. Next use of the same hint
   for target x' in chunk cx' sends V' = V with only coordinate cx'
   changed (to r'), and V[cx'] is x' itself (hint coordinate, since
   the hint was chosen containing x'). So a passive observer who
   links V,V' (agreement C-1 of C; random vectors agree ~C/M) reads
   cx' from the diff position and x' from V[cx']. Exact target
   recovery on every hint reuse, no collusion needed beyond seeing
   the chunk group containing cx': a single server (C/4 coords)
   recovers x' whenever cx' is in its group and it saw the previous
   use. Single-query IT claim in the module docstring is true only
   history-free; multi-query it fails. Expected reuse fraction over
   epoch Q with H hints ~ 1-(H/Q)(1-e^{-Q/H}): ~90% at Q=10H
   (measured regime), ~37% at Q=H, <=1% only at Q/H <= ~0.02.
2. **Pool composition.** r is uniform over a secret pool of K0=8
   per chunk, not over the chunk. Replacements repeat from a tiny
   set (learnable), and retrieved x enters pool[cx], so x later
   appearing as a replacement coordinate proves x was retrieved
   before (or was initial pool). Marginal single-query uniformity
   hides this; joint view does not.
3. **Miss/fallback timing.** HintMiss -> native fallback is a
   distinguishable protocol switch revealing x in the uncovered set.
   Negligible at fixture coverage (e^{-H/M}=e^{-20}) but grows with
   coverage drift / smaller H/M; must stay counted, never hidden.
4. **Update deltas.** Broadcasting old^new + index reveals which
   record changed, when, and XOR of versions to every client/server
   (dictionary-able if either version guessable). Open cost already
   flagged; epoch-boundary batching only moves it to timing leakage.

### Mitigations costed (derived from slice-2 measured numbers)

- **One-time hints per epoch (refresh goes to next epoch, never
  reused within epoch):** kills (1) within epoch; epoch Q=H=2,000.
  Offline 0.237 s/epoch = 0.119 ms/query amortized > native_total
  p50 0.106-0.110 ms: amortized criterion FAILS at fixture. DB
  stream 10 MiB/epoch = 5 KiB/query amortized down vs direct 1 KiB.
  Serving 20k queries precomputed = 35 MiB state.
- **One-time + client retains full DB** (10 MiB state at fixture,
  O(N) not O(sqrt N)): local rebuild CPU 0.124 s/epoch =
  0.062 ms/query, pool leak (2) fixed (r uniform over chunk), but
  collapses toward local copy + update/freshness problem. Lucas
  decision (client-state model), not adopted.
- **Larger H / shorter epoch:** recovery <=1% needs Q<=0.02H,
  offline amortized ~5.9 ms/query at H=2,000. Non-starter.
- **Dummy/cover queries, coordinate re-randomization, Zelda-style
  backup-hint swap:** re-randomizing coordinates requires knowing
  new parity (download or server-computed hints; server-computed
  hints hand the server the hint map and re-enable diff attack).
  Backup-swap variant is a research question (GPT/Zelda), unproven
  here, not adopted.
- Conclusion so far: self-refresh reuse as implemented is NOT
  multi-query private. Fixing it within baseline costs either
  amortized performance (one-time) or client state (full DB), or
  needs a construction change. Lucas decision; nothing adopted.

## PQ/ZK parity compatibility (analysis)

Obligation: each server proves A_s = XOR of committed records at
sent indices, hiding non-target records, PQ-sound, per query x4.

- Pedersen/EC homomorphic commitment: not PQ. Rejected for PQ claim.
- Lattice commitment (Ajtai/BDLOP): linear over Z_q, XOR is mod-2
  per bit. Bit-encoding sum of C/4=25 records reveals per-bit count
  of ones (DB aggregate leak to client) unless wrapped in a ZK
  parity/range proof over the lattice relation (hash-Fiat-Shamir
  sigma protocols exist in literature); commitment ~KB/record makes
  per-query openings (25 commitments+paths) dwarf the 1 KiB answer
  and the already-4x down bytes. Research + prover-cost prototype
  needed; latency at low RTT implausible unbatched.
- Hash-based ZK (STARK/IOP over Merkle openings + XOR circuit):
  PQ-plausible (hash/FRI), but prover per server per query over
  25 Merkle paths (depth ~14) + 25 KiB XOR circuit is ms-scale+
  with 10s-100s KiB proofs (literature scale, not measured here).
  Kills low-RTT surface; batching = optimistic accept + later
  audit = detection semantics, Lucas decision.
- GF(2)-linear code/LPN commitment (c = A*m+e): error growth and
  soundness slack within error budget; research-grade, not adoptable.
- **Record-authenticity instead of per-server ZK parity (prototype
  below):** client stores salted hash list H_i=SHA256(dom||i||rec_i)
  (32 B/record, epoch root via existing Byzantine consensus /
  `pir_commitment` Merkle root over the list), salt inside record
  payload vs dictionary attack. Recovered record verified locally:
  any answer tampering or wrong-index substitution detected, zero
  per-query bytes, PQ (hash), no query leakage (local check).
  Limits: no per-server attribution, no third-party proof, DoS by
  garbage still possible (detected -> fallback), freshness only as
  good as epoch root. This is verifiable retrieval, NOT the
  baseline ZK parity proof; substituting it is a Lucas model
  decision. Canary (88% measured) remains detection-only, weaker.

## Pre-registration (BEFORE measurement, this slice)

Bench `experiments/bench_hint_leakage_zk.py`, tests
`tests/test_pir_hint_leakage.py`. Fixture = slice-2 fixture:
N=10,000x1 KiB seeded, C=100, M=100, H=2,000, K0=8, S=4,
Q=20,000 uniform targets, two seeds. Passive adversary algorithm:
link each vector to most recent prior vector with agreement >=C-2
(all-4 view) / >=C/4-2 on server-0 coords (single-server view);
on exactly-one diff predict target from prior vector coordinate.
Privacy PASS iff exact-target recovery <=1% in BOTH views and BOTH
runs (baseline guess 1/N=0.01%; bar set loose, not tuned to pass).
Secondary, no swap: chunk recovery, reuse fraction, pool metrics
(replacement was previously-retrieved target; replacement repeat
in chunk), misses. ZK prototype PASS iff salted-hash verification
detects 100% of 1,000 single-bit answer flips (random server/bit)
and 100% wrong-index substitutions, 0 false rejects on honest
queries, verify p50 reported vs 0.01 ms reference. 95% verdict
unchanged FAILED regardless of outcome.

## Results (measured, pre-registration b3906f1, loadavg ~1.1)

`python3 experiments/bench_hint_leakage_zk.py`, Q=20,000 both seeds,
0 misses, exactness asserted per query:

- seed 20261215: exact-target recovery all-4 view **0.8904**,
  single-server view **0.2265**; pool replacement was a previously
  retrieved target 0.9626, replacement repeat 0.5690.
- seed 777: all-4 **0.8925**, single-server **0.2203**;
  pool-prev 0.9627, pool-repeat 0.5649.
- Privacy **FAIL** vs <=1% bar both views/runs (baseline guess
  0.01%). Matches derivation (~90% reuse at Q=10H; single server
  ~1/4 of that). Non-collusion does NOT rescue multi-query privacy
  of self-refresh reuse; construction as implemented must not be
  claimed private beyond single-query history-free view.
- ZK prototype **PASS**: tamper detection 1000/1000 and wrong-index
  substitution 1000/1000 both seeds, 0 false rejects, verify p50
  0.0027-0.0028 ms (<< 0.01 ms reference), hash-list state
  320,000 B at fixture (32 B/record), zero per-query bytes.
  Semantics limit stands: verifiable retrieval, not per-server ZK
  parity proof / attribution.
- Tests: `tests.test_pir_hint_multiserver` +
  `tests.test_pir_hint_leakage` 8 OK (leakage test is a regression
  guard asserting the known flaw; a fix must update this doc).

## Decisions

Lucas (important): (1) leakage fix model — one-time hints (amortized
FAIL at fixture), full-DB client state O(N), or Zelda-style
backup-swap research before any privacy claim; self-refresh reuse
cannot ship as private. (2) Verifiability semantics — accept
salted-hash record authenticity (PQ, cheap, no attribution) vs keep
baseline per-server ZK parity (PQ instantiation = lattice/STARK
research, prover cost vs surface). (3) Surface regime / down-4x
aggregator unchanged open. Routine next: GPT consultation text on
Zelda backup-swap leakage bound + GF(2) PQ commitment (HOF, pending
publication approval); one-time-hint amortized bench only if Lucas
picks that model. 95%: FAILED, unchanged.
