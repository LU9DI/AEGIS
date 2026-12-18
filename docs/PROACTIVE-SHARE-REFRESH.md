# Proactive share refresh (opt-in, experiment)

Status: local experiment slice, default **off**, no wiring into
sender/RACK/TLP/framing/`pir_rpc`, no wire format, no channel
defined. Evidence is a paired seeded model (labelled emulation,
not WAN, not a deployment). No claim about WAN speed, privacy
percentage, ZK, or anonymity is made or implied.

## Gap

Threshold k-of-N sharing (Shamir over GF(256) in the main PIR path)
is static. A mobile adversary who compromises replicas one at a
time, copies a share, and leaves — never holding k replicas at
once — still accumulates k shares over a long window and
reconstructs. Distinct replicas/TLS endpoints, failure-domain
caps, circuit breakers, and phi-accrual reason about a moment or
an outage; none expires a copied share.

Scope, stated plainly: per-query one-hot PIR shares do **not** need
this — they already rotate per query. Refresh only matters for
long-lived shared material (e.g. an epoch key or shared mask seed
held as k-of-N shares), if such material is ever deployed. If no
such material exists, this slice should not be promoted.

## Mechanism

`experiments/native-dataplane/proactive_share_refresh.py`,
clean-room. At an epoch boundary every participant contributes a
random polynomial of degree ≤ k−1 with zero constant term,
evaluated at every participant's coordinate (GF(256), poly
`0x11d`, the field the main Shamir path uses). Each participant
XORs all contributions addressed to it into its share. The summed
delta has zero constant term, so the secret is unchanged, but
every share value changes: shares from different epochs lie on
different polynomials, and mixing k of them reconstructs garbage
(asserted in tests by raw interpolation bypassing the epoch
check). A copied share is only useful inside its own epoch; the
adversary must take k shares within one epoch instead of ever.

## Legacy behaviour (default off)

Exact legacy: shares returned unchanged (same epoch, same bytes),
contributions ignored. That unbounded accumulation window is what
the model prices.

## Fail-closed / authenticated control

Enabling requires `authenticated_control=True`: contributions must
arrive over authenticated, confidential participant-to-participant
channels, which this module does not provide. A refresh is
rejected with no partial result (the caller keeps the old epoch
whole; epochs must never be mixed) if any participant or
contribution is missing, any contribution row is not a degree
≤ k−1 polynomial with zero constant term — checked by
interpolation, so a contributor cannot silently change the secret
— the aggregate delta is all zero (an epoch bump with no change
would be false assurance), or the input shares already mix epochs.
One all-zero contributor is counted, not fatal (the remaining
honest contributions still randomise the delta; at least one
honest contributor unknown to the adversary is required).
Invalid inputs (duplicate/zero coordinates, length mismatch, `k`
outside `[2, n]`, >16 participants, >4096-byte material) raise
`ValueError` in both modes.

This GF(256) code is an experiment model: not constant-time,
seeded RNG only for tests/model (real coefficients need a CSPRNG).

## Evidence (paired seeded model, emulation, not WAN)

Seed 20261218, 20,000 trials, same compromise draws in every arm.
Mobile adversary, N=5, k=3, 24 epochs; each replica compromised
independently with p=0.04/epoch and its current share copied.

- Breach (≥ k usable shares): legacy **72.8%** (accumulation over
  24 epochs) vs refresh **1.29%** (needs k inside one epoch).
- Contribution cost: N² = 25 messages/epoch; 800 B/epoch for a
  32-byte share, 25 MiB/epoch for a 1 MiB share.

## Honest negatives

1. **No deletion = no benefit, exactly.** If old shares are
   retained (backups, snapshots, a participant that never wipes),
   breach is 72.8% — identical to legacy in the paired model.
   Refresh is a deletion discipline, not just a protocol.
2. **Liveness merges windows.** Refresh needs all N participants
   online and authenticated each epoch. At q=0.02 unavailable per
   replica/epoch, 9.6% of refreshes fail and the window carries
   over: breach 1.29% → **2.07%**. Worse liveness erodes this
   further; a permanently offline participant freezes its share
   in the old epoch forever (mixed-epoch service or exclusion is
   an unmodelled operator decision).
3. **Fast adversary wins anyway.** At p=0.30/replica/epoch the
   adversary takes k inside one epoch: refresh breach **98.5%**
   vs legacy 100%. Epoch length must be short against the real
   compromise rate, which is unmeasured.
4. **Correlated event floors both arms.** A shared-upstream /
   shared-bug event at p=0.01/epoch taking k shares at once:
   refresh 22.4%, legacy 78.6%. Refresh cannot go below the
   correlated floor.
5. **Cost is N² share-sized messages** — fine for key material,
   absurd for database-sized shares (25 MiB/epoch at 1 MiB).
   Scope is small long-lived secrets only.
6. **Parameters are invented** (compromise/unavailability rates,
   epoch count/length, N/k). Channel authentication/confidentiality,
   deletion attestation, participant churn/join-leave (resharing to
   a *different* set is a different protocol), and composition with
   failure-domain selection are unmodelled.

## Promotion requirements

Evidence that long-lived k-of-N material actually exists in the
deployment (otherwise drop this), authenticated confidential
participant channels, a deletion discipline for old shares,
measured compromise/liveness rates to size the epoch, a decision
on offline-participant handling, and constant-time/CSPRNG
implementation review. Hosts/cost for any WAN validation and the
ZK backend remain separate gates; nothing here claims the 95%
velocity target.
