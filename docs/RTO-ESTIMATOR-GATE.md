# RTO estimator gate — Jacobson/Karels + Karn (opt-in, model only)

Status: experiment, default OFF, no wiring into sender/RACK/TLP/PIR. Seeded
emulation only; no WAN/host claim. Hosts/custo WAN e backend ZK seguem gates
de Lucas.

## Gap

Every native-dataplane experiment estimates RTT ad hoc
(`joint_bdp_tlp.py`, `rack_guard.py`): SRTT = EWMA (alpha 1/8) of samples
capped at `4 * RTT`, where `RTT` is the true constant round-trip time known
to the simulation; no RTT-variance term, no Karn exclusion of samples from
retransmitted frames, no exponential backoff, fixed `RTO = 1000 ms`,
`PTO = max(10, 2 * SRTT)`. On a real path RTT is unknown and variable, so the
cap assumes the answer and loss detection waits a full second regardless of
path speed. Grep of src/docs/experiments: no Jacobson/Karels, RTTVAR, Karn,
DSACK/Eifel or delivery-rate estimator exists.

## Slice

`experiments/native-dataplane/rto_estimator.py`:

- `LegacyEstimator` — exact reproduction of the current estimator (default).
- `JacobsonEstimator` — RFC 6298: first sample `SRTT=R, RTTVAR=R/2`, then
  `RTTVAR = 3/4·RTTVAR + 1/4·|SRTT−R|`, `SRTT = 7/8·SRTT + 1/8·R`,
  `RTO = SRTT + max(G, 4·RTTVAR)` clamped to `[min_rto, max_rto]`
  (defaults 200 ms / 60 s, `G = 10 ms`, initial RTO 1000 ms).
- Karn exclusion: samples from retransmitted frames are dropped (ambiguous
  ACK), counted in `karn_dropped`; can be disabled only for ablation.
- Exponential backoff: each timeout doubles RTO (capped) until a valid
  sample clears it. PTO keeps the experiments' `2·SRTT` shape.
- Fail-closed: invalid config/sample (non-positive, NaN/inf, bool, wrong
  types, floor > ceiling, backoff < 1) raises; no silent acceptance.

## Paired evidence (seed 20261218, 4.000 sequential flights/regime, shared stream)

Emulation, not WAN. Loss detection = RTO at loss; spurious = RTT > RTO.

| Regime | Legacy detection | Jacobson+Karn detection | Jacobson spurious | Legacy spurious |
|---|---|---|---|---|
| stable 40 ms, 1% loss | 1000 ms | 200 ms | 0% | 0% |
| jitter 40 ms (σ=0.6) | 1000 ms | 201 ms | 0,53% | 0% |
| spike 40 ms (2% ×12) | 1000 ms | 200 ms | 2,05% | 0% |
| step 40→320 ms | 1000 ms | 332 ms | 0,77% | 0% |
| lossy 80 ms, 20% loss | 1000 ms | 281 ms | 0,10% | 0% |

Honest negatives / findings:

- The 200 ms `min_rto` floor is the binding constraint on every fast regime
  (RTO pinned at floor, not at `SRTT+4·RTTVAR` ≈ 70 ms): detection gain is
  capped at 5× by a policy knob, and lowering the floor trades directly
  against spurious timeouts. Floor choice needs real path data (gate).
- Spurious timeouts are the price legacy never pays: 2,05% under spikes,
  0,53% under jitter, 0,77% across the step. Each spurious timeout also
  triggers backoff + a wasted retransmission in a real sender (not costed
  here beyond the rate).
- No-Karn ablation is catastrophic under 20% loss: ambiguous samples
  (`RTO + rtx RTT`) feed back into SRTT, which runs away to 17,2 s, RTO caps
  at 60 s, mean detection 39,9 s. Karn is not optional if this estimator is
  ever wired in. Legacy's sample cap prevents the runaway but biases SRTT to
  157 ms on an ~84 ms path, and after the 40→320 ms step legacy SRTT is
  stuck at its 160 ms cap forever while Jacobson learns 337 ms.
- Karn starvation was mild here (3.186/4.000 samples accepted at 20% loss)
  only because flights are sequential; a burst-loss window where every ACK
  is ambiguous is not modelled and could freeze the estimator behind backoff.

## Non-claims

No WAN, 95%, ZK or anonymity claim; 95% remains speed-vs-surface, unproven on
WAN. Sequential single-flight emulation: no cwnd/inflight interaction, no
ACK clocking, no reordering, retransmission assumed to succeed, spurious
retransmission bandwidth not costed. PIR remains control plane/discovery;
this is data-plane sender timing only.

## Promotion criteria

1. Real RTT distribution from deployed hosts (Lucas gate: hosts/cost) to set
   `min_rto`/granularity; re-run paired model with that distribution.
2. Burst-loss Karn-starvation model + timestamp-echo alternative evaluated.
3. Interaction with RACK/TLP/PTO measured jointly (joint_bdp_tlp harness)
   before any wiring; default stays legacy until then.
