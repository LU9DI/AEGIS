# Phi-accrual failure detector (opt-in, experiment)

Status: experiment, **default off, no wiring**. Decision logic only in
`experiments/native-dataplane/phi_accrual_failure_detector.py`; nothing
in sender/RACK/TLP/framing/`pir_rpc` calls it, and there is no wire
format. It produces a suspicion signal only — ejection, dispatch
deprioritisation, or any other action on suspicion is the caller's
policy, not defined here.

## Gap

Nothing in the queue estimates how suspicious a silent replica is from
its own heartbeat history. A circuit breaker ejects a replica after
counted request failures, a stall watchdog notices a data stream that
stopped moving, NAT keepalive keeps a mapping warm, and Happy Eyeballs
races connection attempts. None distinguishes "normally beats every
1.0 s ± 0.05 s, silent for 1.4 s" from "normally beats every
1.0 s ± 0.6 s, silent for 1.4 s". The legacy behaviour modelled here
is one fixed silence timeout for every replica: tuned tight it
false-suspects jittery-but-alive replicas (and whatever acts on
suspicion then flaps traffic onto the survivors), tuned loose it pays
the full timeout before a dead replica is even suspected, during
which dispatch keeps sending it requests that each pay an RPC timeout.

## Mechanism

Phi accrual (Hayashibara et al., clean-room): keep a bounded window
(default 200) of authenticated heartbeat inter-arrival times per
replica, estimate mean and standard deviation, and report

```text
phi = -log10(P(inter-arrival > elapsed silence))   (normal approx.)
```

Phi is continuous: phi = 1 means a gap this long happens ~1 time in
10 for this replica, phi = 8 means ~1 in 10^8. Suspect iff
`phi >= phi_threshold` (default 8). The same threshold therefore
means "1.4 s of silence" for a regular replica and "4 s of silence"
for a jittery one, without per-replica timeout tuning. This does not
change the 1-hop bulk path, threshold k-of-N query fan-out, guard
pinning, or PIR discovery/metadata-only scope; bulk stays encrypted
on the data plane.

## Fail-closed rules

- `enabled=False` (default) is the exact legacy fixed timeout
  (`legacy_timeout_ms`, default 3000): heartbeat authentication is
  ignored and no history or phi is kept.
- Enabling requires `authenticated_heartbeats=True` at construction.
- An unauthenticated heartbeat is counted and ignored: a forged
  heartbeat would keep a dead replica looking alive forever, and a
  forged burst would poison the distribution.
- Samples are capped at `max_sample_ms` (default 10 s) so one long
  delay cannot inflate the variance without bound.
- The effective standard deviation has a floor (`min_std_ms` and
  `std_floor_fraction` of the mean) so a very regular replica does
  not become hypersensitive to trivial jitter.
- Until `min_samples` (default 10) inter-arrivals exist, the detector
  falls back to the legacy timeout (`warming_up`) instead of trusting
  a phi estimated from almost no data.
- An unknown replica is suspect in both modes; state is bounded by
  `max_replicas` and new replicas beyond the cap are counted and
  refused (and therefore suspect), never silently tracked.
- Invalid config/inputs and per-replica clock regression raise
  `ValueError`.

Authentication binds a heartbeat to a replica; it does not make the
replica timely. Heartbeats delayed or batched by the network, a
stop-the-world pause, or a skewed sender clock all look exactly like
silence — the model below quantifies that instead of hiding it.

## Paired seeded model (labelled emulation, not WAN)

Seed 20261218, 40 trials, identical pre-generated heartbeat timelines
in both arms, one monitored replica, nominal 1 s heartbeat, checks
every 100 ms after a 20 s warm-up, 120 s horizon; death at 60 s
where applicable. Legacy = fixed 3 s silence timeout; phi =
threshold 8. Detection is measured from the death instant (the last
heartbeat precedes it by ~0.5 s on median, so legacy detection reads
~2.5 s, i.e. 3 s of silence). Medians:

| Scenario | Legacy | Phi |
|---|---|---|
| Regular alive (1000 ± 50 ms) | 0 false-suspect | 0 false-suspect |
| Jittery alive (lognormal, median 1 s, σ=0.45) | suspect 0.30% of checks, 1 episode | suspect 0%, 0 episodes |
| Pause alive (4 s pause every ~30 s) | suspect 5.99%, 3 episodes | suspect 5.29%, 3 episodes |
| Regular, dies | detection 2550 ms | detection **850 ms** |
| Jittery, dies | detection 2500 ms | detection 3350 ms |
| Pauses, then dies | detection 2400 ms | detection 3500 ms |
| Batched heartbeats (~5 every ~5 s), then dies | suspect 39% while alive, detection 2200 ms | suspect 0% while alive, detection 10700 ms |

Reading: for a regular replica phi suspects ~3× sooner than the
fixed timeout at no false-suspect cost, and for a jittery replica it
removes the false-suspect episodes the fixed timeout produces. That
is the whole benefit: one threshold adapts the effective timeout to
each replica's own cadence.

## Honest negatives

- **Batched/delayed heartbeats are learned as normal.** If arrivals
  bunch up (~5 every ~5 s, e.g. a buffering middlebox or sender-side
  batching), the estimated variance explodes, phi never false-suspects
  while alive — and takes **10.7 s** to suspect a real death, ~4.9×
  slower than legacy. Authentication does not help: the heartbeats
  are genuine, just late. Anything that delays heartbeats (including
  an adversary delaying them to inflate variance before killing or
  isolating a replica, bounded only by `max_sample_ms`) trades
  detection speed for calm.
- **Jittery death is detected slower** (3350 vs 2500 ms): the same
  tolerance that avoids false suspicion while alive is paid back as
  detection delay when the replica actually dies. Phi moves the
  tradeoff per replica; it does not abolish it.
- **Pauses still false-suspect.** A 4 s stop-the-world pause is
  indistinguishable from death: phi suspects during 5.29% of checks
  (legacy 5.99%) with the same 3 episodes, and a replica with a pause
  history that then dies is detected slower (3500 vs 2400 ms) because
  past pauses inflated the variance. `acceptable_pause_ms` can shift
  phi by a known pause budget, but choosing it is exactly the tuning
  phi was meant to avoid, and it delays every real detection by that
  budget.
- **Normal approximation on a non-normal process.** Inter-arrivals
  are modelled lognormal/pause/batched; the Gaussian tail behind phi
  understates heavy-tail gap probability, so phi = 8 is not literally
  "1 in 10^8" for a real replica. The threshold is a knob with a
  useful scale, not a calibrated probability.
- **Cold start is legacy.** Before `min_samples` inter-arrivals the
  detector is just the fixed timeout, so a replica that joins and
  dies quickly gets no benefit; seeding with a first-heartbeat
  estimate would import someone else's cadence assumption.
- **Heartbeat timing is observable.** A heartbeat channel reveals
  replica liveness/activity timing to whoever can see it; no
  anonymity or privacy property is claimed, and the cost/leakage of
  the heartbeat channel itself is not modelled.
- **Parameters are invented** (1 s cadence, σ values, pause length,
  batch size, threshold 8, floors, caps). One monitored replica, one
  observer, no correlated failures, no clock-skew scenario, and no
  interaction with circuit-breaker ejection or dispatch is modelled.

## Non-claims and gates

Seeded discrete-event emulation only. No WAN, 95%, ZK, or anonymity
claim, and no privacy percentage. Promotion requires a designed
authenticated heartbeat channel, a threshold/pause policy decision,
interaction design with circuit-breaker ejection and dispatch, and
measurement on two real hosts — hosts/cost and the ZK backend remain
Lucas's gates.
