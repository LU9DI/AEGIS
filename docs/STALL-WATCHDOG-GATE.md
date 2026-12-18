# Stall watchdog gate (opt-in, not wired)

Status: experiment, default **off** = exact legacy. No wiring in the
sender, RACK/TLP, path migration or `pir_rpc`. No WAN, 95%, ZK or
anonymity claim. Hosts/cost for any two-host measurement and the ZK
backend remain Lucas's gates.

## Gap

Every timer in the queue is bounded except the total one:

- RTO estimation (night11) schedules the *next* retransmit; under
  exponential backoff, "declare the connection dead" happens only at
  retry-count give-up — minutes later on a blackholed path.
- F-RTO (night19) undoes a spurious timeout; it does not bound a real
  one. Zero-window persist probes (night23) handle a closed receive
  window, keepalive handles NAT idle, and path migration (night20)
  validates a *new* path — nothing decides the old one is dead.
- Result: a blackholed relay/bulk connection parks its data and slot
  for the full backoff ladder before failover can even start.

This is the role `TCP_USER_TIMEOUT` plays on Linux. The module
(`experiments/native-dataplane/stall_watchdog.py`) is a clean-room
decision function in that spirit, not a port, and sends nothing.

## Design

- **Progress = cumulative ACK advance.** SACK-only progress is weak
  evidence (the cumulative hole is what is stuck): it extends the
  deadline by half a base deadline per event, capped at one full base
  deadline of total extension since the last cumulative advance, so a
  SACK trickle cannot keep a dead connection alive forever.
- **Deadline fixed at arm/progress time:**
  `clamp(multiplier * RTO, floor_s, cap_s)`, defaults 20×, 15 s, 60 s.
  A growing RTO during the outage does not extend it — that is the
  point of the bound. The 15 s floor is a model result, not a guess
  (see below).
- **Abort requires sender effort:** at least `min_attempts` (3)
  retransmit/probe attempts since the last progress. Past the
  deadline with fewer attempts the verdict is `starved_sender`, never
  abort — the sender failing to try is not path death.
- **Never abort the innocent:** idle/app-limited/closed connections
  are disarmed; a legitimate zero receive window suspends the
  watchdog with remaining time preserved (persist probing is
  night23). Suspension is unbounded unless the operator sets
  `max_suspend_s`: a receiver holding its window shut is a policy
  question, and this gate deliberately does not answer it by default.
- **`warn` at half the deadline** so the caller may start path
  validation (night20) before the abort verdict; the module itself
  sends nothing.
- **Abort is latched.** Late progress is counted and ignored, never
  resurrecting a connection the caller may have failed over from.
- **Fail-closed:** enabling requires `authenticated_ack=True`, and
  every progress event must itself be authenticated. A forged ACK
  resetting the deadline would defeat blackhole detection; forged
  SACK would buy extension budget. Invalid config/inputs and clock
  regression raise `ValueError`.

## Paired seeded emulation (labelled model, not WAN)

Seed 20261218, 4,000 trials, identical draws in both arms. RTO
lognormal (median 300 ms, σ 0.5); both arms share the retransmit
attempt schedule it implies (initial interval = RTO, doubling, 60 s
cap), so backoff quantisation is charged to the watchdog too. Legacy
= retry-count give-up (labelled assumption). Transient outages
lognormal; a false abort is an outage outlasting the abort time that
would have recovered.

| Arm | Detect permanent (mean / p95) | False abort, outage median 2 s | False abort, outage median 8 s | False abort, alive progress gaps |
|---|---|---|---|---|
| Legacy, 15 retries | 497 s / 566 s | — | — | — |
| Legacy, 6 retries (sensitivity) | 21 s / 43 s | — | — | — |
| Watchdog 5×RTO, floor 2 s | 3.2 s / 4.7 s | 33.6% | 86.6% | 1.10% |
| Watchdog 20×RTO, floor 5 s | 11.0 s / 21.0 s | 6.8% | 41.6% | 0.05% |
| **Watchdog 20×RTO, floor 15 s (default)** | **21.9 s / 29.4 s** | **1.2%** | **12.7%** | **0%** |
| Watchdog 20×RTO, floor 30 s | 43.3 s / 58.2 s | 0.03% | 2.2% | 0% |

Guards (deterministic): idle after 1 h → `disarmed`; zero window
after 1 h → `suspended`; SACK trickle every 2 s with cumulative
stuck → abort at 30 s (9 extensions granted, then refused at the
cap), bounded as designed.

## Honest negatives

- **The headline is mostly the legacy premise.** Against a 6-retry
  legacy (21 s mean), the default watchdog (21.9 s) detects no
  faster at all; its value there is a *bounded, explicit* deadline
  plus the warn stage, not speed. Against 15 retries it is ~23×
  faster. Which legacy AEGIS actually has must be verified in the
  sender before any promotion claim.
- **False aborts are the price, and they are not small.** Even the
  default floor aborts 12.7% of hard transient outages that would
  have recovered; a 5 s floor aborts 41.6%. Each false abort costs a
  re-dial, handshake and slow start from cwnd=1 — none of that cost
  is in the model, and on a relay it may also cost the circuit.
- **Outage distribution is invented.** Lognormal medians 2 s/8 s are
  labelled assumptions; mobile handover, congestion collapse and
  receiver stalls have different tails, and the right floor depends
  entirely on the real tail.
- **Abort ≠ recovery.** The watchdog declares death; failover policy,
  cwnd/state preservation and peer notification are the caller's and
  do not exist yet. Wiring it without them just converts stalls into
  disconnects.
- **Zero-window suspension is a deliberate hole** (unbounded by
  default): a stuck/malicious receiver can park the connection
  forever, exactly as today. `max_suspend_s` exists but choosing it
  is operator policy.
- Mean stall under transient outage barely moves (2.9–3.3 s across
  arms at median 2 s): for outages that recover, the watchdog buys
  almost nothing. It only pays on permanent blackholes.

## Promotion criteria

1. Verify the real legacy give-up behaviour in the sender (retry
   count, backoff cap) — the benefit case depends on it.
2. Wire opt-in behind authenticated ACK progress only, with a
   declared failover policy for the `abort` verdict and `warn`
   feeding path validation, not silent disconnect.
3. Pick `floor_s` from a measured outage/progress-gap distribution
   on real paths, with an explicit false-abort budget; re-run this
   model with that distribution.
4. Two-host measurement of blackhole detection and false aborts
   under handover/congestion (hosts/cost = Lucas's gate).

## Non-claims

Emulation only. No WAN measurement, no 95% claim, no ZK, no
anonymity claim (aborting and re-dialling may itself be a timing
signal; not modelled). PIR remains discovery/control only; bulk
stays 1-hop.
