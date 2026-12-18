# Delivery-rate estimator gate (experiment, opt-in, default off)

The merged in-flight cap bounds in-flight bytes from an assumed
`mu_est`; nothing in the tree measures the bottleneck delivery rate
from the ACK stream. `experiments/native-dataplane/
delivery_rate_estimator.py` is a standalone ACK-rate sampling
estimator (declared simplification of Linux `tcp_rate`/RateSample,
not a port): per ACK group, `sample = acked_bytes /
max(ack_elapsed, send_elapsed)`, where `send_elapsed` counts the
send spacing before the first acked packet, so ACK compression
bounds the sample at the sender's pacing rate instead of exploding
it. Application-limited and retransmitted (ambiguous) samples are
excluded; the estimate is the max sample over a 500 ms window, or
`None` when no valid sample exists.

- Default `enabled=False` = legacy exact (nothing recorded, no
  estimate produced).
- Enabling requires `authenticated_ack=True`, fail-closed: a forged
  ACK stream is ACK compression weaponised and can inflate the
  estimate (and any cap derived from it) without bound. Unknown or
  duplicate packet ids, clock regression and invalid inputs raise,
  never clamp silently.
- No wiring into sender/RACK/TLP/pir_rpc, and no change to the
  in-flight cap: promotion needs a declared consumer for the
  estimate (cap, pacing, or both), an app-limited marking rule from
  the real sender, and real two-host measurement (Lucas gate:
  hosts/cost). Seeded emulation in the module is labelled non-WAN.
- Honest negatives (measured, see MANIFEST of the staging slice):
  the max filter picks jitter highs, so even in clean bulk the
  estimate is biased ~+22% in the model; after a capacity drop the
  stale max makes mean error worse than the legacy EWMA until the
  window expires; app-limited after a capacity drop is the worst
  case (stale overestimate, then `None` almost half the time).
  Burst (unpaced) sending defeats the send-elapsed bound, and the
  bound under compression is the pacing rate, not the bottleneck
  rate. Memory is O(unacked packets).
- Non-claims: no WAN, no 95%-of-surface, no ZK, no anonymity claim.
  Rate probing is observable on the wire; this is not a cover
  mechanism.
