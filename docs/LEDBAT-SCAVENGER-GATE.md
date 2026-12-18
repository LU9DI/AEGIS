# LEDBAT scavenger gate (experiment, opt-in, default off)

Background bulk on a relay (dataset/index sync, pre-positioning,
maintenance) should not compete as an equal with foreground user traffic.
`experiments/native-dataplane/ledbat_scavenger.py` is a standalone
LEDBAT-style (RFC 6817) delay-based scavenger controller for that
background class only: base delay = minimum RTT over a sliding window,
queuing delay = RTT − base, `cwnd += (1/TARGET) · (TARGET − queuing) ·
acked / cwnd`, loss halves cwnd, slow start exits once queuing reaches
half the target.

- Default `enabled=False` = legacy exact (no adjustment computed).
- Enabling requires `authenticated_ack=True`, fail-closed: RTT samples
  drive cwnd, so unauthenticated ACKs could poison the base-delay
  estimate and stop the scavenger yielding. Invalid samples and clock
  regression raise, never clamp silently.
- No wiring into sender/RACK/TLP/pir_rpc. Promotion needs a declared
  design for which traffic class is "background", plus real two-host
  measurement (Lucas gate: hosts/cost). Seeded emulation in the module
  is labelled non-WAN.
- Honest negatives (measured, see MANIFEST of the staging slice):
  against bulk AIMD foreground the scavenger shifts throughput share
  but does **not** reduce queuing delay (foreground refills the queue);
  alone it deliberately holds a standing queue near the target;
  base-delay drift after a route change starves it until the min
  window expires; latecomer base-delay pollution is a known LEDBAT
  weakness the current model does not sustain (min filter recovers
  when the queue drains), so no immunity is claimed.
- Non-claims: no WAN, no 95%-of-surface, no ZK, no anonymity claim.
  Yielding behaviour is observable on the wire and identifies the
  background class as such; it is not a cover/anonymity mechanism.
