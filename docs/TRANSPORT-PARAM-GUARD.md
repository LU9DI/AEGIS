# Transport parameter sanity guard (opt-in, experiment)

Status: experiment, default `off`, no wiring. Decision/accounting only —
`experiments/native-dataplane/transport_param_guard.py` validates
already-decoded integer `(param_id, value)` pairs supplied by the caller from
an authenticated handshake transcript. No wire format, no I/O, no crypto.

## Why

Peer-advertised transport limits feed allocation, timers and shift
arithmetic. Individually decodable values can still be operationally
poisonous: `max_ack_delay` in seconds (ACK stall), `ack_delay_exponent`
large enough to overflow shift math, `max_udp_payload_size` below the
minimum datagram, `active_connection_id_limit` below the protocol floor,
stream credit with zero connection credit (deadlock by construction), or a
duplicated parameter id where first-vs-last-wins differs across stacks.

## Behaviour

- `off` (default): exact legacy — accept everything, validate nothing, no
  counters.
- Enabling requires `authenticated_control=True` (construction fail-closed);
  each evaluation requires `authenticated_transcript=True`, otherwise the
  parameters are rejected as `unauthenticated_params` — never a silent
  legacy fallback.
- Unknown ids and reserved GREASE-style ids (`31*N + 27`) are ignored and
  counted, never an error (extensibility).
- Known ids are range-checked (payload 1200–65527 by default, ack-delay
  exponent ≤ 20, max ack delay < 2^14 and under an operator cap, CID limit
  ≥ 2, stream counts ≤ 2^60, flag params 0/1) and cross-checked
  (stream credit/streams require non-zero connection credit; a non-zero
  `max_datagram_frame_size` must fit a minimum datagram).
- Absent known ids get protocol-style defaults in the returned `effective`
  map; rejection returns all reasons, not just the first.
- Operator policy (floors/caps, e.g. `min_initial_max_data`) defaults
  permissive: a legitimately tiny peer is rejected only if the operator
  asked for that floor.
- Malformed input (bool/non-int/negative/over-varint, non-pair entries)
  raises `ValueError` with counters untouched. Nothing is clamped or
  repaired. Not thread-safe; the caller serializes.

## Non-claims

Seeded emulation of the decision rule only. No WAN/host measurement, no
95%/ZK/anonymity claim. Any wiring (real handshake integration, production
floors/caps, what rejection does to the connection) is a separate decision;
hosts/cost remain Lucas's gate.
