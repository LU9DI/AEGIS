# Appropriate Byte Counting cwnd gate (experiment, not wired)

Status: opt-in model only. Nothing in the sender, ACK decimation, SACK,
RACK/TLP, PRR or `pir_rpc` imports
`experiments/native-dataplane/abc_cwnd.py`. Default `enabled=False` is the
labelled legacy baseline: cwnd grows per ACK *count* (slow start `+1 SMSS`
per ACK; congestion avoidance `+SMSS²/cwnd` per ACK — the
`cwnd += 1/cwnd` segments form in `aqm_codel.py`), regardless of bytes
acknowledged. That baseline is a model assumption, not a verified
description of current wire behaviour.
`appropriate.byte|byte.counting|bytes_acked` = 0 occurrences in the local
checkout src/docs/experiments and in queued night manifests at base
`87ac3b7`; ECN/DCTCP and PLPMTUD were discarded as already existing.

## Why

Merged aggregated/range SACK and the queued ACK-decimation slice
(night15) deliberately reduce ACK frequency. Under per-ACK-count growth
that silently slows cwnd growth per RTT by roughly the decimation factor.
Conversely, a receiver splitting one segment's ACK into many tiny ACKs
inflates slow start well beyond one window per RTT (ACK splitting).
ABC (RFC 3465-style) grows cwnd by bytes acknowledged:

- Slow start (`cwnd < ssthresh`): `increase = min(bytes_acked, L·SMSS)`,
  `L = 2`.
- Congestion avoidance: `increase = SMSS · bytes_acked / cwnd`
  (one SMSS per window ACKed, independent of ACK frequency).
- App-limited ACKs grow nothing in ABC mode (unused growth only becomes a
  later burst; cf. cwnd restart validation, night13).
- Duplicate ACKs (`bytes_acked = 0`) never grow cwnd in either mode.
- `max_cwnd_bytes` is a hard cap.

Fail-closed: enabling requires `authenticated_ack=True` (`bytes_acked`
drives cwnd; a forged ACK stream is a window-inflation oracle — intended
source is the merged ACK-HMAC channel). `bytes_acked` above the
outstanding flight, negative/non-integer counts, `L > 2`, or invalid
config raise `ValueError`; nothing falls back to a larger increase.

## Evidence (seeded emulation, not WAN)

Seed 20261218, 2,000 paired trials, RTT-round model (flight = ⌊cwnd⌋,
ACKs partition the flight; same per-round `ack_every ∈ {1,2,4,8}` trace
both arms). Slow start 10→256 segments; congestion avoidance from 64
segments (ssthresh 32) over 20 rounds:

| metric (p50) | legacy per-ACK | ABC per-byte |
|---|---|---|
| slow-start rounds to 256 seg | 9 (p95 13) | 7 (p95 9) |
| CA cwnd after 20 rounds (seg) | 73.3 | 83.7 |

Fixed `ack_every`, slow start 10→256: factor 1 — both 5 rounds; 2 —
legacy 8, ABC 5; 4 — legacy 14, ABC 8; 8 — legacy 26, ABC 14.
ACK splitting ×8: legacy overshoots to 810 segments in 2 rounds, ABC
doubles exactly (320 segments, 5 rounds).

Honest negatives: with decimation factor > L (4 or 8), ABC slow start is
still well short of the ACK-per-segment ideal (8/14 vs 5 rounds) — the
`L = 2` cap trades ramp speed for burst/attack bounds. ABC's per-ACK
increase reaches 2 segments vs legacy's 1, i.e. burstier release that
relies on the already-merged pacing. With ACK-per-segment in congestion
avoidance ABC is identical to legacy (no gain). App-limited no-growth
slows the ramp if the app-limited signal is mislabelled. Parameters are
stated assumptions, not measurements.

## Non-claims / gates

No WAN, 95%, ZK or anonymity claim. Interaction with ACK decimation
(night15), HyStart++ exit (night14), PRR recovery (night16), pacing
quantum and the authenticated-ACK channel must be arbitrated before any
wiring. Hosts/cost for WAN and the ZK backend remain Lucas's gates,
untouched.
