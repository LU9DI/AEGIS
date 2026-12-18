# Path migration + anti-amplification gate (experiment, not WAN)

Status: opt-in experiment only. Nothing in the sender, RACK/TLP, PRR,
SACK or `pir_rpc` imports `path_migration_guard.py`. Default
`enabled=False` is the labelled legacy baseline: connection bound to
its validated address, packets from any other address dropped, no
challenge ever sent, NAT rebinding stalls until idle timeout + full
re-handshake. That baseline is a model assumption, not a verified
description of current wire behaviour.

## Gap

At base `87ac3b7` migration/anti-amplification appear only as future
QUIC test items (`AEGIS_V0.23.0_ARCHITECTURE_DECISIONS.md` item 3,
`NATIVE-DATAPLANE-95.md` QUIC row); `path.valid` has 0 hits in
src/docs/experiments and no queued slice covers it. On the redesigned
1-hop bulk path: (a) a client whose NAT rebinds or who switches access
network loses the session mid-transfer; (b) a relay answering an
unvalidated source address is a reflection amplifier toward a spoofed
victim.

## Mechanism (RFC 9000 §8/§9 spirit, adapted — not QUIC)

- Packet from a non-validated address never moves the connection and
  never interrupts the validated flow (spoof cannot cut/steal it); it
  may trigger one challenge token to the candidate.
- Token = truncated `HMAC-SHA256(session_key, conn_id|candidate|counter)`;
  validation = exact echo from the candidate before expiry, single-use.
  Enabling without a ≥16-byte session key is refused (fail-closed).
- Anti-amplification: bytes sent to an unvalidated candidate (challenge
  included) ≤ 3× bytes received from it; factor >3 refused in config.
  No code path sends bulk to an unvalidated address.
- Challenge issuance rate-limited (min interval, cap/window), one
  pending candidate at a time.
- Congestion response per RFC 9000 §9.4: port-only (NAT rebinding)
  retains cwnd/RTT; address change resets cwnd to `initial_window`
  (default 10 segments) and flags RTT-estimator reset.

## Evidence (seeded paired emulation, NOT WAN)

Seed 20261218, 4,000 trials, same draws both arms; premises labelled
in `paired_model` (remaining 200–2,000 segments, cwnd0 16–64, legacy
stall U(5,20)+2 RTT and cwnd=1 regrowth, guard validation round capped
at 3 segments by the amplification budget, 5% challenge loss):

- Port-only rebinding (n=2,233): completion 41.924 → 23.212 RTT
  (−44.6%), p50 41.627 → 23.0.
- Address change (n=1,165): 41.710 → 24.216 RTT (−41.9%), p50
  41.834 → 24.0. Gain smaller than port-only: cwnd reset is real cost.
- Spoofed source (n=602): bytes toward victim 12,000 → 256 (−97.9%)
  under the labelled naive-responder premise (1,200 B per spoofed
  packet vs ≤4 rate-limited 64 B challenges).

Sensitivity (same model, alternate premises): if legacy instead
resumes fast (1 RTT, cwnd=10), means are legacy 24.99 vs port 22.96 /
address 24.11 RTT — most of the headline gain is the stall premise,
not the mechanism. Treat the headline as an upper bound tied to the
labelled legacy assumption.

## Honest negatives / non-claims

- No migration event → exactly zero gain; mechanism is idle state.
- Validation RTT throttles bulk to the amplification budget (3
  segments when the client only sent one packet).
- Address migration still pays slow-start regrowth from the initial
  window; retaining cwnd on an unknown path was rejected as overshoot.
- Spoofed source still elicits bounded challenge traffic toward the
  victim (256 B in the model) — bounded, not zero; rate limiting also
  delays a legitimate migration that follows spoof noise.
- Migration reveals the client's new address to the relay; it is an
  availability/anti-reflection mechanism, not an anonymity one.
- No WAN, 95%, ZK or anonymity claim. WAN hosts/cost and any wiring
  into sender/`pir_rpc` remain Lucas gates; promotion needs a real
  NAT-rebinding test on two hosts, not this emulation.
