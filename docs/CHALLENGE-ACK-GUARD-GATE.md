# Challenge-ACK guard gate (opt-in, default off)

Standalone experiment: `experiments/native-dataplane/challenge_ack_guard.py`.
No wiring into sender/`pir_rpc`; default `off` reproduces the legacy
model exactly (any in-window RST/SYN honoured, no challenges).

## Gap

The queue authenticates ACKs (HMAC) and RTT samples (Ed25519),
rotates connection IDs (night25) and windows replay (compact
framing), but nothing validates unauthenticated control segments.
A blind off-path RST/SYN whose seq merely lands in the receive
window is honoured in the legacy model: with a 1 MiB window,
~4096 guesses on average kill a connection the attacker cannot see.

## Design (RFC 5961 spirit, clean-room, not TCP, not crypto)

- RST/SYN accepted only at exact `seq == rcv_nxt` (serial arithmetic
  mod 2^32). In-window non-exact: drop + challenge ACK carrying
  `ack = rcv_nxt`. Out-of-window: silent drop by default
  (`challenge_out_of_window` opt-in).
- ACK of unsent data or regressing below `snd_una`: drop +
  challenge, never applied (blind window-shrink).
- Challenge ACKs token-bucket rate-limited (default 10/s, burst 1)
  so a spoofed source cannot turn the endpoint into a reflector.
- Fail-closed: invalid window/rate, unknown segment kind, clock
  regression raise `ValueError`.

## Evidence (seeded paired model, not WAN)

Seed 20261218, 2000 trials, 10000 blind guesses/trial, identical
streams per arm; in-window count drawn as its exact Binomial
distribution (exact-hit coupling approximation declared in code).

| Window | Legacy kill | Guard off-path | Guard on-path |
|---|---|---|---|
| 64 KiB | 0.1435 | 0.0 | 0.1435 |
| 1 MiB | 0.915 | 0.0 | 0.915 |
| 16 MiB | 1.0 | 0.0 | 1.0 |

Reflection: 1000 spoofed in-window RSTs in 1 s produced 10
challenges (991 suppressed).

## Honest negatives / non-claims

- **On-path attacker: guard buys only +1 packet.** The challenge ACK
  reveals `rcv_nxt` to whoever observes the reply (measured:
  on-path kill rate = legacy). On-path attackers already see seq in
  legitimate traffic; value is strictly off-path. No claim otherwise.
- **Redundant where AEAD + authenticated control already enforced:**
  forged segments fail authentication before this guard. It covers
  only the unauthenticated control/demux path.
- **Rate limit hurts the legitimate peer under flood:** a legit
  non-exact RST during a spoofed flood gets no challenge and must
  retry (exact RST still accepted immediately, measured).
- Legit peer whose RST seq is stale (data arrived since) now needs
  a challenge round-trip instead of instant teardown.
- Model is blind-guess arithmetic only: no WAN/netem, no claim
  WAN/95%/ZK/anonymity. Hosts/cost/ZK remain Lucas's gates.
  Promotion requires deciding which connections run unauthenticated
  control at all, and challenge rate vs legit-retry latency on a
  real deployment.
