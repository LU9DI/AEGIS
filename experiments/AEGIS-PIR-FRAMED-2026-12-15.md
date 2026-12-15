# PIR framed transport (2026-12-15, PR #156 branch) — PRE-REGISTERED

Choice vs sublinear/preprocessed PIR ADR: framed transport attacks the
measured remaining cost (server-side Python HTTP parsing/thread wakeup
per node + client header parsing; native answer is 0.14-0.17 ms of the
0.32-0.62 ms keep-alive p50, AEGIS-PIR-TRANSPORT-2026-12-15.md) with a
small, testable slice. A sublinear construction is a research/ADR
decision (preprocessing trust, update cost, 4-server XOR + ZK-parity
baseline interaction) — higher value long-term, not a minimal slice.

## Design (opt-in, lab transport only)

Fixed-size frames, no length field: 4-byte header (`AP` magic,
version 1, type 1=query / 2=answer) + payload whose size is fixed by
configuration on both sides (query = ceil(N/8) mask bytes, answer =
record_bytes). No attacker-controlled length => no allocation DoS
beyond the configured frame; any deviation is desync, fail closed.

- `PirFramedServer`: thread per connection, capped concurrent
  connections (excess closed immediately), per-read timeout, exact
  header + mask validation via `PirReferenceServer.answer`, close on
  any error with no error frame (no oracle), masks never logged.
- `PirFramedClient`: two distinct endpoints required, both masks
  dispatched in parallel via selector (as keep-alive client), exact
  header/length validation, unsolicited/trailing bytes fail closed,
  broken client never reused, masks never silently replayed/retried.
- Same masks, answers, wire payload sizes (+4 B header vs HTTP
  headers), model. Old modes unchanged.

## Hardening review vs pir_rpc (explicit non-goals)

This is NOT a pir_rpc replacement: no authentication, encryption,
MAC, nonce/replay window, rate limiting, TLS or hybrid-KEM envelope
(pir_rpc.py has all of those). It must only run inside an already
anonymous + authenticated channel. Residual risks, stated up front:
persistent connection links successive queries to one transport
session (same metadata limitation as keep-alive client); unauthenticated
peer can submit arbitrary masks (answer is a masked XOR, but query
flooding is only bounded by connection cap + timeouts); no
confidentiality/integrity on the wire itself. No ZK/verifiable/
anonymity claim; 4-server XOR + ZK-parity baseline and Byzantine
consensus untouched. Deployment beyond loopback/lab needs an explicit
decision (important, for Lucas/GPT), not this slice.

## Criterion registered BEFORE any measurement of this slice

- Fixture unchanged: N=10,000 records x 1 KiB, 200 samples, exact
  record asserted every sample, same bench script; two full runs,
  none discarded.
- PASS (integrate as speedup, opt-in only) iff in BOTH runs, same
  run/machine: `pir_native_framed` throughput >= 1.20x
  `pir_native_ka_http` throughput, byte-identical recovered records.
  (1.20x, not the 1.5x of earlier slices: HTTP parsing is only part
  of the remaining p50; answer + syscalls + wakeups remain.)
- Integral 95%-of-direct bar unchanged (throughput >= 0.95x direct
  AND p50 <= direct/0.95), reported against BOTH `direct_ka_http`
  and a new bench-local `direct_framed` (index-revealing baseline
  over the same framing, in the node process; not a library
  endpoint). Expected to still FAIL; no pass claim without both
  halves vs `direct_framed`.
- If criterion fails: record numbers, do not claim a speedup;
  integration then needs an explicit decision.

## Result (same day, shared CPU, loopback, N=10,000 x 1 KiB, 200 samples)

Two full bench runs, none discarded, exact record asserted every
sample, old modes re-measured same run:

- run1: pir_native_ka_http 1,620 req/s p50 0.393 ms ->
  pir_native_framed 2,518 req/s p50 0.323 ms = 1.55x ka.
  direct_framed 24,902 req/s p50 0.040 ms; direct_ka_http
  13,092 req/s p50 0.063 ms.
- run2: pir_native_ka_http 2,390 req/s p50 0.320 ms ->
  pir_native_framed 2,941 req/s p50 0.355 ms = 1.23x ka
  (throughput win from tail, p50 not better this run; shared-CPU
  noise is large, recorded as measured).
  direct_framed 42,201 req/s p50 0.022 ms; direct_ka_http
  4,681 req/s p50 0.067 ms (tail-inflated mean, p50 in line).

Criterion (>=1.20x pir_native_ka_http same run, both runs): PASS
(1.55x, 1.23x), opt-in integration as speedup justified; margin in
run2 is thin and should not be quoted as a stable ratio.

**95% bar still FAILED**, further in ratio terms against the
transport-matched framed direct: pir_native_framed is 0.10x/0.07x
direct_framed throughput, p50 ~8-16x direct_framed. Direct benefits
more from framing (one 8-byte index frame) than PIR (two parallel
1.25 KiB masks + native answer per node). Absolute PIR throughput
rose to ~2.5-2.9k req/s loopback; remaining p50 (~0.32-0.36 ms vs
0.14-0.17 ms answer) is syscalls, selector/thread wakeups and mask
generation/XOR in Python. Next attack: sublinear/preprocessed PIR
construction (ADR decision: preprocessing trust, updates, baseline
interaction) or native client/server loop; transport framing in
Python is near its floor. Session-linkage + unauthenticated-lab
limitations above apply to any deployment.

Tests: `PYTHONPATH=src:tests python3 -m unittest
test_pir_two_server` (see commit; +5 framed: exact fetch + one
connection per node, same-endpoint refusal, bad magic/version/
mask-bits closed with no reply, bad answer header fail-closed and
no reuse, connection cap + per-connection request bound; bench
smoke mode set updated).
