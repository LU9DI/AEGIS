# PIR transport/client overhead (2026-12-15, PR #156 branch) — PRE-REGISTERED

Context: native answer is 0.14-0.17 ms of the 1.12-1.21 ms two-node
p50 (see AEGIS-PIR-NATIVE-ANSWER-2026-12-15.md); per-request TCP
connect/close, server thread spawn, HTTP parsing and client
ThreadPool wakeups dominate. This slice attacks transport/client
only — same masks, wire payload sizes, answers, model. No
ZK/verifiable/anonymity claim; 4-server XOR + ZK-parity baseline
and Byzantine consensus untouched.

Change planned: opt-in persistent HTTP/1.1 keep-alive client
(one reused connection per node, single-threaded selector dispatch
of both queries in parallel, strict status/Content-Length/exact
answer-length validation, fail closed, no silent retry that could
replay a mask). Bench gains `pir_native_ka_http` plus a fair
`direct_ka_http` (direct GET over the same keep-alive transport),
so the 95% bar is judged keep-alive vs keep-alive, not against a
deliberately slower direct baseline. Old modes unchanged.

Privacy limitation, stated up front: a persistent connection links
successive queries to one transport session (metadata). Masks stay
individually uniform, but deployment requires an already-anonymous
persistent channel (e.g. a circuit) or explicit acceptance of
session linkage. This is a transport-cost measurement, not a
privacy improvement.

Criterion registered BEFORE any measurement of this slice:
- Fixture unchanged: N=10,000 records x 1 KiB, 200 samples,
  exact record asserted every sample, same bench script.
- PASS (integrate, opt-in only) iff, same run/machine:
  `pir_native_ka_http` throughput >= 1.5x `pir_native_http`
  throughput, with byte-identical recovered records.
- The integral 95%-of-direct bar (throughput >= 0.95x direct AND
  p50 <= direct/0.95) is unchanged and reported against BOTH
  direct_http_single and direct_ka_http; expected to still FAIL;
  no pass claim without both halves vs the keep-alive direct.
- If criterion fails: record numbers, do not integrate as a
  claimed speedup.

## Result (same day, shared CPU, loopback, N=10,000 x 1 KiB, 200 samples)

Before (bench at 27be828, this session): direct 634 req/s p50
0.675 ms; pir_native_http 393 req/s p50 1.276 ms (0.620x direct).

After, two full bench runs, none discarded (exact record asserted
every sample; old modes re-measured same run):
- run1: pir_native_http 260 req/s p50 1.529 ms ->
  pir_native_ka_http 730 req/s p50 0.615 ms = 2.81x native.
  direct_ka_http 2,533 req/s p50 0.065 ms.
- run2: pir_native_http 296 req/s p50 2.269 ms ->
  pir_native_ka_http 1,184 req/s p50 0.324 ms = 3.99x native.
  direct_ka_http 10,479 req/s p50 0.073 ms (run1 direct_ka mean
  was tail-inflated under shared-CPU contention; both recorded).

Criterion (>=1.5x pir_native_http same run): PASS both runs.

**95% bar still FAILED**, and honestly further in ratio terms
against the transport-matched baseline: pir_native_ka is
0.29x/0.11x direct_ka throughput, p50 ~5-9x direct_ka. Direct
benefits more from keep-alive (one trivial GET) than PIR (two
parallel 1.25 KiB masks + native answer + Python HTTP parsing on
both nodes). Absolute PIR latency fell ~2.5-7x; the remaining
p50 (0.32-0.62 ms vs 0.14-0.17 ms answer) is dominated by
server-side Python HTTP parsing/thread wakeup per node and
client select/syscalls. Next attack: minimal framed server
transport in the library (wire change, needs its own
pre-registration + hardening review vs pir_rpc) or a
sublinear/preprocessed PIR construction. Session-linkage
limitation above applies to any deployment of this client.

Tests: `PYTHONPATH=src:tests python3 -m unittest
test_pir_two_server` OK (37 tests; +3 keep-alive: exact fetch +
one connection per node across 5 fetches, same-endpoint refusal,
bad Content-Length fail-closed and no reuse; bench smoke mode
set updated).
