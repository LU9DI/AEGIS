# PIR framed client overhead (2026-12-15, PR #156 branch) — PRE-REGISTERED

## Why this slice

Kernel v2 left framed single-fetch p50 ~0.27 ms around a ~0.09 ms
native answer (AEGIS-PIR-NATIVE-V2-2026-12-15.md): the residual is
wakeups/syscalls/Python framing, so this slice attacks only that,
with identical masks/wire/answers/model (4-server XOR + ZK-parity
baseline, Byzantine consensus, width 5 all untouched; no
sublinear/preprocessing model change — that stays a Lucas decision):

1. `_ka_send_all` called `select()` for writability before every
   send, although a persistent loopback/LAN socket is almost always
   writable: try the nonblocking send first, fall back to the exact
   old select loop only on would-block/partial. One syscall and the
   select list/set construction removed per fetch (framed and
   keep-alive HTTP share this helper).
2. Framed answer read (`count == 1`): `recv_into` a preallocated
   per-connection buffer (+1 byte so trailing bytes still fail
   closed exactly as before) instead of recv->bytearray append->
   slice copies; bodies handed to the XOR as memoryviews.
   `fetch_many` (count > 1) keeps the previous path unchanged.
3. `make_query_pair` instantiated `secrets.SystemRandom()` per
   query; reuse one module-level instance. It is stateless and
   OS-backed, so every mask is still fresh OS randomness — no
   distribution/security change, no pooled-mask default.

Server side deliberately unchanged so the A/B attributes the whole
effect to the client path.

## Criterion registered BEFORE any measurement of this slice

- Fixture unchanged: N=10,000 x 1 KiB, native width-5 nodes as
  separate processes, loopback, exact record asserted every fetch.
- Primary: interleaved A/B in one run — old client fetch (harness
  copy of the pre-slice send/read/mask code in
  `experiments/bench_framed_overhead_ab.py`) vs new library fetch,
  alternating order per round, two clients against the same two
  nodes, n=400 fetches per variant per run, two full runs, none
  discarded. PASS iff new median p50 <= old median / 1.03 in BOTH
  runs. Shared-CPU contention is expected; interleaving is the
  mitigation and load is recorded, not used to discard runs.
- Secondary (reported, not pass/fail): `direct_framed` on the same
  framing/transport in the same harness; the integral
  95%-of-direct single-fetch bar is unchanged and expected to still
  FAIL — no 95% claim either way.
- If criterion fails: record numbers, revert the library changes
  (keep only this doc + harness), no speedup claimed.

## Result (same day, loopback, N=10,000 x 1 KiB, width 5)

`PYTHONPATH=src python3 experiments/bench_framed_overhead_ab.py`,
loadavg 2.46/1.77/1.28 at start (shared CPU, other project slices
running; recorded, runs not discarded):

- run1: old p50 0.1924 ms -> new 0.1868 ms = 1.0299x
- run2: old p50 0.2359 ms -> new 0.2831 ms = 0.8331x
- `direct_framed` p50 0.0223 / 0.0218 ms same harness; new PIR is
  8.4-13.0x direct p50. 95%-of-direct bar: still **FAILED**.

Criterion (>=1.03x both runs): **FAILED**. Per the pre-registration
the library changes were reverted (src/tests back to the pre-slice
state; this doc + harness kept as the record — after the revert the
harness "old" path equals the library path, so it now only serves
to re-test a re-proposed slice). No speedup claimed. The targeted
Python/syscall copies are not a proven bottleneck at this
granularity: run-to-run p50 swings (~0.19-0.28 ms) under contention
swamp the removed select/copies, and the residual is dominated by
process wakeups/scheduling plus the answer scan itself.

Arithmetic bound that closes this line of attack: the native answer
alone is ~0.09 ms (kernel v2 doc) vs `direct_framed` total p50
~0.022 ms, i.e. even with zero Python/syscall overhead a
single-fetch O(N)-scan PIR cannot reach p50 <= direct/0.95
(~0.023 ms) at this fixture. The next step is therefore not more
framing micro-optimization but the documented
sublinear/preprocessing proposal
(`AEGIS-PIR-SUBLINEAR-PROPOSAL-2026-12-15.md`), whose model/surface
choices are Lucas decisions, not taken here.

Tests: targeted framed/batch/send-first tests passed before the
revert (10 tests OK); after the revert,
`PYTHONPATH=src python3 -m unittest tests.test_pir_two_server`
OK (45 tests) on the committed tree.
