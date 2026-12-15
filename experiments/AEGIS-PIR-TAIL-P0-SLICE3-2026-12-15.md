# AEGIS PIR P0 slice 3 pre-registration: p95 tail diagnosis (2026-12-15, PR #156)

Status: DESIGN + PRE-REGISTRATION ONLY. No clone code executed for
this slice (awaiting Lucas release), no library/wire/model/surface
change, nothing adopted. Baseline preserved: 4 servers, XOR, ZK
parity proof still open, integral 95%-of-direct bar FAILED and
unchanged, no metric/surface swap. Standing hint design remains
IT backup-swap single-sided (down 8, flag off); mPPRS greedy
(down 6, threshold-1) NOT adopted, pending HOF-20261215-11.
This slice is the next routine P0 step named in
AEGIS-PIR-TRANSPORT-P0-2026-12-15.md slice 2: explain the PIR
p95 tail before any queue/QUIC commitment.

## Analytical closure from slice 2 data (no new measurement)

Slice 2 medians (64 records/round, 20 ms RTT) fit, per round:
PIR round_ms ~= 20.9 + 0.19*d; direct round_ms ~= 20.5 + 0.013*d
(d = depth; residuals <0.4 ms at d>=8, both runs). Consequences,
stated before slice 3 so they cannot be re-litigated post hoc:

1. Depth raises absolute PIR throughput but PIR/direct falls
   monotonically in d toward the per-query service ratio
   0.013/0.19 ~= 0.068, matching the independent loopback batch8
   ratio 0.069. No depth reaches 0.95; d1 ratio 0.98 is
   RTT-dominated and is NOT a 95% pass.
2. The slice 2 PIR tail (d8 round p95 384/198 ms vs p50
   179/180 ms; direct p95 ~= p50) is an excess of ~20-200 ms,
   i.e. 100-1000x the 0.19 ms/query service term. It cannot be
   the answer scan; it is a scheduling/queueing/wakeup term.
   Fixing it improves tail latency and stall retention only;
   it does not close the 95% gap (sublinear hints remain the
   only IT path, decision pending).

## Hypotheses, ranked before instrumentation

H1 client mask/reconstruct path serializes under depth (GIL /
single-threaded completion handling): excess concentrated in
client-side stage timestamps, grows with d.
H2 node threading/wakeup: excess in node accept/answer-start
gap, present at d8, weak d dependence.
H3 delay-proxy chunk coalescing / head-of-line: excess in proxy
forwarding gap, also visible (smaller) in direct control.
H4 OS scheduling under loadavg ~1.5: excess uncorrelated with
stage, correlated with load spikes; direct control tails too
in the same rounds.

## Pre-registered measurement (run only after clone release)

Fixture identical to slice 2: N=10,000x1KiB, native width-5
nodes as separate processes, delay proxy 10 ms/direction in
front of PIR nodes and direct_framed alike, exact record
asserted every fetch, loadavg recorded, order rotated, two
full runs, none discarded. Depths {8,32}, PIR and direct,
200 measured rounds + 5 warmup per variant per run (64
records/round; n=200 gives p95 from the top 10 rounds).
Instrumentation: bench-local monotonic timestamps only
(client send-complete, first-byte, last-byte, reconstruct-done;
proxy in/out per chunk; node receive/answer-start/answer-done
via existing counters if exposed, else proxy-side gaps only —
no library change in this slice). Overhead control: one
uninstrumented d8 PIR block per run; instrumentation is valid
only if its median round time shifts <=5% vs that block.

PASS (diagnosis) iff in BOTH runs: (a) tail reproduced —
PIR d8 p95/p50 >= 1.30 while direct d8 p95/p50 <= 1.10; and
(b) attribution — one named stage (H1/H2/H3) accounts for
>=80% of the excess (round time minus run p50) in >=90% of
PIR tail rounds (rounds above p90), same stage both runs.
FAIL/inconclusive otherwise, reported as-is; H4 is the verdict
if direct tails in the same rounds and no stage dominates.
No fix is claimed in this slice. A follow-up fix slice needs
its own pre-registration with bar: PIR d8 p95 reduced >=50%
vs this slice's p95 in both runs, median regression <=5%,
exactness 100%, wire bytes/record unchanged, 95% still FAILED
unless the integral bar itself is met on the declared surface.

Reported regardless: per-stage p50/p95/max, tail-round table,
stall retention at d8/d32 (same seeded injector as slice 2),
CPU/RSS deltas, loadavg. Limitations unchanged: fixed-delay
loopback, app-level stall is not packet loss, batch
size/timing visibility and session linkage apply, single-fetch
surface untouched, ZK parity and hint-model decisions open.
