# Full-AEAD RTT/loss condition for the 95% velocity claim (GPT review of #188)

2026-12-16. Condition executed: **complete nested AES-256-GCM seal+open
(tag verified at every hop — unlike the C arm in NATIVE-DATAPLANE-95.md,
which omitted verify), paired direct-vs-AEGIS, with RTT, window and loss
emulation.** No deployment, no anonymity claim for direct/1-hop bulk,
PIR kept as control/discovery plane only (Pirex-style reference, not
integrated), cache hit/miss reported separately.

## Method / limits

- Clean-room prototypes in `experiments/native-dataplane/`
  (`aegis-aead-wan-bench.go`, `aegis-aead-bench.py`, `rust/`), not repo
  code paths; isolated, no secrets, synthetic payloads.
- Host: shared 1.5-CPU VM, other agents running — direct loopback swung
  23.4 → 3.2 Gb/s between campaigns. **Absolute loopback numbers are
  noise; paired capped arms are the result.** Median of 5, warmup kept
  out, integrity = AEAD tag verify per frame per hop + byte count.
- WAN emulation is userspace (no CAP_NET_ADMIN/netem on this VM):
  sender token-bucket rate cap on both arms; RTT via ACK delay
  (25 ms ≈ 50 ms RTT) + in-flight window; loss via deterministic
  10% ACK-drop stalling the window. Labelled emulation, **not** real
  WAN and not netem. Real-WAN/netem campaign on operator hosts remains
  the open gate.

## Results (paired)

Gate A throughput ≥95% of direct, Gate B latency ≤1.05×, Gate C
privacy/integrity 100% (tag verify, no plaintext at relays, hit/miss
separated).

| Arm | Direct | AEGIS | % direct | Gate A |
|---|---:|---:|---:|---|
| Go shaped 100 Mb/s, AEAD 3-hop 64K | 96 | 96 | 100% | pass |
| Go shaped 400 Mb/s, AEAD 3-hop | 336 | 315–339 | 94–101% | borderline |
| Go shaped 1000 Mb/s, AEAD 3-hop | 667–988 | 330–622 | 50–63% | fail |
| Go 100 Mb/s + 50 ms RTT, win 1 MiB, AEAD 3-hop | 96 | 93 | 96.9% | pass |
| Go 100 Mb/s + 50 ms RTT, win 1 MiB, AEAD 1-hop | 96 | 96 | 100% | pass |
| Go 50 ms RTT, win 256K, AEAD 3-hop | 41 | 42 | 102% | pass (window-bound) |
| Go 50 ms RTT, win 1 MiB, AEAD 3-hop | 135 | 108 | 80% | fail (CPU contention) |
| Go 50 ms RTT, win 1 MiB, AEAD 1-hop | 135 | 128 | 94.8% | borderline |
| Go 50 ms RTT + 10% ACK-drop, win 1 MiB, AEAD 3-hop | 135 | 95 | 70% | fail |
| Go 50 ms RTT + 10% ACK-drop, AEAD 1-hop | 135 | 126 | 93.3% | fail |
| Python shaped 100 Mb/s, AEAD 3-hop / 1-hop | 96 | 96 / 97 | 100% | pass |
| Rust shaped 100 Mb/s, AEAD 3-hop / 1-hop | 96 | 96 / 96 | 100% | pass |
| C shaped 500 Mb/s, AEAD 3-hop (prior, verify omitted) | 477 | 465 | 97.6% | superseded by full-AEAD arms |

Loopback uncapped (denominator invalid for the goal): Go AEAD 3-hop
440–655 Mb/s, 1-hop 723–933; Python 3-hop 733, 1-hop 1015; Rust naive
alloc-per-frame 3-hop 182–210, 1-hop 324 (implementation-bound, not a
Rust bound); multipath 4× AEAD 3-hop 346–890 aggregate (host-bound).
Frame 16K→256K→1M: no consistent gain under contention.

Latency (Gate B): loopback 1 KiB ping-pong p50 direct 0.017 ms,
1-hop 0.035, 3-hop 0.069. On a 50 ms RTT path the added ≈0.05 ms is
≈1.001× — pass; on loopback/metro <1 ms RTT it is >1.05× — fail.
Gate B is only meaningful against a real RTT denominator.

Cache/prefetch (perceived velocity, hit separated from miss):
local authenticated hit (SHA-256 verify) 1.5–3.3 Gb/s, no network;
miss = bulk arms above. Privacy cost: prefetch pattern/bulk sync
leaks interest set unless padded/batched; hit must never be averaged
into miss throughput. Compression: text-like ratio 0.007 (effective
≫ link), random ratio 1.000 (no gain, CPU cost) — hypothesis
eliminated for already-compressed/encrypted bulk. Delta: same bound.
Edge/anycast: simulated only — RTT 50→10 ms raises window cap 5×;
provider sees metadata, cost/deploy not measured. PIR control:
2-server XOR scan 61–67 ms/query (DB 1M×32B, 1 MB share) — discovery
only, never bulk.

## Prototypes A–D (approved strategy)

- A current Python 3-hop: 450 Mb/s prior, 733 here; ≥95% only ≤100 Mb/s link.
- B Rust data plane: parity at 100 Mb/s cap; uncapped naive arm is
  allocation-bound — needs zero-copy/ring buffers + HW AES before any
  ceiling claim. Go full-AEAD is the current native reference.
- C discovery (PIR) + 1-hop bulk: 94.8–100% in WAN arms; **1-hop/direct
  bulk is not anonymous** — relay/origin see client or destination;
  privacy gate C passes only for integrity, not anonymity.
- D Rust + authenticated cache/prefetch + discovery + 1-hop: hit path
  ≫ link, miss = C; perceived ≥95% plausible, raw miss still bounded
  by C. Not yet integrated; no such claim made.

## Eliminated hypotheses

95% of loopback direct (any language); compression/delta on encrypted
bulk; multipath as CPU-ceiling fix on one host; PIR for bulk;
cache-hit averaging into throughput; 3-hop ≥95% at ≥400 Mb/s or under
10% loss on this host.

## Open gates

Real netem/WAN paired campaign (operator hosts, AEAD full, loss/RTT
tiers separated); Rust zero-copy ceiling; multipath QUIC/MPTCP real
stack (not simulated here); edge measured with cost; anonymity model
for 1-hop bulk explicitly accepted or rejected by Lucas/GPT.

## Gemini stress arms (incorporated, same emulation limits)

`experiments/native-dataplane/stress/main.go`: Gilbert-Elliott
correlated ACK loss (good→bad 2%, bad→good 30%, drop 80% in bad) +
0–30 ms jitter on 25 ms ACK delay, window 1 MiB, RTO window-reopen
600 ms (without it the window limiter deadlocks — real TCP RTO
equivalent, first run timed out and is recorded as such);
elephant+mice; bandwidth step 100→20→200 Mb/s; 4-flow fairness.

| Arm | Result | Gate |
|---|---|---|
| GE loss+jitter AEAD 3-hop vs direct 220 Mb/s | 205 Mb/s = 93.1% | ≥90% pass |
| GE loss+jitter AEAD 1-hop | 195 Mb/s = 88.6% | ≥90% fail (noise range) |
| Elephant 100 Mb/s bulk + mice RPC | p95 loaded/idle 0.98× | p99≤1.5 RTT: loopback RTT not WAN-meaningful |
| Bandwidth step effective | direct 100, AEAD3 100.1%, AEAD1 100.1% | pass |
| Fairness 4 flows | Jain 1.000 | ≥0.92 pass |
| CPU (single host, all hops) | direct 0.06s, AEAD3 0.22s, AEAD1 0.11s per campaign | ≤+15% fail/meaningless same-host |
| Real WAN | not run — no operator hosts/netem | open gate |
