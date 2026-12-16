# 1 Gb/s stage profile, chunk sweep, hop loss + FEC (Gemini gate, #188)

2026-12-16. Emulation + in-process measurement only: **not netem, not real
WAN** (no CAP_NET_ADMIN / operator hosts), no deploy, no anonymity claim for
1-hop/direct bulk, PIR = control/discovery only, cache hit/miss not averaged
(not in this slice). Full AEAD seal+open, tag verified every layer.

## 1. Stage profile at 1 Gb/s (measured, `stage_profile_bench.c`)

No perf(1) in VM: per-stage timers + folded-stack (`FOLDED` lines,
flamegraph.pl input) instead of sampled stacks — declared substitute.
Stage cost as % of one core at 1 Gb/s (= % of chunk's 1 Gb/s time budget),
2 runs, stable at >=64 KiB (B 64K total 11.2% both runs):

| chunk | A ChaCha3 | B AES3 | C AES1 | direct-copy | top stages (B) |
|---:|---:|---:|---:|---:|---|
| 4 KiB | 84-127% | 47-52% | 26-35% | 13% | seal 17 + open 17-19 + syscall 12-15 |
| 16 KiB | 46% | 18% | 9% | 6% | seal 7 + open 7 + syscall 4 |
| 64 KiB | 38% | **11.2%** | 5.2% | 2.3% | seal 4.5 + open 4.5 + syscall 1.9 + copy 0.3 |
| 256 KiB | 34-42% | 8.4%* | 2.9%* | 0.2%* | seal 4.1 + open 4.1 + copy 0.2 |
| 1 MiB | 35-37% | 8.3%* | 3.6-4.6%* | 0.5%* | seal 3.9 + open 3.9 |

*syscall not measured >64 KiB (would block w/o reader thread); ~0.5% extrap.
Wire overhead 84 B (3 layers): 2.05% @4K, 0.51% @16K, 0.13% @64K.
EVP ctx reuse vs ctx-per-frame: no consistent gain — hypothesis eliminated.
FEC encode naive scalar GF, r=2: **14% of a core at 1 Gb/s** (all chunk
sizes) — more than B's whole AEAD+syscall+copy at 64 KiB. SIMD GF would cut
~8-16x; naive FEC CPU alone can break the 1 Gb/s profile.

**Top-consumer verdict:** at 64-256 KiB chunks no measured stage dominates;
B pipeline stages sum to ~11% core at 1 Gb/s (~9 Gb/s/core bound, consistent
with 10.8 Gb/s 3-layer AEAD measured before), yet prior system ceiling B =
1,303 Mb/s loopback (77% core at 1 Gb/s). The gap (~66 points) is system
integration not in this bench: thread handoffs/scheduling, TCP stack, socket
buffers, pacing. Optimizing crypto/copy further cannot close it; profiling
the real threaded path (perf on operator host) is the next measurement.
Chunk knee: 64 KiB (16K costs +7 pts, 4K +36-40 pts and wire 2%); 256 KiB
buys only ~3 pts for 4x latency/buffer. **Keep 64 KiB.**

## 2. Hop-by-hop loss + FEC (`fec_hop_loss_sim.py`, self-test ok)

Loss p per hop (e2e = 1-(1-p)^3 for B: p=2% => 5.9% e2e — stricter than the
prior e2e-loss matrix). Paired direct, caps 500/1000, RTT 40/80/120,
p 0/0.5/1/2/5%, window 1.5xBDP, pacing/BBR-style CC, ceilings calibrated
(A 504/B 1303/C 2493/D 3576/direct 5900). Modes: retx-e2e, retx-hop
(hop-local, detect RTT/3), FEC k=32 r=1/2/4 (+retx fallback). FEC tax:
wire 3.1/5.9/11.1%, CPU ceiling /(1+0.07r) from measured GF cost.
Cells >100% are window-model artifacts (direct RTT/window-bound at
1 Gb/s/120 ms); read as parity.

Selected (goodput % of paired direct, p95 ms):

| cell | B retx-e2e | B retx-hop | B fec-r1 | B fec-r2 | B fec-r4 | C retx | C fec-r2 |
|---|---|---|---|---|---|---|---|
| 500, 80ms, p1% | 97.1, 110 | **99.9, 109** | 93.1, 133 | 93.2, 113 | 90.3, 103 | 100, 80 | 95.3, 86 |
| 500, 120ms, p2% | 92.9, 241 | **~100, 214** | 94.7, 213 | 92.8, 215 | 94.9, 219 | 100, 161 | 96.6, 158 |
| 500, 40ms, p0 | 99.9, 40 | 99.9, 40 | 96.9, 40 | **94.2 (fail)** | 89.0 | 100, 40 | 94.2 |
| 1000, 80ms, p2% | 91.6, 159 | **~100, 143** | 90.6, 143 | 93.4, 136 | 96.9, 143 | 100, 123 | 96.9, 119 |
| 1000, 120ms, p5% | 88.7, 300 | **~100, 230** | 86.4, 289 | 88.2, 317 | 82.8, 337 | 100, 233 | ~100, 207 |

Full 30-cell output: run the script. Summary over all cells:
- **B retx-e2e breaks 95%** when per-hop loss compounds: p>=2% & RTT>=80
  (89-94%), p=5% everywhere (89-91%). Prior matrix pass used e2e loss.
- **B retx-hop: >=99.6% in every cell**, p95 always <= retx-e2e. Winner —
  but relays must buffer + ACK per hop: relay timing/retention metadata,
  needs privacy design review before adoption. Not free.
- **FEC worsens % of direct for B in nearly every cell** and r>=2 breaks
  the 95% gate even at zero loss (94.2-94.8% = pure tax). It only beats
  retx-e2e in a few high-RTT/loss cells (e.g. 1000/80/p2 fec-r4 96.9 vs
  91.6) while never beating retx-hop, and p95 gains are inconsistent
  (block-completion wait). For C 1-hop, fec-r1/r2 improves p95 at high
  RTT/loss (120ms/p5: 207-211 vs 233) at 0-5% goodput tax.
- FEC niche only: adaptive r=1 when measured loss+RTT high, or if real CC
  collapses under loss (loss-based CC, not modeled — BBR assumed), or
  retx impossible. Always-on FEC: eliminated. SIMD GF fixes CPU tax,
  not wire tax.

## Gates / hypotheses

- Gate A >=95%: B passes 500+1000 all RTT/loss **only with hop-local retx**
  (emulation); retx-e2e fails p_hop>=2%/RTT>=80; FEC r>=2 fails by tax.
- Gate B latency <=1.05x: p95 B retx-hop ~1.0-1.35x direct at high loss
  (214 vs 161 ms @500/120/p2) — tail latency still fails at high loss;
  p50 ~1.0x. FEC does not fix tail for B.
- Gate C integrity: tag verify every layer, 0 failures in profile runs;
  privacy: retx-hop and 1-hop bulk change metadata exposure (above).
- Eliminated: ctx-reuse gain, <64 KiB chunks, always-on FEC, crypto as
  top consumer at 1 Gb/s. Confirmed: integration gap is the consumer;
  per-hop loss compounding is a real gate risk; hop-local recovery is
  the lever (pending privacy review).
- Blocker only Lucas/operators: real hosts + netem/WAN paired campaign,
  perf profiling of threaded path, privacy decision on hop-local ACK/
  buffering and on 1-hop bulk. No 95% WAN claim without that.

Reproduce:
```bash
gcc -O3 -march=native -o /tmp/stage-bench experiments/native-dataplane/stage_profile_bench.c -lcrypto && /tmp/stage-bench
python3 experiments/native-dataplane/fec_hop_loss_sim.py --self-test
python3 experiments/native-dataplane/fec_hop_loss_sim.py
```
