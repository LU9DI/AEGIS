# Native data plane vs the 95%-of-Surface velocity goal

Research slice, 2026-12-16. No deployment, no anonymity/ZK claim, PIR
kept separate from bulk transport. Question: if Python is replaced,
can AEGIS reach 95% of direct Surface velocity, and what radical
alternatives change the answer?

## Short answer

- **95% of direct on loopback/same-host: no**, in any language. Direct
  loopback is 9–15 Gb/s (no network); a 3-hop AEAD path does 12 crypto
  passes per frame round trip. Even native C reaches only ~7% (ChaCha)
  to ~18% (AES-GCM) of that denominator. The denominator is the
  problem, not only Python.
- **95% of direct on a real link (≤500 Mb/s): yes, measured in
  emulation.** When the link caps both arms, native AES-GCM 3-hop
  reached 465 vs 477 Mb/s direct at a 500 Mb/s cap (**97.6%**), and
  parity within pacing noise at 100 Mb/s. Python's 450 Mb/s ceiling
  already covers ≤100 Mb/s links; native covers ≤500 Mb/s with margin.
- **95% perceived velocity: yes, via cache/prefetch/compression**,
  without 95% raw throughput — at explicit privacy costs below.

## Prototype

`experiments/native-dataplane/aegis-native-bench.c` — single-process
threaded TCP bench, client → 3 relays → echo, 256 KiB frames,
integrity-checked, interleaved trials, CPU via getrusage. Arms:
direct (splice echo), 3-hop splice zero-copy, 3-hop copy, 3-hop AEAD
(ChaCha20-Poly1305 or AES-256-GCM EVP pass per layer; tag computed,
verify omitted — a lower bound on AEAD cost). No Rust/Go toolchain in
this environment; C is the measurable native bound, Rust/Go would land
near the copy/AEAD arms, not above them.

Build/run:

```bash
gcc -O3 -march=native -o /tmp/aegis-native-bench \
  experiments/native-dataplane/aegis-native-bench.c -lcrypto -pthread
/tmp/aegis-native-bench aead 134217728 262144 1 0 0 65536 3 1
# args: mode payload frame trials rate_Mbps rtt_ms window_KiB hops cipher(0=ChaCha,1=AES-GCM)
```

## Measured (loopback, 128 MiB, 256 KiB frames, median of 5 interleaved)

Host: shared 1.5-CPU VM, AES-NI/VAES/AVX2 — absolute numbers move
with host load; paired ratios and CPU/Gb are the result.

| Arm | Goodput | % of direct | CPU s/Gb |
|---|---:|---:|---:|
| Direct (splice echo) | 11,961 Mb/s | 100% | 0.060 |
| 3-hop splice zero-copy | 4,664 Mb/s | 39.0% | 0.215 |
| 3-hop copy | 4,120 Mb/s | 34.4% | 0.251 |
| 3-hop ChaCha20-Poly1305 | 870 Mb/s | 7.3% | 0.910 |
| 3-hop AES-256-GCM | 2,139 Mb/s | ~18% | 0.465 |
| 2-hop AES-GCM | 2,968 Mb/s | ~25% | 0.333 |
| 1-hop AES-GCM | 6,204 Mb/s | ~52% | 0.191 |
| 1-hop ChaCha | 2,314 Mb/s | ~19% | 0.376 |
| Python batched (prior slice) | 450 Mb/s | 6.7% of its direct | — |

Decomposition: crypto dominates. Copy→ChaCha costs 3.6× CPU/Gb;
AES-GCM with VAES is 2.5× cheaper than ChaCha here. Zero-copy splice
beats copy by only ~13% goodput — io_uring/QUIC would attack the
copy/syscall slice (~0.25 CPU s/Gb), not the AEAD slice. Frame
1 MiB gave no gain over 256 KiB. Per-node view for real deployment:
client does 6 of 12 passes, each relay 2 — client crypto is the
binding node, relays are cheap.

## Link-capped emulation (token bucket, 32 MiB, median of 3)

| Cap | Direct | AES-GCM 3-hop | % | ChaCha 3-hop | % |
|---:|---:|---:|---:|---:|---:|
| 100 Mb/s | 83 Mb/s | 96 Mb/s | ~100% (pacing noise) | 86 Mb/s | ~100% |
| 500 Mb/s | 477 Mb/s | 465 Mb/s | **97.6%** | 315 Mb/s | 66% |

Caveats: userspace pacing, no RTT/loss in this arm (netem needs
CAP_NET_ADMIN, unavailable); window must cover BDP (1 MiB window at
50 ms RTT caps ~168 Mb/s regardless of language). Real WAN campaign
on operator hosts remains the #167 gate.

## Radical options: raw throughput vs perceived velocity

| Idea | Effect | Privacy cost |
|---|---|---|
| Native Rust/C + AES-GCM (VAES) | 450→2,139 Mb/s loopback (4.8×); 95%+ on ≤500 Mb/s links | None inherent; cipher change needs protocol review (nonce misuse resistance differs from ChaCha) |
| Fewer hops (3→1) | 2,139→6,204 Mb/s loopback | High: single relay sees client+destination timing; anonymity set collapses to VPN-like trust |
| Bulk tunnel direct/1-hop after PIR discovery | ~1-hop numbers; PIR stays small-query only | Exit/origin sees client IP or tunnel endpoint; PIR privacy does not extend to bulk flow correlation |
| Multipath parallel circuits | Aggregates relay/link capacity; client crypto (~6 passes) still caps ~4 Gb/s/core AES | More relays see flow shares; correlation across paths; complexity |
| Edge/anycast exit near Surface | Cuts RTT/BDP window cap and setup; no loopback change | Exit concentration, jurisdiction/operator trust |
| Local cache/prefetch of Surface | Perceived velocity → instant on hits; raw throughput unchanged | Cache timing/existence leaks locally; prefetch reveals interests to exit/origin earlier |
| Exit/edge shared cache | Perceived + raw for popular objects | Cross-user timing oracle, poisoning, exit sees plaintext unless E2E encrypted objects |
| Compression/delta | Effective goodput ×1/ratio on compressible payloads; ~×1 on already-compressed media/TLS | Compression-oracle (CRIME-like) if secrets+attacker input mix; length leakage |
| Hardware (VAES, kTLS splice, io_uring) | AES-GCM already measured 2.5× ChaCha; kTLS could splice encrypted bytes zero-copy per hop | Kernel/key exposure surface; platform dependence |
| QUIC transport | Stream isolation, migration, pacing; user-space crypto cost similar to AEAD arm | UDP fingerprinting/blocking; implementation maturity |

## Recommendation

1. Redefine the gate: **≥95% of direct goodput on a ≤500 Mb/s
   operator link at metro RTT**, paired campaign (#167), not loopback.
2. Native data plane (Rust preferred per roadmap; C numbers are the
   bound) with AES-GCM where VAES exists, ChaCha fallback, 256 KiB
   frames, window ≥ BDP, splice/kTLS where available.
3. Keep 3 hops for the anonymity claim; offer 1-hop/direct bulk only
   as an explicitly labeled lower-privacy mode.
4. Perceived-velocity layer (local encrypted cache, prefetch,
   delta) as separate opt-in with its own leakage analysis.
5. PIR remains a separate small-query headline; never mix its cost
   into bulk velocity or vice versa.

## Approved strategy mapping (Lucas/GPT): gates A/B/C, configs A–D

Definitions used in this bench (strategy as relayed; PIR control plane
separate from bulk, bulk 1-hop, cache, Rust/native, multipath):

- **Config A** — 3-hop ChaCha (current-cipher baseline, native bound)
- **Config B** — 3-hop AES-GCM native (Rust data plane target)
- **Config C** — bulk 1-hop AES-GCM, PIR discovery/control separate
- **Config D** — Config C + multipath 4 parallel circuits (+ cache
  layer for perceived velocity, modeled below)

Loopback 128 MiB, median of 3 interleaved (same shared host):

| Config | Goodput | vs A |
|---|---:|---:|
| A 3-hop ChaCha | 504 Mb/s | 1.0× |
| B 3-hop AES-GCM | 1,303 Mb/s | 2.6× |
| C bulk 1-hop AES-GCM | 2,493 Mb/s | 4.9× |
| D C + multipath ×4 | 3,576 Mb/s | 7.1× |
| B + multipath ×4 | 2,037 Mb/s | 4.0× |

Multipath helps where per-circuit window/CPU serializes; it does not
reduce client crypto passes, so gains saturate at client CPU/link.

Cache perceived-velocity model (bulk at fraction f of direct, hit
rate h served locally): perceived time ratio = (1-h)/f. At f=0.5
(Config C-class on a fast link), h=0.8 ⇒ 0.4× direct time (faster
than direct perceived); h=0.5 ⇒ parity. At f=0.95 (Config B on
≤500 Mb/s link), any h>0.05 pushes perceived past direct. Cache is
perceived velocity, never raw-throughput evidence.

Gates:
- **Gate A (native bound):** Config B ≥2× Config A loopback — met
  (2.6×). Rust implementation must land near the C bound.
- **Gate B (link-capped):** Config B ≥95% of direct at 500 Mb/s cap
  in emulation — met (97.6%); Config C/D exceed it with margin.
- **Gate C (real WAN):** paired operator-host campaign (#167),
  ≥95% of direct goodput on ≤500 Mb/s metro link, PIR control
  measured separately, cache reported only as perceived velocity.
  Not met — no operator hosts/deployment yet.
