# Compact bulk framing — PMTU break-even 1400 → 680 B (codec, not WAN)

Date: 2026-12-16. Status: implemented reference codec + pre-registered
gate, measured from actual encoded frame lengths. NOT WAN, NOT netem,
no hosts/cost, no 95%-of-surface claim, no ZK claim.

## Dedupe (live, before implementing)

- `main` = `f4fa7f8` (merge #197 middlebox/PMTU/asymmetry). Open PRs
  included #195 (ablation A–D), #176, #175/#174. ROADMAP "Next work"
  item 4 (Rust QUIC) is toolchain-gated; nothing in-tree implemented
  compact framing — #197's "compact 76 B" was a model parameter only.
- GPT consulted on the existing bus (issue #179) before implementing.

## What changed vs the #197 overhead parameter (108 B/frame)

| component | #197 legacy | compact |
|---|---:|---:|
| IPv6+UDP | 48 | 48 |
| AEAD nonce on wire | 12 | 0 (implicit: epoch salt XOR seq) |
| AEAD tag (ChaCha20-Poly1305, RFC 8439) | 16 | 16 |
| AEGIS header | 16 | 8 (flags/ver 1, epoch 1, seq32 4, stream16 2) |
| relay header | 16 | 0 (conn implicit in UDP 4-tuple / relay mapping, 1-hop bulk) |
| **total wire overhead** | **108** | **72** |

Header is AEAD AAD. Sender fails closed at seq exhaustion (rekey to a
new epoch mandatory, nonce reuse impossible by construction);
receiver enforces a 1024-frame sliding replay window, rejects
replay/stale/wrong-epoch/truncated/tampered frames, and commits replay
state only after AEAD verification. Pure-Python AEAD is a reference
(stdlib only); the native arm must use a reviewed library.

## Gate (pre-registered, paired vs direct at same PMTU, direct = 40 B)

ratio = (PMTU − overhead)/(PMTU − 40), payload sized to PMTU, wire
bytes measured from encoded frames:

| PMTU | 576 | 760 | 1200 | 1280 | 1400 | 1500 |
|---|---:|---:|---:|---:|---:|---:|
| compact 72 B | 0.9403 | **0.9556** | 0.9724 | **0.9742** | **0.9765** | 0.9781 |
| legacy 108 B | 0.8731 | 0.9056 | 0.9414 | 0.9452 | 0.9500 | 0.9534 |

- Gate ratio ≥ 0.95 at PMTU 760/1280/1400: **PASS** (all three).
- Break-even PMTU: **680 B** (was 1400 B). Below 680 (e.g. 576) Gate A
  still fails on overhead alone — stated, not hidden.
- Tamper: 77/77 sampled single-bit flips rejected; replay rejected;
  RFC 8439 §A.5 AEAD vector verified.
- Cache hit: `wire_bulk_bytes == 0`, reported SEPARATE, never averaged.
- Python encode ≈ 3 Mb/s (reference only, not a gate; native arm owns
  throughput — this is exactly why the data plane must be native).

## Reproduce

```sh
python3 experiments/native-dataplane/compact_framing.py --selftest
python3 experiments/native-dataplane/test_compact_framing.py  # 10 tests
python3 experiments/native-dataplane/compact_framing.py       # JSON
```

## What this does not prove / next gate

Overhead arithmetic + codec correctness only. The operator two-host
campaign (#196; hosts/cost = Lucas decision) must measure real wire
bytes per arm at PMTU 760/1280/1400 paired vs direct, with AEAD on,
hit/miss separate, Gates A/B/C unchanged. 1-hop bulk is not anonymous
vs the relay; PIR is control-only; ZK/STARK does not exist here.

Routine decision for GPT review; merge only with CI green.
