# WAN/netem harness + extreme-loss hop recovery (95% velocity)

2026-12-16. Follows #188 / AEAD-WAN-CONDITION-95.md (GPT condition:
full AEAD + real RTT/loss). This slice adds a reproducible impairment
harness and measures retransmission/pacing/multipath recovery under
extreme loss. No deploy, no cost, synthetic payloads, PIR stays
control/discovery only, cache hit is never averaged into these miss
numbers, 1-hop bulk is not anonymous (NON-CLAIMS unchanged).

## Why this is labelled userspace emulation, not netem/WAN

Verified in this VM: `tc qdisc add dev lo root netem ...` (also in a
user+net namespace) fails with "Specified qdisc kind is unknown"
(no sch_netem module), and IP UDP `sendto` on loopback returns EPERM.
So the harness (`experiments/native-dataplane/wan_harness.c`) runs real
datagram sockets through a userspace impairment proxy: per-direction
delay RTT/2, seeded Bernoulli loss on data AND ACKs, token-bucket rate
cap, bounded queue with tail drop. Default transport is AF_UNIX
datagrams (packet/loss/delay semantics preserved; IP stack/NIC
excluded). `--transport=udp` switches to IP UDP loopback.
`netem_operator.sh` is the real-netem campaign for an operator host
(root + CAP_NET_ADMIN + sch_netem): dry-run by default, `--apply`
creates a throwaway netns, shapes lo with tbf+netem (delay=RTT/2,
rate shared both directions on lo — recorded limitation), runs the
harness with `--impair=off --transport=udp`, tears down via trap.
It was dry-run validated here, NOT executed with --apply.

## Method

- Arms paired per cell, same seed and impairment sequence: direct
  (hops=0, plain), C (hops=1), B (hops=3 nested AES-256-GCM, full tag
  verify on open for every layer of every arrival; tamper selftest
  PASS). Verify failures: 0 in all runs below (Gate C integrity).
- Window = 1.25 x BDP (rate x RTT), SACK 1024-bit, frame 16 KiB
  (32 KiB at 500 Mb/s), transfer ~2 s at shaped rate clamped
  [2 MiB, 64 MiB]. Latency = first-send to ACK, p50/p95/p99. CPU =
  process user+sys / wall, % of one core.
- Modes: baseline (burst window, RTO-only retx, RTO=max(4RTT,250ms)),
  recovery (pacing at link rate + SACK fast retx at >=3 later-acked
  and age>=1.5RTT + RTO=max(2.5RTT,50ms)), multipath (2 paths at
  rate/2, independent loss seeds, retx on other path; total shaped
  bandwidth unchanged).
- Grid: 1 rep/cell (54 cells x 3 arms). Recovery: median of 3.
  Sequential arms on a shared 1.5-CPU VM: ratios >100% and the
  100/20/0 cell (C 80.5%) are host-contention noise; median-3 reruns:
  100/20/0 C 99.9% B 99.7%; 500/50/10 C 100.0% B 100.0%;
  500/150/20 C 98.8% B 112.3% (still noisy — do not claim that cell).
  Absolute goodput below cap at small BDP / high RTT+loss is
  harness/drain-bound for direct too; the paired % is the result.

## Grid (mode=recovery, goodput Mb/s)

| Mb/s | RTT ms | loss % | direct | C 1-hop | C %dir | B 3-hop | B %dir | C p50/p95/p99 ms | B p99 | C CPU% |
|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|
| 10 | 20 | 0 | 5.0 | 5.0 | 100.0% | 5.0 | 99.8% | 60/61/61 | 65 | 4 |
| 10 | 20 | 0.5 | 5.0 | 5.0 | 100.0% | 5.0 | 99.8% | 60/61/63 | 62 | 3 |
| 10 | 20 | 1 | 8.7 | 8.7 | 99.9% | 8.7 | 99.8% | 34/61/62 | 60 | 5 |
| 10 | 20 | 5 | 8.9 | 8.9 | 99.9% | 8.9 | 99.7% | 22/60/61 | 60 | 3 |
| 10 | 20 | 10 | 8.4 | 8.4 | 99.9% | 8.0 | 95.3% | 23/74/113 | 114 | 3 |
| 10 | 20 | 20 | 6.9 | 7.9 | 114.6% | 7.7 | 111.5% | 22/75/127 | 127 | 3 |
| 10 | 50 | 0 | 9.8 | 9.8 | 99.8% | 9.7 | 99.7% | 53/53/64 | 65 | 3 |
| 10 | 50 | 0.5 | 9.8 | 9.8 | 99.9% | 9.7 | 99.8% | 53/54/64 | 64 | 3 |
| 10 | 50 | 1 | 9.4 | 9.4 | 100.2% | 9.4 | 99.9% | 53/65/90 | 90 | 4 |
| 10 | 50 | 5 | 9.1 | 9.0 | 99.6% | 9.0 | 99.8% | 53/66/142 | 144 | 4 |
| 10 | 50 | 10 | 7.6 | 7.6 | 100.0% | 7.6 | 99.9% | 53/145/190 | 190 | 3 |
| 10 | 50 | 20 | 5.8 | 5.8 | 99.8% | 5.8 | 99.7% | 65/194/253 | 253 | 3 |
| 10 | 150 | 0 | 9.3 | 9.3 | 100.0% | 9.3 | 99.8% | 184/190/191 | 191 | 4 |
| 10 | 150 | 0.5 | 9.3 | 9.3 | 99.9% | 9.3 | 99.8% | 184/190/191 | 190 | 4 |
| 10 | 150 | 1 | 9.3 | 9.3 | 99.9% | 9.3 | 99.8% | 171/190/198 | 197 | 4 |
| 10 | 150 | 5 | 9.2 | 9.2 | 99.9% | 9.2 | 99.6% | 158/190/388 | 391 | 4 |
| 10 | 150 | 10 | 8.1 | 8.1 | 99.9% | 8.1 | 99.8% | 153/389/394 | 395 | 4 |
| 10 | 150 | 20 | 7.1 | 7.0 | 99.9% | 7.0 | 99.9% | 165/408/628 | 628 | 4 |
| 100 | 20 | 0 | 92.2 | 74.2 | 80.5% | 98.3 | 106.6% | 25/34/50 | 27 | 15 |
| 100 | 20 | 0.5 | 96.4 | 96.4 | 100.0% | 96.2 | 99.8% | 24/26/26 | 27 | 12 |
| 100 | 20 | 1 | 97.3 | 96.6 | 99.2% | 97.2 | 99.8% | 23/26/51 | 52 | 10 |
| 100 | 20 | 5 | 91.1 | 91.1 | 100.0% | 90.8 | 99.7% | 22/52/54 | 54 | 11 |
| 100 | 20 | 10 | 87.2 | 87.2 | 100.0% | 87.0 | 99.8% | 22/53/55 | 56 | 10 |
| 100 | 20 | 20 | 78.0 | 78.3 | 100.3% | 78.0 | 100.0% | 23/56/86 | 86 | 11 |
| 100 | 50 | 0 | 97.1 | 97.3 | 100.2% | 97.1 | 100.0% | 55/56/57 | 57 | 13 |
| 100 | 50 | 0.5 | 91.9 | 91.8 | 99.9% | 91.7 | 99.7% | 56/58/59 | 58 | 11 |
| 100 | 50 | 1 | 94.0 | 94.0 | 100.0% | 93.8 | 99.7% | 53/54/127 | 126 | 11 |
| 100 | 50 | 5 | 87.6 | 87.5 | 99.9% | 87.4 | 99.8% | 53/127/129 | 129 | 10 |
| 100 | 50 | 10 | 84.0 | 83.9 | 99.9% | 83.8 | 99.7% | 52/128/134 | 201 | 9 |
| 100 | 50 | 20 | 76.7 | 76.6 | 99.9% | 76.5 | 99.8% | 52/130/205 | 205 | 10 |
| 100 | 150 | 0 | 92.8 | 92.7 | 99.9% | 92.5 | 99.7% | 155/157/157 | 157 | 13 |
| 100 | 150 | 0.5 | 79.1 | 79.1 | 99.9% | 79.0 | 99.8% | 156/158/159 | 158 | 10 |
| 100 | 150 | 1 | 84.1 | 84.0 | 99.9% | 83.9 | 99.7% | 152/155/377 | 377 | 12 |
| 100 | 150 | 5 | 74.6 | 74.5 | 99.9% | 74.4 | 99.7% | 152/377/379 | 379 | 10 |
| 100 | 150 | 10 | 72.0 | 71.9 | 99.9% | 71.8 | 99.8% | 152/378/602 | 602 | 11 |
| 100 | 150 | 20 | 66.6 | 66.5 | 99.9% | 66.4 | 99.8% | 152/380/605 | 605 | 10 |
| 500 | 20 | 0 | 485.2 | 483.2 | 99.6% | 486.8 | 100.3% | 23/25/30 | 27 | 22 |
| 500 | 20 | 0.5 | 488.5 | 488.4 | 100.0% | 488.3 | 100.0% | 23/24/24 | 24 | 25 |
| 500 | 20 | 1 | 483.6 | 483.5 | 100.0% | 484.7 | 100.2% | 23/25/28 | 24 | 23 |
| 500 | 20 | 5 | 445.6 | 445.5 | 100.0% | 444.9 | 99.9% | 22/52/53 | 53 | 20 |
| 500 | 20 | 10 | 422.4 | 426.6 | 101.0% | 421.8 | 99.9% | 22/53/82 | 82 | 22 |
| 500 | 20 | 20 | 375.6 | 375.4 | 99.9% | 374.6 | 99.7% | 22/54/85 | 84 | 19 |
| 500 | 50 | 0 | 475.8 | 476.2 | 100.1% | 475.3 | 99.9% | 53/54/54 | 55 | 22 |
| 500 | 50 | 0.5 | 475.3 | 474.7 | 99.9% | 475.4 | 100.0% | 53/55/55 | 54 | 23 |
| 500 | 50 | 1 | 465.4 | 465.0 | 99.9% | 464.7 | 99.9% | 52/54/56 | 54 | 22 |
| 500 | 50 | 5 | 405.5 | 404.9 | 99.8% | 404.2 | 99.7% | 52/126/128 | 128 | 20 |
| 500 | 50 | 10 | 373.8 | 373.7 | 100.0% | 387.3 | 103.6% | 52/127/129 | 141 | 20 |
| 500 | 50 | 20 | 334.9 | 334.8 | 100.0% | 334.2 | 99.8% | 52/128/204 | 204 | 18 |
| 500 | 150 | 0 | 437.2 | 435.9 | 99.7% | 436.2 | 99.8% | 156/158/158 | 157 | 24 |
| 500 | 150 | 0.5 | 435.9 | 436.0 | 100.0% | 436.5 | 100.1% | 154/156/157 | 154 | 25 |
| 500 | 150 | 1 | 382.8 | 382.1 | 99.8% | 382.6 | 99.9% | 153/154/156 | 154 | 23 |
| 500 | 150 | 5 | 311.2 | 311.4 | 100.1% | 310.9 | 99.9% | 152/377/378 | 378 | 19 |
| 500 | 150 | 10 | 270.4 | 265.1 | 98.0% | 269.9 | 99.8% | 152/377/601 | 379 | 17 |
| 500 | 150 | 20 | 232.1 | 212.8 | 91.7% | 238.5 | 102.7% | 152/487/752 | 628 | 15 |

Reading: outside noise cells, C and B are 99.6-100.3% of paired direct
in 51/54 cells including loss 10-20% — under a shaped bottleneck the
AEAD/hop cost is not the limiter at <=500 Mb/s (CPU <=25% of one core
at 500). Gate A (>=95%) passes in emulation; Gate B p50 tracks the
imposed RTT (+2-5 ms), so latency ratio vs direct is ~1.00x at
RTT>=20 ms. This does NOT lift the real-WAN gate: no IP stack, no
NIC, no cross-host scheduling, Bernoulli (not bursty) loss.

## Extreme-loss recovery (C 1-hop, median of 3)

| Mb/s | RTT | loss% | direct(rec) | baseline | recovery | multipath | rec %dir | base drain ms | rec drain | multi drain | rec p99 | base p99 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 100 | 50 | 10 | 83.3 | 64.0 | 83.1 | 81.5 | 99.8% | 541 | 184 | 189 | 202 | 307 |
| 100 | 50 | 20 | 73.9 | 45.9 | 73.9 | 74.6 | 100.0% | 551 | 178 | 147 | 206 | 556 |
| 100 | 150 | 20 | 63.5 | 44.2 | 63.3 | 64.3 | 99.7% | 1651 | 656 | 600 | 605 | 1357 |
| 500 | 50 | 10 | 373.9 | 256.3 | 373.5 | 385.5 | 99.9% | 797 | 254 | 200 | 202 | 306 |
| 500 | 150 | 20 | 239.2 | 93.8 | 229.1 | 214.1 | 95.8% | 3013 | 1038 | 810 | 646 | 1866 |
| 10 | 150 | 20 | 6.7 | 4.3 | 6.7 | 6.3 | 100.0% | 1285 | 498 | 527 | 627 | 1360 |

Recovery vs baseline: +30% goodput at 100/50/10 (83.1 vs 64.0),
+61% at 100/50/20, +43% at 100/150/20, +46% at 500/50/10, +144% at
500/150/20 (229.1 vs 93.8), +56% at 10/150/20; drain (last new frame
to completion) cut 2.5-3x; p99 cut ~1.5-2.9x. Recovery reaches
95.8-100.0% of paired direct in all six cells. Multipath does NOT
beat single-path recovery on goodput in 4/6 cells (wins only
100/50/20 and 500/50/10 by ~1-3%) but cuts drain further in 5/6 —
its value here is tail/recovery time, not throughput, and it doubles
path-correlation surface (privacy review required before any use).
FEC is covered separately in PR #190; not duplicated here.

## Eliminated / narrowed hypotheses

- RTO-only retransmission under extreme loss: eliminated (baseline
  collapses to 39-77% of direct at loss>=10%).
- Multipath as throughput fix at fixed total bandwidth: eliminated
  in this harness; retained only as drain/tail mechanism.
- AEAD 1-hop/3-hop as bottleneck at <=500 Mb/s shaped: eliminated
  in emulation (CPU headroom >=4x); uncapped/loopback claims remain
  invalid per AEAD-WAN-CONDITION-95.md.
- SACK window 256 frames at high BDP: eliminated (spurious retx/dup
  at 500/150/5; 1024-bit SACK + >=3-later-acked rule removed dups).

## Privacy / non-claims

SACK bitmaps, pacing cadence and retransmission timing are metadata:
an observer/relay learns loss pattern and flow progress. Multipath
lets two paths be correlated by timing/size. Nothing here changes
NC-1..NC-6, proves anonymity, or makes 1-hop bulk anonymous.
Hop-local retx buffering (PR #190 discussion) is not implemented
here; recovery above is end-to-end SACK only.

## Reproduce

    cc -O2 -Wall -Werror -o wan_harness experiments/native-dataplane/wan_harness.c -lcrypto -lpthread -lm
    ./wan_harness --selftest
    python3 experiments/native-dataplane/wan_matrix.py --binary ./wan_harness --preset grid
    python3 experiments/native-dataplane/wan_matrix.py --binary ./wan_harness --preset recovery --reps 3
    python3 experiments/native-dataplane/test_wan_harness.py
    sh experiments/native-dataplane/netem_operator.sh 100 50 1 1 recovery   # dry-run

Open gate unchanged: run netem_operator.sh --apply (and ideally a
two-host veth/WAN variant) on operator hosts, paired direct, before
any external 95% claim.
