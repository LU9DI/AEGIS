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

## Correction (2026-12-16, follow-up): the "51/54" count and the outlier cells

The Reading/PR text above ("C and B are 99.6-100.3% of paired direct
in 51/54 cells") does not follow from its own grid table. Recounting
the table as printed (both C and B inside 99.6-100.3%): **46/54**.
Substituting the three median-3 reruns named in Method (100/20/0 and
500/50/10 move inside; 500/150/20 stays outside) gives **48/54**, not
51/54. The 8 cells outside the band in the printed grid, exact values
(direct / C / C% / B / B%, Mb/s):

| Mb/s | RTT | loss% | direct | C | C% | B | B% |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | 20 | 10 | 8.4 | 8.4 | 99.9 | 8.0 | 95.3 |
| 10 | 20 | 20 | 6.9 | 7.9 | 114.6 | 7.7 | 111.5 |
| 100 | 20 | 0 | 92.2 | 74.2 | 80.5 | 98.3 | 106.6 |
| 100 | 20 | 1 | 97.3 | 96.6 | 99.2 | 97.2 | 99.8 |
| 500 | 20 | 10 | 422.4 | 426.6 | 101.0 | 421.8 | 99.9 |
| 500 | 50 | 10 | 373.8 | 373.7 | 100.0 | 387.3 | 103.6 |
| 500 | 150 | 10 | 270.4 | 265.1 | 98.0 | 269.9 | 99.8 |
| 500 | 150 | 20 | 232.1 | 212.8 | 91.7 | 238.5 | 102.7 |

Against the actual Gate A meta (>=95% of paired direct), only 2/54
printed cells fail, both on C: 100/20/0 (80.5%) and 500/150/20
(91.7%); 10/20/10 B=95.3% passes. Ratios >100% (up to 114.6%) are
physically impossible as a hop *gain* under identical shaping and are
the signature of the known confound: arms ran sequentially (all reps
of one arm, then the next) on a shared VM, so host contention and
drain variance are arm-confounded at 1 rep/cell.

### Interleaved rerun of the 8 outlier cells (emulation, not WAN)

Same harness/binary, mode=recovery, 3 reps, arm order rotated per rep
(direct/C/B, C/B/direct, B/direct/C), seed paired per rep, ratio =
median of per-rep paired ratios. New preset:
`python3 experiments/native-dataplane/wan_matrix.py --binary ./wan_harness --preset outliers --reps 3`.
Verify failures: 0 in all 72 runs.

| Mb/s | RTT | loss% | direct reps | C reps | C med ratio% (min-max) | B reps | B med ratio% (min-max) |
|---:|---:|---:|---|---|---|---|---|
| 10 | 20 | 10 | 8.4/8.3/8.2 | 8.4/8.1/8.2 | 99.9 (97.2-100.0) | 8.4/8.1/8.1 | 99.8 (97.1-99.8) |
| 10 | 20 | 20 | 7.7/7.3/7.3 | 7.8/7.4/7.3 | 101.2 (100.0-102.3) | 7.6/7.3/7.3 | 99.7 (99.3-99.7) |
| 100 | 20 | 0 | 95.3/98.7/98.4 | 98.4/96.6/98.1 | 99.7 (97.9-103.2) | 98.3/98.5/95.6 | 99.8 (97.2-103.1) |
| 100 | 20 | 1 | 96.8/97.5/97.7 | 94.5/97.5/97.2 | 99.5 (97.6-100.0) | 97.0/97.5/97.3 | 100.0 (99.6-100.2) |
| 500 | 20 | 10 | 422.1/423.6/414.0 | 421.3/425.1/413.5 | 99.9 (99.8-100.4) | 422.0/421.1/413.3 | 99.8 (99.4-100.0) |
| 500 | 50 | 10 | 372.1/393.7/333.6 | 373.4/394.3/333.4 | 100.2 (99.9-100.4) | 372.8/392.1/333.4 | 99.9 (99.6-100.2) |
| 500 | 150 | 10 | 270.0/304.9/242.3 | 262.4/300.3/245.9 | 98.5 (97.2-101.5) | 268.6/240.2/241.7 | 99.5 (78.8-99.7) |
| 500 | 150 | 20 | 239.8/229.2/230.3 | 231.2/223.8/196.2 | 96.4 (85.2-97.6) | 215.8/238.0/215.8 | 93.7 (90.0-103.9) |

Diagnosis: 6/8 cells resolve to median ratios 99.5-101.2% once arms
are interleaved -- contention/drain noise, not AEAD/hop cost (the
10/20/20 direct arm itself moved 6.9 -> 7.3-7.7 Mb/s between
campaigns). 500/150/10 is near-resolved (C 98.5%, B 99.5%, but one B
rep collapsed to 78.8% and absolute goodput swung 242-305 Mb/s).
**500/150/20 remains the one genuinely unresolved cell**: C median
96.4% (passes >=95, wide 85.2-97.6 spread), B median 93.7% (fails
>=95, spread 90.0-103.9). At BDP=9.4 MB with 20% loss on data+ACK,
drain/retransmission variance dominates a ~2 s transfer; this cell
needs longer transfers and more reps on an uncontended host, and is
still not claimed.

### Real-WAN paired benchmark: hosts checked, blocker, command ready

Hosts available without cost or public deploy, checked 2026-12-16:
this VM only -- IP UDP `sendto` loopback still EPERM and
`tc qdisc add dev lo root netem` still not permitted (no
sch_netem/CAP_NET_ADMIN), so neither real netem nor UDP runs here.
The user's local PC exists (Tailscale) but running/deploying a
benchmark on it has no specific authorization, and one PC + this VM
(which cannot emit UDP) is not a two-host WAN pair anyway. GitHub
Actions runners are ephemeral/NATed and not an authorized WAN pair.
No cost/deploy was incurred. PIR remains control/discovery only;
bulk is the encrypted data plane; cache hit never averaged; 1-hop
bulk not anonymous; NON-CLAIMS unchanged.

Ready to run on an operator host (single-host real netem, paired
direct/C/B, interleaved reps, dry-run by default):

    cc -O2 -Wall -Werror -o wan_harness experiments/native-dataplane/wan_harness.c -lcrypto -lpthread -lm
    sh experiments/native-dataplane/wan_paired_operator.sh 500 150 20 5 recovery          # dry-run
    sh experiments/native-dataplane/wan_paired_operator.sh --apply 500 150 20 5 recovery  # operator host

A true two-host WAN run still needs, in order: (1) two operator
hosts with UDP reachability (Lucas decision: which hosts/cost), and
(2) a split sender/receiver mode in wan_harness (today sender and
receiver are one process bound to loopback, so pointing it at a
remote host is not yet possible). Until then every number here is
userspace emulation and the external 95% WAN gate stays open.

## Etapa 3 (2026-12-16): Recovery 403 fix + GE burst/asymmetric-jitter ablation A-D

### Recovery archive validation 403 (verified live, fixed in-repo, no secrets)
PR-event runs pass (e.g. #191/#192/#193 recovered-source success); the
403 is on push-to-main, where the workflow's last step
(peter-evans/create-pull-request, opening the recovered-artifacts PR)
needs a write token. The YAML asked for contents/pull-requests: write,
but the repository Actions setting caps GITHUB_TOKEN read-only and a
workflow cannot raise its own token above that cap, so the write is
403 "Resource not accessible by integration". The recovered source
already lives in this tree (42 src modules / 26 test files, validated
by the workflow itself), so that publishing automation is obsolete.
Fix: workflow is now read-only (permissions: contents: read), the
prepare/publish steps are removed, and the checked-out-tree validation
runs on every event. No PAT/secret, no repo-setting change needed.
Alternative (not taken): Lucas flips Settings > Actions > Workflow
permissions to read/write -- unnecessary once nothing writes.

### Ablation (LABELLED userspace emulation, NOT WAN)
wan_harness gained Gilbert-Elliott burst loss (--loss-model=ge,
p/r/loss-good/loss-bad, stationary mean reported), asymmetric uniform
jitter (--jitter-fwd-ms != --jitter-rev-ms), simulated PIR discovery
phase counted in wall (--discovery-ms), and cache-hit local serve
(--cache=hit, AEAD open locally, wire_bulk_bytes=0). wan_ablation.py:
arms direct / A current (3-hop nested AEAD) / C discovery+1-hop /
D-miss discovery+miss+1-hop / D-hit discovery+hit, interleaved rotating
order, seed paired per rep, 3 reps, AEAD on, verify every arrival.
B Rust-current NOT_RUN: no cargo/rustc in this VM and the Rust arm is
TCP loopback with no loss/retransmission/impairment interface, so it
cannot be paired under GE loss until ported to the datagram harness
or run on an operator host (wan_ablation_operator.sh builds it there).
D-miss wire path equals C in the C engine; the Rust-engine delta is
exactly what B/D on an operator host must measure. D-hit goodput is
local-serve speed, not network throughput; hit/miss never averaged.
Gates: A throughput median >=95% paired direct (miss), B rx p50/p95
ratio <=1.05, C privacy/integrity 100% (verify_fail=0, tamper
selftest, D-hit wire_bulk_bytes=0; 1-hop not anonymous, PIR
control-only). Median gates pass in all 4 cells below, but per-rep
min ratios reach 77.0%/84.1% (C, shared-VM contention/drain variance,
same confound as the outlier correction) -- medians, not every rep.

| Mb/s | RTT | GE mean% | jit f/r | arm | goodput med | %direct med (min-max) | rx p50 ratio | rx p95 ratio | verify_fail | GateA>=95 | GateB<=1.05 |
|---:|---:|---:|---|---|---:|---|---:|---:|---:|---|---|
| 100 | 50 | 8.27 | 8/2 | A | 87.7 | 100.7 (100.0-103.1) | 0.998 | 1.000 | 0 | PASS | PASS |
| 100 | 50 | 8.27 | 8/2 | C | 87.3 | 99.6 (77.0-103.7) | 0.997 | 1.000 | 0 | PASS | PASS |
| 100 | 50 | 8.27 | 8/2 | D-miss | 87.6 | 99.9 (97.0-103.9) | 1.001 | 0.999 | 0 | PASS | PASS |
| 100 | 50 | 8.27 | 8/2 | D-hit | 5618.8 | 6602.5 (5488.0-6976.9) | 0.000 | 0.000 | 0 | PASS | PASS |
| 100 | 150 | 8.27 | 15/5 | A | 81.3 | 99.8 (99.7-113.8) | 0.999 | 0.999 | 0 | PASS | PASS |
| 100 | 150 | 8.27 | 15/5 | C | 79.1 | 99.1 (96.6-112.1) | 1.000 | 0.998 | 0 | PASS | PASS |
| 100 | 150 | 8.27 | 15/5 | D-miss | 80.7 | 99.2 (98.9-112.9) | 1.000 | 0.999 | 0 | PASS | PASS |
| 100 | 150 | 8.27 | 15/5 | D-hit | 5421.4 | 7284.0 (6474.3-7589.8) | 0.000 | 0.000 | 0 | PASS | PASS |
| 500 | 50 | 2.68 | 5/20 | A | 441.6 | 100.7 (100.5-100.9) | 1.010 | 1.000 | 0 | PASS | PASS |
| 500 | 50 | 2.68 | 5/20 | C | 428.6 | 97.9 (84.1-98.1) | 1.008 | 0.999 | 0 | PASS | PASS |
| 500 | 50 | 2.68 | 5/20 | D-miss | 436.1 | 98.9 (97.1-99.8) | 1.004 | 1.001 | 0 | PASS | PASS |
| 500 | 50 | 2.68 | 5/20 | D-hit | 11473.0 | 2615.5 (2541.6-2634.0) | 0.000 | 0.000 | 0 | PASS | PASS |
| 10 | 50 | 15.92 | 10/3 | A | 6.0 | 100.0 (99.5-104.7) | 0.989 | 0.997 | 0 | PASS | PASS |
| 10 | 50 | 15.92 | 10/3 | C | 6.0 | 99.5 (99.5-100.0) | 0.997 | 0.996 | 0 | PASS | PASS |
| 10 | 50 | 15.92 | 10/3 | D-miss | 6.0 | 99.6 (99.3-100.5) | 0.979 | 1.000 | 0 | PASS | PASS |
| 10 | 50 | 15.92 | 10/3 | D-hit | 758.7 | 12315.9 (7308.6-13871.1) | 0.000 | 0.000 | 0 | PASS | PASS |
B rust-current: NOT_RUN (no cargo/rustc in this VM; Rust arm is TCP loopback without loss/retransmission or impairment interface, so it cannot be paired under GE loss until ported to the datagram harness or run on an operator host -- see wan_ablation_operator.sh).
Gate C privacy/integrity: PASS (verify_fail=0 all arms, tamper selftest PASS, D-hit wire_bulk_bytes=0; 1-hop not anonymous, PIR control-only)

### Real WAN: exact blocker (no hosts/cost/public deploy authorized)
No two operator hosts with mutual UDP reachability are authorized or
available; this VM blocks IP UDP sendto (EPERM) and has no sch_netem;
GitHub Actions runners are NATed/ephemeral (no inbound WAN path, and
using them as public relays would be an unauthorized public deploy);
Lucas's PC has no specific authorization for this and the VM cannot
emit UDP to it anyway. wan_ablation_operator.sh is the paired
real-netem campaign (gemodel + jitter, dry-run default, --apply on an
operator host) and documents the two-host variant + the split
sender/receiver harness mode it still needs. No WAN number is claimed.

### Recovery fix delivery note (verified 2026-12-16)
The Muse GitHub App installation cannot write workflow files:
pushing this exact change via the connector returned 403 "Resource
not accessible by integration" on git/trees, while the same snapshot
without the workflow file pushed cleanly. So the fix is delivered as
the exact patch below for Lucas/GPT to apply in the GitHub web UI
(edit .github/workflows/recovery-validation.yml) or any checkout with
workflows permission; after it lands, push-to-main runs are read-only
and the 403 step no longer exists. Granting the App workflows
permission is the alternative; no secret is involved either way.

```diff
--- a/.github/workflows/recovery-validation.yml
+++ b/.github/workflows/recovery-validation.yml
@@ -6,9 +6,16 @@
   pull_request:
   workflow_dispatch:
 
+# Read-only by design (Etapa 3): the recovered source already lives in
+# this tree (42 modules / 26 test files, validated below), so the old
+# push-to-main automation that opened a PR with peter-evans/create-
+# pull-request is obsolete. It also failed with 403 "Resource not
+# accessible by integration": the repository Actions setting caps
+# GITHUB_TOKEN at read-only, and a workflow cannot raise its own token
+# above that cap (contents/pull-requests: write here was silently
+# downgraded). No secret/PAT is needed once nothing writes.
 permissions:
-  contents: write
-  pull-requests: write
+  contents: read
 
 jobs:
   recovered-source:
@@ -140,8 +147,9 @@
           cd "$ROOT"
           python -m pytest -q
 
-      - name: Validate the checked-out Git source tree on source-sync PRs
-        if: github.event_name == 'pull_request'
+      - name: Validate the checked-out Git source tree
+        # Runs on every event (push/PR/dispatch): identical read-only
+        # validation, no write token required anywhere in this workflow.
         shell: bash
         run: |
           set -euo pipefail
@@ -151,77 +159,3 @@
           python -m pip check
           python -m compileall -q src tests
           python -m pytest -q
-
-      - name: Prepare missing recovered source, tests, docs, and research artifacts
-        if: github.event_name != 'pull_request'
-        shell: bash
-        run: |
-          set -euo pipefail
-          ROOT="$(cat recovered-source-root.txt)"
-          python - "$ROOT" <<'PY'
-          from pathlib import Path
-          import shutil
-          import sys
-          root = Path(sys.argv[1])
-          workspace = Path.cwd()
-          excluded = {Path("README.md"), Path("pyproject.toml"), Path(".gitignore")}
-          copied = []
-          conflicts = []
-          for source in sorted(root.rglob("*")):
-              if not source.is_file():
-                  continue
-              relative = source.relative_to(root)
-              if relative in excluded or any(part.startswith(".") for part in relative.parts):
-                  continue
-              target = workspace / relative
-              if target.exists():
-                  if target.read_bytes() != source.read_bytes():
-                      conflicts.append(relative.as_posix())
-                  continue
-              target.parent.mkdir(parents=True, exist_ok=True)
-              shutil.copy2(source, target)
-              copied.append(relative.as_posix())
-          print(f"Prepared {len(copied)} missing snapshot files; preserved {len(conflicts)} existing files with different content.")
-          print("Existing differences are not overwritten:")
-          for path in conflicts:
-              print(f"DIFF {path}")
-          print("Added files:")
-          for path in copied:
-              print(path)
-          PY
-
-      - name: Validate the completed checkout before publishing the PR
-        if: github.event_name != 'pull_request'
-        shell: bash
-        run: |
-          set -euo pipefail
-          test "$(find src/anonlab -maxdepth 1 -name '*.py' -type f | wc -l)" -eq 42
-          test "$(find tests -maxdepth 1 -name 'test_*.py' -type f | wc -l)" -eq 26
-          python -m pip install -e ".[onion-lab]" pytest
-          python -m pip check
-          python -m compileall -q src tests
-          python -m pytest -q
-
-      - name: Remove temporary extraction before staging recovery artifacts
-        if: github.event_name != 'pull_request'
-        shell: bash
-        run: |
-          set -euo pipefail
-          rm -rf recovered-source recovered-source-root.txt
-
-      - name: Open PR for missing recovered source files
-        if: github.event_name != 'pull_request'
-        uses: peter-evans/create-pull-request@v7
-        with:
-          token: ${{ secrets.GITHUB_TOKEN }}
-          branch: automation/recovered-artifact-completion-v3
-          delete-branch: true
-          commit-message: "recovery: publish remaining snapshot artifacts"
-          title: "Recovery: publish remaining recovered source and research artifacts"
-          body: |
-            This PR adds missing files from the verified v0.27.4 source snapshot, including code, tests, docs, examples, experiment artifacts, reports, and changelog.
-
-            - Adds only files absent from the current tree; existing files are not overwritten.
-            - The archive validation workflow verified the embedded snapshot checksum and ZIP integrity.
-            - The PR workflow must install the checkout itself, validate console entry points, compile the source, and pass the full test suite before merge.
-            - This does not resolve the separately tracked cryptographic PIR-verifiability research blocker.
```
