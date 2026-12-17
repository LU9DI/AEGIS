# Hop-local ACK vs end-to-end ACK: privacy per hop + p95 (95% velocity)

2026-12-16. Follows #188 (native prototype, GPT condition: full AEAD +
real RTT/loss), #190 (FEC/hop loss) and #191 (WAN/netem harness,
end-to-end SACK only; hop-local retransmission buffering explicitly
not implemented there). This slice closes that integration gap in the
harness: `--ack=hop` inserts a real relay thread per hop between
per-link impairment proxies. No deploy, no cost, synthetic payloads,
PIR stays control/discovery only, cache hit is never averaged into
these miss numbers, 1-hop bulk is not anonymous (NON-CLAIMS NC-1..NC-6
unchanged, no anonymity/ZK claim).

## What changed in the harness

- Chain: sender -> proxy -> relay1 -> proxy -> ... -> receiver
  (hops+1 links). Relay i peels AEAD layer (hops-1-i) with full tag
  verify on every arrival, buffers the peeled frame (bounded:
  window/frame + 64 frames; overflow drops without ACK, counted as
  `relay_buffer_drops`), ACKs only its upstream link (cum + 1024-bit
  SACK of frames it has buffered), and retransmits downstream from
  its buffer on the downstream link's SACK hole (>=3 later acked,
  age >= 1.5 link RTT) or RTO = max(2.5 link RTT, 50 ms), paced at
  link rate. Downstream ACKs terminate at the relay.
- Pairing: per-link delay splits the paired RTT; per-link loss is
  compounded so end-to-end loss probability matches the paired e2e
  cell (`per_link_loss_pct` in JSON); every link is shaped at the
  full cell rate, so the bottleneck rate matches direct but total
  network link capacity is (hops+1)x — hop gains are not free.
- Completion requires receiver delivery, not first-hop ACK.
  `lat_rx_*` (first-send -> receiver arrival, header timestamp set
  only on first send) is the comparable latency in every arm.
  `lat_*` (sender ACK) is first-link only in hop mode: comparing it
  across ack scopes would be dishonest and is not done here.
- Still userspace emulation (AF_UNIX datagrams, Bernoulli loss, no
  IP stack/NIC/cross-host scheduling), same limits as
  WAN-NETEM-HARNESS-95.md. The real-netem/two-host gate stays open.

## Numbers (median of 3, seeds 42-44, recovery mode)

8 MiB at 100 Mb/s, 32 MiB at 500 Mb/s (32 KiB frames). All 120 runs
complete, verify_fail = 0, relay_buffer_drops = 0. One cell
(B-hop 100/50/0) was host-contaminated in the matrix run
(relay_retx 290 at 0% loss, goodput 53.9% of direct — spurious
retransmits under shared-VM contention); it was rerun median-of-3
with the same seeds and the rerun is tabled (94.3/95.3/95.2 Mb/s,
relay_retx 0). Ratios >100% are mechanism, not noise, where loss is
present: localizing retransmission to the lossy link beats direct's
full-RTT end-to-end recovery at the same bottleneck rate and same
end-to-end loss probability.

| Mb/s | RTT | loss% | arm | goodput | %direct | rx p50 | rx p95 | rx p99 | drain ms | CPU% | retx tx/relay |
|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---|
| 100 | 50 | 0 | direct | 92.0 | 100.0% | 30 | 31 | 34 | 55 | 8 | 0/0 |
| 100 | 50 | 0 | C-e2e | 92.6 | 100.7% | 30 | 31 | 31 | 56 | 11 | 0/0 |
| 100 | 50 | 0 | C-hop | 94.1 | 102.4% | 32 | 37 | 44 | 38 | 17 | 0/0 |
| 100 | 50 | 0 | B-e2e | 90.5 | 98.4% | 33 | 34 | 43 | 57 | 12 | 0/0 |
| 100 | 50 | 0 | B-hop | 95.2 | 103.5% | 35 | 36 | 37 | 36 | 30 | 0/0 |
| 100 | 50 | 5 | direct | 82.4 | 100.0% | 27 | 101 | 103 | 114 | 9 | 30/0 |
| 100 | 50 | 5 | C-e2e | 83.4 | 101.2% | 27 | 101 | 104 | 103 | 11 | 30/0 |
| 100 | 50 | 5 | C-hop | 81.8 | 99.3% | 30 | 65 | 106 | 134 | 16 | 16/11 |
| 100 | 50 | 5 | B-e2e | 83.2 | 101.0% | 27 | 101 | 103 | 102 | 12 | 30/0 |
| 100 | 50 | 5 | B-hop | 86.8 | 105.3% | 44 | 62 | 119 | 92 | 29 | 10/32 |
| 100 | 50 | 20 | direct | 66.7 | 100.0% | 26 | 104 | 178 | 171 | 8 | 135/0 |
| 100 | 50 | 20 | C-e2e | 66.5 | 99.6% | 26 | 104 | 179 | 177 | 9 | 135/0 |
| 100 | 50 | 20 | C-hop | 72.5 | 108.6% | 29 | 104 | 178 | 178 | 14 | 65/58 |
| 100 | 50 | 20 | B-e2e | 63.6 | 95.3% | 27 | 104 | 180 | 177 | 9 | 135/0 |
| 100 | 50 | 20 | B-hop | 82.7 | 123.9% | 36 | 105 | 124 | 88 | 28 | 33/90 |
| 100 | 150 | 0 | direct | 81.5 | 100.0% | 80 | 81 | 81 | 156 | 10 | 0/0 |
| 100 | 150 | 0 | C-e2e | 81.5 | 100.0% | 80 | 81 | 81 | 155 | 11 | 0/0 |
| 100 | 150 | 0 | C-hop | 89.3 | 109.6% | 82 | 83 | 84 | 82 | 18 | 0/0 |
| 100 | 150 | 0 | B-e2e | 81.2 | 99.7% | 80 | 81 | 82 | 156 | 11 | 0/0 |
| 100 | 150 | 0 | B-hop | 88.5 | 108.6% | 88 | 90 | 90 | 88 | 30 | 0/0 |
| 100 | 150 | 5 | direct | 63.7 | 100.0% | 77 | 301 | 303 | 359 | 9 | 30/0 |
| 100 | 150 | 5 | C-e2e | 63.7 | 100.0% | 77 | 301 | 303 | 358 | 9 | 30/0 |
| 100 | 150 | 5 | C-hop | 61.4 | 96.4% | 79 | 82 | 305 | 409 | 14 | 16/11 |
| 100 | 150 | 5 | B-e2e | 63.5 | 99.7% | 77 | 301 | 303 | 359 | 10 | 30/0 |
| 100 | 150 | 5 | B-hop | 69.9 | 109.8% | 82 | 137 | 308 | 281 | 28 | 10/21 |
| 100 | 150 | 20 | direct | 39.9 | 100.0% | 76 | 303 | 528 | 898 | 6 | 135/0 |
| 100 | 150 | 20 | C-e2e | 39.8 | 99.7% | 76 | 303 | 528 | 899 | 7 | 135/0 |
| 100 | 150 | 20 | C-hop | 49.0 | 122.7% | 78 | 304 | 418 | 650 | 11 | 65/58 |
| 100 | 150 | 20 | B-e2e | 39.9 | 99.8% | 76 | 303 | 529 | 898 | 7 | 135/0 |
| 100 | 150 | 20 | B-hop | 63.3 | 158.5% | 83 | 303 | 362 | 361 | 25 | 33/92 |
| 500 | 50 | 5 | direct | 383.4 | 100.0% | 26 | 100 | 102 | 140 | 17 | 58/0 |
| 500 | 50 | 5 | C-e2e | 382.0 | 99.6% | 27 | 101 | 102 | 142 | 21 | 58/0 |
| 500 | 50 | 5 | C-hop | 421.5 | 109.9% | 28 | 65 | 104 | 88 | 37 | 29/28 |
| 500 | 50 | 5 | B-e2e | 382.8 | 99.8% | 26 | 101 | 103 | 140 | 22 | 58/0 |
| 500 | 50 | 5 | B-hop | 431.9 | 112.6% | 31 | 49 | 106 | 74 | 64 | 16/38 |
| 500 | 150 | 20 | direct | 156.8 | 100.0% | 76 | 302 | 528 | 1106 | 11 | 268/0 |
| 500 | 150 | 20 | C-e2e | 156.7 | 100.0% | 76 | 303 | 529 | 1105 | 12 | 268/0 |
| 500 | 150 | 20 | C-hop | 256.5 | 163.6% | 78 | 303 | 526 | 472 | 28 | 120/119 |
| 500 | 150 | 20 | B-e2e | 155.0 | 98.9% | 77 | 322 | 531 | 1111 | 14 | 268/0 |
| 500 | 150 | 20 | B-hop | 281.1 | 179.3% | 88 | 303 | 364 | 396 | 50 | 62/183 |

Reading against the gates (emulation only):

- Gate A throughput >=95% of paired direct: C-hop 96.4-163.6%,
  B-hop 103.5-179.3% in all 8 cells. The >100% cells are loss cells
  where direct itself collapses under end-to-end recovery; they do
  not mean the relay path is faster than an unimpaired direct path.
- Gate B latency: rx p95 in hop mode is better than e2e at
  100/50/5 (65/62 vs 101 ms), 100/150/5 (82/137 vs 301) and
  500/50/5 (65/49 vs 101); equal at 20% loss (p95 frame needs a
  retransmit either way, ~303-304 ms at RTT 150) while rx p99 and
  drain improve 1.3-2.8x (e.g. 500/150/20 B-hop drain 396 vs
  1111 ms e2e). At 0% loss hop costs +2-9 ms rx p50/p95 (relay
  processing/polling) — the privacy/locality mechanism is not free
  on clean links. CPU rises to 25-64% of one core for B-hop
  (all threads in one process on a shared 1.5-CPU VM).

## Privacy: what each hop observes

Adversary model for this analysis: a relay or passive observer on one
link, honest-but-curious or logging; collusion across hops and a
global passive observer are explicitly not defended here (NC-1/NC-2).

| Observer | e2e ACK (before) | hop-local ACK (this slice) |
|---|---|---|
| Sender | Full receiver SACK bitmap: exact downstream loss pattern and receiver progress | Only first relay's buffered cum/SACK; downstream loss/receiver progress hidden except via timing of window reopening |
| Relay i | (no relay existed; nested layers peeled only at receiver) | Prev/next peer identity, frame count/sizes/timing, plaintext seq/total/plen header, its own link's SACK/loss pattern, peeled payload (plaintext for hops=1; still-sealed inner layers for hops=3) |
| Receiver | Sender timing/sizes, plaintext | Last relay as peer; sender identity only via timing/size correlation |
| Passive observer, one link | Data frames + returning full SACK bitmap (flow progress + loss map of whole path) | Data frames + that link's ACK cum/SACK only; other links' loss/progress not in the ACK |
| Colluding relays / global observer | Full correlation | Still full timing/size/count correlation across hops; hop ACK removes ACK-content leakage, not traffic correlation |

Residual leaks and non-claims:

- ACKs are unauthenticated plaintext by default (`ACK1` + cum +
  bitmap): a spoofed ACK can falsely advance a window or suppress
  retransmission. Opt-in `--ack-auth=hmac` (2026-12-17, below)
  authenticates them in the harness; production per-link keys from
  the handshake are still not implemented, not claimed.
- Header seq/total/plen and the first-send timestamp are plaintext;
  frame sizes/count/timing/pacing cadence leak flow shape to every
  hop. No padding/cover is added here.
- Relay buffering is a memory/DoS surface: bounded in the harness
  (drop without ACK on overflow), but a production relay needs
  per-circuit quotas and fairness (existing scheduler docs apply).
- Hop-local ACK changes delivery semantics: sender ACK means
  "first relay buffered", not "receiver delivered". Applications
  needing end-to-end delivery proof need a separate authenticated
  end-to-end receipt, whose own metadata must be reviewed.
- Nothing here proves anonymity, correlation resistance or ZK;
  1-hop bulk relay sees plaintext and both peers. PIR remains
  control/discovery only; multipath remains tail-only with doubled
  correlation surface (#191).

## Decision recorded / question for GPT

Decision (routine, for GPT review via issue #179): adopt hop-local
ACK + bounded relay buffer as the bulk data-plane recovery mechanism
to carry into the real-netem/two-host campaign, over end-to-end SACK,
because it wins or ties p95 and wins drain/p99 under loss while
removing downstream SACK content from upstream observers, at
+2-9 ms clean-link latency and higher relay CPU/memory cost.
Open questions: (1) per-link ACK keys from the handshake (harness
ACK2 uses one per-run bench key) and whether the end-to-end delivery
receipt can avoid reintroducing the SACK leak; (2) buffer quota/fairness policy per circuit; (3) whether
B (3-hop) hop-ACK CPU (up to 64% of one core in-process at
500 Mb/s) is acceptable per relay host or needs the Rust cache/
multipath path first.

## Authenticated ACK (ACK2, opt-in, 2026-12-17)

`--ack-auth=hmac`: ACK2 = 152 B (ACK1 body with ACK2 magic + 16 B
truncated HMAC-SHA256 over the body; +11.8% ACK bytes vs 136 B).
Key = SHA256(domain || bench AEAD key) — random combined, seed-derived
split (both sides agree, no new flag); one key per run, **not**
per-link, bench-only. Verification fail-closed at sender and at each
relay's downstream link: bad-tag ACK2 and legacy ACK1 downgrade are
rejected and counted (`ack_auth_fail` in JSON), never applied. Replay
of a genuine old ACK is idempotent (`acked[]` only grows). `FIN1`
stays unauthenticated (only ends post-complete rx grace, never sets
complete). Default remains ACK1, so netem campaign evidence (#218/#219)
is byte-identical; enabling ACK2 in the netem matrix is a separate
pre-registration.

Evidence (userspace emulation, not WAN; no 95%/ZK claim):
- Selftest `ack_auth_ok=1` (genuine verifies; tampered cum and ACK1
  downgrade rejected).
- Split spoof regression (`test_wan_harness.py::split_ack_spoof`):
  proxy injected 111 forged ACKs claiming cum==total (ACK1 + zero-tag
  ACK2); `ack_auth_fail=100` counted at tx, tx completed only via 50
  genuine ACK2s, rx received=50/50.
- Paired cost, 100 Mb/s / RTT 50 / 20% loss / 4 MiB / hops=3 /
  `--ack=hop`, median seeds 42-44: legacy goodput 76.21 Mb/s, rx p95
  101.1 ms, CPU 26.0% vs HMAC 76.38 Mb/s, 101.0 ms, 29.4% — cost is
  CPU (+3.4 pp of one core in-process) and ACK bytes, not goodput/p95
  at this cell. All runs complete, `ack_auth_fail=0` without spoofing.

## Reproduce

    cc -O2 -Wall -Werror -o wan_harness experiments/native-dataplane/wan_harness.c -lcrypto -lpthread -lm
    ./wan_harness --selftest
    ./wan_harness --rate-mbps=100 --rtt-ms=150 --loss-pct=20 --hops=1 --ack=hop
    ./wan_harness --rate-mbps=100 --rtt-ms=50 --loss-pct=20 --hops=3 --ack=hop --ack-auth=hmac
    python3 experiments/native-dataplane/ack_hop_matrix.py --binary ./wan_harness --reps 3
    python3 experiments/native-dataplane/test_wan_harness.py

Open gate unchanged: netem_operator.sh --apply / two-host campaign
with paired direct before any external 95% claim.
