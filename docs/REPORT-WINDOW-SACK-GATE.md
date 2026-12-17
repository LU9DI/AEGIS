# Rotating report-window range-SACK gate

Next slice named by #201: the #200 range-SACK reports only the first
32 received blocks, so at 1% loss hole discovery serializes over
retransmit flights (completion 765 ms, only 0.89x RTO-only), and
rotating the reported blocks was unsafe because flags=2 inference
treats every non-block seq inside the covered span as a hole.

`experiments/native-dataplane/report_window_sack.py` (codec + paired
seeded discrete-event model, NOT WAN/netem, no hosts/cost): flags=3
on #198 framing, payload `base u32 | win_off u16 | win_len u16 |
nblocks u8 | blocks rel. window start` — wire = flags=2 + 4 B
(209 B at 32 blocks). Sender inference is exact: below base acked,
in-block acked, in-window non-block = hole, everything else UNKNOWN
(never hole, never acked; prior knowledge retained). The receiver
pages received intervals into ≤32-block windows that partition
`[base, top]` (each window starts where the previous page's last
block ended) and cycles one page per SACK (15 ms = RTT/10), so every
hole is a hole in exactly one page and all holes are known within
`ceil(intervals/32)` SACKs. #201 RACK rules unchanged (reo window,
per-hole RTT cooldown, 5%-of-window per-RTT cap, stale-base ignore,
>16384 escalation), applied to report-window holes only. Fail-closed
validation: window beyond the 8192 in-flight window, out-of-window /
overlapping blocks, n>32, truncated payloads rejected; AEAD
tamper/replay rejected before parsing.

Measured (N=8192, RTT 150 ms, 0.5% reorder +30 ms; first32 mode
reproduces #201 exactly: 420/765 ms, rtx 14/87):
- loss 0.1%: first32 420 ms → rotate 420 ms (1 page, no cost),
  rtx 14/14, spurious 0/0.
- loss 1%: first32 765 ms → rotate 645 ms (0.84x), all holes known
  555 → 330 ms, rtx 87/87 (1.06% overhead), spurious 0/0,
  false holes 0, reports 45 → 37. Extra seeds 1/42/777/99 at 1%:
  rotate/first32 ratio 0.74–0.79, all complete.
- Partition exactness: 3 pages at 1%, union of page holes = exact
  lost set; tamper 161/161 rejected; forged windows 6/6 rejected;
  forged all-hole window capped at 409 rtx/RTT, cooldown repeats 0,
  unknown-region retransmits 0. Gate PASS (6 unit tests).

No 95%-of-surface/WAN/ZK claim; 1-hop bulk not anonymous vs relay;
PIR control-only; cache hit separate. Two-host campaign (Lucas
hosts/cost gate) must measure real discovery/completion and reverse
bytes. Next bottleneck after this: congestion/pacing interaction
with the now-unserialized retransmit burst (87 rtx in one RTT at 1%
loss vs forward pacing), still model-only until hosts exist.

Reproduce: `python3 report_window_sack.py --selftest` and
`python3 -m unittest test_report_window_sack` in that directory.
