# Joint BDP-cap (#206) + tail-probe (#207) gate

Both mechanisms were measured alone. Unmeasured interaction:
under burst loss + jitter + reordering *simultaneously*
(WAN-emulation-style impairments in a seeded model, NOT
WAN/netem, no hosts/cost), does cap+TLP together still cut
tail-recovery p99 without inflating retransmissions (probe +
spurious SACK rtx) or breaking throughput? Verified live
2026-12-17: #206 and #207 merged, main HEAD 9575426.

## Slice

`experiments/native-dataplane/joint_bdp_tlp.py`: 4096 frames,
100 Mb/s, 1280 B, RTT base 80 ms (BDP 781), buffer 256,
batch pacing 16, mu_est 1.1x (the #206 stress cell), 40
paired seeds x 4 modes (legacy W=8192/no-TLP, cap-only,
tlp-only, joint). Impairments all at once, pre-drawn per seq
for pairing: Gilbert-Elliott burst loss (~1.5% mean, mean
burst ~8), forward jitter U(0,12 ms), reordering 2% of frames
+U(15,45 ms). Range-SACK sweep every 20 ms, RACK guard hole
older than SRTT+60 ms. Tail: PTO=max(10,2*SRTT), probe =
highest outstanding, max 2/flight, nonce-checked probe ACK
reveals holes, RTO 1000 ms fallback (one hole per RTO, as in
#207's legacy). Cap: W=ceil(mu_est*RTT)+32 via
`inflight_cap.window_cap` (#206). Recovery = completion -
ideal (N/mu + RTT/2).

## Gate

1. All modes complete all trials.
2. Joint recovery p99 <= 0.70 x legacy p99, and <= cap-only p99.
3. No retransmission inflation: joint rtx mean <=
   1.10 x legacy + 4.
4. No throughput break: joint completion p50 <=
   1.03 x legacy p50.
5. Joint queue drops < legacy.
6. Tamper: 1000 forged probe ACKs ignored, replay ignored,
   1000 forged window ACKs cannot inflate W, invalid
   SRTT/mode fail-closed.

## Measured (paired seeded model, gate PASS)

| mode | compl. p50 | recovery p99 | rtx mean | probes | drops |
|---|---|---|---|---|---|
| legacy | 616.2 ms | 5541.3 ms | 709.3 | 0 | 90.2 |
| cap-only | 610.0 ms | 5550.5 ms | 270.4 | 0 | 0 |
| tlp-only | 616.2 ms | 327.6 ms | 710.5 | 1.10 | 90.2 |
| joint | 610.0 ms | 429.4 ms | 271.2 | 0.42 | 0 |

Joint cuts tail-recovery p99 by 92% vs legacy, retransmits
62% fewer frames (cap removes drop-tail + spurious SACK rtx),
completion p50 unchanged (-1%). Honest interaction cost:
joint p99 (429 ms) is worse than tlp-only (328 ms) - the cap
also bounds the rtx burst after probe hole-reveal - while
joint needs fewer probes (0.42 vs 1.10). Extra seed sets
(offset 1000/2000, 40 each) also PASS: joint p99 391/432 ms
vs legacy 2371/11046 ms. Tamper: 1001/1001 forged+replay
probe ACKs ignored, 1000/1000 forged window ACKs ignored,
3/3 invalid SRTT rejected.

Reproduce: `python3 joint_bdp_tlp.py --selftest` and
`python3 -m unittest test_joint_bdp_tlp` in that directory.

No WAN/95%-of-surface/ZK claim; 1-hop bulk not anonymous vs
relay; PIR control-only; cache hit separate. Two-host
campaign (Lucas hosts/cost gate) must measure real
queueing/recovery. Jules reading 31/12.
