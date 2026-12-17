# Range-SACK + scaled replay: BDP window gate

Composing #198 (compact framing, replay window 1024) and #199
(SACK bitmap 64) exposes a window cap neither gate sized: exact
recovery allows only 64 frames in flight (tracker drops seqs past
base+64; a hole retransmit >1024 behind the top is stale-rejected).
At 500 Mb/s / RTT 150 ms / PMTU 1280, BDP = 7,325 frames, so the
cap is 4.37 Mb/s = 0.87% of the cell.

`experiments/native-dataplane/range_sack.py` (codec + paired traces,
NOT WAN/netem, no hosts/cost): interval-set tracker, range-SACK
flags=2 (base + up to 32 offset/len blocks, wire 81 B at 1 block,
205 B capped; omitted ranges stay unknown, never false-acked),
replay window 16384, retransmit = identical frame bytes,
aggregation k from actual wire (reverse util <= 50%, interval
<= RTT/10 at rev 5 Mb/s).

Measured: old tracker base stalls at 67/8192 after hole fill,
range tracker reaches 8192; late hole accepted once, replay and
33/33 tamper rejected; iid 0.1%/1% holes exact in covered span,
false_ack=0, k=17/33, rev util 0.483/0.485. Gate PASS.

No 95%-of-surface/WAN/ZK claim; 1-hop not anonymous vs relay; PIR
control-only; cache hit separate. Next: two-host campaign (#196,
Lucas hosts/cost) measures real window and reverse bytes; sender
retransmit policy on these holes is the following slice.

Reproduce: `python3 range_sack.py --selftest` and
`python3 -m unittest test_range_sack` in that directory.
