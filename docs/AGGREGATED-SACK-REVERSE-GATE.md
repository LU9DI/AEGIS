# Aggregated SACK — reverse-path gate (codec + paired emulation, not WAN)

Date: 2026-12-16. #198 implemented compact forward framing (72 B);
#197 only modelled ACK aggregation (k) with a 96 B ACK parameter.
This slice implements the reverse half: SACK payload 12 B (cumulative
base uint32 + 64-bit bitmap) as a compact AEAD frame (flags=1), wire
84 B, emitted once per k frames (k from #197 gates: reverse util
<=50%, ACK interval <=RTT/10). Holes inside the bitmap are exact
retransmit candidates; seqs above the window are unknown, never
assumed acked. Tamper 36/36 single-bit flips rejected; replay and
non-SACK frames rejected.

Paired emulation (labelled model, NOT WAN/netem; ACK-clock throttle
assumption stated in code), fwd 500 Mb/s, PMTU 1280, RTT 150 ms:

| reverse | legacy ACK/frame util (throttle) | aggregated k | util | interval | ACK B/fwd MiB legacy→agg |
|---:|---:|---:|---:|---:|---:|
| 5 Mb/s | 7.50 (0.133) | 16 | 0.41 | 0.328 ms | 83331→4557 |
| 10 Mb/s | 3.75 (0.267) | 8 | 0.41 | 0.164 ms | 83331→9114 |
| 20 Mb/s | 1.875 (0.533) | 4 | 0.41 | 0.082 ms | 83331→18229 |

Gate PASS all cells. Cache hit separate, never averaged. No
95%-of-surface/WAN/ZK claim; 1-hop bulk not anonymous vs relay; PIR
control-only. Next: two-host campaign (#196, Lucas hosts/cost) must
measure real reverse bytes paired vs direct. Routine decision for
GPT review; merge only CI green.

Reproduce: `python3 experiments/native-dataplane/aggregated_sack.py --selftest`
and `python3 -m unittest test_aggregated_sack` in that directory.
