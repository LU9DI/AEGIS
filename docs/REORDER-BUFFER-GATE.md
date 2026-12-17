# Receiver reorder buffer gate

Gap after #198 framing, #199 SACK, #200 range-SACK, #201 RACK:
those assume the receiver holds out-of-order frames, but no bounded
reorder buffer was specified. #201 modelled only mild sender-side
reorder (0.5%, +30 ms). `experiments/native-dataplane/reorder_buffer.py`
(paired seeded discrete-event model, NOT WAN/netem, no hosts/cost):
authenticate before buffering (tampered never buffered/acked),
strict in-order delivery, buffer only `base < seq < base+window`
(window 8192 = hard memory bound, 8192x1280 B = 10 MiB), duplicates
and stale dropped, out-of-window dropped and NOT acked (no false
progress, forged far-future seqs cannot exhaust memory), gap never
skipped by the buffer itself (gap age feeds the #201 RACK policy).

Pre-registered gate: loss 0.1%/1% x reorder 0.5%/2%/5%
(+30/+80 ms), N=8192, RTT 150 ms; 100% completion, 0 order
violations, 0 false acks, 0/1000 tamper accepted, max buffered
<= window, p95 latency and completion <= unbounded +5 ms, extra
wire bytes 0. Adversarial 100k forged far-future seqs: 0 buffered,
0 acked. Gate PASS (7 unit tests).

Measured (completion ms / p95 latency ms / max buffered /
naive deliver-on-arrival inversions):
- loss 0.1%: 338.8 / 114.0 / 5608, 5587, 5416 / 46, 163, 432
  (reorder 0.5%+30, 2%+30, 5%+80 ms)
- loss 1%: 357.6 / 114.9 / 5566, 5552, 5377 / 114, 228, 495
Proposed equals unbounded on latency/completion in every cell
(the bound costs honest traffic nothing); head-of-line hold is
dominated by the retransmit flight, not reorder extent, at this
pacing. Overhead: 0 extra wire bytes, memory capped at window.

No 95%-of-surface/WAN/ZK claim; 1-hop not anonymous vs relay;
PIR control-only; cache hit separate. Two-host campaign (Lucas
hosts/cost gate) must measure real reorder extent/hold.

Reproduce: `python3 reorder_buffer.py --selftest` and
`python3 -m unittest test_reorder_buffer` in that directory.
