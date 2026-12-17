# Sender retransmit policy on range-SACK holes

Next slice named by #200. `experiments/native-dataplane/sender_retransmit.py`
(paired seeded discrete-event model, NOT WAN/netem, no hosts/cost):
RACK-like loss declaration (acked frame sent >=40 ms later, hole
persists >=40 ms across SACKs, or RTO 300 ms), one retransmit per
hole per RTT, retransmits capped at 5% of window per RTT oldest
first, stale SACK ignored, hole >16384 behind covered top escalated
(identical bytes would stale-reject; epoch reset needed, not sent).

Measured (N=8192, RTT 150 ms, reorder 0.5% +30 ms), completion /
retransmits / spurious:
- loss 0.1%: naive 375 ms/190/120, RTO-only 525/14/0, policy 420/14/0
  (overhead 0.17% vs naive 2.32%).
- loss 1%: naive 570/783/356, RTO-only 855/87/0, policy 765/87/0
  (overhead 1.06% vs naive 9.56%).
Adversarial: forged SACK retransmits capped at 409/RTT, cooldown
repeats 0, stale hole escalated not sent. Gate PASS.

Finding: at 1% loss the 32-block SACK cap serializes hole discovery
(policy only 0.89x RTO completion); rotating the reported blocks
would create false holes inside the covered span, so a future
report-window field is needed before rotation is safe.

No 95%-of-surface/WAN/ZK claim; 1-hop not anonymous vs relay; PIR
control-only; cache hit separate. Two-host campaign (Lucas
hosts/cost) must measure real retransmit bytes/completion.

Reproduce: `python3 sender_retransmit.py --selftest` and
`python3 -m unittest test_sender_retransmit` in that directory.
