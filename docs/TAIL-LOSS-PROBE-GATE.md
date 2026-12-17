# Tail Loss Probe gate (paired model, NOT WAN)

Gap after #206: SACK/range-SACK recovery needs a later ACKed frame.
Loss in the final flight produces no SACK hole, so recovery waits
the full RTO (1 s floor) at any RTT. Short objects pay it on every
tail loss.

Model: `experiments/native-dataplane/tail_loss_probe.py`, paired
seeded event model, legacy SACK+RTO vs SACK+TLP, same sends/losses.
PTO = max(10 ms, 2*SRTT) after last send with frames outstanding;
probe = retransmit of highest outstanding frame; its ACK reveals
remaining holes. Max 2 probes/flight, PTO spacing, RTO fallback.

## Results (completion ms, legacy -> TLP)

| RTT | tail 1 | tail 4 | tail 16 |
|-----|--------|--------|---------|
| 20 ms | 1062 -> 102 | 1062 -> 122 | 1062 -> 122 |
| 80 ms | 1092 -> 252 | 1092 -> 332 | 1092 -> 332 |
| 150 ms | 1127 -> 427 | 1127 -> 577 | 1127 -> 577 |

Controls: probe itself lost still >=200 ms better than RTO; no-loss
fires 0 probes, identical completion; ACK jitter (+160 ms) fires
<=1 spurious probe, completion unchanged; mid-flight loss unchanged
(SACK path, 0 probes).

## Tamper / fail-closed

- Probe ACK must carry the per-probe nonce and cumulative <= highest
  sent: 1000 forged ACKs ignored, nothing marked delivered, recovery
  not cancelled.
- Replayed valid ACK is idempotent.
- Probe budget enforced (cap + spacing): peer cannot induce probe
  amplification.
- Invalid SRTT rejected (fail closed).

## Non-claims

Paired model only: not WAN/netem, no hosts/cost, not 95%-of-surface
proven, no ZK, 1-hop not anonymous vs relay, PIR control-only.
Cache hit reported separate, never averaged with miss. Hosts/cost/ZK
gates unchanged, Lucas-only.
