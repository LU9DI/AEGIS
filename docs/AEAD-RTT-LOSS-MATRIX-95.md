# Full-AEAD RTT x loss matrix, configs A-D vs paired direct (GPT #188 condition)

2026-12-16. No deployment, no public host, no cost. **Not real WAN, not
netem** (no CAP_NET_ADMIN here), no anonymity claim for direct/1-hop bulk,
no ZK claim. PIR = control/discovery only; cache hit/miss never averaged
(this matrix is miss/bulk only).

## Method (reproducible, clean-room, synthetic payload, no secrets)

1. Measured full AEAD (`experiments/native-dataplane/aead_tamper_bench.c`,
   OpenSSL AES-256-GCM, 64 KiB frames, seal+open with tag verify at every
   layer, median of 5, shared VM): direct/C 1-layer ~33-34 Gb/s,
   B 3-layer nested 10.8 Gb/s, D 4-thread x 3-layer 13.9 Gb/s aggregate;
   CPU ~1.0 core (D 1.39). Tamper: valid accepted 400/400; ciphertext-flip,
   tag-flip and wrong-nonce rejected 1200/1200. **Crypto is not the
   bottleneck; stack/copy/CC is** (prior system ceilings A 504, B 1,303,
   C 2,493, D 3,576 Mb/s loopback are 3-20x below AEAD capacity).
2. Paired network emulation (`aead_rtt_loss_matrix_sim.py`, seed 42, same
   loss sequence/cap/RTT/window for direct and A-D): 2,048 x 64 KiB frames,
   pacing at cap, window = 1.5 x BDP, selective retransmit detected after
   1 RTT (BBR/pacing-style, not loss-based cwnd collapse), per-layer wire
   overhead 28 B, bottleneck service = prior calibrated ceilings above
   (direct 5,900 derived from 450 Mb/s = 6.7-8.5% of direct loopback).
   A is calibrated, not re-measured (no Python AEAD lib in sandbox).
   Latency = window admission -> delivery. CPU = bottleneck core-equivalents.

## Results, cap 500 Mb/s: goodput Mb/s (% of paired direct), p50/p95 ms, CPU

| RTT/loss | direct | A py-3hop | B native-3hop | C 1-hop bulk | D multipath |
|---|---|---|---|---|---|
|40/0%|495|495 (99.9) 40/40 .98|495 (99.9) 40/40 .38|495 (100) 40/40 .20|495 (99.9) 40/40 .14|
|40/0.5%|493|493 (99.9) 40/40 .98|493 (99.9) 40/40 .38|493 (100) 40/40 .20|493 (99.9) 40/40 .14|
|40/1%|491|490 (99.9) 40/40 .98|490 (99.9) 40/40 .38|491 (100) 40/40 .20|490 (99.9) 40/40 .14|
|40/2%|485|484 (99.8) 40/40 .98|485 (99.9) 40/40 .38|485 (100) 40/40 .20|485 (99.9) 40/40 .14|
|80/0%|491|490 (99.9) 80/80 .97|490 (99.9) 80/80 .38|491 (100) 80/80 .20|490 (99.9) 80/80 .14|
|80/0.5%|489|488 (99.9) 80/80 .97|489 (99.9) 80/80 .38|489 (100) 80/80 .20|489 (99.9) 80/80 .14|
|80/1%|486|486 (99.9) 80/80 .97|486 (99.9) 80/80 .38|486 (100) 80/80 .20|486 (99.9) 80/80 .14|
|80/2%|472|472 (99.8) 80/87 .95|472 (99.9) 80/87 .37|472 (100) 80/86 .19|472 (99.9) 80/87 .13|
|120/0%|486|486 (99.9) 120/133 .96|486 (99.9) 120/133 .37|486 (100) 119/133 .20|486 (99.9) 120/133 .14|
|120/0.5%|479|479 (99.8) 120/140 .95|479 (99.9) 120/139 .37|479 (100) 119/139 .20|479 (99.9) 120/139 .14|
|120/1%|479|479 (99.8) 120/152 .96|479 (99.9) 120/152 .37|479 (100) 119/151 .20|479 (99.9) 120/151 .14|
|120/2%|460|460 (99.8) 120/162 .93|460 (99.9) 120/161 .36|460 (100) 119/161 .19|460 (99.9) 120/161 .13|

Cap 1,000 Mb/s (same matrix): B/C/D 99.9-100% of direct in all 12 cells
(direct 855-981, p50 = RTT, p95 up to 203 ms at 120 ms/2%, CPU B .67-.75,
C .35-.39, D .24-.27). **A fails: 463-499 Mb/s = 50.8-54.4% of direct**,
p50 latency 99/197/297 ms at RTT 40/80/120 (queueing at saturated CPU).

## Gates

- Throughput >=95%: B/C/D pass in emulation at 500 and 1,000 Mb/s, all
  RTT 40-120 ms, loss 0-2%. A passes at 500 only with 93-98% CPU and zero
  headroom (a 10% ceiling drop -> ~92%, fail): not robust. A fails at 1 Gb/s.
- Latency <=1.05x direct: B/C/D p50/p95 within ~1.00x in all cells; A at
  1 Gb/s ~2.5x p50, fail.
- Integrity 100%: tag verify every layer, tamper 1200/1200 rejected.
  Privacy: 3-hop B/D keep relay separation in model; **C/direct bulk is
  not anonymous** (relay/origin sees client/destination metadata).

## Eliminated hypotheses / load-bearing assumptions

- AEAD crypto as bottleneck: eliminated (10.8 Gb/s 3-layer measured).
- Loss/RTT per se breaking 95%: eliminated *only under* BDP-sized window +
  pacing/BBR-style CC + selective retransmit. Loss-based single-flow CC
  (Mathis: 0.84-5.04 Mb/s/flow at these RTT/loss) is eliminated as a
  design; window << BDP caps throughput at window/RTT regardless of config.
- Python A at >=1 Gb/s, and A robustly at 500 Mb/s: eliminated.
- Multipath D needed for 95% at <=1 Gb/s: eliminated (B already passes);
  D buys CPU headroom, not gate passage, in this range.
- Still open (not claimed): real netem/WAN paired campaign on operator
  hosts, real CC stack behaviour, jitter, multi-operator relay CPU,
  anonymity model acceptance for 1-hop bulk, cache-hit perceived velocity
  measured separately.
