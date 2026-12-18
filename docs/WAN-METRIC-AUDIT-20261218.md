# WAN metric audit (2026-12-18) — what 0.9521 and "45 ms tail" do NOT prove

Scope: PR #236 warm pooled dataplane numbers (native arm
`experiments/native-dataplane/warm-pool-loopback-20261218.json`, Python arm
`experiments/surface-benchmark/warm-loopback-20261218.json`). Loopback,
4 shared vCPU, errors 0. No external/WAN measurement exists yet; nothing
here is a 95%-of-surface claim. Verdict of that run stays FAIL
(`PASS_LOOPBACK_ONLY: false` in both arms).

## The three numbers, audited

1. **"45 ms tail killed" — dead absolute tail ≠ 95% tail.**
   Warm AEGIS p99 max = 6.482 ms (256 KiB, n=60, so p99 ≈ max, one sample)
   is an *absolute loopback* latency under a 45 ms ceiling. Against the
   paired surface tail it is not 95% of anything: warm 256 KiB surface
   p99 = 1.406 ms, so the p99 tail ratio surface/AEGIS = 0.217
   (p95 ratio 0.256). The 45 ms ceiling only says the old cold-connection
   stall is gone on loopback; tail *parity* with surface is unmeasured
   and, on loopback, far away.

2. **WAN80 model ratio p5 min 0.9521 — arithmetic, not measurement.**
   Formula (both arms): `ratio = (80 + surface_loopback_ms) /
   (80 + aegis_loopback_ms)`, p5 per size, min over warm sizes.
   Denominator/profile declared: a single assumed RTT of 80 ms added
   *equally to both sides*. That bakes in two gifts:
   - **Zero detour**: the 3-hop path is assumed to have the same
     propagation RTT as direct. With warm 256 KiB overhead p95 4.025 ms,
     adding just +5 ms of detour to the AEGIS side drops the model ratio
     to 0.900; +10 ms → 0.853; +20 ms → 0.772.
   - **Long-RTT dilution**: the same overhead at RTT 20 ms gives 0.841,
     at 40 ms 0.911, at 80 ms 0.953, at 150 ms 0.974. The 0.95 crossing
     is a property of the chosen 80 ms profile, not of the dataplane.
   Sensitivity above uses surface p50 1.251 ms + overhead p95 4.025 ms
   (warm 256 KiB); per-pair p5 in the JSON is 0.9521.

3. **Cold is excluded from the ratio gate.** The verdict fields
   `wan80_model_ratio_p5_min` / `wan80_model_ratio_p5_ge_0p95` are
   computed over **warm cells only** (native `mode == 1`; Python
   `warm/{size}B`), despite the field names not saying so. Cold
   256 KiB p5 = 0.9204 < 0.95, cold overhead p95 = 7.050 ms. First
   request on a fresh circuit is exactly what a user feels; a warm-only
   gate must be labelled warm-only wherever cited. The Python arm fails
   even the warm model gate (`wan80_model_ratio_p5_ge_0p95: false`);
   only the native arm passes it, and both arms FAIL the preregistered
   warm overhead target at 256 KiB (native p95 4.025 ms, Python
   8.346 ms, target ≤ 1.5 ms).

## Rules for any future WAN/surface metric (anti-theatrical)

- Denominator declared before running: direct surface, same host/network/
  time window, paired per-sample ratios (existing aggregator rules).
- Profile declared with detour: AEGIS path RTT measured, never assumed
  equal to direct; report ratio across RTT profiles (e.g. 20/40/80 ms),
  not a single favourable profile.
- Cold and warm reported and gated separately; warm-only numbers labelled
  warm-only in field names and prose. Pooling correlation cost stays
  declared alongside any warm number.
- Tail claims are ratios vs the paired surface tail (p95/p99), never an
  absolute-ms ceiling alone; state n (p99 at n=60 is one sample).
- Model ratios (constant added to loopback) are labelled model, never
  measurement, and never pass the 95 gate; only a real paired WAN run
  (netem protocol / operator hosts) can.
- No 95%/WAN/privacy/ZK claim until that run passes unrounded ≥ 0.95
  with error ≤ 1% and n ≥ 30/path. Hosts/cost remain Lucas's gate.
