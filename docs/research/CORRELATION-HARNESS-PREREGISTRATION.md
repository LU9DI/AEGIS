# Correlation harness — pre-registration (synthetic)

Status: implemented slice for #165 (depends on #160 model), coordinated in
#171. **Synthetic and labelled as such.** Nothing here is evidence of
anonymity or resistance to a real/global observer; no cover arm may be
declared "resistant" from this harness.

## Pre-registered before results

- Grid: seeds `[11, 29, 47]` × four cover arms from #165 (`none`, `fixed`,
  `adaptive_smoothed`, `threshold`) × concurrency `[4, 12, 32]` clients.
  Full grid runs; no seed/arm/concurrency cell is dropped for an
  unfavourable result (`PREREGISTERED` in
  `src/anonlab/correlation_harness.py`).
- Hypothesis: cover arms change client-level top-1 vs `none`; the
  threshold arm additionally leaks via observable activation transitions
  (threshold `k` is a hypothesis, not a k-anonymity proof).
- Metrics are per client/session (top-1, top-k, false pairing, mean rank,
  confidence calibration/ECE) plus cost (bandwidth overhead ratio, mean
  added latency, activation transitions) — not per-message accuracy.
- Baseline: delay-aware statistical scorer using the known exponential
  delay distribution; cover events are flow-merged into candidate egress
  flows and surplus egress events are not penalised.
- Splits: calibration and evaluation client groups are disjoint;
  open-world egress distractors have no ingress counterpart.

## Routine decisions (for GPT review, #171)

1. Client-level metrics and delay-aware baseline are prerequisites before
   any cover-traffic number is quoted.
2. Analytic baseline; softmax temperature is fitted by NLL on the
   group-disjoint calibration group only (deterministic grid), and
   evaluation reports ECE before/after. A fitted classifier is a later slice.
3. Standalone stdlib module, no I/O/secrets, deterministic digest
   (same seed+config ⇒ same SHA-256) as the regression invariant.
4. CPU/RAM/energy and adaptive-attacker evaluation from #165 remain open;
   this slice covers timing correlation + bandwidth/latency cost only.

## Reproduce

```bash
python -m anonlab.correlation_harness   # synthetic grid, digests printed
python -m pytest tests/test_correlation_harness.py
```
