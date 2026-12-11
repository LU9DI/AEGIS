# PIR two-server vs plain encrypted fetch — cost benchmark (roadmap item 6)

Harness: `experiments/pir_cost_benchmark.py` · Raw output:
`experiments/pir-cost-benchmark-v0.27.json` · Seed 20261211, 5 repeats/cell,
median reported. Base revision: `07fd4b2` (main, PR #41).

Roadmap item 6 asks to benchmark any application-specific FHE use against
PIR/plain encrypted fetch, with no generic FHE claim for full-page browsing.
No FHE backend exists in this repo and none was added or measured here. This
report establishes the two baselines a future FHE (or single-server PIR)
proposal must beat at equal (N, R) before claiming an advantage.

## Strategies compared (identical synthetic databases)

1. **Two-server XOR PIR** (measured locally, `anonlab.pir_two_server`):
   upload 2·ceil(N/8) bytes, download 2·R bytes, expected server XOR work
   N·R/2 bytes per replica. Neither replica learns the index, assuming two
   non-colluding replicas with identical databases.
2. **Plain encrypted fetch** (analytic model): upload 128 B, download
   R + 32 B, server work O(R), one server — but the server learns exactly
   which record was fetched. Constants are stated in the harness, not
   measured transfers.
3. **Full-database download** (analytic): download N·R bytes; the server
   learns nothing about the index.

## Results (total wire bytes; PIR time = local median of 5)

| N | R (B) | PIR total | Plain total | Full total | PIR/plain | PIR server work vs plain (per replica) | PIR median ms |
|---|---|---|---|---|---|---|---|
| 16 | 256 | 516 | 416 | 4,224 | 1.24x | 8x | 0.3 |
| 16 | 4,096 | 8,196 | 4,256 | 65,664 | 1.93x | 8x | 8.2 |
| 16 | 16,384 | 32,772 | 16,544 | 262,272 | 1.98x | 8x | 29.3 |
| 256 | 256 | 576 | 416 | 65,664 | 1.38x | 128x | 4.8 |
| 256 | 4,096 | 8,256 | 4,256 | 1,048,704 | 1.94x | 128x | 125.6 |
| 256 | 16,384 | 32,832 | 16,544 | 4,194,304 | 1.98x | 128x | 606.8 |
| 1,024 | 256 | 768 | 416 | 262,272 | 1.85x | 512x | 20.4 |
| 1,024 | 4,096 | 8,448 | 4,256 | 4,194,304 | 1.98x | 512x | 688.9 |
| 1,024 | 16,384 | 33,024 | 16,544 | 16,777,344 | 2.00x | 512x | 2,580.7 |
| 4,096 | 256 | 1,536 | 416 | 1,048,704 | 3.69x | 2,048x | 81.3 |
| 4,096 | 4,096 | 9,216 | 4,256 | 16,777,344 | 2.17x | 2,048x | 1,655.7 |
| 4,096 | 16,384 | 33,792 | 16,544 | 67,108,992 | 2.04x | 2,048x | 7,135.9 |

All 12 cells: retrieval correct 5/5, measured query/response sizes exactly
match the analytic formulas. Crossover vs full download at R=4,096 is N=2 —
PIR wire cost beats full download for essentially any non-trivial database.

## Interpretation (bounded)

- The privacy premium over plain fetch is ~2x download bytes (plus the
  ceil(N/8)-byte mask upload to each of two replicas; visible when R is
  small and N large: 3.69x total at N=4,096, R=256) and, dominantly,
  **N/2x expected server XOR work per replica**. Server CPU, not wire
  bytes, is the real cost of index-hiding in this scheme.
- Measured local time tracks N·R as expected for the unoptimized Python
  reference (byte-at-a-time XOR): e.g. N=256,R=256 → 4.8 ms;
  N=256,R=4,096 → 125.6 ms; N=4,096,R=4,096 → 1,655.7 ms. These are
  in-process numbers on this machine, with run-to-run variance; they are
  not network, TLS, WAN, or optimized-implementation figures, and must not
  be quoted as such.
- A future FHE/single-server-PIR proposal is only interesting if it beats
  these baselines on the axis it claims (server work, servers required,
  or bytes) at the same (N, R), under its own stated assumptions. No FHE
  performance claim is made or implied here.

## Reproduce

```bash
PYTHONPATH=src python experiments/pir_cost_benchmark.py \
    --output experiments/pir-cost-benchmark-v0.27.json
```
