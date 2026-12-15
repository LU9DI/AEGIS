# PIR sublinear/preprocessing proposal (2026-12-15, PR #156) — NOT ADOPTED

Status: proposal only. No model, protocol, privacy, ZK,
verifiability, anonymity or surface change is taken by this doc.
Baseline preserved until Lucas decides otherwise: 4-server XOR PIR,
ZK parity proof, Byzantine consensus separate, integral 95% surface
goal, monetization disabled until a public ads policy. The lab
prototype measured today is the 2-server framed path; numbers below
are from that fixture (N=10,000 x 1 KiB, loopback) and do not
transfer automatically to the 4-server baseline.

## Why micro-optimization cannot close the gap (measured)

- `direct_framed` p50 ~0.022 ms; framed PIR p50 ~0.19-0.28 ms
  (AEGIS-PIR-FRAMED-OVERHEAD-2026-12-15.md, criterion FAILED,
  changes reverted, contention recorded).
- Native answer alone ~0.09 ms (kernel v2): the O(N/width) subset
  scan reads ~2 MiB scattered per answer. 0.09 ms already exceeds
  the whole 95% budget (direct/0.95 ~0.023 ms) by ~4x, before any
  syscall, wakeup, mask, XOR or second node.
- Conclusion: at this fixture, single-fetch 95%-of-direct needs
  either sublinear *online* server work (preprocessing/hints), a
  different surface (batch/page/throughput instead of single-fetch
  latency), or massive answer parallelism (latency down, total work
  unchanged). More Python/framing tuning is provably insufficient.

## Options (to verify against literature before any adoption)

No external performance claim is asserted here; each row is a
direction whose exact construction, assumptions and constants must
be verified in a follow-up literature/prototype slice with its own
pre-registered criterion.

1. **Batch/page surface (no model change).** `fetch_many` already
   amortizes wakeups (batch8 ~4,921 records/s in the kernel-v2 run,
   vs ~1,775 single-fetch req/s; not a 95% pass). Fetching a page
   of objects per PIR query amortizes the scan similarly. Preserves
   IT non-collusion, XOR, ZK parity. Cost: latency/throughput
   surface definition changes; batch size/timing metadata visible;
   wasted bytes on sparse access. Decision: is the 95% bar judged
   per object, per page, or per batch?
2. **Sharded/parallel answer (no model change, more hardware).**
   Split the table across more nodes and query all shards in
   parallel (querying one shard would leak the shard). Latency
   falls ~linearly with shard count until wakeups dominate; total
   work, bandwidth and node count grow. Preserves the model; does
   not make server work sublinear. The existing shard plan is the
   starting point. Decision: node budget vs latency target.
3. **Preprocessing with correlated randomness (IT multi-server).**
   Offline phase between servers (and/or client hint) so the
   online answer touches sublinear data, keeping information-
   theoretic privacy under a non-collusion threshold in principle.
   Costs: offline O(N) work/storage per epoch, hint refresh on
   database updates, replay/one-time-material management, and a
   redesign of the ZK parity proof and canary/verifiability story
   for the new answer form. This is the only direction that could
   keep the baseline's IT character *and* cut online work.
   Decision: accept offline/epoch/update model?
4. **Hint-based single-server preprocessing (computational).**
   Piano/SimplePIR-family direction: client downloads a hint,
   online server work/query size drop sharply. Replaces IT
   non-collusion with a computational assumption (PRF/LWE family,
   construction-dependent) and a single server; ZK parity,
   Byzantine consensus and the 4-server baseline would need
   re-derivation, and post-quantum hybrid goals constrain the
   choice. Largest model change; highest potential online speed.
   Decision: is computational single-server PIR acceptable at all?
5. **DPF-compressed queries (bandwidth only).** Distributed point
   functions shrink the query from O(N) bits to O(log N) keys but
   the server still scans O(N); our bottleneck is the scan and
   wakeups, not query bytes (1.25 KiB). Not a latency solution;
   possibly useful later for WAN bandwidth. No decision needed now.
6. **Two-level directory + bulk channel.** PIR only over a small
   hot directory; bulk bytes over a direct/CDN path. Fast, but
   leaks bulk-access patterns unless padded/covered — a privacy
   surface reduction that conflicts with the integral goal unless
   Lucas explicitly re-scopes it. Not recommended silently.

## Recommendation (routine vs important)

- Routine (team/GPT, no Lucas decision needed): keep the 95% bar
  and current model; measure option 1 honestly (batch/page
  throughput vs direct batch/page on the same transport,
  pre-registered) and prototype option 2 latency scaling, since
  neither changes the model. Literature verification for options
  3-4 (exact assumptions, hint size, update cost, PQ status) as a
  read-only slice.
- Important (Lucas): (a) surface definition for the 95% bar —
  single-fetch latency vs batch/page throughput; (b) whether
  preprocessing/epoch hints (option 3) are acceptable; (c) whether
  computational single-server PIR (option 4) may replace IT
  non-collusion; (d) node/hardware budget if option 2 is the path.
  Until then: no adoption, no 95% claim, monetization stays off.

## Next blocking step

Lucas decision on (a)-(c) above; in parallel the routine batch/page
measurement (option 1) can proceed without prejudging it.
