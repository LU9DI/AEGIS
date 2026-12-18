# Bounded-load consistent hashing placement (opt-in, experiment)

Status: local experiment slice (night53), default `off`, no wiring
into sender/RACK/TLP/framing/`pir_rpc`, no wire format. It returns
a placement *decision* for a shard/cache key only; it moves no
data, routes no PIR query, and does not touch the 1-hop bulk path,
threshold k-of-N fan-out, guard pinning, or PIR
discovery/metadata-only scope.

## Gap

Nothing in the queue decides where a shard/cache entry lives
stably when the node set changes. P2C dispatch picks a replica
per request from current load, the phi detector signals
suspicion, and a circuit breaker ejects after counted failures —
none gives the same key the same home across a membership
change. The legacy rule modelled here, `hash(key) % len(nodes)`,
is well balanced for a fixed node set, but one join/leave/failure
remaps almost every key: a near-total cache/shard migration
(cold caches, bulk re-transfer) landing exactly when the system
is already absorbing the membership change.

## Mechanism

Consistent hashing with bounded loads (Mirrokni, Thorup &
Zadimoghaddam 2018, clean-room):

- Each node owns `vnodes_per_node` (default 128) points on a
  SHA-256 hash ring; a key's home is the first distinct node
  clockwise from the key's hash.
- If that node is already at its load bound
  `ceil((1 + epsilon) * (total + 1) / N)` (default
  `epsilon = 0.25`), the walk continues clockwise to the next
  distinct node below its bound ("spill"). The least-loaded node
  is at most the mean, so the walk always terminates below the
  bound with a consistent load map.
- Loads are assignment counts supplied and maintained by the
  caller; the module is a pure decision over
  `(key, nodes, epoch, loads)`.
- Default `off` is exact legacy modulo placement over the node
  sequence as given: authentication, epoch and loads are ignored
  and no ring is built.

## Fail-closed rules

- Enabling requires `authenticated_membership=True` at
  construction; every enabled call must present
  `membership_authenticated=True` and
  `load_snapshot_authenticated=True` with a load map covering
  exactly the member nodes. An unauthenticated member list is
  how an attacker injects its own node and harvests the keys
  that hash to it; an unauthenticated load map is how assigners
  herd onto one spill target. Both are refused, not degraded.
- Membership epoch is required, never goes backwards, and is
  never reused for a different node set (stale/replayed
  membership is refused).
- Node count (`max_nodes`, default 256) and vnodes per node
  (default cap 1024) are bounded so hostile/buggy membership
  cannot force unbounded ring construction. Invalid
  config/inputs raise `ValueError`.
- Authentication binds membership/loads to a source. It does
  not make them fresh, the keys ungrindable, or the load counts
  weighted by shard size — see negatives.

## Paired seeded model (labelled emulation, not WAN)

Seed 20261218, 20,000 pre-generated keys/requests, identical
streams in both arms, 16 nodes unless stated, `epsilon = 0.25`,
128 vnodes/node. Full output in the slice's `paired-results.json`.

- **Churn, join 16→17:** legacy remaps **93.97%** of keys;
  bounded-load ring remaps **5.95%** (≈ the joiner's 1/17 share),
  spill 0.22%, mean walk 1.003, max/mean load 1.123 (legacy
  1.040 — modulo is better balanced when nothing changes).
- **Churn, leave 16→15:** legacy remaps **93.85%**; ring
  **6.22%**, spill 0.21%, max/mean 1.171.
- **Hot keys** (Zipf-like requests over 2,000 keys, loads =
  request counts): legacy max/mean **2.611** with locality 1.0;
  bounded max/mean **1.249** (the bound) but spill 15.42% and
  locality **0.776** — the bound is bought by giving hot keys
  extra homes (duplicated cache entries / split shard state).
- **Epsilon sweep (hot):** ε=0.05 → max/mean 1.050, spill
  30.05%, mean walk 1.48; ε=0.25 → 1.249 / 15.42% / 1.187;
  ε=1.0 → 1.997 / 4.71% / 1.047. Tight bounds are a locality
  tax, not a free lunch.
- **Stale load snapshot herd:** 32 assigners sharing one
  snapshot whose hot-key primary is at capacity all spill to
  **1** distinct target; with fresh sequential loads the same
  32 placements spread over **10** targets.
- **Key grinding:** minting 2,000 keys whose ring primary is a
  chosen target took **31,327 trials** (~16/key — trivially
  cheap; the attacker adapts to whichever rule is deployed, and
  against legacy modulo the same grinding puts ~100% on the
  target). The bound caps the target at **7.85%** of those keys
  (≈1.25/16), but **92.15%** spill: locality is destroyed and
  the load lands on the target's clockwise neighbours.
- **Few vnodes** (4 nodes, primary-only, median over 20 node-id
  sets): 8 vnodes → median max/mean **1.324**, worst 1.702;
  128 vnodes → **1.106**, worst 1.171. Ring quality is a memory/
  rebuild-cost tradeoff, and one lucky ring hides the variance.

## Honest negatives

1. **The bound is only as fresh as the load snapshot.** Stale
   snapshots herd every assigner onto the same spill target
   (1 vs 10 targets above); authentication does not fix
   staleness. A real deployment needs a load-dissemination
   design (frequency, aggregation, error bounds) this slice
   does not provide, and its cost is not modelled.
2. **Hot keys cannot be both bounded and local.** One key
   hotter than the bound must spill (locality 0.776 under
   Zipf) or break the bound; for stateful shards spilling is
   not even semantics-preserving. Weighted shard sizes are not
   modelled — loads are counts, so a few huge shards defeat
   the bound in bytes while respecting it in count.
3. **Keys are grindable in both arms** (~16 trials/key). The
   bound caps the victim's share but exports 92% spill to
   neighbours; keyed hashing (secret ring seed) would raise
   minting cost but adds key-distribution/rotation problems
   and breaks cross-assigner agreement unless shared — not
   designed here. Placement also reveals which node holds a
   key to anyone who knows membership and the key, a
   correlation surface for sensitive shards.
4. **Steady-state balance is worse than modulo** (max/mean
   1.123–1.171 vs 1.034–1.040 after churn): the ring buys
   churn stability with permanent imbalance, and membership
   epochs must be disseminated consistently or assigners
   disagree on homes during transitions (split placement,
   duplicated/missing shards) — the epoch guard only refuses
   local regression, it cannot create agreement.
5. **Parameters are invented** (16 nodes, 20k keys, Zipf
   shape, ε, vnodes, churn of exactly one node). No correlated
   failure, no weighted/capacity-heterogeneous nodes, no
   rebalancing traffic cost, no interaction with P2C dispatch
   or circuit-breaker ejection. Emulation only.

## Non-claims and gates

No WAN/95%/ZK/anonymity claim and no privacy percentage; this
is a seeded discrete model of a placement rule, not a network
measurement. Promotion requires a design for authenticated
membership + load dissemination, weighted loads, transition
agreement between assigners, and a decision on whether spilled
(stateful) shards are even admissible — then measurement on
real hosts, which is Lucas's hosts/cost gate. Backend ZK gate
untouched.
