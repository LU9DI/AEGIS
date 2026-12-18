# Client-puzzle admission gate (opt-in, experiment)

Status: local experiment slice (night54), default `off`, no wiring
into sender/RACK/TLP/framing/`pir_rpc`, no wire format, no challenge
transport. It returns an admission *decision* for an expensive
operation only; it does not touch the 1-hop bulk path, threshold
k-of-N query fan-out, guard pinning, or PIR discovery/metadata-only
scope.

## Gap

Nothing in the queue makes a requester pay asymmetric computational
cost before expensive work is admitted:

- The stateless cookie proves return routability — cheap for a
  botnet with real addresses.
- Blind quota tokens and the PIR token bucket limit rate per
  credential/bucket — cheap to multiply under Sybil identities.
- mTLS admission authenticates a client — a compromised or cheap
  client still floods.
- Anti-amplification bounds response size, not request cost.
- Adaptive concurrency and deadline-budget admission shed load
  *after* it arrives; the server still pays to receive and triage
  every request, and legit success under a flood is proportional
  to its share of offered load.

So a flood of well-formed, routable, individually-in-quota requests
aimed at an expensive operation (e.g. a PIR query) costs the
attacker ~nothing per request and the server the full operation.

## Mechanism

Client puzzles (Dwork & Naor 1992; Back's hashcash), clean-room:

- When enabled, admission requires a nonce such that
  `SHA-256(domain || challenge || request_digest || nonce)` has at
  least `difficulty_bits` leading zero bits (default 16, bounds
  8..24). Solving costs `2**difficulty_bits` hashes in expectation;
  verifying costs exactly one hash.
- The challenge is caller-supplied CSPRNG bytes (16..64) recorded
  at issue time with a short TTL (default 30 s) and the
  authenticated policy epoch/difficulty it was issued under.
- The solution is bound to the 32-byte request digest: it cannot
  be replayed for a different request, and each challenge is
  single-use (consumed on admission, burned after 3 failed
  attempts, which also bounds verifier CPU).
- Default `off` is exact legacy admission: everything is admitted,
  challenge/solution/policy inputs are ignored, no state is kept.

## Fail-closed rules

- Enabling requires `authenticated_control=True` at construction;
  issuing a challenge and reconfiguring difficulty/epoch require
  an authenticated control call. Difficulty is a two-sided abuse
  knob — unauthenticated lowering deletes the defence,
  unauthenticated raising turns the gate into a DoS against weak
  legit devices — so unauthenticated control is refused and
  counted, never degraded.
- Difficulty is bounded (8..24 bits) and moves at most 4 bits per
  epoch step, so even an authenticated-but-buggy controller cannot
  jump straight to pricing out every legit device (the cost is
  slower response to a sudden flood: quantified below as a design
  tradeoff, not solved).
- Epochs never regress and are never reused with a different
  difficulty. Advancing the epoch burns every outstanding
  challenge, so pre-solved easy solutions cannot ride through a
  difficulty raise. The honest cost: legit clients mid-solve waste
  their work on every epoch advance.
- Challenges expire (TTL bounds the precomputation stockpile an
  attacker can hold at burst time), the pending table is capped
  (issue is refused at the cap rather than growing unboundedly or
  evicting a legit challenge — which itself is an attack surface:
  filling the table denies issue to legit clients until TTL drain),
  clock regression and invalid inputs raise `ValueError`.
- The puzzle is deliberately *not* bound to a client identity:
  identity binding would create a linkable admission record and
  break under NAT/shared egress. The price is that solutions are
  transferable — puzzle-solving can be outsourced/farmed, which
  the model treats as attacker hash budget.

## Evidence (seeded emulation, not WAN)

Seed 20261218, 20,000 pre-generated legit requests identical across
arms (same solve uniform, same drop uniform), capacity 1,000
expensive ops/s, legit 200/s, attacker offering 20,000/s with a
20 MH/s hash budget, legit device 200 kH/s, difficulty 16 bits,
2 s deadline. Full numbers in the slice manifest.

- Flood: legit success 5.12% (legacy, proportional share) →
  99.79% (puzzle); attacker admissions capped at 305/s by its hash
  budget. Legit solve mean 0.326 s, p95 0.982 s, p99 1.511 s.
- No attack: puzzle is a pure tax — success 100% → 99.79% and
  +0.326 s mean latency on every request, forever, for insurance.
- Attacker with 100x hash budget: puzzle success 5.10%, slightly
  *worse* than legacy 5.12% (deadline misses on top of the same
  proportional drop). The asymmetry is economic, not absolute.
- Weak legit device (20 kH/s): 53.7% miss the deadline, success
  46.3% under the same flood the phone-class device survives at
  99.79%. Difficulty is an accessibility/exclusion knob.
- Difficulty sweep under flood: d=12 → 19.85% (attacker still
  admits 4,883/s), d=16 → 99.79%, d=20 → 31.7% (68.3% of legit
  miss the deadline). The working window is narrow and depends on
  hash-rate ratios nobody has measured here.
- Stockpile: unbounded 1 h pre-solving at the modelled budget
  yields 1,098,632 solutions; request binding + 30 s TTL bounds
  the usable stockpile at burst time to ~9,155.
- Solve time is geometric (CV = 1): p99/mean ≈ 4.6. Tail latency
  for legit clients is intrinsically unpredictable, and battery/
  thermal cost on mobile is real but unmodelled.

## Non-claims and promotion gates

Seeded emulation of an admission rule only. No WAN claim, no 95%
claim, no ZK claim, no anonymity or privacy percentage. Promotion
would require: a challenge transport design (who issues, over what
authenticated channel, at what round-trip cost), measured legit
device hash rates and attacker economics, an accessibility policy
for weak devices, interaction design with quota tokens / adaptive
concurrency / deadline admission (stacking all four taxes legit
clients four times), pending-table exhaustion defence, and
measurement on real hosts (hosts/cost gate stays with Lucas; ZK
backend gate untouched).
