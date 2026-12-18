# Eclipse peer-table guard (opt-in, decision only)

Status: experiment, default **off**, no wiring. Enabling, wiring into
discovery/connection management, netgroup labelling, anchor selection
and any host/cost decision are separate decisions (hosts/cost = Lucas).
No WAN, speed, ZK or anonymity claim is made here.

## Problem

A bounded outbound peer table filled first-come, FIFO or by random
eviction is eclipseable by announcement flooding: an attacker minting
many cheap identities only needs to announce often enough that honest
peers are evicted until every outbound slot points at the attacker.
Per-route ASN/subnet diversity in route selection constrains one chosen
path at one moment; it does not govern admission and eviction of the
table over time under churn and flooding, which is where an eclipse is
actually assembled. Replica failure-domain selection (queued
separately) caps shares per domain in a one-shot selection; this guard
is the stateful admission/eviction policy for a peer table.

## Design

`experiments/native-dataplane/eclipse_peer_guard.py`, clean-room,
decision/accounting only: no wire format, no I/O, no discovery
protocol, no clock. The caller owns discovery, identity, connections
and the `netgroup` label (a coarse prefix/ASN bucket from its own
authenticated directory data; the guard does not derive or verify it).

- Default `enabled=False` is exact legacy: every candidate admitted,
  inputs unvalidated, control calls are no-ops, no state kept.
- Enabling requires `authenticated_control=True` at construction
  (fail-closed). Caps and anchors are operator policy; an
  unauthenticated party able to pin anchors or remove honest peers
  would own the table by definition. Unauthenticated control attempts
  are counted and ignored, never a legacy fallback.
- Inbound announcements are unauthenticated by design (that is the
  threat model), so admission caps apply to every candidate.
- Hard cap per netgroup (`max_per_netgroup`, default 4 of capacity 32),
  even with free slots: free slots are reserved for diversity, not
  filled by the loudest group.
- Anchors are operator-pinned (authenticated) and admission can never
  evict them. They count toward capacity and toward their netgroup's
  occupancy for non-anchor admission. Pinning may exceed the cap --
  an explicit operator override, counted in stats.
- Eviction: a full table admits a candidate only by displacing the
  oldest non-anchor peer of a strictly over-represented netgroup
  (group count greater than the candidate's group count). Flooding
  from one group mostly displaces itself.
- A known peer id re-announced under a different netgroup is refused
  and counted (identity rebind); same-group re-announcement is
  idempotent. Malformed labels raise `ValueError`, state intact.
  Not thread-safe; the caller serializes.

## Seeded paired model (emulation, not WAN)

`paired_model.py` in the staging folder (not part of the patch):
200 trials, 4,000 announcements per trial, capacity 32, cap 4/group,
identical event stream across arms (legacy FIFO, guard, guard + 2
honest anchors). Attacker share is the fraction of table slots held by
Sybil identities; "eclipse" is reported as share >= 0.5. All
parameters invented and declared. Numbers are in the manifest of the
staging slice and `paired-results.json`.

## Honest negatives

1. **Distributed attacker defeats the premise.** An attacker genuinely
   spread across many netgroups (botnet, many prefixes) is
   indistinguishable from honest diversity and is capped only like
   everyone else; the guard bounds concentration per label, not
   malice. Netgroup labelling quality is entirely the caller's
   problem and is not measured here.
2. **Concentrated honest population pays.** Honest peers in few
   netgroups (one campus/provider) hit the cap, are refused, and the
   table underfills; reserved slots are wasted when no diverse peers
   exist. Cap/capacity defaults are unvalidated against any real peer
   population.
3. **Anchors are a trust concentration.** Anchors can never be evicted
   by admission, so a compromised or stale anchor persists until the
   operator removes it, and pinning many same-group anchors defeats
   the cap by construction (counted, not prevented).
4. **No honesty signal.** The guard limits how much of the table one
   netgroup can hold; it says nothing about whether admitted peers
   behave, and interacts unmeasured with route selection diversity,
   failure-domain replica selection, circuit-breaker ejection and
   peer scoring, none of which are wired here.

## Non-claims

Seeded emulation of an admission rule only. No claim about WAN
behaviour, speed, ZK, anonymity or privacy. Hosts/cost and any ZK
backend remain Lucas's gates.
