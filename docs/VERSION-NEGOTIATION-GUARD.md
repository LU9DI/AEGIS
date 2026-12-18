# Version-negotiation downgrade guard + GREASE (opt-in, experiment)

Status: standalone policy module, **not wired** into sender/RACK/TLP/framing/
`pir_rpc`/handshake, no wire format, no cryptography. Default off = exact
legacy (selected version accepted as-is, all other inputs ignored, no state).

## Mechanism

Legacy negotiation cannot distinguish "genuinely old peer" from "on-path
attacker stripped the high versions from the offer / forged a low
selection": both present as a low selected version, and legacy accepts it.
The guard decides accept/reject for a selected version given what the caller
already authenticated (peer identity + provenance of a capability list, e.g.
from a signed directory entry or authenticated transcript):

- Selected == highest client-supported version: accept, no capability list
  needed (nothing was stripped below the client's own best).
- Selected below that: suspect. Accept only if an **authenticated** peer
  capability list proves it is the highest mutual version (genuinely old
  peer), or an authenticated, allowlisted exception (`interop` /
  `maintenance`) is presented. An unauthenticated capability list proves
  nothing and is treated as absent.
- Hard floor: below `floor_version` always rejects, exception included —
  this is how a broken version is retired.
- GREASE values (reserved `0x?A?A` pattern in the low 16 bits) in offers are
  ignored; a GREASE or unknown value can never be selected, and a selection
  outside the client's supported set, or absent from the authenticated
  capability list, rejects. Malformed input (empty/duplicate/bool/non-int/
  out-of-range) rejects when enabled; nothing is silently normalised.

Distinct from neighbours: manifest anti-rollback (night59) pins a signed
manifest epoch, anti-resumption (night7) binds TLS resumption, CID rotation
(night25) rotates identifiers — none checks that the negotiated protocol
version itself was not stripped down by an on-path attacker.

## Fail-closed rails

- Enabling requires `authenticated_control=True` at construction, and every
  decision requires it again; otherwise construction is refused / the
  decision rejects. There is never a fallback to legacy acceptance.
- No authenticated capability channel ⇒ every sub-maximal selection rejects,
  including genuinely old peers. That interop cost is the price of
  downgrade resistance and is measured below, not hidden.

## Evidence (seeded paired emulation, NOT WAN)

`run_paired_model(seed=20261218, n=20000)`, same draws in every arm; client
supports (1,2,3), floor 1, 80% modern peers. Full numbers in the staging
`paired-results.json`.

- No attack, caps authenticated 90%: legacy 100% accepted; guard 97.9%
  accepted, 2.1% legit rejects (old peers in the unauthenticated 10%).
- Active strip attack on 50% of handshakes: legacy accepts 40.09% of all
  handshakes as downgraded (modern peer settled at v1); guard accepts
  0.0% downgraded, at 2.04% legit rejects.
- No authenticated caps channel: guard still 0.0% downgraded, but legit
  rejects rise to 19.72% (every old peer refused) — promotion requires a
  real authenticated capability channel first.
- Loose exception granting (authenticated `interop` exception on 30% of
  handshakes) reopens the hole proportionally: 12.19% downgraded accepted.
  Exceptions must stay rare, allowlisted and floor-bound.

## Non-claims

Seeded emulation of the decision policy only. No WAN measurement, no
speed/95% claim, no ZK claim, no anonymity/privacy claim. The module
performs no authentication itself — it consumes the caller's assertion;
wiring it to a real authenticated transcript/directory, choosing the floor,
and any host/cost decision remain gates for Lucas.
