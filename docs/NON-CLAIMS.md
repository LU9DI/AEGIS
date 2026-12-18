# AEGIS non-claims specification

Anchored in the repository idea inventory
(`experiments/IDEAS-INVENTORY-2026-12-11.md`): roadmap item 5
"anonymous credentials / ZK — design-only until statements/issuers/
revocation defined", issues #2/#9 (verifiable PIR answers, P0 blocker),
issue #30 (replay persistence across restarts), and the inventory's
repeated "sem claim de privacidade/ZK" discipline. Combined with the
Gemini/GPT non-claims idea; no new backlog is invented here.

Status: normative for documentation, reports and release notes. This file
states what AEGIS does **not** claim. A non-claim may only be removed by a
change that cites the evidence listed for it; wording drift alone never
lifts a non-claim. `tests/test_branding.py (NonClaimsAndReplayTests)` pins these
statements so they cannot silently disappear.

## NC-1 — No 95% privacy/anonymity goal is met or claimed

The 95% target was **not met (reprovada)** in evaluation. No document,
report or release may state or imply that AEGIS achieves 95% anonymity,
95% correlation resistance, or any equivalent percentage guarantee.
Synthetic/simulator numbers are labelled synthetic and are not evidence
for such a claim. Lifting this requires a pre-registered evaluation on a
declared threat model and workload, with raw artifacts retained, meeting
the target under independent review.

## NC-2 — Joint privacy is not proven

Privacy of the composed system (PIR + routing + cover/delay + directory +
transport together) is **not proven**. Component results do not compose
automatically: colluding PIR replicas can recover the requested index,
traffic metadata is not hidden by PIR, distinct TLS certificate identities
at the PIR replicas do not prove non-collusion or operational independence,
and correlation, selective-failure
(privacy-with-abort) and common-mode failures remain open. No claim of
joint/composed privacy may be made until a composition argument and
end-to-end evaluation against the declared adversary exist.

## NC-3 — No real ZK/STARK proof exists

AEGIS has **no implemented zero-knowledge proof, STARK or otherwise**.
`uses_zero_knowledge_proofs` is `False` in PIR and route-selection
outputs; `pir_commitment` only fixes the statement a future prover would
have to prove and its reference checker needs the full database, so it
must never be wired in as a client verifier. Verifiable PIR remains an
open blocker (issue #2); the RPC path stays unverified and loopback-only.
Lifting this requires a selected construction, setup assumptions, an
abort model, and a verifier that does not need the database or the mask.

## NC-4 — Replay protection is process-local outside the relay link guard

The onion `CircuitReplayGuard` and ntor `NtorReplayGuard` are by
default **process-local and reset on restart**: a captured first
frame/handshake is only rejected while the same process lives. They
fail closed when full and never evict. Opt-in `state_path` (issue #30)
persists domain-separated hashes under flock/O_NOFOLLOW/0600 and
survives restart and overlapping processes, still fail-closed at
capacity with no expiry/eviction. Relay wiring is opt-in only:
`RelayNode(replay_state_dir=<absolute private dir>)` persists ntor and
link peer (mode-1/2) tokens; anonymous mode-0 tokens stay
process-local by design (unsigned, free to mint). Default relays make
no durable-replay claim. It is not a distributed solution, and
host/backup rollback of the state files can reopen a window.

## NC-5 — Not production-ready

AEGIS is under construction, not independently audited, and must not be
used for sensitive or production communications until the protocol,
network and independent security validation gates have passed.

## NC-6 — No correlation-resistance claim vs the 1/N baseline

No claim is made that an observer's pairing success is at (or near) the
random-guessing baseline of 1/N for N candidates. Synthetic correlation
harness cells are fixed/pre-registered and labelled synthetic; they are
not a live-network measurement and do not establish resistance against
single-side, two-sided, colluding or open-world adversaries. Lifting
this requires the pre-registered grid reported in full (no dropped
cells), top-1/top-k and false-pairing rates with intervals against the
1/N baseline, and independent review.

## Claims ledger

| ID | Claim | Status | Evidence today | To lift |
|---|---|---|---|---|
| NC-1 | 95% privacy/anonymity | not met (reprovada), not claimed | evaluation below target | pre-registered eval meeting target, independent review |
| NC-2 | joint/composed privacy | not proven | component results only; collusion/metadata open | composition argument + end-to-end eval |
| NC-3 | real ZK/STARK | not implemented | `uses_zero_knowledge_proofs: False`; statement-only code | selected construction + DB-free verifier + abort model |
| NC-4 | durable replay protection | default process-local, resets on restart; opt-in RelayNode replay_state_dir durable (ntor+link peer), mode-0 process-local, rollback reopens window | guard docstrings; test_branding + test_telescoping | default wiring + reviewed window/rollback model |
| NC-5 | production readiness | not ready, not audited | README security caveats | protocol/network/independent gates |
| NC-6 | correlation ≈ 1/N baseline | not claimed | synthetic harness only | full pre-registered grid vs 1/N, independent review |

Any new claim must enter this ledger as `not claimed` first and move
only with cited evidence; a claim absent from the ledger is not made.

