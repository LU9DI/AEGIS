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
lifts a non-claim. `tests/test_non_claims_and_replay.py` pins these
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
traffic metadata is not hidden by PIR, and correlation, selective-failure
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

The onion `CircuitReplayGuard` and ntor `NtorReplayGuard` are
**process-local and reset on restart**: a captured first frame/handshake
is only rejected while the same process lives. They fail closed when
full and never evict, but they are not a distributed or durable replay
solution. Cross-restart protection requires durable state or fresh
ephemeral keys with a reviewed replay window. (Relay/telescoping link
replay is specified and fixed separately; this file does not duplicate
that work.)

## NC-5 — Not production-ready

AEGIS is under construction, not independently audited, and must not be
used for sensitive or production communications until the protocol,
network and independent security validation gates have passed.
