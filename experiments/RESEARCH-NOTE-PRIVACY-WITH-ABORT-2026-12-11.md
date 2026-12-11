# Research note — privacy with abort / selective failure in verifiable PIR

Date: 2026-12-11. Status: **research record only.** Nothing here changes
protocol behavior, and no construction below is adopted. It is registered
because it bears directly on the AEGIS objective (privacy with verifiable
PIR answers, issues #2/#9) and on a property the current design documents
do not yet name.

## The missing property: privacy with abort

AEGIS currently reasons about two properties separately: query privacy
(each replica's view is independent of the index) and answer integrity
(four-server XOR fault detection, signed snapshot manifests/checkpoints).
The literature on authenticated/verifiable PIR identifies a third,
interacting property: **privacy with abort** — the server must learn
nothing about the query *even if it learns whether the client aborted*.

Why it matters here: any integrity check whose accept/reject outcome is
observable (connection close, retry, timing, a follow-up request to a
different replica set) turns a malicious replica into a **selective-failure
oracle**. It corrupts its answer in a way that makes the client's check
pass with noticeably higher probability when the query index matches a
guessed position/set, then reads the guess off the abort behavior. Query
privacy of the honest execution does not prevent this; the leak is in the
verification outcome, not the query distribution.

## Sources

1. Dietz & Tessaro, "Fully Malicious Authenticated PIR", CRYPTO 2024.
   Authenticated PIR (server commits to a database; client privately
   retrieves items guaranteed consistent with the commitment) with
   privacy-with-abort against fully malicious servers, including malformed
   commitments. Key technique: **validation queries** computationally
   indistinguishable from regular PIR queries; if the server answers
   κ of them correctly, the client is convinced with probability
   1 − 2^−κ that the server cannot break privacy with abort. No generic
   succinct proofs, no extra assumptions, O_λ(√N) communication/client
   computation for their DDH-based scheme.
   https://iacr.org/cryptodb/data/paper.php?pubkey=34275
   (DOI 10.1007/978-3-031-68400-5_4)
2. "When Verification Leaks: Breaking and Repairing Verifiable PIR with
   Small Client Storage", Cryptology ePrint Archive 2026/3039.
   Selective-failure attacks on a VeriSimplePIR-style design: a malicious
   server modifies an encrypted result so the client's correctness check
   tests a guess about the query (≈6% acceptance when the guess is right
   vs negligible otherwise, at the original parameters). Repair: the
   server proves the returned ciphertext is the prescribed computation's
   output and the client verifies **before decryption**, so rejection
   does not depend on decrypted contents.
   https://eprint.iacr.org/2026/3039

## Implications for AEGIS (questions for protocol review, not decisions)

- **Name the property.** The verifiable-PIR design/status docs
  (`docs/AEGIS_V0.27_VERIFIABLE_PIR_DESIGN.md`,
  `docs/AEGIS_V0.27_VERIFIABLE_PIR_IMPLEMENTATION_STATUS.md`) and the
  threat model should state whether privacy-with-abort is required, and
  what abort observables exist today (RPC error/close, retry policy,
  replica-set switching, timing). Until then, "fault detection" must not
  be read as malicious-replica privacy.
- **Check-before-decrypt ordering.** Where a future construction adds
  proofs/commitments, verification of the *computation* should precede
  any check whose outcome depends on the reconstructed record — the
  ordering is the fix in source 2, and it is cheap to require now as a
  design invariant even though the proof system is undecided.
- **Validation queries as a candidate mechanism.** Source 1 shows
  privacy-with-abort can be bought with indistinguishable validation
  queries and a κ parameter instead of generic ZK/STARK machinery. For
  the multi-server XOR setting, whether an analogue exists (and what it
  costs in queries/bandwidth per retrieval) is an open research question
  worth a bounded experiment *after* protocol review — not an
  implementation step now.
- **Abort-behavior hygiene (no crypto needed).** Independent of the
  construction: uniform error behavior, no index-dependent retry, and
  rate-limited retries reduce the oracle's bandwidth. These are
  operational mitigations, not a substitute for the property.

## Non-goals of this note

No DDH/lattice scheme is selected, no ZK/STARK decision is taken, the
authenticated transport question is untouched, and issues #2/#9 remain
open blockers. Next step if pursued: add privacy-with-abort to the
verifiable-PIR design review checklist and measure current abort
observables in the RPC harness.
