# AEGIS v0.27 — verifiable PIR implementation status

## Implemented in this research increment

`anonlab.pir_commitment` adds a domain-separated SHA-256 Merkle commitment for an ordered, immutable record snapshot, inclusion proof generation, and a verifier. The tests cover varying tree sizes, altered records and roots, malformed paths, empty snapshots, and order/position binding.

## Security boundary — important

This is **not** a verifiable-PIR protocol and is **not wired into the PIR RPC client**. A Merkle inclusion proof reveals the record index. Sending it with a private PIR request would defeat query privacy. The module only authenticates individual records against a trusted root; it does not prove that a server computed the PIR response correctly, nor that a claimed root is authoritative or fresh.

The original v0.26.0 behavior and package version remain unchanged. Do not advertise the project as having solved malicious-replica correctness.

## Required next research step

Evaluate a zero-knowledge proof system or a suitable verifiable linear-query protocol that proves the PIR response is consistent with a committed snapshot and the hidden query, without revealing the query index. Specify trusted root distribution, snapshot freshness/rollback resistance, setup assumptions, soundness, privacy leakage, proof sizes, and prover/verifier cost before integrating it into RPC.

## Preparation added 2026-12-12 (still no proof system)

`anonlab.pir_commitment` now also fixes the exact public statement a
future backend must prove, without selecting or implementing one:

- `PirAnswerStatement` / `build_answer_statement`: canonical,
  domain-separated, fixed-layout encoding binding Merkle root, signed
  manifest sequence (epoch), record count, record width, query-mask
  digest, answer digest and a per-request nonce, with strict shape
  validation (canonical mask padding bits, resource bounds, no coerced
  types) and a characterization test vector. Mask and answer enter only
  as digests, so a proof transcript copies no new query material.
- `check_answer_relation_reference`: executable specification of the
  relation (root recomputation + masked XOR) with the design section 7
  tamper matrix as tests. It needs the full database; it is a test-vector
  oracle for candidate backends and must never be wired in as a client
  verifier, which would defeat PIR.
- `AnswerProofBackend`: the prove/verify interface a reviewed backend
  must implement (explicit proof-size bounds, raise on malformed proof).
  The only implementation raises `ProofBackendUnavailable`. There is no
  mock backend that accepts, by design (design section 6).

Known gaps this preparation exposes, all open protocol decisions:

1. The signed snapshot manifest (`anonlab.pir_manifest`) binds record
   count and Merkle root but **not record width**; the statement binds
   width separately. Adding width to the manifest is a schema-version
   decision, not done here.
2. No construction is selected: succinct proof (STARK/SNARK), verifiable
   linear-query commitment, or validation-query privacy-with-abort
   (see `experiments/RESEARCH-NOTE-PRIVACY-WITH-ABORT-2026-12-11.md`)
   differ in setup assumptions, prover cost at PIR database sizes, and
   abort leakage. Benchmarking a candidate against the statement/relation
   above is the next step; claiming "verifiable PIR" before that remains
   prohibited by the design release gate (section 9).
3. The RPC wire format carries no statement or proof field; adding one is
   a protocol-version decision. Remote PIR stays disabled and loopback
   answers stay unverified until a real backend passes the gate.

## Conformance gate added 2026-12-12 (still no proof system)

- `PirAnswerStatement.from_canonical_bytes`: strict inverse of the
  canonical encoding (exact length/domain/version, fields re-validated),
  the parser a future wire format needs.
- `evaluate_backend_conformance`: measures any candidate backend
  against the tamper matrix (wrong root/sequence/nonce/answer digest/query digest/
  record count/record bytes,
  truncated/oversized/empty proof) and reports proof size and
  prove/verify time. The current backend reports `unavailable`
  honestly; a test-only HMAC backend proves the harness detects
  tampering. No construction is selected, no ZK/STARK exists, and
  nothing here is wired into RPC.

## Canary detection added 2026-12-15 (still no proof system)

`retrieve_two_server_pir_checked` (`anonlab.pir_two_server`) mixes one
real two-server PIR query with known-answer canary queries (records the
client already knows from an authenticated source), shuffles the batch,
and withholds the record unless every canary reconstructs exactly;
flipped, omitted (zeroed) or wrong-length answers fail closed with
`PirCanaryError`. Pre-registered threshold, then measured: 7 canaries,
server corrupting exactly 1 of 8 indistinguishable queries — detection
704/800 = 88.0% (threshold >=80%, theory 87.5%); corrupting every answer
detected 100/100; honest false positives 0/200. Cost is linear in batch
size: 8x queries, local median 1.83 ms vs 0.25 ms plain (1024 records x
1 KiB, loopback reference code, not a product benchmark).

Boundary, unchanged: this is probabilistic detection, not verifiable PIR
and not zero-knowledge. A server that knows the canary index set can
cheat only on non-canary queries and is never caught; aborting is
observable (privacy-with-abort); canaries must come from an authenticated
manifest and be indistinguishable from real targets, neither of which is
wired into RPC. Remote PIR stays disabled, the construction choice
(ZK / verifiable linear query / validation queries) stays open, and the
95% surface benchmark stays FAILED (not re-measured in this increment).
