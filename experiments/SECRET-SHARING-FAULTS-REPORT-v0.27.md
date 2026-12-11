# AEGIS v0.27 research note — 2-of-2 share faults: reorder, loss, corruption, path failure

## Purpose and source

Implements the testing half of item 3 of "Next work, in order" in
`docs/ROADMAP.md`:

> Test 2-of-2 shares under simulated reordered/lost/corrupted chunks
> and disjoint-path failure. Add authenticated share framing only after
> protocol review.

The harness is `experiments/secret_sharing_faults.py` (research tooling;
nothing in `src/anonlab` imports it and no sharing behavior changed).
**No authenticated share framing was added to `src/`** — the roadmap
gates that on protocol review, which has not happened. The index-aware
receiver in the harness only simulates what sequence binding would buy;
its index metadata is unauthenticated.
Raw artifact: `experiments/secret-sharing-faults-v0.27.json`.
Regression tests: `SecretSharingFaultTests` in
`tests/test_secret_sharing.py` (kept in the existing file because CI
pins the test-file inventory at 26 and the GitHub app lacks Workflows
permission to update that count).

Item 2 (reviewed authenticated-confidential PIR transport for
independently hosted replicas) was not attempted here: it requires a
protocol-review/design decision, not just implementation. The pending
route-scoring decision from item 1 (validate measured RTTs against the
geometric floor: reject vs clamp, tolerance) also remains open and
untouched.

## Method (pre-registered in the harness docstring before the first run)

- Base revision: `d527b7c` (main, PR #40). Seed `20261211`.
- 200 trials per scenario. Each trial: synthetic 4,000-byte payload,
  64-byte chunks (63 chunks per share, final chunk half padding),
  deterministic share randomness derived from the pinned seed (fault
  harness, not a confidentiality test; production `split_payload` uses
  `secrets.token_bytes`).
- Fault model: two disjoint paths, one share each; a path/on-path
  attacker may drop, reorder, duplicate, or flip bits in chunks and
  splice chunks from another session. The client-local manifest is
  trusted, as in `anonlab.secret_sharing`. Seeing both shares
  reconstructs by construction and is out of scope.
- Every scenario outcome is classified `recovered_correct`,
  `recovered_wrong` (silently wrong plaintext — the failure that must
  never happen), or `raised` (fail closed).
- Availability: 1,000 trials per loss rate, 16 chunks per share,
  independent per-chunk loss on each path, measured against the
  analytic all-or-nothing value `(1-p)**(2n)`.

Reproduce:

```bash
PYTHONPATH=src python3 experiments/secret_sharing_faults.py \
    --output experiments/secret-sharing-faults-v0.27.json
```

## Results (200 trials per scenario unless noted)

| Scenario | Result |
| --- | --- |
| Baseline | 200/200 recovered correctly |
| Loss: single chunk / half of one path / entire path | 200/200 fail closed each; no partial plaintext |
| Corruption: bit flip in payload region | 200/200 detected (manifest digest) |
| Corruption: bit flip in final-chunk padding | 200/200 undetected, plaintext still exactly correct |
| Corruption: same bit flipped in both shares | 200/200 recovered correctly (XOR cancellation) |
| Reorder one share, arrival-order receiver | 200/200 fail closed; unrecoverable, indistinguishable from corruption |
| Reorder both shares, same permutation, arrival-order | 200/200 fail closed |
| Reorder, index-aware receiver (harness-only) | 200/200 recovered correctly |
| Identical duplicates (retransmission), index-aware | 200/200 recovered correctly |
| Identical duplicate, arrival-order receiver | 200/200 fail closed (count mismatch) |
| Conflicting duplicate (same index, different bytes) | 200/200 fail closed |
| Cross-session whole share / single-chunk splice | 200/200 detected |
| Swapped whole shares | 200/200 recovered correctly (share identity not bound) |
| Truncated / extended chunk | 200/200 fail closed |
| Tampered manifest (length / count / digest) | 200/200 fail closed |
| **Silently wrong plaintext, all scenarios** | **0** |

Availability under independent per-chunk loss (1,000 trials each,
16 chunks/share): measured completion 0.968 at p=0.001 (analytic
0.968), 0.730 at p=0.01 (analytic 0.725), 0.206 at p=0.05 (analytic
0.194). Completion is all-or-nothing, exactly as the 2-of-2
construction implies: there is no erasure coding and no
retransmission, so a single lost chunk on either path — or one dead
path — is total failure for that payload. The descriptive completion
model in the artifact (path A fixed 50 ms, path B lognormal slowdown,
no retransmission) has median 50 ms and p95 ≈ 109 ms; that is
arithmetic on assumed inputs, not a network measurement.

Hypothesis verdicts: H1 confirmed (loss/path failure 100% fail
closed; availability matches `(1-p)**(2n)`). H2 confirmed (payload
corruption 100% detected, 0 silently wrong plaintext anywhere; the
padding and both-shares exceptions measured as predicted). H3
confirmed (reorder is detected but unrecoverable without sequence
binding; index-aware reassembly recovers 100% and rejects conflicting
duplicates). H4 confirmed (splicing 100% detected; share identity
unbound). H5 confirmed (malformed chunks and tampered manifest 100%
fail closed).

## Security reading

- **Integrity today is end-to-end and all-or-nothing.** The manifest
  digest catches every payload-region corruption, splice, and
  permutation tested, and the API never returns wrong plaintext. The
  cost is availability and diagnosability: one flipped bit, one lost
  chunk, or one reordered share destroys the whole payload, and the
  receiver cannot tell reordering from corruption from attack.
- **Sequence binding is the missing piece, and it must be
  authenticated.** The index-aware receiver recovers from reorder and
  retransmission duplicates, but in this harness the index is
  unauthenticated — a real transport needs the framing design the
  roadmap gates on protocol review (index, share/session identity,
  replay rules), especially since whole shares can currently be
  swapped undetected and a conflicting duplicate is only detectable
  because the harness receiver chooses to fail closed on it.
- **Padding is unauthenticated.** Harmless for plaintext correctness
  today (padding is truncated before the digest), but framing must not
  treat padding bytes as authenticated data.
- **Both-shares bit flips cancel.** An attacker who can flip the same
  bit on both paths changes nothing; one who controls both paths
  already reconstructs the payload, so this adds no new exposure —
  it does mean per-path integrity checks cannot be replaced by
  comparing the two shares against each other.
- **2-of-2 availability is fragile by construction.** At 1% per-chunk
  loss per path, a 16-chunk payload completes only ~73% of the time
  without retransmission; larger payloads degrade exponentially in
  chunk count. Any production use needs retransmission/erasure coding
  designed alongside framing, or a different threshold scheme — a
  design decision, not measured here.

## Limits

Synthetic payloads and simulated faults on a local primitive: no
transport, no path independence, no timing/traffic analysis, no
anonymity claim. The manifest is assumed trusted and client-local;
manifest distribution is out of scope. Numbers describe this
construction under these faults, nothing about a live network.
