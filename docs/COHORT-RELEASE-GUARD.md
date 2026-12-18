# Cohort-release guard (opt-in, experiment)

Decision-only guard against intersection / predecessor attacks:
items are held until the pending cohort contains at least
`min_distinct_sources` distinct caller-supplied source tags (and at
least `min_batch_items` items), then released as one batch. A
per-source cap stops one flooder manufacturing or diluting the
cohort. A cohort that cannot form within `max_wait_s` **expires**
(returned for the caller to drop) — it is never released degraded.

- Default `enabled=False` = legacy exact: immediate release,
  no validation, no state.
- Enabling requires `authenticated_control=True` (fail-closed).
- No wiring in sender/RACK/TLP/framing/`pir_rpc`, no wire format,
  no I/O, no clock (caller supplies monotonic `now` and opaque
  already-hashed `source_tag`s), no tag authentication.
- Each release reports `effective_set_size = exp(entropy)` of the
  source distribution; a dominated cohort shows a smaller effective
  set than its distinct count.

## Honest limits

- Sparse traffic: the cohort may never form and honest items expire.
  Availability is traded for cohort size; `max_wait_s` and
  `min_distinct_sources` are unvalidated operator knobs.
- Sybil tags inflate the distinct count: released batches can
  contain far fewer honest sources than the threshold. The guard
  counts tags, not people; tag cost/authenticity is external.
- Release timing and batch size still leak; this is not padding,
  cover traffic, or a mix network, and makes no anonymity claim.
- The caller must not re-offer expired items as fresh (age reset
  would defeat the wait bound), and must serialize calls
  (not thread-safe).

Seeded paired-model numbers (labelled emulation, not WAN) are in the
night89 manifest accompanying this slice.
