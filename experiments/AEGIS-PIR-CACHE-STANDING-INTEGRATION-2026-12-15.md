# Cache+dummy standing integration hardening — pre-registered

Date: 2026-12-15. Standing: single-sided backup-swap hints,
down 8/total 8.5, flag off. Cache2048/dummy PASS under Zipf
for mPPRS (7ea2bbc, threshold-1, not adopted) and transferred
to standing (ba37c2c, state 25.521 MiB); B-slack priced out
(95e83d6). But integration is still duck-typed reuse of
CachedMpprsClient with three correctness gaps, by inspection:
(1) client.apply_update() updates hints/backups but nothing
invalidates the wrapper cache, so a later hit serves the
pre-update record behind a dummy query (stale read);
(2) pending state is wrapper-global (last_kind/_pending_*),
so interleaved begin_request calls overwrite each other and
finish_request can return/cache the wrong record, and a
double-finish is not rejected; (3) invalidate()/clear()
during a pending slot does not stop the stale cached record
being returned (dummy) or re-cached (real). This slice fixes
exactly these; no model/metric/default/adoption change.
Baseline 11/12 preserved: 4 servers, XOR, ZK parity scope
untouched. 95% surface FAILED, unchanged. No joint-IT claim.

## Pre-registration (before implementing)

Change: generalize wrapper to CachedHintClient (alias
CachedMpprsClient kept, benches/tests unchanged), bind the
pending slot to the exact PendingQuery object returned,
fail closed on begin-while-pending / wrong-or-double finish,
add wrapper apply_update() delegating to the client and
invalidating that index, and make invalidate()/clear()
during a pending slot mark it stale: dummy finish still
burns/promotes via finish_query then raises CacheStale
(caller re-issues next slot; slot traffic unchanged), real
finish returns its record but does not cache it. Failed
begin (HintMiss/EpochExhausted) leaves no pending slot.

Prediction (falsifiable): current code fails (1)-(3) as
described; after the change all criteria below pass with
zero change to query counts, state_bytes, or hit/dummy
semantics on the sequential path.

Verdicts (integration only, nothing adopted/default-on):
PASS iff new tests prove: update-then-hit returns the NEW
record; invalidate-during-dummy raises CacheStale and the
next request is real; invalidate-during-real does not
re-cache; interleaved begin raises and the first slot still
finishes exact; wrong/double finish raises; failed begin
leaves wrapper reusable; AND all pre-existing hint suites
pass unchanged (sequential exactness, 1 query/slot, state
priced at capacity). Any failure recorded as-is, standing
unchanged, 95% FAILED. Unmeasured: temporal locality,
alpha 0.8-1.0 threshold, B=1.05Q+cache tail, skew-matched
provisioning, joint-IT, concurrent-slot semantics (rejected
by design here, not supported).

## Result (pre-reg 0b82208)

PASS all criteria. Wrapper generalized to CachedHintClient
(alias CachedMpprsClient kept; benches unchanged), pending
bound to the outstanding PendingQuery object, begin-while-
pending and wrong/double finish raise RuntimeError,
apply_update() delegates + invalidates, invalidate()/clear()
mid-slot mark stale (dummy: CacheStale after the slot query
is burned/promoted; real: record returned, not cached),
failed begin leaves no pending. 5 new tests in
tests/test_pir_hint_cache_backup_swap.py cover each gap;
hint suites 39 OK (was 34), sequential semantics, query
counts and state_bytes unchanged. NOT adopted/default-on:
cache remains opt-in wrapper, standing point and 95% FAILED
unchanged, no joint-IT claim. Next blockers unchanged:
adoption decision (standing+cache vs mPPRS+cache
threshold-1) is Lucas/HOF-20261215-11; unmeasured temporal
locality, alpha 0.8-1.0, B=1.05Q+cache tail, joint-IT.
