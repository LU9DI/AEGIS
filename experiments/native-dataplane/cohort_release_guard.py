"""Opt-in cohort-release guard against intersection attacks -- decision only.

Clean-room experiment. No wiring into sender/RACK/TLP/framing/pir_rpc,
no wire format, no I/O, no clock: the caller supplies a monotonic
timestamp and an opaque, already-hashed ``source_tag`` per item, owns
delivery, and asks this guard whether pending items may be released
as one batch yet.

Why: releasing each item (or each small time-window) as it arrives
lets a passive observer who sees *which sources were active* in each
release intersect the candidate sets across rounds in which a target
is known to have participated (the classic intersection /
predecessor attack on mix-style systems). The candidate set shrinks
toward the target even if every individual release looks anonymous.
Holding items until the pending cohort contains at least
``min_distinct_sources`` distinct source tags, with a per-source cap
so one flooder cannot manufacture the cohort alone, makes every
release draw from a cohort of at least that many distinct tags.

What this guard does *not* do: authenticate source tags, stop an
attacker minting many tags (Sybil tags inflate the distinct count
without adding honest cover), hide timing/volume of the releases
themselves, or pad batch sizes. Tag authenticity is the caller's
authenticated feedback. Enabling requires
``authenticated_control=True`` at construction (fail-closed).

Legacy behaviour (``enabled=False``, the default) is exact: every
item is released immediately on its own, inputs are not validated,
``tick`` is a no-op, and no state is kept.

Enabled rules:
  * ``offer(item_id, source_tag, now)`` holds the item and returns
    ``held``, unless the pending cohort now satisfies the release
    rule, in which case the whole cohort is returned as one
    ``release`` batch and pending state clears.
  * Release rule: distinct source tags >= ``min_distinct_sources``
    AND total items >= ``min_batch_items``. A single source may
    contribute at most ``max_per_source`` items to one cohort;
    further items from that source are ``refused`` (``source_cap``)
    rather than held, so a flooder cannot fill or dilute the cohort.
  * Duplicate ``item_id`` within the pending cohort is ``refused``
    (``duplicate``); it is not double-held.
  * ``tick(now)`` expires a cohort whose oldest item has waited at
    least ``max_wait_s`` without reaching the release rule: the
    items are returned as ``expired`` for the caller to drop. A
    too-small cohort is never released degraded -- expiry is the
    fail-closed price, and it is an availability cost, not a bug.
    The caller must not silently re-offer expired items as fresh:
    that would reset their age and defeat the wait bound.
  * Pending storage is capped (``max_pending``); when full, new
    items are ``refused`` (``storage_full``), never evicting held
    items (eviction would let a flooder flush honest cover out).
  * Every release reports ``effective_set_size`` = exp(Shannon
    entropy of the source distribution), so a cohort that meets the
    distinct count but is dominated by one source is visible as a
    smaller effective set. It is a report, not an extra gate.
  * Malformed input (empty/oversized ids or tags, non-finite or
    decreasing ``now``) raises ``ValueError`` with state intact.

Honest limits: in sparse traffic the cohort may never form and
everything expires; under Sybil tags the distinct count is
manufactured and the honest cover inside a released batch can be
far below ``min_distinct_sources``; releases still leak their own
timing and size. See docs/COHORT-RELEASE-GUARD.md.

Not thread-safe: the caller serializes calls.
"""

import math
from dataclasses import dataclass

MAX_ID_LEN = 128


@dataclass(frozen=True)
class Decision:
    action: str  # legacy_release | held | release | refused | expired | noop
    batch: tuple = ()
    reason: str = ""
    distinct_sources: int = 0
    effective_set_size: float = 0.0


@dataclass
class _Pending:
    item_id: str
    source_tag: str
    offered_at: float


class CohortReleaseGuard:
    def __init__(
        self,
        enabled=False,
        authenticated_control=False,
        min_distinct_sources=8,
        min_batch_items=None,
        max_per_source=2,
        max_wait_s=30.0,
        max_pending=4096,
    ):
        self.enabled = enabled
        if not enabled:
            self._pending = []
            return
        if not authenticated_control:
            raise ValueError("enabling requires authenticated_control=True")
        if min_distinct_sources < 2:
            raise ValueError("min_distinct_sources must be >= 2")
        if min_batch_items is None:
            min_batch_items = min_distinct_sources
        if min_batch_items < min_distinct_sources:
            raise ValueError("min_batch_items must be >= min_distinct_sources")
        if max_per_source < 1:
            raise ValueError("max_per_source must be >= 1")
        if not (math.isfinite(max_wait_s) and max_wait_s > 0):
            raise ValueError("max_wait_s must be finite and > 0")
        if max_pending < min_batch_items:
            raise ValueError("max_pending must be >= min_batch_items")
        self.min_distinct_sources = min_distinct_sources
        self.min_batch_items = min_batch_items
        self.max_per_source = max_per_source
        self.max_wait_s = float(max_wait_s)
        self.max_pending = max_pending
        self._pending = []
        self._last_now = None
        self.stats = {
            "held": 0, "released_batches": 0, "released_items": 0,
            "expired_batches": 0, "expired_items": 0,
            "refused_duplicate": 0, "refused_source_cap": 0,
            "refused_storage_full": 0,
        }

    # -- internals -----------------------------------------------------
    def _check_now(self, now):
        if isinstance(now, bool) or not isinstance(now, (int, float)):
            raise ValueError("now must be a number")
        if not math.isfinite(now):
            raise ValueError("now must be finite")
        if self._last_now is not None and now < self._last_now:
            raise ValueError("now must be non-decreasing")
        self._last_now = float(now)

    @staticmethod
    def _check_label(value, name):
        if not isinstance(value, str) or not value or len(value) > MAX_ID_LEN:
            raise ValueError(f"{name} must be a non-empty string <= {MAX_ID_LEN} chars")

    def _cohort_stats(self):
        counts = {}
        for p in self._pending:
            counts[p.source_tag] = counts.get(p.source_tag, 0) + 1
        total = len(self._pending)
        if not total:
            return 0, 0.0, counts
        entropy = -sum((c / total) * math.log(c / total) for c in counts.values())
        return len(counts), math.exp(entropy), counts

    def _drain(self, action, reason=""):
        distinct, effective, _ = self._cohort_stats()
        batch = tuple(p.item_id for p in self._pending)
        self._pending = []
        return Decision(action, batch, reason, distinct, effective)

    # -- API -----------------------------------------------------------
    def offer(self, item_id, source_tag, now):
        if not self.enabled:
            return Decision("legacy_release", (item_id,), "legacy")
        self._check_label(item_id, "item_id")
        self._check_label(source_tag, "source_tag")
        self._check_now(now)
        if any(p.item_id == item_id for p in self._pending):
            self.stats["refused_duplicate"] += 1
            return Decision("refused", (), "duplicate")
        _, _, counts = self._cohort_stats()
        if counts.get(source_tag, 0) >= self.max_per_source:
            self.stats["refused_source_cap"] += 1
            return Decision("refused", (), "source_cap")
        if len(self._pending) >= self.max_pending:
            self.stats["refused_storage_full"] += 1
            return Decision("refused", (), "storage_full")
        self._pending.append(_Pending(item_id, source_tag, float(now)))
        distinct, effective, _ = self._cohort_stats()
        if distinct >= self.min_distinct_sources and len(self._pending) >= self.min_batch_items:
            self.stats["released_batches"] += 1
            self.stats["released_items"] += len(self._pending)
            return self._drain("release", "cohort_met")
        self.stats["held"] += 1
        return Decision("held", (), "cohort_pending", distinct, effective)

    def tick(self, now):
        if not self.enabled:
            return Decision("noop", (), "legacy")
        self._check_now(now)
        if self._pending and now - self._pending[0].offered_at >= self.max_wait_s:
            self.stats["expired_batches"] += 1
            self.stats["expired_items"] += len(self._pending)
            return self._drain("expired", "max_wait_exceeded")
        distinct, effective, _ = self._cohort_stats()
        return Decision("noop", (), "waiting", distinct, effective)

    @property
    def pending_count(self):
        return len(self._pending)
