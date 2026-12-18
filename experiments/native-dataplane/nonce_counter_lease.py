"""Opt-in AEAD nonce-counter block lease -- decision/accounting only.

Clean-room experiment. No wiring into sender/RACK/TLP/framing/pir_rpc, no
wire format, no I/O, no crypto: the caller owns the key, the durable store
and the actual nonce construction (e.g. fixed salt || counter), and asks
this guard which counter values it may use.

Why: a deterministic counter nonce removes the random-nonce birthday bound
(the tree's onion layer draws a fresh 96-bit random nonce per envelope),
but trades it for a state hazard -- if the counter lives in memory and the
process crashes, a restarted sender that resumes from a stale persisted
value reuses (key, nonce) pairs. For ChaCha20-Poly1305 / AES-GCM that is
catastrophic (keystream reuse, and for GCM auth-key recovery), not a
degradation. The naive fixes are both bad: persist on every message (an
fsync in the hot path) or persist periodically / on shutdown (a crash
window that silently reuses up to a whole checkpoint interval).

Legacy behaviour (``enabled=False``, the default) is exact: allocation
always returns ``None`` meaning "use the legacy random nonce", recovery
and confirmation are no-ops, and inputs are not validated beyond type of
the constructor flag. Nothing is recorded.

Enabling requires ``authenticated_control=True`` at construction
(fail-closed): the persisted high-water mark decides which counter values
are safe, so it must come from the sender's own authenticated durable
store, never from peer feedback. A peer that can present a rolled-back
high-water mark manufactures nonce reuse on demand.

Enabled rule (write-ahead block lease):
  * ``recover(persisted_high_water)`` exactly once per instance (a restart
    is a new instance). Allocation is refused until recovery, so a sender
    that lost its store cannot guess a starting point. If the caller has
    an independent anchor (``expected_minimum``, e.g. from an authenticated
    epoch record), a presented high-water below it latches
    ``rekey_required`` and refuses everything: that is a detected rollback.
  * Counter values are usable only inside a *confirmed* block.
    ``reserve_block()`` returns the new high-water mark the caller must
    durably persist *before* use; ``confirm_persisted(hw, authenticated)``
    with the exact pending value makes the block allocatable. An
    unconfirmed block allocates nothing (fail-closed): a crash between
    reserve and confirm wastes nothing and reuses nothing, because the
    next recovery resumes at the last confirmed high-water.
  * ``allocate()`` hands out strictly increasing values inside the
    confirmed block and returns ``None`` at the block boundary (caller
    reserves/persists/confirms the next block) or at counter exhaustion
    (``rekey_required`` latches; wrapping is never allowed).
  * A crash therefore skips the unused tail of the current block (waste
    bounded by ``block_size``) and reuses zero values, provided the
    durable store itself does not roll back. Whole-disk snapshot rollback
    of the store defeats any purely local scheme; the anchor check only
    helps if the anchor lives outside the snapshot. See the doc.

Not thread-safe; the caller serializes (a second writer sharing one key
must be partitioned into disjoint counter ranges by the caller -- this
guard does not coordinate writers). Malformed input while enabled raises
``ValueError`` and leaves state intact.
"""

from __future__ import annotations

MAX_COUNTER_SPACE = 1 << 64  # counter part of the nonce; values 0..2**64-1


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class NonceCounterLeaseGuard:
    """Decision-only guard; see module docstring."""

    def __init__(
        self,
        enabled: bool = False,
        authenticated_control: bool = False,
        block_size: int = 1024,
        max_counter: int = MAX_COUNTER_SPACE - 1,
        expected_minimum: int = 0,
    ) -> None:
        self.enabled = enabled is True
        self._counters = {
            "allocated": 0,
            "blocks_confirmed": 0,
            "boundary_refusals": 0,
            "unrecovered_refusals": 0,
            "unauthenticated_confirms": 0,
            "rollback_refusals": 0,
            "exhaustion_refusals": 0,
        }
        self._recovered = False
        self._next = 0
        self._reserved_until = 0  # exclusive bound of the confirmed block
        self._pending_high_water: int | None = None
        self.rekey_required = False
        if not self.enabled:
            self.block_size = block_size
            self.max_counter = max_counter
            self.expected_minimum = expected_minimum
            return
        if authenticated_control is not True:
            raise ValueError(
                "enabling the nonce-counter lease requires "
                "authenticated_control=True (fail-closed)"
            )
        if not _is_int(block_size) or not (1 <= block_size <= (1 << 32)):
            raise ValueError("block_size must be an int in [1, 2**32]")
        if not _is_int(max_counter) or not (0 <= max_counter < MAX_COUNTER_SPACE):
            raise ValueError("max_counter must be an int in [0, 2**64)")
        if not _is_int(expected_minimum) or not (
            0 <= expected_minimum <= max_counter + 1
        ):
            raise ValueError("expected_minimum must be an int in [0, max_counter+1]")
        self.block_size = block_size
        self.max_counter = max_counter
        self.expected_minimum = expected_minimum

    # -- recovery ---------------------------------------------------------
    def recover(self, persisted_high_water: int) -> bool:
        """Present the durably persisted high-water mark after (re)start.

        Returns True if allocation may proceed (after reserving a block),
        False if a rollback below the anchor was detected (latched).
        Legacy/off: no-op, returns False (random nonce path).
        """
        if not self.enabled:
            return False
        if not _is_int(persisted_high_water) or persisted_high_water < 0:
            raise ValueError("persisted_high_water must be a non-negative int")
        if self._recovered:
            raise ValueError("recover() is once per instance; restart = new instance")
        self._recovered = True
        if persisted_high_water < self.expected_minimum:
            self.rekey_required = True
            self._counters["rollback_refusals"] += 1
            return False
        # Resume strictly at the persisted mark: values below it may have
        # been used before the crash; the unused tail of the old block is
        # skipped, never reused.
        self._next = persisted_high_water
        self._reserved_until = persisted_high_water
        if self._next > self.max_counter:
            self.rekey_required = True
        return not self.rekey_required

    # -- block lease --------------------------------------------------------
    def reserve_block(self) -> int | None:
        """High-water mark to persist before using the next block.

        Idempotent while a reservation is pending. ``None`` when off, not
        recovered, latched for rekey, or the counter space is exhausted.
        """
        if not self.enabled or not self._recovered or self.rekey_required:
            return None
        if self._pending_high_water is not None:
            return self._pending_high_water
        if self._next > self.max_counter:
            self.rekey_required = True
            return None
        high_water = min(self._reserved_until + self.block_size,
                         self.max_counter + 1)
        if high_water <= self._reserved_until:
            self.rekey_required = True
            return None
        self._pending_high_water = high_water
        return high_water

    def confirm_persisted(self, high_water: int, authenticated: bool = False) -> bool:
        """Confirm the pending block's high-water is durably persisted.

        Only an authenticated confirmation of the exact pending value makes
        the block allocatable. Anything else leaves state intact.
        """
        if not self.enabled:
            return False
        if not _is_int(high_water) or high_water < 0:
            raise ValueError("high_water must be a non-negative int")
        if authenticated is not True:
            self._counters["unauthenticated_confirms"] += 1
            return False
        if self._pending_high_water is None or high_water != self._pending_high_water:
            return False
        self._reserved_until = high_water
        self._pending_high_water = None
        self._counters["blocks_confirmed"] += 1
        return True

    # -- allocation ---------------------------------------------------------
    def allocate(self) -> int | None:
        """Next counter value, or ``None`` (legacy random / must reserve /
        rekey). Never returns a value outside a confirmed block, never
        wraps, never repeats within an instance, and after recovery never
        returns a value below the persisted high-water mark."""
        if not self.enabled:
            return None
        if not self._recovered:
            self._counters["unrecovered_refusals"] += 1
            return None
        if self.rekey_required or self._next > self.max_counter:
            self.rekey_required = True
            self._counters["exhaustion_refusals"] += 1
            return None
        if self._next >= self._reserved_until:
            self._counters["boundary_refusals"] += 1
            return None
        value = self._next
        self._next += 1
        self._counters["allocated"] += 1
        return value

    def counters(self) -> dict:
        return dict(self._counters)
