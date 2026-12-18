"""Opt-in eclipse-resistant peer-table admission guard -- decision only.

Clean-room experiment. No wiring into sender/RACK/TLP/framing/pir_rpc,
no wire format, no I/O, no discovery protocol, no clock: the caller owns
peer discovery, connections and identity, and asks this guard whether a
candidate peer may enter (and whom it may displace from) a bounded
outbound peer table.

Why: a bounded peer table filled first-come / FIFO / random-eviction is
eclipseable by announcement flooding. An attacker minting many cheap
identities (Sybils) does not need to break any cryptography; it only
needs its announcements to arrive often enough that honest peers are
evicted and, eventually, every outbound slot points at the attacker,
who then controls what the victim sees. Per-route ASN/subnet diversity
(route selection, already in the tree) constrains one chosen path at one
moment; it does not govern admission/eviction of the table over time
under churn and flooding, which is where the eclipse actually happens.

Legacy behaviour (``enabled=False``, the default) is exact: every
candidate is admitted, inputs are not validated, anchors/removals are
no-ops, and no state is kept. The caller keeps whatever table policy it
had before.

Enabling requires ``authenticated_control=True`` at construction
(fail-closed): the caps and the anchor set are operator policy, and an
unauthenticated party that could pin "anchors" or remove honest peers
would own the table by definition. Inbound peer *announcements* are not
authenticated -- that is the threat model -- so admission applies the
caps to every candidate regardless of who announced it; only control
operations (pin/remove) require authentication, and unauthenticated
control attempts are counted and ignored, never a legacy fallback.

Enabled rules:
  * Each peer carries a caller-supplied ``netgroup`` label (e.g. a
    coarse prefix/ASN bucket from the caller's own authenticated
    directory data; this guard does not derive or verify it).
  * Hard cap per netgroup: at most ``max_per_netgroup`` non-anchor
    peers from one netgroup, even if the table has free slots. Free
    slots are reserved for diversity, not filled by the loudest group.
  * Anchors: operator-pinned peers (authenticated) that admission can
    never evict. Anchors count toward capacity and toward their
    netgroup's occupancy for non-anchor admission, but pinning itself
    may exceed the cap -- the operator is explicitly overriding, and
    pinning many same-group anchors defeats the guard by construction
    (counted in stats, see the doc).
  * Eviction: when the table is full, a candidate is admitted only by
    displacing the oldest non-anchor peer of a strictly
    over-represented netgroup (its group count exceeds the candidate
    group's count). A candidate therefore can never displace a peer
    from a group no larger than its own, and flooding from one group
    mostly displaces itself.
  * Identity rebind: a known peer id re-announced under a different
    netgroup is refused and counted; the original entry stands.
    Duplicate announcement with the same netgroup is idempotent.
  * Malformed input (empty/overlong/non-string id or netgroup) raises
    ``ValueError`` with state intact. Capacity refusal is a counted
    ``False``, never an exception and never an eviction of an anchor.

Honest limits: this bounds concentration per *labelled* netgroup only.
An attacker genuinely spread across many netgroups (botnet, many
prefixes) is indistinguishable from honest diversity and fills the
table up to the same caps as everyone else. Honest peers concentrated
in few netgroups (one campus, one hosting provider) are refused by the
cap and the table underfills -- the price of reserving slots. The guard
says nothing about whether a peer is honest, only about how much of the
table one netgroup can hold. Not thread-safe; the caller serializes.
"""

_MAX_LABEL_LEN = 128


def _valid_label(value):
    return (
        isinstance(value, str)
        and 0 < len(value) <= _MAX_LABEL_LEN
        and value == value.strip()
    )


class EclipsePeerGuard:
    """Admission/eviction decision for a bounded outbound peer table."""

    def __init__(
        self,
        enabled=False,
        authenticated_control=False,
        capacity=32,
        max_per_netgroup=4,
    ):
        self.enabled = bool(enabled)
        self._peers = {}  # peer_id -> [netgroup, seq, anchor]
        self._seq = 0
        self._stats = {
            "admitted": 0,
            "refused_group_cap": 0,
            "refused_no_eviction": 0,
            "refused_rebind": 0,
            "evicted": 0,
            "unauthenticated_control": 0,
            "anchors_pinned": 0,
            "anchors_over_cap": 0,
            "removed": 0,
        }
        if not self.enabled:
            self.capacity = capacity
            self.max_per_netgroup = max_per_netgroup
            return
        if authenticated_control is not True:
            raise ValueError(
                "enabling eclipse peer guard requires authenticated_control=True"
            )
        if (
            not isinstance(capacity, int)
            or isinstance(capacity, bool)
            or capacity < 2
        ):
            raise ValueError("capacity must be an int >= 2")
        if (
            not isinstance(max_per_netgroup, int)
            or isinstance(max_per_netgroup, bool)
            or max_per_netgroup < 1
            or max_per_netgroup >= capacity
        ):
            raise ValueError("max_per_netgroup must be an int in [1, capacity)")
        self.capacity = capacity
        self.max_per_netgroup = max_per_netgroup

    # -- helpers -----------------------------------------------------
    def _group_counts(self):
        counts = {}
        for netgroup, _seq, _anchor in self._peers.values():
            counts[netgroup] = counts.get(netgroup, 0) + 1
        return counts

    def _check_labels(self, peer_id, netgroup):
        if not _valid_label(peer_id) or not _valid_label(netgroup):
            raise ValueError("peer_id and netgroup must be non-empty strings")

    # -- control (authenticated) ------------------------------------
    def pin_anchor(self, peer_id, netgroup, authenticated=False):
        """Pin an operator anchor. Returns True iff pinned/kept."""
        if not self.enabled:
            return True
        self._check_labels(peer_id, netgroup)
        if authenticated is not True:
            self._stats["unauthenticated_control"] += 1
            return False
        existing = self._peers.get(peer_id)
        if existing is not None:
            if existing[0] != netgroup:
                self._stats["refused_rebind"] += 1
                return False
            existing[2] = True
            return True
        if len(self._peers) >= self.capacity:
            # Anchors never evict by admission; a full table is an
            # operator problem to resolve explicitly, not silently.
            return False
        if self._group_counts().get(netgroup, 0) >= self.max_per_netgroup:
            self._stats["anchors_over_cap"] += 1
        self._seq += 1
        self._peers[peer_id] = [netgroup, self._seq, True]
        self._stats["anchors_pinned"] += 1
        return True

    def remove(self, peer_id, authenticated=False):
        if not self.enabled:
            return True
        if not _valid_label(peer_id):
            raise ValueError("peer_id must be a non-empty string")
        if authenticated is not True:
            self._stats["unauthenticated_control"] += 1
            return False
        if self._peers.pop(peer_id, None) is None:
            return False
        self._stats["removed"] += 1
        return True

    # -- admission (announcements are unauthenticated by design) -----
    def admit(self, peer_id, netgroup):
        """Return True iff the candidate is in the table after the call."""
        if not self.enabled:
            return True
        self._check_labels(peer_id, netgroup)
        existing = self._peers.get(peer_id)
        if existing is not None:
            if existing[0] != netgroup:
                self._stats["refused_rebind"] += 1
                return False
            return True  # idempotent re-announcement, seq unchanged
        counts = self._group_counts()
        own = counts.get(netgroup, 0)
        if own >= self.max_per_netgroup:
            self._stats["refused_group_cap"] += 1
            return False
        if len(self._peers) >= self.capacity:
            victim = self._eviction_victim(counts, own)
            if victim is None:
                self._stats["refused_no_eviction"] += 1
                return False
            del self._peers[victim]
            self._stats["evicted"] += 1
        self._seq += 1
        self._peers[peer_id] = [netgroup, self._seq, False]
        self._stats["admitted"] += 1
        return True

    def _eviction_victim(self, counts, candidate_group_count):
        """Oldest non-anchor peer of a group larger than candidate's."""
        victim = None
        victim_seq = None
        for peer_id, (netgroup, seq, anchor) in self._peers.items():
            if anchor or counts[netgroup] <= candidate_group_count:
                continue
            if victim_seq is None or seq < victim_seq:
                victim, victim_seq = peer_id, seq
        return victim

    # -- introspection ------------------------------------------------
    def peers(self):
        return tuple(sorted(self._peers))

    def snapshot(self):
        """{peer_id: (netgroup, anchor)} copy; empty when disabled."""
        return {
            pid: (netgroup, anchor)
            for pid, (netgroup, _seq, anchor) in self._peers.items()
        }

    def stats(self):
        return dict(self._stats)
