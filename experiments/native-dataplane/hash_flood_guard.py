"""Opt-in hash-flooding (algorithmic-complexity) guard, decision only.

Clean-room experiment. No wiring into sender/RACK/TLP/framing/pir_rpc, no
wire format, no I/O. The caller owns the real table; this guard only
decides whether a new key may be admitted into a bucketed table whose
keys are attacker-influenced identifiers (replica/stream/directory IDs --
never capability secrets or PIR query material).

Why: with a deterministic *unkeyed* bucket hash, an attacker precomputes
offline a large set of IDs that all land in one bucket. Inserts/lookups
in that bucket degrade from O(1) to an O(n) chain scan -- CPU exhaustion
with perfectly well-formed requests, no malformed frame needed.
Neighbours are distinct: token-bucket/credit slices bound *rate/volume*,
the control-frame policer bounds frame classes, bounded-load hashing
(night ~52) balances *placement* across replicas assuming honest keys,
parser-differential/decompression guards bound *input shape*. None makes
bucket placement unpredictable to an offline attacker or bounds chain
length when placement is nevertheless adversarial.

Mechanism, two independent lines:
  1. Keyed bucket hash (BLAKE2b with a per-deployment secret key), so a
     precomputed collision set for the unkeyed hash spreads uniformly.
  2. A hard per-bucket chain cap: admission past the cap is denied
     fail-closed instead of letting the chain (and every scan of it)
     grow. This bounds damage even if the key leaks or an adaptive
     attacker probes collisions online -- at the honest price of denying
     some legitimate keys that land in a full bucket (collateral,
     quantified by the paired model, not hidden).

The decision deliberately does NOT return the bucket index or chain
length: handing those to the requester would be a free collision oracle.
Denial itself is still a 1-bit oracle and timing still leaks something;
the cap is what bounds the resulting damage, and key rotation (rebuild
by the caller, who owns the source-of-truth table -- this guard stores
only keyed digests, so it cannot rehash in place) is the recovery path.

Default ``enabled=False`` is exact legacy behaviour: every admission
allowed, inputs not validated, no state kept. Enabling requires
``authenticated_control=True`` and a secret key of >= 16 bytes
(fail-closed construction); every admit/remove while enabled likewise
requires an authenticated caller, otherwise denied -- never a silent
legacy fallback. Malformed input while enabled raises ``ValueError``,
state untouched. A total-entry cap denies fail-closed at capacity.
Not thread-safe: caller serializes admissions.
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass

__all__ = ["Decision", "HashFloodGuard", "paired_model"]

_MAX_KEY_BYTES = 256
_MIN_SECRET_BYTES = 16


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def _bucket(key: bytes, secret: bytes | None, num_buckets: int) -> int:
    if secret is None:
        digest = hashlib.blake2b(key, digest_size=8).digest()
    else:
        digest = hashlib.blake2b(key, digest_size=8, key=secret).digest()
    return int.from_bytes(digest, "little") % num_buckets


def _digest(key: bytes, secret: bytes) -> bytes:
    return hashlib.blake2b(key, digest_size=16, key=secret).digest()


class HashFloodGuard:
    def __init__(self, enabled: bool = False,
                 authenticated_control: bool = False,
                 secret_key: bytes | None = None,
                 num_buckets: int = 1024,
                 max_chain: int = 16,
                 max_entries: int = 1_000_000):
        if enabled:
            if not authenticated_control:
                raise ValueError(
                    "enabling requires authenticated_control=True")
            if not isinstance(secret_key, (bytes, bytearray)) \
                    or len(secret_key) < _MIN_SECRET_BYTES:
                raise ValueError(
                    "enabling requires a secret_key of >= 16 bytes")
            if not isinstance(num_buckets, int) \
                    or isinstance(num_buckets, bool) \
                    or num_buckets < 16 or num_buckets & (num_buckets - 1):
                raise ValueError("num_buckets must be a power of two >= 16")
            if not isinstance(max_chain, int) \
                    or isinstance(max_chain, bool) or max_chain < 1:
                raise ValueError("max_chain must be a positive int")
            if not isinstance(max_entries, int) \
                    or isinstance(max_entries, bool) \
                    or max_entries < max_chain:
                raise ValueError("max_entries must be an int >= max_chain")
        self.enabled = enabled
        self.num_buckets = num_buckets
        self.max_chain = max_chain
        self.max_entries = max_entries
        self._secret = bytes(secret_key) if enabled else None
        self._chains: list[int] = [0] * num_buckets if enabled else []
        self._present: dict[bytes, int] = {}  # keyed digest -> bucket
        self._admitted = 0
        self._denied_cap = 0
        self._denied_unauthenticated = 0
        self._denied_capacity = 0
        self._duplicates = 0
        self._removed = 0

    @staticmethod
    def _coerce(key_id) -> bytes:
        if isinstance(key_id, str):
            raw = key_id.encode()
        elif isinstance(key_id, (bytes, bytearray)):
            raw = bytes(key_id)
        else:
            raise ValueError("key_id must be str or bytes")
        if not raw or len(raw) > _MAX_KEY_BYTES:
            raise ValueError("key_id must be 1..256 bytes")
        return raw

    def admit(self, key_id, authenticated: bool = False) -> Decision:
        if not self.enabled:
            return Decision(True, "legacy_off")
        if not authenticated:
            self._denied_unauthenticated += 1
            return Decision(False, "unauthenticated_caller")
        raw = self._coerce(key_id)  # ValueError, state untouched
        digest = _digest(raw, self._secret)
        if digest in self._present:
            self._duplicates += 1
            return Decision(True, "already_present")
        if len(self._present) >= self.max_entries:
            self._denied_capacity += 1
            return Decision(False, "capacity_full")
        bucket = _bucket(raw, self._secret, self.num_buckets)
        if self._chains[bucket] >= self.max_chain:
            self._denied_cap += 1
            return Decision(False, "chain_cap")
        self._chains[bucket] += 1
        self._present[digest] = bucket
        self._admitted += 1
        return Decision(True, "admitted")

    def remove(self, key_id, authenticated: bool = False) -> Decision:
        if not self.enabled:
            return Decision(True, "legacy_off")
        if not authenticated:
            self._denied_unauthenticated += 1
            return Decision(False, "unauthenticated_caller")
        raw = self._coerce(key_id)
        digest = _digest(raw, self._secret)
        bucket = self._present.pop(digest, None)
        if bucket is None:
            return Decision(False, "not_present")
        self._chains[bucket] -= 1
        self._removed += 1
        return Decision(True, "removed")

    def stats(self) -> dict:
        if not self.enabled:
            return {"enabled": False, "entries": 0}
        return {
            "enabled": True,
            "entries": len(self._present),
            "max_chain_observed": max(self._chains),
            "admitted": self._admitted,
            "denied_chain_cap": self._denied_cap,
            "denied_capacity": self._denied_capacity,
            "denied_unauthenticated": self._denied_unauthenticated,
            "duplicates": self._duplicates,
            "removed": self._removed,
        }


def _colliding_set(prefix: str, secret: bytes | None, num_buckets: int,
                   target: int) -> list[bytes]:
    """Offline attacker: scan candidate IDs, keep a set sharing one bucket.

    This is exactly the precomputation available against any hash the
    attacker can evaluate (unkeyed, or keyed with a leaked key). It is
    not available against a secret key, which is the point of arm B.
    """
    by_bucket: dict[int, list[bytes]] = {}
    i = 0
    while True:
        cand = f"{prefix}-{i}".encode()
        bucket = _bucket(cand, secret, num_buckets)
        lst = by_bucket.setdefault(bucket, [])
        lst.append(cand)
        if len(lst) >= target:
            return lst
        i += 1


def paired_model(seed: int = 20261218, trials: int = 200,
                 num_buckets: int = 1024, benign: int = 4096,
                 attacker: int = 512, fresh: int = 4096,
                 max_chain: int = 16) -> dict:
    """Seeded paired emulation (NOT WAN, no host measured).

    Same benign/fresh key sets in every arm of a trial. The attacker
    set is precomputed once per hash it can evaluate (unkeyed for the
    legacy arm, leaked-key for arm C) and reused across trials; the
    deployment secret is fixed, as in a real deployment. Arm B faces
    the *unkeyed* collision set, because that is all an attacker who
    does not know the secret can precompute.
    """
    secret = hashlib.sha256(f"night80-model-secret-{seed}".encode()).digest()
    atk_unkeyed = _colliding_set("atk", None, num_buckets, attacker)
    atk_leaked = _colliding_set("leak", secret, num_buckets, attacker)
    rng = random.Random(seed)

    agg = {arm: {"max_chain": 0.0, "denied": 0.0, "fresh_denied": 0.0,
                 "attacker_admitted": 0.0, "attacker_mean_probe": 0.0}
           for arm in ("legacy_unkeyed", "guard_secret", "guard_leaked")}

    for _ in range(trials):
        benign_keys = [f"id-{rng.getrandbits(64):016x}".encode()
                       for _ in range(benign)]
        fresh_keys = [f"id-{rng.getrandbits(64):016x}".encode()
                      for _ in range(fresh)]

        # Arm A: legacy unkeyed table, no cap.
        chains = [0] * num_buckets
        for k in benign_keys:
            chains[_bucket(k, None, num_buckets)] += 1
        probes = []
        for k in atk_unkeyed:
            b = _bucket(k, None, num_buckets)
            chains[b] += 1
            probes.append(chains[b])  # scan position of the new tail key
        a = agg["legacy_unkeyed"]
        a["max_chain"] += max(chains)
        a["attacker_admitted"] += attacker
        a["attacker_mean_probe"] += sum(probes) / len(probes)

        # Arms B/C: guard. B faces unkeyed set, C faces leaked-key set.
        for arm, atk in (("guard_secret", atk_unkeyed),
                         ("guard_leaked", atk_leaked)):
            guard = HashFloodGuard(enabled=True, authenticated_control=True,
                                   secret_key=secret,
                                   num_buckets=num_buckets,
                                   max_chain=max_chain)
            denied = 0
            for k in benign_keys:
                denied += not guard.admit(k, authenticated=True).allowed
            admitted_atk = 0
            for k in atk:
                ok = guard.admit(k, authenticated=True).allowed
                admitted_atk += ok
                denied += not ok
            fresh_denied = 0
            for k in fresh_keys:
                fresh_denied += not guard.admit(
                    k, authenticated=True).allowed
            g = agg[arm]
            g["max_chain"] += guard.stats()["max_chain_observed"]
            g["denied"] += denied
            g["fresh_denied"] += fresh_denied
            g["attacker_admitted"] += admitted_atk

    for arm in agg.values():
        for k in arm:
            arm[k] = round(arm[k] / trials, 3)
    return {
        "label": "seeded emulation, not WAN, no host measured",
        "seed": seed, "trials": trials, "num_buckets": num_buckets,
        "benign": benign, "attacker": attacker, "fresh": fresh,
        "max_chain_cap": max_chain,
        "arms_mean_per_trial": agg,
    }


if __name__ == "__main__":
    import json
    print(json.dumps(paired_model(), indent=2, sort_keys=True))
