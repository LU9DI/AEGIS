"""Opt-in compression-oracle guard for control/discovery metadata.

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc, no wire format, no I/O, no compressor, no cryptography: the caller
supplies field classifications it already authenticated and this module only
decides how one message may be compressed (if at all).

Problem (CRIME/BREACH class): when a secret and attacker-influenced bytes are
compressed in the same context (same message, shared dictionary, or a
dictionary carried across messages of a session), the compressed length is an
oracle: a guess that matches the secret prefix compresses shorter. Padding
the output to a length bucket only delays the oracle -- an attacker who
controls filler length can align the message to a bucket boundary and recover
the same signal with more probes. The only robust decision is structural:
secret-bearing bytes are never compressed together with attacker-influenced
bytes, and never under a dictionary the attacker can prime.

This matters for AEGIS control metadata (PIR discovery/control is the private
plane; bulk stays one encrypted hop): discovery requests/responses are exactly
the small, repetitive, secret-adjacent messages where compression is tempting
for speed and where a length oracle would leak what must stay private. Public
repetitive metadata keeps full shared-context compression, so the speed win
is retained where it is safe.

Default ``enabled=False`` is exact legacy: every message is compressed exactly
as the caller does today (shared context, no padding), every input is
ignored, and no state is kept.

Enabled policy (fail-closed; a ``store`` decision never blocks the message,
it only forgoes compression):
- Construction requires ``authenticated_control=True``; the classification
  labels are the security knob (mislabelling a secret as public defeats the
  guard), so enabling it is an authenticated control decision.
- Every decision requires ``authenticated_labels=True``; otherwise the
  message is stored uncompressed and padded to a bucket, and counted. An
  unauthenticated label set proves nothing about which fields are secret.
- Secret + attacker-influenced in one message: ``store`` + bucket padding,
  unconditionally. No bucket size makes this safe (filler alignment).
- Secret under a shared/per-session dictionary, or in a context shared with
  other messages: ``compress_isolated`` (fresh context, no shared
  dictionary) + bucket padding, but only if the caller asserts it can
  isolate (``can_isolate_context=True``); otherwise ``store`` + padding.
- Secret alone in a per-message context: ``compress_isolated`` + padding
  (padding still bounds secret-length leakage to bucket granularity).
- Internal (non-secret, non-public) + attacker-influenced: isolated +
  padding; internal alone may use the shared context.
- No secret/internal fields: ``compress_shared``, no padding required --
  public/attacker bytes carry no oracle target.
- Malformed input (unknown class, bad sizes, duplicate field names, empty
  field list, bad dictionary scope) raises ValueError when enabled; it is
  never silently normalised into a compression decision.

Known costs, modelled below: secret-bearing control messages pay full stored
size plus padding; bucket padding leaks length at bucket granularity and does
not stop a filler-alignment oracle by itself; and the guard is only as good
as the caller's field classification, which it cannot verify.
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass, field

__all__ = [
    "CompressionOracleGuard",
    "CompressionDecision",
    "padded_length",
    "run_paired_model",
]

_CLASSES = ("secret", "internal", "attacker_influenced", "public")
_SCOPES = ("shared", "per_session", "per_message", "none")


def padded_length(n: int, bucket: int) -> int:
    """Smallest multiple of ``bucket`` that is >= ``n`` (n=0 stays 0)."""
    if bucket <= 0:
        raise ValueError("bucket must be positive")
    if n < 0:
        raise ValueError("length must be non-negative")
    if n == 0:
        return 0
    return ((n + bucket - 1) // bucket) * bucket


@dataclass(frozen=True)
class CompressionDecision:
    action: str  # legacy|store|compress_isolated|compress_shared
    pad_to_bucket: bool
    bucket_bytes: int
    reason: str


@dataclass
class CompressionOracleGuard:
    enabled: bool = False
    authenticated_control: bool = False
    bucket_bytes: int = 64
    counters: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.enabled:
            return  # legacy: config ignored entirely, exact legacy
        if not self.authenticated_control:
            raise ValueError(
                "enabling the compression-oracle guard requires "
                "authenticated_control=True (labels are the security knob)"
            )
        if (
            not isinstance(self.bucket_bytes, int)
            or isinstance(self.bucket_bytes, bool)
            or not (16 <= self.bucket_bytes <= 4096)
        ):
            raise ValueError("bucket_bytes must be an int in [16, 4096]")

    def _count(self, key: str) -> None:
        self.counters[key] = self.counters.get(key, 0) + 1

    def decide(
        self,
        *,
        authenticated_labels: bool = False,
        fields=(),
        dictionary_scope: str = "shared",
        shared_context: bool = True,
        can_isolate_context: bool = False,
    ) -> CompressionDecision:
        if not self.enabled:
            return CompressionDecision("legacy", False, 0, "disabled_legacy")
        # --- validate (malformed raises; never normalised) ---
        if dictionary_scope not in _SCOPES:
            raise ValueError(f"unknown dictionary_scope: {dictionary_scope!r}")
        if not isinstance(shared_context, bool) or not isinstance(
            can_isolate_context, bool
        ):
            raise ValueError("shared_context/can_isolate_context must be bool")
        try:
            items = list(fields)
        except TypeError:
            raise ValueError("fields must be an iterable of (name, class, size)")
        if not items:
            raise ValueError("fields must be non-empty when enabled")
        seen = set()
        classes = set()
        for item in items:
            try:
                name, cls, size = item
            except (TypeError, ValueError):
                raise ValueError("each field must be (name, class, size_bytes)")
            if not isinstance(name, str) or not name:
                raise ValueError("field name must be a non-empty string")
            if name in seen:
                raise ValueError(f"duplicate field name: {name!r}")
            seen.add(name)
            if cls not in _CLASSES:
                raise ValueError(f"unknown field class: {cls!r}")
            if (
                not isinstance(size, int)
                or isinstance(size, bool)
                or size < 0
            ):
                raise ValueError("field size must be a non-negative int")
            classes.add(cls)
        # --- fail-closed on unauthenticated labels ---
        if not authenticated_labels:
            self._count("store_unauthenticated_labels")
            return CompressionDecision(
                "store", True, self.bucket_bytes, "unauthenticated_labels"
            )
        has_secret = "secret" in classes
        has_internal = "internal" in classes
        has_attacker = "attacker_influenced" in classes
        shared_dict = dictionary_scope in ("shared", "per_session")
        # --- structural rules ---
        if has_secret and has_attacker:
            self._count("store_secret_with_attacker")
            return CompressionDecision(
                "store", True, self.bucket_bytes, "secret_with_attacker"
            )
        if has_secret and (shared_dict or shared_context):
            if can_isolate_context:
                self._count("compress_isolated_secret_shared_dict")
                return CompressionDecision(
                    "compress_isolated",
                    True,
                    self.bucket_bytes,
                    "secret_shared_dictionary_isolated",
                )
            self._count("store_secret_shared_dict_no_isolation")
            return CompressionDecision(
                "store",
                True,
                self.bucket_bytes,
                "secret_shared_dictionary_no_isolation",
            )
        if has_secret:
            self._count("compress_isolated_secret_alone")
            return CompressionDecision(
                "compress_isolated", True, self.bucket_bytes, "secret_alone"
            )
        if has_internal and has_attacker:
            if can_isolate_context:
                self._count("compress_isolated_internal_with_attacker")
                return CompressionDecision(
                    "compress_isolated",
                    True,
                    self.bucket_bytes,
                    "internal_with_attacker_isolated",
                )
            self._count("store_internal_with_attacker_no_isolation")
            return CompressionDecision(
                "store",
                True,
                self.bucket_bytes,
                "internal_with_attacker_no_isolation",
            )
        self._count("compress_shared")
        return CompressionDecision(
            "compress_shared", False, 0, "no_secret_or_internal_target"
        )


# ---------------------------------------------------------------------------
# Paired seeded model (emulation, NOT WAN, NOT a real compressor).
#
# Oracle arm: abstract BREACH-style length oracle. Secret = 16 hex chars.
# Compressed length = base - saving * matched_prefix_chars(guess, secret).
# The attacker recovers char by char, probing candidates in fixed order and
# watching for the length drop. Same secrets in every arm (paired).
#   legacy_shared : exact length observable -> oracle works.
#   pad_only      : length bucketed to 64 B, but attacker controls filler
#                   length and aligns to a bucket boundary; modelled as
#                   `alignment_probes` extra probes per candidate probe
#                   (declared assumption), oracle still works given budget.
#   guard         : secret never compressed with attacker bytes; observed
#                   length is independent noise, attacker picks argmin.
# Legit arm: message mix, mean wire bytes per message per policy.
# ---------------------------------------------------------------------------

def _oracle_arm(rng: random.Random, secrets, arm: str, budget: int,
                alignment_probes: int = 10) -> dict:
    alphabet = "0123456789abcdef"
    recovered_frac = []
    full = 0
    queries_used = []
    for secret in secrets:
        known = ""
        queries = 0
        for pos in range(len(secret)):
            if arm == "guard":
                # Length independent of guess: argmin of noise, ties random.
                best, best_len = None, None
                for cand in alphabet:
                    if queries >= budget:
                        break
                    queries += 1
                    obs = rng.randrange(8)  # bucket-granularity noise only
                    if best_len is None or obs < best_len:
                        best, best_len = cand, obs
                known += best if best is not None else "0"
                continue
            found = None
            for cand in alphabet:
                cost = 1 + (alignment_probes if arm == "pad_only" else 0)
                if queries + cost > budget:
                    break
                queries += cost
                if cand == secret[pos]:
                    found = cand
                    break  # length dropped: oracle signal
            known += found if found is not None else "0"
            if found is None:
                # Budget exhausted mid-secret: remaining chars unrecovered.
                known += "0" * (len(secret) - len(known))
                break
        correct = sum(1 for a, b in zip(known, secret) if a == b)
        recovered_frac.append(correct / len(secret))
        full += 1 if known == secret else 0
        queries_used.append(queries)
    n = len(secrets)
    return {
        "mean_recovered_frac": round(sum(recovered_frac) / n, 4),
        "full_recovery_rate": round(full / n, 4),
        "mean_queries": round(sum(queries_used) / n, 1),
    }


def run_paired_model(seed: int = 20261218, trials: int = 2000,
                     legit_n: int = 20000, budget: int = 4000) -> dict:
    rng = random.Random(seed)
    alphabet = "0123456789abcdef"
    secrets = ["".join(rng.choice(alphabet) for _ in range(16))
               for _ in range(trials)]
    oracle = {
        arm: _oracle_arm(random.Random(seed + 1), secrets, arm, budget)
        for arm in ("legacy_shared", "pad_only", "guard")
    }
    # Legit traffic: same draws in every arm.
    # 70% public repetitive 2048 B (shared ratio 0.25)
    # 20% secret+attacker control 512 B (would-be ratio 0.60)
    # 10% secret alone 384 B (shared ratio 0.70, isolated ratio 0.75)
    draws = [rng.random() for _ in range(legit_n)]
    totals = {"legacy": 0.0, "guard": 0.0, "store_all": 0.0}
    for u in draws:
        if u < 0.70:
            totals["legacy"] += 2048 * 0.25
            totals["guard"] += 2048 * 0.25
            totals["store_all"] += 2048
        elif u < 0.90:
            totals["legacy"] += 512 * 0.60
            totals["guard"] += padded_length(512, 64)  # store + pad
            totals["store_all"] += 512
        else:
            totals["legacy"] += 384 * 0.70
            totals["guard"] += padded_length(math.ceil(384 * 0.75), 64)
            totals["store_all"] += 384
    legit = {k: round(v / legit_n, 1) for k, v in totals.items()}
    return {
        "model": "seeded paired emulation, NOT WAN, abstract length oracle",
        "seed": seed,
        "trials": trials,
        "query_budget": budget,
        "oracle": oracle,
        "legit_mean_wire_bytes_per_msg": legit,
    }


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2))
