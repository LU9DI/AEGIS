"""Opt-in parser-differential guard for authenticated control messages.

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc, no wire format, no I/O, no cryptography, and it does not parse any
serialisation itself: the caller has already authenticated the message and
decoded it into an *ordered list of (field_name, value) pairs that preserves
duplicates* (the shape a strict decoder can hand over before collapsing to a
dict). This module only decides whether that field list has exactly one
reading under a declared schema.

Problem: authentication proves who sent the bytes, not that every reader
reads them the same way. A lenient decoder collapses duplicate fields
(first-wins in one stack, last-wins in another), silently drops unknown
fields a second reader honours, coerces type-confused values (``True`` as
``1``, ``1.0`` as ``1``, ``"1"`` as ``1``), accepts integers that overflow a
fixed-width reader, and treats case/unicode variants of a field name as the
same field in one layer and a different field in another. Any path where a
validator reads the message one way and an executor reads it another --
proxy, audit log, replica, migration shim -- is a parser differential: the
checked message is not the executed message. Neighbours bound other things:
control-frame policer (night45) bounds rate, capability audience guard
(night66) bounds token intent, timestamp freshness (night65) bounds clock
drag, compression/decompression guards (night63/64) bound size, anti-downgrade
(night61) bounds version. None bounds *ambiguity of reading*. Grep of the
night1-66 manifests for ``parser|duplicate key|duplicate field`` = 0 slices.

Decision, when enabled (fail-closed; a deny drops only that message):
- Construction requires ``authenticated_control=True``; the schema is a
  security knob, so enabling it is an authenticated control decision. Schema
  is validated strictly: non-empty, canonical field names, known kinds,
  sane bounds, enum values canonical, required fields declared.
- ``check`` requires ``authenticated_peer=True``.
- Duplicate field names are denied even when the values agree (agreement
  today is not a contract; the two readers may still pick different copies
  after any transform). Unknown fields are denied, never ignored -- an
  extension must be added to the schema by authenticated control first.
- Field names must match the schema byte-for-byte: case variants, unicode
  lookalikes, whitespace-padded and non-NFC names are denied, never
  normalised into a match.
- Values must match their declared kind exactly: ``bool`` is not ``int``
  (despite Python subclassing), ``float``/``str`` are not ``int``, ints are
  range-bounded (no overflow of a fixed-width reader), strings are length-
  bounded, control-character-free and NFC, enums match exactly, and nested
  containers are denied outright (flat control messages only -- depth is
  where decoders disagree most).
- Field count is capped and every required field must be present exactly
  once.
- Malformed types at the API boundary (pairs not a sequence of 2-tuples,
  non-string names) raise ValueError when enabled; attacker-controlled
  *content* violations return deny decisions instead of raising.

Default ``enabled=False`` is exact legacy: every message is admitted exactly
as the caller does today (lenient decode, duplicates collapsed by whatever
the local stack does), every input is ignored, and no counters are kept.
The module is stateless per peer by design.

Known costs, modelled below: legit senders with migration debt -- a benign
unknown extension field, a duplicated field with agreeing values, a float-
or string-encoded integer, an uppercase field name from an old encoder --
are denied until the sender or the schema is fixed (breakage is quantified,
not hidden); and an attacker sending a fully schema-conformant message with
malicious intent still passes -- this guard removes ambiguity of reading,
it does not judge intent. Authentication, freshness, audience/scope and
rate remain separate slices.
"""

from __future__ import annotations

import random
import re
import unicodedata
from dataclasses import dataclass, field

__all__ = ["ParserDifferentialGuard", "ParserDecision", "run_paired_model"]

_ADMIT = "admit"
_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_KINDS = ("int", "bool", "str", "enum")
_DEFAULT_SCHEMA = {
    "op": ("enum", ("refresh", "rotate", "drain", "probe")),
    "epoch": ("int", (0, 2**31 - 1)),
    "replica": ("str", 64),
    "urgent": ("bool", None),
}


@dataclass(frozen=True)
class ParserDecision:
    action: str             # admit / deny_*
    reason: str = ""


@dataclass
class ParserDifferentialGuard:
    enabled: bool = False
    authenticated_control: bool = False
    schema: dict = field(default_factory=lambda: dict(_DEFAULT_SCHEMA))
    required: tuple = ("op", "epoch")
    max_fields: int = 16

    def __post_init__(self):
        self.counters: dict = {}
        if not self.enabled:
            return  # legacy exact: config ignored, never validated
        if self.authenticated_control is not True:
            raise ValueError(
                "enabling parser-differential guard requires "
                "authenticated_control=True")
        if type(self.max_fields) is not int or not 1 <= self.max_fields <= 256:
            raise ValueError("max_fields must be an int in [1, 256]")
        if not isinstance(self.schema, dict) or not self.schema:
            raise ValueError("schema must be a non-empty dict")
        for name, spec in self.schema.items():
            if not isinstance(name, str) or not _NAME.match(name):
                raise ValueError(f"non-canonical field name in schema: {name!r}")
            if not (isinstance(spec, tuple) and len(spec) == 2
                    and spec[0] in _KINDS):
                raise ValueError(f"bad schema spec for {name!r}: {spec!r}")
            kind, arg = spec
            if kind == "int":
                if not (isinstance(arg, tuple) and len(arg) == 2
                        and all(type(x) is int for x in arg)
                        and arg[0] <= arg[1]):
                    raise ValueError(f"bad int bounds for {name!r}")
            elif kind == "str":
                if type(arg) is not int or not 1 <= arg <= 4096:
                    raise ValueError(f"bad str bound for {name!r}")
            elif kind == "enum":
                if not (isinstance(arg, tuple) and arg and all(
                        isinstance(v, str) and _NAME.match(v) for v in arg)):
                    raise ValueError(f"bad enum values for {name!r}")
                if len(set(arg)) != len(arg):
                    raise ValueError(f"duplicate enum values for {name!r}")
            elif arg is not None:
                raise ValueError(f"bool field {name!r} takes no argument")
        if not isinstance(self.required, tuple) or not self.required:
            raise ValueError("required must be a non-empty tuple")
        if len(set(self.required)) != len(self.required):
            raise ValueError("duplicate required fields")
        for name in self.required:
            if name not in self.schema:
                raise ValueError(f"required field not in schema: {name!r}")

    def _deny(self, action, reason):
        self.counters[action] = self.counters.get(action, 0) + 1
        return ParserDecision(action, reason)

    def check(self, pairs, authenticated_peer=False):
        if not self.enabled:
            return ParserDecision(_ADMIT, "legacy: guard off")
        if authenticated_peer is not True:
            return self._deny("deny_unauthenticated_peer",
                              "authenticated feedback required")
        if isinstance(pairs, (str, bytes)) or not hasattr(pairs, "__iter__"):
            raise ValueError("pairs must be a sequence of (name, value)")
        pairs = list(pairs)
        for item in pairs:
            if not (isinstance(item, tuple) and len(item) == 2):
                raise ValueError("each field must be a (name, value) tuple")
            if not isinstance(item[0], str):
                raise ValueError("field names must be strings")
        if len(pairs) > self.max_fields:
            return self._deny("deny_too_many_fields",
                              f"{len(pairs)} > {self.max_fields}")
        seen = {}
        for name, value in pairs:
            if name in seen:
                return self._deny("deny_duplicate_field", name)
            seen[name] = value
            if name not in self.schema:
                # Distinguish a variant of a known field (the differential
                # an attacker actually aims at) from a plain unknown field.
                folded = unicodedata.normalize("NFC", name).strip().casefold()
                if folded in self.schema or any(
                        unicodedata.normalize("NFC", name) == known
                        for known in self.schema):
                    return self._deny("deny_name_variant", name)
                return self._deny("deny_unknown_field", name)
        for name in self.required:
            if name not in seen:
                return self._deny("deny_missing_required", name)
        for name, value in pairs:
            kind, arg = self.schema[name]
            bad = self._check_value(kind, arg, value)
            if bad:
                return self._deny(bad, name)
        self.counters[_ADMIT] = self.counters.get(_ADMIT, 0) + 1
        return ParserDecision(_ADMIT, "single reading under schema")

    @staticmethod
    def _check_value(kind, arg, value):
        if isinstance(value, (list, tuple, dict, set)):
            return "deny_nested_value"
        if kind == "bool":
            return None if type(value) is bool else "deny_type_confusion"
        if kind == "int":
            if type(value) is not int:  # bool/float/str are not int here
                return "deny_type_confusion"
            lo, hi = arg
            return None if lo <= value <= hi else "deny_int_out_of_range"
        if kind == "str":
            if type(value) is not str:
                return "deny_type_confusion"
            if len(value) > arg:
                return "deny_string_too_long"
            if unicodedata.normalize("NFC", value) != value:
                return "deny_noncanonical_string"
            if any(unicodedata.category(ch) == "Cc" for ch in value):
                return "deny_noncanonical_string"
            return None
        # enum
        if type(value) is not str:
            return "deny_type_confusion"
        return None if value in arg else "deny_enum_value"


def _legit_message(rng):
    pairs = [("op", rng.choice(("refresh", "rotate", "drain", "probe"))),
             ("epoch", rng.randrange(0, 100000))]
    if rng.random() < 0.7:
        pairs.append(("replica", f"replica-{rng.randrange(8)}"))
    if rng.random() < 0.4:
        pairs.append(("urgent", rng.random() < 0.5))
    rng.shuffle(pairs)
    return pairs


def run_paired_model(seed=20261218, messages=20000):
    """Seeded paired policy emulation. NOT WAN, NOT a measurement.

    Same message stream through both arms. Legacy = lenient decode
    (duplicates collapsed by the local stack, unknown fields dropped,
    coercions applied): admits everything. Guard = this module enabled.
    Mix (invented, declared): 80% legit, of which 12% carry migration debt
    (benign unknown extension 4%, agreeing duplicate 3%, float/string-encoded
    int 3%, uppercase field name 2%); 20% attacker parser-differential
    attempts (conflicting duplicate 30%, unknown privileged field 20%,
    type confusion 15%, int overflow 10%, name variant 10%, nested value 5%,
    fully schema-conformant malicious intent 10% -- the residual).
    """
    rng = random.Random(seed)
    guard = ParserDifferentialGuard(enabled=True, authenticated_control=True)
    counts = {"legit_total": 0, "legit_guard_admit": 0,
              "attacker_total": 0, "attacker_guard_admit": 0}
    denies: dict = {}
    for _ in range(messages):
        attacker = rng.random() < 0.20
        pairs = _legit_message(rng)
        roll = rng.random()
        if attacker:
            counts["attacker_total"] += 1
            if roll < 0.30:      # conflicting duplicate: validator/executor split
                pairs.append(("epoch", rng.randrange(100000, 200000)))
            elif roll < 0.50:    # unknown privileged field a 2nd reader honours
                pairs.append(("admin_override", True))
            elif roll < 0.65:    # type confusion
                pairs = [(n, True if n == "epoch" else v) for n, v in pairs]
            elif roll < 0.75:    # int overflow of a fixed-width reader
                pairs = [(n, 2**63 + 7 if n == "epoch" else v)
                         for n, v in pairs]
            elif roll < 0.85:    # name variant
                pairs.append(("EPOCH", 0))
            elif roll < 0.90:    # nested value
                pairs.append(("replica", ["replica-1", "replica-2"]))
            # else: schema-conformant malicious intent -> residual
        else:
            counts["legit_total"] += 1
            if roll < 0.04:
                pairs.append(("trace_id", "abc123"))       # extension debt
            elif roll < 0.07:
                pairs.append(("epoch", dict(pairs)["epoch"]))  # agreeing dup
            elif roll < 0.10:
                pairs = [(n, float(v) if n == "epoch" else v)
                         for n, v in pairs]                # encoded int
            elif roll < 0.12:
                pairs = [(n.upper() if n == "op" else n, v)
                         for n, v in pairs]                # old encoder
        decision = guard.check(pairs, authenticated_peer=True)
        if decision.action == _ADMIT:
            counts["attacker_guard_admit" if attacker
                   else "legit_guard_admit"] += 1
        else:
            denies[decision.action] = denies.get(decision.action, 0) + 1
    return {
        "label": "seeded policy emulation, not WAN, not a measurement",
        "seed": seed,
        "messages": messages,
        **counts,
        "legit_legacy_admit": counts["legit_total"],
        "attacker_legacy_admit": counts["attacker_total"],
        "deny_breakdown": dict(sorted(denies.items())),
    }


if __name__ == "__main__":
    import json
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
