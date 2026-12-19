"""Test-speed funnel protocol (stdlib only, synthetic/local).

Principles encoded:
- Triage NEVER approves a gate; it only rejects or promotes.
- Triage seeds and gate seeds are disjoint, pre-registered partitions.
  Any overlap, duplicate, empty set, or non-integer seed is rejected
  fail-closed (explicit ``ValueError``, never ``assert`` -- asserts vanish
  under ``python -O``). A seed used to iterate/triage a candidate must
  never reappear in the final gate: that reuse is selection bias
  (winner's curse) and would make the gate optimistic.
- Early stop for FUTILITY (deterministic impossibility) is free.
  Early stop for SUCCESS is forbidden here: pass requires the full gate,
  so peeking cannot inflate false positives.
- Deterministic simulation artifacts are content-addressed cacheable;
  latency/netem/WAN measurements are NOT cacheable as evidence.
- Parallelism is allowed only for deterministic CPU work, never for
  latency measurement on a shared host (contention inflates the tail,
  which is exactly the gated metric).

This module makes no WAN, speed-ratio, privacy, or ZK claim. It is test
infrastructure only, kept under ``experiments/test-speed/`` until it is
wired into the gate runners; see ``docs/TEST-SPEED-FUNNEL.md``.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

__all__ = [
    "ArtifactCache",
    "BernoulliEValue",
    "CACHEABLE",
    "GateSpec",
    "NOT_CACHEABLE",
    "SeedPartition",
    "SeedPartitionError",
    "Stage",
    "cache_key",
    "default_plan",
    "evaluate_fail_fast",
    "expected_cost",
    "seed_bank",
    "validate_preregistered_manifest",
    "validate_seed_partition",
]


# ---------- seed partition (fail-closed) ----------
class SeedPartitionError(ValueError):
    """Raised when a triage/gate seed partition is not provably disjoint."""


def _validate_seed_set(name: str, seeds: object) -> tuple[int, ...]:
    # Fail closed on every ambiguous input: strings/bytes are iterable
    # traps, bool is an int subclass, and an empty set proves nothing.
    if seeds is None or isinstance(seeds, (str, bytes, Mapping)):
        raise SeedPartitionError(f"{name} seeds must be an iterable of ints, got {type(seeds).__name__}")
    if not isinstance(seeds, Iterable):
        raise SeedPartitionError(f"{name} seeds must be an iterable of ints, got {type(seeds).__name__}")
    values = tuple(seeds)
    if not values:
        raise SeedPartitionError(f"{name} seed set is empty; pre-register at least one seed")
    for seed in values:
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise SeedPartitionError(f"{name} seed {seed!r} is not an int")
        if seed < 0:
            raise SeedPartitionError(f"{name} seed {seed!r} is negative")
    duplicates = sorted({seed for seed in values if values.count(seed) > 1})
    if duplicates:
        raise SeedPartitionError(f"{name} seed set has duplicates: {duplicates}")
    return values


def validate_seed_partition(triage_seeds: object, gate_seeds: object) -> "SeedPartition":
    """Reject any triage/gate partition that is not provably disjoint.

    Rejects (fail-closed): overlap between triage and gate, duplicates
    within either set, empty sets, and non-integer/bool/negative seeds.
    Call this before running any stage; never repair a bad partition by
    silently dropping seeds, which would hide the reuse.
    """
    triage = _validate_seed_set("triage", triage_seeds)
    gate = _validate_seed_set("gate", gate_seeds)
    overlap = sorted(set(triage) & set(gate))
    if overlap:
        raise SeedPartitionError(
            f"triage and gate seeds overlap: {overlap}; a triage seed must "
            "never be reused in the final gate (selection bias)"
        )
    return SeedPartition(triage=triage, gate=gate)


@dataclass(frozen=True)
class SeedPartition:
    """Pre-registered disjoint triage/gate seeds. Construction validates."""

    triage: tuple[int, ...]
    gate: tuple[int, ...]

    def __post_init__(self) -> None:
        triage = _validate_seed_set("triage", self.triage)
        gate = _validate_seed_set("gate", self.gate)
        overlap = sorted(set(triage) & set(gate))
        if overlap:
            raise SeedPartitionError(
                f"triage and gate seeds overlap: {overlap}; a triage seed must "
                "never be reused in the final gate (selection bias)"
            )
        object.__setattr__(self, "triage", triage)
        object.__setattr__(self, "gate", gate)

    def __getitem__(self, stage: str) -> tuple[int, ...]:
        if stage == "triage":
            return self.triage
        if stage == "gate":
            return self.gate
        raise KeyError(stage)


def _validate_count(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise SeedPartitionError(f"{name} must be a positive int, got {value!r}")
    return value


def seed_bank(manifest_id: str, n_triage: int, n_gate: int) -> SeedPartition:
    """Deterministic disjoint partitions from a pre-registered manifest id.

    The manifest (with these seeds) must be committed BEFORE running.
    Iterating a config against triage seeds then reusing them in the gate
    would bias the gate (winner's curse); gate seeds are a fresh holdout.
    After a gate attempt is consumed for a decision, rotate manifest_id
    for the next candidate family instead of re-peeking the same holdout.
    """
    if not isinstance(manifest_id, str) or not manifest_id.strip():
        raise SeedPartitionError("manifest_id must be a non-empty string")
    n_triage = _validate_count("n_triage", n_triage)
    n_gate = _validate_count("n_gate", n_gate)

    def derive(stage: str, i: int) -> int:
        digest = hashlib.sha256(f"{manifest_id}|{stage}|{i}".encode()).digest()
        return int.from_bytes(digest[:8], "big")

    # SeedPartition construction re-validates disjointness fail-closed, so
    # even a derivation collision would raise instead of passing silently.
    return SeedPartition(
        triage=tuple(derive("triage", i) for i in range(n_triage)),
        gate=tuple(derive("gate", i) for i in range(n_gate)),
    )


def validate_preregistered_manifest(manifest: Mapping) -> SeedPartition:
    """Validate a pre-registered seed manifest, fail-closed.

    Expected keys: ``manifest_id`` (non-empty str), ``triage_seeds`` and
    ``gate_seeds`` (iterables of ints). The listed seeds must be disjoint
    (see :func:`validate_seed_partition`) AND exactly the seeds derived
    from ``manifest_id`` by :func:`seed_bank`, so gate seeds cannot be
    swapped after triage results are seen without changing the manifest
    id -- which is itself part of the pre-registration.
    """
    if not isinstance(manifest, Mapping):
        raise SeedPartitionError(f"manifest must be a mapping, got {type(manifest).__name__}")
    missing = [key for key in ("manifest_id", "triage_seeds", "gate_seeds") if key not in manifest]
    if missing:
        raise SeedPartitionError(f"manifest is missing pre-registered keys: {missing}")
    partition = validate_seed_partition(manifest["triage_seeds"], manifest["gate_seeds"])
    derived = seed_bank(manifest["manifest_id"], len(partition.triage), len(partition.gate))
    if partition != derived:
        raise SeedPartitionError(
            "manifest seeds do not match the seeds derived from manifest_id; "
            "seeds must be pre-registered, not chosen after seeing results"
        )
    return partition


# ---------- deterministic fail-fast gate ----------
@dataclass(frozen=True)
class GateSpec:
    n_seeds: int  # total independent gate seeds required
    max_failures: int  # allowed tail-failures among them (0 = all pass)
    # e.g. jit64 history: median passes, tail fails, 0/8 multi-seed.
    # With max_failures=0, first tail failure makes pass impossible.

    def __post_init__(self) -> None:
        if isinstance(self.n_seeds, bool) or not isinstance(self.n_seeds, int) or self.n_seeds <= 0:
            raise ValueError(f"n_seeds must be a positive int, got {self.n_seeds!r}")
        if (
            isinstance(self.max_failures, bool)
            or not isinstance(self.max_failures, int)
            or not 0 <= self.max_failures < self.n_seeds
        ):
            raise ValueError(
                f"max_failures must satisfy 0 <= max_failures < n_seeds, got {self.max_failures!r}"
            )


def evaluate_fail_fast(results_in_order, spec: GateSpec) -> dict:
    """Consume per-seed tail pass/fail lazily; abort when pass is impossible.

    Returns verdict identical to full evaluation, but may stop early.
    'pass' is only returned after ALL n_seeds consumed (no early success).
    """
    if not isinstance(spec, GateSpec):
        raise ValueError(f"spec must be a GateSpec, got {type(spec).__name__}")
    failures = seen = 0
    for ok in results_in_order:
        if not isinstance(ok, bool):
            raise ValueError(f"per-seed result must be bool, got {ok!r}")
        seen += 1
        failures += 0 if ok else 1
        if failures > spec.max_failures:
            return {
                "verdict": "fail",
                "seeds_run": seen,
                "seeds_saved": spec.n_seeds - seen,
                "early": seen < spec.n_seeds,
            }
        if seen == spec.n_seeds:
            break
    if seen < spec.n_seeds:
        return {"verdict": "incomplete", "seeds_run": seen, "seeds_saved": 0, "early": False}
    return {
        "verdict": "pass" if failures <= spec.max_failures else "fail",
        "seeds_run": seen,
        "seeds_saved": 0,
        "early": False,
    }


# ---------- optional always-valid e-value (only if early PASS ever wanted) ----------
class BernoulliEValue:
    """Test H0: p_pass <= p0 vs p1>p0 with an e-value (Ville: P(sup E>=1/a)<=a).

    Unlike repeated p<0.05 peeking, crossing 1/alpha at ANY look keeps
    type-I <= alpha. Still: prefer futility-only stopping + full gate;
    use this only if early-pass savings ever justify the complexity,
    with p0/p1/alpha pre-registered.
    """

    def __init__(self, p0: float, p1: float, alpha: float = 0.05):
        if not (0 < p0 < p1 < 1):
            raise ValueError(f"require 0 < p0 < p1 < 1, got p0={p0!r} p1={p1!r}")
        if not (0 < alpha < 1):
            raise ValueError(f"require 0 < alpha < 1, got alpha={alpha!r}")
        self.p0, self.p1, self.alpha, self.log_e, self.n = p0, p1, alpha, 0.0, 0

    def update(self, ok: bool) -> bool:
        if not isinstance(ok, bool):
            raise ValueError(f"result must be bool, got {ok!r}")
        self.n += 1
        self.log_e += math.log(self.p1 / self.p0) if ok else math.log((1 - self.p1) / (1 - self.p0))
        return self.log_e >= math.log(1 / self.alpha)


# ---------- content-addressed cache (deterministic artifacts only) ----------
CACHEABLE = {"simulation", "manifest", "topology", "profile_generation"}
NOT_CACHEABLE = {"latency", "loopback_overhead", "netem_measurement", "wan_measurement"}


def cache_key(
    kind: str,
    config: dict,
    code_commit: str,
    sim_version: str,
    manifest_hash: str,
    seed: int,
    deps_lock_hash: str = "",
) -> str:
    if kind in NOT_CACHEABLE:
        raise ValueError(
            f"{kind}: measurement is evidence, never cache-reuse it; "
            "cache only its setup/manifest generation"
        )
    if kind not in CACHEABLE:
        raise ValueError(f"unknown kind {kind!r}: classify before caching")
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise ValueError(f"seed must be a non-negative int, got {seed!r}")
    payload = {
        "kind": kind,
        "config": config,
        "code_commit": code_commit,
        "sim_version": sim_version,
        "manifest_hash": manifest_hash,
        "seed": seed,
        "deps_lock_hash": deps_lock_hash,
    }
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()


_KEY_RE = re.compile(r"^[0-9a-f]{64}$")


class ArtifactCache:
    """Any input change -> different key -> miss. No TTL reuse for gates.
    A hit is the SAME run replayed, never an independent replication:
    it must not increment seed counts."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.hits = self.misses = 0

    def get_or_compute(self, key: str, compute):
        if not isinstance(key, str) or not _KEY_RE.match(key):
            raise ValueError("cache key must be a SHA-256 hex digest (see cache_key)")
        path = self.root / f"{key}.json"
        if path.exists():
            try:
                blob = json.loads(path.read_text())
                artifact = blob["artifact"]
                digest = hashlib.sha256(
                    json.dumps(artifact, sort_keys=True).encode()
                ).hexdigest()
                if digest == blob["artifact_sha256"]:
                    self.hits += 1
                    return artifact, True
            except (ValueError, KeyError, TypeError, OSError):
                pass  # corrupted/mismatched entry is a miss, never evidence
        artifact = compute()
        self.misses += 1
        digest = hashlib.sha256(json.dumps(artifact, sort_keys=True).encode()).hexdigest()
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"artifact": artifact, "artifact_sha256": digest}))
        os.replace(tmp, path)  # atomic publish
        return artifact, False


# ---------- staged funnel plan ----------
@dataclass(frozen=True)
class Stage:
    name: str
    unit_cost: float
    units: int
    parallel_safe: bool
    can_approve_gate: bool
    note: str = field(default="")


def default_plan() -> list[Stage]:
    # unit_cost = relative units (model, not measured); calibrate locally.
    return [
        Stage("S0 smoke/unit/static", 0.02, 1, True, False, "seconds; kills broken configs"),
        Stage(
            "S1 triage sim (2 seeds x tail-sensitive profiles incl. 256KiB/jitter)",
            1.0,
            2,
            True,
            False,
            "tail metric mandatory (median-only triage would pass jit64-like "
            "configs); reject/promote only, triage seeds never enter the gate",
        ),
        Stage(
            "S2 multi-seed sim gate (fresh holdout seeds, fail-fast futility)",
            1.0,
            8,
            True,
            True,
            "deterministic sim seeds parallel; pass needs all seeds; gate "
            "seeds disjoint from triage, validated fail-closed",
        ),
        Stage("S3 netem 5 profiles", 4.0, 5, False, True, "serial on shared host; survivors only"),
        Stage(
            "S4 WAN >=10 ASNs",
            40.0,
            10,
            False,
            True,
            "final candidate only; no WAN/speed claim below this stage",
        ),
    ]


def expected_cost(plan: list[Stage], survival: list[float]) -> float:
    """survival[i] = P(reach stage i+1 | reached stage i). Model estimate."""
    if len(survival) > len(plan):
        raise ValueError("survival must not be longer than plan")
    for value in survival:
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0.0 <= value <= 1.0:
            raise ValueError(f"survival values must be in [0, 1], got {value!r}")
    cost, reach = 0.0, 1.0
    for stage, survives in zip(plan, survival + [0.0]):
        cost += reach * stage.unit_cost * stage.units
        reach *= survives
    return cost
