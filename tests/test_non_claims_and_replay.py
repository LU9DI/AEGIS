"""Pin docs/NON-CLAIMS.md and anti-replay scope outside telescoping.

Relay/telescoping link replay is covered by tests/test_telescoping.py and
is intentionally not duplicated here. These tests pin (a) the non-claims
so they cannot drift away silently and (b) the exact scope of the onion
and ntor replay guards: same-process rejection, no eviction, malformed
claims consuming no slot, and the documented restart reset (NC-4).
"""
from __future__ import annotations

from pathlib import Path

import pytest

from anonlab.ntor_experiment import NtorReplayGuard
from anonlab.onion_protocol import CircuitReplayGuard

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_non_claims_spec_states_what_is_not_claimed() -> None:
    doc = _read("docs/NON-CLAIMS.md")
    for phrase in (
        "95% target was **not met (reprovada)**",
        "Joint privacy is not proven",
        "no implemented zero-knowledge proof, STARK or otherwise",
        "process-local and reset on restart",
        "Not production-ready",
        "random-guessing baseline of 1/N",
        "## Claims ledger",
        "| NC-3 | real ZK/STARK | not implemented |",
        "a claim absent from the ledger is not made",
    ):
        assert phrase in doc, phrase


def test_code_still_disclaims_zk() -> None:
    # Anti-drift: flipping any of these requires lifting NC-3 with evidence.
    assert '"uses_zero_knowledge_proofs": False' in _read("src/anonlab/pir.py")
    assert '"uses_zero_knowledge_proofs": False' in _read("src/anonlab/route_selection.py")
    assert "NOT a zero-knowledge proof, STARK or otherwise" in _read(
        "src/anonlab/pir_commitment.py"
    )
    assert "not yet production-ready or independently audited" in _read("README.md")


def test_onion_guard_never_evicts_and_malformed_claims_take_no_slot() -> None:
    guard = CircuitReplayGuard(max_circuits=2)
    for bad in (bytearray(16), "a" * 16, b"short", None):
        with pytest.raises(ValueError):
            guard.claim(bad)  # type: ignore[arg-type]
    assert guard.count == 0
    guard.claim(b"a" * 16)
    guard.claim(b"b" * 16)
    with pytest.raises(ValueError, match="fail closed"):
        guard.claim(b"c" * 16)
    # Full-guard rejection must not evict: the original is still replayed.
    with pytest.raises(ValueError, match="replayed"):
        guard.claim(b"a" * 16)
    assert guard.count == 2


def test_guards_reset_on_restart_is_the_documented_non_claim() -> None:
    # NC-4 characterization: a fresh process (fresh guard) accepts the same
    # identifier. This pins the limitation so nobody claims durability.
    circuit_id = b"d" * 16
    CircuitReplayGuard().claim(circuit_id)
    CircuitReplayGuard().claim(circuit_id)  # restart: no memory of it

    identity, ephemeral = b"i" * 20, bytes(32)
    NtorReplayGuard().claim(identity, ephemeral)
    NtorReplayGuard().claim(identity, ephemeral)


def test_ntor_guard_scope_is_identity_plus_ephemeral_without_eviction() -> None:
    guard = NtorReplayGuard(max_handshakes=2)
    ephemeral = bytes(32)
    guard.claim(b"i" * 20, ephemeral)
    with pytest.raises(ValueError, match="replayed"):
        guard.claim(b"i" * 20, ephemeral)
    # Same ephemeral under a different relay identity is a distinct claim.
    guard.claim(b"j" * 20, ephemeral)
    with pytest.raises(ValueError, match="fail closed"):
        guard.claim(b"k" * 20, ephemeral)
    with pytest.raises(ValueError, match="replayed"):
        guard.claim(b"i" * 20, ephemeral)
    # Malformed claims raise before consuming a slot.
    fresh = NtorReplayGuard(max_handshakes=1)
    with pytest.raises(ValueError):
        fresh.claim(bytearray(20), ephemeral)  # type: ignore[arg-type]
    assert fresh.count == 0
