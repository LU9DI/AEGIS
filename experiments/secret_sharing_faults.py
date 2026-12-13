"""Deterministic fault-injection harness for 2-of-2 XOR secret sharing.

Implements the testing half of roadmap item 3 in ``docs/ROADMAP.md``
("Next work, in order"):

    Test 2-of-2 shares under simulated reordered/lost/corrupted chunks
    and disjoint-path failure. Add authenticated share framing only
    after protocol review.

This is research tooling. It lives in ``experiments/`` on purpose: nothing
in the production package (``src/anonlab``) imports it, and it changes no
sharing behavior. In particular it does **not** add authenticated share
framing to ``src/`` -- the roadmap gates that on protocol review. The
index-aware receiver below exists only inside this harness to quantify
what sequence binding would buy; it is not a transport and its index
metadata is unauthenticated here.

Adversary / fault model: two disjoint paths each carry one share, chunk
by chunk. A path (or an on-path attacker) may drop, reorder, duplicate,
delay, or flip bits in chunks, and may splice in chunks from another
session. The client-local manifest (length, chunk count/size, SHA-256)
is trusted, exactly as in ``anonlab.secret_sharing``. Seeing both shares
reconstructs the payload by construction; that is out of scope here.

Pre-registered hypotheses / acceptance criteria (written before first run):

H1. Loss fails closed: any missing chunk in either share -- including
    loss of an entire path -- raises instead of returning partial or
    wrong plaintext, in 100% of trials. Availability is therefore
    all-or-nothing: with independent per-chunk loss ``p`` on each path
    and ``n`` chunks per share, completion probability is ``(1-p)**(2n)``
    (measured against that analytic value; no erasure coding exists).
H2. Corruption in the payload region is always detected: a bit flip in
    any chunk byte that maps inside ``original_length`` fails the
    manifest digest in 100% of trials, and no scenario ever returns
    silently wrong plaintext (``recovered_wrong == 0`` everywhere).
    Two bounded exceptions are measured, not hidden: a flip in the
    final chunk's padding region is undetected but harmless (padding
    is truncated before the digest), and the same bit flipped in both
    shares cancels under XOR.
H3. Reordering without sequence binding is unrecoverable but detected:
    a receiver that reassembles in arrival order cannot reconstruct
    (digest failure) when one share is permuted, and cannot distinguish
    reordering from corruption. An index-aware receiver (harness-only
    simulation of future framing metadata) recovers 100% under
    reordering and identical duplicates, and fails closed on a
    conflicting duplicate (same index, different bytes).
H4. Cross-session splicing is detected: share A from one session with
    share B from another (same shape), or a single spliced chunk, fails
    the digest in 100% of trials. Share identity is not bound, however:
    swapping the two whole shares still reconstructs (XOR commutativity),
    which future framing must address if share/path identity matters.
H5. Malformed input fails closed: truncated/extended chunks and a
    tampered manifest (length, chunk count, or digest) raise in 100%
    of trials.

Run:
    PYTHONPATH=src python experiments/secret_sharing_faults.py \
        --output experiments/secret-sharing-faults-v0.27.json

Synthetic data only, pinned seed, no network, no anonymity claim: these
numbers describe this local primitive under simulated faults, nothing
about a live multi-operator network.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
import json
from pathlib import Path
import random
import statistics
import sys
from typing import Any, Iterable, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from anonlab.cli import write_output_text  # noqa: E402
from anonlab.secret_sharing import (  # noqa: E402
    SecretShare,
    ShareManifest,
    reconstruct_payload,
    split_payload,
)

# One delivered chunk on one path: (path "a"/"b", chunk index, chunk bytes).
Event = tuple[str, int, bytes]


@dataclass(frozen=True)
class FaultConfig:
    seed: int = 20261211
    trials: int = 200
    payload_bytes: int = 4000  # 63 chunks of 64, final chunk half padding
    chunk_size: int = 64
    availability_trials: int = 1000
    availability_payload_bytes: int = 1024  # 16 chunks per share
    loss_rates: tuple[float, ...] = (0.001, 0.01, 0.05)


def assemble_indexed(events: Iterable[Event], manifest: ShareManifest) -> tuple[SecretShare, SecretShare]:
    """Harness-only index-aware receiver (simulates future framing metadata).

    Fails closed on unknown path, out-of-range index, malformed chunk,
    conflicting duplicate, or any missing chunk. Identical duplicates
    (retransmissions) are deduplicated. The index here is unauthenticated;
    this is a measurement of what sequence binding would buy, not framing.
    """
    slots: dict[str, dict[int, bytes]] = {"a": {}, "b": {}}
    for path, index, chunk in events:
        if path not in slots:
            raise ValueError(f"unknown path: {path!r}")
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < manifest.chunk_count:
            raise ValueError("chunk index out of range")
        if len(chunk) != manifest.chunk_size:
            raise ValueError("share contains a malformed chunk")
        previous = slots[path].get(index)
        if previous is not None and previous != chunk:
            raise ValueError("conflicting duplicate chunk")
        slots[path][index] = chunk
    shares = []
    for path in ("a", "b"):
        if len(slots[path]) != manifest.chunk_count:
            raise ValueError("share count does not match manifest")
        shares.append(SecretShare(tuple(slots[path][i] for i in range(manifest.chunk_count)), manifest.chunk_size))
    return shares[0], shares[1]


def assemble_naive(
    a_arrival: Sequence[bytes], b_arrival: Sequence[bytes], chunk_size: int
) -> tuple[SecretShare, SecretShare]:
    """Receiver with no sequence binding: chunks are taken in arrival order."""
    return SecretShare(tuple(a_arrival), chunk_size), SecretShare(tuple(b_arrival), chunk_size)


def _outcome(payload: bytes, share_a: SecretShare, share_b: SecretShare, manifest: ShareManifest) -> str:
    try:
        recovered = reconstruct_payload(share_a, share_b, manifest)
    except ValueError:
        return "raised"
    return "recovered_correct" if recovered == payload else "recovered_wrong"


def _outcome_events(payload: bytes, events: list[Event], manifest: ShareManifest) -> str:
    try:
        share_a, share_b = assemble_indexed(events, manifest)
    except ValueError:
        return "raised"
    return _outcome(payload, share_a, share_b, manifest)


def _flip(chunk: bytes, byte_index: int, bit: int) -> bytes:
    mutated = bytearray(chunk)
    mutated[byte_index] ^= 1 << bit
    return bytes(mutated)


def _replace_chunk(share: SecretShare, index: int, chunk: bytes) -> SecretShare:
    chunks = list(share.chunks)
    chunks[index] = chunk
    return SecretShare(tuple(chunks), share.chunk_size)


def _events(share_a: SecretShare, share_b: SecretShare) -> list[Event]:
    return [("a", i, c) for i, c in enumerate(share_a.chunks)] + [
        ("b", i, c) for i, c in enumerate(share_b.chunks)
    ]


_SCENARIOS = (
    "baseline",
    "loss_single_chunk",
    "loss_half_of_one_path",
    "loss_entire_path",
    "corruption_payload_region",
    "corruption_padding_region",
    "corruption_same_bit_both_shares",
    "reorder_one_share_naive",
    "reorder_both_shares_same_permutation_naive",
    "reorder_index_aware",
    "duplicate_identical_index_aware",
    "duplicate_identical_naive",
    "duplicate_conflicting_index_aware",
    "cross_session_whole_share",
    "cross_session_single_chunk_splice",
    "swapped_whole_shares",
    "truncated_chunk",
    "extended_chunk",
    "manifest_length_tampered",
    "manifest_count_tampered",
    "manifest_digest_tampered",
)


def _run_trial(rng: random.Random, config: FaultConfig, counts: dict[str, dict[str, int]]) -> None:
    payload = rng.randbytes(config.payload_bytes)
    # Deterministic share randomness derived from the pinned seed. This is
    # a fault harness, not a confidentiality test; production split uses
    # secrets.token_bytes by default.
    share_a, share_b, manifest = split_payload(
        payload, chunk_size=config.chunk_size, random_bytes=rng.randbytes
    )
    other_payload = rng.randbytes(config.payload_bytes)
    _, other_b, _ = split_payload(
        other_payload, chunk_size=config.chunk_size, random_bytes=rng.randbytes
    )
    n = manifest.chunk_count
    events = _events(share_a, share_b)

    def record(name: str, outcome: str) -> None:
        counts[name][outcome] += 1

    record("baseline", _outcome(payload, share_a, share_b, manifest))

    # H1: loss.
    dropped = rng.randrange(len(events))
    record("loss_single_chunk", _outcome_events(payload, events[:dropped] + events[dropped + 1 :], manifest))
    record(
        "loss_half_of_one_path",
        _outcome_events(payload, [e for e in events if not (e[0] == "b" and e[1] % 2 == 0)], manifest),
    )
    record("loss_entire_path", _outcome_events(payload, [e for e in events if e[0] == "a"], manifest))

    # H2: corruption. Payload-region byte: any chunk/offset whose global
    # offset is inside original_length.
    global_offset = rng.randrange(config.payload_bytes)
    chunk_index, byte_index = divmod(global_offset, config.chunk_size)
    bit = rng.randrange(8)
    victim = share_a if rng.random() < 0.5 else share_b
    damaged = _replace_chunk(victim, chunk_index, _flip(victim.chunks[chunk_index], byte_index, bit))
    pair = (damaged, share_b) if victim is share_a else (share_a, damaged)
    record("corruption_payload_region", _outcome(payload, pair[0], pair[1], manifest))

    padding_start = config.payload_bytes % config.chunk_size
    if padding_start:  # final chunk has padding to corrupt
        pad_byte = rng.randrange(padding_start, config.chunk_size)
        damaged_pad = _replace_chunk(
            share_b, n - 1, _flip(share_b.chunks[n - 1], pad_byte, rng.randrange(8))
        )
        record("corruption_padding_region", _outcome(payload, share_a, damaged_pad, manifest))

    both_a = _replace_chunk(share_a, chunk_index, _flip(share_a.chunks[chunk_index], byte_index, bit))
    both_b = _replace_chunk(share_b, chunk_index, _flip(share_b.chunks[chunk_index], byte_index, bit))
    record("corruption_same_bit_both_shares", _outcome(payload, both_a, both_b, manifest))

    # H3: reordering / duplicates. Rotation by one is a guaranteed
    # non-identity permutation, so detection is not left to shuffle luck.
    rotated_a = share_a.chunks[1:] + share_a.chunks[:1]
    rotated_b = share_b.chunks[1:] + share_b.chunks[:1]
    naive_a, naive_b = assemble_naive(rotated_a, share_b.chunks, config.chunk_size)
    record("reorder_one_share_naive", _outcome(payload, naive_a, naive_b, manifest))
    naive_a, naive_b = assemble_naive(rotated_a, rotated_b, config.chunk_size)
    record("reorder_both_shares_same_permutation_naive", _outcome(payload, naive_a, naive_b, manifest))

    shuffled = events[:]
    rng.shuffle(shuffled)
    record("reorder_index_aware", _outcome_events(payload, shuffled, manifest))

    duplicated = shuffled + [events[rng.randrange(len(events))] for _ in range(8)]
    rng.shuffle(duplicated)
    record("duplicate_identical_index_aware", _outcome_events(payload, duplicated, manifest))
    naive_a, naive_b = assemble_naive(
        list(share_a.chunks) + [share_a.chunks[0]], share_b.chunks, config.chunk_size
    )
    record("duplicate_identical_naive", _outcome(payload, naive_a, naive_b, manifest))

    conflict_index = rng.randrange(n)
    conflict = ("a", conflict_index, _flip(share_a.chunks[conflict_index], 0, rng.randrange(8)))
    record("duplicate_conflicting_index_aware", _outcome_events(payload, events + [conflict], manifest))

    # H4: cross-session splicing and share identity.
    record("cross_session_whole_share", _outcome(payload, share_a, other_b, manifest))
    splice_index = rng.randrange(n)
    spliced = _replace_chunk(share_b, splice_index, other_b.chunks[splice_index])
    record("cross_session_single_chunk_splice", _outcome(payload, share_a, spliced, manifest))
    record("swapped_whole_shares", _outcome(payload, share_b, share_a, manifest))

    # H5: malformed chunks and tampered manifest.
    trunc_index = rng.randrange(n)
    truncated = _replace_chunk(share_a, trunc_index, share_a.chunks[trunc_index][:-1])
    record("truncated_chunk", _outcome(payload, truncated, share_b, manifest))
    extended = _replace_chunk(share_a, trunc_index, share_a.chunks[trunc_index] + b"\x00")
    record("extended_chunk", _outcome(payload, extended, share_b, manifest))
    record(
        "manifest_length_tampered",
        _outcome(payload, share_a, share_b, replace(manifest, original_length=manifest.original_length + 1)),
    )
    record(
        "manifest_count_tampered",
        _outcome(payload, share_a, share_b, replace(manifest, chunk_count=manifest.chunk_count - 1)),
    )
    flipped_digest = ("0" if manifest.payload_sha256[0] != "0" else "1") + manifest.payload_sha256[1:]
    record(
        "manifest_digest_tampered",
        _outcome(payload, share_a, share_b, replace(manifest, payload_sha256=flipped_digest)),
    )


def _availability(rng: random.Random, config: FaultConfig) -> dict[str, Any]:
    """Measured completion under independent per-chunk loss vs (1-p)**(2n)."""
    payload = rng.randbytes(config.availability_payload_bytes)
    share_a, share_b, manifest = split_payload(
        payload, chunk_size=config.chunk_size, random_bytes=rng.randbytes
    )
    events = _events(share_a, share_b)
    n = manifest.chunk_count
    by_rate: dict[str, Any] = {}
    for rate in config.loss_rates:
        completed = 0
        wrong = 0
        for _ in range(config.availability_trials):
            delivered = [e for e in events if rng.random() >= rate]
            outcome = _outcome_events(payload, delivered, manifest)
            completed += outcome == "recovered_correct"
            wrong += outcome == "recovered_wrong"
        by_rate[str(rate)] = {
            "loss_rate_per_chunk_per_path": rate,
            "trials": config.availability_trials,
            "chunks_per_share": n,
            "completed": completed,
            "measured_completion_rate": completed / config.availability_trials,
            "analytic_completion_rate": (1 - rate) ** (2 * n),
            "recovered_wrong": wrong,
        }
    return by_rate


def _completion_time_model(rng: random.Random, config: FaultConfig) -> dict[str, Any]:
    """Descriptive model only: completion waits for the slower path.

    Path A total time is fixed at 50 ms; path B is 50 ms times a lognormal
    slowdown. This is arithmetic on assumed inputs, not a measurement of
    any network, and it excludes retransmission (which does not exist).
    """
    slowdowns = [rng.lognormvariate(0.0, 0.5) for _ in range(config.availability_trials)]
    completions = [50.0 * max(1.0, s) for s in slowdowns]
    return {
        "model": "completion_ms = max(path_a_ms=50, path_b_ms=50*lognormal(0,0.5)); no retransmission",
        "trials": config.availability_trials,
        "median_completion_ms": statistics.median(completions),
        "p95_completion_ms": sorted(completions)[int(0.95 * len(completions)) - 1],
        "share_of_trials_waiting_on_slow_path": sum(s > 1.0 for s in slowdowns) / len(slowdowns),
    }


def run_faults(config: FaultConfig = FaultConfig()) -> dict[str, Any]:
    rng = random.Random(config.seed)
    counts: dict[str, dict[str, int]] = {
        name: {"recovered_correct": 0, "recovered_wrong": 0, "raised": 0} for name in _SCENARIOS
    }
    for _ in range(config.trials):
        _run_trial(rng, config, counts)
    scenarios = {}
    for name, outcome_counts in counts.items():
        total = sum(outcome_counts.values())
        scenarios[name] = {
            **outcome_counts,
            "trials": total,
            "fail_closed_rate": outcome_counts["raised"] / total if total else None,
        }
    return {
        "harness": "experiments/secret_sharing_faults.py",
        "roadmap_item": "docs/ROADMAP.md Next work item 3 (testing half; authenticated framing still gated on protocol review)",
        "config": {
            "seed": config.seed,
            "trials": config.trials,
            "payload_bytes": config.payload_bytes,
            "chunk_size": config.chunk_size,
            "availability_trials": config.availability_trials,
            "availability_payload_bytes": config.availability_payload_bytes,
            "loss_rates": list(config.loss_rates),
        },
        "scenarios": scenarios,
        "availability_under_loss": _availability(rng, config),
        "completion_time_model": _completion_time_model(rng, config),
        "silent_wrong_plaintext_total": sum(c["recovered_wrong"] for c in counts.values()),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AEGIS 2-of-2 share fault-injection harness (research only)")
    parser.add_argument("--seed", type=int, default=FaultConfig.seed)
    parser.add_argument("--trials", type=int, default=FaultConfig.trials)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)
    result = run_faults(FaultConfig(seed=args.seed, trials=args.trials))
    text = json.dumps(result, indent=2, sort_keys=True)
    if args.output is not None:
        write_output_text(args.output, text)
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
