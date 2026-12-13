"""Answer-integrity probe on the real two-server PIR RPC path, n=8.

Bottleneck after uniform-mask + abort probes: transport authentication
(HMAC/TLS) and a pinned snapshot fingerprint authenticate *who* answered
and *which snapshot is claimed*, not that the PIR answer was computed
correctly. A malicious replica holding its valid HMAC key can flip answer
bits and the client silently accepts a corrupted record.

Candidate mechanism tested end to end (experiment only, not wired into
production): each stored record is augmented as data || tag, where
tag = HMAC-SHA256(authority_key, domain || epoch || index || data)[:16].
The authority key never reaches the replicas (they store only augmented
records); the client verifies the tag for the epoch/index it requested.
XOR reconstruction yields exactly the target augmented record, so any
answer delta from a replica shows up in the recovered record. Binding the
tag to epoch+index defeats guess-and-transform (swap in another index's
valid augmented record) and stale-snapshot transforms; forging a tag for
altered data at the same index needs the key. A public-key signature over
the same payload would avoid a client-held secret; not tested here.

Thresholds fixed BEFORE running: PASSOU iff positive control (endpoint
with wrong HMAC key) rejected 8/8, honest augmented retrieval has 0/8
false rejections, and augmented client verification detects 160/160
single-bit answer flips (every bit of the 20-byte answer), 64/64
guess-transforms (all target/guess pairs) and 64/64 stale-transforms.
Baseline (current unaugmented path, pinned snapshot, valid MAC, 1-bit
flip) is measured to confirm the bottleneck, not part of the verdict.
Probe INVALID if the positive control is not detected. No privacy/ZK
claim; abort-observability of rejections is out of scope here.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from anonlab.pir_rpc import (  # noqa: E402
    AuthenticatedPirRpcServer,
    PirRpcEndpoint,
    PirRpcError,
    retrieve_two_server_pir_rpc,
)

N = 8
DATA = tuple(bytes([i + 1, i ^ 0xA5, 255 - i, i ^ 0x3C]) for i in range(N))
OLD_DATA = tuple(bytes([200 - i, i ^ 0x5A, i, 0xF0 ^ i]) for i in range(N))
EPOCH, OLD_EPOCH, TAG_BYTES = 7, 6, 16
_AUTHORITY_KEY = b"probe-authority-key-not-on-replicas!!"[:32]
_DOMAIN = b"AEGIS-PIR-ANSWER-TAG-v1\x00"


def _tag(epoch: int, index: int, data: bytes) -> bytes:
    msg = _DOMAIN + epoch.to_bytes(8, "big") + index.to_bytes(8, "big") \
        + len(data).to_bytes(8, "big") + data
    return hmac.new(_AUTHORITY_KEY, msg, hashlib.sha256).digest()[:TAG_BYTES]


def _augmented(epoch: int, dataset: tuple[bytes, ...]) -> tuple[bytes, ...]:
    return tuple(d + _tag(epoch, i, d) for i, d in enumerate(dataset))


AUG = _augmented(EPOCH, DATA)
AUG_OLD = _augmented(OLD_EPOCH, OLD_DATA)
RECORD_BYTES = len(AUG[0])


def _verify(recovered: bytes, target: int) -> bool:
    if len(recovered) != RECORD_BYTES:
        return False
    data, tag = recovered[:-TAG_BYTES], recovered[-TAG_BYTES:]
    return hmac.compare_digest(tag, _tag(EPOCH, target, data))


async def _pair(records):
    key_a, key_b = secrets.token_bytes(32), secrets.token_bytes(32)
    # Burst covers all probe retrievals; replay capacity bound is
    # burst + rate * 120s + 1 = 60501 <= default 65536.
    kw = dict(max_requests_per_second=500.0, request_burst=500)
    a = await AuthenticatedPirRpcServer(
        records, server_id="replica-a", shared_key=key_a, **kw).start()
    b = await AuthenticatedPirRpcServer(
        records, server_id="replica-b", shared_key=key_b, **kw).start()
    endpoints = (
        PirRpcEndpoint("replica-a", "127.0.0.1", a.port, key_a),
        PirRpcEndpoint("replica-b", "127.0.0.1", b.port, key_b),
    )
    return a, b, endpoints


async def _retrieve(endpoints, target, record_bytes, pinned):
    return await retrieve_two_server_pir_rpc(
        endpoints, N, target, record_bytes=record_bytes,
        timeout_seconds=2, expected_snapshot_sha256=pinned)


async def _probe_async() -> dict:
    out: dict = {}
    # Baseline: current unaugmented path, malicious B flips 1 bit, valid
    # MAC, caller-pinned snapshot fingerprint.
    a, b, ep = await _pair(DATA)
    try:
        orig = b._reference.answer
        b._reference.answer = lambda q: bytes(
            [orig(q)[0] ^ 1]) + orig(q)[1:]
        accepted_corrupt = 0
        for t in range(N):
            r = await _retrieve(ep, t, len(DATA[0]), a.snapshot_sha256)
            accepted_corrupt += r.record != DATA[t]
        out["baseline_accepted_corrupt"] = f"{accepted_corrupt}/{N}"
    finally:
        await asyncio.gather(a.close(), b.close())

    a, b, ep = await _pair(AUG)
    try:
        pinned = a.snapshot_sha256
        orig = b._reference.answer

        def set_delta(delta: bytes | None) -> None:
            if delta is None:
                b._reference.answer = orig
            else:
                b._reference.answer = lambda q, d=delta: bytes(
                    x ^ y for x, y in zip(orig(q), d, strict=True))

        # Positive control: wrong HMAC key for B must be rejected.
        bad_ep = (ep[0], PirRpcEndpoint(
            "replica-b", "127.0.0.1", b.port, secrets.token_bytes(32)))
        rejected = 0
        for t in range(N):
            try:
                await _retrieve(bad_ep, t, RECORD_BYTES, pinned)
            except PirRpcError:
                rejected += 1
        out["positive_control_rejected"] = f"{rejected}/{N}"

        # Honest augmented retrieval: false rejections + correctness.
        set_delta(None)
        false_rej = wrong = 0
        for t in range(N):
            r = await _retrieve(ep, t, RECORD_BYTES, pinned)
            false_rej += not _verify(r.record, t)
            wrong += r.record[:-TAG_BYTES] != DATA[t]
        out["honest_false_rejections"] = f"{false_rej}/{N}"
        out["honest_wrong_data"] = f"{wrong}/{N}"

        async def detected(delta: bytes, target: int) -> bool:
            set_delta(delta)
            try:
                r = await _retrieve(ep, target, RECORD_BYTES, pinned)
            except PirRpcError:
                return True
            return not _verify(r.record, target)

        flips = sum([await detected(
            (1 << p).to_bytes(RECORD_BYTES, "little"), 3)
            for p in range(RECORD_BYTES * 8)])
        out["bit_flips_detected"] = f"{flips}/{RECORD_BYTES * 8}"

        guess = stale = 0
        for t in range(N):
            for g in range(N):
                guess += await detected(bytes(
                    x ^ y for x, y in zip(AUG[g], AUG[(g + 1) % N])), t)
                stale += await detected(bytes(
                    x ^ y for x, y in zip(AUG[g], AUG_OLD[g])), t)
        out["guess_transform_detected"] = f"{guess}/{N * N}"
        out["stale_transform_detected"] = f"{stale}/{N * N}"
    finally:
        await asyncio.gather(a.close(), b.close())

    out["response_bytes"] = f"{len(DATA[0])}->{RECORD_BYTES}"
    ok = (
        out["honest_false_rejections"] == f"0/{N}"
        and out["honest_wrong_data"] == f"0/{N}"
        and out["bit_flips_detected"] == f"{RECORD_BYTES * 8}/{RECORD_BYTES * 8}"
        and out["guess_transform_detected"] == f"{N * N}/{N * N}"
        and out["stale_transform_detected"] == f"{N * N}/{N * N}"
    )
    out["control_detected"] = out["positive_control_rejected"] == f"{N}/{N}"
    out["verdict"] = ("INVALID" if not out["control_detected"]
                      else "PASSOU" if ok else "FALHOU")
    return out


def probe() -> dict:
    return asyncio.run(_probe_async())


if __name__ == "__main__":
    import json
    print(json.dumps(probe(), indent=2))
