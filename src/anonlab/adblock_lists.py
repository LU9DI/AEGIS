"""LEGACY/RESEARCH (ADR-0001): PIR list distribution is NOT the v0.1
path (public lists download whole over HTTPS). Signed-list checks may
be reused; do not build production distribution on this module.

Signed filter-list format + PIR distribution interface (local only).

Format (UTF-8 text): header comment lines, then rule lines verbatim.

    ! aegis-list v1 name=<name> version=<int> expires=<unix>
    ! sha256=<hex of canonical body>
    ! sig=<scheme>:<hex>
    <rule lines...>

Canonical body = rule lines joined with "\\n" + trailing "\\n".
Verification is FAIL-CLOSED: bad/missing signature, hash mismatch,
expired list, or version rollback (<= last accepted) rejects the
whole list; the client keeps the last good one. Signature scheme is
pluggable via a verifier callable ``(scheme, canonical_bytes, sig_hex)
-> bool``; the reference HMAC-SHA256 signer/verifier here is for local
tests only -- production must use an asymmetric (hybrid post-quantum)
signature so clients hold only a public key, never a shared secret.

PIR distribution: the list is split into fixed-size padded blocks.
The client requests ALL blocks of a list version in one padded batch
(wait-all), so the server does not learn which list/version/blocks a
client actually wanted among the batch. This module defines the
transport interface and a local in-memory fake for tests; it does NOT
claim a live PIR network -- wiring to the AEGIS PIR surface is the
integration step after the engine works in the browser.
"""
from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass
from typing import Callable, Protocol

Verifier = Callable[[str, bytes, str], bool]


class ListRejected(ValueError):
    pass


@dataclass(frozen=True)
class SignedList:
    name: str
    version: int
    expires: int
    rules: tuple[str, ...]


def _canonical(rules) -> bytes:
    return ("\n".join(rules) + "\n").encode()


def hmac_signer(key: bytes):
    def sign(canonical: bytes) -> tuple[str, str]:
        return "hmac-sha256", hmac.new(
            key, canonical, hashlib.sha256).hexdigest()
    return sign


def hmac_verifier(key: bytes) -> Verifier:
    def verify(scheme: str, canonical: bytes, sig_hex: str) -> bool:
        if scheme != "hmac-sha256":
            return False
        expect = hmac.new(key, canonical, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expect, sig_hex)
    return verify


def sign_list(name: str, version: int, expires: int, rules, signer) -> str:
    rules = [r.rstrip("\n") for r in rules]
    canonical = _canonical(rules)
    scheme, sig = signer(canonical)
    header = (f"! aegis-list v1 name={name} version={version} "
              f"expires={expires}\n"
              f"! sha256={hashlib.sha256(canonical).hexdigest()}\n"
              f"! sig={scheme}:{sig}\n")
    return header + canonical.decode()


def verify_list(text: str, verifier: Verifier, *,
                now: int | None = None,
                min_version: int = 0) -> SignedList:
    lines = text.splitlines()
    if len(lines) < 3 or not lines[0].startswith("! aegis-list v1 "):
        raise ListRejected("missing aegis-list header")
    meta = dict(kv.split("=", 1) for kv in lines[0].split()[3:]
                if "=" in kv)
    try:
        name, version, expires = (meta["name"], int(meta["version"]),
                                  int(meta["expires"]))
    except (KeyError, ValueError) as exc:
        raise ListRejected(f"bad header: {exc}") from exc
    if not lines[1].startswith("! sha256=") or \
            not lines[2].startswith("! sig="):
        raise ListRejected("missing hash/signature lines")
    rules = tuple(lines[3:])
    canonical = _canonical(rules)
    if hashlib.sha256(canonical).hexdigest() != lines[1][9:].strip():
        raise ListRejected("body hash mismatch")
    scheme, _, sig = lines[2][6:].strip().partition(":")
    if not sig or not verifier(scheme, canonical, sig):
        raise ListRejected("signature verification failed")
    if expires <= (int(time.time()) if now is None else now):
        raise ListRejected("list expired")
    if version <= min_version:
        raise ListRejected("version rollback rejected")
    return SignedList(name, version, expires, rules)


# -- PIR distribution (interface + local fake; no live-network claim) --

def chunk_blocks(text: str, block_size: int = 4096) -> list[bytes]:
    raw = text.encode()
    blocks = [raw[i:i + block_size]
              for i in range(0, len(raw), block_size)] or [b""]
    return [b.ljust(block_size, b"\x00") for b in blocks]


class PirTransport(Protocol):
    def fetch_batch(self, block_ids: list[int]) -> dict[int, bytes]:
        """One padded batch request; returns every requested block."""
        ...


class LocalFakePirServer:
    """In-memory stand-in recording exactly what the server sees."""

    def __init__(self, blocks: list[bytes]):
        self._blocks = blocks
        self.seen_batches: list[list[int]] = []

    def fetch_batch(self, block_ids: list[int]) -> dict[int, bytes]:
        self.seen_batches.append(list(block_ids))
        return {i: self._blocks[i] for i in block_ids}


def fetch_list_via_pir(transport: PirTransport, *, total_blocks: int,
                       batch_size: int, verifier: Verifier,
                       now: int | None = None,
                       min_version: int = 0) -> SignedList:
    """Fetch every block in padded wait-all batches, then verify.

    Padding: each batch is filled to ``batch_size`` ids (wrapping), so
    batch shape does not reveal the list size; signature verification
    happens before any rule is used (fail closed)."""
    if total_blocks < 1 or batch_size < 1:
        raise ValueError("total_blocks/batch_size must be >= 1")
    got: dict[int, bytes] = {}
    ids = list(range(total_blocks))
    for start in range(0, len(ids), batch_size):
        batch = ids[start:start + batch_size]
        padded = batch + [ids[i % total_blocks]
                          for i in range(batch_size - len(batch))]
        got.update(transport.fetch_batch(padded))
    if sorted(got) != ids:
        raise ListRejected("incomplete PIR batch response")
    text = b"".join(got[i] for i in ids).rstrip(b"\x00").decode()
    return verify_list(text, verifier, now=now, min_version=min_version)
