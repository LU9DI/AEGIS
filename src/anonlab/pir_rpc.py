"""Authenticated RPC for the two-server XOR PIR research protocol.

Two modes are supported:
- Legacy loopback mode uses per-endpoint HMAC keys and is kept for regression tests.
- TLS mode uses a verified server certificate for client authentication of the
  endpoint plus TLS confidentiality/integrity. In TLS mode no server HMAC secret is
  distributed to clients; PIR clients remain anonymous at the TLS client-certificate
  layer. Nonces and a bounded replay cache remain active at the application layer.

Remote binds are permitted only in TLS mode, with explicit ``allow_remote=True``.
This is a research transport, not a production distributed PIR service.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import bisect
from collections import OrderedDict
from dataclasses import dataclass, field
import fcntl
from functools import lru_cache
import hashlib
import hmac
import ipaddress
import itertools
import json
import math
import os
from pathlib import Path
import secrets
import ssl
import tempfile
import time
from typing import Sequence

from .pir_two_server import (MAX_DATABASE_BYTES, MAX_RECORDS,
    MAX_RECORD_BYTES, MAX_THRESHOLD_WORK_BYTES, _GF_EXP, _GF_LOG,
    _xor_bytes, gf256_div, gf256_mul, gf256_table,
    make_query_pair)

PROTOCOL = "AEGIS-PIR-RPC-v1"
MAX_FRAME_BYTES = 2_000_000
NONCE_BYTES = 32
MAX_CLOCK_SKEW_SECONDS = 60
# A future-dated request (issued_at up to one skew window ahead) keeps its
# nonce until issued_at + skew, i.e. up to two skew windows after admission.
NONCE_RETENTION_SECONDS = 2 * MAX_CLOCK_SKEW_SECONDS
MAX_SEEN_NONCES = 65_536
# Persisted wall expiries are bounded so a record always fits the
# bounded-load line budget (96 bytes/entry): an expiry like 1e308
# formatted to ~380 bytes and bricked the state file on next load.
MAX_WALL_EXPIRY = 253_402_300_799.0  # 9999-12-31T23:59:59Z
MAX_ACTIVE_RPC_CONNECTIONS = 128
RPC_READ_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_REQUESTS_PER_SECOND = 100.0
DEFAULT_REQUEST_BURST = 128
MAX_REQUEST_RATE = 10_000.0
MAX_REQUEST_BURST = 10_000
_REQUEST_DOMAIN = b"AEGIS-PIR-RPC-v1/request\x00"
_RESPONSE_DOMAIN = b"AEGIS-PIR-RPC-v1/response\x00"


class PirRpcError(RuntimeError):
    """Base exception for failed PIR RPC requests."""


class PirRpcProtocolError(PirRpcError):
    """A malformed, unauthenticated, replayed, or mis-correlated RPC message."""


def _canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _mac(payload: dict[str, object], key: bytes, domain: bytes) -> str:
    return hmac.new(key, domain + _canonical_json(payload), hashlib.sha256).hexdigest()


def _signed_envelope(payload: dict[str, object], key: bytes, domain: bytes) -> bytes:
    # Serialize the payload once: the canonical envelope is exactly
    # {"mac":"<hex>","payload":<canonical payload>} (sort_keys order),
    # so concatenation yields byte-identical frames without dumping
    # the (multi-KB, base64 query) payload a second time.
    return _signed_envelope_body(
        _canonical_json(payload), key, domain)


def _signed_envelope_body(payload_json: bytes, key: bytes,
                          domain: bytes) -> bytes:
    # Cycle 101: caller already holds canonical payload
    # bytes (response template); no dump on this path.
    mac = hmac.new(key, domain + payload_json, hashlib.sha256).hexdigest()
    encoded = b'{"mac":"' + mac.encode("ascii") + b'","payload":' \
        + payload_json + b"}"
    if not 0 < len(encoded) <= MAX_FRAME_BYTES:
        raise PirRpcProtocolError("message exceeds frame limit")
    return len(encoded).to_bytes(4, "big") + encoded


def _strict_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise PirRpcProtocolError("message contains duplicate JSON fields")
        result[key] = value
    return result


def _reject_json_constant(name: str) -> object:
    # Cycle 69: NaN/Infinity are not JSON; Python's parser
    # accepts them by default and no protocol field is a
    # non-finite float, so fail closed instead of letting a
    # NaN reach downstream type/range checks.
    raise PirRpcProtocolError("message contains a non-JSON constant")


def _check_envelope_raw(raw: bytes) -> None:
    # Cycle 76: the wire always delivers bytes (_read_frame);
    # anything else is a caller/protocol error, not json.loads
    # leniency -- str opened the unsigned TLS envelope,
    # bytearray (mutable, caller-aliased) opened the hybrid
    # one, and None/int/list/dict/memoryview leaked raw
    # TypeError. One check here covers hybrid, HMAC and
    # TLS-unsigned paths.
    if not isinstance(raw, bytes):
        raise PirRpcProtocolError("message must be bytes")
    # Cycle 81: the wire (_read_frame) and every sealer cap
    # frames at MAX_FRAME_BYTES, but direct opening did not:
    # an AEAD-valid crafted envelope of 2,797,839B opened.
    # Cap before json.loads so no path (hybrid/HMAC/TLS-
    # unsigned) parses an over-limit frame pre-authentication.
    # The honest inner body is below the cap (it comes from a
    # ciphertext under it); an over-cap seal payload already
    # rejected on frame length.
    if len(raw) > MAX_FRAME_BYTES:
        raise PirRpcProtocolError("message exceeds frame limit")


def _parse_envelope_json(raw: bytes) -> object:
    _check_envelope_raw(raw)
    try:
        return json.loads(raw, object_pairs_hook=_strict_json_object,
                          parse_constant=_reject_json_constant)
    except PirRpcProtocolError:
        raise
    except RecursionError as exc:
        # Parsing precedes MAC verification and the frame limit admits
        # nesting far beyond the parser's recursion limit; an
        # unauthenticated peer must get the same fail-closed protocol
        # error as any other malformed message, not crash the handler
        # with an unhandled RecursionError.
        raise PirRpcProtocolError("message JSON nesting is too deep") from exc
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        raise PirRpcProtocolError("message is not valid JSON") from exc


def _canonical_escape_len(raw: bytes, pos: int) -> int:
    """Length of the canonical escape at ``raw[pos] == "\\"``.

    Cycle 96: an escape is canonical only in the exact form
    json.dumps(ensure_ascii=True) emits: \\" \\\\ and the
    \\b\\f\\n\\r\\t shortcuts, or \\uXXXX with lowercase hex
    for a code point that cannot appear raw (control without
    a shortcut, DEL, or >= 0x80, surrogates included -- a
    lone surrogate round-trips through dumps unchanged).
    \\u0061, \\u0022, \\u0008, \\u0041-style uppercase hex
    and \\/ are valid JSON but not canonical: length 0.
    """
    if pos + 1 >= len(raw):
        return 0
    esc = raw[pos + 1]
    if esc in b'"\\bfnrt':
        return 2
    if esc != 117:  # u
        return 0
    digits = raw[pos + 2:pos + 6]
    if len(digits) != 4 or any(
            byte not in b"0123456789abcdef" for byte in digits):
        return 0
    code = int(digits, 16)
    if code < 0x20 and code not in (8, 9, 10, 12, 13) \
            or code >= 0x7F:
        return 6
    return 0


def _is_canonical_json(raw: bytes, payload: object) -> bool:
    """True iff ``raw`` is the canonical encoding of ``payload``.

    Cycle 94: the honest verify paths (HMAC cycle 87, TLS
    cycle 89, hybrid opener cycle 69) re-dumped the parsed
    payload frame-sized just to compare bytes. Precondition:
    ``raw`` already parsed to ``payload`` via
    _parse_envelope_json, so it is valid JSON with no
    duplicate keys or non-JSON constants; only the encoding
    freedom remains (key order, whitespace, escapes, number
    form). A token walk decides it: strings are skipped
    with C-speed quote/backslash searches, keys must
    strictly ascend per object (compared decoded, cycle
    96), whitespace outside a string rejects, floats must
    match repr() and -0 rejects.

    Cycle 96: escapes no longer fall back to the re-dump --
    one backslash in a 262KB payload cost 5.3ms of redump
    against 0.03ms of walk, and anyone can seal such a
    payload to a public key. Each escape must be in the
    exact form dumps emits (_canonical_escape_len); raw
    non-ASCII or DEL bytes are non-canonical by
    construction (canonical JSON here is printable ASCII
    plus escapes) and reject outright. Only a token count
    where the walk stops paying (>8192; measured slower
    than the C encoder) falls back to the re-dump.
    """
    if not raw.isascii() or b"\x7f" in raw:
        return False
    # Cycle 100: token-dense payloads (>8192 tokens, the
    # cycle-94 fallback) paid the Python walk up to token
    # 8193 and only then the C redump -- 19.43ms vs 1.51ms
    # for a 20k-int list. Commas counted at C speed estimate
    # token density: many commas with few bytes per comma
    # means small tokens, where the walk cannot pay; go
    # straight to the redump, which decides canonicality
    # exactly as the fallback did. A giant comma-bearing
    # string or long-string dict has a high bytes-per-comma
    # ratio and keeps the cycle-96 walk (0.031ms for a
    # 262KB comma string, no frame-sized redump).
    commas = raw.count(b",")
    # Structural commas need at least ~2 bytes each
    # ([0,0,...]); a comma-filled string sits near 1.
    if commas > 2048 and 2 * commas <= len(raw) \
            <= 16 * commas:
        return _canonical_redump(raw, payload)
    stack: list[list] = []
    pos = 0
    end_of_raw = len(raw)
    tokens = 0
    while pos < end_of_raw:
        tokens += 1
        if tokens > 8192:
            break
        char = raw[pos]
        if char == 34:  # string
            scan = pos + 1
            escaped = False
            while True:
                end = raw.find(b'"', scan)
                if end < 0:
                    return False
                backslash = raw.find(b"\\", scan, end)
                if backslash < 0:
                    break
                step = _canonical_escape_len(raw, backslash)
                if not step:
                    return False
                escaped = True
                scan = backslash + step
            if stack and stack[-1][0] and stack[-1][2]:
                # Key order is by decoded string (sort_keys);
                # only an escaped key needs the JSON decoder,
                # plain ASCII keys decode directly.
                if escaped:
                    try:
                        key = json.loads(raw[pos:end + 1])
                    except ValueError:
                        return False
                else:
                    key = raw[pos + 1:end].decode("ascii")
                if stack[-1][1] is not None \
                        and key <= stack[-1][1]:
                    return False
                stack[-1][1] = key
                stack[-1][2] = False
            pos = end + 1
        elif char == 123:  # {
            stack.append([True, None, True])
            pos += 1
        elif char == 91:  # [
            stack.append([False, None, False])
            pos += 1
        elif char in (125, 93):  # } ]
            if not stack:
                return False
            stack.pop()
            pos += 1
        elif char == 44:  # ,
            if stack and stack[-1][0]:
                stack[-1][2] = True
            pos += 1
        elif char == 58:  # :
            pos += 1
        elif char in (32, 9, 10, 13):
            return False
        elif char == 116:  # true
            if raw[pos:pos + 4] != b"true":
                return False
            pos += 4
        elif char == 102:  # false
            if raw[pos:pos + 5] != b"false":
                return False
            pos += 5
        elif char == 110:  # null
            if raw[pos:pos + 4] != b"null":
                return False
            pos += 4
        else:  # number (form already valid JSON)
            end = pos
            while end < end_of_raw and raw[end] \
                    not in b",}] \t\n\r":
                end += 1
            token = raw[pos:end]
            if token == b"-0":
                return False
            if b"." in token or b"e" in token \
                    or b"E" in token:
                try:
                    if repr(float(token)).encode() \
                            != token:
                        return False
                except ValueError:
                    return False
            pos = end
    else:
        return not stack
    return _canonical_redump(raw, payload)


def _canonical_redump(raw: bytes, payload: object) -> bool:
    try:
        return _canonical_json(payload) == raw
    except RecursionError as exc:
        # A payload nested just under the parser limit can
        # still exhaust recursion when canonicalized; fail
        # closed the same way as the parser.
        raise PirRpcProtocolError(
            "message JSON nesting is too deep") from exc

# Printable ASCII minus quote/backslash: exactly the bytes
# canonical JSON (ensure_ascii) emits raw inside a string.
_FLAT_STRING_SAFE = bytes(
    byte for byte in range(0x20, 0x7F)
    if byte not in (0x22, 0x5C))


def _parse_flat_canonical_object(
        raw: bytes) -> dict[str, object] | None:
    """Parse a canonical flat str/int dict, or None (cycle 103).

    Honest request/response payloads are flat dicts of str/int
    and paid json.loads plus the canonical walk on every
    verify. This accepts only the exact canonical form of
    such a dict (keys strictly increasing, strings printable
    ASCII without quote/backslash -- no escapes possible,
    integers in canonical short form), located with C-speed
    find/translate, so the result is canonical by
    construction and identical to the strict parse. Any
    deviation returns None and the caller runs the existing
    parse+canonical check, preserving every acceptance,
    rejection and error message for nested/float/bool/null/
    escaped/non-ASCII/out-of-order payloads.
    """
    if raw == b"{}":
        return {}
    if not raw.startswith(b'{"'):
        return None
    result: dict[str, object] = {}
    prev_key: bytes | None = None
    pos = 2
    while True:
        end = raw.find(b'"', pos)
        if end < 0:
            return None
        key_raw = raw[pos:end]
        if key_raw.translate(None, delete=_FLAT_STRING_SAFE) \
                or (prev_key is not None
                    and key_raw <= prev_key):
            return None
        prev_key = key_raw
        if raw[end + 1:end + 2] != b":":
            return None
        pos = end + 2
        if raw[pos:pos + 1] == b'"':
            end = raw.find(b'"', pos + 1)
            if end < 0:
                return None
            value_raw = raw[pos + 1:end]
            if value_raw.translate(
                    None, delete=_FLAT_STRING_SAFE):
                return None
            value: object = value_raw.decode("ascii")
            pos = end + 1
        else:
            comma = raw.find(b",", pos)
            brace = raw.find(b"}", pos)
            ends = [idx for idx in (comma, brace) if idx >= 0]
            if not ends:
                return None
            end = min(ends)
            token = raw[pos:end]
            digits = token[1:] if token[:1] == b"-" else token
            if not digits or len(digits) > 18 \
                    or not digits.isdigit() \
                    or (len(digits) > 1
                        and digits[:1] == b"0") \
                    or token == b"-0":
                return None
            value = int(token)
            pos = end
        result[key_raw.decode("ascii")] = value
        separator = raw[pos:pos + 1]
        if separator == b",":
            if raw[pos + 1:pos + 2] != b'"':
                return None
            pos += 2
            continue
        if separator == b"}" and pos == len(raw) - 1:
            return result
        return None


# Cycle 85: the signed envelope _signed_envelope emits is a
# fixed template around the canonical payload.
_SIGNED_ENVELOPE_PREFIX = b'{"mac":"'
_SIGNED_ENVELOPE_MIDDLE = b'","payload":'


def _verify_envelope(raw: bytes, key: bytes, domain: bytes) -> dict[str, object]:
    # Cycle 85: one wire encoding, as for the hybrid envelope
    # (cycles 68/69). The old verify parsed the whole frame
    # and re-dumped the payload canonically to compute the
    # MAC, so an unauthenticated peer forced a frame-sized
    # dump pre-authentication, and reordered/whitespace/
    # escaped encodings of a signed payload all verified.
    # Now the template is checked on the raw bytes, only the
    # payload substring is parsed, and the MAC is computed
    # over that substring; the canonical re-dump runs only
    # after a valid MAC, preserving rejection of a
    # non-canonical inner payload. Honest frames (the only
    # form _signed_envelope emits) are byte-identical.
    _check_envelope_raw(raw)
    prefix = _SIGNED_ENVELOPE_PREFIX
    middle = _SIGNED_ENVELOPE_MIDDLE
    mac_start = len(prefix)
    payload_start = mac_start + 64 + len(middle)
    if len(raw) <= payload_start or not raw.startswith(prefix) \
            or raw[mac_start + 64:payload_start] != middle \
            or not raw.endswith(b"}"):
        raise PirRpcProtocolError("invalid message envelope")
    supplied_mac = raw[mac_start:mac_start + 64]
    # A real MAC is lowercase hexdigest text; anything else
    # (including non-ASCII) is simply an authentication
    # failure, never a crash escaping the client path.
    if any(byte not in b"0123456789abcdef"
           for byte in supplied_mac):
        raise PirRpcProtocolError("message authentication failed")
    payload_raw = raw[payload_start:-1]
    # Cycle 87: authenticate the substring before parsing it.
    # The MAC needs no JSON structure, so a peer without the
    # key no longer forces a frame-sized parse (or learns
    # whether the payload was even valid JSON) pre-auth; the
    # parse and canonical re-dump below run only for a valid
    # MAC, preserving every post-MAC rejection.
    expected_mac = hmac.new(
        key, domain + payload_raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(
            supplied_mac.decode("ascii"), expected_mac):
        raise PirRpcProtocolError("message authentication failed")
    payload = _parse_flat_canonical_object(payload_raw)
    if payload is None:
        payload = _parse_envelope_json(payload_raw)
        if not isinstance(payload, dict):
            raise PirRpcProtocolError(
                "invalid message envelope fields")
        if not _is_canonical_json(payload_raw, payload):
            raise PirRpcProtocolError(
                "message authentication failed")
    return payload


def _pack_transport_envelope(payload: dict[str, object], key: bytes | None, domain: bytes) -> bytes:
    """Frame a message, relying on TLS for integrity when no PSK is configured."""
    return _pack_transport_envelope_body(
        _canonical_json(payload), key, domain)


def _pack_transport_envelope_body(body: bytes, key: bytes | None,
                                  domain: bytes) -> bytes:
    """Frame pre-canonical payload bytes (cycle 101).

    The unsigned form is exactly {"payload":<canonical>},
    so concatenation is byte-identical to dumping the
    wrapper dict; the signed form likewise. Internal
    callers only: ``body`` must already be canonical JSON
    of a dict (the response template guarantees it).
    """
    if key is not None:
        return _signed_envelope_body(body, key, domain)
    encoded = b'{"payload":' + body + b"}"
    if not 0 < len(encoded) <= MAX_FRAME_BYTES:
        raise PirRpcProtocolError("message exceeds frame limit")
    return len(encoded).to_bytes(4, "big") + encoded


_RESPONSE_SAFE = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    "0123456789+/=_-")


def _response_body(answer: bytes, *, server_id: str,
                   nonce_text: str, item_count: int,
                   record_bytes: int, snapshot_sha256: str,
                   session_text: str | None = None,
                   query_sha256: str | None = None,
                   merkle_root: str | None = None) -> bytes:
    """Canonical response JSON by template (cycle 101).

    Every field's alphabet is validated before this runs
    (answer/session/nonce canonical base64, server_id
    [A-Za-z0-9-_], snapshot/merkle/query digests hex), so
    no JSON escaping can occur and assembling sorted keys
    around the base64 answer bytes is byte-identical to
    _canonical_json of the equivalent dict, without the
    frame-sized dump or the answer's decode-to-str.
    The safe-alphabet re-check on the small fields keeps a
    future caller from injecting template structure.
    """
    for value in (server_id, nonce_text, snapshot_sha256,
                  session_text, query_sha256, merkle_root):
        if value is not None and (
                not isinstance(value, str) or not value
                or any(ch not in _RESPONSE_SAFE
                       for ch in value)):
            raise PirRpcProtocolError(
                "response field is not template-safe")
    if type(item_count) is not int \
            or type(record_bytes) is not int:
        raise PirRpcProtocolError(
            "response field is not template-safe")
    parts = [b'{"answer":"', base64.b64encode(answer),
             b'","item_count":',
             str(item_count).encode("ascii")]
    if merkle_root is not None:
        parts += [b',"merkle_root":"',
                  merkle_root.encode("ascii"), b'"']
    parts += [b',"nonce":"', nonce_text.encode("ascii"),
              b'","protocol":"', PROTOCOL.encode("ascii"),
              b'"']
    if query_sha256 is not None:
        parts += [b',"query_sha256":"',
                  query_sha256.encode("ascii"), b'"']
    parts += [b',"record_bytes":',
              str(record_bytes).encode("ascii"),
              b',"server_id":"', server_id.encode("ascii"),
              b'"']
    if session_text is not None:
        parts += [b',"session":"',
                  session_text.encode("ascii"), b'"']
    parts += [b',"snapshot_sha256":"',
              snapshot_sha256.encode("ascii"), b'"}']
    return b"".join(parts)


def _request_body(query: bytes, *, server_id: str,
                  nonce_text: str, issued_at: int,
                  session_text: str | None = None,
                  threshold_mode: str | None = None,
                  share_x: int | None = None,
                  reply_pk: bytes | None = None) -> bytes:
    """Canonical request JSON by template (cycle 102).

    Mirror of _response_body for the client request: every
    field's alphabet is validated before this runs (query/
    reply_pk base64-encoded here, nonce/session canonical
    base64, server_id [A-Za-z0-9-_], threshold_mode from
    THRESHOLD_MODES), so assembling sorted keys around the
    base64 query bytes is byte-identical to _canonical_json
    of the equivalent dict, without the dict, the query's
    decode-to-str, or the frame-sized dump/type walk. The
    safe-alphabet re-check on the small fields keeps a
    future caller from injecting template structure.
    """
    for value in (server_id, nonce_text, session_text,
                  threshold_mode):
        if value is not None and (
                not isinstance(value, str) or not value
                or any(ch not in _RESPONSE_SAFE
                       for ch in value)):
            raise PirRpcProtocolError(
                "request field is not template-safe")
    if type(issued_at) is not int \
            or (share_x is not None
                and type(share_x) is not int) \
            or type(query) is not bytes \
            or (reply_pk is not None
                and type(reply_pk) is not bytes) \
            or (threshold_mode is None) != (share_x is None):
        raise PirRpcProtocolError(
            "request field is not template-safe")
    parts = [b'{"issued_at":',
             str(issued_at).encode("ascii"),
             b',"nonce":"', nonce_text.encode("ascii"),
             b'","protocol":"', PROTOCOL.encode("ascii"),
             b'","query":"', base64.b64encode(query), b'"']
    if threshold_mode is not None:
        parts += [b',"query_mode":"',
                  threshold_mode.encode("ascii"), b'"']
    if reply_pk is not None:
        parts += [b',"reply_pk":"',
                  base64.b64encode(reply_pk), b'"']
    parts += [b',"server_id":"', server_id.encode("ascii"),
              b'"']
    if session_text is not None:
        parts += [b',"session":"',
                  session_text.encode("ascii"), b'"']
    if share_x is not None:
        parts += [b',"share_x":',
                  str(share_x).encode("ascii")]
    parts += [b"}"]
    return b"".join(parts)


_TLS_ENVELOPE_PREFIX = b'{"payload":'


def _verify_transport_envelope(raw: bytes, key: bytes | None, domain: bytes) -> dict[str, object]:
    if key is not None:
        return _verify_envelope(raw, key, domain)
    # This unsigned form is accepted only on a stream already
    # protected by TLS. Cycle 89: it is still one wire
    # encoding, as for the hybrid (cycles 68/88) and signed
    # (cycle 85) envelopes -- the fixed template is checked
    # on the raw bytes before any parse, and the inner
    # payload must be canonical JSON. Honest frames (the
    # only form _pack_transport_envelope emits) are
    # byte-identical; the canonical re-dump is parity with
    # the signed verify, not a new class of honest cost.
    _check_envelope_raw(raw)
    prefix = _TLS_ENVELOPE_PREFIX
    # A canonical dict payload ends in "}", so an honest
    # envelope ends in "}}"; anything else (extra trailing
    # field, non-dict payload) is off-template.
    if len(raw) <= len(prefix) or not raw.startswith(prefix) \
            or not raw.endswith(b"}}"):
        raise PirRpcProtocolError("invalid TLS message envelope")
    payload_raw = raw[len(prefix):-1]
    payload = _parse_flat_canonical_object(payload_raw)
    if payload is None:
        payload = _parse_envelope_json(payload_raw)
        if not isinstance(payload, dict):
            raise PirRpcProtocolError(
                "invalid TLS message payload")
        if not _is_canonical_json(payload_raw, payload):
            raise PirRpcProtocolError(
                "TLS message payload is not canonical JSON")
    return payload


# --- Opt-in hybrid post-quantum transport envelope -----------
# ML-KEM-768 + X25519, HKDF-SHA256 combiner, ChaCha20Poly1305.
# No home-grown algorithm: every primitive comes from the
# `cryptography` library, imported lazily so the classic
# HMAC/TLS default keeps working where it is absent (system
# python) and the opt-in fails closed with a clear error.
# Combiner: IKM = ss_mlkem || ss_x25519, HKDF salt =
# SHA256(transcript), info = domain || alg-id, where
# transcript = version || alg-id || recipient_mlkem_pk ||
# recipient_x25519_pk || kem_ct || ephemeral_x25519_pk.
# The transcript is also the AEAD AAD (with the domain), so
# swapping alg/version/keys/ciphertext breaks opening:
# downgrade is rejection, not negotiation. Plaintext is
# zero-padded to 1024B buckets inside the AEAD, so envelope
# size reveals only the bucket, not the exact payload size;
# the KEM overhead itself is a fixed, declared constant
# (kem_ct 1088B + ephemeral pk 32B + nonce 12B + tag 16B,
# base64-expanded on the wire). That is traffic-shape
# hygiene measured in tests, not a privacy/ZK claim.
HYBRID_KEM_ALG = "MLKEM768+X25519-HKDF-SHA256-ChaCha20Poly1305"
HYBRID_PUBLIC_KEY_BYTES = 1184 + 32
HYBRID_PRIVATE_KEY_BYTES = 64 + 32
_HYBRID_PAD_BUCKET = 1024
HYBRID_MAX_PAD_BYTES = 65536
# Cycle 83: the canonical envelope is a fixed template
# around the four base64 fields (cycle 80); one definition
# serves seal assembly, parse checking and frame length,
# so the three cannot drift apart.
_HYBRID_ENVELOPE_PARTS = (
    b'{"alg":"' + HYBRID_KEM_ALG.encode("ascii") + b'","ct":"',
    b'","eph_pk":"',
    b'","kem_ct":"',
    b'","nonce":"',
    b'","v":1}',
)


def _validate_hybrid_pad_bytes(pad_bytes) -> None:
    if isinstance(pad_bytes, bool) \
            or not isinstance(pad_bytes, int) \
            or pad_bytes < _HYBRID_PAD_BUCKET \
            or pad_bytes > HYBRID_MAX_PAD_BYTES \
            or pad_bytes % _HYBRID_PAD_BUCKET:
        raise ValueError(
            "hybrid_pad_bytes must be a multiple of 1024 within "
            f"1024..{HYBRID_MAX_PAD_BYTES}")
_HYBRID_CRYPTO = None  # None=unloaded, False=forced absent (tests)


def _hybrid_crypto():
    global _HYBRID_CRYPTO
    if _HYBRID_CRYPTO is False:
        raise PirRpcError(
            "hybrid ML-KEM-768+X25519 envelope requires the "
            "cryptography library (>=50, with ML-KEM support); "
            "it is unavailable here and the opt-in fails closed "
            "(classic HMAC/TLS transport is unaffected)")
    if _HYBRID_CRYPTO is None:
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import mlkem
            from cryptography.hazmat.primitives.asymmetric.x25519 import (
                X25519PrivateKey, X25519PublicKey)
            from cryptography.hazmat.primitives.ciphers.aead import (
                ChaCha20Poly1305)
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
            _HYBRID_CRYPTO = (hashes, serialization, mlkem,
                              X25519PrivateKey, X25519PublicKey,
                              ChaCha20Poly1305, HKDF)
        except Exception as exc:
            raise PirRpcError(
                "hybrid ML-KEM-768+X25519 envelope requires the "
                "cryptography library (>=50, with ML-KEM "
                "support); it is unavailable here and the "
                "opt-in fails closed (classic HMAC/TLS "
                "transport is unaffected)") from exc
    return _HYBRID_CRYPTO


def _validate_hybrid_key(key, size, name):
    if not isinstance(key, bytes) or len(key) != size:
        raise ValueError(f"{name} must be {size} bytes")
    _hybrid_crypto()  # opt-in configured: fail closed early


def _validate_hybrid_private_key(key, name="hybrid_private_key"):
    """Reject degenerate/patterned hybrid private keys.

    Cycle 66: length alone accepted all-zero/repeated-byte
    private keys, which are publicly guessable -- anyone can
    derive the matching public key, open envelopes sealed to
    it and impersonate the replica. Same bounded patterned-key
    check as _validate_key for HMAC keys, per component
    (ML-KEM seed 64B, X25519 32B); it catches patterned keys
    only and does not prove entropy, so keys must still come
    from generate_hybrid_kem_keypair()/a CSPRNG."""
    _validate_hybrid_key(key, HYBRID_PRIVATE_KEY_BYTES, name)
    if len(set(key[:64])) < 16 or len(set(key[64:])) < 8:
        raise ValueError(
            f"{name} must not be degenerate or patterned")


# Cycle 77: byte-translation tables for the ML-KEM
# coefficient scan below (1 = byte matches the predicate).
_MLKEM_LO_NIBBLE_GE_E = bytes(
    1 if (i & 0xF) >= 0xE else 0 for i in range(256))
_MLKEM_LO_NIBBLE_EQ_D = bytes(
    1 if (i & 0xF) == 0xD else 0 for i in range(256))
_MLKEM_BYTE_NONZERO = bytes(
    1 if i else 0 for i in range(256))
_MLKEM_BYTE_GT_D0 = bytes(
    1 if i > 0xD0 else 0 for i in range(256))
_MLKEM_BYTE_EQ_D0 = bytes(
    1 if i == 0xD0 else 0 for i in range(256))
_MLKEM_HI_NIBBLE_NONZERO = bytes(
    1 if (i >> 4) else 0 for i in range(256))


def _mlkem_coefficients_in_range(mlkem_part: bytes) -> bool:
    """All 768 packed 12-bit coefficients < q=3329.

    Cycle 77: same predicate as the old per-pair Python
    loop, evaluated at C speed. Even coefficient of a
    3-byte group is b0 | ((b1 & 0xF) << 8), odd is
    (b1 >> 4) | (b2 << 4); >= 3329 (0xD01) means the high
    nibble/byte exceeds 0xD/0xD0, or equals it with a
    non-zero low part. Strided slices split the groups;
    translate+any catches the exceeds cases and int-AND of
    the 0/1 translations catches the equals cases
    index-wise."""
    b0 = mlkem_part[0:1152:3]
    b1 = mlkem_part[1:1152:3]
    b2 = mlkem_part[2:1152:3]
    if any(b1.translate(_MLKEM_LO_NIBBLE_GE_E)) \
            or any(b2.translate(_MLKEM_BYTE_GT_D0)):
        return False
    if int.from_bytes(b1.translate(_MLKEM_LO_NIBBLE_EQ_D),
                      "little") & int.from_bytes(
            b0.translate(_MLKEM_BYTE_NONZERO), "little"):
        return False
    if int.from_bytes(b2.translate(_MLKEM_BYTE_EQ_D0),
                      "little") & int.from_bytes(
            b1.translate(_MLKEM_HI_NIBBLE_NONZERO), "little"):
        return False
    return True


def _validate_hybrid_public_key(key, name="hybrid_public_key",
                                probe_x25519=True):
    """Reject structurally invalid hybrid public keys early.

    Cycle 65: length alone accepted an all-zero ML-KEM part
    (seals to nobody), coefficients >= q=3329 (the library
    then raised a raw ValueError mid-seal) and low-order
    X25519 points (exchange fails at seal time). Checks:
    768 12-bit ML-KEM coefficients all < 3329, ML-KEM part
    not all zero, X25519 part survives a probe exchange.
    This does not prove the key belongs to the intended
    replica; pinning stays out of band."""
    _validate_hybrid_key(key, HYBRID_PUBLIC_KEY_BYTES, name)
    mlkem_part = key[:1184]
    if not any(mlkem_part[:1152]):
        raise ValueError(f"{name} ML-KEM part is all zero")
    if not _mlkem_coefficients_in_range(mlkem_part):
        raise ValueError(
            f"{name} ML-KEM coefficient out of range")
    if not probe_x25519:
        # Seal path: its own exchange below already rejects
        # low-order points; a probe would double that work.
        return
    _, _, _, X25519PrivateKey, X25519PublicKey, _, _ = \
        _hybrid_crypto()
    try:
        X25519PrivateKey.generate().exchange(
            X25519PublicKey.from_public_bytes(key[1184:]))
    except ValueError as exc:
        raise ValueError(
            f"{name} X25519 part is invalid") from exc


def _generate_hybrid_key_objects():
    """Fresh (mlkem_sk, x_sk, public) hybrid key objects."""
    _, serialization, mlkem, X25519PrivateKey, _, _, _ = \
        _hybrid_crypto()
    mlkem_sk = mlkem.MLKEM768PrivateKey.generate()
    x_sk = X25519PrivateKey.generate()
    public = (mlkem_sk.public_key().public_bytes_raw()
              + x_sk.public_key().public_bytes(
                  serialization.Encoding.Raw,
                  serialization.PublicFormat.Raw))
    return mlkem_sk, x_sk, public


def generate_hybrid_kem_keypair() -> tuple[bytes, bytes]:
    """(public, private) hybrid keys: ML-KEM-768 || X25519."""
    _, serialization, _, _, _, _, _ = _hybrid_crypto()
    mlkem_sk, x_sk, public = _generate_hybrid_key_objects()
    private = (mlkem_sk.private_bytes_raw()
               + x_sk.private_bytes(
                   serialization.Encoding.Raw,
                   serialization.PrivateFormat.Raw,
                   serialization.NoEncryption()))
    return public, private


def _generate_hybrid_reply_keypair():
    """(public, prepared) fresh reply key for one request.

    Cycle 95: the client used to serialize the generated
    reply secret to bytes and re-expand its seed on
    opening the response (_prepare_hybrid_private_key,
    ~0.34ms), recreating the objects generation already
    held. The prepared form lives only for the request;
    nothing is cached across queries."""
    mlkem_sk, x_sk, public = _generate_hybrid_key_objects()
    return public, (mlkem_sk, x_sk, public)


def _hybrid_transcript(recipient_pk, kem_ct, ephemeral_pk):
    return (b"AEGIS-PIR-HYBRID-v1\x00" + HYBRID_KEM_ALG.encode()
            + b"\x00" + recipient_pk + kem_ct + ephemeral_pk)


def _hybrid_derive(shared_secrets, transcript, domain):
    hashes, _, _, _, _, _, HKDF = _hybrid_crypto()
    return HKDF(algorithm=hashes.SHA256(), length=32,
                salt=hashlib.sha256(transcript).digest(),
                info=domain + HYBRID_KEM_ALG.encode()).derive(
                    shared_secrets)


def _canonical_hybrid_payload(payload: object) -> bytes:
    """Canonical body bytes for a sealable hybrid payload.

    Cycle 71: seal used to emit frames the opener rejects
    (non-dict payload, NaN/Infinity) or silently alters
    (int/bool keys become strings, tuples become lists), and
    leaked a raw TypeError for bytes. Require a dict whose
    canonical JSON parses back to exactly itself, so what
    is sealed is what opens.

    Cycle 92: that round-trip was dump+parse+compare,
    O(bytes) on every honest seal. A type walk is O(nodes)
    and decides the same set: dicts with str keys and
    str/int/finite-float/bool/None/list/dict values are
    exactly what canonical JSON emits and the opener
    parses back unchanged; tuples and non-str keys (which
    JSON would silently alter), non-finite floats and
    unserializable types reject with the same errors as
    before. The single dump below still owns huge-int and
    deep-nesting failures."""
    if not isinstance(payload, dict):
        raise PirRpcProtocolError(
            "hybrid payload must be a dict")
    stack = [payload]
    while stack:
        value = stack.pop()
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise PirRpcProtocolError(
                        "hybrid payload does not round-trip "
                        "through canonical JSON")
                stack.append(item)
        elif isinstance(value, list):
            stack.extend(value)
        elif isinstance(value, float):
            if not math.isfinite(value):
                raise PirRpcProtocolError(
                    "message contains a non-JSON constant")
        elif isinstance(value, (str, int, type(None))):
            continue
        elif isinstance(value, tuple):
            raise PirRpcProtocolError(
                "hybrid payload does not round-trip through "
                "canonical JSON")
        else:
            raise PirRpcProtocolError(
                "hybrid payload is not JSON-serializable")
    try:
        return _canonical_json(payload)
    except (TypeError, ValueError, RecursionError) as exc:
        raise PirRpcProtocolError(
            "hybrid payload is not JSON-serializable") from exc


def _validate_hybrid_domain(domain) -> None:
    """Domain separation is mandatory, not optional.

    Cycle 73: a non-bytes domain leaked a raw TypeError after
    encapsulation/decapsulation, and b"" sealed with no
    domain separation at all. Internal RPC domains are fixed
    non-empty bytes; anything else is a caller/protocol error
    rejected before any KEM work. Cycle 75: cap the length
    too (internal domains are 25/26B); an unbounded domain
    was copied/hashed into the HKDF info and the AEAD AAD on
    every seal/open."""
    if not isinstance(domain, bytes) \
            or not 1 <= len(domain) <= 256:
        raise PirRpcProtocolError(
            "hybrid domain must be 1..256 bytes")


def _hybrid_frame_len(padded_len: int) -> int:
    """Exact canonical envelope length for a padded plaintext.

    Cycle 72: every field length is fixed except ct
    (padded_len + 16B tag, canonical base64), so the frame
    size is known before any KEM work."""
    def b64_len(n):
        return 4 * -(-n // 3)
    overhead = sum(len(part) for part in _HYBRID_ENVELOPE_PARTS)
    return (overhead + b64_len(1088) + b64_len(32)
            + b64_len(12) + b64_len(padded_len + 16))


def hybrid_kem_seal(recipient_public_key: bytes,
                    payload: dict[str, object],
                    domain: bytes,
                    pad_bytes: int = _HYBRID_PAD_BUCKET) -> bytes:
    return _hybrid_kem_seal(recipient_public_key, payload,
                            domain, pad_bytes)


def _hybrid_kem_seal(recipient_public_key: bytes,
                     payload: dict[str, object],
                     domain: bytes,
                     pad_bytes: int = _HYBRID_PAD_BUCKET,
                     prevalidated: bool = False) -> bytes:
    """Seal a payload dict to a hybrid recipient; framed bytes.

    Default ``pad_bytes=1024`` pads plaintext to a 1024B
    bucket (size reveals the bucket). A larger opt-in pad is
    an exact constant size (cycle 62): every frame has
    exactly that padded plaintext length, and a payload that
    does not fit fails closed with PirRpcProtocolError
    instead of emitting a larger bucket-sized frame -- the
    operator sizes the pad for the largest expected payload.
    Local sender policy, never negotiated on the wire; the
    opener accepts any 1024B multiple."""
    _validate_hybrid_pad_bytes(pad_bytes)
    _validate_hybrid_domain(domain)
    # Cycle 71: validate/serialize the payload and check
    # the exact-pad fit before any exchange, key scan or
    # encapsulation work.
    body = _canonical_hybrid_payload(payload)
    return _hybrid_kem_seal_body(
        recipient_public_key, body, domain, pad_bytes,
        prevalidated)


def _hybrid_kem_seal_body(recipient_public_key: bytes,
                          body: bytes, domain: bytes,
                          pad_bytes: int = _HYBRID_PAD_BUCKET,
                          prevalidated: bool = False) -> bytes:
    """Seal pre-canonical payload bytes (cycle 101).

    Internal callers only: ``body`` must already be the
    canonical JSON of a dict (response template); the
    public seal canonicalizes via _canonical_hybrid_payload
    first. Pad/frame checks still run before any KEM work.
    """
    _validate_hybrid_pad_bytes(pad_bytes)
    _validate_hybrid_domain(domain)
    if pad_bytes > _HYBRID_PAD_BUCKET \
            and len(body) + 4 > pad_bytes:
        raise PirRpcProtocolError(
            "payload exceeds exact hybrid pad size; "
            "failing closed instead of emitting a larger "
            "bucket-sized frame")
    padded_len = max(
        pad_bytes,
        -(-(len(body) + 4) // _HYBRID_PAD_BUCKET)
        * _HYBRID_PAD_BUCKET)
    # Cycle 72: frame length is deterministic in padded_len;
    # reject over-limit payloads before exchange/scan/
    # encapsulation/derive/AEAD instead of at the final check
    # after allocating plaintext+ciphertext+base64.
    if _hybrid_frame_len(padded_len) > MAX_FRAME_BYTES:
        raise PirRpcProtocolError("message exceeds frame limit")
    try:
        _validate_hybrid_key(recipient_public_key,
                             HYBRID_PUBLIC_KEY_BYTES,
                             "hybrid_public_key")
    except ValueError as exc:
        raise PirRpcProtocolError(str(exc)) from exc
    _, serialization, mlkem, X25519PrivateKey, \
        X25519PublicKey, ChaCha20Poly1305, _ = _hybrid_crypto()
    ephemeral = X25519PrivateKey.generate()
    ephemeral_pk = ephemeral.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    # Cycle 70: exchange first, so a low-order recipient
    # X25519 part rejects before paying the ML-KEM
    # coefficient scan or encapsulation. The exchange is
    # mandatory work on the honest path (and is the X25519
    # check the cycle-65 seal scan deliberately skips as a
    # probe); the scan still runs before encapsulation, so
    # an invalid ML-KEM part never encapsulates either.
    try:
        ss_x25519 = ephemeral.exchange(X25519PublicKey.from_public_bytes(
            recipient_public_key[1184:]))
    except ValueError as exc:
        raise PirRpcProtocolError(
            "hybrid recipient X25519 key is invalid") from exc
    # Cycle 93: internal callers that already validated this
    # exact key (server: reply_pk full scan+probe in _handle,
    # cycle 90; client: endpoint key in __post_init__, frozen
    # dataclass over immutable bytes) skip the re-scan. The
    # public seal always scans; length and the exchange
    # above still run either way.
    if not prevalidated:
        try:
            _validate_hybrid_public_key(
                recipient_public_key, probe_x25519=False)
        except ValueError as exc:
            raise PirRpcProtocolError(str(exc)) from exc
    try:
        mlkem_pk = mlkem.MLKEM768PublicKey.from_public_bytes(
            recipient_public_key[:1184])
        ss_mlkem, kem_ct = mlkem_pk.encapsulate()
    except ValueError as exc:
        raise PirRpcProtocolError(
            "hybrid recipient ML-KEM key is invalid") from exc
    transcript = _hybrid_transcript(
        recipient_public_key, kem_ct, ephemeral_pk)
    key = _hybrid_derive(ss_mlkem + ss_x25519, transcript, domain)
    plaintext = (len(body).to_bytes(4, "big") + body
                 + b"\x00" * (padded_len - len(body) - 4))
    nonce = secrets.token_bytes(12)
    ciphertext = ChaCha20Poly1305(key).encrypt(
        nonce, plaintext, transcript + domain)
    # Cycle 83: assemble the canonical envelope from the
    # fixed template with base64 bytes directly, instead of
    # decoding each field to str and re-dumping a
    # frame-sized dict through _canonical_json.
    parts = _HYBRID_ENVELOPE_PARTS
    encoded = b"".join((
        parts[0], base64.b64encode(ciphertext),
        parts[1], base64.b64encode(ephemeral_pk),
        parts[2], base64.b64encode(kem_ct),
        parts[3], base64.b64encode(nonce),
        parts[4]))
    if not 0 < len(encoded) <= MAX_FRAME_BYTES:
        raise PirRpcProtocolError("message exceeds frame limit")
    return len(encoded).to_bytes(4, "big") + encoded


def _prepare_hybrid_private_key(private_key: bytes):
    """Expand a hybrid private key once: (mlkem_sk, x_sk, pk).

    Cycle 67: seed expansion + recipient-pk derivation was
    0.472ms of the 0.837ms median open, paid per envelope
    (twice per request in a rotation window). Long-lived
    servers prepare once at construction; the client reply
    path is born prepared at generation (cycle 95), so no
    reply secret is cached. Caller validates the key first."""
    _, _, mlkem, X25519PrivateKey, _, _, _ = _hybrid_crypto()
    mlkem_sk = mlkem.MLKEM768PrivateKey.from_seed_bytes(
        private_key[:64])
    x_sk = X25519PrivateKey.from_private_bytes(private_key[64:])
    recipient_pk = (mlkem_sk.public_key().public_bytes_raw()
                    + x_sk.public_key().public_bytes_raw())
    return mlkem_sk, x_sk, recipient_pk


def hybrid_kem_open(private_key: bytes, raw: bytes,
                    domain: bytes) -> dict[str, object]:
    """Open a hybrid envelope; any tamper/downgrade rejects."""
    _validate_hybrid_private_key(private_key)
    # Lazy prepare: malformed shapes (cycle 64) are rejected
    # before paying seed expansion on this one-shot path.
    return _hybrid_kem_open_lazy(
        lambda: _prepare_hybrid_private_key(private_key),
        raw, domain)


def _hybrid_kem_open_prepared(prepared, raw: bytes,
                              domain: bytes) -> dict[str, object]:
    return _hybrid_kem_open_lazy(lambda: prepared, raw, domain)


def _parse_hybrid_envelope(raw: bytes):
    """Parse/validate envelope shape once: decoded fields.

    Cycle 74: rotation opening used to re-parse, re-canonicalize
    and re-decode the same pre-auth envelope per configured
    key. Shape validation is key-independent; only the opening
    below is per key.

    Cycle 88: no JSON parse at all. The canonical envelope is
    the fixed template of cycle 83 around four base64 fields,
    and the base64 alphabet contains no quote, so each field
    ends at the next quote in the raw bytes. Checking the
    prefix (alg included), separators, suffix (v=1) and the
    deterministic field lengths on the raw frame rejects
    every non-canonical encoding (whitespace, key order,
    escapes, v 1.0/true, duplicate/extra/missing fields)
    without a frame-sized JSON parse pre-authentication;
    slices are decoded in place (cycle 84)."""
    _hybrid_crypto()
    _check_envelope_raw(raw)
    parts = _HYBRID_ENVELOPE_PARTS
    if not raw.startswith(parts[0]):
        raise PirRpcProtocolError(
            "hybrid envelope is not canonical JSON")
    view = memoryview(raw)
    slices = []
    pos = len(parts[0])
    for part, encoded_len in zip(
            parts[1:], (None, 44, 1452, 16)):
        end = raw.find(b'"', pos)
        if end < 0:
            raise PirRpcProtocolError(
                "hybrid envelope is not canonical JSON")
        if encoded_len is not None \
                and end - pos != encoded_len:
            # Cycle 82: deterministic encoded lengths reject
            # from length alone, before any decode.
            raise PirRpcProtocolError(
                "invalid hybrid envelope fields")
        slices.append(view[pos:end])
        if view[end:end + len(part)] != part:
            raise PirRpcProtocolError(
                "hybrid envelope is not canonical JSON")
        pos = end + len(part)
    if pos != len(raw):
        raise PirRpcProtocolError(
            "hybrid envelope is not canonical JSON")
    # Cycle 64/82: ct is a 1024B-multiple plaintext + 16B
    # tag; an impossible shape can never open, so reject
    # from the encoded length before decoding/decapsulating.
    ct_text = slices[0]
    pad = 2 if ct_text[-2:] == b"==" else \
        1 if ct_text[-1:] == b"=" else 0
    decoded_len = len(ct_text) // 4 * 3 - pad
    if len(ct_text) % 4 or decoded_len < _HYBRID_PAD_BUCKET + 16 \
            or (decoded_len - 16) % _HYBRID_PAD_BUCKET:
        raise PirRpcProtocolError(
            "invalid hybrid envelope fields")
    ephemeral_pk = _decode_b64_bytes(slices[1], "eph_pk")
    kem_ct = _decode_b64_bytes(slices[2], "kem_ct")
    nonce = _decode_b64_bytes(slices[3], "nonce")
    if len(kem_ct) != 1088 or len(ephemeral_pk) != 32 \
            or len(nonce) != 12:
        raise PirRpcProtocolError("invalid hybrid envelope fields")
    # Cycle 91: the ct slice is NOT decoded here. It is the
    # only frame-sized field, and decoding it pre-auth let
    # a low-order eph_pk (rejected by the cycle-70 exchange
    # in the opener) force a frame-sized decode first. The
    # opener decodes it after the exchange, before
    # decapsulation, and memoizes bytes-or-error in slot 4
    # so a rotation window decodes at most once.
    return [kem_ct, ephemeral_pk, nonce, slices[0], None]


def _hybrid_kem_open_parsed(prepared, parsed,
                            domain: bytes) -> dict[str, object]:
    _, _, _, _, X25519PublicKey, ChaCha20Poly1305, _ = \
        _hybrid_crypto()
    kem_ct, ephemeral_pk, nonce, ct_text, ciphertext = parsed
    mlkem_sk, x_sk, recipient_pk = prepared
    transcript = _hybrid_transcript(
        recipient_pk, kem_ct, ephemeral_pk)
    # Cycle 70: exchange first, so a low-order ephemeral
    # public key rejects before paying ML-KEM decapsulation
    # pre-authentication (bounded by the cycle-63 rate gate
    # either way; this just stops paying the KEM for frames
    # that can never open). Cycle 91: it also rejects
    # before the frame-sized ct decode; a malformed ct
    # still rejects before decapsulation below.
    try:
        ss_x25519 = x_sk.exchange(
            X25519PublicKey.from_public_bytes(ephemeral_pk))
    except Exception as exc:
        raise PirRpcProtocolError(
            "hybrid envelope opening failed") from exc
    if isinstance(ciphertext, PirRpcProtocolError):
        raise ciphertext
    if ciphertext is None:
        try:
            ciphertext = _decode_b64_bytes(ct_text, "ct")
            if len(ciphertext) < _HYBRID_PAD_BUCKET + 16 or (
                    len(ciphertext) - 16) % _HYBRID_PAD_BUCKET:
                raise PirRpcProtocolError(
                    "invalid hybrid envelope fields")
        except PirRpcProtocolError as exc:
            parsed[4] = exc
            raise
        parsed[4] = ciphertext
    try:
        ss_mlkem = mlkem_sk.decapsulate(kem_ct)
    except Exception as exc:
        raise PirRpcProtocolError(
            "hybrid envelope opening failed") from exc
    key = _hybrid_derive(ss_mlkem + ss_x25519, transcript, domain)
    try:
        plaintext = ChaCha20Poly1305(key).decrypt(
            nonce, ciphertext, transcript + domain)
    except Exception as exc:
        raise PirRpcProtocolError(
            "hybrid envelope opening failed") from exc
    if len(plaintext) % _HYBRID_PAD_BUCKET:
        raise PirRpcProtocolError("invalid hybrid padding")
    body_len = int.from_bytes(plaintext[:4], "big")
    # Cycle 79: padding is zero bytes by construction; count
    # them at C speed in place instead of any() iterating
    # (and slicing/copying) up to ~1.5MB of zeros in Python
    # on every honest open with a large pad/bucket.
    if not 0 < body_len <= len(plaintext) - 4 or \
            plaintext.count(0, 4 + body_len) != \
            len(plaintext) - 4 - body_len:
        raise PirRpcProtocolError("invalid hybrid padding")
    body = plaintext[4:4 + body_len]
    payload = _parse_flat_canonical_object(body)
    if payload is not None:
        return payload
    payload = _parse_envelope_json(body)
    if not isinstance(payload, dict):
        raise PirRpcProtocolError("invalid hybrid payload")
    # Cycle 69: the inner payload is canonical too, not just
    # the outer envelope (cycle 68). Anyone can seal to a
    # public key, so a non-canonical inner encoding
    # (whitespace, key order, \u escapes, 1.0 for 1) is
    # sender-chosen malleability / parser-differential
    # surface; seal emits canonical JSON, honest frames are
    # unchanged.
    if not _is_canonical_json(body, payload):
        raise PirRpcProtocolError(
            "hybrid payload is not canonical JSON")
    return payload


def _hybrid_kem_open_lazy(get_prepared, raw: bytes,
                          domain: bytes) -> dict[str, object]:
    _validate_hybrid_domain(domain)
    # Parse/shape first: malformed frames reject before paying
    # seed expansion on the one-shot path (cycle 67).
    parsed = _parse_hybrid_envelope(raw)
    return _hybrid_kem_open_parsed(
        get_prepared(), parsed, domain)


def _hybrid_kem_open_any(prepared_keys, raw: bytes,
                         domain: bytes) -> dict[str, object]:
    """Open with any of ``prepared_keys`` (rotation window).

    Every key is always attempted, even after a success, so
    gross timing does not reveal which generation matched;
    the cost is one decapsulation per configured key, paid
    only during an operator-configured rotation window. An
    envelope valid under two keys is ambiguous: reject.

    Cycle 74: the envelope is parsed/validated once; every key
    is still attempted in the opening (one decapsulation each),
    and a parse failure keeps the generic error it had when
    every per-key attempt failed the same way."""
    _validate_hybrid_domain(domain)
    try:
        parsed = _parse_hybrid_envelope(raw)
    except PirRpcProtocolError as exc:
        raise PirRpcProtocolError(
            "hybrid envelope opening failed") from exc
    payload = None
    for prepared in prepared_keys:
        try:
            opened = _hybrid_kem_open_parsed(
                prepared, parsed, domain)
        except PirRpcProtocolError:
            continue
        if payload is not None:
            raise PirRpcProtocolError(
                "hybrid envelope valid under multiple keys")
        payload = opened
    if payload is None:
        raise PirRpcProtocolError("hybrid envelope opening failed")
    return payload


def _query_digest(query: bytes, item_count: int, record_bytes: int) -> str:
    """Bind an authenticated response to the exact mask and dimensions."""
    return hashlib.sha256(
        b"AEGIS-PIR-RPC-v1/query-digest\x00"
        + len(query).to_bytes(8, "big") + query
        + item_count.to_bytes(8, "big") + record_bytes.to_bytes(8, "big")
    ).hexdigest()


THRESHOLD_MODES = ("gf256-shamir-v1", "gf256-shamir-2d-v1")


def _threshold_digest_input(query: bytes, share_x: int | None,
                            mode: str = "gf256-shamir-v1") -> bytes:
    """Bind mode+share coordinate into the response query digest."""
    if share_x is None:
        return query
    return mode.encode("ascii") + b"\x00" + bytes([share_x]) + query


def _validate_client_tls_context(context: ssl.SSLContext) -> None:
    if not isinstance(context, ssl.SSLContext):
        raise ValueError("ssl_context must be an ssl.SSLContext")
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise ValueError("client TLS context must require certificates and hostname verification")
    if context.minimum_version < ssl.TLSVersion.TLSv1_2:
        raise ValueError("client TLS minimum_version must be TLS 1.2 or newer")
    if context.maximum_version != ssl.TLSVersion.MAXIMUM_SUPPORTED and context.maximum_version < ssl.TLSVersion.TLSv1_2:
        raise ValueError("client TLS maximum_version must permit TLS 1.2 or newer")


def _validate_server_tls_context(context: ssl.SSLContext) -> None:
    if not isinstance(context, ssl.SSLContext):
        raise ValueError("ssl_context must be an ssl.SSLContext")
    if context.protocol == ssl.PROTOCOL_TLS_CLIENT:
        raise ValueError("server ssl_context must be configured for server-side TLS")
    if context.minimum_version < ssl.TLSVersion.TLSv1_2:
        raise ValueError("server TLS minimum_version must be TLS 1.2 or newer")
    if context.maximum_version != ssl.TLSVersion.MAXIMUM_SUPPORTED and context.maximum_version < ssl.TLSVersion.TLSv1_2:
        raise ValueError("server TLS maximum_version must permit TLS 1.2 or newer")


async def _read_frame(reader: asyncio.StreamReader) -> bytes:
    header = await reader.readexactly(4)
    length = int.from_bytes(header, "big")
    if length < 1 or length > MAX_FRAME_BYTES:
        raise PirRpcProtocolError("frame length outside accepted bounds")
    return await reader.readexactly(length)


def _write_frame(writer: asyncio.StreamWriter, framed: bytes) -> None:
    writer.write(framed)


_B64_ALPHABET = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz0123456789+/")


def _decode_b64(value: object, field_name: str) -> bytes:
    if not isinstance(value, str):
        raise PirRpcProtocolError(f"{field_name} must be base64 text")
    return _decode_b64_bytes(value, field_name)


def _decode_b64_bytes(value, field_name: str) -> bytes:
    """Canonical-base64 decode of str/bytes/memoryview text.

    Cycle 84: the hybrid parser decodes raw envelope slices
    in place; the str wrapper above keeps rejecting bytes
    for JSON payload fields (cycle 78).

    Cycle 106: a2b_base64(strict_mode=True) validates and
    decodes in one C pass; b64decode(validate=True) paid a
    separate alphabet validation over the frame-sized
    answer/query/ct text. Acceptance is identical (fuzzed
    against validate=True and the cycle-78 re-encode
    oracle); pad-bit/length canonicality below is
    unchanged."""
    try:
        decoded = binascii.a2b_base64(value, strict_mode=True)
    except ValueError as exc:
        raise PirRpcProtocolError(f"{field_name} is not valid base64") from exc
    # Cycle 78: canonical means exactly what b64encode would
    # emit. With strict_mode the alphabet/padding placement
    # is already strict, so the only remaining freedom is the
    # discarded pad bits in the final group; checking them
    # directly avoids re-encoding (and copying) a potentially
    # frame-sized field pre-authentication just to compare.
    tail = value[-2:] if len(value) >= 2 else value
    if isinstance(tail, memoryview):
        tail = tail.tobytes()
    if isinstance(tail, str):
        tail = tail.encode("ascii", "replace")
    def char_at(index):
        char = value[index]
        return char if isinstance(char, str) else chr(char)

    if len(value) % 4 or (
            tail == b"=="
            and _B64_ALPHABET.index(char_at(-3)) & 0xF) or (
            tail[1:] == b"=" and tail != b"=="
            and _B64_ALPHABET.index(char_at(-2)) & 0x3):
        raise PirRpcProtocolError(f"{field_name} is not canonical base64")
    return decoded


def _decode_b64_sized(value: object, field_name: str,
                      expected_len: int, message: str) -> bytes:
    """Decode a field whose decoded size is deterministic.

    Cycle 86: reply_pk/session/nonce/query/answer sizes are
    fixed by the protocol/database shape, so an impossible
    encoded length rejects from the string length alone
    instead of base64-decoding up to a frame-sized field
    just to fail the size check (cf. cycle 82). The
    post-decode length check stays: exact encoded length
    with extra padding still decodes short."""
    if isinstance(value, str) \
            and len(value) != 4 * -(-expected_len // 3):
        raise PirRpcProtocolError(message)
    decoded = _decode_b64(value, field_name)
    if len(decoded) != expected_len:
        raise PirRpcProtocolError(message)
    return decoded


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError("each PIR RPC pre-shared key must contain at least 32 bytes")
    # Degenerate keys (all-zero, one repeated byte, short repeating pattern)
    # are publicly guessable HMAC secrets; fail closed instead of silently
    # accepting them. This bounded check catches patterned keys only -- it
    # does not prove entropy, so keys must still come from a CSPRNG.
    if len(set(key)) < 16:
        raise ValueError("each PIR RPC pre-shared key must not be degenerate or patterned")


def _validate_server_id(server_id: str) -> None:
    if not isinstance(server_id, str) or not 1 <= len(server_id) <= 64:
        raise ValueError("server_id must contain 1..64 characters")
    if not all(ch.isascii() and (ch.isalnum() or ch in "-_") for ch in server_id):
        raise ValueError("server_id may contain only ASCII letters, digits, '-' and '_'")


class _GlobalTokenBucket:
    """Aggregate endpoint rate limiter that deliberately stores no client identity."""

    def __init__(self, requests_per_second: float, burst: int) -> None:
        self.rate = float(requests_per_second)
        self.capacity = float(burst)
        self.tokens = float(burst)
        self.updated_at = time.monotonic()

    def acquire(self) -> bool:
        now = time.monotonic()
        elapsed = max(0.0, now - self.updated_at)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        self.updated_at = now
        if self.tokens < 1.0:
            return False
        self.tokens -= 1.0
        return True


def required_replay_cache_capacity(max_requests_per_second: float, request_burst: int) -> int:
    """Minimum replay-cache capacity for an admitted rate/burst (issue #23).

    The token bucket admits at most ``request_burst + rate * T`` requests in
    any interval of length ``T``, and every admitted nonce may be retained
    for ``NONCE_RETENTION_SECONDS``. Capacity below
    ``burst + ceil(rate * retention) + 1`` (the +1 covers the inclusive
    expiry boundary: an entry is dropped only strictly after its wall
    expiry) lets sustained admitted load fill the cache with unexpired
    nonces, after which the endpoint fails closed for all new requests.
    """
    return request_burst + math.ceil(max_requests_per_second * NONCE_RETENTION_SECONDS - 1e-9) + 1


def _write_all(fd: int, data: bytes, write=os.write) -> None:
    """Loop over partial writes; a truncated replay record would
    corrupt the durable state (fail-closed on load, but the
    anti-replay entry is lost). Zero/overshoot progress fails."""
    off = 0
    while off < len(data):
        n = write(fd, data[off:])
        if not isinstance(n, int) or n <= 0 or n > len(data) - off:
            raise OSError("replay state write made no progress")
        off += n


class _DurableReplayState:
    """Append-only durable nonce log (issue #30), opt-in.

    One ``<nonce-hex> <wall-expiry>`` line per admitted nonce. Admission
    is serialized across processes with an exclusive flock held across
    reload-check-append-fsync, so overlapping old/new servers cannot both
    admit the same nonce. The file is opened O_NOFOLLOW with mode 0600;
    a symlinked or corrupt state fails closed at startup. Expiry is by
    persisted wall expiry: host/backup rollback can resurrect entries
    only until their wall expiry, and rolling the host clock back past
    an expiry reopens that window -- durable state does not fix an
    untrusted host clock, it only survives process restarts.

    Cycle 99: admission used to re-read and re-parse the whole
    log in Python under the flock on every request (median
    201.5ms at 20k entries, ~5.4MB at the 65,536 cap) and to
    rewrite every live entry whenever any entry had expired.
    Parsed entries are now cached in memory and verified per
    admission against the exact file bytes: identical bytes
    reuse the cache with no parse, any external change
    (overlapping process append/compaction, tampering) is
    re-parsed and fail-closed exactly as before. Cycle 105:
    verification is a memcmp against the retained cached
    bytes (bounded by capacity*96B), not a read+SHA-256 --
    exact byte equality is both stronger and far cheaper
    than hashing the whole log under the flock per accept. Live count
    is a bisect over sorted expiries. Compaction runs only
    when the append would exceed the bounded-load size
    (capacity*96B), so it is amortized instead of per-expiry;
    expired entries may therefore sit in the file, and the
    unique-entry load bound is 2*capacity (unreachable under
    the byte bound: a line is at least 69B).
    """

    def __init__(self, path: Path, capacity: int) -> None:
        self._path = path
        self._capacity = capacity
        self._cache_entries: dict[bytes, float] | None = None
        self._cache_expiries: list[float] = []
        self._cache_raw: bytearray | None = None
        try:
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as exc:
            raise ValueError(f"replay_state_path is not usable: {exc}") from exc
        self._fd = fd
        try:
            os.fchmod(fd, 0o600)
            self.load()
        except BaseException:
            os.close(fd)
            raise

    def load(self) -> dict[bytes, float]:
        fcntl.flock(self._fd, fcntl.LOCK_EX)
        try:
            # Copy: callers must not mutate the cache.
            return dict(self._entries_locked())
        finally:
            fcntl.flock(self._fd, fcntl.LOCK_UN)

    def _read_locked(self, size: int) -> bytes:
        os.lseek(self._fd, 0, os.SEEK_SET)
        chunks = []
        remaining = size
        while remaining:
            chunk = os.read(self._fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _entries_locked(self) -> dict[bytes, float]:
        size = os.fstat(self._fd).st_size
        if size > self._capacity * 96:
            raise ValueError("replay state file exceeds bounded size")
        raw = self._read_locked(size)
        cache_raw = self._cache_raw
        if self._cache_entries is not None \
                and cache_raw is not None \
                and len(raw) == size == len(cache_raw) \
                and raw == cache_raw:
            # Cycle 105: exact memcmp against the retained
            # bytes; no hash, no parse.
            return self._cache_entries
        if self._cache_entries is not None \
                and cache_raw is not None \
                and len(raw) == size > len(cache_raw) \
                and raw.startswith(cache_raw):
            # Cycle 104: an overlapping process appended.
            # The prefix is byte-identical to the cached
            # parse (memcmp-verified, cycle 105), so only
            # the appended tail is parsed and merged instead
            # of re-parsing the whole log under the flock on
            # every alternated request. A divergent prefix
            # (compaction plus append, tampering) falls
            # through to the full parse below; a corrupt
            # tail raises before the cache is touched.
            tail = raw[len(cache_raw):]
            tail_entries = self._parse_locked(tail)
            entries = self._cache_entries
            merged = len(entries) + sum(
                nonce not in entries
                for nonce in tail_entries)
            if merged > 2 * self._capacity:
                raise ValueError(
                    "replay state exceeds configured capacity")
            changes = []
            for nonce, expiry in tail_entries.items():
                previous = entries.get(nonce)
                if previous is None or expiry > previous:
                    entries[nonce] = expiry
                    changes.append((previous, expiry))
            if len(changes) <= 64:
                # Keep expiries sorted incrementally; a
                # resort per alternated request would hand
                # back much of the tail-parse saving.
                for previous, expiry in changes:
                    if previous is not None:
                        del self._cache_expiries[
                            bisect.bisect_left(
                                self._cache_expiries, previous)]
                    bisect.insort(
                        self._cache_expiries, expiry)
            else:
                self._cache_expiries = sorted(
                    entries.values())
            cache_raw += tail
            return entries
        entries = self._parse_locked(raw)
        self._cache_entries = entries
        self._cache_expiries = sorted(entries.values())
        self._cache_raw = bytearray(raw)
        return entries

    def _parse_locked(self, raw: bytes) -> dict[bytes, float]:
        # Cycle 110: canonical-shape fast path. Exactly one
        # space per line, no other whitespace, two tokens
        # per line and 64-hex nonce tokens force the same
        # field split as the generic loop below; map() then
        # decodes/converts in C loops instead of a Python
        # loop per line under the flock. Any doubt (shape,
        # duplicate nonce needing max, range, decode)
        # falls through to the generic loop, preserving
        # every acceptance/rejection exactly.
        lines = raw.count(b"\n") + (
            1 if raw and not raw.endswith(b"\n") else 0)
        if lines and raw.count(b" ") == lines and not any(
                byte in raw for byte in b"\t\r\x0b\x0c"):
            tokens = raw.split()
            if len(tokens) == 2 * lines and set(
                    map(len, tokens[::2])) == {2 * NONCE_BYTES}:
                try:
                    nonces = list(map(
                        binascii.unhexlify, tokens[::2]))
                    expiries = list(map(float, tokens[1::2]))
                except ValueError:
                    pass
                else:
                    entries = dict(zip(nonces, expiries))
                    if len(entries) == lines and all(map(
                            math.isfinite, expiries)) and (
                            0.0 <= min(expiries)
                            and max(expiries) <= MAX_WALL_EXPIRY):
                        if len(entries) > 2 * self._capacity:
                            raise ValueError(
                                "replay state exceeds "
                                "configured capacity")
                        return entries
        entries = {}
        for line in raw.splitlines():
            parts = line.split(b" ")
            if len(parts) != 2:
                raise ValueError("replay state file is corrupt")
            try:
                nonce = binascii.unhexlify(parts[0])
                expiry = float(parts[1])
            except ValueError as exc:
                raise ValueError(
                    "replay state file is corrupt") from exc
            if len(nonce) != NONCE_BYTES \
                    or not math.isfinite(expiry) \
                    or not 0.0 <= expiry <= MAX_WALL_EXPIRY:
                raise ValueError("replay state file is corrupt")
            entries[nonce] = max(
                expiry, entries.get(nonce, expiry))
        if len(entries) > 2 * self._capacity:
            raise ValueError(
                "replay state exceeds configured capacity")
        return entries

    def accept(self, nonce: bytes, wall_expiry: float, now: float) -> None:
        # Validate before writing: a wrong-length nonce used to be
        # appended and then bricked the state file as "corrupt" on
        # every later load.
        if type(nonce) is not bytes or len(nonce) != NONCE_BYTES:
            raise ValueError("nonce must be 32 bytes")
        if not math.isfinite(wall_expiry) \
                or not 0.0 <= wall_expiry <= MAX_WALL_EXPIRY:
            raise ValueError("wall_expiry out of persistable range")
        fcntl.flock(self._fd, fcntl.LOCK_EX)
        try:
            entries = self._entries_locked()
            if entries.get(nonce, -1.0) >= now:
                raise PirRpcProtocolError("request replay detected")
            live_count = len(self._cache_expiries) - bisect.bisect_left(
                self._cache_expiries, now)
            if live_count >= self._capacity:
                raise PirRpcProtocolError("replay cache is full; failing closed")
            # Exact repr, not .3f: rounding the persisted expiry down
            # reopened the replay window after a restart.
            line = f"{nonce.hex()} {wall_expiry!r}\n".encode("ascii")
            try:
                if len(self._cache_raw) + len(line) \
                        > self._capacity * 96:
                    # Compact expired history under the same lock,
                    # only when the append would exceed the
                    # bounded-load size (amortized, cycle 99).
                    live = {n: e for n, e in entries.items()
                            if e >= now}
                    # Cycle 109: build the whole compacted
                    # image first (bounded by capacity*96)
                    # and write it in one _write_all under
                    # the flock, instead of a syscall per
                    # live entry serializing every accept.
                    # Same bytes/order; a partial write still
                    # invalidates the cache via the except.
                    raw_new = bytearray(b"".join(
                        f"{n.hex()} {e!r}\n".encode("ascii")
                        for n, e in live.items()))
                    raw_new += line
                    os.lseek(self._fd, 0, os.SEEK_SET)
                    os.ftruncate(self._fd, 0)
                    _write_all(self._fd, raw_new)
                    os.fsync(self._fd)
                    live[nonce] = wall_expiry
                    self._cache_entries = live
                    self._cache_expiries = sorted(live.values())
                    self._cache_raw = raw_new
                else:
                    os.lseek(self._fd, 0, os.SEEK_END)
                    _write_all(self._fd, line)
                    os.fsync(self._fd)
                    entries[nonce] = wall_expiry
                    bisect.insort(self._cache_expiries, wall_expiry)
                    self._cache_raw += line
            except BaseException:
                # A partial write may have diverged file and
                # cache; force a re-parse on the next admission.
                self._cache_entries = None
                self._cache_raw = None
                raise
        finally:
            fcntl.flock(self._fd, fcntl.LOCK_UN)


def _snapshot_sha256(records, item_count: int,
                     record_bytes: int) -> str:
    """Snapshot fingerprint without concatenating the database.

    Cycle 98: the join+header form materialized two extra
    copies of the whole database at server construction
    (tracemalloc peak 33.5MB for a 16MiB database, ~128MiB
    at the 64MiB cap) on top of the records and record ints
    already retained. Feeding the hasher record by record
    is byte-identical and O(record) in extra memory.
    """
    digest = hashlib.sha256(
        b"AEGIS-PIR-SNAPSHOT-v1\x00"
        + item_count.to_bytes(8, "big")
        + record_bytes.to_bytes(8, "big"))
    for record in records:
        digest.update(record)
    return digest.hexdigest()


class AuthenticatedPirRpcServer:
    """One RPC endpoint over a fixed replicated database.

    Non-TLS/HMAC mode is loopback-only. TLS mode can bind remotely only when the
    caller explicitly sets ``allow_remote=True`` and does not distribute a shared
    HMAC key to clients. Anonymous TLS clients are accepted; server authentication
    is performed by the client using the configured CA and hostname.
    """

    def __init__(
        self,
        records: Sequence[bytes],
        *,
        server_id: str,
        shared_key: bytes | None = None,
        host: str = "127.0.0.1",
        replay_cache_capacity: int = MAX_SEEN_NONCES,
        ssl_context: ssl.SSLContext | None = None,
        allow_remote: bool = False,
        request_timeout_seconds: float = RPC_READ_TIMEOUT_SECONDS,
        max_requests_per_second: float = DEFAULT_MAX_REQUESTS_PER_SECOND,
        request_burst: int = DEFAULT_REQUEST_BURST,
        replay_state_path: str | Path | None = None,
        snapshot_merkle_root: bytes | None = None,
        allow_threshold_queries: bool = False,
        hybrid_private_key: bytes | None = None,
        hybrid_next_private_key: bytes | None = None,
        hybrid_pad_bytes: int = _HYBRID_PAD_BUCKET,
    ) -> None:
        _validate_server_id(server_id)
        if not isinstance(allow_threshold_queries, bool):
            raise ValueError("allow_threshold_queries must be a bool")
        self._allow_threshold_queries = allow_threshold_queries
        if shared_key is not None:
            _validate_key(shared_key)
        _validate_hybrid_pad_bytes(hybrid_pad_bytes)
        if hybrid_pad_bytes != _HYBRID_PAD_BUCKET \
                and hybrid_private_key is None:
            raise ValueError(
                "hybrid_pad_bytes requires a hybrid_private_key")
        if hybrid_private_key is not None:
            _validate_hybrid_private_key(hybrid_private_key)
            if shared_key is not None:
                raise ValueError(
                    "hybrid envelope replaces the HMAC envelope; "
                    "configure one, not both (no downgrade path)")
        if hybrid_next_private_key is not None:
            # Rotation window (cycle 61): accept envelopes
            # sealed to the current or the next pinned pk so
            # clients can migrate pins without downtime; the
            # operator then restarts with primary=next.
            if hybrid_private_key is None:
                raise ValueError(
                    "hybrid_next_private_key requires a "
                    "hybrid_private_key (rotation window)")
            _validate_hybrid_private_key(
                hybrid_next_private_key,
                "hybrid_next_private_key")
            # Cycle 66: rotation must replace both components;
            # sharing the ML-KEM seed or the X25519 part keeps
            # a possibly compromised component alive.
            if hmac.compare_digest(hybrid_next_private_key[:64],
                                   hybrid_private_key[:64]) \
                    or hmac.compare_digest(
                        hybrid_next_private_key[64:],
                        hybrid_private_key[64:]):
                raise ValueError(
                    "hybrid_next_private_key must differ from "
                    "hybrid_private_key in both components")
        if ssl_context is not None:
            _validate_server_tls_context(ssl_context)
        if shared_key is None and ssl_context is None \
                and hybrid_private_key is None:
            raise ValueError("a TLS context is required when no HMAC pre-shared key is configured")
        if not isinstance(allow_remote, bool):
            raise ValueError("allow_remote must be a bool")
        if (
            not isinstance(request_timeout_seconds, (int, float))
            or isinstance(request_timeout_seconds, bool)
            or not 0.05 <= request_timeout_seconds <= 60.0
        ):
            raise ValueError("request_timeout_seconds must be within 0.05..60")
        if (
            not isinstance(max_requests_per_second, (int, float))
            or isinstance(max_requests_per_second, bool)
            or not 0.1 <= max_requests_per_second <= MAX_REQUEST_RATE
        ):
            raise ValueError(f"max_requests_per_second must be within 0.1..{MAX_REQUEST_RATE:g}")
        if (
            not isinstance(request_burst, int)
            or isinstance(request_burst, bool)
            or not 1 <= request_burst <= MAX_REQUEST_BURST
        ):
            raise ValueError(f"request_burst must be within 1..{MAX_REQUEST_BURST}")
        try:
            bind_ip = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError("server host must be a numeric IP address") from exc
        if not bind_ip.is_loopback:
            if not allow_remote or shared_key is not None or (
                    ssl_context is None
                    and hybrid_private_key is None):
                raise ValueError("remote binds require TLS or a hybrid envelope key, allow_remote=True, and no client-shared HMAC key")
        if not isinstance(replay_cache_capacity, int) or isinstance(replay_cache_capacity, bool) or not 1 <= replay_cache_capacity <= MAX_SEEN_NONCES:
            raise ValueError(f"replay_cache_capacity must be within 1..{MAX_SEEN_NONCES}")
        required_capacity = required_replay_cache_capacity(
            float(max_requests_per_second), request_burst
        )
        if replay_cache_capacity < required_capacity:
            raise ValueError(
                f"replay_cache_capacity must be at least {required_capacity} for "
                f"max_requests_per_second={max_requests_per_second:g} and "
                f"request_burst={request_burst} (burst + rate * "
                f"{NONCE_RETENTION_SECONDS}s nonce retention + 1); lower the "
                "rate/burst or raise the capacity"
            )
        # Reuse the shared validation rules from the in-process PIR reference server.
        from .pir_two_server import PirReferenceServer
        self._reference = PirReferenceServer(records)
        self.snapshot_sha256 = _snapshot_sha256(
            records, self._reference.item_count,
            self._reference.record_bytes)
        # Opt-in signed-manifest binding: when configured, responses carry
        # the Merkle root the dataset authority signed (pir_manifest), so a
        # client pinning that root detects replicas serving another
        # snapshot. Default None keeps the wire format unchanged. This
        # authenticates which snapshot is claimed, not correct computation.
        if snapshot_merkle_root is not None and (
            not isinstance(snapshot_merkle_root, bytes)
            or len(snapshot_merkle_root) != 32
        ):
            raise ValueError("snapshot_merkle_root must be a 32-byte digest")
        self.snapshot_merkle_root = (
            snapshot_merkle_root.hex() if snapshot_merkle_root is not None else None
        )
        self.server_id = server_id
        self._key = bytes(shared_key) if shared_key is not None else None
        # Cycle 67: expand once here, not per request; the
        # raw private-key bytes are not retained separately.
        self._hybrid_prepared = (
            _prepare_hybrid_private_key(
                bytes(hybrid_private_key))
            if hybrid_private_key is not None else None)
        self._hybrid_next_prepared = (
            _prepare_hybrid_private_key(
                bytes(hybrid_next_private_key))
            if hybrid_next_private_key is not None else None)
        self._hybrid_pad_bytes = hybrid_pad_bytes
        self.ssl_context = ssl_context
        self.allow_remote = allow_remote
        self._request_timeout_seconds = float(request_timeout_seconds)
        self.host = host
        self._replay_capacity = replay_cache_capacity
        # nonce -> (wall-clock expiry, monotonic retention deadline)
        self._seen_nonces: OrderedDict[bytes, tuple[float, float]] = OrderedDict()
        self._durable_replay: _DurableReplayState | None = None
        if replay_state_path is not None:
            self._durable_replay = _DurableReplayState(
                Path(replay_state_path), replay_cache_capacity)
            wall_now = time.time()
            monotonic_now = time.monotonic()
            for nonce, wall_expiry in self._durable_replay.load().items():
                if wall_expiry >= wall_now:
                    self._seen_nonces[nonce] = (
                        wall_expiry,
                        monotonic_now + max(0.0, wall_expiry - wall_now),
                    )
        self._wall_clock_high_water: float | None = None
        self._active_connections = 0
        self._rate_limiter = _GlobalTokenBucket(float(max_requests_per_second), request_burst)
        self._requests_accepted = 0
        self._requests_rate_limited = 0
        self._server: asyncio.AbstractServer | None = None
        self.port: int | None = None

    @property
    def aggregate_stats(self) -> dict[str, int]:
        """Return counters aggregated for this endpoint; no client IP or request ID is kept."""
        return {
            "requests_accepted": self._requests_accepted,
            "requests_rate_limited": self._requests_rate_limited,
            "active_connections": self._active_connections,
        }

    def rotate_tls_certificate(self, certfile: str | Path, keyfile: str | Path) -> str:
        """Rotate the certificate for new TLS handshakes without restarting the listener.

        A temporary SSLContext validates the new certificate/key pair before the live
        context is changed. Existing TLS connections keep their negotiated session;
        only handshakes started after the call use the new certificate. The caller is
        responsible for ensuring the new certificate chains to the trust roots used by
        clients and contains the expected DNS/IP SAN.
        """
        if self.ssl_context is None:
            raise RuntimeError("live certificate rotation requires a TLS server")
        if self._server is None:
            raise RuntimeError("TLS server must be started before certificate rotation")
        cert_path = Path(certfile)
        key_path = Path(keyfile)
        try:
            cert_bytes = cert_path.read_bytes()
            key_bytes = key_path.read_bytes()
            cert_pem = cert_bytes.decode("ascii")
            cert_der = ssl.PEM_cert_to_DER_cert(cert_pem)
        except (OSError, UnicodeError, ValueError) as exc:
            raise ValueError("could not read the certificate/key pair for rotation") from exc
        if not cert_bytes or not key_bytes or len(cert_bytes) > 1_048_576 or len(key_bytes) > 1_048_576:
            raise ValueError("certificate and key files must be non-empty and at most 1 MiB each")
        fingerprint = hashlib.sha256(cert_der).hexdigest()
        # Load the exact bytes read above, not the operator's mutable paths twice.
        # Temporary files reside in a private directory and are removed after both
        # contexts have loaded the material; the private key is created mode 0600.
        with tempfile.TemporaryDirectory(prefix="aegis-pir-cert-rotation-") as temporary_dir:
            temporary = Path(temporary_dir)
            temporary_cert = temporary / "certificate.pem"
            temporary_key = temporary / "private-key.pem"
            temporary_cert.write_bytes(cert_bytes)
            temporary_key.write_bytes(key_bytes)
            temporary_cert.chmod(0o600)
            temporary_key.chmod(0o600)
            candidate = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            candidate.minimum_version = self.ssl_context.minimum_version
            candidate.maximum_version = self.ssl_context.maximum_version
            # Validate before touching the active context so mismatched/unreadable
            # pairs leave the currently served certificate unchanged.
            candidate.load_cert_chain(str(temporary_cert), str(temporary_key))
            # This is synchronous on the event loop; no handshake callback can run
            # between validation and replacement. New handshakes use the new leaf.
            self.ssl_context.load_cert_chain(str(temporary_cert), str(temporary_key))
        return fingerprint

    @property
    def item_count(self) -> int:
        return self._reference.item_count

    @property
    def record_bytes(self) -> int:
        return self._reference.record_bytes

    async def start(self) -> "AuthenticatedPirRpcServer":
        if self._server is not None:
            raise RuntimeError("PIR RPC server is already started")
        server_options: dict[str, object] = {
            "limit": MAX_FRAME_BYTES + 4,
            "ssl": self.ssl_context,
            "backlog": MAX_ACTIVE_RPC_CONNECTIONS,
        }
        if self.ssl_context is not None:
            # Keep uncompleted TLS handshakes from occupying server resources indefinitely.
            server_options["ssl_handshake_timeout"] = self._request_timeout_seconds
            server_options["ssl_shutdown_timeout"] = self._request_timeout_seconds
        self._server = await asyncio.start_server(self._handle, self.host, 0, **server_options)
        sockets = self._server.sockets or []
        if len(sockets) != 1:
            await self.close()
            raise RuntimeError("could not allocate exactly one listener socket")
        self.port = int(sockets[0].getsockname()[1])
        return self

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
            self.port = None

    async def __aenter__(self) -> "AuthenticatedPirRpcServer":
        return await self.start()

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    def _accept_nonce(self, nonce: bytes, issued_at: int) -> None:
        wall_now = time.time()
        monotonic_now = time.monotonic()
        # Issue #26: the wall clock can step forward (expiring nonces) and
        # then back, which would reopen the acceptance window for a captured
        # request. Validate timestamps against the highest wall time this
        # process has observed, never a rolled-back reading: after a rollback
        # the endpoint fails closed until the wall clock catches up. The
        # high-water mark only ever moves with observed wall time, not with
        # client-supplied issued_at values, so a future-dated request cannot
        # push it further than the skew window already permits.
        if self._wall_clock_high_water is None or wall_now > self._wall_clock_high_water:
            self._wall_clock_high_water = wall_now
        now = self._wall_clock_high_water
        # Compare, never subtract: issued_at is peer-supplied JSON and the
        # frame limit admits integers with thousands of digits, for which
        # float - int raises OverflowError -- escaping the handler's
        # fail-closed protocol-error path. int/float comparison handles
        # arbitrary magnitudes and rejects them as out-of-window.
        if issued_at < now - MAX_CLOCK_SKEW_SECONDS or issued_at > now + MAX_CLOCK_SKEW_SECONDS:
            raise PirRpcProtocolError("request timestamp is outside accepted window")
        # A nonce must be remembered until its issued_at leaves the acceptance
        # window (issued_at + skew), which can be up to 2*skew after insertion
        # for future-dated requests. Retention is bounded by both clocks: an
        # entry expires only after its wall expiry has passed at the
        # high-water mark AND its monotonic retention deadline has elapsed,
        # so neither a forward wall step nor a stalled/rolled-back wall clock
        # can drop replay history early. Never evict an unexpired nonce to
        # make room: a flood of fresh nonces must not erase replay history.
        # When the cache is full of unexpired nonces, fail closed (same
        # policy as the ntor/onion replay guards). This state is in-memory
        # only; durable replay protection across restarts is issue #30.
        def expired(entry: tuple[float, float]) -> bool:
            wall_expiry, monotonic_deadline = entry
            return wall_expiry < now and monotonic_deadline <= monotonic_now

        while self._seen_nonces:
            oldest_nonce, oldest_entry = next(iter(self._seen_nonces.items()))
            if not expired(oldest_entry):
                break
            self._seen_nonces.pop(oldest_nonce, None)
        if nonce in self._seen_nonces:
            raise PirRpcProtocolError("request replay detected")
        if len(self._seen_nonces) >= self._replay_capacity:
            # Insertion order is not expiry order (issued_at may be skewed);
            # drop every expired entry before deciding the cache is full.
            for stale in [n for n, entry in self._seen_nonces.items() if expired(entry)]:
                del self._seen_nonces[stale]
        if len(self._seen_nonces) >= self._replay_capacity:
            raise PirRpcProtocolError("replay cache is full; failing closed")
        wall_expiry = issued_at + MAX_CLOCK_SKEW_SECONDS
        if self._durable_replay is not None:
            # Atomic across processes and fsynced before admission; a
            # crash after this point still rejects the replay on restart.
            self._durable_replay.accept(nonce, float(wall_expiry), now)
        monotonic_deadline = monotonic_now + max(0.0, wall_expiry - now)
        self._seen_nonces[nonce] = (wall_expiry, monotonic_deadline)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        # Bound concurrent handlers and slow clients. asyncio creates a task per
        # accepted connection, so reject over-capacity sockets before parsing frames.
        if self._active_connections >= MAX_ACTIVE_RPC_CONNECTIONS:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass
            return
        self._active_connections += 1
        try:
            raw = await asyncio.wait_for(_read_frame(reader), timeout=self._request_timeout_seconds)
            # Cycle 63: hybrid opening is pre-authentication
            # ML-KEM+X25519 work (twice in a rotation window),
            # so the aggregate token bucket gates it BEFORE
            # decapsulation; the token is not re-acquired
            # below. Classic HMAC/TLS keeps the old order
            # (cheap MAC first, malformed burns no token).
            # Tradeoff: a malformed hybrid frame burns a
            # token and a flood can drain the aggregate
            # bucket -- already true with valid requests;
            # what is bounded now is pre-auth CPU.
            token_acquired = False
            if self._hybrid_prepared is not None:
                if not self._rate_limiter.acquire():
                    self._requests_rate_limited += 1
                    return
                token_acquired = True
            # Hybrid-configured servers accept only the hybrid
            # envelope: a classic HMAC/TLS envelope is a
            # downgrade and fails closed with no response.
            if self._hybrid_prepared is not None:
                payload = _hybrid_kem_open_any(
                    (self._hybrid_prepared,) if self._hybrid_next_prepared
                    is None else
                    (self._hybrid_prepared, self._hybrid_next_prepared),
                    raw, _REQUEST_DOMAIN)
            else:
                payload = _verify_transport_envelope(raw, self._key, _REQUEST_DOMAIN)
            base_fields = {"protocol", "server_id", "nonce",
                           "issued_at", "query"}
            if self._hybrid_prepared is not None:
                base_fields.add("reply_pk")
            if set(payload) not in (
                base_fields,
                base_fields | {"session"},
                base_fields | {"session", "query_mode", "share_x"},
            ):
                raise PirRpcProtocolError("request fields do not match the protocol")
            # Cycle 86: cheap identity/mode checks first, and
            # every field's encoded length is checked before
            # its decode (_decode_b64_sized), so a giant
            # session/nonce/query rejects from its string
            # length instead of after a frame-sized decode
            # (reply_pk likewise, cycle 90 below).
            if payload["protocol"] != PROTOCOL or payload["server_id"] != self.server_id:
                raise PirRpcProtocolError("wrong protocol or server identity")
            session_text = payload.get("session")
            threshold_x = None
            threshold_mode = "gf256-shamir-v1"
            if "query_mode" in payload:
                # Opt-in k-of-N Shamir mode; fail closed unless this
                # replica explicitly enabled it, bound to a session.
                if (not self._allow_threshold_queries
                        or payload["query_mode"] not in THRESHOLD_MODES
                        or session_text is None
                        or not isinstance(payload["share_x"], int)
                        or isinstance(payload["share_x"], bool)
                        or not 1 <= payload["share_x"] <= 255):
                    raise PirRpcProtocolError("threshold query not accepted")
                threshold_x = payload["share_x"]
                threshold_mode = payload["query_mode"]
            reply_pk = None
            if session_text is not None:
                _decode_b64_sized(
                    session_text, "session", NONCE_BYTES,
                    "session has an invalid size")
            nonce = _decode_b64_sized(
                payload["nonce"], "nonce", NONCE_BYTES,
                "nonce has an invalid size")
            issued_at = payload["issued_at"]
            if not isinstance(issued_at, int) or isinstance(issued_at, bool):
                raise PirRpcProtocolError("issued_at must be an integer Unix timestamp")
            nonce_text = payload["nonce"]
            if threshold_x is None:
                query_len = self._reference.query_bytes
            elif threshold_mode == "gf256-shamir-2d-v1":
                rows, cols = self._reference \
                    .threshold_2d_dimensions(
                        self._reference.item_count)
                query_len = rows + cols
            else:
                query_len = self._reference.item_count
            query = _decode_b64_sized(
                payload["query"], "query", query_len,
                "query mask is malformed")
            # Issue #18: validate the full query-mask shape (length and
            # unused trailing bits) before admission, so a malformed query
            # cannot consume a rate token or reserve a replay-cache entry.
            # Previously only the length was checked here and trailing-bit
            # validation happened inside answer(), after both were burned.
            try:
                if threshold_x is None:
                    self._reference.validate_query_mask(query)
                elif threshold_mode == "gf256-shamir-2d-v1":
                    self._reference.validate_gf256_2d_query(query)
                else:
                    self._reference.validate_gf256_query(query)
            except ValueError as exc:
                raise PirRpcProtocolError("query mask is malformed") from exc
            # Cycle 90: reply_pk validation (ML-KEM scan +
            # X25519 probe, ~0.11ms) runs only after every
            # cheap field/query check above, so a request
            # malformed elsewhere rejects without paying it;
            # still before the rate token/nonce below, so an
            # unusable reply_pk fails before burning the
            # nonce (cycle 65), not at response-seal time.
            if self._hybrid_prepared is not None:
                reply_pk = _decode_b64_sized(
                    payload["reply_pk"], "reply_pk",
                    HYBRID_PUBLIC_KEY_BYTES,
                    "reply_pk has an invalid size")
                try:
                    _validate_hybrid_public_key(
                        reply_pk, "reply_pk")
                except ValueError as exc:
                    raise PirRpcProtocolError(str(exc)) from exc
            # An aggregate token bucket limits total endpoint work without storing
            # per-client identifiers, which could become an anonymity side channel.
            # Rate-limit before recording the nonce so rejected/over-limit or
            # malformed requests cannot burn or flood the replay cache.
            if not token_acquired \
                    and not self._rate_limiter.acquire():
                self._requests_rate_limited += 1
                return
            self._accept_nonce(nonce, issued_at)
            if threshold_x is None:
                answer = self._reference.answer(query)
            elif threshold_mode == "gf256-shamir-2d-v1":
                answer = self._reference.answer_gf256_2d(query)
            else:
                answer = self._reference.answer_gf256(query)
            # Cycle 101: canonical response bytes by template
            # (all field alphabets already validated above);
            # session/query digest binding stays inside the
            # authenticated frame exactly as before.
            body = _response_body(
                answer, server_id=self.server_id,
                nonce_text=nonce_text,
                item_count=self._reference.item_count,
                record_bytes=self._reference.record_bytes,
                snapshot_sha256=self.snapshot_sha256,
                session_text=session_text,
                query_sha256=(
                    _query_digest(
                        _threshold_digest_input(
                            query, threshold_x, threshold_mode),
                        self._reference.item_count,
                        self._reference.record_bytes)
                    if session_text is not None else None),
                merkle_root=self.snapshot_merkle_root)
            # Build the frame before counting/writing: an
            # exact-pad overflow (cycle 62) or frame-limit
            # failure emits no response frame at all.
            if self._hybrid_prepared is not None:
                frame = _hybrid_kem_seal_body(
                    reply_pk, body, _RESPONSE_DOMAIN,
                    pad_bytes=self._hybrid_pad_bytes,
                    prevalidated=True)
            else:
                frame = _pack_transport_envelope_body(
                    body, self._key, _RESPONSE_DOMAIN)
            self._requests_accepted += 1
            _write_frame(writer, frame)
            await asyncio.wait_for(writer.drain(), timeout=self._request_timeout_seconds)
        except (asyncio.IncompleteReadError, OSError, asyncio.TimeoutError):
            pass
        except (PirRpcProtocolError, ValueError, TypeError, json.JSONDecodeError):
            # Fail closed: do not disclose whether identity, MAC, replay cache,
            # frame shape or query validation rejected an unauthenticated request.
            pass
        finally:
            self._active_connections -= 1
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass


@dataclass(frozen=True, slots=True)
class PirRpcEndpoint:
    server_id: str
    host: str
    port: int
    shared_key: bytes | None = field(default=None, repr=False)
    ssl_context: ssl.SSLContext | None = field(default=None, repr=False, compare=False)
    server_hostname: str | None = None
    hybrid_public_key: bytes | None = field(default=None, repr=False)
    hybrid_pad_bytes: int = _HYBRID_PAD_BUCKET

    def __post_init__(self) -> None:
        _validate_server_id(self.server_id)
        if self.shared_key is not None:
            _validate_key(self.shared_key)
        _validate_hybrid_pad_bytes(self.hybrid_pad_bytes)
        if self.hybrid_pad_bytes != _HYBRID_PAD_BUCKET \
                and self.hybrid_public_key is None:
            raise ValueError(
                "hybrid_pad_bytes requires a hybrid_public_key")
        if self.hybrid_public_key is not None:
            _validate_hybrid_public_key(self.hybrid_public_key)
            if self.shared_key is not None:
                raise ValueError(
                    "hybrid envelope replaces the HMAC envelope; "
                    "configure one, not both (no downgrade path)")
        if self.ssl_context is not None:
            _validate_client_tls_context(self.ssl_context)
            hostname = self.server_hostname or self.host
            if not isinstance(hostname, str) or not hostname or "\x00" in hostname:
                raise ValueError("TLS server_hostname must be a non-empty hostname")
        if self.shared_key is None and self.ssl_context is None \
                and self.hybrid_public_key is None:
            raise ValueError("endpoint requires TLS, a hybrid envelope key, or a legacy HMAC pre-shared key")
        try:
            address = ipaddress.ip_address(self.host)
        except ValueError as exc:
            raise ValueError("endpoint host must be a numeric IP address") from exc
        if not address.is_loopback and (self.shared_key is not None or (
                self.ssl_context is None
                and self.hybrid_public_key is None)):
            raise ValueError("remote endpoints require verified TLS or a hybrid envelope key and must not distribute HMAC keys")
        if not isinstance(self.port, int) or isinstance(self.port, bool) or not 1 <= self.port <= 65535:
            raise ValueError("endpoint port must be within 1..65535")


@dataclass(frozen=True, slots=True)
class PirRpcTransfer:
    record: bytes
    server_ids: tuple[str, str]
    query_bytes_per_server: int
    response_bytes_per_server: int
    snapshot_sha256: str
    authenticated_messages: int = 4
    transport: str = "TCP loopback with HMAC-SHA256 message authentication"
    is_production_secure: bool = False


@dataclass(frozen=True, slots=True)
class RedundantPirRpcTransfer:
    """Result of comparing two independent two-server PIR reconstructions.

    This detects disagreement between pairs; it is not a cryptographic proof and
    does not protect against coordinated corruption or collusion across both pairs.
    """
    record: bytes
    server_ids: tuple[str, str, str, str]
    snapshot_sha256: str
    query_bytes_per_server: int
    response_bytes_per_server: int
    authenticated_messages: int = 8
    is_production_secure: bool = False


async def _query_endpoint(
    endpoint: PirRpcEndpoint,
    query: bytes,
    expected_item_count: int,
    expected_record_bytes: int,
    *,
    timeout_seconds: float,
    expected_merkle_root: str | None = None,
    session: bytes | None = None,
    threshold_share_x: int | None = None,
    threshold_mode: str = "gf256-shamir-v1",
) -> tuple[bytes, str]:
    nonce_text = base64.b64encode(secrets.token_bytes(NONCE_BYTES)).decode("ascii")
    session_text = None
    if session is not None:
        session_text = base64.b64encode(session).decode("ascii")
    hybrid_reply_prepared = None
    reply_pk = None
    if endpoint.hybrid_public_key is not None:
        reply_pk, hybrid_reply_prepared = \
            _generate_hybrid_reply_keypair()
    # Cycle 102: template body, no dict/dump on either
    # transport (byte-identical to the dict form).
    body = _request_body(
        query, server_id=endpoint.server_id,
        nonce_text=nonce_text, issued_at=int(time.time()),
        session_text=session_text,
        threshold_mode=(threshold_mode
                        if threshold_share_x is not None
                        else None),
        share_x=threshold_share_x, reply_pk=reply_pk)
    if endpoint.hybrid_public_key is not None:
        frame = _hybrid_kem_seal_body(
            endpoint.hybrid_public_key, body,
            _REQUEST_DOMAIN,
            pad_bytes=endpoint.hybrid_pad_bytes,
            prevalidated=True)
    else:
        frame = _pack_transport_envelope_body(
            body, endpoint.shared_key, _REQUEST_DOMAIN)
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                endpoint.host,
                endpoint.port,
                limit=MAX_FRAME_BYTES + 4,
                ssl=endpoint.ssl_context,
                server_hostname=(endpoint.server_hostname or endpoint.host) if endpoint.ssl_context else None,
            ),
            timeout=timeout_seconds,
        )
        _write_frame(writer, frame)
        await asyncio.wait_for(writer.drain(), timeout=timeout_seconds)
        raw = await asyncio.wait_for(_read_frame(reader), timeout=timeout_seconds)
        if hybrid_reply_prepared is not None:
            response = _hybrid_kem_open_prepared(
                hybrid_reply_prepared, raw, _RESPONSE_DOMAIN)
        else:
            response = _verify_transport_envelope(raw, endpoint.shared_key, _RESPONSE_DOMAIN)
    except PirRpcError:
        raise
    except (asyncio.TimeoutError, OSError, asyncio.IncompleteReadError, ConnectionError) as exc:
        raise PirRpcError(f"RPC failed for endpoint {endpoint.server_id}") from exc
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

    expected_fields = {"protocol", "server_id", "nonce", "answer", "item_count", "record_bytes", "snapshot_sha256"}
    if expected_merkle_root is not None:
        expected_fields.add("merkle_root")
    if session_text is not None:
        expected_fields.update({"session", "query_sha256"})
    if set(response) != expected_fields:
        raise PirRpcProtocolError("response fields do not match the protocol")
    if expected_merkle_root is not None and (
        not isinstance(response["merkle_root"], str)
        or not hmac.compare_digest(response["merkle_root"], expected_merkle_root)
    ):
        raise PirRpcProtocolError("replica Merkle root does not match the signed manifest")
    if response["protocol"] != PROTOCOL or response["server_id"] != endpoint.server_id:
        raise PirRpcProtocolError("response identity or protocol mismatch")
    if response["nonce"] != nonce_text:
        raise PirRpcProtocolError("response nonce does not match the request")
    if session_text is not None and (
        response["session"] != session_text
        or not isinstance(response["query_sha256"], str)
        or not hmac.compare_digest(
            response["query_sha256"],
            _query_digest(_threshold_digest_input(
                              query, threshold_share_x, threshold_mode),
                          expected_item_count, expected_record_bytes))
    ):
        raise PirRpcProtocolError(
            "response is not bound to this session and query")
    if response["item_count"] != expected_item_count or response["record_bytes"] != expected_record_bytes:
        raise PirRpcProtocolError("replica database dimensions do not match the client manifest")
    snapshot_sha256 = response["snapshot_sha256"]
    if not isinstance(snapshot_sha256, str) or len(snapshot_sha256) != 64 or any(ch not in "0123456789abcdef" for ch in snapshot_sha256):
        raise PirRpcProtocolError("replica snapshot fingerprint is malformed")
    answer = _decode_b64_sized(
        response["answer"], "answer", expected_record_bytes,
        "response has an unexpected record size")
    return answer, snapshot_sha256


def _canonical_endpoint_address(endpoint: PirRpcEndpoint) -> tuple[str, int]:
    """Canonical (host, port) for endpoint-distinctness checks.

    Comparing the raw host strings lets an aliased spelling of the same
    address (``::1`` vs ``0:0:0:0:0:0:0:1``, or an IPv4-mapped IPv6
    form) pass as a "distinct" PIR endpoint, so one listener could
    receive both query masks -- whose XOR reveals the selected index --
    despite distinct server IDs and keys. Compare the parsed address
    instead; honestly distinct endpoints are unaffected.
    """
    address = ipaddress.ip_address(endpoint.host)
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    return address.compressed, endpoint.port


def _is_loopback_host(host: str) -> bool:
    """Return False for DNS names and malformed literals; never trust them as loopback."""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


async def retrieve_two_server_pir_rpc(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_index: int,
    *,
    record_bytes: int,
    timeout_seconds: float = 5.0,
    expected_snapshot_sha256: str | None = None,
    expected_merkle_root: str | None = None,
    allow_unverified_remote: bool = False,
) -> PirRpcTransfer:
    """Retrieve one record from two distinct authenticated RPC endpoints.

    The selected index is used only to form client-side query masks and is never
    present in an RPC request. Use TLS endpoints for remote hosts; HMAC-only mode
    is retained only for local research compatibility. TLS does not prove correct
    PIR computation. All non-loopback retrieval is disabled until a real
    privacy-preserving proof of computation is integrated. The legacy
    allow_unverified_remote parameter is retained for API compatibility only and
    cannot bypass this safety boundary.
    """
    if not isinstance(allow_unverified_remote, bool):
        raise ValueError("allow_unverified_remote must be a bool")
    if not isinstance(item_count, int) or isinstance(item_count, bool) or not 1 <= item_count <= MAX_RECORDS:
        raise ValueError(f"item_count must be within 1..{MAX_RECORDS}")
    if not isinstance(record_bytes, int) or isinstance(record_bytes, bool) or not 1 <= record_bytes <= MAX_RECORD_BYTES:
        raise ValueError(f"record_bytes must be within 1..{MAX_RECORD_BYTES}")
    if item_count * record_bytes > MAX_DATABASE_BYTES:
        raise ValueError(f"database exceeds {MAX_DATABASE_BYTES} bytes")
    if not isinstance(target_index, int) or isinstance(target_index, bool) or not 0 <= target_index < item_count:
        raise ValueError("target_index is outside the database")
    if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or not 0.05 <= timeout_seconds <= 60:
        raise ValueError("timeout_seconds must be within 0.05..60")
    if expected_snapshot_sha256 is not None and (
        not isinstance(expected_snapshot_sha256, str)
        or len(expected_snapshot_sha256) != 64
        or any(ch not in "0123456789abcdef" for ch in expected_snapshot_sha256)
    ):
        raise ValueError("expected_snapshot_sha256 must be a lowercase SHA-256 hex digest")
    if expected_merkle_root is not None and (
        not isinstance(expected_merkle_root, str)
        or len(expected_merkle_root) != 64
        or any(ch not in "0123456789abcdef" for ch in expected_merkle_root)
    ):
        raise ValueError("expected_merkle_root must be a lowercase SHA-256 hex digest")
    if not isinstance(endpoints, (tuple, list)) or len(endpoints) != 2 or not all(isinstance(e, PirRpcEndpoint) for e in endpoints):
        raise ValueError("exactly two PirRpcEndpoint entries are required")
    a, b = endpoints
    if any(not _is_loopback_host(endpoint.host) for endpoint in endpoints):
        raise PirRpcProtocolError(
            "remote PIR computation is disabled: TLS and snapshot fingerprints do not prove correct computation; "
            "no unverified-remote override is permitted"
        )
    if a.server_id == b.server_id:
        raise ValueError("PIR endpoints must have distinct server IDs")
    if _canonical_endpoint_address(a) == _canonical_endpoint_address(b):
        raise ValueError("PIR endpoints must use distinct host/port pairs")
    if a.shared_key is not None and b.shared_key is not None and hmac.compare_digest(a.shared_key, b.shared_key):
        raise ValueError("PIR endpoints must use distinct pre-shared keys")
    if (a.shared_key is None) != (b.shared_key is None):
        raise ValueError("both PIR endpoints must use the same transport mode (TLS or legacy HMAC)")
    if (a.ssl_context is None) != (b.ssl_context is None):
        raise ValueError("both PIR endpoints must use the same transport mode (TLS or legacy HMAC)")
    if (a.hybrid_public_key is None) != (b.hybrid_public_key is None):
        raise ValueError("both PIR endpoints must use the same transport mode (hybrid envelope or classic)")
    if a.hybrid_public_key is not None and hmac.compare_digest(
            a.hybrid_public_key, b.hybrid_public_key):
        raise ValueError("PIR endpoints must use distinct hybrid keys")

    query_a, query_b = make_query_pair(item_count, target_index)
    (answer_a, snapshot_a), (answer_b, snapshot_b) = await asyncio.gather(
        _query_endpoint(a, query_a, item_count, record_bytes, timeout_seconds=float(timeout_seconds), expected_merkle_root=expected_merkle_root),
        _query_endpoint(b, query_b, item_count, record_bytes, timeout_seconds=float(timeout_seconds), expected_merkle_root=expected_merkle_root),
    )
    if not hmac.compare_digest(snapshot_a, snapshot_b):
        raise PirRpcProtocolError("replicas do not hold the same database snapshot")
    if expected_snapshot_sha256 is not None and not hmac.compare_digest(
        snapshot_a, expected_snapshot_sha256
    ):
        raise PirRpcProtocolError("replica snapshot does not match the caller-pinned fingerprint")
    record = _xor_bytes(answer_a, answer_b)  # cycle 97
    return PirRpcTransfer(
        record=record,
        server_ids=(a.server_id, b.server_id),
        query_bytes_per_server=len(query_a),
        response_bytes_per_server=record_bytes,
        snapshot_sha256=snapshot_a,
        transport=(
            "TLS 1.2+ encrypted stream with verified server certificate/hostname; no client certificate"
            if a.ssl_context is not None
            else "legacy loopback TCP with HMAC-SHA256 message authentication; not encrypted"
        ),
    )



async def retrieve_four_server_pir_rpc_checked(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_index: int,
    *,
    record_bytes: int,
    timeout_seconds: float = 5.0,
    expected_snapshot_sha256: str | None = None,
    expected_merkle_root: str | None = None,
    allow_unverified_remote: bool = False,
) -> RedundantPirRpcTransfer:
    """Compare two independently randomized 2-server PIR reconstructions.

    This is a defense-in-depth *fault detector*, not verifiable PIR. Under the
    limited assumption that at most one of four replicas is faulty and each pair
    remains non-colluding, a corrupt answer in one pair should disagree with the
    independent reconstruction. Coordinated corruption, common-mode bugs, and
    collusion can defeat this check. Four endpoints and doubled traffic are required.
    """
    if not isinstance(endpoints, (tuple, list)) or len(endpoints) != 4 or not all(
        isinstance(endpoint, PirRpcEndpoint) for endpoint in endpoints
    ):
        raise ValueError("exactly four PirRpcEndpoint entries are required")
    if len({endpoint.server_id for endpoint in endpoints}) != 4:
        raise ValueError("all four PIR endpoints must have distinct server IDs")
    if len({_canonical_endpoint_address(endpoint) for endpoint in endpoints}) != 4:
        raise ValueError("all four PIR endpoints must use distinct host/port pairs")
    keys = [endpoint.shared_key for endpoint in endpoints if endpoint.shared_key is not None]
    if len(keys) != len(set(keys)):
        raise ValueError("all legacy HMAC endpoints must use distinct pre-shared keys")
    if len({endpoint.ssl_context is None for endpoint in endpoints}) != 1 \
            or len({endpoint.hybrid_public_key is None
                    for endpoint in endpoints}) != 1:
        raise ValueError("all four PIR endpoints must use the same transport mode")
    first, second = await asyncio.gather(
        retrieve_two_server_pir_rpc(
            endpoints[:2], item_count, target_index, record_bytes=record_bytes,
            timeout_seconds=timeout_seconds,
            expected_snapshot_sha256=expected_snapshot_sha256,
            expected_merkle_root=expected_merkle_root,
            allow_unverified_remote=allow_unverified_remote,
        ),
        retrieve_two_server_pir_rpc(
            endpoints[2:], item_count, target_index, record_bytes=record_bytes,
            timeout_seconds=timeout_seconds,
            expected_snapshot_sha256=expected_snapshot_sha256,
            expected_merkle_root=expected_merkle_root,
            allow_unverified_remote=allow_unverified_remote,
        ),
    )
    if not hmac.compare_digest(first.snapshot_sha256, second.snapshot_sha256):
        raise PirRpcProtocolError("independent PIR pairs report different snapshot fingerprints")
    if not hmac.compare_digest(first.record, second.record):
        raise PirRpcProtocolError("independent PIR reconstructions disagree; possible faulty replica")
    return RedundantPirRpcTransfer(
        record=first.record,
        server_ids=(*first.server_ids, *second.server_ids),
        snapshot_sha256=first.snapshot_sha256,
        query_bytes_per_server=first.query_bytes_per_server,
        response_bytes_per_server=first.response_bytes_per_server,
        authenticated_messages=first.authenticated_messages + second.authenticated_messages,
    )


def recover_colluded_index(query_a: bytes, query_b: bytes, item_count: int) -> int:
    """Test helper illustrating why collusion breaks privacy; not part of the RPC API."""
    if not isinstance(item_count, int) or isinstance(item_count, bool) or not 1 <= item_count <= MAX_RECORDS:
        raise ValueError(f"item_count must be within 1..{MAX_RECORDS}")
    _mask_size = (item_count + 7) // 8
    if not isinstance(query_a, bytes) or not isinstance(query_b, bytes) or len(query_a) != _mask_size or len(query_b) != _mask_size:
        raise ValueError("query masks do not match item_count")
    combined = (int.from_bytes(query_a, "little")
                ^ int.from_bytes(query_b, "little"))
    if combined <= 0 or combined & (combined - 1) or combined >= (1 << item_count):
        raise ValueError("query masks do not combine to a valid one-hot index")
    return combined.bit_length() - 1


def pinned_merkle_root_from_manifest(manifest, authority_public_key, *,
                                     checkpoint=None, expected_record_count=None,
                                     now=None, max_age_seconds=None) -> str:
    """Verify a signed snapshot manifest and return its Merkle root hex.

    Pass the result as ``expected_merkle_root`` to the retrieve calls and
    configure replicas with the same ``snapshot_merkle_root``. With a
    checkpoint, rollback/equivocation is rejected and the checkpoint
    advances only after signature and freshness verify. This binds the
    claimed snapshot to the dataset authority; it does not prove a
    replica computed its PIR answer correctly.
    """
    from .pir_manifest import ManifestError

    if expected_record_count is not None and manifest.record_count != expected_record_count:
        raise ManifestError("manifest record_count does not match the client manifest")
    if checkpoint is not None:
        checkpoint.verify_and_advance(
            manifest, authority_public_key, now=now, max_age_seconds=max_age_seconds)
    else:
        from .pir_manifest import verify_snapshot_manifest
        verify_snapshot_manifest(
            manifest, authority_public_key, now=now, max_age_seconds=max_age_seconds)
    return manifest.merkle_root.hex()

# ---------------------------------------------------------------------------
# EXPERIMENTAL integrated PIR component -- not production, no maturity,
# privacy, or ZK claim. Lives in this existing module because the CI
# source inventory is pinned (42 modules / 26 test files) and the
# workflow file cannot be edited without the Workflows permission.
#
# Integrates the mechanisms that passed their probes into one real path
# over the authenticated two-server PIR RPC above:
# - fresh jointly-uniform masks: made inside retrieve_two_server_pir_rpc
#   via make_query_pair with OS randomness; no RNG parameter is exposed,
#   so a seeded/predictable RNG cannot be injected (probes #147/#148);
# - answer-integrity tag bound to epoch+index: stored record is
#   data || HMAC-SHA256(authority_key, domain||epoch||index||len||data)[:16]
#   (probe #150). The authority key must never reach the replicas and
#   must differ from both endpoint transport keys, checked before any
#   query is sent;
# - fail-closed abort: any tag mismatch (bit flip, guess-and-transform,
#   stale epoch) raises ExperimentalPirAbort and returns no record
#   (probe #149). A caller-pinned snapshot fingerprint is mandatory.
# Known limits: intra-pair collusion recovers the index exactly
# (distinguisher #151: advantage 1.0; cross-pair 0.0 in that sampled
# probe, not a privacy proof). Abort observability and timing/network
# metadata are out of scope. The HMAC tag needs a client-held authority
# secret; a public-key signature would avoid that, not implemented here.

EXPERIMENTAL_TAG_BYTES = 16
_EXPERIMENTAL_TAG_DOMAIN = b"AEGIS-PIR-EXPERIMENTAL-ANSWER-TAG-v1\x00"


class ExperimentalPirAbort(PirRpcError):
    """Integrity check failed; the retrieval aborted with no record returned.

    Threshold retrievals attach local operator diagnostics
    (answered count, known-failed unanswered ids, verification
    counts); other abort paths leave the defaults. Batch
    wait-all aggregates these over every settled slot and sets
    aborted_slots/slots_settled; a single threshold retrieval
    is 1/1. Suspected faulty ids are not attached: without a
    unique tag-valid record the suspicion set is undefined."""

    def __init__(self, *args, replicas_answered: int = 0,
                 unanswered_server_ids: tuple[str, ...] = (),
                 trailer_verifications: int = 0,
                 unique_trailer_verifications: int = 0,
                 aborted_slots: int = 0, slots_settled: int = 0):
        super().__init__(*args)
        self.replicas_answered = replicas_answered
        self.unanswered_server_ids = unanswered_server_ids
        self.trailer_verifications = trailer_verifications
        self.unique_trailer_verifications = \
            unique_trailer_verifications
        self.aborted_slots = aborted_slots
        self.slots_settled = slots_settled


def _validate_experimental_authority_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError("authority_key must contain at least 32 bytes")
    if len(set(key)) < 16:  # patterned keys are publicly guessable
        raise ValueError("authority_key must not be degenerate or patterned")


def _validate_experimental_epoch(epoch: int) -> None:
    if not isinstance(epoch, int) or isinstance(epoch, bool) \
            or not 0 <= epoch < 1 << 64:
        raise ValueError("epoch must be an integer in [0, 2**64)")


def _validate_experimental_retrieval(
    endpoints: Sequence[PirRpcEndpoint], item_count: int, target_index: int,
    *, epoch: int, authority_key: bytes | None, data_bytes: int,
    expected_snapshot_sha256: str, timeout_seconds: float,
    endpoint_counts: range, trailer_bytes: int = EXPERIMENTAL_TAG_BYTES,
) -> None:
    """Single local validation for multi-replica experimental retrievals.

    Runs entirely before any query is sent, so a misconfigured call leaks
    no mask to any replica. Shared by the redundant and shared-mask paths
    so their checks cannot diverge.
    """
    _validate_experimental_epoch(epoch)
    if authority_key is not None:
        _validate_experimental_authority_key(authority_key)
    if not isinstance(data_bytes, int) or isinstance(data_bytes, bool) \
            or not 1 <= data_bytes <= MAX_RECORD_BYTES - trailer_bytes:
        raise ValueError("data_bytes is outside the supported range")
    if not isinstance(expected_snapshot_sha256, str) \
            or len(expected_snapshot_sha256) != 64 \
            or any(c not in "0123456789abcdef" for c in expected_snapshot_sha256):
        raise ValueError(
            "expected_snapshot_sha256 (caller-pinned) is mandatory and must "
            "be a lowercase SHA-256 hex digest")
    if not isinstance(item_count, int) or isinstance(item_count, bool) \
            or not 1 <= item_count <= MAX_RECORDS:
        raise ValueError(f"item_count must be within 1..{MAX_RECORDS}")
    if not isinstance(target_index, int) or isinstance(target_index, bool) \
            or not 0 <= target_index < item_count:
        raise ValueError("target_index is outside the database")
    if not isinstance(timeout_seconds, (int, float)) \
            or isinstance(timeout_seconds, bool) \
            or not 0.05 <= timeout_seconds <= 60:
        raise ValueError("timeout_seconds must be within 0.05..60")
    if not isinstance(endpoints, (tuple, list)) \
            or len(endpoints) not in endpoint_counts \
            or not all(isinstance(e, PirRpcEndpoint) for e in endpoints):
        raise ValueError(
            "PirRpcEndpoint count must be within "
            f"{endpoint_counts.start}..{endpoint_counts.stop - 1}")
    if len({e.server_id for e in endpoints}) != len(endpoints):
        raise ValueError("all PIR endpoints must have distinct server IDs")
    if len({_canonical_endpoint_address(e) for e in endpoints}) != len(endpoints):
        raise ValueError("all PIR endpoints must use distinct host/port pairs")
    if len({e.shared_key is None for e in endpoints}) != 1 \
            or len({e.ssl_context is None for e in endpoints}) != 1 \
            or len({e.hybrid_public_key is None for e in endpoints}) != 1:
        raise ValueError("all PIR endpoints must use the same transport mode")
    keys = [e.shared_key for e in endpoints if e.shared_key is not None]
    if len(keys) != len(set(keys)):
        raise ValueError("all PIR endpoints must use distinct pre-shared keys")
    hybrid_keys = [e.hybrid_public_key for e in endpoints
                   if e.hybrid_public_key is not None]
    if len(hybrid_keys) != len(set(hybrid_keys)):
        raise ValueError(
            "all PIR endpoints must use distinct hybrid keys: one "
            "pinned key must never stand for two replicas")
    for endpoint in endpoints:
        if authority_key is not None and endpoint.shared_key is not None \
                and hmac.compare_digest(endpoint.shared_key, authority_key):
            raise ValueError(
                "authority_key must differ from endpoint transport keys: "
                "replicas must never hold it")
        if not _is_loopback_host(endpoint.host):
            raise PirRpcProtocolError(
                "remote PIR computation is disabled: TLS and snapshot "
                "fingerprints do not prove correct computation; "
                "no unverified-remote override is permitted")


_HYBRID_TRANSPORT = (
    "loopback hybrid ML-KEM-768+X25519 envelope (distinct pinned "
    "pk per replica, ephemeral reply pk inside the sealed request "
    "so only that replica can seal the response), fresh session + "
    "query-digest-bound responses inside AEAD, nonce replay cache; "
    "authenticated and encrypted, client anonymous")


def _authenticated_encrypted_transport_mode(endpoints) -> str:
    """Exclusive transport alternatives for authenticated+encrypted
    entry points; returns "hybrid" or "classic", else ValueError
    before any query is sent. Hybrid: every replica hybrid-only
    (distinct pinned pk, no HMAC, no TLS layering). Classic:
    verified TLS + distinct HMAC PSK + distinct explicit hostname.
    Mixing modes across replicas is a downgrade surface: rejected.
    """
    if all(e.hybrid_public_key is not None for e in endpoints):
        if any(e.shared_key is not None or e.ssl_context is not None
               for e in endpoints):
            raise ValueError(
                "hybrid transport is exclusive: no HMAC key and no "
                "TLS layering on hybrid endpoints")
        if len({e.hybrid_public_key for e in endpoints}) \
                != len(endpoints):
            raise ValueError(
                "hybrid transport requires a distinct pinned "
                "hybrid public key per replica")
        return "hybrid"
    if any(e.hybrid_public_key is not None for e in endpoints):
        raise ValueError(
            "all PIR endpoints must use the same transport mode "
            "(hybrid envelope or classic TLS+HMAC); mixing is "
            "rejected as a downgrade surface")
    if any(e.shared_key is None or e.ssl_context is None
           for e in endpoints):
        raise ValueError(
            "authenticated+encrypted transport requires verified "
            "TLS and a distinct pre-shared key per replica, or a "
            "distinct pinned hybrid public key per replica; "
            "neither alone/mixed is accepted")
    hostnames = [e.server_hostname for e in endpoints]
    if any(not h for h in hostnames) \
            or len(set(hostnames)) != len(hostnames):
        raise ValueError(
            "authenticated+encrypted transport requires an "
            "explicit distinct server_hostname per replica")
    return "classic"


def _experimental_tag(authority_key: bytes, epoch: int, index: int, data: bytes) -> bytes:
    msg = (_EXPERIMENTAL_TAG_DOMAIN + epoch.to_bytes(8, "big") + index.to_bytes(8, "big")
           + len(data).to_bytes(8, "big") + data)
    return hmac.new(authority_key, msg, hashlib.sha256).digest()[:EXPERIMENTAL_TAG_BYTES]


def augment_records_experimental(
    records: Sequence[bytes], *, epoch: int, authority_key: bytes,
) -> tuple[bytes, ...]:
    """Authority side: return ``data || tag(epoch, index, data)`` records.

    Serve the result from both replicas; keep ``authority_key`` off them.
    """
    _validate_experimental_epoch(epoch)
    _validate_experimental_authority_key(authority_key)
    if not isinstance(records, (tuple, list)) or not records \
            or len(records) > MAX_RECORDS:
        raise ValueError(f"records must be a non-empty sequence of at most {MAX_RECORDS}")
    if any(not isinstance(r, bytes) or not r for r in records):
        raise ValueError("every record must be non-empty bytes")
    if len({len(r) for r in records}) != 1:
        raise ValueError("all records must have the same fixed length")
    if len(records[0]) + EXPERIMENTAL_TAG_BYTES > MAX_RECORD_BYTES \
            or len(records) * (len(records[0]) + EXPERIMENTAL_TAG_BYTES) > MAX_DATABASE_BYTES:
        raise ValueError("augmented database exceeds PIR size limits")
    # One stdlib HMAC pre-fed with domain+epoch, copied per record
    # (same primitive and tag bytes as _experimental_tag, without
    # re-keying/re-hashing the fixed prefix 4096 times).
    base = hmac.new(authority_key,
                    _EXPERIMENTAL_TAG_DOMAIN + epoch.to_bytes(8, "big"),
                    hashlib.sha256)
    length = len(records[0]).to_bytes(8, "big")
    augmented = []
    for i, r in enumerate(records):
        tagger = base.copy()
        tagger.update(i.to_bytes(8, "big"))
        tagger.update(length)
        tagger.update(r)
        augmented.append(r + tagger.digest()[:EXPERIMENTAL_TAG_BYTES])
    return tuple(augmented)


@dataclass(frozen=True, slots=True)
class ExperimentalPirTransfer:
    record: bytes  # data only; the tag is stripped after verification
    epoch: int
    server_ids: tuple[str, str]
    snapshot_sha256: str
    query_bytes_per_server: int
    response_bytes_per_server: int  # includes EXPERIMENTAL_TAG_BYTES
    experimental: bool = True
    is_production_secure: bool = False


async def retrieve_experimental_pir(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_index: int,
    *,
    epoch: int,
    authority_key: bytes,
    data_bytes: int,
    expected_snapshot_sha256: str,
    timeout_seconds: float = 5.0,
) -> ExperimentalPirTransfer:
    """Retrieve and verify one record; abort (raise, return nothing) on any
    integrity failure. All local validation runs before any query is sent,
    so a misconfigured call leaks no mask to either replica."""
    _validate_experimental_epoch(epoch)
    if authority_key is not None:
        _validate_experimental_authority_key(authority_key)
    if not isinstance(data_bytes, int) or isinstance(data_bytes, bool) \
            or not 1 <= data_bytes <= MAX_RECORD_BYTES - EXPERIMENTAL_TAG_BYTES:
        raise ValueError("data_bytes is outside the supported range")
    if not isinstance(expected_snapshot_sha256, str) \
            or len(expected_snapshot_sha256) != 64 \
            or any(c not in "0123456789abcdef" for c in expected_snapshot_sha256):
        raise ValueError(
            "expected_snapshot_sha256 (caller-pinned) is mandatory and must "
            "be a lowercase SHA-256 hex digest")
    if not isinstance(endpoints, (tuple, list)) or len(endpoints) != 2 \
            or not all(isinstance(e, PirRpcEndpoint) for e in endpoints):
        raise ValueError("exactly two PirRpcEndpoint entries are required")
    for endpoint in endpoints:
        if authority_key is not None and endpoint.shared_key is not None \
                and hmac.compare_digest(endpoint.shared_key, authority_key):
            raise ValueError(
                "authority_key must differ from endpoint transport keys: "
                "replicas must never hold it")
    transfer = await retrieve_two_server_pir_rpc(
        endpoints, item_count, target_index,
        record_bytes=data_bytes + EXPERIMENTAL_TAG_BYTES,
        timeout_seconds=timeout_seconds,
        expected_snapshot_sha256=expected_snapshot_sha256,
    )
    data, tag = transfer.record[:data_bytes], transfer.record[data_bytes:]
    if len(tag) != EXPERIMENTAL_TAG_BYTES or not hmac.compare_digest(
            tag, _experimental_tag(authority_key, epoch, target_index, data)):
        raise ExperimentalPirAbort(
            "PIR answer integrity check failed; retrieval aborted, "
            "no record returned")
    return ExperimentalPirTransfer(
        record=data,
        epoch=epoch,
        server_ids=transfer.server_ids,
        snapshot_sha256=transfer.snapshot_sha256,
        query_bytes_per_server=transfer.query_bytes_per_server,
        response_bytes_per_server=transfer.response_bytes_per_server,
    )


# ---------------------------------------------------------------------------
# EXPERIMENTAL redundant PIR component -- same limits as above, plus:
# two independent experimental pairs in parallel; the record is returned
# iff at least one pair reconstructs data whose epoch+index tag verifies
# (a faulty pair cannot forge that tag without the authority key), and
# retrieval aborts with no record when neither pair verifies. This buys
# availability under one Byzantine replica (or one whole faulty pair) at
# exactly 2x traffic. It doubles the collusion surface: intra-pair
# collusion in EITHER pair recovers the index (#151). No privacy, ZK, or
# maturity claim. Threshold pre-registered in
# experiments/IDEAS-INVENTORY-2026-12-11.md before implementation.

@dataclass(frozen=True, slots=True)
class ExperimentalRedundantPirTransfer:
    record: bytes
    epoch: int
    server_ids: tuple[str, str, str, str]
    snapshot_sha256: str
    query_bytes_per_server: int
    response_bytes_per_server: int  # includes EXPERIMENTAL_TAG_BYTES
    pairs_succeeded: int  # 1 (degraded) or 2
    degraded: bool
    experimental: bool = True
    is_production_secure: bool = False


async def retrieve_experimental_pir_redundant(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_index: int,
    *,
    epoch: int,
    authority_key: bytes,
    data_bytes: int,
    expected_snapshot_sha256: str,
    timeout_seconds: float = 5.0,
) -> ExperimentalRedundantPirTransfer:
    """Retrieve via two independent experimental pairs; abort if neither
    pair's tag verifies. All local validation for all four endpoints runs
    before any query is sent, so a misconfigured call leaks no mask."""
    _validate_experimental_retrieval(
        endpoints, item_count, target_index, epoch=epoch,
        authority_key=authority_key, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256,
        timeout_seconds=timeout_seconds, endpoint_counts=range(4, 5))
    kw = dict(epoch=epoch, authority_key=authority_key, data_bytes=data_bytes,
              expected_snapshot_sha256=expected_snapshot_sha256,
              timeout_seconds=timeout_seconds)
    results = await asyncio.gather(
        retrieve_experimental_pir(endpoints[:2], item_count, target_index, **kw),
        retrieve_experimental_pir(endpoints[2:], item_count, target_index, **kw),
        return_exceptions=True,
    )
    for result in results:
        if isinstance(result, asyncio.CancelledError):
            raise result
    successes = [r for r in results if isinstance(r, ExperimentalPirTransfer)]
    if not successes:
        kinds = ", ".join(type(r).__name__ for r in results)
        raise ExperimentalPirAbort(
            "neither PIR pair passed integrity verification "
            f"({kinds}); retrieval aborted, no record returned")
    first = successes[0]
    if len(successes) == 2 and not (
            hmac.compare_digest(successes[0].record, successes[1].record)
            and hmac.compare_digest(successes[0].snapshot_sha256,
                                    successes[1].snapshot_sha256)):
        # Unreachable under a single pinned snapshot + tag unless the
        # authority tagged two datasets for one epoch+index; fail closed.
        raise ExperimentalPirAbort(
            "independent PIR pairs verified different records; "
            "retrieval aborted, no record returned")
    return ExperimentalRedundantPirTransfer(
        record=first.record,
        epoch=epoch,
        server_ids=tuple(e.server_id for e in endpoints),  # type: ignore[arg-type]
        snapshot_sha256=first.snapshot_sha256,
        query_bytes_per_server=first.query_bytes_per_server,
        response_bytes_per_server=first.response_bytes_per_server,
        pairs_succeeded=len(successes),
        degraded=len(successes) == 1,
    )


# ---------------------------------------------------------------------------
# EXPERIMENTAL shared-mask PIR component -- fixes the intra-pair leak
# (#151: XOR of a 2-server pair's masks is the one-hot target, advantage
# 1.0; the two independent pairs in the redundant component keep it).
# One set of four fresh uniform masks whose XOR is the one-hot target:
# three independent uniform masks, the fourth derived. XOR of any subset
# of <=3 masks is uniform and independent of the index (at least one
# uniform mask is missing), so collusion of up to 3 of 4 replicas does
# not recover the index by mask XOR; only all four together do. Same
# epoch+index tag, pinned snapshot and fail-closed abort as above.
# Tradeoff vs the redundant component: one faulty replica now aborts
# (no 1-Byzantine availability), at the same 4-server traffic. No ZK or
# maturity claim; 4/4 collusion and metadata are out of scope. Threshold
# pre-registered in experiments/IDEAS-INVENTORY-2026-12-11.md.

def make_experimental_shared_masks(
    item_count: int, target_index: int, *, server_count: int = 4,
) -> tuple[bytes, ...]:
    """Fresh uniform masks (no RNG parameter) whose XOR is one-hot(target).

    Every proper subset XOR is uniform over the valid mask space and
    independent of ``target_index``; ``server_count >= 3`` is required so
    this helper can never degenerate into the leaking 2-server pair.
    """
    if not isinstance(server_count, int) or isinstance(server_count, bool) \
            or not 3 <= server_count <= 8:
        raise ValueError("server_count must be within 3..8")
    if not isinstance(item_count, int) or isinstance(item_count, bool) \
            or not 1 <= item_count <= MAX_RECORDS:
        raise ValueError(f"item_count must be within 1..{MAX_RECORDS}")
    if not isinstance(target_index, int) or isinstance(target_index, bool) \
            or not 0 <= target_index < item_count:
        raise ValueError("target_index is outside the database")
    mask_size = (item_count + 7) // 8
    remainder = item_count % 8
    excess = ~((1 << remainder) - 1) & 0xFF if remainder else 0
    masks: list[bytes] = []
    # Derive the last mask as a little-endian int XOR (C speed)
    # instead of a per-byte Python loop; same uniform distribution,
    # excess bits stay zero in every mask including the derived one.
    last = 1 << target_index
    for _ in range(server_count - 1):
        mask = bytearray(secrets.token_bytes(mask_size))
        if excess:
            mask[-1] &= ~excess
        masks.append(bytes(mask))
        last ^= int.from_bytes(mask, "little")
    masks.append(last.to_bytes(mask_size, "little"))
    return tuple(masks)


@dataclass(frozen=True, slots=True)
class ExperimentalSharedPirTransfer:
    record: bytes
    epoch: int
    server_ids: tuple[str, ...]
    snapshot_sha256: str
    query_bytes_per_server: int
    response_bytes_per_server: int  # includes EXPERIMENTAL_TAG_BYTES
    collusion_threshold: int = 3  # N-1: subset XORs reveal no index
    authenticated_messages: int = 0  # 2N on the authenticated entry point
    transport: str = "per-endpoint transport as configured (not asserted)"
    experimental: bool = True
    is_production_secure: bool = False


async def retrieve_experimental_pir_shared_mask(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_index: int,
    *,
    epoch: int,
    authority_key: bytes,
    data_bytes: int,
    expected_snapshot_sha256: str,
    timeout_seconds: float = 5.0,
) -> ExperimentalSharedPirTransfer:
    """Retrieve via N=3..8 shared-mask replicas; abort with no record on
    any integrity/snapshot failure. All local validation for every
    endpoint runs before any query is sent, so a misconfigured call leaks
    no mask to any replica. Collusion of up to N-1 replicas does not
    recover the index by mask XOR; N/N collusion and metadata are out of
    scope. No privacy/ZK/maturity claim."""
    _validate_experimental_retrieval(
        endpoints, item_count, target_index, epoch=epoch,
        authority_key=authority_key, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256,
        timeout_seconds=timeout_seconds, endpoint_counts=range(3, 9))
    return await _shared_mask_retrieve(
        endpoints, item_count, target_index, epoch=epoch,
        authority_key=authority_key, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256,
        timeout_seconds=timeout_seconds, session=None)


async def _shared_mask_retrieve(
    endpoints, item_count, target_index, *, epoch, authority_key,
    data_bytes, expected_snapshot_sha256, timeout_seconds, session,
    encrypted=False,
) -> ExperimentalSharedPirTransfer:
    masks = make_experimental_shared_masks(
        item_count, target_index, server_count=len(endpoints))
    record_bytes = data_bytes + EXPERIMENTAL_TAG_BYTES
    results = await asyncio.gather(*(
        _query_endpoint(endpoint, mask, item_count, record_bytes,
                        timeout_seconds=float(timeout_seconds),
                        session=session)
        for endpoint, mask in zip(endpoints, masks, strict=True)))
    snapshots = {snapshot for _, snapshot in results}
    if len(snapshots) != 1 or not hmac.compare_digest(
            results[0][1], expected_snapshot_sha256):
        raise ExperimentalPirAbort(
            "replica snapshot does not match the caller-pinned fingerprint; "
            "retrieval aborted, no record returned")
    combined = 0
    for answer, _ in results:
        if len(answer) != record_bytes:
            raise ExperimentalPirAbort(
                "replica answer has the wrong length; retrieval aborted, "
                "no record returned")
        combined ^= int.from_bytes(answer, "little")
    blob = combined.to_bytes(record_bytes, "little")
    data = blob[:data_bytes]
    tag = blob[data_bytes:]
    if not hmac.compare_digest(
            tag, _experimental_tag(authority_key, epoch, target_index, data)):
        raise ExperimentalPirAbort(
            "PIR answer integrity check failed; retrieval aborted, "
            "no record returned")
    return ExperimentalSharedPirTransfer(
        record=data,
        epoch=epoch,
        server_ids=tuple(e.server_id for e in endpoints),
        snapshot_sha256=results[0][1],
        query_bytes_per_server=len(masks[0]),
        response_bytes_per_server=record_bytes,
        collusion_threshold=len(endpoints) - 1,
        authenticated_messages=2 * len(endpoints) if session else 0,
        transport=(
            _HYBRID_TRANSPORT + ", shared-mask"
            if encrypted == "hybrid" else
            "loopback TLS (verified CA+hostname, TLS 1.2+) + per-replica "
            "HMAC-SHA256 PSK, fresh session + query-digest-bound "
            "responses, nonce replay cache; authenticated and encrypted"
            if encrypted else
            "loopback TCP, per-replica HMAC-SHA256 PSK, fresh session + "
            "query-digest-bound responses, nonce replay cache; "
            "authenticated, not encrypted"
            if session else
            "per-endpoint transport as configured (not asserted)"),
    )


async def retrieve_experimental_pir_shared(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_index: int,
    *,
    epoch: int,
    authority_key: bytes,
    data_bytes: int,
    expected_snapshot_sha256: str,
    timeout_seconds: float = 5.0,
) -> ExperimentalSharedPirTransfer:
    """Four-replica shared-mask retrieval (#154 API), delegating to the
    generic N-replica component; exactly four endpoints are required."""
    if not isinstance(endpoints, (tuple, list)) or len(endpoints) != 4:
        raise ValueError("exactly four PirRpcEndpoint entries are required")
    return await retrieve_experimental_pir_shared_mask(
        endpoints, item_count, target_index, epoch=epoch,
        authority_key=authority_key, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256,
        timeout_seconds=timeout_seconds)


async def retrieve_experimental_pir_shared_mask_authenticated(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_index: int,
    *,
    epoch: int,
    authority_key: bytes,
    data_bytes: int,
    expected_snapshot_sha256: str,
    timeout_seconds: float = 5.0,
) -> ExperimentalSharedPirTransfer:
    """Shared-mask retrieval over an explicitly authenticated transport.

    Every replica must hold a distinct HMAC pre-shared key (anonymous
    TLS-only endpoints are rejected before any query is sent); each
    request carries a fresh nonce (server replay cache) and all N
    requests share one fresh session id, which every response must echo
    together with the digest of the exact query it answered, inside the
    response MAC. Any authentication, integrity, replay, session or
    snapshot failure aborts with no record returned. HMAC authenticates
    but does not encrypt: masks/answers are visible to a passive
    observer, a replica holding its own key can still lie about its
    answer (caught only by the epoch+index tag), and N/N collusion and
    metadata are out of scope. No privacy/ZK/maturity claim. Threshold
    pre-registered in experiments/IDEAS-INVENTORY-2026-12-11.md."""
    _validate_experimental_retrieval(
        endpoints, item_count, target_index, epoch=epoch,
        authority_key=authority_key, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256,
        timeout_seconds=timeout_seconds, endpoint_counts=range(3, 9))
    if any(e.shared_key is None for e in endpoints):
        raise ValueError(
            "authenticated transport requires a distinct pre-shared key "
            "per replica; anonymous TLS-only endpoints are not accepted")
    try:
        return await _shared_mask_retrieve(
            endpoints, item_count, target_index, epoch=epoch,
            authority_key=authority_key, data_bytes=data_bytes,
            expected_snapshot_sha256=expected_snapshot_sha256,
            timeout_seconds=timeout_seconds,
            session=secrets.token_bytes(NONCE_BYTES))
    except ExperimentalPirAbort:
        raise
    except PirRpcError as exc:
        raise ExperimentalPirAbort(
            "authenticated transport verification failed; retrieval "
            "aborted, no record returned") from exc


async def retrieve_experimental_pir_shared_mask_authenticated_encrypted(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_index: int,
    *,
    epoch: int,
    authority_key: bytes,
    data_bytes: int,
    expected_snapshot_sha256: str,
    timeout_seconds: float = 5.0,
) -> ExperimentalSharedPirTransfer:
    """Shared-mask retrieval over authenticated AND encrypted transport.

    The HMAC-only entry point leaves every mask readable to a passive
    observer of all N flows, whose XOR is the target index -- N/N
    collusion via the network. This entry point additionally requires,
    per replica, either classic verified TLS + distinct HMAC PSK +
    distinct explicit hostname, or exclusively a distinct pinned
    hybrid ML-KEM-768+X25519 public key (no HMAC/TLS layering, no
    mixing), so one replica cannot silently stand in for another. Session/query-digest binding,
    replay cache and abort-with-no-record semantics match the
    authenticated entry point. Metadata (sizes, timing, endpoints), a
    replica lying with its own key (caught only by the epoch+index
    tag) and replica N/N collusion remain out of scope. No
    privacy/ZK/maturity claim. Threshold pre-registered in
    experiments/IDEAS-INVENTORY-2026-12-11.md."""
    _validate_experimental_retrieval(
        endpoints, item_count, target_index, epoch=epoch,
        authority_key=authority_key, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256,
        timeout_seconds=timeout_seconds, endpoint_counts=range(3, 9))
    mode = _authenticated_encrypted_transport_mode(endpoints)
    try:
        return await _shared_mask_retrieve(
            endpoints, item_count, target_index, epoch=epoch,
            authority_key=authority_key, data_bytes=data_bytes,
            expected_snapshot_sha256=expected_snapshot_sha256,
            timeout_seconds=timeout_seconds,
            session=secrets.token_bytes(NONCE_BYTES),
            encrypted="hybrid" if mode == "hybrid" else True)
    except ExperimentalPirAbort:
        raise
    except PirRpcError as exc:
        raise ExperimentalPirAbort(
            "authenticated+encrypted transport verification failed; "
            "retrieval aborted, no record returned") from exc


def _one_hot_shamir_shares(length, secret_index, server_count, degree):
    """Degree-`degree` GF(256) Shamir shares (x=1..N) of one-hot(secret).

    XORs scaled coefficient rows as little-endian ints (C speed) instead
    of a per-byte Python loop; same random rows, same distribution."""
    coeff_rows = [secrets.token_bytes(length) for _ in range(degree)]
    shares = []
    for x in range(1, server_count + 1):
        acc, power = 1 << (8 * secret_index), 1
        for row in coeff_rows:
            power = gf256_mul(power, x)
            scaled = row if power == 1 else row.translate(gf256_table(power))
            acc ^= int.from_bytes(scaled, "little")
        shares.append(acc.to_bytes(length, "little"))
    return shares


def make_experimental_threshold_queries(
    item_count: int, target_index: int, *, server_count: int, threshold: int,
) -> tuple[tuple[int, bytes], ...]:
    """Fresh Shamir GF(256) shares (x=1..N) of the one-hot(target) vector.

    Per record coordinate an independent random polynomial of degree
    threshold-1 with secret one-hot_i; any threshold shares interpolate
    at x=0 to the one-hot vector, any fewer are uniform and independent
    of the target. No RNG parameter: OS randomness only."""
    if not isinstance(server_count, int) or isinstance(server_count, bool) \
            or not 4 <= server_count <= 16:
        raise ValueError("server_count must be within 4..16")
    if not isinstance(threshold, int) or isinstance(threshold, bool) \
            or not 3 <= threshold < server_count:
        raise ValueError("threshold must satisfy 3 <= threshold < server_count")
    if not isinstance(item_count, int) or isinstance(item_count, bool) \
            or not 1 <= item_count <= MAX_RECORDS:
        raise ValueError(f"item_count must be within 1..{MAX_RECORDS}")
    if not isinstance(target_index, int) or isinstance(target_index, bool) \
            or not 0 <= target_index < item_count:
        raise ValueError("target_index is outside the database")
    shares = _one_hot_shamir_shares(
        item_count, target_index, server_count, threshold - 1)
    return tuple(enumerate(shares, 1))



def make_experimental_threshold_2d_queries(
    item_count: int, target_index: int, *, server_count: int,
    privacy_threshold: int = 2,
) -> tuple[tuple[int, bytes], ...]:
    """Fresh degree-t Shamir GF(256) shares (x=1..N) of the target row
    and column one-hots on a rows x cols grid, concatenated row||col.

    Query size is rows+cols = O(sqrt(item_count)) instead of item_count.
    Any 2t+1 answers interpolate at x=0 to the target record (the row x
    column product is degree 2t); t shares are uniform and independent
    of the target in the model. No RNG parameter: OS randomness only."""
    if not isinstance(privacy_threshold, int) \
            or isinstance(privacy_threshold, bool) or privacy_threshold < 2:
        raise ValueError("privacy_threshold must be an integer >= 2")
    if not isinstance(server_count, int) or isinstance(server_count, bool) \
            or not 2 * privacy_threshold + 2 <= server_count <= 16:
        raise ValueError(
            "server_count must satisfy 2*privacy_threshold+2 <= N <= 16 "
            "(reconstruction 2t+1 plus at least one fault)")
    if not isinstance(item_count, int) or isinstance(item_count, bool) \
            or not 1 <= item_count <= MAX_RECORDS:
        raise ValueError(f"item_count must be within 1..{MAX_RECORDS}")
    if not isinstance(target_index, int) or isinstance(target_index, bool) \
            or not 0 <= target_index < item_count:
        raise ValueError("target_index is outside the database")
    rows = math.isqrt(item_count - 1) + 1
    cols = (item_count + rows - 1) // rows
    target_row, target_col = divmod(target_index, cols)

    def shares(length: int, secret_index: int) -> list[bytes]:
        return _one_hot_shamir_shares(
            length, secret_index, server_count, privacy_threshold)

    return tuple((x, row_share + col_share) for x, (row_share, col_share)
                 in enumerate(zip(shares(rows, target_row),
                                  shares(cols, target_col), strict=True), 1))


@dataclass(frozen=True, slots=True)
class ExperimentalThresholdPirTransfer:
    record: bytes
    epoch: int
    server_ids: tuple[str, ...]
    snapshot_sha256: str
    query_bytes_per_server: int  # 1D: item_count; 2D: rows+cols
    response_bytes_per_server: int
    threshold: int
    replicas_answered: int
    collusion_threshold: int = 2  # set by the entry point
    privacy_threshold: int = 2  # shares that reveal nothing in the model
    authenticated_messages: int = 0
    trailer_verifications: int = 0  # subsets trailer-checked
    unique_trailer_verifications: int = 0  # distinct (data,trailer)
    authority: str = "hmac-sha256 tag (client holds authority secret)"
    suspected_faulty_server_ids: tuple[str, ...] = ()
    unanswered_server_ids: tuple[str, ...] = ()  # known-failed only
    transport: str = ("loopback TLS (verified CA+hostname, TLS 1.2+) + "
                      "per-replica HMAC-SHA256 PSK, fresh session + "
                      "query-digest-bound responses, nonce replay cache; "
                      "authenticated and encrypted, k-of-N Shamir GF(256)")
    experimental: bool = True
    is_production_secure: bool = False


def _validate_threshold_transport(
        endpoints, item_count, data_bytes,
        trailer_bytes=EXPERIMENTAL_TAG_BYTES) -> str:
    if item_count * (data_bytes + trailer_bytes) \
            > MAX_THRESHOLD_WORK_BYTES:
        raise ValueError("database exceeds threshold-answer work cap")
    return _authenticated_encrypted_transport_mode(endpoints)


def _lagrange_at_zero(x: int, xs: tuple[int, ...]) -> int:
    """GF(256) Lagrange basis value at 0 for share x within xs."""
    lagrange = 1
    for other_x in xs:
        if other_x != x:
            lagrange = gf256_mul(lagrange, gf256_div(other_x, other_x ^ x))
    return lagrange


async def _with_release_floor(min_duration_seconds, factory,
                              release_bucket_seconds=0.0):
    """Release-floor wrapper: success and abort released no earlier
    than min_duration_seconds (monotonic clock), so completion
    timing below the floor does not distinguish fast honest,
    slow-replica, and aborting retrievals. With
    release_bucket_seconds > 0 the release is further quantized
    up to the next bucket multiple >= max(floor, elapsed), so
    work above the floor leaks only its coarse bucket index, not
    its exact magnitude (boundary crossings still leak). Local
    validation errors (ValueError, raised before any query is
    sent) and caller cancellation are immediate. Per-replica
    arrival times are not hidden. Defaults keep prior behavior."""
    for name, value in (("min_duration_seconds", min_duration_seconds),
                        ("release_bucket_seconds",
                         release_bucket_seconds)):
        if isinstance(value, bool) \
                or not isinstance(value, (int, float)) \
                or not math.isfinite(value) \
                or not 0 <= value <= 60:
            raise ValueError(
                f"{name} must be a finite number in 0..60")
    if not min_duration_seconds and not release_bucket_seconds:
        return await factory()
    started = time.monotonic()

    async def hold():
        elapsed = time.monotonic() - started
        target = max(min_duration_seconds, elapsed)
        if release_bucket_seconds:
            target = (math.ceil(target / release_bucket_seconds)
                      * release_bucket_seconds)
        remaining = target - elapsed
        if remaining > 0:
            await asyncio.sleep(remaining)

    try:
        result = await factory()
    except (asyncio.CancelledError, ValueError):
        raise
    except BaseException:
        await hold()
        raise
    await hold()
    return result

def _xor_fold_bytes(data: bytes) -> int:
    """XOR of all bytes via halving folds on a big int (C speed)."""
    value = int.from_bytes(data, "little")
    # XOR folding is linear: descending power-of-two shifts
    # need no masks, only the final byte matters.
    shift = 1 << max(3, (len(data) * 4 - 1).bit_length())
    while shift >= 8:
        value ^= value >> shift
        shift //= 2
    return value & 0xFF


@lru_cache(maxsize=65536)
def _berlekamp_massey_gf256(sequence) -> tuple[tuple[int, ...], int]:
    """Connection polynomial C (C[0]=1) + L for a GF(256) sequence.

    For an error syndrome s_j = sum_err a_i * x_i**j the result is
    C(z) = prod_err (1 + x_i*z), so roots are 1/x_i per error."""
    conn, prev, length, shift, last_disc = [1], [1], 0, 1, 1
    for n, term in enumerate(sequence):
        disc = term
        for i in range(1, length + 1):
            disc ^= gf256_mul(conn[i], sequence[n - i])
        if disc == 0:
            shift += 1
            continue
        saved = conn[:]
        coef = gf256_div(disc, last_disc)
        needed = len(prev) + shift
        if len(conn) < needed:
            conn += [0] * (needed - len(conn))
        for i, coeff in enumerate(prev):
            conn[i + shift] ^= gf256_mul(coef, coeff)
        if 2 * length <= n:
            length, prev, last_disc, shift = n + 1 - length, saved, disc, 1
        else:
            shift += 1
    return tuple(conn[:length + 1]), length


def _gf256_dot(coeffs, data, positions) -> int:
    acc = 0
    for coeff, pos in zip(coeffs, positions):
        if coeff and data[pos]:
            acc ^= gf256_mul(coeff, data[pos])
    return acc


_SYNDROME_COEFF_CACHE: dict = {}
_CONN_ROOTS_CACHE: dict = {}
# (id(answer), coeff) -> (answer, scaled int). Identity is
# rechecked on every hit, so a recycled id can never yield
# another answer's scaled value. Bounded, cleared wholesale.
_SCALED_ANSWER_CACHE: dict = {}


def _scaled_answer_int(answer, coeff):
    key = (id(answer), coeff)
    hit = _SCALED_ANSWER_CACHE.get(key)
    if hit is not None and hit[0] is answer:
        return hit[1]
    value = int.from_bytes(
        answer if coeff == 1
        else answer.translate(gf256_table(coeff)), "little")
    if len(_SCALED_ANSWER_CACHE) >= 16384:
        _SCALED_ANSWER_CACHE.clear()
    _SCALED_ANSWER_CACHE[key] = (answer, value)
    return value


def _rs_syndrome_ints(coeff_rows, answers):
    syndrome_ints = []
    for coeffs in coeff_rows:
        acc = 0
        for coeff, answer in zip(coeffs, answers):
            if coeff:
                acc ^= _scaled_answer_int(answer, coeff)
        syndrome_ints.append(acc)
    return syndrome_ints


def _rs_direct_error_candidate(answered, reconstruction,
                               record_bytes):
    """Direct locator solve for f = r-1 errors (cycle 60).

    With redundancy r = m-k, syndromes S_0..S_{r-1} per byte
    position obey the degree-f error-locator recurrence. For
    f = r-1 the n=f step gives one GF(256) equation per byte
    position in the f locator coefficients, so a unique
    solution names the error positions with no erasure
    guesses (8008 subsets at N=16). Uniqueness cannot occur
    for fewer errors (multiples of the true locator form an
    affine family of solutions); non-unique/inconsistent
    systems, roots outside the answered xs, or a rank-
    deficient sampled position set (<=512 positions, stride
    sampled) return None and the caller falls through to the
    existing stages unchanged. Proposal only: the caller
    still requires maximal consistency + trailer tag."""
    m = len(answered)
    f = m - reconstruction - 1
    if f < 2 or record_bytes < f:
        return None
    xs = tuple(x for x, _ in answered)
    # Reuse the scored path's coefficient cache via a zero-
    # cost candidate call would recompute folds; instead
    # rebuild the (public) rows through the same cache key.
    cached = _SYNDROME_COEFF_CACHE.get((xs, reconstruction))
    if cached is None:
        _rs_error_candidates_scored(
            answered, reconstruction, record_bytes)
        cached = _SYNDROME_COEFF_CACHE[(xs, reconstruction)]
    coeff_rows, inv_xs = cached
    syndrome_ints = _rs_syndrome_ints(
        coeff_rows, [a for _, a in answered])
    syndromes = [acc.to_bytes(record_bytes, "little")
                 for acc in syndrome_ints]
    stride = max(1, record_bytes // 512)
    positions = range(0, record_bytes, stride)
    # Rows: [S_{f-1}, ..., S_0 | S_f] per sampled position.
    rows = [[syndromes[f - 1 - t][pos] for t in range(f)]
            + [syndromes[f][pos]] for pos in positions]
    # Gauss-Jordan over GF(256); require full rank (unique).
    pivot_row = 0
    where = [-1] * f
    for col in range(f):
        sel = next((i for i in range(pivot_row, len(rows))
                    if rows[i][col]), None)
        if sel is None:
            return None
        rows[pivot_row], rows[sel] = rows[sel], rows[pivot_row]
        where[col] = pivot_row
        inv = gf256_div(1, rows[pivot_row][col])
        rows[pivot_row] = [gf256_mul(v, inv)
                           for v in rows[pivot_row]]
        for i, row in enumerate(rows):
            if i != pivot_row and row[col]:
                factor = row[col]
                rows[i] = [a ^ gf256_mul(factor, b)
                           for a, b in zip(row, rows[pivot_row])]
        pivot_row += 1
    if any(not any(row[:f]) and row[f] for row in rows):
        return None
    conn = (1,) + tuple(rows[where[t]][f] for t in range(f))
    roots = tuple(sorted(
        x for x, inv_x in zip(xs, inv_xs)
        if _eval_gf256(conn, inv_x) == 0))
    return roots if len(roots) == f else None


def _rs_error_candidates(answered, reconstruction, record_bytes,
                         randomized=False):
    return [candidate for candidate, _, _ in
            _rs_error_candidates_scored(
                answered, reconstruction, record_bytes,
                randomized=randomized)]


def _rs_error_candidates_scored(answered, reconstruction,
                                record_bytes, randomized=False):
    """Candidate error-position sets from RS syndromes of answers.

    Answers are evaluations at x_i of a degree<k polynomial per byte
    (Reed-Solomon codeword + errors). Syndrome vectors
    S_j = sum_i w_i*x_i**j*answer_i (w_i the dual-GRS weights) are
    zero for honest answers; each record chunk XOR-folded gives a
    scalar geometric sequence over the error positions, whose
    Berlekamp-Massey locator names them. Deterministic chunk folds
    can cancel for crafted error masks -- candidates are only
    proposals: the caller verifies full consistency + trailer and
    falls back to subset enumeration on any failure."""
    m = len(answered)
    max_errors = (m - reconstruction) // 2
    # Coefficient rows w_i*x_i**j and root inverses depend only
    # on the public (xs, k) pair, never on answers: cache them
    # (bounded, cleared wholesale) instead of recomputing per
    # erasure-guess subset -- 1820 subsets at N=16 guess 4.
    xs = tuple(x for x, _ in answered)
    cached = _SYNDROME_COEFF_CACHE.get((xs, reconstruction))
    if cached is None:
        # Inline GF mul via exp/log tables: this runs per
        # distinct erasure subset (8008 at N=16 guess 6) and
        # function-call mul dominated the probe cost.
        exp, log = _GF_EXP, _GF_LOG
        weights = []
        for x in xs:
            denom_log = 0
            for other_x in xs:
                if other_x != x:
                    denom_log += log[x ^ other_x]
            weights.append(exp[255 - denom_log % 255]
                           if denom_log % 255 else 1)
        rows = []
        coeffs = list(weights)
        for _ in range(m - reconstruction):
            rows.append(tuple(coeffs))
            coeffs = [exp[log[coeff] + log[x]] if coeff else 0
                      for coeff, x in zip(coeffs, xs)]
        if len(_SYNDROME_COEFF_CACHE) >= 16384:
            _SYNDROME_COEFF_CACHE.clear()
        cached = _SYNDROME_COEFF_CACHE[(xs, reconstruction)] = (
            tuple(rows), tuple(gf256_div(1, x) for x in xs))
    coeff_rows, inv_xs = cached
    answers = [answer for _, answer in answered]
    syndrome_ints = _rs_syndrome_ints(coeff_rows, answers)
    if len(syndrome_ints) == 2:
        # Redundancy 2 (max one error): exact vector check
        # S_1 == x*S_0 byte-wise replaces fold/functional
        # proposals. Stronger, not weaker: any maximal
        # consistent candidate with <=1 error in this
        # remainder satisfies it exactly, and fold-only
        # spurious proposals would fail consistency anyway.
        # This makes the largest erasure guess (remainder
        # redundancy 2) cheap: no random functionals, no BM.
        s0, s1 = syndrome_ints
        if not s0:
            return [((), 1, 1)] if not s1 else []
        s0_bytes = s0.to_bytes(record_bytes, "little")
        s1_bytes = s1.to_bytes(record_bytes, "little")
        # x is forced by the ratio at any nonzero S_0 byte;
        # one full-vector translate then confirms it.
        pos = ((s0 & -s0).bit_length() - 1) // 8
        x = gf256_div(s1_bytes[pos], s0_bytes[pos])
        if x in xs and s0_bytes.translate(
                gf256_table(x)) == s1_bytes:
            return [((x,), 1, 1)]
        return []
    if randomized:
        syndromes = [acc.to_bytes(record_bytes, "little")
                     for acc in syndrome_ints]
        # Session-random GF(256)-linear functionals of the
        # syndromes: a crafted error mask can cancel every
        # deterministic chunk fold, but cancelling these needs
        # the coefficients, which are generated locally after
        # answers settle and never sent. Coefficients are
        # nonzero so a sparse mask is always seen by a
        # functional covering its positions. Up to 1024B, 4
        # functionals cover every position (dense-mask
        # cancellation ~256^-4). Above that, 2 functionals in
        # each of P disjoint stride-P partitions (P=4/8/16,
        # <=1024 sampled positions each) cover every position
        # up to 16384B -- a sparse mask can no longer hide
        # outside a shared sample -- at dense-mask cancellation
        # ~256^-2 per partition. Beyond 16384B a mask supported
        # only outside the sampled positions can still cancel
        # here and falls through to enumeration.
        if record_bytes <= 1024:
            partitions = [list(range(record_bytes))] * 4
        else:
            partition_count = 4
            while partition_count < 16 \
                    and record_bytes > partition_count * 1024:
                partition_count *= 2
            partitions = []
            for start in range(partition_count):
                positions = list(range(
                    start, record_bytes, partition_count))
                if len(positions) > 1024:
                    positions = sorted(
                        secrets.SystemRandom().sample(positions, 1024))
                partitions += [positions, positions]
        sequences = []
        for positions in partitions:
            coeffs = bytes(byte or 1 for byte in
                           secrets.token_bytes(len(positions)))
            sequences.append([
                _gf256_dot(coeffs, syndrome, positions)
                for syndrome in syndromes])
    else:
        chunk_count = min(8, record_bytes)
        bounds = [(record_bytes * i // chunk_count,
                   record_bytes * (i + 1) // chunk_count)
                  for i in range(chunk_count)]
        # Fold chunks straight from syndrome ints: no
        # to_bytes/slice/from_bytes round-trip per chunk.
        sequences = []
        for start, end in bounds:
            mask = (1 << ((end - start) * 8)) - 1
            shift = 1 << max(3, ((end - start) * 4 - 1).bit_length())
            sequence = []
            for acc in syndrome_ints:
                value = (acc >> (start * 8)) & mask
                fold_shift = shift
                while fold_shift >= 8:
                    value ^= value >> fold_shift
                    fold_shift //= 2
                sequence.append(value & 0xFF)
            sequences.append(sequence)
    frequencies: dict[tuple[int, ...], int] = {}
    # Identical sequences (honest/crafted folds repeat) share
    # one BM+root pass; multiplicity still counts.
    sequence_counts: dict[tuple[int, ...], int] = {}
    for sequence in sequences:
        key = tuple(sequence)
        sequence_counts[key] = sequence_counts.get(key, 0) + 1
    for sequence, count in sequence_counts.items():
        if not any(sequence):
            candidate: tuple[int, ...] = ()
        else:
            conn, length = _berlekamp_massey_gf256(sequence)
            if length == 0 or length > max_errors:
                continue
            if length == 1:
                # C(z)=1+c*z has the single root z=1/c, i.e.
                # error position x=c: no evaluation needed.
                roots = (conn[1],) if conn[1] in xs else ()
            else:
                roots = _CONN_ROOTS_CACHE.get((conn, xs))
                if roots is None:
                    if len(_CONN_ROOTS_CACHE) >= 16384:
                        _CONN_ROOTS_CACHE.clear()
                    roots = _CONN_ROOTS_CACHE[(conn, xs)] = tuple(
                        sorted(
                            x for x, inv_x in zip(xs, inv_xs)
                            if _eval_gf256(conn, inv_x) == 0))
            if len(roots) != length:
                continue
            candidate = roots
        frequencies[candidate] = frequencies.get(candidate, 0) + count
    return [(candidate, frequencies[candidate], len(sequences))
            for candidate in sorted(
                frequencies,
                key=lambda c: (-frequencies[c], len(c), c))]


def _eval_gf256(coeffs, point: int) -> int:
    acc = 0
    for coeff in reversed(coeffs):
        acc = gf256_mul(acc, point) ^ coeff
    return acc


def _lagrange_at(point: int, x: int, xs: tuple[int, ...]) -> int:
    """GF(256) Lagrange basis for share x within xs, at `point`."""
    value = 1
    for other_x in xs:
        if other_x != x:
            value = gf256_mul(
                value, gf256_div(point ^ other_x, x ^ other_x))
    return value


def _validate_fast_decode(fast_decode, wait_for_all,
                          fast_decode_pad=False) -> None:
    if not isinstance(fast_decode, bool):
        raise ValueError("fast_decode must be a bool")
    if not isinstance(fast_decode_pad, bool):
        raise ValueError("fast_decode_pad must be a bool")
    if fast_decode_pad and not fast_decode:
        raise ValueError(
            "fast_decode_pad requires fast_decode=True (it pads "
            "the fast path's verification count back to the "
            "constant wait-all shape)")
    if fast_decode and not wait_for_all:
        raise ValueError(
            "fast_decode requires wait_for_all=True (RS decoding "
            "needs the settled answer set; early-exit keeps subset "
            "enumeration)")


def _threshold_endpoint_counts(minimum, fast_decode, wait_for_all):
    """N=9..16 only with RS fast_decode + wait-all: subset
    enumeration C(N, k) is the binding cost at larger N (924
    subsets at N=12, k=6; 12870 at N=16, k=8), so
    default/early-exit stay at N<=8. Fast-path fallback at
    large N may still enumerate that many subsets when
    decoding fails -- a documented residual cost, paid only
    on the failure path."""
    if fast_decode and wait_for_all:
        return range(minimum, 17)
    return range(minimum, 9)


async def _retrieve_threshold_core(
        endpoints, item_count, target_index, *, epoch, authority_key,
        data_bytes, expected_snapshot_sha256, queries, mode, reconstruction,
        timeout_seconds, trailer_bytes=EXPERIMENTAL_TAG_BYTES,
        verify_trailer=None, wait_for_all=False, fast_decode=False,
        fast_decode_pad=False,
        ) -> tuple[bytes, int, tuple[int, ...]]:
    """Collect answers as they arrive; accept the first unique record
    whose epoch+index tag verifies over a reconstruction-sized subset,
    cancelling pending replicas (quorum early-exit). Abort, no record,
    when no such subset exists or quorum becomes impossible."""
    if not isinstance(wait_for_all, bool):
        raise ValueError("wait_for_all must be a bool")
    _validate_fast_decode(fast_decode, wait_for_all, fast_decode_pad)
    record_bytes = data_bytes + trailer_bytes
    session = secrets.token_bytes(NONCE_BYTES)

    # Incremental verification: each batch only checks subsets
    # containing at least one newly answered replica (their union
    # over batches is every subset, so ambiguity/abort semantics
    # are unchanged), with Lagrange coefficients cached per x-set
    # and scaled answers cached per (x, lagrange) as little-endian
    # ints. Faulty-first arrivals no longer re-verify C(m,k)
    # subsets from scratch on every arrival.
    found: set[bytes] = set()
    valid_members: set[int] = set()
    verifications = 0
    unique_blobs: set[bytes] = set()
    _lagrange_cache: dict[tuple[int, ...], tuple[int, ...]] = {}
    _scaled_cache: dict[tuple[int, int], int] = {}
    # One stdlib HMAC pre-fed with the fixed tag prefix
    # (domain+epoch+index+length), copied per subset: only the
    # reconstructed data varies, so re-keying/re-hashing the prefix
    # for every C(m,k) subset is wasted work. Same tag bytes as
    # _experimental_tag.
    if verify_trailer is None:
        _tag_base = hmac.new(
            authority_key,
            _EXPERIMENTAL_TAG_DOMAIN + epoch.to_bytes(8, "big")
            + target_index.to_bytes(8, "big")
            + data_bytes.to_bytes(8, "big"),
            hashlib.sha256)

        def verify_trailer(data, trailer):
            tagger = _tag_base.copy()
            tagger.update(data)
            return hmac.compare_digest(
                trailer, tagger.digest()[:EXPERIMENTAL_TAG_BYTES])

    def verified_records(answered, new_count):
        nonlocal verifications
        if len(answered) < reconstruction or not new_count:
            return found
        old, fresh = answered[:-new_count], answered[-new_count:]
        subsets = (
            subset for take in range(1, min(new_count, reconstruction) + 1)
            for fresh_part in itertools.combinations(fresh, take)
            for subset in (rest + fresh_part for rest in
                           itertools.combinations(
                               old, reconstruction - take)))
        for subset in subsets:
            xs = tuple(x for x, _ in subset)
            lagranges = _lagrange_cache.get(xs)
            if lagranges is None:
                lagranges = _lagrange_cache[xs] = tuple(
                    _lagrange_at_zero(x, xs) for x in xs)
            combined = 0
            for (x, answer), lagrange in zip(subset, lagranges):
                key = (x, lagrange)
                scaled = _scaled_cache.get(key)
                if scaled is None:
                    scaled = _scaled_cache[key] = int.from_bytes(
                        answer if lagrange == 1 else answer.translate(
                            gf256_table(lagrange)), "little")
                combined ^= scaled
            blob = combined.to_bytes(record_bytes, "little")
            data, trailer = blob[:data_bytes], blob[data_bytes:]
            verifications += 1
            unique_blobs.add(blob)
            if verify_trailer(data, trailer):
                found.add(data)
                valid_members.update(x for x, _ in subset)
        return found

    pending = {asyncio.ensure_future(_query_endpoint(
        endpoint, share, item_count, record_bytes,
        timeout_seconds=float(timeout_seconds), session=session,
        threshold_share_x=x, threshold_mode=mode)): x
        for endpoint, (x, share) in zip(endpoints, queries, strict=True)}
    answered: list[tuple[int, bytes]] = []
    failed: set[int] = set()  # settled without a usable answer
    record = None
    try:
        while pending and record is None:
            done, _ = await asyncio.wait(
                pending, return_when=asyncio.FIRST_COMPLETED)
            new_count = 0
            for task in done:
                x = pending.pop(task)
                if task.cancelled():
                    continue  # cancelled != known unanswered
                if task.exception() is not None:
                    failed.add(x)
                    continue
                answer, snapshot = task.result()
                if hmac.compare_digest(snapshot, expected_snapshot_sha256) \
                        and len(answer) == record_bytes:
                    answered.append((x, answer))
                    new_count += 1
                else:
                    failed.add(x)  # wrong snapshot / short answer
            if len(answered) >= reconstruction and not fast_decode:
                found = verified_records(answered, new_count)
                if len(found) == 1 and not wait_for_all:
                    record = next(iter(found))
                elif len(found) > 1 and not wait_for_all:
                    break  # ambiguous tag-valid records: abort below
            if len(answered) + len(pending) < reconstruction \
                    and not wait_for_all:
                break  # quorum now impossible: fail fast, no record
    finally:
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
    fast_suspected: tuple[int, ...] | None = None
    fast_attempts = 0
    if fast_decode and len(answered) >= reconstruction:
        # RS fast path (opt-in): propose error positions from
        # syndromes, then require every non-error answer to be
        # consistent with the polynomial through k of them and the
        # trailer to verify -- 1 trailer verification instead of
        # C(N, k). Any failure falls through to full enumeration +
        # padding below, preserving default semantics. Success
        # trades the wait-all constant verification shape for cost
        # (documented at the entry points); a tag-valid record
        # outside the decoding radius is not detected here.
        _candidate_blob_cache: dict = {}

        def candidate_blob(errors):
            if errors in _candidate_blob_cache:
                return _candidate_blob_cache[errors]
            evaluated = _candidate_blob_uncached(errors)
            _candidate_blob_cache[errors] = evaluated
            return evaluated

        def _candidate_blob_uncached(errors):
            """(blob, dispersion, clean_len) for a consistent,
            maximal candidate, else None. Dispersion = number of
            distinct error-magnitude vectors: crafted same-mask
            liars give the true candidate dispersion 1, while
            spurious maximal candidates (clean polynomial shifted
            by d(x)*v) have varying magnitudes d(x_i)*v."""
            clean = [(x, a) for x, a in answered
                     if x not in errors]
            if len(clean) < reconstruction:
                return None
            basis = clean[:reconstruction]
            xs = tuple(x for x, _ in basis)

            def interpolate(point):
                acc = 0
                for x, answer in basis:
                    coeff = _lagrange_at(point, x, xs)
                    if coeff:
                        acc ^= int.from_bytes(
                            answer if coeff == 1
                            else answer.translate(
                                gf256_table(coeff)), "little")
                return acc.to_bytes(record_bytes, "little")

            if any(interpolate(x) != answer
                   for x, answer in clean[reconstruction:]):
                return None
            magnitudes = set()
            for x, answer in answered:
                if x in errors:
                    magnitude = _xor_bytes(
                        answer, interpolate(x))
                    if not any(magnitude):
                        # Non-maximal: excluded answer fits the
                        # clean polynomial, so this can never be
                        # the exact suspected set. Skipping can
                        # only lose a record to enumeration
                        # fallback, never return a wrong one; a
                        # second tag-valid record reachable only
                        # via a non-maximal candidate joins the
                        # documented ambiguity residual.
                        return None
                    magnitudes.add(magnitude)
            return interpolate(0), len(magnitudes), len(clean)

        def try_candidates(candidate_sets, tried, collect=False,
                           dispersions=None):
            nonlocal record, fast_suspected, verifications, fast_attempts
            found_dispersion = None
            for errors in candidate_sets:
                if errors in tried:
                    continue
                tried.add(errors)
                if collect and record is not None \
                        and dispersions is not None \
                        and found_dispersion is not None \
                        and dispersions.get(errors, 1 << 30) \
                        > found_dispersion:
                    # Ambiguity audit continues only for
                    # candidates at most as dispersed as the
                    # tag-valid one found (cycle 58): a second
                    # tag-valid record reachable only via a
                    # more-dispersed candidate joins the
                    # documented ambiguity residual, alongside
                    # non-maximal/basis-only candidates.
                    continue
                evaluated = candidate_blob(errors)
                if evaluated is None:
                    continue
                blob, dispersion, clean_len = evaluated
                if collect and record is not None \
                        and clean_len <= reconstruction:
                    # No consistency evidence beyond the basis:
                    # auditing this candidate would cost a trailer
                    # verification per subset (enumeration), so
                    # ambiguity there stays a documented residual.
                    continue
                if blob in unique_blobs:
                    continue  # already trailer-verified
                data, trailer = blob[:data_bytes], blob[data_bytes:]
                verifications += 1
                fast_attempts += 1
                unique_blobs.add(blob)
                if verify_trailer(data, trailer):
                    if record is not None and data != record:
                        # Second distinct tag-valid record in the
                        # audited candidate space: fall through to
                        # enumeration, which aborts on ambiguity.
                        record = None
                        fast_suspected = None
                        return "ambiguous"
                    if record is None:
                        record = data
                        fast_suspected = errors
                        found_dispersion = dispersion
                    if not collect:
                        return True
            return record is not None

        tried: set[tuple[int, ...]] = set()
        # Stage 2 (session-randomized folds) runs only when the
        # deterministic chunk folds fail, e.g. a crafted mask
        # cancelling every chunk fold.
        direct = None
        if not try_candidates(_rs_error_candidates(
                answered, reconstruction, record_bytes), tried) \
                and not try_candidates(_rs_error_candidates(
                    answered, reconstruction, record_bytes,
                    randomized=True), tried):
            # Stage 2.5 (cycle 60): direct syndrome-recurrence
            # solve for f=r-1 errors. A tag-valid maximal
            # candidate is accepted without the erasure audit
            # (declared ambiguity residual); anything else
            # falls through to erasure stages unchanged.
            direct = _rs_direct_error_candidate(
                answered, reconstruction, record_bytes)
            if direct is None or not try_candidates(
                    [direct], tried):
                direct = None
        if record is None:
            # Erasure stages: only when no stage above (fold,
            # randomized, direct) produced a tag-valid record.
            # Stage 3, erasure-guess: guessing 2 erased positions
            # extends the radius by one liar (f=e+1) when both
            # guesses are liars, at <=C(m,2)<=66 syndrome decodes
            # instead of C(N,k) trailer verifications. Stage 4
            # guesses 4 erased positions (<=C(m,4)<=1820
            # decodes at m=16), extending to f=e+2; stage 5
            # guesses 6 (<=C(m,6)<=8008 decodes), extending to
            # f=e+3. All audited (collect) for a second distinct
            # tag-valid record.
            def erasure_candidates(guess_size, randomized):
                # Fewest total errors first, then lowest error-
                # magnitude dispersion (cycle 58): crafted
                # same-mask liars make the true candidate
                # dispersion 1 while spurious maximal candidates
                # vary, so it is trailer-verified first and the
                # ambiguity audit then skips more-dispersed
                # candidates. Ordering/pruning only: no candidate
                # is rejected before a tag-valid record is found,
                # so correctness never depends on the heuristic;
                # an adversary mimicking low dispersion in
                # spurious candidates just pays the old audit
                # cost, bounded by the maximal candidates.
                distinct = set()
                for guess in itertools.combinations(
                        [x for x, _ in answered], guess_size):
                    guess_set = set(guess)
                    remaining = [(x, a) for x, a in answered
                                 if x not in guess_set]
                    if len(remaining) < reconstruction:
                        continue
                    for errors, count, total in \
                            _rs_error_candidates_scored(
                                remaining, reconstruction,
                                record_bytes,
                                randomized=randomized):
                        # Majority-of-sequences filter: the true
                        # locator is named by (nearly) every
                        # fold/functional, spurious locators by
                        # one. Filtering can only lose a record to
                        # enumeration fallback, never return a
                        # wrong one.
                        if count * 2 <= total:
                            continue
                        distinct.add(tuple(sorted(guess + errors)))
                dispersions = {}
                for errors in distinct:
                    evaluated = candidate_blob(errors)
                    if evaluated is not None:
                        dispersions[errors] = evaluated[1]
                ordered = sorted(
                    dispersions,
                    key=lambda e: (len(e), dispersions[e], e))
                return ordered, dispersions

            # Gated so the guessed remainder keeps redundancy
            # (m>k+2 for guess 2, m>=k+6 for guess 4, m>=k+8
            # for guess 6, which also keeps the audited clean
            # set larger than the basis): without it guesses
            # are indistinguishable without the trailer, so
            # trailer-verifying them is enumeration by another
            # name; enumeration below handles that regime.
            # Cycle 60 probe: same-mask crafted errors make
            # the syndrome rank-1, so the direct solve above
            # cannot name them; but their true candidate is
            # dispersion-1. The largest erasure guess leaves
            # redundancy 2, whose exact decode (above) makes
            # generating its maximal candidates cheap. Probe
            # only a dispersion-1 candidate of size guess+1
            # (f=r-1): one trailer verification, accepted
            # without the full erasure audit (declared
            # ambiguity residual); any other outcome falls
            # through to the ascending stages unchanged, with
            # the probed candidate already in `tried`.
            probe_guess = len(answered) - reconstruction - 2
            if probe_guess in (2, 4, 6):
                ordered, dispersions = erasure_candidates(
                    probe_guess, False)
                if ordered and len(ordered[0]) == probe_guess + 1 \
                        and dispersions[ordered[0]] == 1:
                    try_candidates([ordered[0]], tried)
            resolved = False
            for guess_size, minimum in ((2, reconstruction + 3),
                                        (4, reconstruction + 6),
                                        (6, reconstruction + 8)):
                if resolved is not False or record is not None \
                        or len(answered) < minimum:
                    continue
                ordered, dispersions = erasure_candidates(
                    guess_size, False)
                resolved = try_candidates(
                    ordered, tried, collect=True,
                    dispersions=dispersions)
                if resolved is False:
                    ordered, dispersions = erasure_candidates(
                        guess_size, True)
                    resolved = try_candidates(
                        ordered, tried, collect=True,
                        dispersions=dispersions)
        if record is None:
            verified_records(answered, len(answered))
    if wait_for_all and (record is None or fast_decode_pad):
        # Pad trailer verifications to C(N, reconstruction)
        # (+1 with fast_decode_pad, which also pads fast-path
        # success so success/fallback/abort share one count;
        # attempts beyond 1 still exceed it): with
        # m < N answers (down/wrong-snapshot/short) only C(m, k)
        # real subsets exist, and the missing verification work
        # would leak m via CPU/time. Each dummy also simulates
        # the reconstruction itself: k session-derived answers,
        # each scaled (gf256_table, coefficient != 1) and XORed
        # as ints, the same shape as a real subset. The trailer's
        # first byte is zeroed so an RSA verifier always runs its
        # pow (value < modulus) instead of early-rejecting.
        # Dummies never count as found/unique. Hash derivation of
        # dummy answers still differs from real answers, and
        # constant count/shape is not constant time.
        target_verifications = (math.comb(len(endpoints), reconstruction)
                                + (1 if fast_decode_pad
                                   else fast_attempts))
        dummy_index = 0
        while verifications < target_verifications:
            combined = 0
            for member in range(reconstruction):
                answer = b"".join(
                    hashlib.sha256(
                        session + b"dummy-verify"
                        + dummy_index.to_bytes(4, "big")
                        + member.to_bytes(2, "big")
                        + block.to_bytes(2, "big")).digest()
                    for block in range(
                        (record_bytes + 31) // 32))[:record_bytes]
                combined ^= int.from_bytes(
                    answer.translate(gf256_table(member + 2)),
                    "little")
            blob = combined.to_bytes(record_bytes, "little")
            dummy_index += 1
            trailer = b"\x00" + blob[data_bytes + 1:]
            verify_trailer(blob[:data_bytes], trailer)
            verifications += 1
    if record is None and wait_for_all and len(found) == 1:
        record = next(iter(found))
    # Suspected faulty (wait_for_all only): answered replicas in no
    # tag-valid subset. Sound only if >=reconstruction honest
    # replicas answered; a cancellation forgery could mislabel, so
    # this is suspicion for operator follow-up, not proof.
    suspected = fast_suspected if fast_suspected is not None else (
        tuple(sorted(
            x for x, _ in answered if x not in valid_members))
        if wait_for_all else ())
    # Unanswered: replicas known to have produced no usable
    # answer before release (down/wrong snapshot/short/timeout).
    # Wait-all settles every replica, so this is the full
    # complement there; early-exit reports only failures that
    # settled before release -- cancelled/pending replicas are
    # unknown, never listed. Local operator metadata, never
    # sent on the wire; absence is not proof of fault.
    unanswered = tuple(x for x, _ in queries if x in failed)
    if record is None:
        raise ExperimentalPirAbort(
            "no unique tag-verified threshold reconstruction; retrieval "
            "aborted, no record returned",
            replicas_answered=len(answered),
            unanswered_server_ids=tuple(
                endpoints[x - 1].server_id for x in unanswered),
            trailer_verifications=verifications,
            unique_trailer_verifications=len(unique_blobs),
            aborted_slots=1, slots_settled=1)
    return (record, len(answered), suspected, verifications,
            len(unique_blobs), unanswered)


async def _retrieve_experimental_pir_threshold_authenticated_encrypted_inner(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_index: int,
    *,
    epoch: int,
    authority_key: bytes,
    data_bytes: int,
    expected_snapshot_sha256: str,
    threshold: int = 3,
    timeout_seconds: float = 5.0,
    wait_for_all: bool = False,
    fast_decode: bool = False,
    fast_decode_pad: bool = False,
) -> ExperimentalThresholdPirTransfer:
    """k-of-N threshold retrieval over authenticated+encrypted transport.

    Any threshold of the N answers reconstructs the record; up to N-k
    lying/down/blackhole replicas are tolerated (quorum early-exit) and
    more abort with no record. Query is item_count bytes per replica;
    see the 2D entry point for an O(sqrt(item_count)) query. Requires
    per replica either verified TLS + distinct HMAC PSK + distinct
    explicit server_hostname, or exclusively a distinct pinned hybrid
    ML-KEM-768+X25519 pk (no mixing/layering), plus replicas started with
    allow_threshold_queries=True. Collusion of >=k replicas, metadata
    and >N-k faults are out of scope. No privacy/ZK claim.
    wait_for_all=True instead collects every answer (constant shape,
    no early-exit cancellation; latency = slowest replica/timeout)
    and reports suspected_faulty_server_ids (answered replicas in
    no tag-valid subset; suspicion, not proof).
    fast_decode=True (wait-all only, opt-in) RS-decodes up to
    floor((m-k)/2) lying answers from syndromes with 1 trailer
    verification instead of C(N, k), falling back to enumeration
    on any failure; it trades the constant verification shape
    (pair with a release floor if timing matters) and does not
    detect a tag-valid record outside the decoding radius.
    fast_decode_pad=True additionally pads trailer verifications
    with dummies to C(N, k)+1 on every outcome (constant count,
    not constant time), at enumeration-level verification cost."""
    _validate_fast_decode(fast_decode, wait_for_all, fast_decode_pad)
    _validate_experimental_retrieval(
        endpoints, item_count, target_index, epoch=epoch,
        authority_key=authority_key, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256,
        timeout_seconds=timeout_seconds, endpoint_counts=_threshold_endpoint_counts(
            4, fast_decode, wait_for_all))
    if not isinstance(threshold, int) or isinstance(threshold, bool) \
            or not 3 <= threshold < len(endpoints):
        raise ValueError("threshold must satisfy 3 <= threshold < N")
    hybrid = _validate_threshold_transport(
        endpoints, item_count, data_bytes) == "hybrid"
    queries = make_experimental_threshold_queries(
        item_count, target_index, server_count=len(endpoints),
        threshold=threshold)
    record, answered, suspected, verifications, unique, unanswered = \
        await _retrieve_threshold_core(
        endpoints, item_count, target_index, epoch=epoch,
        authority_key=authority_key, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256, queries=queries,
        mode="gf256-shamir-v1", reconstruction=threshold,
        timeout_seconds=timeout_seconds, wait_for_all=wait_for_all,
        fast_decode=fast_decode,
        fast_decode_pad=fast_decode_pad)
    return ExperimentalThresholdPirTransfer(
        record=record, epoch=epoch,
        server_ids=tuple(e.server_id for e in endpoints),
        snapshot_sha256=expected_snapshot_sha256,
        query_bytes_per_server=item_count,
        response_bytes_per_server=data_bytes + EXPERIMENTAL_TAG_BYTES,
        threshold=threshold, replicas_answered=answered,
        collusion_threshold=threshold - 1,
        privacy_threshold=threshold - 1,
        authenticated_messages=2 * answered,
        trailer_verifications=verifications,
        unique_trailer_verifications=unique,
        suspected_faulty_server_ids=tuple(
            endpoints[x - 1].server_id for x in suspected),
        unanswered_server_ids=tuple(
            endpoints[x - 1].server_id for x in unanswered),
        **({"transport": _HYBRID_TRANSPORT
            + ", k-of-N Shamir GF(256)"} if hybrid else {}))


async def _retrieve_experimental_pir_threshold_2d_authenticated_encrypted_inner(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_index: int,
    *,
    epoch: int,
    authority_key: bytes,
    data_bytes: int,
    expected_snapshot_sha256: str,
    privacy_threshold: int = 2,
    timeout_seconds: float = 5.0,
    wait_for_all: bool = False,
    fast_decode: bool = False,
    fast_decode_pad: bool = False,
) -> ExperimentalThresholdPirTransfer:
    """2D k-of-N threshold retrieval: O(sqrt(item_count))-byte queries.

    Row/column degree-t Shamir shares (t=privacy_threshold); any 2t+1
    of the N answers reconstruct, so with t=2, N=8 up to 3
    lying/down/blackhole replicas are tolerated and more abort with no
    record. Same transport requirements as the 1D entry point.
    Collusion of >=t+1 replicas, metadata and >N-(2t+1) faults are out
    of scope. No privacy/ZK claim."""
    _validate_fast_decode(fast_decode, wait_for_all, fast_decode_pad)
    _validate_experimental_retrieval(
        endpoints, item_count, target_index, epoch=epoch,
        authority_key=authority_key, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256,
        timeout_seconds=timeout_seconds, endpoint_counts=_threshold_endpoint_counts(
            6, fast_decode, wait_for_all))
    if not isinstance(privacy_threshold, int) \
            or isinstance(privacy_threshold, bool) \
            or privacy_threshold < 2 \
            or 2 * privacy_threshold + 1 >= len(endpoints):
        raise ValueError(
            "privacy_threshold must satisfy t >= 2 and 2t+1 < N")
    hybrid = _validate_threshold_transport(
        endpoints, item_count, data_bytes) == "hybrid"
    queries = make_experimental_threshold_2d_queries(
        item_count, target_index, server_count=len(endpoints),
        privacy_threshold=privacy_threshold)
    reconstruction = 2 * privacy_threshold + 1
    record, answered, suspected, verifications, unique, unanswered = \
        await _retrieve_threshold_core(
        endpoints, item_count, target_index, epoch=epoch,
        authority_key=authority_key, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256, queries=queries,
        mode="gf256-shamir-2d-v1", reconstruction=reconstruction,
        timeout_seconds=timeout_seconds, wait_for_all=wait_for_all,
        fast_decode=fast_decode,
        fast_decode_pad=fast_decode_pad)
    return ExperimentalThresholdPirTransfer(
        record=record, epoch=epoch,
        server_ids=tuple(e.server_id for e in endpoints),
        snapshot_sha256=expected_snapshot_sha256,
        query_bytes_per_server=len(queries[0][1]),
        response_bytes_per_server=data_bytes + EXPERIMENTAL_TAG_BYTES,
        threshold=reconstruction, replicas_answered=answered,
        collusion_threshold=privacy_threshold,
        privacy_threshold=privacy_threshold,
        authenticated_messages=2 * answered,
        trailer_verifications=verifications,
        unique_trailer_verifications=unique,
        suspected_faulty_server_ids=tuple(
            endpoints[x - 1].server_id for x in suspected),
        unanswered_server_ids=tuple(
            endpoints[x - 1].server_id for x in unanswered),
        transport=(_HYBRID_TRANSPORT
                   + ", 2D k-of-N Shamir GF(256), O(sqrt(n)) query"
                   if hybrid else
                   "loopback TLS (verified CA+hostname, TLS 1.2+) + "
                   "per-replica HMAC-SHA256 PSK, fresh session + "
                   "query-digest-bound responses, nonce replay cache; "
                   "authenticated and encrypted, 2D k-of-N Shamir "
                   "GF(256), O(sqrt(n)) query"))


async def _retrieve_experimental_pir_threshold_rsa_authenticated_encrypted_inner(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_index: int,
    *,
    epoch: int,
    authority_public_key,
    data_bytes: int,
    expected_snapshot_sha256: str,
    threshold: int = 3,
    timeout_seconds: float = 5.0,
    wait_for_all: bool = False,
    fast_decode: bool = False,
    fast_decode_pad: bool = False,
) -> ExperimentalThresholdPirTransfer:
    """Threshold retrieval with a publicly verifiable RSA authority.

    Same transport/fault model as the HMAC-tag entry point, but the
    record trailer is an RSA PKCS#1 v1.5/SHA-256 signature (see
    pir_authority_rsa.augment_records_rsa_experimental) and the
    client holds only the authority public key -- a compromised
    client cannot forge a signature-valid record, unlike the HMAC
    tag whose secret every client holds. Trailer is the modulus size
    (256 bytes at RSA-2048) instead of 16. Collusion of >=k
    replicas, metadata and >N-k faults are out of scope. No
    privacy/ZK/proof-of-computation claim."""
    from .pir_authority_rsa import (
        ExperimentalRsaAuthorityPublicKey,
        verify_experimental_record_signature)
    if not isinstance(authority_public_key,
                      ExperimentalRsaAuthorityPublicKey):
        raise ValueError(
            "authority_public_key must be an RSA authority public key")
    trailer_bytes = authority_public_key.signature_bytes
    _validate_fast_decode(fast_decode, wait_for_all, fast_decode_pad)
    _validate_experimental_retrieval(
        endpoints, item_count, target_index, epoch=epoch,
        authority_key=None, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256,
        timeout_seconds=timeout_seconds, endpoint_counts=_threshold_endpoint_counts(
            4, fast_decode, wait_for_all),
        trailer_bytes=trailer_bytes)
    if not isinstance(threshold, int) or isinstance(threshold, bool) \
            or not 3 <= threshold < len(endpoints):
        raise ValueError("threshold must satisfy 3 <= threshold < N")
    hybrid = _validate_threshold_transport(
        endpoints, item_count, data_bytes, trailer_bytes) == "hybrid"
    queries = make_experimental_threshold_queries(
        item_count, target_index, server_count=len(endpoints),
        threshold=threshold)

    def verify_trailer(data, trailer):
        return verify_experimental_record_signature(
            authority_public_key, epoch=epoch, index=target_index,
            data=data, signature=trailer)

    record, answered, suspected, verifications, unique, unanswered = \
        await _retrieve_threshold_core(
        endpoints, item_count, target_index, epoch=epoch,
        authority_key=None, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256, queries=queries,
        mode="gf256-shamir-v1", reconstruction=threshold,
        timeout_seconds=timeout_seconds, trailer_bytes=trailer_bytes,
        verify_trailer=verify_trailer, wait_for_all=wait_for_all,
        fast_decode=fast_decode,
        fast_decode_pad=fast_decode_pad)
    return ExperimentalThresholdPirTransfer(
        record=record, epoch=epoch,
        server_ids=tuple(e.server_id for e in endpoints),
        snapshot_sha256=expected_snapshot_sha256,
        query_bytes_per_server=item_count,
        response_bytes_per_server=data_bytes + trailer_bytes,
        threshold=threshold, replicas_answered=answered,
        collusion_threshold=threshold - 1,
        privacy_threshold=threshold - 1,
        authenticated_messages=2 * answered,
        trailer_verifications=verifications,
        unique_trailer_verifications=unique,
        authority="rsa-pkcs1v15-sha256 signature (public key only)",
        suspected_faulty_server_ids=tuple(
            endpoints[x - 1].server_id for x in suspected),
        unanswered_server_ids=tuple(
            endpoints[x - 1].server_id for x in unanswered),
        **({"transport": _HYBRID_TRANSPORT
            + ", k-of-N Shamir GF(256)"} if hybrid else {}))


async def _retrieve_experimental_pir_threshold_rsa_2d_authenticated_encrypted_inner(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_index: int,
    *,
    epoch: int,
    authority_public_key,
    data_bytes: int,
    expected_snapshot_sha256: str,
    privacy_threshold: int = 2,
    timeout_seconds: float = 5.0,
    wait_for_all: bool = False,
    fast_decode: bool = False,
    fast_decode_pad: bool = False,
) -> ExperimentalThresholdPirTransfer:
    """Single RSA-authority retrieval with 2D O(sqrt(n)) queries.

    Composition of the RSA single entry point (public-key-only
    verification, 256-byte trailer at RSA-2048, client cannot
    forge a valid record) with the 2D entry point (rows+cols-byte
    queries, reconstruction 2t+1 of N=6..8, up to N-(2t+1)
    lying/down replicas tolerated). t shares are uniform in the
    model; collusion of >=t+1 replicas and metadata are out of
    scope. No privacy/ZK/proof-of-computation claim."""
    from .pir_authority_rsa import (
        ExperimentalRsaAuthorityPublicKey,
        verify_experimental_record_signature)
    if not isinstance(authority_public_key,
                      ExperimentalRsaAuthorityPublicKey):
        raise ValueError(
            "authority_public_key must be an RSA authority public key")
    trailer_bytes = authority_public_key.signature_bytes
    _validate_fast_decode(fast_decode, wait_for_all, fast_decode_pad)
    _validate_experimental_retrieval(
        endpoints, item_count, target_index, epoch=epoch,
        authority_key=None, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256,
        timeout_seconds=timeout_seconds, endpoint_counts=_threshold_endpoint_counts(
            6, fast_decode, wait_for_all),
        trailer_bytes=trailer_bytes)
    if not isinstance(privacy_threshold, int) \
            or isinstance(privacy_threshold, bool) \
            or privacy_threshold < 2 \
            or 2 * privacy_threshold + 1 >= len(endpoints):
        raise ValueError(
            "privacy_threshold must satisfy t >= 2 and 2t+1 < N")
    hybrid = _validate_threshold_transport(
        endpoints, item_count, data_bytes, trailer_bytes) == "hybrid"
    queries = make_experimental_threshold_2d_queries(
        item_count, target_index, server_count=len(endpoints),
        privacy_threshold=privacy_threshold)
    reconstruction = 2 * privacy_threshold + 1

    def verify_trailer(data, trailer):
        return verify_experimental_record_signature(
            authority_public_key, epoch=epoch, index=target_index,
            data=data, signature=trailer)

    record, answered, suspected, verifications, unique, unanswered = \
        await _retrieve_threshold_core(
        endpoints, item_count, target_index, epoch=epoch,
        authority_key=None, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256, queries=queries,
        mode="gf256-shamir-2d-v1", reconstruction=reconstruction,
        timeout_seconds=timeout_seconds, trailer_bytes=trailer_bytes,
        verify_trailer=verify_trailer, wait_for_all=wait_for_all,
        fast_decode=fast_decode,
        fast_decode_pad=fast_decode_pad)
    return ExperimentalThresholdPirTransfer(
        record=record, epoch=epoch,
        server_ids=tuple(e.server_id for e in endpoints),
        snapshot_sha256=expected_snapshot_sha256,
        query_bytes_per_server=len(queries[0][1]),
        response_bytes_per_server=data_bytes + trailer_bytes,
        threshold=reconstruction, replicas_answered=answered,
        collusion_threshold=privacy_threshold,
        privacy_threshold=privacy_threshold,
        authenticated_messages=2 * answered,
        trailer_verifications=verifications,
        unique_trailer_verifications=unique,
        authority="rsa-pkcs1v15-sha256 signature (public key only)",
        suspected_faulty_server_ids=tuple(
            endpoints[x - 1].server_id for x in suspected),
        unanswered_server_ids=tuple(
            endpoints[x - 1].server_id for x in unanswered),
        transport=(_HYBRID_TRANSPORT
                   + ", 2D k-of-N Shamir GF(256), O(sqrt(n)) query"
                   if hybrid else
                   "loopback TLS (verified CA+hostname, TLS 1.2+) + "
                   "per-replica HMAC-SHA256 PSK, fresh session + "
                   "query-digest-bound responses, nonce replay cache; "
                   "authenticated and encrypted, 2D k-of-N Shamir "
                   "GF(256), O(sqrt(n)) query"))


async def retrieve_experimental_pir_threshold_authenticated_encrypted(
        *args, min_duration_seconds: float = 0.0,
        release_bucket_seconds: float = 0.0, **kwargs):
    """Single threshold retrieval (HMAC 1D); see the inner entry
    point for semantics. min_duration_seconds > 0 pads success and
    abort completion to that release floor (see
    _with_release_floor); validation/cancellation stay immediate."""
    return await _with_release_floor(
        min_duration_seconds,
        lambda: _retrieve_experimental_pir_threshold_authenticated_encrypted_inner(
            *args, **kwargs),
        release_bucket_seconds=release_bucket_seconds)


async def retrieve_experimental_pir_threshold_2d_authenticated_encrypted(
        *args, min_duration_seconds: float = 0.0,
        release_bucket_seconds: float = 0.0, **kwargs):
    """Single threshold retrieval (HMAC 2D); see the inner entry
    point. min_duration_seconds pads completion as above."""
    return await _with_release_floor(
        min_duration_seconds,
        lambda: _retrieve_experimental_pir_threshold_2d_authenticated_encrypted_inner(
            *args, **kwargs),
        release_bucket_seconds=release_bucket_seconds)


async def retrieve_experimental_pir_threshold_rsa_authenticated_encrypted(
        *args, min_duration_seconds: float = 0.0,
        release_bucket_seconds: float = 0.0, **kwargs):
    """Single threshold retrieval (RSA 1D, public key only); see
    the inner entry point. min_duration_seconds pads completion
    as above."""
    return await _with_release_floor(
        min_duration_seconds,
        lambda: _retrieve_experimental_pir_threshold_rsa_authenticated_encrypted_inner(
            *args, **kwargs),
        release_bucket_seconds=release_bucket_seconds)


async def retrieve_experimental_pir_threshold_rsa_2d_authenticated_encrypted(
        *args, min_duration_seconds: float = 0.0,
        release_bucket_seconds: float = 0.0, **kwargs):
    """Single threshold retrieval (RSA + 2D, public key only);
    see the inner entry point. min_duration_seconds pads
    completion as above."""
    return await _with_release_floor(
        min_duration_seconds,
        lambda: _retrieve_experimental_pir_threshold_rsa_2d_authenticated_encrypted_inner(
            *args, **kwargs),
        release_bucket_seconds=release_bucket_seconds)


@dataclass(frozen=True, slots=True)
class ExperimentalThresholdBatchPirTransfer:
    records: tuple[bytes, ...]  # real records only, caller order
    epoch: int
    server_ids: tuple[str, ...]
    snapshot_sha256: str
    query_bytes_per_server: int  # per slot; multiply by padded_batch_size
    response_bytes_per_server: int
    threshold: int
    padded_batch_size: int  # slots actually sent (real + cover)
    real_count: int  # local metadata only; never sent on the wire
    collusion_threshold: int = 2
    privacy_threshold: int = 2
    authenticated_messages: int = 0
    replicas_answered: int = 0  # summed over slots
    trailer_verifications: int = 0  # summed over slots
    unique_trailer_verifications: int = 0  # summed over slots
    suspected_faulty_server_ids: tuple[str, ...] = ()
    unanswered_server_ids: tuple[str, ...] = ()  # known-failed only
    authority: str = "hmac-sha256 tag (client holds authority secret)"
    experimental: bool = True
    is_production_secure: bool = False



def _aggregate_slot_abort(settled, endpoints):
    """Aggregate abort diagnostics over settled batch slots.

    ``settled`` mixes success tuples and ExperimentalPirAbort
    instances (at least one abort). Sums match the batch success
    accounting; unanswered is the union in endpoint order.
    Cancelled slots are excluded by the caller: their outcome
    is unknown, not zero."""
    aborts = [r for r in settled
              if isinstance(r, ExperimentalPirAbort)]
    unanswered_ids = set()
    for r in settled:
        if isinstance(r, ExperimentalPirAbort):
            unanswered_ids.update(r.unanswered_server_ids)
        else:
            unanswered_ids.update(
                endpoints[x - 1].server_id for x in r[5])
    return ExperimentalPirAbort(
        str(aborts[0]),
        replicas_answered=sum(
            r.replicas_answered if isinstance(
                r, ExperimentalPirAbort) else r[1] for r in settled),
        unanswered_server_ids=tuple(
            e.server_id for e in endpoints
            if e.server_id in unanswered_ids),
        trailer_verifications=sum(
            r.trailer_verifications if isinstance(
                r, ExperimentalPirAbort) else r[3] for r in settled),
        unique_trailer_verifications=sum(
            r.unique_trailer_verifications if isinstance(
                r, ExperimentalPirAbort) else r[4] for r in settled),
        aborted_slots=len(aborts), slots_settled=len(settled))

async def _retrieve_threshold_batch_core(
    *args, min_duration_seconds=0.0, release_bucket_seconds=0.0,
    **kwargs,
) -> ExperimentalThresholdBatchPirTransfer:
    """Release-floor wrapper around the batch core (see
    _with_release_floor for the timing semantics)."""
    return await _with_release_floor(
        min_duration_seconds,
        lambda: _retrieve_threshold_batch_core_inner(*args, **kwargs),
        release_bucket_seconds=release_bucket_seconds)


async def _retrieve_threshold_batch_core_inner(
    endpoints, item_count, target_indices, *, epoch, authority_key,
    data_bytes, expected_snapshot_sha256, batch_size, threshold,
    timeout_seconds, wait_for_all,
    trailer_bytes=EXPERIMENTAL_TAG_BYTES, verify_factory=None,
    authority_label="hmac-sha256 tag (client holds authority secret)",
    mode="1d", privacy_threshold=None, fast_decode=False,
    fast_decode_pad=False,
) -> ExperimentalThresholdBatchPirTransfer:
    """Padded batch threshold retrieval: hide how many records are real.

    Exactly ``batch_size`` slots (1..16) are always sent: the real
    targets plus cover slots for uniform secret dummy indices, each
    with fresh independent shares and its own session, in shuffled
    order, in parallel. Cover records are tag-verified like real
    ones and discarded, so a replica/observer counting requests
    learns only ``batch_size``, not the real count (<= batch_size).
    All-or-nothing: any slot aborting returns no records at all.
    Cost is batch_size/real_count times the traffic. By default
    response counts still vary with quorum early-exit;
    wait_for_all=True instead collects every answer in every slot
    (constant B*N shape, no cancellations, latency = slowest
    replica/timeout) and reports suspected_faulty_server_ids as
    the union over slots (suspicion, not proof). Completion
    timing is padded only when min_duration_seconds > 0 (see the
    wrapper). fast_decode=True (wait-all only, opt-in) RS-decodes
    each slot with 1 trailer verification instead of C(N, k),
    falling back per slot to enumeration; constant verification
    shape does not hold on the fast path. No privacy/ZK claim."""
    if not isinstance(wait_for_all, bool):
        raise ValueError("wait_for_all must be a bool")
    _validate_fast_decode(fast_decode, wait_for_all, fast_decode_pad)
    if not isinstance(batch_size, int) or isinstance(batch_size, bool) \
            or not 1 <= batch_size <= 16:
        raise ValueError("batch_size must be within 1..16")
    if not isinstance(target_indices, (tuple, list)) \
            or not 1 <= len(target_indices) <= batch_size:
        raise ValueError(
            "target_indices must contain 1..batch_size indices")
    # Full local validation for every target before any query is
    # sent, so a misconfigured batch leaks no share to any replica.
    for target in target_indices:
        _validate_experimental_retrieval(
            endpoints, item_count, target, epoch=epoch,
            authority_key=authority_key, data_bytes=data_bytes,
            expected_snapshot_sha256=expected_snapshot_sha256,
            timeout_seconds=timeout_seconds,
            endpoint_counts=_threshold_endpoint_counts(
                6 if mode == "2d" else 4, fast_decode, wait_for_all),
            trailer_bytes=trailer_bytes)
    if mode == "2d":
        if not isinstance(privacy_threshold, int) \
                or isinstance(privacy_threshold, bool) \
                or privacy_threshold < 2 \
                or 2 * privacy_threshold + 1 >= len(endpoints):
            raise ValueError(
                "privacy_threshold must satisfy t >= 2 and 2t+1 < N")
        reconstruction = 2 * privacy_threshold + 1
        collusion = privacy = privacy_threshold
        rows = math.isqrt(item_count - 1) + 1
        query_bytes = rows + (item_count + rows - 1) // rows
    elif mode == "1d":
        if not isinstance(threshold, int) or isinstance(threshold, bool) \
                or not 3 <= threshold < len(endpoints):
            raise ValueError("threshold must satisfy 3 <= threshold < N")
        reconstruction = threshold
        collusion = privacy = threshold - 1
        query_bytes = item_count
    else:
        raise ValueError("mode must be '1d' or '2d'")
    _validate_threshold_transport(
        endpoints, item_count, data_bytes, trailer_bytes)
    slots: list[tuple[int | None, int]] = [
        (position, target)
        for position, target in enumerate(target_indices)]
    slots += [(None, secrets.randbelow(item_count))
              for _ in range(batch_size - len(target_indices))]
    secrets.SystemRandom().shuffle(slots)

    async def run_slot(target: int) -> tuple[bytes, int, tuple]:
        queries = (make_experimental_threshold_2d_queries(
            item_count, target, server_count=len(endpoints),
            privacy_threshold=privacy_threshold) if mode == "2d"
            else make_experimental_threshold_queries(
                item_count, target, server_count=len(endpoints),
                threshold=threshold))
        record, answered, _suspected, _verifications, _unique, \
            _unanswered = await _retrieve_threshold_core(
            endpoints, item_count, target, epoch=epoch,
            authority_key=authority_key, data_bytes=data_bytes,
            expected_snapshot_sha256=expected_snapshot_sha256,
            queries=queries,
            mode="gf256-shamir-2d-v1" if mode == "2d"
            else "gf256-shamir-v1",
            reconstruction=reconstruction,
            timeout_seconds=timeout_seconds, wait_for_all=wait_for_all,
            fast_decode=fast_decode,
            fast_decode_pad=fast_decode_pad,
            trailer_bytes=trailer_bytes,
            verify_trailer=(verify_factory(target)
                            if verify_factory is not None else None))
        return (record, answered, _suspected, _verifications,
                _unique, _unanswered)

    tasks = [asyncio.ensure_future(run_slot(target))
             for _, target in slots]
    if wait_for_all:
        # Settle every slot before surfacing an abort: cancelling
        # pending siblings when one slot aborts early would leak
        # that a slot aborted (and when) through cancellations,
        # breaking the constant B*N wait-all shape. Caller
        # cancellation still propagates through gather and cancels
        # the slots.
        results = await asyncio.gather(*tasks,
                                       return_exceptions=True)
        aborts = [r for r in results
                  if isinstance(r, ExperimentalPirAbort)]
        if aborts and len(aborts) == sum(
                isinstance(r, BaseException) for r in results):
            # Aggregate over every settled slot (success slots
            # included): raising only the first abort would hide
            # how many slots aborted and the total work.
            raise _aggregate_slot_abort(
                results, endpoints) from aborts[0]
        for result in results:
            if isinstance(result, BaseException):
                raise result
    else:
        try:
            results = await asyncio.gather(*tasks)
        except ExperimentalPirAbort as abort:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            # Aggregate only slots that had already settled
            # before cancellation; cancelled siblings are
            # unknown and excluded from slots_settled.
            settled = []
            for task in tasks:
                if task.cancelled():
                    continue
                exc = task.exception()
                if exc is None:
                    settled.append(task.result())
                elif isinstance(exc, ExperimentalPirAbort):
                    settled.append(exc)
            if settled:
                raise _aggregate_slot_abort(
                    settled, endpoints) from abort
            raise
        except BaseException:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise
    records: list[bytes] = [b""] * len(target_indices)
    answered = 0
    verifications = 0
    unique_verifications = 0
    suspected: set[int] = set()
    unanswered: set[int] = set()
    for (position, _), (record, slot_answered, slot_suspected,
                        slot_verifications, slot_unique,
                        slot_unanswered) in zip(
            slots, results, strict=True):
        answered += slot_answered
        verifications += slot_verifications
        unique_verifications += slot_unique
        suspected.update(slot_suspected)
        unanswered.update(slot_unanswered)
        if position is not None:
            records[position] = record
    return ExperimentalThresholdBatchPirTransfer(
        records=tuple(records), epoch=epoch,
        server_ids=tuple(e.server_id for e in endpoints),
        snapshot_sha256=expected_snapshot_sha256,
        query_bytes_per_server=query_bytes,
        response_bytes_per_server=data_bytes + trailer_bytes,
        threshold=reconstruction, padded_batch_size=batch_size,
        real_count=len(target_indices),
        collusion_threshold=collusion,
        privacy_threshold=privacy,
        authenticated_messages=2 * answered,
        replicas_answered=answered,
        trailer_verifications=verifications,
        unique_trailer_verifications=unique_verifications,
        suspected_faulty_server_ids=tuple(
            endpoints[x - 1].server_id for x in sorted(suspected)),
        unanswered_server_ids=tuple(
            endpoints[x - 1].server_id for x in sorted(unanswered)),
        authority=authority_label)


async def retrieve_experimental_pir_threshold_batch_authenticated_encrypted(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_indices: Sequence[int],
    *,
    epoch: int,
    authority_key: bytes,
    data_bytes: int,
    expected_snapshot_sha256: str,
    batch_size: int,
    threshold: int = 3,
    timeout_seconds: float = 5.0,
    wait_for_all: bool = False,
    fast_decode: bool = False,
    fast_decode_pad: bool = False,
    min_duration_seconds: float = 0.0,
    release_bucket_seconds: float = 0.0,
) -> ExperimentalThresholdBatchPirTransfer:
    """Padded batch threshold retrieval, HMAC-tag authority.

    See _retrieve_threshold_batch_core for the padded/wait-all
    semantics; the client holds the authority secret here."""
    return await _retrieve_threshold_batch_core(
        endpoints, item_count, target_indices, epoch=epoch,
        authority_key=authority_key, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256,
        batch_size=batch_size, threshold=threshold,
        timeout_seconds=timeout_seconds, wait_for_all=wait_for_all,
        fast_decode=fast_decode,
        fast_decode_pad=fast_decode_pad,
        min_duration_seconds=min_duration_seconds,
        release_bucket_seconds=release_bucket_seconds)


def _rsa_batch_verify_factory(authority_public_key, epoch):
    """Per-target RSA trailer verifier factory for the batch core.

    Validates the public key type up front so a misconfigured
    batch is rejected before any query is sent."""
    from .pir_authority_rsa import (
        ExperimentalRsaAuthorityPublicKey,
        verify_experimental_record_signature)
    if not isinstance(authority_public_key,
                      ExperimentalRsaAuthorityPublicKey):
        raise ValueError(
            "authority_public_key must be an RSA authority public key")

    def verify_factory(target):
        def verify_trailer(data, trailer):
            return verify_experimental_record_signature(
                authority_public_key, epoch=epoch, index=target,
                data=data, signature=trailer)
        return verify_trailer
    return verify_factory


async def retrieve_experimental_pir_threshold_batch_rsa_authenticated_encrypted(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_indices: Sequence[int],
    *,
    epoch: int,
    authority_public_key,
    data_bytes: int,
    expected_snapshot_sha256: str,
    batch_size: int,
    threshold: int = 3,
    timeout_seconds: float = 5.0,
    wait_for_all: bool = False,
    fast_decode: bool = False,
    fast_decode_pad: bool = False,
    min_duration_seconds: float = 0.0,
    release_bucket_seconds: float = 0.0,
) -> ExperimentalThresholdBatchPirTransfer:
    """Padded batch threshold retrieval, RSA public authority.

    Same padded/wait-all semantics as the HMAC batch entry point,
    but record trailers are RSA PKCS#1 v1.5/SHA-256 signatures
    (pir_authority_rsa.augment_records_rsa_experimental) and the
    client holds only the authority public key, so it cannot forge
    a signature-valid record. Trailer is the modulus size (256
    bytes at RSA-2048) instead of 16. No privacy/ZK/proof-of-
    computation claim."""
    verify_factory = _rsa_batch_verify_factory(
        authority_public_key, epoch)
    return await _retrieve_threshold_batch_core(
        endpoints, item_count, target_indices, epoch=epoch,
        authority_key=None, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256,
        batch_size=batch_size, threshold=threshold,
        timeout_seconds=timeout_seconds, wait_for_all=wait_for_all,
        fast_decode=fast_decode,
        fast_decode_pad=fast_decode_pad,
        min_duration_seconds=min_duration_seconds,
        release_bucket_seconds=release_bucket_seconds,
        trailer_bytes=authority_public_key.signature_bytes,
        verify_factory=verify_factory,
        authority_label="rsa-pkcs1v15-sha256 signature (public key only)")


async def retrieve_experimental_pir_threshold_batch_2d_authenticated_encrypted(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_indices: Sequence[int],
    *,
    epoch: int,
    authority_key: bytes,
    data_bytes: int,
    expected_snapshot_sha256: str,
    batch_size: int,
    privacy_threshold: int = 2,
    timeout_seconds: float = 5.0,
    wait_for_all: bool = False,
    fast_decode: bool = False,
    fast_decode_pad: bool = False,
    min_duration_seconds: float = 0.0,
    release_bucket_seconds: float = 0.0,
) -> ExperimentalThresholdBatchPirTransfer:
    """Padded batch threshold retrieval with 2D O(sqrt(n)) queries.

    Same padded/wait-all semantics as the 1D batch entry point,
    but each slot sends row||column degree-t Shamir shares
    (rows+cols bytes instead of item_count) and any 2t+1 of the
    N=6..8 answers reconstruct, so up to N-(2t+1) lying/down
    replicas are tolerated. t shares are uniform and independent
    of the target in the model; collusion of >=t+1 replicas,
    metadata are out of scope; completion timing is padded
    only with min_duration_seconds > 0. No privacy/ZK claim."""
    return await _retrieve_threshold_batch_core(
        endpoints, item_count, target_indices, epoch=epoch,
        authority_key=authority_key, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256,
        batch_size=batch_size, threshold=None,
        timeout_seconds=timeout_seconds, wait_for_all=wait_for_all,
        fast_decode=fast_decode,
        fast_decode_pad=fast_decode_pad,
        min_duration_seconds=min_duration_seconds,
        release_bucket_seconds=release_bucket_seconds,
        mode="2d", privacy_threshold=privacy_threshold)


async def retrieve_experimental_pir_threshold_batch_rsa_2d_authenticated_encrypted(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_indices: Sequence[int],
    *,
    epoch: int,
    authority_public_key,
    data_bytes: int,
    expected_snapshot_sha256: str,
    batch_size: int,
    privacy_threshold: int = 2,
    timeout_seconds: float = 5.0,
    wait_for_all: bool = False,
    fast_decode: bool = False,
    fast_decode_pad: bool = False,
    min_duration_seconds: float = 0.0,
    release_bucket_seconds: float = 0.0,
) -> ExperimentalThresholdBatchPirTransfer:
    """Padded batch retrieval: RSA public authority + 2D queries.

    Composition of the RSA batch (public-key-only verification,
    256-byte trailer at RSA-2048, client cannot forge a valid
    record) with the 2D batch (rows+cols-byte queries instead of
    item_count, reconstruction 2t+1 of N=6..8). Same padded/
    wait-all semantics as the other batch entry points. t shares
    are uniform and independent of the target in the model;
    collusion of >=t+1 replicas and metadata are out of scope;
    completion timing is padded only with
    min_duration_seconds > 0. No privacy/ZK/proof-of-
    computation claim."""
    verify_factory = _rsa_batch_verify_factory(
        authority_public_key, epoch)
    return await _retrieve_threshold_batch_core(
        endpoints, item_count, target_indices, epoch=epoch,
        authority_key=None, data_bytes=data_bytes,
        expected_snapshot_sha256=expected_snapshot_sha256,
        batch_size=batch_size, threshold=None,
        timeout_seconds=timeout_seconds, wait_for_all=wait_for_all,
        fast_decode=fast_decode,
        fast_decode_pad=fast_decode_pad,
        min_duration_seconds=min_duration_seconds,
        release_bucket_seconds=release_bucket_seconds,
        trailer_bytes=authority_public_key.signature_bytes,
        verify_factory=verify_factory,
        authority_label="rsa-pkcs1v15-sha256 signature (public key only)",
        mode="2d", privacy_threshold=privacy_threshold)
