#!/usr/bin/env python3
"""Cloudflare TURN support for the WAN3 harness/campaign (fail-closed).

Two credential sources, exactly one must be complete; partial config
is an error, never a silent fallback:

1. Cloudflare TURN key (preferred): ``AEGIS_CLOUDFLARE_TURN_KEY_ID``
   + ``AEGIS_CLOUDFLARE_TURN_API_TOKEN`` (the key secret) from the
   vault/env of the node. This module exchanges them for short-lived
   ephemeral credentials via
   ``POST https://rtc.live.cloudflare.com/v1/turn/keys/<id>/credentials/generate-ice-servers``
   (``{"ttl": <seconds>}``, Bearer auth). The long-lived secret never
   reaches the TURN wire, a report, a log line or an exception.
2. Pre-generated ephemeral credentials (previous path, unchanged):
   ``AEGIS_TURN_SERVER`` + ``AEGIS_TURN_USERNAME`` +
   ``AEGIS_TURN_PASSWORD``.

Secrets are read only from env (never chat/repo/files), are redacted
from ``repr`` and never echoed in errors: HTTP failures report the
status code only, because a response body may contain credentials.
Validation is fail-closed: fixed HTTPS host (no redirects followed),
bounded TTL, bounded response size, TURN URL must be a Cloudflare
UDP endpoint, expired username (``<expiry>:...`` prefix) refused
before use. No account/key/host is created here; creating the free
TURN key in the dashboard is Lucas's gate (docs/CLOUDFLARE-TURN.md).
If any dashboard screen asks for a card/payment: stop (zero cost).
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

KEY_ID_ENV = "AEGIS_CLOUDFLARE_TURN_KEY_ID"
API_TOKEN_ENV = "AEGIS_CLOUDFLARE_TURN_API_TOKEN"
TTL_ENV = "AEGIS_CLOUDFLARE_TURN_TTL"
STATIC_ENVS = ("AEGIS_TURN_SERVER", "AEGIS_TURN_USERNAME",
               "AEGIS_TURN_PASSWORD")

API_HOST = "rtc.live.cloudflare.com"
DEFAULT_SERVER = "turn.cloudflare.com:3478"
DEFAULT_TTL_S = 3600
MIN_TTL_S = 60
MAX_TTL_S = 86400          # campaign needs minutes; cap well below CF max
MAX_RESPONSE_BYTES = 65536
EXPIRY_SKEW_S = 30         # refuse credentials expiring within this window

_KEY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_TURN_URL_RE = re.compile(
    r"^turn:([A-Za-z0-9.-]+\.cloudflare\.com):(\d{1,5})"
    r"(?:\?transport=(udp|tcp))?$")


class CloudflareTurnError(RuntimeError):
    """Fail-closed TURN config/credential error. Never carries secrets."""


@dataclass(frozen=True)
class TurnCredentials:
    server: str            # host:port for wan3_harness.TurnClient
    username: str
    password: str
    source: str            # "cloudflare-key" | "static-env"
    expires_at: int | None = None   # unix seconds, when username encodes it

    def __repr__(self) -> str:  # secrets never in logs/reports
        return (f"TurnCredentials(server={self.server!r}, "
                f"source={self.source!r}, expires_at={self.expires_at!r}, "
                "username=<redacted>, password=<redacted>)")


def _clean(value) -> str:
    return value.strip() if isinstance(value, str) else ""


def _username_expiry(username: str) -> int | None:
    head, sep, _ = username.partition(":")
    if sep and head.isdigit():
        return int(head)
    return None


def _check_not_expired(username: str, now: float) -> int | None:
    expiry = _username_expiry(username)
    if expiry is not None and expiry <= now + EXPIRY_SKEW_S:
        raise CloudflareTurnError(
            "TURN username already expired (or within "
            f"{EXPIRY_SKEW_S}s); generate fresh ephemeral credentials")
    return expiry


def missing_turn_gate_items(env: dict) -> list[str]:
    """Gate items for --check-config/campaign. Pure; touches no network.

    Empty list = one complete credential source is present. Names
    only; values are never inspected beyond presence here.
    """
    cf = [n for n in (KEY_ID_ENV, API_TOKEN_ENV) if _clean(env.get(n))]
    static = [n for n in STATIC_ENVS if _clean(env.get(n))]
    if len(cf) == 2 or len(static) == 3:
        if len(cf) == 2 and static:
            return ["ambiguous TURN config: both Cloudflare key env and "
                    "static AEGIS_TURN_* env present; keep exactly one "
                    "source (fail-closed)"]
        return []
    if cf:
        missing = [n for n in (KEY_ID_ENV, API_TOKEN_ENV)
                   if not _clean(env.get(n))]
        return [f"{n} env (vault only, never chat/repo/log)"
                for n in missing]
    if static:
        missing = [n for n in STATIC_ENVS if not _clean(env.get(n))]
        return [f"{n} env (vault only, never chat/repo/log)"
                for n in missing]
    return ["TURN credentials env: either "
            f"{KEY_ID_ENV}+{API_TOKEN_ENV} (Cloudflare TURN key from "
            "vault; creating the free key is Lucas's dashboard gate, "
            "stop if a card is requested) or AEGIS_TURN_SERVER+"
            "AEGIS_TURN_USERNAME+AEGIS_TURN_PASSWORD (pre-generated "
            "ephemeral credentials)"]


def load_key_from_env(env: dict) -> tuple[str, str]:
    key_id, token = _clean(env.get(KEY_ID_ENV)), _clean(env.get(API_TOKEN_ENV))
    if not key_id or not token:
        raise CloudflareTurnError(
            f"{KEY_ID_ENV} and {API_TOKEN_ENV} must both be set in env "
            "(vault only, never chat/repo/log)")
    if not _KEY_ID_RE.match(key_id):
        raise CloudflareTurnError(
            f"{KEY_ID_ENV} has unexpected characters; refusing to build "
            "the credential URL (fail-closed)")
    if len(token) < 8 or any(c.isspace() or ord(c) < 0x20 for c in token):
        raise CloudflareTurnError(
            f"{API_TOKEN_ENV} looks malformed (too short or contains "
            "whitespace/control characters)")
    return key_id, token


def parse_ttl(env: dict, ttl: int | None = None) -> int:
    if ttl is None:
        raw = _clean(env.get(TTL_ENV))
        if not raw:
            return DEFAULT_TTL_S
        if not raw.isdigit():
            raise CloudflareTurnError(f"{TTL_ENV} must be integer seconds")
        ttl = int(raw)
    if not isinstance(ttl, int) or isinstance(ttl, bool) \
            or not (MIN_TTL_S <= ttl <= MAX_TTL_S):
        raise CloudflareTurnError(
            f"TURN credential TTL must be {MIN_TTL_S}..{MAX_TTL_S}s "
            f"(got {ttl!r}); campaign runs need minutes, not days")
    return ttl


def parse_ice_servers(payload, ttl: int, now: float) -> TurnCredentials:
    """Validate a generate-ice-servers payload; fail closed on any doubt.

    Accepts both documented shapes: ``iceServers`` as list of entries
    or as a single entry object. Picks the Cloudflare TURN/UDP URL
    (3478 preferred); STUN-only or non-Cloudflare TURN is refused so a
    compromised/misrouted response cannot redirect the relay.
    """
    if not isinstance(payload, dict) or "iceServers" not in payload:
        raise CloudflareTurnError("Cloudflare response missing iceServers")
    entries = payload["iceServers"]
    if isinstance(entries, dict):
        entries = [entries]
    if not isinstance(entries, list) or not entries:
        raise CloudflareTurnError("Cloudflare iceServers is empty/not a list")
    best = None  # (preference, server, username, credential)
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        username = _clean(entry.get("username"))
        credential = entry.get("credential")
        credential = credential if isinstance(credential, str) else ""
        urls = entry.get("urls")
        if isinstance(urls, str):
            urls = [urls]
        if not username or not credential or not isinstance(urls, list):
            continue
        for url in urls:
            if not isinstance(url, str):
                continue
            match = _TURN_URL_RE.match(url.strip())
            if not match:
                continue
            host, port, transport = match.groups()
            if transport == "tcp":
                continue  # harness speaks TURN/UDP only
            port = int(port)
            if not (1 <= port <= 65535):
                continue
            preference = 0 if (host, port) == ("turn.cloudflare.com", 3478) \
                else 1
            candidate = (preference, f"{host}:{port}", username, credential)
            if best is None or candidate[0] < best[0]:
                best = candidate
    if best is None:
        raise CloudflareTurnError(
            "no usable Cloudflare TURN/UDP iceServer with username+"
            "credential in response (fail-closed; STUN-only refused)")
    _, server, username, credential = best
    expiry = _check_not_expired(username, now)
    if expiry is not None and expiry > now + ttl + 300:
        raise CloudflareTurnError(
            "TURN username expiry far beyond requested TTL; refusing "
            "(fail-closed)")
    return TurnCredentials(server=server, username=username,
                           password=credential, source="cloudflare-key",
                           expires_at=expiry)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # 3xx surfaces as HTTPError -> fail closed


def _default_opener(request, timeout: float):
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        return exc.code, b""  # body dropped: may contain credentials


def generate_ephemeral_credentials(env: dict, ttl: int | None = None,
                                   opener=None, timeout: float = 10.0,
                                   now: float | None = None
                                   ) -> TurnCredentials:
    """Exchange the vault-held TURN key for ephemeral credentials.

    ``opener(request, timeout) -> (status, body_bytes)`` is injectable
    for offline mock tests; the default is HTTPS to the fixed
    Cloudflare host with redirects refused.
    """
    key_id, token = load_key_from_env(env)
    ttl = parse_ttl(env, ttl)
    now = time.time() if now is None else now
    url = (f"https://{API_HOST}/v1/turn/keys/"
           f"{urllib.parse.quote(key_id, safe='')}"
           "/credentials/generate-ice-servers")
    request = urllib.request.Request(
        url, data=json.dumps({"ttl": ttl}).encode(),
        method="POST",
        headers={"Authorization": f"Bearer {token}",
                 "Content-Type": "application/json"})
    try:
        status, body = (opener or _default_opener)(request, timeout)
    except CloudflareTurnError:
        raise
    except Exception as exc:  # network/TLS/timeout: type only, no detail
        raise CloudflareTurnError(
            f"Cloudflare TURN credential request failed "
            f"({type(exc).__name__}); no fallback (fail-closed)") from None
    if status not in (200, 201):
        raise CloudflareTurnError(
            f"Cloudflare TURN credential request HTTP {status}; "
            "check key in vault/dashboard (body withheld: may contain "
            "credentials)")
    if len(body) > MAX_RESPONSE_BYTES:
        raise CloudflareTurnError("Cloudflare response too large; refused")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise CloudflareTurnError(
            "Cloudflare response is not valid JSON; refused") from None
    return parse_ice_servers(payload, ttl, now)


def _static_credentials(env: dict, now: float) -> TurnCredentials:
    server = _clean(env.get("AEGIS_TURN_SERVER"))
    username = _clean(env.get("AEGIS_TURN_USERNAME"))
    password = env.get("AEGIS_TURN_PASSWORD")
    password = password if isinstance(password, str) else ""
    host, _, port = server.rpartition(":")
    if not host or not port.isdigit() or not (1 <= int(port) <= 65535):
        raise CloudflareTurnError(
            "AEGIS_TURN_SERVER must be host:port with a valid port")
    if not username or not password:
        raise CloudflareTurnError(
            "AEGIS_TURN_USERNAME/AEGIS_TURN_PASSWORD must be set in env")
    expiry = _check_not_expired(username, now)
    return TurnCredentials(server=server, username=username,
                           password=password, source="static-env",
                           expires_at=expiry)


def resolve_turn_credentials(env: dict | None = None, opener=None,
                             timeout: float = 10.0,
                             now: float | None = None) -> TurnCredentials:
    """Resolve exactly one credential source from env, fail-closed."""
    env = os.environ if env is None else env
    now = time.time() if now is None else now
    missing = missing_turn_gate_items(env)
    if missing:
        raise CloudflareTurnError(
            "TURN gate items missing: " + "; ".join(missing))
    if _clean(env.get(KEY_ID_ENV)):
        creds = generate_ephemeral_credentials(
            env, opener=opener, timeout=timeout, now=now)
        declared = _clean(env.get("AEGIS_TURN_SERVER"))
        if declared and declared != creds.server:
            raise CloudflareTurnError(
                "AEGIS_TURN_SERVER disagrees with the Cloudflare TURN "
                "endpoint returned; refusing ambiguous config")
        return creds
    return _static_credentials(env, now)
