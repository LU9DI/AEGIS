"""Offline mock tests for Cloudflare TURN support (no network, no key).

Every HTTP exchange is an injected opener double. Fake secrets below
are test fixtures only; assertions also prove they never leak into
reprs, gate items or exception messages.
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cloudflare_turn as cf  # noqa: E402

NOW = 1_800_000_000
KEY_ENV = {cf.KEY_ID_ENV: "key-id_123", cf.API_TOKEN_ENV: "fake-token-xyz"}
STATIC_ENV = {"AEGIS_TURN_SERVER": "turn.example:3478",
              "AEGIS_TURN_USERNAME": "u-static",
              "AEGIS_TURN_PASSWORD": "p-static"}


def payload(username=None, credential="eph-credential", urls=None):
    username = username or f"{NOW + 3600}:aegis"
    return {"iceServers": [
        {"urls": ["stun:stun.cloudflare.com:3478"]},
        {"urls": urls or ["turn:turn.cloudflare.com:3478?transport=udp",
                          "turn:turn.cloudflare.com:3478?transport=tcp",
                          "turns:turn.cloudflare.com:5349?transport=tcp"],
         "username": username, "credential": credential}]}


def opener_returning(status, body):
    seen = {}

    def opener(request, timeout):
        seen["url"] = request.full_url
        seen["method"] = request.get_method()
        seen["auth"] = request.headers.get("Authorization")
        seen["body"] = json.loads(request.data.decode())
        return status, body if isinstance(body, bytes) \
            else json.dumps(body).encode()

    opener.seen = seen
    return opener


# --- gate items (pure, no network) ---

def test_gate_empty_env_lists_both_options():
    missing = cf.missing_turn_gate_items({})
    assert len(missing) == 1
    assert cf.KEY_ID_ENV in missing[0]
    assert "AEGIS_TURN_PASSWORD" in missing[0]


def test_gate_complete_sources_pass_partial_fails():
    assert cf.missing_turn_gate_items(KEY_ENV) == []
    assert cf.missing_turn_gate_items(STATIC_ENV) == []
    assert cf.missing_turn_gate_items({cf.KEY_ID_ENV: "k"}) == [
        f"{cf.API_TOKEN_ENV} env (vault only, never chat/repo/log)"]
    partial = dict(STATIC_ENV)
    del partial["AEGIS_TURN_PASSWORD"]
    assert any("AEGIS_TURN_PASSWORD" in m
               for m in cf.missing_turn_gate_items(partial))


def test_gate_both_sources_is_ambiguous_fail_closed():
    missing = cf.missing_turn_gate_items({**KEY_ENV, **STATIC_ENV})
    assert missing and "ambiguous" in missing[0]


# --- key loading / TTL validation ---

def test_load_key_rejects_injection_and_malformed_token():
    with pytest.raises(cf.CloudflareTurnError):
        cf.load_key_from_env({cf.KEY_ID_ENV: "../etc",
                              cf.API_TOKEN_ENV: "fake-token-xyz"})
    with pytest.raises(cf.CloudflareTurnError):
        cf.load_key_from_env({cf.KEY_ID_ENV: "ok",
                              cf.API_TOKEN_ENV: "has space in it"})
    assert cf.load_key_from_env(KEY_ENV)[0] == "key-id_123"


def test_ttl_bounds():
    assert cf.parse_ttl({}) == 3600
    assert cf.parse_ttl({cf.TTL_ENV: "600"}) == 600
    for bad in ("0", "59", "86401", "abc", "-5"):
        with pytest.raises(cf.CloudflareTurnError):
            cf.parse_ttl({cf.TTL_ENV: bad})


# --- ephemeral generation via mock opener ---

def test_generate_happy_path_request_shape():
    opener = opener_returning(201, payload())
    creds = cf.generate_ephemeral_credentials(KEY_ENV, opener=opener,
                                              now=NOW)
    assert creds.server == "turn.cloudflare.com:3478"
    assert creds.source == "cloudflare-key"
    assert creds.expires_at == NOW + 3600
    assert opener.seen["url"] == (
        "https://rtc.live.cloudflare.com/v1/turn/keys/key-id_123"
        "/credentials/generate-ice-servers")
    assert opener.seen["method"] == "POST"
    assert opener.seen["auth"] == "Bearer fake-token-xyz"
    assert opener.seen["body"] == {"ttl": 3600}


def test_generate_accepts_dict_shape_and_alt_udp_port():
    body = {"iceServers": {
        "urls": "turn:turn.cloudflare.com:53?transport=udp",
        "username": f"{NOW + 600}:aegis", "credential": "c"}}
    creds = cf.generate_ephemeral_credentials(
        KEY_ENV, opener=opener_returning(200, body), now=NOW)
    assert creds.server == "turn.cloudflare.com:53"


def test_generate_http_error_withholds_body_and_secret():
    opener = opener_returning(401, b'{"error":"fake-token-xyz leaked?"}')
    with pytest.raises(cf.CloudflareTurnError) as exc:
        cf.generate_ephemeral_credentials(KEY_ENV, opener=opener, now=NOW)
    assert "401" in str(exc.value)
    assert "fake-token-xyz" not in str(exc.value)


def test_generate_network_failure_fail_closed():
    def boom(request, timeout):
        raise TimeoutError("fake-token-xyz in detail")

    with pytest.raises(cf.CloudflareTurnError) as exc:
        cf.generate_ephemeral_credentials(KEY_ENV, opener=boom, now=NOW)
    assert "TimeoutError" in str(exc.value)
    assert "fake-token-xyz" not in str(exc.value)


@pytest.mark.parametrize("body", [
    b"not json",
    json.dumps({}).encode(),
    json.dumps({"iceServers": []}).encode(),
    json.dumps({"iceServers": [
        {"urls": ["stun:stun.cloudflare.com:3478"]}]}).encode(),
    # non-Cloudflare relay must never be accepted (redirect guard)
    json.dumps(payload(urls=["turn:evil.example:3478?transport=udp"])).encode(),
    # TCP-only is unusable by the UDP harness
    json.dumps(payload(
        urls=["turn:turn.cloudflare.com:3478?transport=tcp"])).encode(),
    json.dumps(payload(credential="")).encode(),
    b"x" * (cf.MAX_RESPONSE_BYTES + 1),
])
def test_generate_rejects_bad_payloads(body):
    with pytest.raises(cf.CloudflareTurnError):
        cf.generate_ephemeral_credentials(
            KEY_ENV, opener=opener_returning(200, body), now=NOW)


def test_expired_or_overlong_username_refused():
    with pytest.raises(cf.CloudflareTurnError):
        cf.generate_ephemeral_credentials(
            KEY_ENV, opener=opener_returning(
                200, payload(username=f"{NOW - 1}:aegis")), now=NOW)
    with pytest.raises(cf.CloudflareTurnError):
        cf.generate_ephemeral_credentials(
            KEY_ENV, opener=opener_returning(
                200, payload(username=f"{NOW + 999999}:aegis")), now=NOW)


# --- resolve: precedence, static path, redaction ---

def test_resolve_static_env_unchanged():
    creds = cf.resolve_turn_credentials(STATIC_ENV, now=NOW)
    assert (creds.server, creds.source) == ("turn.example:3478", "static-env")


def test_resolve_static_expired_username_refused():
    env = dict(STATIC_ENV, AEGIS_TURN_USERNAME=f"{NOW - 10}:aegis")
    with pytest.raises(cf.CloudflareTurnError):
        cf.resolve_turn_credentials(env, now=NOW)


def test_resolve_cloudflare_and_server_mismatch_refused():
    opener = opener_returning(201, payload())
    creds = cf.resolve_turn_credentials(KEY_ENV, opener=opener, now=NOW)
    assert creds.server == "turn.cloudflare.com:3478"
    env = dict(KEY_ENV, AEGIS_TURN_SERVER="turn.example:3478")
    with pytest.raises(cf.CloudflareTurnError):
        cf.resolve_turn_credentials(env, opener=opener, now=NOW)


def test_resolve_missing_gate_names_only():
    with pytest.raises(cf.CloudflareTurnError) as exc:
        cf.resolve_turn_credentials({}, now=NOW)
    assert cf.API_TOKEN_ENV in str(exc.value)


def test_secrets_never_in_repr():
    creds = cf.resolve_turn_credentials(STATIC_ENV, now=NOW)
    assert "p-static" not in repr(creds)
    assert "u-static" not in repr(creds)
    assert "<redacted>" in repr(creds)
