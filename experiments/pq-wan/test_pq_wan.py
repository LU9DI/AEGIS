"""PQ handshake + anti-Sybil + WAN3 harness tests (local only, no WAN claim)."""
import hashlib
import os
import socket
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from admission_global import AdmissionController  # noqa: E402
from hybrid_handshake import (  # noqa: E402
    CLIENT_PROOF_LEN, HYBRID_CLIENT_PROOF_LEN, HYBRID_IDENTITY_PK_LEN,
    SUITE, SUITE_V2, ClientHello, HandshakeError, HybridIdentityPrivate,
    ServerHelloV2, client_finish, client_finish_authenticated,
    client_finish_hybrid_authenticated, client_finish_hybrid_identity,
    client_start, server_accept_authenticated,
    server_accept_hybrid_authenticated, server_respond,
    server_respond_hybrid_identity, server_verify_client_confirm,
)
import wan3_harness as wan3  # noqa: E402

from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.asymmetric.mlkem import (  # noqa: E402
    MLKEM768PrivateKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (  # noqa: E402
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (  # noqa: E402
    Encoding, PublicFormat,
)


def _identity():
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return private, public


def _run_handshake():
    identity_private, identity_public = _identity()
    state = client_start()
    result = server_respond(state.hello.encode(), identity_private)
    session_key, confirm = client_finish(
        state, result.hello.encode(), identity_public)
    server_verify_client_confirm(result.session_key, confirm)
    return state, result, session_key, identity_private, identity_public


# --- H1: hybrid handshake ---
def test_handshake_agrees_on_session_key():
    _state, result, session_key, _priv, _pub = _run_handshake()
    assert session_key == result.session_key
    assert len(session_key) == 32


def test_downgrade_offers_rejected_before_key_derivation():
    identity_private, _ = _identity()
    for offered in [(b"x25519-only",), (b"mlkem768-only",),
                    (SUITE, b"x25519-only"), (), (b"unknown-suite",)]:
        with pytest.raises(HandshakeError):
            client_start(offered)
        hello = ClientHello(offered, os.urandom(32), os.urandom(32),
                            os.urandom(1184))
        with pytest.raises(HandshakeError):
            server_respond(hello.encode(), identity_private)


def test_server_downgrade_and_tampering_rejected():
    identity_private, identity_public = _identity()
    state = client_start()
    result = server_respond(state.hello.encode(), identity_private)
    raw = bytearray(result.hello.encode())
    raw[-40] ^= 1  # tamper inside signature/confirm region
    with pytest.raises(HandshakeError):
        client_finish(state, bytes(raw), identity_public)
    # Wrong pinned identity (MITM relay) is rejected.
    _other_private, other_public = _identity()
    with pytest.raises(HandshakeError):
        client_finish(state, result.hello.encode(), other_public)


def test_truncated_and_low_order_rejected():
    identity_private, _ = _identity()
    state = client_start()
    with pytest.raises(HandshakeError):
        server_respond(state.hello.encode()[:-1], identity_private)
    hello = ClientHello((SUITE,), os.urandom(32), bytes(32),  # low-order
                        state.hello.mlkem_public)
    with pytest.raises(HandshakeError):
        server_respond(hello.encode(), identity_private)


def test_x25519_rfc7748_kat():
    alice = X25519PrivateKey.from_private_bytes(bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
    alice_public = alice.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw)
    assert alice_public.hex() == (
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    bob_public = X25519PublicKey.from_public_bytes(bytes.fromhex(
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"))
    assert alice.exchange(bob_public).hex() == (
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")


def test_mlkem768_sizes_and_seed_determinism():
    key = MLKEM768PrivateKey.from_seed_bytes(bytes(64))
    public = key.public_key().public_bytes_raw()
    assert len(public) == 1184
    assert hashlib.sha256(public).hexdigest() == hashlib.sha256(
        MLKEM768PrivateKey.from_seed_bytes(bytes(64))
        .public_key().public_bytes_raw()).hexdigest()
    shared, ciphertext = key.public_key().encapsulate()
    assert len(ciphertext) == 1088 and len(shared) == 32
    assert key.decapsulate(ciphertext) == shared


# --- H3: anti-Sybil many groups ---
def test_many_unregistered_groups_cannot_multiply_probation_pool():
    # 100 invented groups x 20 identities each, all flooding at t=0:
    # admissions bounded by probation burst (8), not by group count.
    controller = AdmissionController(["victim-group"], total_rate=150.0)
    admitted = sum(
        controller.admit(f"peer-{g}-{i}", f"invented-{g}", now=0.0)
        for g in range(100) for i in range(20))
    assert admitted <= 8
    # After 10 s the bound is probation_rate*T + burst = 15*10 + 8.
    admitted_later = sum(
        controller.admit(f"peer-{g}-{i}", f"invented-{g}", now=10.0)
        for g in range(100) for i in range(20))
    assert admitted + admitted_later <= 15 * 10 + 8 + 1


def test_registered_victim_not_starved_by_probation_flood():
    controller = AdmissionController(["victim-group"], total_rate=150.0)
    victim_admitted = victim_offered = 0
    for step in range(301):  # 3 s at 100 steps/s; victim offers 25/s
        now = step / 100.0
        for g in range(50):  # probation flood, many groups
            controller.admit(f"flood-{g}", f"invented-{g}", now=now)
        if step % 4 == 0:
            victim_offered += 1
            victim_admitted += controller.admit(
                "victim", "victim-group", now=now)
    assert victim_admitted / victim_offered >= 0.95


def test_state_cap_rejects_new_identities_with_signal():
    controller = AdmissionController(
        ["g"], max_tracked_peers=4, max_tracked_groups=2)
    for i in range(4):
        controller.admit(f"p{i}", "g", now=0.0)
    assert controller.admit("p-new", "g", now=0.0) is False
    assert controller.rejected_state_cap >= 1


# --- H2: WAN3 harness (loopback/fake TURN = local_only, never WAN) ---
def test_check_config_blocks_without_gate_items():
    missing = wan3.check_config([], "turn", env={})
    assert any("TURN" in item for item in missing)
    assert wan3.main(["--check-config", "--transport", "turn"]) == 2
    ready = wan3.check_config(
        ["203.0.113.1:9000", "198.51.100.2:9000", "192.0.2.3:9000"],
        "turn",
        env={"AEGIS_TURN_SERVER": "turn.example:3478",
             "AEGIS_TURN_USERNAME": "u", "AEGIS_TURN_PASSWORD": "p"})
    assert ready == []


def test_tier_classification_fail_closed():
    local = wan3.classify_tier(
        ["127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"], True)
    assert local["is_wan_measurement"] is False
    unattested = wan3.classify_tier(
        ["203.0.113.1:9000", "198.51.100.2:9000", "192.0.2.3:9000"], False)
    assert unattested["is_wan_measurement"] is False
    wan = wan3.classify_tier(
        ["203.0.113.1:9000", "198.51.100.2:9000", "192.0.2.3:9000"], True)
    assert wan["is_wan_measurement"] is True


def test_fragmentation_roundtrip_and_bounds():
    message = os.urandom(2500)
    reassembler = wan3.Reassembler()
    out = None
    for datagram in wan3.fragment(message, 7):
        out = reassembler.feed(datagram) or out
    assert out == message
    with pytest.raises(ValueError):
        wan3.fragment(os.urandom(9000), 1)


class _MemoryTransport:
    """In-memory datagram pair (sandbox may block UDP; CI also runs this)."""

    def __init__(self):
        import queue
        self.inbox = queue.Queue()
        self.peer = None

    def send(self, data):
        self.peer.inbox.put(data)

    def recv(self):
        return self.inbox.get(timeout=10)

    def set_timeout(self, seconds):
        pass


def _memory_pair():
    a, b = _MemoryTransport(), _MemoryTransport()
    a.peer, b.peer = b, a
    return a, b


def test_probe_over_memory_transport():
    identity_private, identity_public = _identity()
    client, server = _memory_pair()
    thread = threading.Thread(
        target=wan3.serve_once, args=(server, identity_private, 5),
        daemon=True)
    thread.start()
    report = wan3.probe(client, identity_public, trials=5)
    thread.join(timeout=10)
    assert report["integrity_ok"] and report["echo_ok"] == 5


def test_probe_over_direct_udp_loopback():
    identity_private, identity_public = _identity()
    try:
        server = wan3.DirectTransport(("127.0.0.1", 0), None)
    except PermissionError:
        pytest.skip("UDP blocked in this sandbox; memory/TURN tests cover logic")
    server.set_timeout(10)
    thread = threading.Thread(
        target=wan3.serve_once, args=(server, identity_private, 5),
        daemon=True)
    thread.start()
    client = wan3.DirectTransport(
        ("127.0.0.1", 0), server.sock.getsockname())
    client.set_timeout(10)
    try:
        report = wan3.probe(client, identity_public, trials=5)
    except PermissionError:
        pytest.skip("UDP send blocked in this sandbox")
    thread.join(timeout=10)
    assert report["integrity_ok"] and report["echo_ok"] == 5


class _FakeTurnServer:
    """TURN relay logic dispatched in-memory (no UDP needed)."""

    def __init__(self):
        self.address = ("127.0.0.1", 3478)
        self.allocations = {}
        self.inboxes = {}
        self._next_port = 40000

    def handle(self, raw, addr):
        msg_type, txn, attrs = wan3.parse_stun(raw)
        if msg_type == wan3.ALLOCATE_REQ and wan3.ATTR_USERNAME not in attrs:
            self._deliver(addr, wan3.stun_message(
                wan3.ALLOCATE_ERR, txn,
                [wan3._attr(wan3.ATTR_ERROR,
                            bytes([0, 0, 4, 1]) + b"Unauthorized"),
                 wan3._attr(wan3.ATTR_REALM, b"aegis-test"),
                 wan3._attr(wan3.ATTR_NONCE, b"nonce123")]))
        elif msg_type == wan3.ALLOCATE_REQ:
            relayed = ("127.0.0.1", self._next_port)
            self._next_port += 1
            self.allocations[addr] = relayed
            self._deliver(addr, wan3.stun_message(
                wan3.ALLOCATE_OK, txn,
                [wan3._attr(wan3.ATTR_XOR_RELAYED,
                            wan3._xor_addr(relayed, txn)),
                 wan3._attr(wan3.ATTR_LIFETIME,
                            (600).to_bytes(4, "big"))]))
        elif msg_type == wan3.CREATE_PERM_REQ:
            self._deliver(addr, wan3.stun_message(
                wan3.CREATE_PERM_OK, txn, []))
        elif msg_type == wan3.SEND_IND:
            peer = wan3._parse_xor_addr(attrs[wan3.ATTR_XOR_PEER])
            target = next(a for a, r in self.allocations.items()
                          if r == peer)
            self._deliver(target, wan3.stun_message(
                wan3.DATA_IND, os.urandom(12),
                [wan3._attr(wan3.ATTR_XOR_PEER,
                            wan3._xor_addr(self.allocations[addr], txn)),
                 wan3._attr(wan3.ATTR_DATA, attrs[wan3.ATTR_DATA])]))

    def _deliver(self, addr, raw):
        self.inboxes.setdefault(addr, []).append(raw)


class _FakeSocket:
    def __init__(self, server, addr):
        self.server, self.addr = server, addr

    def settimeout(self, seconds):
        pass

    def sendto(self, raw, _dest):
        self.server.handle(raw, self.addr)

    def recvfrom(self, _size):
        import time
        for _ in range(1000):
            inbox = self.server.inboxes.get(self.addr, [])
            if inbox:
                return inbox.pop(0), self.server.address
            time.sleep(0.001)
        raise socket.timeout("fake TURN inbox empty")


def test_probe_over_fake_turn_relay():
    server = _FakeTurnServer()
    identity_private, identity_public = _identity()

    def make_client(port):
        client = wan3.TurnClient.__new__(wan3.TurnClient)
        client.server = server.address
        client.username, client._password = "user", "pass"
        client.sock = _FakeSocket(server, ("127.0.0.1", port))
        client.relayed = None
        client._realm = client._nonce = client._key = None
        return client

    relay_client, initiator_client = make_client(50001), make_client(50002)
    relayed = relay_client.allocate()
    initiator_relayed = initiator_client.allocate()
    assert relayed != initiator_relayed
    relay_transport = wan3.TurnTransport(relay_client, initiator_relayed)
    thread = threading.Thread(
        target=wan3.serve_once, args=(relay_transport, identity_private, 5),
        daemon=True)
    thread.start()
    initiator = wan3.TurnTransport(initiator_client, relayed)
    report = wan3.probe(initiator, identity_public, trials=5)
    thread.join(timeout=10)
    assert report["integrity_ok"] and report["echo_ok"] == 5


# --- H4: client authentication (pinned identity, fail-closed) ---
def _auth_session(client_private=None):
    relay_private, relay_public = _identity()
    if client_private is None:
        client_private, client_public = _identity()
    else:
        client_public = client_private.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
    state = client_start()
    result = server_respond(state.hello.encode(), relay_private)
    session_key, confirm, proof = client_finish_authenticated(
        state, result.hello.encode(), relay_public, client_private)
    return (relay_private, relay_public, client_private, client_public,
            state, result, session_key, confirm, proof)


def test_pinned_client_accepted_and_keys_agree():
    (_rp, relay_public, _cp, client_public, _st, result,
     session_key, confirm, proof) = _auth_session()
    assert len(proof) == CLIENT_PROOF_LEN == 99
    assert session_key == result.session_key
    accepted = server_accept_authenticated(
        result, relay_public, confirm, proof, {client_public})
    assert accepted == client_public


def test_unpinned_and_anonymous_clients_rejected():
    (_rp, relay_public, _cp, client_public, _st, result,
     _k, confirm, proof) = _auth_session()
    _other_private, other_public = _identity()
    # Valid signature, but identity not pinned.
    with pytest.raises(HandshakeError):
        server_accept_authenticated(
            result, relay_public, confirm, proof, {other_public})
    # Anonymous: no proof / truncated / garbage / empty pinned set.
    for bad_proof in [b"", proof[:-1], os.urandom(99), confirm]:
        with pytest.raises(HandshakeError):
            server_accept_authenticated(
                result, relay_public, confirm, bad_proof, {client_public})
    with pytest.raises(HandshakeError):
        server_accept_authenticated(
            result, relay_public, confirm, proof, set())
    # No identity key on the client side: refuse, never degrade.
    relay_private, relay_public2 = _identity()
    state = client_start()
    result2 = server_respond(state.hello.encode(), relay_private)
    with pytest.raises(HandshakeError):
        client_finish_authenticated(
            state, result2.hello.encode(), relay_public2, None)


def test_proof_replay_and_cross_relay_rejected():
    client_private, client_public = _identity()
    (_rp, relay_public, _cp, _pub, _st, _res,
     _k, _confirm, proof) = _auth_session(client_private)
    # Same client + same relay identity, new session: transcript differs.
    relay_private = _rp
    state = client_start()
    result2 = server_respond(state.hello.encode(), relay_private)
    _k2, confirm2, _proof2 = client_finish_authenticated(
        state, result2.hello.encode(), relay_public, client_private)
    with pytest.raises(HandshakeError):
        server_accept_authenticated(
            result2, relay_public, confirm2, proof, {client_public})
    # Proof bound to relay A presented as if for relay B.
    _other_relay_private, other_relay_public = _identity()
    with pytest.raises(HandshakeError):
        server_accept_authenticated(
            result2, other_relay_public, confirm2, _proof2, {client_public})


def test_tampered_proof_and_bad_confirm_rejected():
    (_rp, relay_public, _cp, client_public, _st, result,
     _k, confirm, proof) = _auth_session()
    tampered = bytearray(proof)
    tampered[-1] ^= 1  # signature byte
    with pytest.raises(HandshakeError):
        server_accept_authenticated(
            result, relay_public, confirm, bytes(tampered), {client_public})
    swapped = bytearray(proof)
    swapped[3] ^= 1  # claimed client public key byte
    with pytest.raises(HandshakeError):
        server_accept_authenticated(
            result, relay_public, confirm, bytes(swapped), {client_public})
    # Valid proof does not rescue a bad HMAC confirmation.
    with pytest.raises(HandshakeError):
        server_accept_authenticated(
            result, relay_public, os.urandom(32), proof, {client_public})


def test_probe_over_memory_transport_authenticated():
    relay_private, relay_public = _identity()
    client_private, client_public = _identity()
    client, server = _memory_pair()
    thread = threading.Thread(
        target=wan3.serve_once,
        args=(server, relay_private, 5),
        kwargs={"pinned_client_publics": {client_public}}, daemon=True)
    thread.start()
    report = wan3.probe(client, relay_public, trials=5,
                        client_identity_private=client_private)
    thread.join(timeout=10)
    assert report["client_authenticated"] is True
    assert report["integrity_ok"] and report["echo_ok"] == 5


def test_serve_requiring_auth_rejects_anonymous_probe():
    relay_private, relay_public = _identity()
    _client_private, client_public = _identity()
    client, server = _memory_pair()
    errors = []

    def serve():
        try:
            wan3.serve_once(server, relay_private, 1,
                            pinned_client_publics={client_public})
        except Exception as exc:  # noqa: BLE001 - asserted below
            errors.append(exc)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    # Anonymous probe: its first echo is consumed as the "proof" and
    # rejected; the echo never comes back, so probe fails/times out
    # on the memory transport instead of being served.
    client.inbox_timeout = None
    import queue as _queue
    orig_recv = client.recv

    def recv_short():
        try:
            return client.inbox.get(timeout=2)
        except _queue.Empty:
            raise TimeoutError("no echo: rejected as required")

    client.recv = recv_short
    try:
        report = wan3.probe(client, relay_public, trials=1)
        # Never served: no echo comes back.
        assert report["echo_ok"] == 0 and report["integrity_ok"] is False
        assert report["client_authenticated"] is False
    finally:
        client.recv = orig_recv
    thread.join(timeout=10)
    assert errors and isinstance(errors[0], HandshakeError)


# --- H5: hybrid identity Ed25519+ML-DSA-65 (dual, fail-closed) ---
def _hybrid_session(client_identity=None, relay_identity=None):
    relay = relay_identity or HybridIdentityPrivate.generate()
    client = client_identity or HybridIdentityPrivate.generate()
    state = client_start((SUITE_V2,))
    result = server_respond_hybrid_identity(state.hello.encode(), relay)
    session_key, confirm, proof = client_finish_hybrid_authenticated(
        state, result.hello.encode(), relay.public_raw, client)
    return relay, client, state, result, session_key, confirm, proof


def test_hybrid_identity_accepted_and_keys_agree():
    relay, client, _st, result, session_key, confirm, proof = \
        _hybrid_session()
    assert len(client.public_raw) == HYBRID_IDENTITY_PK_LEN == 1984
    assert len(proof) == HYBRID_CLIENT_PROOF_LEN == 5360
    assert session_key == result.session_key
    accepted = server_accept_hybrid_authenticated(
        result, relay.public_raw, confirm, proof, {client.public_raw})
    assert accepted == client.public_raw
    # Anonymous client against a dual-verified relay also works.
    state = client_start((SUITE_V2,))
    result2 = server_respond_hybrid_identity(state.hello.encode(), relay)
    key2, confirm2 = client_finish_hybrid_identity(
        state, result2.hello.encode(), relay.public_raw)
    assert key2 == result2.session_key
    server_verify_client_confirm(result2.session_key, confirm2)


def test_hybrid_downgrade_rejected_both_directions():
    relay = HybridIdentityPrivate.generate()
    classical_private, classical_public = _identity()
    # v1 offer to the v2 server, and v2 offer to the v1 server.
    state_v1 = client_start()
    with pytest.raises(HandshakeError):
        server_respond_hybrid_identity(state_v1.hello.encode(), relay)
    state_v2 = client_start((SUITE_V2,))
    with pytest.raises(HandshakeError):
        server_respond(state_v2.hello.encode(), classical_private)
    # Mixed/extra offers never start.
    for offered in [(SUITE, SUITE_V2), (SUITE_V2, SUITE),
                    (b"ed25519-only",), (b"mldsa65-only",)]:
        with pytest.raises(HandshakeError):
            client_start(offered)
    # SH1 (classical relay) presented to a v2 client.
    state = client_start((SUITE_V2,))
    # Forge an SH1 by running v1 with a fresh state, then replay its
    # hello bytes into the v2 finish: rejected as downgrade.
    v1_state = client_start()
    v1_result = server_respond(v1_state.hello.encode(), classical_private)
    with pytest.raises(HandshakeError):
        client_finish_hybrid_identity(
            state, v1_result.hello.encode(), relay.public_raw)
    # Classical 32-byte pin on the v2 path, and bare Ed25519 keys
    # where a hybrid identity is required: refused, never degraded.
    result = server_respond_hybrid_identity(state.hello.encode(), relay)
    with pytest.raises(HandshakeError):
        client_finish_hybrid_identity(
            state, result.hello.encode(), classical_public)
    with pytest.raises(HandshakeError):
        client_finish_hybrid_authenticated(
            state, result.hello.encode(), relay.public_raw,
            classical_private)
    with pytest.raises(HandshakeError):
        server_respond_hybrid_identity(
            client_start((SUITE_V2,)).hello.encode(), classical_private)
    with pytest.raises(HandshakeError):
        HybridIdentityPrivate(classical_private, None)
    with pytest.raises(HandshakeError):
        HybridIdentityPrivate(None, relay.mldsa65_private)


def test_hybrid_tamper_either_half_rejected():
    relay, client, _st, result, _k, confirm, proof = _hybrid_session()
    # Tamper relay Ed25519 half, then ML-DSA half, in the SH2.
    state = client_start((SUITE_V2,))
    fresh = server_respond_hybrid_identity(state.hello.encode(), relay)
    hello = ServerHelloV2.decode(fresh.hello.encode())
    for field in ("ed_signature", "mldsa_signature"):
        bad = bytearray(getattr(hello, field))
        bad[0] ^= 1
        tampered = ServerHelloV2(
            hello.suite, hello.nonce, hello.x25519_public,
            hello.mlkem_ciphertext,
            bytes(bad) if field == "ed_signature" else hello.ed_signature,
            bytes(bad) if field == "mldsa_signature"
            else hello.mldsa_signature,
            hello.confirm)
        with pytest.raises(HandshakeError):
            client_finish_hybrid_identity(
                state, tampered.encode(), relay.public_raw)
    # Tamper client proof: Ed sig byte, ML-DSA sig byte, claimed pk.
    for index in (3, 3 + HYBRID_IDENTITY_PK_LEN,
                  HYBRID_CLIENT_PROOF_LEN - 1):
        bad_proof = bytearray(proof)
        bad_proof[index] ^= 1
        with pytest.raises(HandshakeError):
            server_accept_hybrid_authenticated(
                result, relay.public_raw, confirm, bytes(bad_proof),
                {client.public_raw})
    # Valid proof does not rescue a bad HMAC confirmation.
    with pytest.raises(HandshakeError):
        server_accept_hybrid_authenticated(
            result, relay.public_raw, os.urandom(32), proof,
            {client.public_raw})


def test_hybrid_unpinned_anonymous_and_v1_proof_rejected():
    relay, client, _st, result, _k, confirm, proof = _hybrid_session()
    other = HybridIdentityPrivate.generate()
    _classical_private, classical_public = _identity()
    with pytest.raises(HandshakeError):  # valid dual sig, not pinned
        server_accept_hybrid_authenticated(
            result, relay.public_raw, confirm, proof, {other.public_raw})
    for bad_proof in [b"", proof[:-1], os.urandom(HYBRID_CLIENT_PROOF_LEN),
                      confirm]:
        with pytest.raises(HandshakeError):
            server_accept_hybrid_authenticated(
                result, relay.public_raw, confirm, bad_proof,
                {client.public_raw})
    for bad_pins in [set(), {classical_public}, {client.public_raw[:32]},
                     None]:
        with pytest.raises(HandshakeError):
            server_accept_hybrid_authenticated(
                result, relay.public_raw, confirm, proof, bad_pins)
    # A v1 CA1 proof (classical identity) is not a v2 proof.
    _rp, _rpub, _cp, _cpub, _s, _r, _k1, _c1, v1_proof = _auth_session()
    assert len(v1_proof) == CLIENT_PROOF_LEN
    with pytest.raises(HandshakeError):
        server_accept_hybrid_authenticated(
            result, relay.public_raw, confirm, v1_proof,
            {client.public_raw})


def test_hybrid_replay_cross_relay_and_mix_and_match_rejected():
    relay, client, _st, _res, _k, _confirm, proof = _hybrid_session()
    # Replay into a new session with the same relay+client.
    state = client_start((SUITE_V2,))
    result2 = server_respond_hybrid_identity(state.hello.encode(), relay)
    _k2, confirm2, proof2 = client_finish_hybrid_authenticated(
        state, result2.hello.encode(), relay.public_raw, client)
    with pytest.raises(HandshakeError):
        server_accept_hybrid_authenticated(
            result2, relay.public_raw, confirm2, proof,
            {client.public_raw})
    # Proof bound to relay A presented as if for relay B.
    other_relay = HybridIdentityPrivate.generate()
    with pytest.raises(HandshakeError):
        server_accept_hybrid_authenticated(
            result2, other_relay.public_raw, confirm2, proof2,
            {client.public_raw})
    # Mix-and-match: Ed half of the pinned client + ML-DSA half of
    # another identity (and vice versa) is a different hybrid key.
    stranger = HybridIdentityPrivate.generate()
    for composite in (
            HybridIdentityPrivate(client.ed25519_private,
                                  stranger.mldsa65_private),
            HybridIdentityPrivate(stranger.ed25519_private,
                                  client.mldsa65_private)):
        _r, _c, _s, res, _kk, conf, comp_proof = _hybrid_session(
            client_identity=composite, relay_identity=relay)
        assert composite.public_raw != client.public_raw
        with pytest.raises(HandshakeError):
            server_accept_hybrid_authenticated(
                res, relay.public_raw, conf, comp_proof,
                {client.public_raw})


def test_probe_over_memory_transport_hybrid_identity():
    relay = HybridIdentityPrivate.generate()
    client = HybridIdentityPrivate.generate()
    client_t, server_t = _memory_pair()
    thread = threading.Thread(
        target=wan3.serve_once,
        args=(server_t, None, 5),
        kwargs={"hybrid_identity_private": relay,
                "pinned_hybrid_client_publics": {client.public_raw}},
        daemon=True)
    thread.start()
    report = wan3.probe(
        client_t, b"", trials=5,
        hybrid_identity_public_raw=relay.public_raw,
        client_hybrid_identity_private=client)
    thread.join(timeout=10)
    assert report["identity_hybrid"] is True
    assert report["client_authenticated"] is True
    assert report["integrity_ok"] and report["echo_ok"] == 5
    # Mixing classical and hybrid options is refused before any I/O.
    with pytest.raises(HandshakeError):
        wan3.probe(client_t, b"", trials=1,
                   client_hybrid_identity_private=client)
    classical_private, _pub = _identity()
    with pytest.raises(HandshakeError):
        wan3.serve_once(server_t, classical_private, 1,
                        pinned_hybrid_client_publics={client.public_raw})
