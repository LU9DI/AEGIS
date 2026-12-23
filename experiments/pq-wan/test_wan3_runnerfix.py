"""Regression tests for the WAN3 TURN runner fix (2026-12-23).

Blockades reproduced here, with an in-memory fake TURN network (no
sockets, no credentials, no WAN claim):

1. Old runner allocated a fresh TURN relayed address per handshake
   while --serve answered only the one --peer-relayed fixed in
   advance: handshake 1 worked, 2+ answered to the dead port.
2. tier() was fed relayed endpoints: allocations from one TURN
   service share the relay IP (ports differ), so 30/30 still read
   LOCAL_ONLY. --endpoint must be the underlying node (mapped/srflx),
   the hop runs over relayed, and the report must declare
   relay_route explicitly (ratification is Lucas's decision; without
   --relay-ratified the verdict is capped, never PASS_WAN).
"""
import json
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import wan3_campaign as camp  # noqa: E402
import wan3_harness as wan3  # noqa: E402

from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey)
from cryptography.hazmat.primitives.serialization import (  # noqa: E402
    Encoding, PrivateFormat, PublicFormat, NoEncryption)

RELAY_IP = "198.51.100.7"          # TEST-NET-2: every allocation, same IP
UNDERLYING = ["203.0.113.10:40000", "203.0.113.20:40000",
              "203.0.113.30:40000"]  # TEST-NET-3 mapped/srflx per node
PUB = "ab" * 32
TURN_ENV = {"AEGIS_TURN_SERVER": "turn.example:3478",
            "AEGIS_TURN_USERNAME": "u-secret",
            "AEGIS_TURN_PASSWORD": "p-secret"}


class FakeTurnNetwork:
    """TURN semantics: permission is per peer IP; data goes to the
    exact relayed host:port. strict_recipient_permission models a
    server that drops Data indications to allocations without a
    permission for the sender IP (then peer learning cannot see the
    first indication and --peer-relayed remains the fallback)."""

    def __init__(self, strict_recipient_permission=False):
        self.strict = strict_recipient_permission
        self.allocations = {}
        self.permission_calls = []
        self.refresh_calls = []
        self._next_port = 49152
        self._lock = threading.Lock()

    def allocate(self, mapped_host):
        with self._lock:
            relayed = (RELAY_IP, self._next_port)
            self._next_port += 1
            self.allocations[relayed] = {
                "inbox": [], "cond": threading.Condition(),
                "permissions": set(),
                "mapped": (mapped_host, 40000 + len(self.allocations)),
            }
            return relayed, self.allocations[relayed]["mapped"]

    def create_permission(self, relayed, peer):
        self.permission_calls.append((relayed, peer))
        self.allocations[relayed]["permissions"].add(peer[0])

    def refresh(self, relayed, lifetime):
        self.refresh_calls.append((relayed, lifetime))

    def send(self, sender, peer, data):
        alloc = self.allocations.get(peer)
        if alloc is None:
            return  # dead relayed port: silently dropped, like real TURN
        if peer[0] not in self.allocations[sender]["permissions"]:
            return  # sender never created permission for the peer IP
        if self.strict and sender[0] not in alloc["permissions"]:
            return  # recipient has no permission for sender IP
        with alloc["cond"]:
            alloc["inbox"].append((data, sender))
            alloc["cond"].notify()

    def recv(self, relayed, timeout):
        alloc = self.allocations[relayed]
        with alloc["cond"]:
            if not alloc["inbox"]:
                alloc["cond"].wait(timeout)
            if not alloc["inbox"]:
                raise TimeoutError("fake TURN inbox empty")
            return alloc["inbox"].pop(0)


class _SockStub:
    def settimeout(self, _seconds):
        pass


class FakeTurnClient:
    """Same surface TurnTransport/campaign use on wan3.TurnClient."""

    def __init__(self, network, mapped_host, timeout=5.0):
        self.network = network
        self.mapped_host = mapped_host
        self.timeout = timeout
        self.sock = _SockStub()
        self.relayed = None
        self.mapped = None
        self.lifetime_s = 600
        self.refresh_due = False
        self.closed = False

    def allocate(self):
        self.relayed, self.mapped = self.network.allocate(self.mapped_host)
        return self.relayed

    def create_permission(self, peer):
        self.network.create_permission(self.relayed, peer)

    def send(self, peer, data):
        self.network.send(self.relayed, peer, data)

    def recv(self, timeout_s=None):
        return self.network.recv(
            self.relayed, self.timeout if timeout_s is None else timeout_s)

    def set_timeout(self, seconds):
        self.timeout = seconds

    def maybe_refresh(self):
        if self.refresh_due:
            self.refresh()
            return True
        return False

    def refresh(self, lifetime_s=600):
        self.network.refresh(self.relayed, lifetime_s)
        self.refresh_due = False

    def drain(self, quiet_s=0.05):
        drained = 0
        while True:
            try:
                self.recv(timeout_s=quiet_s)
                drained += 1
            except TimeoutError:
                return drained

    def close(self):
        self.closed = True


def _identity():
    private = Ed25519PrivateKey.generate()
    public_hex = private.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw).hex()
    private_hex = private.private_bytes(
        Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    return private, public_hex, private_hex


def _serve_thread(network, mapped_host, sessions, env_extra=None,
                  peer_relayed=None, echo_trials=2, idle_timeout_s=30.0):
    announced = {}
    ready = threading.Event()
    result = {}

    def announce(info):
        announced.update(info)
        ready.set()

    def factory(_server, _user, _password, timeout=5.0):
        return FakeTurnClient(network, mapped_host, timeout=timeout)

    def run():
        result.update(camp.serve_campaign(
            "0.0.0.0:9000", sessions, echo_trials, "turn", peer_relayed,
            {**TURN_ENV, **(env_extra or {})},
            turn_client_factory=factory, announce=announce,
            timeout_s=5.0, idle_timeout_s=idle_timeout_s))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    assert ready.wait(10), "serve never announced relayed/mapped/identity"
    return thread, announced, result


# --- blockade 1: allocation per handshake vs fixed --peer-relayed ---

def test_legacy_reallocation_per_handshake_breaks_after_first():
    """Reproduces the old construction: serve pinned to the peer
    relayed known in advance, initiator reallocating each handshake.
    Only the first handshake can complete."""
    network = FakeTurnNetwork()
    identity_private, identity_public, _ = _identity()
    serve_client = FakeTurnClient(network, "203.0.113.20")
    serve_relayed = serve_client.allocate()
    first_client = FakeTurnClient(network, "203.0.113.10")
    first_relayed = first_client.allocate()
    serve_transport = wan3.TurnTransport(serve_client, first_relayed)
    serve_transport.set_timeout(2.0)
    served, failed = [], []

    def serve_loop():
        for _ in range(3):
            try:
                if hasattr(serve_transport, "begin_session"):
                    serve_transport.begin_session()
                wan3.serve_once(serve_transport, identity_private, trials=2)
                served.append(1)
            except Exception:
                failed.append(1)

    thread = threading.Thread(target=serve_loop, daemon=True)
    thread.start()
    outcomes = []
    for client in (first_client,
                   FakeTurnClient(network, "203.0.113.10"),
                   FakeTurnClient(network, "203.0.113.10")):
        if client.relayed is None:
            client.allocate()
        transport = wan3.TurnTransport(client, serve_relayed)
        transport.set_timeout(1.0)
        try:
            report = wan3.probe(transport, bytes.fromhex(identity_public),
                                trials=2, payload_bytes=256)
            outcomes.append(bool(report["integrity_ok"]))
        except Exception:
            outcomes.append(False)
    thread.join(timeout=15)
    assert outcomes == [True, False, False]
    assert len(served) == 1


def test_fake_turn_single_allocation_learned_peer_30_of_30():
    """The fix, end to end on fake TURN: serve without --peer-relayed
    learns the peer from the first Data indication, creates the
    permission and answers it; the runner allocates once per hop and
    reuses that relayed address for all 30 PQ handshakes."""
    network = FakeTurnNetwork()
    _priv, public_hex, private_hex = _identity()
    thread, announced, result = _serve_thread(
        network, "203.0.113.20", sessions=30,
        env_extra={"AEGIS_NODE_IDENTITY_PRIVATE_HEX": private_hex})
    # Announce carries everything the operator must pin/exchange.
    assert announced["relayed"][0] == RELAY_IP
    assert announced["mapped"][0] == "203.0.113.20"
    assert announced["identity_public_hex"] == public_hex
    assert announced["relay_route"] is True
    assert "secret" not in json.dumps(announced)

    hop = camp.Hop("initiator->middle",
                   f"{announced['relayed'][0]}:{announced['relayed'][1]}",
                   public_hex)
    config = camp.CampaignConfig(
        hops=[hop], node_endpoints=UNDERLYING, transport="turn",
        distinct_networks_attested=True, echo_trials=2, payload_bytes=256,
        timeout_s=5.0, env=dict(TURN_ENV))

    def factory(_server, _user, _password, timeout=5.0):
        return FakeTurnClient(network, "203.0.113.10", timeout=timeout)

    attempts = camp.real_hop_runner(hop, config, turn_client_factory=factory)
    thread.join(timeout=15)
    assert len(attempts) == 30
    assert all(a["ok"] and a["integrity_ok"] for a in attempts), attempts
    # One allocation for the hop (plus the serve allocation): the
    # relayed address the serve learned never changes mid-hop.
    assert len(network.allocations) == 2
    assert len({a["local_relayed"] for a in attempts}) == 1
    assert {a["peer_relayed"] for a in attempts} == {
        f"{RELAY_IP}:{announced['relayed'][1]}"}
    assert {a["local_mapped"].rpartition(':')[0] for a in attempts} == {
        "203.0.113.10"}
    assert all(a["relay_route"] for a in attempts)
    assert result["served"] == 30 and result["failed"] == 0
    assert result["learned_peer_relayed"] == attempts[0]["local_relayed"]
    # Serve created a permission for the learned peer before answering.
    serve_relayed = tuple(announced["relayed"])
    assert any(src == serve_relayed for src, _peer
               in network.permission_calls)


def test_explicit_peer_relayed_still_works_under_strict_permissions():
    """Compat path: with a server that drops indications to
    allocations lacking a permission for the sender IP, learning
    cannot see the first indication; explicit --peer-relayed (both
    sides allocate first) still closes the hop."""
    network = FakeTurnNetwork(strict_recipient_permission=True)
    identity_private, identity_public, _ = _identity()
    serve_client = FakeTurnClient(network, "203.0.113.20")
    serve_relayed = serve_client.allocate()
    initiator_client = FakeTurnClient(network, "203.0.113.10")
    initiator_relayed = initiator_client.allocate()
    serve_transport = wan3.TurnTransport(serve_client, initiator_relayed)
    serve_transport.set_timeout(5.0)
    thread = threading.Thread(
        target=wan3.serve_once,
        args=(serve_transport, identity_private, 2), daemon=True)
    thread.start()
    initiator = wan3.TurnTransport(initiator_client, serve_relayed)
    initiator.set_timeout(5.0)
    report = wan3.probe(initiator, bytes.fromhex(identity_public),
                        trials=2, payload_bytes=256)
    thread.join(timeout=10)
    assert report["integrity_ok"] and report["echo_ok"] == 2


def test_learning_cannot_beat_strict_recipient_permission():
    """Declared residual: strict recipient-permission servers drop
    the first indication, so learning times out and the operator
    must fall back to --peer-relayed. Kept as a test so the limit
    is evidence, not folklore."""
    network = FakeTurnNetwork(strict_recipient_permission=True)
    identity_private, identity_public, _ = _identity()
    serve_client = FakeTurnClient(network, "203.0.113.20")
    serve_relayed = serve_client.allocate()
    serve_transport = wan3.TurnTransport(serve_client, None)  # learn mode
    serve_transport.set_timeout(1.0)
    errors = []

    def serve():
        try:
            wan3.serve_once(serve_transport, identity_private, trials=2)
        except Exception as exc:
            errors.append(type(exc).__name__)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    initiator_client = FakeTurnClient(network, "203.0.113.10")
    initiator_client.allocate()
    initiator = wan3.TurnTransport(initiator_client, serve_relayed)
    initiator.set_timeout(1.0)
    try:
        wan3.probe(initiator, bytes.fromhex(identity_public),
                   trials=2, payload_bytes=256)
        raise AssertionError("strict server must block peer learning")
    except Exception:
        pass
    thread.join(timeout=10)
    assert errors  # serve timed out waiting for an indication


def test_serve_turn_without_peer_relayed_is_not_blocked():
    network = FakeTurnNetwork()
    _priv, _pub, private_hex = _identity()
    thread, announced, result = _serve_thread(
        network, "203.0.113.30", sessions=1,
        env_extra={"AEGIS_NODE_IDENTITY_PRIVATE_HEX": private_hex},
        idle_timeout_s=1.0)
    assert announced["peer_learning"] is True
    assert announced["peer_relayed"] is None
    # Nobody connects: idle timeout ends the session as failed, and
    # the serve result still declares relayed/mapped/identity.
    thread.join(timeout=10)
    assert result["served"] == 0 and result["failed"] == 1
    assert result["relayed"] and result["mapped"]


def test_allocate_only_prints_mapped_and_releases():
    network = FakeTurnNetwork()

    def factory(_server, _user, _password, timeout=5.0):
        return FakeTurnClient(network, "203.0.113.10", timeout=timeout)

    info = camp.allocate_only(dict(TURN_ENV), turn_client_factory=factory)
    assert info["relayed"].startswith(RELAY_IP + ":")
    assert info["mapped"].startswith("203.0.113.10:")
    assert info["relay_route"] is True
    assert "secret" not in json.dumps(info)
    # Allocation released (Refresh lifetime 0), not left dangling.
    assert network.refresh_calls and network.refresh_calls[-1][1] == 0


# --- blockade 2: tier on underlying nodes, relay declared ---

def _config(**kw):
    hops = [camp.Hop("initiator->middle", f"{RELAY_IP}:49153", PUB),
            camp.Hop("initiator->exit", f"{RELAY_IP}:49154", PUB),
            camp.Hop("middle->exit", f"{RELAY_IP}:49154", PUB)]
    base = dict(hops=hops, node_endpoints=UNDERLYING, transport="turn",
                distinct_networks_attested=True, env=dict(TURN_ENV))
    return camp.CampaignConfig(**{**base, **kw})


def _relay_runner(hop, cfg):
    return [{"ok": True, "handshake_ms": 10.0, "trials": cfg.echo_trials,
             "echo_ok": cfg.echo_trials, "integrity_ok": True,
             "rtt_p50_ms": 20.0, "rtt_p95_ms": 30.0, "duration_s": 0.1,
             "relay_route": True, "local_relayed": f"{RELAY_IP}:49152",
             "local_mapped": UNDERLYING[0], "peer_relayed": hop.endpoint}
            for _ in range(30)]


def test_relayed_same_ip_no_longer_forces_local_only():
    """Relayed endpoints share the TURN IP; underlying mapped nodes
    are distinct. With attestation + ratification: PASS_WAN, and
    the report says relay_route out loud."""
    report = camp.run_campaign(_config(relay_ratified=True), _relay_runner)
    assert report["verdict"] == "PASS_WAN"
    assert report["relay_route"] is True
    assert report["relay_ratification"] == "operator_attested_ratified"
    assert report["underlying_node_endpoints"] == UNDERLYING
    assert report["node_endpoints"] == UNDERLYING
    for hop in report["hops"]:
        assert hop["relay_route"] is True
        assert hop["local_relayed_endpoints"] == [f"{RELAY_IP}:49152"]
        assert hop["peer_relayed_endpoint"].startswith(RELAY_IP + ":")


def test_relay_without_ratification_never_pass_wan():
    report = camp.run_campaign(_config(), _relay_runner)
    assert report["verdict"] == "RELAY_UNRATIFIED"
    assert report["is_wan_measurement"] is False
    assert report["relay_route"] is True
    assert report["relay_ratification"] == "pending_lucas_decision"
    assert all(h["handshakes_ok"] == 30 for h in report["hops"])


def test_underlying_loopback_or_duplicate_still_local_only():
    loop = ["127.0.0.1:40000", "203.0.113.20:40000", "203.0.113.30:40000"]
    report = camp.run_campaign(
        _config(node_endpoints=loop, relay_ratified=True), _relay_runner)
    assert report["verdict"] == "LOCAL_ONLY"
    dup_host = ["203.0.113.10:40000", "203.0.113.10:40001",
                "203.0.113.30:40000"]
    report = camp.run_campaign(
        _config(node_endpoints=dup_host, relay_ratified=True), _relay_runner)
    assert report["verdict"] == "LOCAL_ONLY"
    assert report["distinct_endpoints"] is False


def test_merge_relay_reports_requires_ratification_both_vantages():
    first = camp.run_campaign(
        _config(hops=_config().hops[:2], relay_ratified=True), _relay_runner)
    second = camp.run_campaign(
        _config(hops=_config().hops[2:], relay_ratified=True), _relay_runner)
    merged = camp.merge_reports([first, second])
    assert merged["verdict"] == "PASS_WAN"
    assert merged["relay_route"] is True
    assert merged["underlying_node_endpoints"] == UNDERLYING

    unratified = camp.run_campaign(
        _config(hops=_config().hops[2:]), _relay_runner)
    merged = camp.merge_reports([first, unratified])
    assert merged["verdict"] == "RELAY_UNRATIFIED"
    assert merged["relay_ratification"] == "pending_lucas_decision"


# --- refresh: allocation + permission kept alive across the hop ---

def test_turn_client_parses_mapped_lifetime_and_refreshes():
    sent = []

    class FakeSocket:
        def __init__(self):
            self.inbox = []

        def settimeout(self, _s):
            pass

        def sendto(self, raw, _dest):
            sent.append(raw)
            msg_type, txn, attrs = wan3.parse_stun(raw)
            if msg_type == wan3.ALLOCATE_REQ and \
                    wan3.ATTR_USERNAME not in attrs:
                self.inbox.append(wan3.stun_message(
                    wan3.ALLOCATE_ERR, txn,
                    [wan3._attr(wan3.ATTR_REALM, b"realm"),
                     wan3._attr(wan3.ATTR_NONCE, b"nonce")]))
            elif msg_type == wan3.ALLOCATE_REQ:
                self.inbox.append(wan3.stun_message(
                    wan3.ALLOCATE_OK, txn,
                    [wan3._attr(wan3.ATTR_XOR_RELAYED, wan3._xor_addr(
                        (RELAY_IP, 49152), txn)),
                     wan3._attr(wan3.ATTR_XOR_MAPPED, wan3._xor_addr(
                         ("203.0.113.10", 40000), txn)),
                     wan3._attr(wan3.ATTR_LIFETIME,
                                (600).to_bytes(4, "big"))]))
            elif msg_type == wan3.REFRESH_REQ:
                self.inbox.append(wan3.stun_message(
                    wan3.REFRESH_OK, txn,
                    [wan3._attr(wan3.ATTR_LIFETIME,
                                (600).to_bytes(4, "big"))]))

        def recvfrom(self, _size):
            return self.inbox.pop(0), ("turn.example", 3478)

    clock = [1000.0]
    client = wan3.TurnClient.__new__(wan3.TurnClient)
    client.server = ("turn.example", 3478)
    client.username, client._password = "u", "p"
    client.sock = FakeSocket()
    client.timeout = 5.0
    client.relayed = client.mapped = None
    client.lifetime_s = None
    client._allocated_at = None
    client._realm = client._nonce = client._key = None
    client._data_queue = []
    client._clock = lambda: clock[0]

    assert client.allocate() == (RELAY_IP, 49152)
    assert client.mapped == ("203.0.113.10", 40000)
    assert client.lifetime_s == 600
    clock[0] += 100
    assert client.maybe_refresh() is False
    clock[0] += 500  # inside the refresh margin before expiry
    assert client.maybe_refresh() is True
    types = [wan3.parse_stun(raw)[0] for raw in sent]
    assert wan3.REFRESH_REQ in types


def test_transport_refreshes_permission_before_it_expires():
    network = FakeTurnNetwork()
    client = FakeTurnClient(network, "203.0.113.10")
    client.allocate()
    clock = [0.0]
    transport = wan3.TurnTransport(client, (RELAY_IP, 49153),
                                   clock=lambda: clock[0])
    assert len(network.permission_calls) == 1
    clock[0] += 100
    transport.ensure_fresh()
    assert len(network.permission_calls) == 1
    clock[0] += 200  # >240s: CreatePermission must be re-issued
    transport.ensure_fresh()
    assert len(network.permission_calls) == 2
    client.refresh_due = True
    transport.ensure_fresh()
    assert network.refresh_calls  # allocation refresh delegated too


def test_serve_relearns_peer_between_hops_exit_60_sessions():
    """Exit serves initiator->exit then middle->exit from one
    allocation: peer relearned at the session boundary, identity
    and relayed address stable across both hops."""
    network = FakeTurnNetwork()
    _priv, public_hex, private_hex = _identity()
    thread, announced, result = _serve_thread(
        network, "203.0.113.30", sessions=4,
        env_extra={"AEGIS_NODE_IDENTITY_PRIVATE_HEX": private_hex})
    serve_relayed = tuple(announced["relayed"])
    for mapped_host in ("203.0.113.10", "203.0.113.20"):
        client = FakeTurnClient(network, mapped_host)
        client.allocate()
        transport = wan3.TurnTransport(client, serve_relayed)
        transport.set_timeout(5.0)
        for _ in range(2):
            transport.begin_session()
            report = wan3.probe(transport, bytes.fromhex(public_hex),
                                trials=2, payload_bytes=256)
            assert report["integrity_ok"]
        transport.close()
    thread.join(timeout=15)
    assert result["served"] == 4 and result["failed"] == 0
    assert result["relayed"] == f"{serve_relayed[0]}:{serve_relayed[1]}"


def test_idle_serve_refreshes_allocation_while_waiting():
    """Recv slices the idle wait and refreshes instead of letting
    the allocation expire before the operator starts the peer."""
    network = FakeTurnNetwork()
    client = FakeTurnClient(network, "203.0.113.20")
    client.allocate()
    client.refresh_due = True
    transport = wan3.TurnTransport(client, None)
    transport.set_timeout(5.0)
    transport.set_idle_timeout(5.0)
    transport.recv_slice_s = 0.05
    peer_client = FakeTurnClient(network, "203.0.113.10")
    peer_relayed = peer_client.allocate()
    peer_client.create_permission(client.relayed)

    def delayed_send():
        import time
        time.sleep(0.3)
        peer_client.send(client.relayed, b"hello")

    threading.Thread(target=delayed_send, daemon=True).start()
    assert transport.recv() == b"hello"
    assert network.refresh_calls  # refreshed during the idle wait
    assert transport.learned_peer == peer_relayed


def test_data_indication_buffered_during_create_permission():
    """Fragments arriving while CreatePermission is in flight are
    buffered by TurnClient, not dropped (peer-learning depends)."""
    peer = (RELAY_IP, 49160)

    class FakeSocket:
        def __init__(self):
            self.inbox = []

        def settimeout(self, _s):
            pass

        def sendto(self, raw, _dest):
            msg_type, txn, _attrs = wan3.parse_stun(raw)
            assert msg_type == wan3.CREATE_PERM_REQ
            # Data indication lands before the permission response.
            self.inbox.append(wan3.stun_message(
                wan3.DATA_IND, b"\x00" * 12,
                [wan3._attr(wan3.ATTR_XOR_PEER,
                            wan3._xor_addr(peer, txn)),
                 wan3._attr(wan3.ATTR_DATA, b"frag-2")]))
            self.inbox.append(wan3.stun_message(
                wan3.CREATE_PERM_OK, txn, []))

        def recvfrom(self, _size):
            return self.inbox.pop(0), ("turn.example", 3478)

    client = wan3.TurnClient.__new__(wan3.TurnClient)
    client.server = ("turn.example", 3478)
    client.username, client._password = "u", "p"
    client.sock = FakeSocket()
    client.timeout = 5.0
    client.relayed = (RELAY_IP, 49152)
    client.mapped = None
    client.lifetime_s = 600
    client._allocated_at = 0.0
    client._realm, client._nonce = b"realm", b"nonce"
    client._data_queue = []
    client._clock = lambda: 0.0
    client._derive_key()
    client.create_permission(peer)
    data, addr = client.recv(timeout_s=0.1)
    assert data == b"frag-2" and addr == peer


def test_stale_nonce_438_retried_once_with_fresh_nonce():
    sent = []

    class FakeSocket:
        def __init__(self):
            self.inbox = []

        def settimeout(self, _s):
            pass

        def sendto(self, raw, _dest):
            sent.append(raw)
            msg_type, txn, attrs = wan3.parse_stun(raw)
            if msg_type == wan3.REFRESH_REQ and len(sent) == 1:
                self.inbox.append(wan3.stun_message(
                    wan3.REFRESH_ERR, txn,
                    [wan3._attr(wan3.ATTR_ERROR,
                                bytes([0, 0, 4, 38]) + b"Stale Nonce"),
                     wan3._attr(wan3.ATTR_REALM, b"realm"),
                     wan3._attr(wan3.ATTR_NONCE, b"fresh-nonce")]))
            elif msg_type == wan3.REFRESH_REQ:
                assert attrs[wan3.ATTR_NONCE] == b"fresh-nonce"
                self.inbox.append(wan3.stun_message(
                    wan3.REFRESH_OK, txn,
                    [wan3._attr(wan3.ATTR_LIFETIME,
                                (600).to_bytes(4, "big"))]))

        def recvfrom(self, _size):
            return self.inbox.pop(0), ("turn.example", 3478)

    client = wan3.TurnClient.__new__(wan3.TurnClient)
    client.server = ("turn.example", 3478)
    client.username, client._password = "u", "p"
    client.sock = FakeSocket()
    client.timeout = 5.0
    client.relayed = (RELAY_IP, 49152)
    client.mapped = None
    client.lifetime_s = 600
    client._allocated_at = 0.0
    client._realm, client._nonce = b"realm", b"old-nonce"
    client._data_queue = []
    client._clock = lambda: 0.0
    client._derive_key()
    client.refresh(600)
    assert len(sent) == 2


def test_learning_with_precreated_permission_ip_beats_strict_server():
    """Fallback construction for strict servers: serve pre-creates
    the permission for the relay IP (per-IP, port unknown yet) and
    still learns the exact peer relayed port from the indication."""
    network = FakeTurnNetwork(strict_recipient_permission=True)
    identity_private, identity_public, _ = _identity()
    serve_client = FakeTurnClient(network, "203.0.113.20")
    serve_relayed = serve_client.allocate()
    serve_transport = wan3.TurnTransport(
        serve_client, None, permission_ips=(RELAY_IP,))
    serve_transport.set_timeout(5.0)
    thread = threading.Thread(
        target=wan3.serve_once,
        args=(serve_transport, identity_private, 2), daemon=True)
    thread.start()
    initiator_client = FakeTurnClient(network, "203.0.113.10")
    initiator_relayed = initiator_client.allocate()
    initiator = wan3.TurnTransport(initiator_client, serve_relayed)
    initiator.set_timeout(5.0)
    report = wan3.probe(initiator, bytes.fromhex(identity_public),
                        trials=2, payload_bytes=256)
    thread.join(timeout=10)
    assert report["integrity_ok"]
    assert serve_transport.learned_peer == initiator_relayed
