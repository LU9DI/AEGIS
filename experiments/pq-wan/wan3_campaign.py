#!/usr/bin/env python3
"""WAN3 campaign runner: 30/30 PQ handshakes per hop, fail-closed verdict.

Pre-declared criterion (CRITERIO-CAMPANHA.md, before any real run):
PASS_WAN only if every required hop (initiator->middle, initiator->exit,
middle->exit) reports 30/30 hybrid handshakes, AEAD echo integrity 100%
on every handshake, p50/p95 (handshake + echo RTT) and goodput reported,
3 distinct non-loopback node endpoints, and the operator attests distinct
networks. Anything else is FAIL, BLOCKED (missing gate items, exit 2, no
network touched), LOCAL_ONLY (loopback/duplicate/no attestation -- never
counts as WAN) or OFFLINE_FAKE (in-memory doubles, never counts as WAN).
Failures are kept in the report, never dropped or retried away.

TURN construction (runner fix 2026-12-23; criterion and claim unchanged):
--endpoint x3 are the underlying nodes (mapped/srflx of each network),
never relayed addresses -- allocations from one TURN service share the
relay IP and would always read as one host. The hop endpoint is the
peer's relayed address; the runner allocates once per hop and reuses
that allocation for all 30 handshakes (refreshing allocation and
permission before they expire), and --serve learns the peer from the
first Data indication of each session, creating the permission before
answering (--peer-relayed remains as explicit fallback). The report
declares relay_route and the underlying nodes explicitly; relay as a
route is Lucas's ratification decision (ratified 2026-12-23; pass
--relay-ratified explicitly on both vantages), so without the flag a
passing relay campaign is RELAY_UNRATIFIED, never PASS_WAN.

Credentials only from env (AEGIS_TURN_* via wan3_harness.check_config;
node identity private key only AEGIS_NODE_IDENTITY_PRIVATE_HEX), never
logged or written to reports. No WAN/ZK/anonymity claim: a PASS_WAN here
is a transport measurement over 3 nodes, nothing more. Status stays
PASSA_LOCAL_SEM_CLAIM_WAN until a real campaign passes.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import statistics
import sys
import time
from dataclasses import dataclass, field

REQUIRED_HANDSHAKES_PER_HOP = 30
REQUIRED_HOPS = ("initiator->middle", "initiator->exit", "middle->exit")
DEFAULT_ECHO_TRIALS = 10
DEFAULT_PAYLOAD_BYTES = 1024


@dataclass(frozen=True)
class Hop:
    name: str
    endpoint: str            # peer host:port: relayed if TURN, else direct
    identity_public_hex: str  # pinned Ed25519 relay identity (public)


@dataclass
class CampaignConfig:
    hops: list[Hop]
    # The 3 underlying node endpoints (initiator, middle, exit):
    # mapped/srflx host:port per network, never relayed addresses.
    node_endpoints: list[str]
    transport: str = "direct"          # direct | turn
    turn_transport: str | None = None  # udp|tcp|tls; None = env or udp
    distinct_networks_attested: bool = False
    # Operator asserts Lucas ratified relay as a route. Never assumed:
    # without it a passing TURN campaign caps at RELAY_UNRATIFIED.
    relay_ratified: bool = False
    handshakes_per_hop: int = REQUIRED_HANDSHAKES_PER_HOP
    echo_trials: int = DEFAULT_ECHO_TRIALS
    payload_bytes: int = DEFAULT_PAYLOAD_BYTES
    timeout_s: float = 10.0
    env: dict = field(default_factory=lambda: dict(os.environ))


def _is_loopback_host(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _host(endpoint: str) -> str:
    return endpoint.rpartition(":")[0].strip("[]")


def missing_gate_items(config: CampaignConfig) -> list[str]:
    """Fail-closed config gate. Pure: touches no network, reads only env."""
    missing: list[str] = []
    if config.handshakes_per_hop != REQUIRED_HANDSHAKES_PER_HOP:
        missing.append(
            f"handshakes_per_hop must be {REQUIRED_HANDSHAKES_PER_HOP} "
            "(pre-declared criterion; smaller runs are smoke, not campaign)")
    if len(config.node_endpoints) != 3:
        missing.append("3 underlying node endpoints (mapped/srflx of "
                       "initiator, middle, exit; never relayed)")
    for ep in config.node_endpoints:
        host, _, port = ep.rpartition(":")
        if not host or not port.isdigit():
            missing.append(f"node endpoint malformed: {ep!r}")
    names = [h.name for h in config.hops]
    if not config.hops:
        missing.append("at least one hop to run from this vantage")
    if len(set(names)) != len(names):
        missing.append("duplicate hop names")
    for hop in config.hops:
        if hop.name not in REQUIRED_HOPS:
            missing.append(f"unknown hop {hop.name!r} (required: {REQUIRED_HOPS})")
        host, _, port = hop.endpoint.rpartition(":")
        if not host or not port.isdigit():
            missing.append(f"hop {hop.name} endpoint malformed: {hop.endpoint!r}")
        try:
            pub = bytes.fromhex(hop.identity_public_hex)
            if len(pub) != 32:
                raise ValueError
        except ValueError:
            missing.append(f"hop {hop.name}: pinned identity public key "
                           "must be 64 hex chars (32 bytes)")
    if config.transport == "turn":
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import cloudflare_turn
        missing.extend(cloudflare_turn.missing_turn_gate_items(config.env))
        selected = (config.turn_transport
                    or config.env.get("AEGIS_TURN_TRANSPORT") or "udp")
        if selected.strip().lower() not in ("udp", "tcp", "tls"):
            missing.append(
                f"AEGIS_TURN_TRANSPORT/--turn-transport must be "
                f"udp|tcp|tls, got {selected!r}")
    elif config.transport != "direct":
        missing.append(f"unknown transport {config.transport!r} (direct|turn)")
    return missing


def selected_turn_transport(config: CampaignConfig) -> str:
    return (config.turn_transport
            or config.env.get("AEGIS_TURN_TRANSPORT")
            or "udp").strip().lower()


def tier(config: CampaignConfig) -> dict:
    """Tier on the underlying nodes, with the relay route declared.

    Relayed addresses are not tier input: allocations from one TURN
    service share the relay IP (ports differ), so feeding them here
    forced LOCAL_ONLY even on a perfect 30/30. Loopback/duplicate
    underlying hosts stay LOCAL_ONLY exactly as before.
    """
    hosts = [_host(e) for e in config.node_endpoints]
    loopback = any(_is_loopback_host(h) for h in hosts)
    distinct = (len(set(config.node_endpoints)) == 3
                and len(set(hosts)) == 3)
    relay_route = config.transport == "turn"
    underlying_ok = bool(distinct and not loopback
                         and config.distinct_networks_attested)
    is_wan = bool(underlying_ok
                  and (not relay_route or config.relay_ratified))
    if is_wan:
        tier_name = "wan_3node"
    elif underlying_ok and relay_route:
        tier_name = "wan_3node_relay_unratified"
    else:
        tier_name = "local_only"
    return {"tier": tier_name,
            "is_wan_measurement": is_wan,
            "loopback_present": loopback, "distinct_endpoints": distinct,
            "relay_route": relay_route,
            "relay_ratification": (
                "not_applicable_direct" if not relay_route else
                "operator_attested_ratified" if config.relay_ratified else
                "pending_lucas_decision"),
            "underlying_conditions_met": underlying_ok}


def _percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, int(len(ordered) * q + 0.999999))  # nearest-rank, ceil
    return round(ordered[min(rank, len(ordered)) - 1], 3)


def summarize_hop(name: str, attempts: list[dict], payload_bytes: int) -> dict:
    """Attempts are kept verbatim (failures included); verdict math here."""
    ok = [a for a in attempts if a.get("ok")]
    echo_ok = sum(a.get("echo_ok", 0) for a in ok)
    echo_total = sum(a.get("trials", 0) for a in ok)
    duration = sum(a.get("duration_s", 0.0) for a in attempts)
    integrity = (echo_total > 0 and echo_ok == echo_total
                 and all(a.get("integrity_ok") for a in ok))
    return {
        "hop": name,
        "handshakes_attempted": len(attempts),
        "handshakes_ok": len(ok),
        "handshakes_required": REQUIRED_HANDSHAKES_PER_HOP,
        "echo_ok": echo_ok, "echo_total": echo_total,
        "integrity_100pct": bool(integrity and len(ok) == len(attempts)),
        "handshake_p50_ms": _percentile(
            [a["handshake_ms"] for a in ok if "handshake_ms" in a], 0.50),
        "handshake_p95_ms": _percentile(
            [a["handshake_ms"] for a in ok if "handshake_ms" in a], 0.95),
        # probe() reports per-session RTT p50/p95; aggregate declared as
        # median of session p50s and max session p95 (conservative).
        "echo_rtt_p50_ms": (round(statistics.median(
            [a["rtt_p50_ms"] for a in ok if a.get("rtt_p50_ms") is not None]), 3)
            if any(a.get("rtt_p50_ms") is not None for a in ok) else None),
        "echo_rtt_p95_ms": (max(a["rtt_p95_ms"] for a in ok
                                if a.get("rtt_p95_ms") is not None)
                            if any(a.get("rtt_p95_ms") is not None for a in ok)
                            else None),
        "goodput_mbps": (round(echo_ok * payload_bytes * 8 / duration / 1e6, 4)
                         if duration > 0 else None),
        # Route declaration: relayed vs underlying, never conflated.
        # A single allocation per hop means exactly one local relayed
        # endpoint across the 30 attempts; more than one is visible.
        "relay_route": any(a.get("relay_route") for a in attempts),
        "local_relayed_endpoints": sorted(
            {a["local_relayed"] for a in attempts if a.get("local_relayed")}),
        "local_mapped_endpoints": sorted(
            {a["local_mapped"] for a in attempts if a.get("local_mapped")}),
        "peer_relayed_endpoint": next(
            (a["peer_relayed"] for a in attempts if a.get("peer_relayed")),
            None),
        "attempts": attempts,
    }


def hop_passes(summary: dict) -> bool:
    return (summary["handshakes_ok"] == REQUIRED_HANDSHAKES_PER_HOP
            and summary["handshakes_attempted"] == REQUIRED_HANDSHAKES_PER_HOP
            and summary["integrity_100pct"]
            and summary["handshake_p50_ms"] is not None
            and summary["handshake_p95_ms"] is not None
            and summary["echo_rtt_p50_ms"] is not None
            and summary["echo_rtt_p95_ms"] is not None
            and summary["goodput_mbps"] is not None)


def verdict(hop_summaries: list[dict], tier_info: dict,
            offline_fake: bool = False) -> str:
    if offline_fake:
        return "OFFLINE_FAKE"
    by_name = {s["hop"]: s for s in hop_summaries}
    all_hops = all(h in by_name and hop_passes(by_name[h])
                   for h in REQUIRED_HOPS)
    if not all_hops:
        return "FAIL"
    if tier_info["is_wan_measurement"]:
        return "PASS_WAN"
    if tier_info.get("underlying_conditions_met") \
            and tier_info.get("relay_route"):
        # Measured over 3 distinct underlying nodes via relay, but
        # relay as a route is Lucas's decision, not yet ratified.
        return "RELAY_UNRATIFIED"
    return "LOCAL_ONLY"


def run_campaign(config: CampaignConfig, hop_runner,
                 offline_fake: bool = False) -> dict:
    """hop_runner(hop, config) -> list[attempt dict]; injected for tests.

    Blocked config returns before hop_runner is ever called (no network).
    """
    missing = missing_gate_items(config)
    tier_info = tier(config)
    base = {"transport": config.transport,
            "turn_transport": (selected_turn_transport(config)
                               if config.transport == "turn" else None),
            "node_endpoints": config.node_endpoints,
            "underlying_node_endpoints": config.node_endpoints,
            "endpoint_semantics": (
                "node_endpoints/underlying_node_endpoints are the "
                "mapped/srflx endpoints of the 3 underlying nodes; "
                "hop endpoints are peer relayed addresses on the "
                "TURN route and are never tier input"),
            "distinct_networks_attested": config.distinct_networks_attested,
            "relay_ratified": config.relay_ratified,
            **tier_info,
            "criterion": {"handshakes_per_hop": REQUIRED_HANDSHAKES_PER_HOP,
                          "required_hops": list(REQUIRED_HOPS),
                          "integrity": "100%", "echo_trials_per_handshake":
                          config.echo_trials,
                          "payload_bytes": config.payload_bytes}}
    if missing:
        return {**base, "verdict": "BLOCKED", "missing_gate_items": missing,
                "hops": []}
    summaries = []
    for hop in config.hops:
        attempts = hop_runner(hop, config)
        summaries.append(summarize_hop(hop.name, attempts,
                                       config.payload_bytes))
    return {**base, "verdict": verdict(summaries, tier_info, offline_fake),
            "missing_gate_items": [], "hops": summaries,
            "note": "Partial-vantage report: PASS_WAN needs all 3 hops; "
                    "merge vantage reports with --merge. No ZK/anonymity "
                    "claim either way."}


def merge_reports(reports: list[dict]) -> dict:
    """Combine vantage reports; conflicting/duplicate hops fail closed."""
    hops: dict[str, dict] = {}
    problems: list[str] = []
    endpoints: set[str] = set()
    attested = bool(reports) and all(
        r.get("distinct_networks_attested") for r in reports)
    transports = {r.get("transport", "direct") for r in reports}
    transport = transports.pop() if len(transports) == 1 else "mixed"
    if transport == "mixed":
        problems.append("vantage reports disagree on transport "
                        f"({sorted(transports)})")
    relay_ratified = bool(reports) and all(
        r.get("relay_ratified") for r in reports)
    for report in reports:
        if report.get("verdict") in ("BLOCKED", "OFFLINE_FAKE"):
            problems.append(f"report verdict {report.get('verdict')} "
                            "cannot merge into a WAN campaign")
        endpoints.update(report.get("underlying_node_endpoints")
                         or report.get("node_endpoints", []))
        for summary in report.get("hops", []):
            if summary["hop"] in hops:
                problems.append(f"duplicate hop {summary['hop']}")
            hops[summary["hop"]] = summary
    for name in REQUIRED_HOPS:
        if name not in hops:
            problems.append(f"missing hop {name}")
    tier_info = tier(CampaignConfig(
        hops=[], node_endpoints=sorted(endpoints),
        transport=transport if transport in ("direct", "turn") else "direct",
        distinct_networks_attested=attested,
        relay_ratified=relay_ratified)) if len(endpoints) == 3 else {
        "tier": "local_only", "is_wan_measurement": False,
        "loopback_present": any(_is_loopback_host(_host(e)) for e in endpoints),
        "distinct_endpoints": False,
        "relay_route": transport == "turn",
        "relay_ratification": (
            "not_applicable_direct" if transport != "turn" else
            "operator_attested_ratified" if relay_ratified else
            "pending_lucas_decision"),
        "underlying_conditions_met": False}
    if len(endpoints) != 3:
        problems.append(f"expected exactly 3 underlying node endpoints, "
                        f"got {len(endpoints)}")
    result = verdict(list(hops.values()), tier_info)
    if problems and result in ("PASS_WAN", "RELAY_UNRATIFIED"):
        result = "FAIL"
    return {"verdict": result, "problems": problems, **tier_info,
            "transport": transport,
            "relay_ratified": relay_ratified,
            "node_endpoints": sorted(endpoints),
            "underlying_node_endpoints": sorted(endpoints),
            "endpoint_semantics": (
                "underlying mapped/srflx endpoints of the 3 nodes; "
                "hop peer_relayed_endpoint values are relay "
                "addresses, never tier input"),
            "hops": [hops[h] for h in REQUIRED_HOPS if h in hops],
            "note": "No ZK/anonymity claim; PASS_WAN is transport only. "
                    "RELAY_UNRATIFIED means the relay route still "
                    "awaits Lucas's ratification."}


# --- offline doubles: memory transport + fake TURN (never WAN) ---

class MemoryTransport:
    """In-process datagram pair end; send/recv/set_timeout like harness."""

    def __init__(self):
        self.inbox: list[bytes] = []
        self.peer: "MemoryTransport | None" = None
        self.timeout = None

    @classmethod
    def pair(cls) -> tuple["MemoryTransport", "MemoryTransport"]:
        a, b = cls(), cls()
        a.peer, b.peer = b, a
        return a, b

    def send(self, data: bytes) -> None:
        if self.peer is None:
            raise RuntimeError("memory transport not paired")
        self.peer.inbox.append(data)

    def recv(self) -> bytes:
        if not self.inbox:
            raise TimeoutError("memory transport empty")
        return self.inbox.pop(0)

    def set_timeout(self, seconds: float) -> None:
        self.timeout = seconds


class FakeTurnRelay:
    """In-memory TURN semantics: allocate/permission-gated relaying.

    Models the gate the real client must pass (no allocation or no
    CreatePermission = no data path) without sockets or credentials.
    """

    def __init__(self):
        self._allocations: dict[tuple[str, int], MemoryTransport] = {}
        self._permissions: dict[tuple[str, int], set[tuple[str, int]]] = {}
        self._next_port = 49152

    def allocate(self, username: str, password: str) -> tuple[str, int]:
        if not username or not password:
            raise RuntimeError("TURN allocate requires credentials")
        relayed = ("192.0.2.1", self._next_port)  # TEST-NET-1, documentation
        self._next_port += 1
        self._allocations[relayed] = MemoryTransport()
        self._permissions[relayed] = set()
        return relayed

    def create_permission(self, relayed, peer) -> None:
        if relayed not in self._allocations:
            raise RuntimeError("CreatePermission without allocation")
        self._permissions[relayed].add(peer)

    def send(self, relayed, peer, data: bytes) -> None:
        if peer not in self._permissions.get(relayed, set()):
            raise RuntimeError("Send without CreatePermission for peer")
        if peer not in self._allocations:
            raise RuntimeError("peer has no allocation")
        self._allocations[peer].inbox.append(data)

    def recv(self, relayed) -> bytes:
        return self._allocations[relayed].recv()


def offline_fake_hop_runner(hop: Hop, config: CampaignConfig) -> list[dict]:
    """Deterministic accounting double. NOT a handshake, NOT a measurement."""
    relay = FakeTurnRelay()
    mine = relay.allocate("fake-user", "fake-pass")
    peer = relay.allocate("fake-peer", "fake-pass")
    relay.create_permission(mine, peer)
    relay.create_permission(peer, mine)
    attempts = []
    for i in range(config.handshakes_per_hop):
        relay.send(mine, peer, b"fake-hello")
        assert relay.recv(peer) == b"fake-hello"
        attempts.append({"ok": True, "handshake_ms": 1.0 + i * 0.01,
                         "trials": config.echo_trials,
                         "echo_ok": config.echo_trials,
                         "integrity_ok": True, "rtt_p50_ms": 2.0,
                         "rtt_p95_ms": 3.0, "duration_s": 0.05,
                         "relay_route": config.transport == "turn",
                         "local_relayed": f"{mine[0]}:{mine[1]}",
                         "local_mapped": None,
                         "peer_relayed": f"{peer[0]}:{peer[1]}"})
    return attempts


# --- real runner / serve (lazy harness import; only with gate items) ---

def _fmt_addr(addr) -> str | None:
    if not addr:
        return None
    return f"{addr[0]}:{addr[1]}"


def _make_turn_client(env: dict, timeout_s: float, factory=None,
                      turn_transport: str | None = None):
    """One TURN client, credentials resolved fail-closed.

    Cloudflare TURN key (vault env) -> ephemeral credentials via
    cloudflare_turn (#264), or the static AEGIS_TURN_* env; exactly
    one source, never a silent fallback. The control transport is
    udp|tcp|tls (explicit turn_transport, else AEGIS_TURN_TRANSPORT
    env, else udp) and is passed to the real TurnClient; an injected
    factory keeps the runner-fix test contract
    factory(server, username, password, timeout=...).
    """
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import cloudflare_turn
    import wan3_harness as wan3  # noqa: E402

    creds = cloudflare_turn.resolve_turn_credentials(env)
    selected = (turn_transport or wan3.turn_transport_from_env(env))
    if selected not in wan3.TURN_TRANSPORTS:
        raise ValueError(
            f"AEGIS_TURN_TRANSPORT/--turn-transport must be "
            f"udp|tcp|tls, got {selected!r}")
    s_host, _, s_port = creds.server.rpartition(":")
    server = (s_host, int(s_port))
    if factory is not None:
        return factory(server, creds.username, creds.password,
                       timeout=timeout_s)
    return wan3.TurnClient(server, creds.username, creds.password,
                           timeout=timeout_s, transport=selected)


def real_hop_runner(hop: Hop, config: CampaignConfig,
                    turn_client_factory=None) -> list[dict]:
    """30 handshakes over ONE transport/allocation for the whole hop.

    Allocating per handshake was the blockade: the serve side answers
    the relayed address it learned (or was pinned to), so a fresh
    allocation per handshake strands replies at a dead port from the
    second handshake on. Allocation/permission are refreshed before
    expiry instead. Credentials are resolved once per hop (Cloudflare
    key -> ephemeral credentials, or static AEGIS_TURN_* env) and the
    TURN control transport (udp|tcp|tls) comes from the config/env.
    If setup itself fails (including credential resolution), all 30
    attempts are recorded failed -- no silent reallocation, no
    dropped runs.
    """
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import wan3_harness as wan3  # noqa: E402

    host, _, port = hop.endpoint.rpartition(":")
    route = {"relay_route": config.transport == "turn",
             "local_relayed": None, "local_mapped": None,
             "peer_relayed": hop.endpoint
             if config.transport == "turn" else None,
             "peer_endpoint": hop.endpoint}
    transport = None
    try:
        if config.transport == "turn":
            client = _make_turn_client(
                config.env, config.timeout_s, turn_client_factory,
                turn_transport=selected_turn_transport(config))
            try:
                client.allocate()
                transport = wan3.TurnTransport(client, (host, int(port)))
            except Exception:
                close = getattr(client, "close", None)
                if close is not None:
                    close()
                raise
            route["local_relayed"] = _fmt_addr(client.relayed)
            route["local_mapped"] = _fmt_addr(
                getattr(client, "mapped", None))
        else:
            transport = wan3.DirectTransport(("0.0.0.0", 0),
                                             (host, int(port)))
            route["local_mapped"] = _fmt_addr(transport.local_endpoint)
        transport.set_timeout(config.timeout_s)
    except Exception as exc:  # setup failure: 30 kept failures
        return [{"ok": False, "error": type(exc).__name__, **route,
                 "duration_s": 0.0}
                for _ in range(config.handshakes_per_hop)]

    attempts = []
    previous_failed = False
    try:
        for _ in range(config.handshakes_per_hop):
            started = time.perf_counter()
            try:
                if previous_failed:
                    # Drop stale fragments from the failed attempt so
                    # they cannot poison the next handshake on the
                    # reused allocation/socket.
                    transport.drain(quiet_s=0.1)
                transport.begin_session()
                transport.ensure_fresh()
                result = wan3.probe(
                    transport, bytes.fromhex(hop.identity_public_hex),
                    trials=config.echo_trials,
                    payload_bytes=config.payload_bytes)
                attempts.append(
                    {"ok": True, **result, **route,
                     "duration_s": round(time.perf_counter() - started, 6)})
                previous_failed = False
            except Exception as exc:  # failure kept, campaign continues
                attempts.append(
                    {"ok": False, "error": type(exc).__name__, **route,
                     "duration_s": round(time.perf_counter() - started, 6)})
                previous_failed = True
    finally:
        transport.close()
    return attempts


def allocate_only(env: dict, turn_client_factory=None,
                  timeout_s: float = 10.0) -> dict:
    """Allocate once, report relayed+mapped, release. Lets the
    initiator learn its underlying mapped endpoint for --endpoint
    before the campaign (the campaign allocation will have a
    different relayed port; the mapped host is the node identity
    for tier purposes)."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import cloudflare_turn
    import wan3_harness as wan3  # noqa: E402
    missing = cloudflare_turn.missing_turn_gate_items(env)
    try:
        selected = wan3.turn_transport_from_env(env)
    except ValueError as exc:
        missing.append(str(exc))
        selected = None
    if missing:
        return {"verdict": "BLOCKED", "missing_gate_items": missing}
    client = _make_turn_client(env, timeout_s, turn_client_factory,
                               turn_transport=selected)
    try:
        relayed = client.allocate()
        info = {"relayed": _fmt_addr(relayed),
                "mapped": _fmt_addr(getattr(client, "mapped", None)),
                "relay_route": True,
                "turn_transport": selected,
                "note": "Allocation released. Use mapped host:port as "
                        "this node's underlying --endpoint; the "
                        "campaign hop allocates its own relayed "
                        "address and reuses it for all 30 handshakes."}
        try:
            client.refresh(0)
        except Exception:
            pass
        return info
    finally:
        close = getattr(client, "close", None)
        if close is not None:
            close()


def serve_campaign(bind: str, sessions: int, echo_trials: int,
                   transport_kind: str, peer_relayed: str | None,
                   env: dict, turn_client_factory=None, announce=None,
                   timeout_s: float = 10.0,
                   idle_timeout_s: float = 1800.0,
                   peer_relayed_ips=None) -> dict:
    """Serve `sessions` PQ handshakes on this node; identity from env
    only, or ephemeral (public key announced for pinning, declared
    non-persistent).

    TURN serve needs no peer known in advance: it allocates once,
    announces relayed+mapped+identity_public_hex, learns the peer
    from the first Data indication of each session, creates the
    permission and answers that exact relayed address. An explicit
    peer_relayed keeps the old pinned behaviour as fallback for
    servers that drop indications to allocations without a
    permission for the sender IP. The allocation is refreshed while
    idle and across sessions, so one serve process can cover e.g.
    exit's 60 sessions (initiator->exit + middle->exit, two peers).
    """
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import wan3_harness as wan3  # noqa: E402
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PublicFormat)

    private_hex = env.get("AEGIS_NODE_IDENTITY_PRIVATE_HEX")
    identity = (Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_hex))
                if private_hex else Ed25519PrivateKey.generate())
    public_hex = identity.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw).hex()
    host, _, port = bind.rpartition(":")
    served = failed = 0
    relayed = mapped = None
    if transport_kind == "turn":
        import cloudflare_turn
        missing = cloudflare_turn.missing_turn_gate_items(env)
        try:
            wan3.turn_transport_from_env(env)
        except ValueError as exc:
            missing.append(str(exc))
        if missing:
            return {"verdict": "BLOCKED", "missing_gate_items": missing,
                    "identity_public_hex": public_hex,
                    "relay_route": True}
        client = _make_turn_client(env, timeout_s, turn_client_factory)
        try:
            relayed = client.allocate()
            mapped = getattr(client, "mapped", None)
            peer = None
            if peer_relayed:
                p_host, _, p_port = peer_relayed.rpartition(":")
                peer = (p_host, int(p_port))
            transport = wan3.TurnTransport(
                client, peer,
                permission_ips=tuple(peer_relayed_ips or ()))
        except Exception:
            close = getattr(client, "close", None)
            if close is not None:
                close()
            raise
    else:
        transport = wan3.DirectTransport((host, int(port)), None)
    transport.set_timeout(timeout_s)
    transport.set_idle_timeout(idle_timeout_s)
    info = {"serving": bind, "transport": transport_kind,
            "turn_transport": (wan3.turn_transport_from_env(env)
                               if transport_kind == "turn" else None),
            "relay_route": transport_kind == "turn",
            "relayed": relayed, "relayed_endpoint": _fmt_addr(relayed),
            "mapped": mapped, "mapped_endpoint": _fmt_addr(mapped),
            "peer_relayed": peer_relayed,
            "peer_relayed_ips": list(peer_relayed_ips or []),
            "peer_learning": transport_kind == "turn" and not peer_relayed,
            "identity_public_hex": public_hex,
            "identity_persistent": bool(private_hex),
            "sessions": sessions}
    if announce is not None:
        announce(info)
    print(json.dumps(info), file=sys.stderr)
    try:
        for _ in range(sessions):
            try:
                transport.begin_session()
                wan3.serve_once(transport, identity, trials=echo_trials)
                served += 1
            except Exception:
                failed += 1
                transport.drain(quiet_s=0.1)
    finally:
        transport.close()
    learned = getattr(transport, "learned_peer", None)
    return {"served": served, "failed": failed,
            "transport": transport_kind,
            "relay_route": transport_kind == "turn",
            "relayed": _fmt_addr(relayed),
            "mapped": _fmt_addr(mapped),
            "learned_peer_relayed": _fmt_addr(learned),
            "identity_public_hex": public_hex,
            "identity_persistent": bool(private_hex)}


def _parse_hop(raw: str) -> Hop:
    name, _, rest = raw.partition("=")
    # rest is host:port:pub_hex; pub_hex has no colon
    host_port, _, pub_hex = rest.rpartition(":")
    return Hop(name=name, endpoint=host_port, identity_public_hex=pub_hex)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", action="append", default=[],
                        help="underlying node endpoint host:port x3 "
                             "(mapped/srflx of initiator, middle, exit; "
                             "never relayed addresses)")
    parser.add_argument("--hop", action="append", default=[],
                        help="name=host:port:identity_pub_hex; host:port "
                             "is the peer relayed address on TURN, e.g. "
                             "initiator->middle=<relayed>:<port>:<64hex>")
    parser.add_argument("--transport", default="direct",
                        choices=["direct", "turn"])
    parser.add_argument("--turn-transport", default=None,
                        choices=["udp", "tcp", "tls"],
                        help="TURN control transport (default: "
                             "AEGIS_TURN_TRANSPORT env or udp)")
    parser.add_argument("--distinct-networks-attested", action="store_true")
    parser.add_argument("--relay-ratified", action="store_true",
                        help="only if Lucas ratified relay as a route; "
                             "without it a passing TURN campaign caps "
                             "at RELAY_UNRATIFIED, never PASS_WAN")
    parser.add_argument("--echo-trials", type=int, default=DEFAULT_ECHO_TRIALS)
    parser.add_argument("--payload-bytes", type=int,
                        default=DEFAULT_PAYLOAD_BYTES)
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="per-datagram timeout seconds")
    parser.add_argument("--offline-fake", action="store_true",
                        help="in-memory doubles only; verdict OFFLINE_FAKE")
    parser.add_argument("--merge", nargs="+", metavar="REPORT.json")
    parser.add_argument("--serve", metavar="host:port")
    parser.add_argument("--sessions", type=int,
                        default=REQUIRED_HANDSHAKES_PER_HOP)
    parser.add_argument("--serve-idle-timeout", type=float, default=1800.0,
                        help="seconds serve waits for the first "
                             "datagram of a session (allocation is "
                             "refreshed while waiting)")
    parser.add_argument("--peer-relayed", metavar="host:port",
                        help="optional pinned peer relayed address; "
                             "default is learning the peer from the "
                             "first Data indication of each session")
    parser.add_argument("--peer-relayed-ip", action="append", default=[],
                        metavar="IP",
                        help="serve: pre-create TURN permission for "
                             "this relay IP (repeatable) so peer "
                             "learning works on servers that drop "
                             "indications without a prior permission "
                             "for the sender IP")
    parser.add_argument("--allocate-only", action="store_true",
                        help="TURN: allocate once, print relayed+mapped, "
                             "release (learn this node's underlying "
                             "mapped endpoint for --endpoint)")
    parser.add_argument("--out", metavar="REPORT.json")
    args = parser.parse_args(argv)
    env = dict(os.environ)
    if args.turn_transport:
        env["AEGIS_TURN_TRANSPORT"] = args.turn_transport

    if args.merge:
        reports = [json.load(open(p)) for p in args.merge]
        report = merge_reports(reports)
    elif args.allocate_only:
        if args.transport != "turn":
            report = {"verdict": "BLOCKED", "missing_gate_items": [
                "--allocate-only needs --transport turn"]}
        else:
            report = allocate_only(env, timeout_s=args.timeout)
    elif args.serve:
        report = serve_campaign(args.serve, args.sessions, args.echo_trials,
                                args.transport, args.peer_relayed,
                                env, timeout_s=args.timeout,
                                idle_timeout_s=args.serve_idle_timeout,
                                peer_relayed_ips=args.peer_relayed_ip)
    else:
        config = CampaignConfig(
            hops=[_parse_hop(h) for h in args.hop],
            node_endpoints=args.endpoint, transport=args.transport,
            turn_transport=args.turn_transport,
            distinct_networks_attested=args.distinct_networks_attested,
            relay_ratified=args.relay_ratified,
            echo_trials=args.echo_trials, payload_bytes=args.payload_bytes,
            timeout_s=args.timeout)
        report = run_campaign(
            config,
            offline_fake_hop_runner if args.offline_fake else real_hop_runner,
            offline_fake=args.offline_fake)
    text = json.dumps(report, indent=2)
    if args.out:
        with open(args.out, "w") as fh:
            fh.write(text + "\n")
    print(text)
    return {"PASS_WAN": 0, "OFFLINE_FAKE": 0, "BLOCKED": 2}.get(
        report.get("verdict"), 1 if "verdict" in report else 0)


if __name__ == "__main__":
    raise SystemExit(main())
