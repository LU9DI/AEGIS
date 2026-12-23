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
    endpoint: str            # host:port of the peer node
    identity_public_hex: str  # pinned Ed25519 relay identity (public)


@dataclass
class CampaignConfig:
    hops: list[Hop]
    node_endpoints: list[str]          # the 3 node endpoints (initiator, middle, exit)
    transport: str = "direct"          # direct | turn
    distinct_networks_attested: bool = False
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
        missing.append("3 node endpoints (initiator, middle, exit)")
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
    elif config.transport != "direct":
        missing.append(f"unknown transport {config.transport!r} (direct|turn)")
    return missing


def tier(config: CampaignConfig) -> dict:
    hosts = [_host(e) for e in config.node_endpoints]
    loopback = any(_is_loopback_host(h) for h in hosts)
    distinct = (len(set(config.node_endpoints)) == 3
                and len(set(hosts)) == 3)
    is_wan = bool(distinct and not loopback
                  and config.distinct_networks_attested)
    return {"tier": "wan_3node" if is_wan else "local_only",
            "is_wan_measurement": is_wan,
            "loopback_present": loopback, "distinct_endpoints": distinct}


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
    if not tier_info["is_wan_measurement"]:
        return "LOCAL_ONLY"
    return "PASS_WAN"


def run_campaign(config: CampaignConfig, hop_runner,
                 offline_fake: bool = False) -> dict:
    """hop_runner(hop, config) -> list[attempt dict]; injected for tests.

    Blocked config returns before hop_runner is ever called (no network).
    """
    missing = missing_gate_items(config)
    tier_info = tier(config)
    base = {"transport": config.transport,
            "node_endpoints": config.node_endpoints,
            "distinct_networks_attested": config.distinct_networks_attested,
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
    for report in reports:
        if report.get("verdict") in ("BLOCKED", "OFFLINE_FAKE"):
            problems.append(f"report verdict {report.get('verdict')} "
                            "cannot merge into a WAN campaign")
        endpoints.update(report.get("node_endpoints", []))
        for summary in report.get("hops", []):
            if summary["hop"] in hops:
                problems.append(f"duplicate hop {summary['hop']}")
            hops[summary["hop"]] = summary
    for name in REQUIRED_HOPS:
        if name not in hops:
            problems.append(f"missing hop {name}")
    tier_info = tier(CampaignConfig(
        hops=[], node_endpoints=sorted(endpoints),
        distinct_networks_attested=attested)) if len(endpoints) == 3 else {
        "tier": "local_only", "is_wan_measurement": False,
        "loopback_present": any(_is_loopback_host(_host(e)) for e in endpoints),
        "distinct_endpoints": False}
    if len(endpoints) != 3:
        problems.append(f"expected exactly 3 node endpoints, got "
                        f"{len(endpoints)}")
    result = verdict(list(hops.values()), tier_info)
    if problems and result == "PASS_WAN":
        result = "FAIL"
    return {"verdict": result, "problems": problems, **tier_info,
            "node_endpoints": sorted(endpoints),
            "hops": [hops[h] for h in REQUIRED_HOPS if h in hops],
            "note": "No ZK/anonymity claim; PASS_WAN is transport only."}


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
                         "rtt_p95_ms": 3.0, "duration_s": 0.05})
    return attempts


# --- real runner / serve (lazy harness import; only with gate items) ---

def real_hop_runner(hop: Hop, config: CampaignConfig) -> list[dict]:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import wan3_harness as wan3  # noqa: E402

    # Resolve credentials once per hop (Cloudflare key -> ephemeral
    # credentials via cloudflare_turn, or static AEGIS_TURN_* env).
    # Fail-closed: resolution error = every attempt fails, kept.
    creds = None
    if config.transport == "turn":
        import cloudflare_turn
        try:
            creds = cloudflare_turn.resolve_turn_credentials(config.env)
        except Exception as exc:
            return [{"ok": False, "error": type(exc).__name__,
                     "duration_s": 0.0}
                    for _ in range(config.handshakes_per_hop)]
    attempts = []
    for _ in range(config.handshakes_per_hop):
        started = time.perf_counter()
        try:
            host, _, port = hop.endpoint.rpartition(":")
            if config.transport == "turn":
                s_host, _, s_port = creds.server.rpartition(":")
                client = wan3.TurnClient(
                    (s_host, int(s_port)), creds.username, creds.password,
                    timeout=config.timeout_s)
                client.allocate()
                transport = wan3.TurnTransport(client, (host, int(port)))
            else:
                transport = wan3.DirectTransport(("0.0.0.0", 0),
                                                 (host, int(port)))
            transport.set_timeout(config.timeout_s)
            result = wan3.probe(transport,
                                bytes.fromhex(hop.identity_public_hex),
                                trials=config.echo_trials,
                                payload_bytes=config.payload_bytes)
            attempts.append({"ok": True, **result,
                             "duration_s": round(time.perf_counter() - started, 6)})
        except Exception as exc:  # failure kept, campaign continues
            attempts.append({"ok": False, "error": type(exc).__name__,
                             "duration_s": round(time.perf_counter() - started, 6)})
    return attempts


def serve_campaign(bind: str, sessions: int, echo_trials: int,
                   transport_kind: str, peer_relayed: str | None,
                   env: dict) -> dict:
    """Serve `sessions` PQ handshakes on this node; identity from env only,
    or ephemeral (public key printed for pinning, declared non-persistent).
    TURN serve needs the peer relayed endpoint known in advance (both sides
    allocate first, exchange relayed addresses out of band)."""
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
    relayed = None
    if transport_kind == "turn":
        import cloudflare_turn
        missing = cloudflare_turn.missing_turn_gate_items(env)
        if missing or not peer_relayed:
            return {"verdict": "BLOCKED", "missing_gate_items":
                    missing + ([] if peer_relayed else
                               ["--peer-relayed host:port (allocate both "
                                "sides first, exchange out of band)"]),
                    "identity_public_hex": public_hex}
        creds = cloudflare_turn.resolve_turn_credentials(env)
        s_host, _, s_port = creds.server.rpartition(":")
        client = wan3.TurnClient((s_host, int(s_port)),
                                 creds.username, creds.password)
        relayed = client.allocate()
        p_host, _, p_port = peer_relayed.rpartition(":")
        transport = wan3.TurnTransport(client, (p_host, int(p_port)))
    else:
        transport = wan3.DirectTransport((host, int(port)), None)
    print(json.dumps({"serving": bind, "relayed": relayed,
                      "identity_public_hex": public_hex,
                      "identity_persistent": bool(private_hex)}),
          file=sys.stderr)
    for _ in range(sessions):
        try:
            wan3.serve_once(transport, identity, trials=echo_trials)
            served += 1
        except Exception:
            failed += 1
    return {"served": served, "failed": failed,
            "identity_public_hex": public_hex}


def _parse_hop(raw: str) -> Hop:
    name, _, rest = raw.partition("=")
    # rest is host:port:pub_hex; pub_hex has no colon
    host_port, _, pub_hex = rest.rpartition(":")
    return Hop(name=name, endpoint=host_port, identity_public_hex=pub_hex)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", action="append", default=[],
                        help="node endpoint host:port x3")
    parser.add_argument("--hop", action="append", default=[],
                        help="name=host:port:identity_pub_hex, e.g. "
                             "initiator->middle=100.64.0.2:9000:<64hex>")
    parser.add_argument("--transport", default="direct",
                        choices=["direct", "turn"])
    parser.add_argument("--distinct-networks-attested", action="store_true")
    parser.add_argument("--echo-trials", type=int, default=DEFAULT_ECHO_TRIALS)
    parser.add_argument("--payload-bytes", type=int,
                        default=DEFAULT_PAYLOAD_BYTES)
    parser.add_argument("--offline-fake", action="store_true",
                        help="in-memory doubles only; verdict OFFLINE_FAKE")
    parser.add_argument("--merge", nargs="+", metavar="REPORT.json")
    parser.add_argument("--serve", metavar="host:port")
    parser.add_argument("--sessions", type=int,
                        default=REQUIRED_HANDSHAKES_PER_HOP)
    parser.add_argument("--peer-relayed", metavar="host:port")
    parser.add_argument("--out", metavar="REPORT.json")
    args = parser.parse_args(argv)

    if args.merge:
        reports = [json.load(open(p)) for p in args.merge]
        report = merge_reports(reports)
    elif args.serve:
        report = serve_campaign(args.serve, args.sessions, args.echo_trials,
                                args.transport, args.peer_relayed,
                                dict(os.environ))
    else:
        config = CampaignConfig(
            hops=[_parse_hop(h) for h in args.hop],
            node_endpoints=args.endpoint, transport=args.transport,
            distinct_networks_attested=args.distinct_networks_attested,
            echo_trials=args.echo_trials, payload_bytes=args.payload_bytes)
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
