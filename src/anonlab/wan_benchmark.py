"""Paired direct-vs-AEGIS benchmark harness (issue #167 groundwork).

Same controlled echo endpoint, same payload, interleaved randomized arm
order, warmup recorded, failures kept. Two modes:

- ``--local-testbed``: spin up echo + 3 relays on one bind host (loopback
  or a LAN/interface IP via the opt-in deploy profile) and measure.
  Same-host non-loopback is labelled ``non_loopback_same_host`` -- it is
  NOT a WAN result.
- external: ``--descriptors`` JSON + ``--destination`` for relays the
  operator deployed with ``aegis-relay-node``. Only this mode, run
  across real networks, can produce WAN-tier numbers for #167.

Profiles: ``baseline`` = historical data plane (16 KiB events, 64 KiB
initial window); ``batched`` = 64 KiB events, 256 KiB initial / 1 MiB
max window, 256 KiB credit batch + write chunk. ``--compare-profiles``
runs both AEGIS arms plus direct in one interleaved campaign, which is
the before/after measurement for the batching change.

No browsing history or personal telemetry: payloads are seeded synthetic
bytes, reports contain no IP addresses (tier + operator labels only).
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
import platform
import random
import statistics
import sys
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from . import __version__
from .cli import write_output_text
from .relay_node import descriptor_from_public_dict
from .telescoping import (
    RelayDescriptor, RelayNode, TelescopingClient, _is_loopback_host,
    serve_node, tune_tcp_socket,
)

PROFILES: dict[str, dict[str, int]] = {
    "baseline": {
        "stream_chunk_bytes": 16 * 1024,
        "initial_stream_window_bytes": 64 * 1024,
        "max_stream_window_bytes": 256 * 1024,
        "window_update_batch_bytes": 64 * 1024,
        "write_chunk_bytes": 64 * 1024,
        "pipeline_depth": 1,
    },
    "batched": {
        "stream_chunk_bytes": 64 * 1024,
        "initial_stream_window_bytes": 256 * 1024,
        "max_stream_window_bytes": 1024 * 1024,
        "window_update_batch_bytes": 256 * 1024,
        "write_chunk_bytes": 256 * 1024,
        "pipeline_depth": 2,
    },
}


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, math.ceil((len(ordered) - 1) * p)))]


def _summary(values: list[float]) -> dict[str, float | int]:
    return {
        "samples": len(values),
        "median": statistics.median(values) if values else 0.0,
        "p50": _percentile(values, 0.50),
        "p95": _percentile(values, 0.95),
        "min": min(values) if values else 0.0,
        "max": max(values) if values else 0.0,
    }


def stage_decomposition(payload_bytes: int, profile: dict[str, int],
                        hops: int = 3) -> dict[str, Any]:
    """Deterministic per-transfer stage counts (roofline input).

    Counts frames/AEAD operations the data plane must perform for one
    bulk echo transfer; dividing measured wall time by these counts
    separates per-frame overhead from per-byte cost.
    """
    events = math.ceil(payload_bytes / profile["stream_chunk_bytes"])
    writes = math.ceil(payload_bytes / profile["write_chunk_bytes"])
    window_updates = max(0, math.ceil(
        max(0, payload_bytes - profile["initial_stream_window_bytes"])
        / profile["window_update_batch_bytes"]))
    return {
        "payload_bytes": payload_bytes,
        "hops": hops,
        "response_events": events,
        "write_commands": writes,
        "window_update_commands_approx": window_updates,
        # Each event/write is sealed+opened once per hop (plus client).
        "aead_operations_approx": (events + writes + window_updates) * hops * 2,
        "credit_stall_points_approx": window_updates,
        "note": "Counts are deterministic from config; wall-time attribution "
                "needs the paired measurement, not this table alone.",
    }


async def _echo_server(host: str) -> tuple[asyncio.AbstractServer, int]:
    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        tune_tcp_socket(writer)
        try:
            while data := await reader.read(256 * 1024):
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handler, host, 0)
    return server, int(server.sockets[0].getsockname()[1])


def _make_node(profile: dict[str, int], *, allow_non_loopback: bool,
               authorized_peer_ids: frozenset[bytes],
               allowed_next_hops: frozenset[tuple[str, int]] | None,
               allowed_destinations: set[tuple[str, int]],
               tcp_congestion: str | None) -> RelayNode:
    identity = Ed25519PrivateKey.generate()
    public = identity.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    digest = hashlib.sha256(b"MALEBOLGE/relay-identity/v1\x00" + public).digest()[:20]
    return RelayNode(
        identity_digest=digest,
        onion_private_key=X25519PrivateKey.generate(),
        identity_private_key=identity,
        allowed_destinations=allowed_destinations,
        authorized_peer_ids=authorized_peer_ids,
        allow_non_loopback=allow_non_loopback,
        allowed_next_hops=allowed_next_hops,
        stream_chunk_bytes=profile["stream_chunk_bytes"],
        initial_stream_window_bytes=profile["initial_stream_window_bytes"],
        max_stream_window_bytes=profile["max_stream_window_bytes"],
        tcp_congestion=tcp_congestion,
    )


async def _local_testbed(bind_host: str, profile: dict[str, int],
                         tcp_congestion: str | None,
                         advertised_host: str | None = None):
    """Echo + exit/middle/guard bound in dependency order (allowlists).

    ``bind_host=0.0.0.0`` with a loopback ``advertised_host`` exercises
    the full non-loopback deploy profile (identity, peer policy,
    allowlists) on a host whose interface IP is not directly usable.
    """
    endpoint_host = advertised_host or bind_host
    allow = not _is_loopback_host(endpoint_host) or not _is_loopback_host(bind_host)
    echo, echo_port = await _echo_server(bind_host)
    servers: list[asyncio.AbstractServer] = [echo]
    # Identity digests must exist before binding (peer policy), so build
    # exit first with placeholder-free policies, then middle, then guard.
    exit_node = _make_node(
        profile, allow_non_loopback=allow, authorized_peer_ids=frozenset(),
        allowed_next_hops=frozenset(),
        allowed_destinations={(endpoint_host, echo_port)},
        tcp_congestion=tcp_congestion)
    servers.append(await serve_node(exit_node, bind_host, 0, advertised_host=endpoint_host))
    middle_node = _make_node(
        profile, allow_non_loopback=allow, authorized_peer_ids=frozenset(),
        allowed_next_hops=frozenset({(endpoint_host, exit_node.port or 0)}),
        allowed_destinations=set(), tcp_congestion=tcp_congestion)
    servers.append(await serve_node(middle_node, bind_host, 0, advertised_host=endpoint_host))
    guard_node = _make_node(
        profile, allow_non_loopback=allow, authorized_peer_ids=frozenset(),
        allowed_next_hops=frozenset({(endpoint_host, middle_node.port or 0)}),
        allowed_destinations=set(), tcp_congestion=tcp_congestion)
    servers.append(await serve_node(guard_node, bind_host, 0, advertised_host=endpoint_host))
    # Peer policy: only the preceding relay may peer into middle/exit.
    middle_node.authorized_peer_ids = frozenset({guard_node.identity_digest})
    exit_node.authorized_peer_ids = frozenset({middle_node.identity_digest})
    descriptors = [guard_node.descriptor, middle_node.descriptor, exit_node.descriptor]
    return servers, descriptors, (endpoint_host, echo_port)


async def _direct_trial(destination: tuple[str, int], payload: bytes,
                        probe_count: int) -> dict[str, Any]:
    started = time.perf_counter_ns()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(*destination), timeout=10)
    tuning = tune_tcp_socket(writer)
    setup_ms = (time.perf_counter_ns() - started) / 1e6
    try:
        probes = []
        for _ in range(probe_count):
            probe = b"p" * 128
            t0 = time.perf_counter_ns()
            writer.write(probe)
            await writer.drain()
            got = await asyncio.wait_for(reader.readexactly(len(probe)), timeout=30)
            assert got == probe
            probes.append((time.perf_counter_ns() - t0) / 1e6)
        t0 = time.perf_counter_ns()
        writer.write(payload)
        await writer.drain()
        writer.write_eof()
        received = bytearray()
        while chunk := await asyncio.wait_for(reader.read(256 * 1024), timeout=60):
            received.extend(chunk)
        bulk_ms = (time.perf_counter_ns() - t0) / 1e6
        return {"setup_ms": setup_ms, "bulk_ms": bulk_ms,
                "goodput_mbps": len(payload) * 8 / (bulk_ms / 1000) / 1e6,
                "probe_rtt_ms": probes,
                "integrity_verified": bytes(received) == payload,
                "socket_tuning": tuning}
    finally:
        writer.close()


async def _aegis_trial(descriptors: list[RelayDescriptor],
                       destination: tuple[str, int], payload: bytes,
                       profile: dict[str, int], probe_count: int,
                       allow_non_loopback: bool,
                       tcp_congestion: str | None) -> dict[str, Any]:
    client = TelescopingClient(
        allow_non_loopback=allow_non_loopback,
        stream_chunk_bytes=profile["stream_chunk_bytes"],
        max_stream_window_bytes=profile["max_stream_window_bytes"],
        window_update_batch_bytes=profile["window_update_batch_bytes"],
        tcp_congestion=tcp_congestion)
    try:
        started = time.perf_counter_ns()
        await client.connect_guard(descriptors[0])
        for descriptor in descriptors[1:]:
            await client.extend(descriptor)
        setup_ms = (time.perf_counter_ns() - started) / 1e6
        stream = await client.open_stream(*destination)
        probes = []
        for _ in range(probe_count):
            probe = b"p" * 128
            t0 = time.perf_counter_ns()
            await stream.write(probe)
            got = bytearray()
            while len(got) < len(probe):
                chunk = await asyncio.wait_for(stream.read_chunk(), timeout=30)
                if not chunk:
                    raise ConnectionError("stream EOF during probe")
                got.extend(chunk)
            assert bytes(got) == probe
            probes.append((time.perf_counter_ns() - t0) / 1e6)
        t0 = time.perf_counter_ns()
        write_task = asyncio.create_task(stream.write_pipelined(
            payload, chunk_bytes=profile["write_chunk_bytes"],
            max_in_flight=profile["pipeline_depth"]))

        async def _finish_write() -> None:
            await write_task
            await stream.write_eof()

        finish = asyncio.create_task(_finish_write())
        received = bytearray()
        while True:
            chunk = await asyncio.wait_for(stream.read_chunk(), timeout=60)
            if not chunk:
                break
            received.extend(chunk)
        await finish
        bulk_ms = (time.perf_counter_ns() - t0) / 1e6
        await stream.close()
        return {"setup_ms": setup_ms, "bulk_ms": bulk_ms,
                "goodput_mbps": len(payload) * 8 / (bulk_ms / 1000) / 1e6,
                "probe_rtt_ms": probes,
                "integrity_verified": bytes(received) == payload,
                "socket_tuning": client.socket_tuning}
    finally:
        await client.close()


async def run_paired_benchmark(
    *, bind_host: str = "127.0.0.1", trials: int = 5,
    payload_bytes: int = 1024 * 1024, seed: int = 20261216,
    profiles: tuple[str, ...] = ("baseline", "batched"),
    probe_count: int = 10, tcp_congestion: str | None = None,
    descriptors: list[RelayDescriptor] | None = None,
    destination: tuple[str, int] | None = None,
    operator_labels: dict[str, str] | None = None,
    advertised_host: str | None = None,
) -> dict[str, Any]:
    if not isinstance(trials, int) or isinstance(trials, bool) or not 1 <= trials <= 100:
        raise ValueError("trials must be within 1..100")
    if (not isinstance(payload_bytes, int) or isinstance(payload_bytes, bool)
            or not 1024 <= payload_bytes <= 4 * 1024 * 1024):
        raise ValueError("payload_bytes must be within 1024..4194304")
    for name in profiles:
        if name not in PROFILES:
            raise ValueError(f"unknown profile {name!r}")
    external = descriptors is not None
    if external and destination is None:
        raise ValueError("external mode requires a destination")
    rng = random.Random(seed)
    payload = rng.randbytes(payload_bytes)
    arms = ["direct"] + [f"aegis:{name}" for name in profiles]
    # Warmup (recorded, excluded from summaries), then interleaved trials
    # with randomized arm order per round.
    schedule: list[tuple[int, str]] = []
    for trial in range(trials):
        order = arms[:]
        rng.shuffle(order)
        schedule.extend((trial, arm) for arm in order)
    rows: list[dict[str, Any]] = []

    async def run_arm(arm: str, descs, dest, allow) -> dict[str, Any]:
        if arm == "direct":
            return await _direct_trial(dest, payload, probe_count)
        return await _aegis_trial(descs, dest, payload, PROFILES[arm.split(":", 1)[1]],
                                  probe_count, allow, tcp_congestion)

    # Local testbeds are per-profile (data-plane config differs per relay);
    # external relays have one fixed profile: the first named profile is
    # the client-side config and must match the deployed relays.
    testbeds: dict[str, Any] = {}
    try:
        if external:
            assert descriptors is not None and destination is not None
            allow = any(not _is_loopback_host(d.host) for d in descriptors) \
                or not _is_loopback_host(destination[0])
            for name in profiles:
                testbeds[name] = ([], descriptors, destination, allow)
            tier = "external_non_loopback" if allow else "external_loopback"
        else:
            allow = not _is_loopback_host(bind_host) or (
                advertised_host is not None
                and not _is_loopback_host(advertised_host))
            for name in profiles:
                servers, descs, dest = await _local_testbed(
                    bind_host, PROFILES[name], tcp_congestion, advertised_host)
                testbeds[name] = (servers, descs, dest, allow)
            tier = "non_loopback_same_host" if allow else "loopback"
        # Direct arm uses the first testbed's echo endpoint (same host).
        direct_dest = testbeds[profiles[0]][2]
        for warmup_arm in arms:
            try:
                if warmup_arm == "direct":
                    await _direct_trial(direct_dest, payload[:65536], 1)
                else:
                    _, descs, dest, allow = testbeds[warmup_arm.split(":", 1)[1]]
                    await _aegis_trial(descs, dest, payload[:65536],
                                       PROFILES[warmup_arm.split(":", 1)[1]],
                                       1, allow, tcp_congestion)
                rows.append({"trial": -1, "arm": warmup_arm, "warmup": True, "ok": True})
            except Exception as exc:  # failures are recorded, never dropped
                rows.append({"trial": -1, "arm": warmup_arm, "warmup": True,
                             "ok": False, "error_type": type(exc).__name__})
        for trial, arm in schedule:
            try:
                if arm == "direct":
                    result = await _direct_trial(direct_dest, payload, probe_count)
                else:
                    _, descs, dest, allow = testbeds[arm.split(":", 1)[1]]
                    result = await _aegis_trial(
                        descs, dest, payload, PROFILES[arm.split(":", 1)[1]],
                        probe_count, allow, tcp_congestion)
                rows.append({"trial": trial, "arm": arm, "warmup": False,
                             "ok": True, **result})
            except Exception as exc:
                rows.append({"trial": trial, "arm": arm, "warmup": False,
                             "ok": False, "error_type": type(exc).__name__})
    finally:
        for servers, *_ in testbeds.values():
            for server in servers:
                server.close()
            for server in servers:
                await server.wait_closed()

    summaries: dict[str, Any] = {}
    for arm in arms:
        ok_rows = [r for r in rows if r["arm"] == arm and r["ok"] and not r["warmup"]]
        probes = [p for r in ok_rows for p in r.get("probe_rtt_ms", [])]
        summaries[arm] = {
            "trials_ok": len(ok_rows),
            "trials_failed": sum(1 for r in rows
                                 if r["arm"] == arm and not r["ok"] and not r["warmup"]),
            "integrity_verified_all": bool(ok_rows) and all(
                r["integrity_verified"] for r in ok_rows),
            "goodput_mbps": _summary([r["goodput_mbps"] for r in ok_rows]),
            "bulk_ms": _summary([r["bulk_ms"] for r in ok_rows]),
            "setup_ms": _summary([r["setup_ms"] for r in ok_rows]),
            "probe_rtt_ms": _summary(probes),
        }
    direct_median = summaries["direct"]["goodput_mbps"]["median"]
    ratios = {}
    for name in profiles:
        median = summaries[f"aegis:{name}"]["goodput_mbps"]["median"]
        ratios[name] = {
            "goodput_ratio_vs_direct_median": (
                median / direct_median if direct_median else None),
            "goodput_percent_of_direct": (
                100 * median / direct_median if direct_median else None),
        }
    if len(profiles) == 2:
        base = summaries[f"aegis:{profiles[0]}"]["goodput_mbps"]["median"]
        new = summaries[f"aegis:{profiles[1]}"]["goodput_mbps"]["median"]
        ratios["profile_delta_percent"] = (
            100 * (new - base) / base if base else None)
    return {
        "schema_version": 1,
        "metadata": {
            "project": "AEGIS", "version": __version__,
            "experiment": "paired direct vs AEGIS bulk echo + probe RTT",
            "tier": tier,
            "is_wan_measurement": tier == "external_non_loopback",
            "operator_labels": operator_labels or {},
            "python": sys.version.split()[0], "platform": platform.platform(),
            "seed": seed,
            "warning": "Loopback/same-host tiers are not WAN results. No 95% "
                       "velocity/anonymity or ZK claim is made or implied.",
        },
        "config": {
            "trials_per_arm": trials, "payload_bytes": payload_bytes,
            "probe_count": probe_count, "profiles": {n: PROFILES[n] for n in profiles},
            "tcp_congestion_requested": tcp_congestion,
            "arm_order": "randomized per round, interleaved",
        },
        "stage_decomposition": {
            name: stage_decomposition(payload_bytes, PROFILES[name])
            for name in profiles},
        "summaries": summaries,
        "ratios": ratios,
        "rows": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--advertised-host", default=None,
                        help="endpoint host when binding 0.0.0.0 locally")
    parser.add_argument("--bind-host", default="127.0.0.1",
                        help="local testbed bind host (LAN IP = non-loopback tier)")
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--payload-bytes", type=int, default=1024 * 1024)
    parser.add_argument("--seed", type=int, default=20261216)
    parser.add_argument("--profile", choices=sorted(PROFILES), default="batched")
    parser.add_argument("--compare-profiles", action="store_true",
                        help="run baseline and batched AEGIS arms plus direct")
    parser.add_argument("--tcp-congestion", default=None,
                        help="e.g. bbr (attempted; reported if kernel lacks it)")
    parser.add_argument("--descriptors", type=Path,
                        help="external mode: JSON list of relay descriptors")
    parser.add_argument("--destination",
                        help="external mode: controlled echo host:port")
    parser.add_argument("--allow-non-loopback", action="store_true")
    parser.add_argument("--label", action="append", default=[],
                        help="operator label key=value (region/network/netem)")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    labels = {}
    for item in args.label:
        if "=" not in item:
            parser.error("--label must be key=value")
        key, value = item.split("=", 1)
        labels[key] = value
    descriptors = destination = None
    if args.descriptors:
        if not args.destination:
            parser.error("external mode requires --destination host:port")
        host, _, port = args.destination.rpartition(":")
        destination = (host, int(port))
        raw = json.loads(args.descriptors.read_text(encoding="utf-8"))
        descriptors = [descriptor_from_public_dict(
            item, allow_non_loopback=args.allow_non_loopback) for item in raw]
    profiles = ("baseline", "batched") if args.compare_profiles else (args.profile,)
    try:
        report = asyncio.run(run_paired_benchmark(
            bind_host=args.bind_host, trials=args.trials,
            payload_bytes=args.payload_bytes, seed=args.seed,
            profiles=profiles, tcp_congestion=args.tcp_congestion,
            descriptors=descriptors, destination=destination,
            operator_labels=labels, advertised_host=args.advertised_host))
    except ValueError as exc:
        parser.error(str(exc))
    rendered = json.dumps(report, indent=2)
    print(rendered)
    if args.output:
        write_output_text(args.output, rendered)


if __name__ == "__main__":
    main()
