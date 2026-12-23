"""Offline tests for the WAN3 campaign runner. No sockets, no credentials,
no WAN claim: fakes/memory only, loopback never counts as WAN."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import wan3_campaign as camp  # noqa: E402

PUB = "ab" * 32
ENDPOINTS = ["100.64.0.1:9000", "100.64.0.2:9000", "100.64.0.3:9000"]
HOPS = [camp.Hop("initiator->middle", ENDPOINTS[1], PUB),
        camp.Hop("initiator->exit", ENDPOINTS[2], PUB),
        camp.Hop("middle->exit", ENDPOINTS[2], PUB)]


def config(**kw):
    base = dict(hops=HOPS, node_endpoints=ENDPOINTS,
                distinct_networks_attested=True, env={})
    return camp.CampaignConfig(**{**base, **kw})


def good_runner(hop, cfg):
    return [{"ok": True, "handshake_ms": 10.0, "trials": cfg.echo_trials,
             "echo_ok": cfg.echo_trials, "integrity_ok": True,
             "rtt_p50_ms": 20.0, "rtt_p95_ms": 30.0, "duration_s": 0.1}
            for _ in range(30)]


def test_full_pass_only_with_all_hops_attested_distinct():
    report = camp.run_campaign(config(), good_runner)
    assert report["verdict"] == "PASS_WAN"
    assert report["is_wan_measurement"] is True
    for hop in report["hops"]:
        assert hop["handshakes_ok"] == 30
        assert hop["integrity_100pct"] is True
        assert hop["handshake_p50_ms"] == 10.0
        assert hop["echo_rtt_p95_ms"] == 30.0
        assert hop["goodput_mbps"] > 0


def test_29_of_30_fails_and_failure_is_kept():
    def runner(hop, cfg):
        attempts = good_runner(hop, cfg)
        if hop.name == "middle->exit":
            attempts[7] = {"ok": False, "error": "TimeoutError",
                           "duration_s": 10.0}
        return attempts
    report = camp.run_campaign(config(), runner)
    assert report["verdict"] == "FAIL"
    hop = [h for h in report["hops"] if h["hop"] == "middle->exit"][0]
    assert hop["handshakes_ok"] == 29
    assert hop["attempts"][7]["error"] == "TimeoutError"


def test_integrity_below_100_fails():
    def runner(hop, cfg):
        attempts = good_runner(hop, cfg)
        attempts[0] = {**attempts[0], "echo_ok": cfg.echo_trials - 1,
                       "integrity_ok": False}
        return attempts
    assert camp.run_campaign(config(), runner)["verdict"] == "FAIL"


def test_loopback_never_wan_even_when_all_hops_pass():
    loop = ["127.0.0.1:9000", "127.0.0.2:9000", "127.0.0.3:9000"]
    hops = [camp.Hop(h.name, loop[1], PUB) for h in HOPS]
    report = camp.run_campaign(
        config(hops=hops, node_endpoints=loop), good_runner)
    assert report["verdict"] == "LOCAL_ONLY"
    assert report["is_wan_measurement"] is False


def test_no_attestation_or_duplicate_endpoints_never_wan():
    assert camp.run_campaign(
        config(distinct_networks_attested=False),
        good_runner)["verdict"] == "LOCAL_ONLY"
    dup = [ENDPOINTS[0], ENDPOINTS[0], ENDPOINTS[2]]
    assert camp.run_campaign(
        config(node_endpoints=dup), good_runner)["verdict"] == "LOCAL_ONLY"


def test_blocked_turn_without_env_never_calls_runner():
    called = []
    report = camp.run_campaign(
        config(transport="turn", env={}),
        lambda h, c: called.append(h) or [])
    assert report["verdict"] == "BLOCKED"
    assert called == []  # fail-closed: no network path entered
    assert any("AEGIS_TURN_PASSWORD" in m
               for m in report["missing_gate_items"])


def test_credentials_never_in_report():
    env = {"AEGIS_TURN_SERVER": "turn.example:3478",
           "AEGIS_TURN_USERNAME": "u-secret", "AEGIS_TURN_PASSWORD": "p-secret"}
    report = camp.run_campaign(config(transport="turn", env=env), good_runner)
    assert "secret" not in json.dumps(report)


def test_smaller_than_30_is_not_a_campaign():
    report = camp.run_campaign(config(handshakes_per_hop=5), good_runner)
    assert report["verdict"] == "BLOCKED"


def test_bad_pinned_identity_blocks():
    hops = [camp.Hop(HOPS[0].name, ENDPOINTS[1], "zz")]
    report = camp.run_campaign(config(hops=hops), good_runner)
    assert report["verdict"] == "BLOCKED"


def test_partial_vantage_then_merge_passes():
    first = camp.run_campaign(config(hops=HOPS[:2]), good_runner)
    second = camp.run_campaign(config(hops=HOPS[2:]), good_runner)
    assert first["verdict"] == "FAIL"  # missing middle->exit from this vantage
    merged = camp.merge_reports([first, second])
    assert merged["verdict"] == "PASS_WAN"
    assert merged["problems"] == []


def test_merge_missing_or_duplicate_hop_fails_closed():
    first = camp.run_campaign(config(hops=HOPS[:2]), good_runner)
    assert camp.merge_reports([first])["verdict"] == "FAIL"
    merged = camp.merge_reports([first, first])
    assert merged["verdict"] == "FAIL"
    assert any("duplicate" in p for p in merged["problems"])


def test_offline_fake_is_labelled_and_cannot_merge():
    report = camp.run_campaign(config(), camp.offline_fake_hop_runner,
                               offline_fake=True)
    assert report["verdict"] == "OFFLINE_FAKE"
    assert all(h["handshakes_ok"] == 30 for h in report["hops"])
    real = camp.run_campaign(config(hops=HOPS[:2]), good_runner)
    merged = camp.merge_reports([real, report])
    assert merged["verdict"] == "FAIL"


def test_memory_transport_pair():
    a, b = camp.MemoryTransport.pair()
    a.send(b"hello")
    assert b.recv() == b"hello"
    try:
        b.recv()
        raise AssertionError("empty recv must time out")
    except TimeoutError:
        pass


def test_fake_turn_requires_allocation_permission_credentials():
    relay = camp.FakeTurnRelay()
    for bad in (("", "p"), ("u", "")):
        try:
            relay.allocate(*bad)
            raise AssertionError("allocate without credentials must fail")
        except RuntimeError:
            pass
    mine = relay.allocate("u", "p")
    peer = relay.allocate("u2", "p2")
    try:
        relay.send(mine, peer, b"x")
        raise AssertionError("send without permission must fail")
    except RuntimeError:
        pass
    relay.create_permission(mine, peer)
    relay.send(mine, peer, b"data")
    assert relay.recv(peer) == b"data"


def test_percentile_nearest_rank():
    values = [float(i) for i in range(1, 31)]
    assert camp._percentile(values, 0.50) == 15.0
    assert camp._percentile(values, 0.95) == 29.0
    assert camp._percentile([], 0.50) is None


def test_cli_blocked_without_gate_items(capsys):
    assert camp.main([]) == 2
    assert json.loads(capsys.readouterr().out)["verdict"] == "BLOCKED"


def test_cli_offline_fake(capsys):
    argv = []
    for ep in ENDPOINTS:
        argv += ["--endpoint", ep]
    for hop in HOPS:
        argv += ["--hop", f"{hop.name}={hop.endpoint}:{PUB}"]
    argv += ["--distinct-networks-attested", "--offline-fake"]
    assert camp.main(argv) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "OFFLINE_FAKE"
