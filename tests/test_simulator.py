from __future__ import annotations

import math
import unittest
from dataclasses import replace
from unittest.mock import patch

from anonlab.model import ExperimentConfig, ExperimentResult, Hop, NetworkProfile
from anonlab.profiles import (
    CANDIDATE_FAST, CANDIDATE_FIXED_RATE, CANDIDATE_NOISE, DIRECT, TOR_LIKE
)
from anonlab.simulator import (
    Flow, MAX_SUITE_PROFILES, _add_burst, _add_independent_noise,
    _fixed_rate_observations, _max_lag_correlation, generate_workload,
    run_suite, simulate_profile,
)


class SimulatorTests(unittest.TestCase):
    def test_workload_is_reproducible(self) -> None:
        config = ExperimentConfig(duration_s=20, request_rate_per_s=1.0, seed=1234)
        self.assertEqual(generate_workload(config), generate_workload(config))

    def test_generated_workload_flow_cap_fails_closed(self) -> None:
        # The config cap bounds the Poisson mean; the actual draw can
        # exceed it. Generation must fail closed at the cap instead of
        # returning an over-cap workload simulate_profile never checked.
        config = ExperimentConfig(duration_s=10, request_rate_per_s=100.0, seed=7)
        with patch("anonlab.simulator.MAX_EXPECTED_FLOWS", 5):
            with self.assertRaises(ValueError):
                generate_workload(config)
        with patch("anonlab.simulator.MAX_EXPECTED_FLOWS", 5000):
            flows = generate_workload(config)
        self.assertGreater(len(flows), 5)
        self.assertLessEqual(len(flows), 5000)

    def test_same_seed_produces_same_suite(self) -> None:
        config = ExperimentConfig(duration_s=30, request_rate_per_s=1.3, seed=55)
        a = [result.to_dict() for result in run_suite(config, (DIRECT, TOR_LIKE, CANDIDATE_FAST))]
        b = [result.to_dict() for result in run_suite(config, (DIRECT, TOR_LIKE, CANDIDATE_FAST))]
        self.assertEqual(a, b)

    def test_candidate_hypothesis_uses_more_capacity_than_onion_reference(self) -> None:
        self.assertLess(TOR_LIKE.bottleneck_mbps, CANDIDATE_FAST.bottleneck_mbps)

    def test_fixed_rate_model_has_nonzero_overhead(self) -> None:
        config = ExperimentConfig(duration_s=60, request_rate_per_s=1.0, seed=2026)
        result = simulate_profile(CANDIDATE_FIXED_RATE, config)
        self.assertGreater(result.traffic_overhead_ratio, 0)
        self.assertEqual(result.fixed_rate_mbps, 20)

    def test_fixed_rate_reduces_simple_correlation_but_costs_more_bandwidth(self) -> None:
        config = ExperimentConfig(duration_s=90, request_rate_per_s=1.4, seed=20261009)
        baseline = simulate_profile(CANDIDATE_FAST, config)
        padded = simulate_profile(CANDIDATE_FIXED_RATE, config)
        self.assertIsNotNone(baseline.max_lag_pearson)
        self.assertIsNotNone(padded.max_lag_pearson)
        self.assertLess(padded.max_lag_pearson, baseline.max_lag_pearson)
        self.assertGreater(padded.traffic_overhead_ratio, 1.0)

    def test_independent_noise_lowers_simple_correlation_and_is_costed(self) -> None:
        config = ExperimentConfig(duration_s=90, request_rate_per_s=1.4, seed=20261009)
        no_cover_profile = replace(
            CANDIDATE_NOISE, cover_mode="none", cover_ratio_per_edge=0.0
        )
        baseline = simulate_profile(no_cover_profile, config)
        noisy = simulate_profile(CANDIDATE_NOISE, config)
        self.assertIsNotNone(baseline.max_lag_pearson)
        self.assertIsNotNone(noisy.max_lag_pearson)
        self.assertLess(noisy.max_lag_pearson, baseline.max_lag_pearson)
        self.assertGreater(noisy.cover_mb, 0.0)
        self.assertAlmostEqual(noisy.traffic_overhead_ratio, 3.0, places=4)

    def test_independent_noise_work_fails_closed(self) -> None:
        # Flows/payload/cover-ratio are capped individually, but their
        # product is the noise target: one in-caps 1 GB flow at ratio
        # 100 demanded 100 GB of >=8 kB bursts per edge (~12.5M loops,
        # scaling to billions at the flow cap) instead of rejecting.
        profile = replace(CANDIDATE_NOISE, cover_ratio_per_edge=100.0)
        config = ExperimentConfig(duration_s=10, request_rate_per_s=1.0)
        with self.assertRaises(ValueError):
            simulate_profile(profile, config,
                             flows=[Flow(0.0, 1_000_000_000)])
        # Ordinary noise targets still run and are costed.
        result = simulate_profile(
            CANDIDATE_NOISE, config, flows=[Flow(0.0, 160_000)])
        self.assertGreater(result.cover_mb, 0.0)

    def test_timing_work_fails_closed(self) -> None:
        # Flows (<=1M) and hops (<=64) are capped individually, but
        # _flow_timings loops their product: 125_001 x 64 > 8M cap.
        profile = NetworkProfile(
            name="many_hops", hops=tuple(Hop(1.0, 0.0, 100.0) for _ in range(64)))
        config = ExperimentConfig(duration_s=10, request_rate_per_s=1.0)
        flows = [Flow(float(i), 1_000) for i in range(125_001)]
        with self.assertRaises(ValueError):
            simulate_profile(profile, config, flows=flows)
        # Ordinary profile/workload still runs.
        result = simulate_profile(DIRECT, config, flows=[Flow(0.0, 1_000)])
        self.assertEqual(result.event_count, 1)

    def test_unbounded_experiment_work_fails_closed(self) -> None:
        # Finite-but-huge CLI values (--duration/--request-rate/--bin-ms)
        # otherwise make generate_workload/simulate_profile allocate or
        # loop without bound; reject before any work starts.
        for kwargs in (
            {"duration_s": 1e12},
            {"request_rate_per_s": 1e12},
            {"duration_s": 86_400, "request_rate_per_s": 1000},  # expected flows
            {"duration_s": 86_400, "bin_ms": 1},  # observation bins
            {"bin_ms": 10**30},
            {"max_correlation_lag_ms": 10**12},
            {"bin_ms": 1, "max_correlation_lag_ms": 3_600_000},  # lag bins
            # Bins/lags in caps individually, but lags x bins Pearson
            # work (~17B pairs) would run for hours.
            {"duration_s": 86_400, "bin_ms": 100,
             "max_correlation_lag_ms": 1_000_000,
             "request_rate_per_s": 0.001},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    ExperimentConfig(**kwargs)
        # Defaults and generous-but-bounded research configs still pass.
        ExperimentConfig()
        ExperimentConfig(duration_s=3600, request_rate_per_s=10, bin_ms=10)

    def test_denormal_experiment_config_fails_closed(self) -> None:
        # Positive-but-denormal duration passed > 0 and reported
        # offered_load_mbps=inf (payload / duration); same floor
        # treatment as hop bandwidth. Boundary values still run finite.
        for kwargs in ({"duration_s": 0}, {"duration_s": 0.0009},
                       {"duration_s": 5e-324},
                       {"request_rate_per_s": 0},
                       {"request_rate_per_s": 0.0009},
                       {"request_rate_per_s": 5e-324}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                ExperimentConfig(**kwargs)
        result = simulate_profile(
            DIRECT,
            ExperimentConfig(duration_s=0.001, request_rate_per_s=0.001),
            flows=[Flow(0.0, 1_000)])
        self.assertTrue(math.isfinite(result.offered_load_mbps))

    def test_correlation_fails_closed_on_non_finite_bins(self) -> None:
        for bad in (math.nan, math.inf, -math.inf):
            with self.subTest(bad=bad):
                self.assertEqual(
                    _max_lag_correlation([0.0, 1.0, bad, 3.0],
                                         [0.0, 1.0, 2.0, 3.0], 100, 0),
                    (None, None),
                )
        # A poisoned edge bin must not be evaded by choosing a lag whose
        # slice excludes it.
        for ingress, egress in (
            ([0.0, 1.0, 2.0, 3.0, math.nan], [9.0, 0.0, 1.0, 2.0, 3.0]),
            ([9.0, 0.0, 1.0, 2.0, 3.0], [0.0, 1.0, 2.0, 3.0, math.inf]),
        ):
            self.assertEqual(
                _max_lag_correlation(ingress, egress, 100, 100), (None, None))
        corr, lag = _max_lag_correlation(
            [0.0, 1.0, 2.0, 3.0], [0.0, 1.0, 2.0, 3.0], 100, 0)
        self.assertEqual((corr, lag), (1.0, 0))

    def test_correlation_direct_call_fails_closed(self) -> None:
        # Direct callers bypass ExperimentConfig caps: zero bin raised
        # ZeroDivisionError, unequal series silently truncated to the
        # shorter window, negative (impossible) byte bins reported a
        # perfect correlation, and a huge lag looped without bound.
        series = [0.0, 1.0, 2.0, 3.0]
        for bin_ms, lag_ms in ((0, 0), (-100, 0), (100, -100),
                               (True, 0), (100.0, 0), (100, 10**12)):
            with self.subTest(bin_ms=bin_ms, lag_ms=lag_ms):
                with self.assertRaises(ValueError):
                    _max_lag_correlation(series, series, bin_ms, lag_ms)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            _max_lag_correlation([*series, 999.0], series, 100, 0)
        for bad in (-1.0, "1", True, 10**400):
            with self.subTest(bad=repr(bad)):
                self.assertEqual(
                    _max_lag_correlation([0.0, 1.0, bad, 3.0], series, 100, 0),  # type: ignore[list-item]
                    (None, None))
        self.assertEqual(_max_lag_correlation(series, series, 100, 0),
                         (1.0, 0))
        # Empty series zeroed the work product, so a huge lag looped
        # forever; a huge bin/lag pair reported a lag past the cap.
        for args in (([], [], 100, 10**12), (series, series, 10**12, 10**12),
                     (series, series, 1, 10**7)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                _max_lag_correlation(*args)

    def test_empty_workload_is_rejected(self) -> None:
        config = ExperimentConfig(duration_s=0.01, request_rate_per_s=0.01, seed=1)
        with self.assertRaises(ValueError):
            simulate_profile(DIRECT, config, flows=[])

    def test_caller_workload_shape_and_order_fail_closed(self) -> None:
        # _flow_timings is FIFO in list order: out-of-order flows used to
        # fabricate queue waits (p50 2585 ms / corr 0.71 vs 61 ms / 1.0
        # sorted, same flows), and a huge list bypassed the config flow cap.
        config = ExperimentConfig(duration_s=10, request_rate_per_s=1.0)
        late, early = Flow(5_000.0, 3_000_000), Flow(0.0, 3_000_000)
        for bad in ([late, early], ["flow"], "flows", (f for f in [early])):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ValueError):
                    simulate_profile(DIRECT, config, flows=bad)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            simulate_profile(DIRECT, config, flows=[early] * 1_000_001)
        # Chronological (equal starts allowed), list or tuple, still runs.
        result = simulate_profile(DIRECT, config, flows=(early, early, late))
        self.assertEqual(result.event_count, 3)

    def test_flow_outside_observation_window_fails_closed(self) -> None:
        # A 60 s flow in a 10 s window was counted in payload/offered
        # load yet invisible to the ingress series (corr None): the
        # reported workload and the correlated workload diverged.
        config = ExperimentConfig(duration_s=10, request_rate_per_s=1.0)
        for start in (10_000.0, 15_000.0, 60_000.0):
            with self.subTest(start=start):
                with self.assertRaises(ValueError):
                    simulate_profile(DIRECT, config,
                                     flows=[Flow(start, 3_000_000)])
        result = simulate_profile(DIRECT, config,
                                  flows=[Flow(9_999.0, 3_000_000)])
        self.assertEqual(result.event_count, 1)

    def test_non_finite_model_numbers_fail_closed(self) -> None:
        # NaN comparisons are all False, so range checks alone accepted
        # NaN/inf: inf duration/rate makes generate_workload loop forever
        # appending flows, and NaN hop latency was silently sampled as a
        # plausible zero delay. argparse type=float also parses nan/inf.
        for bad in (math.nan, math.inf, -math.inf, True, "1", 10**400):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    Hop(latency_ms=bad, jitter_ms=0, bandwidth_mbps=10)
                with self.assertRaises(ValueError):
                    Hop(latency_ms=0, jitter_ms=bad, bandwidth_mbps=10)
                with self.assertRaises(ValueError):
                    Hop(latency_ms=0, jitter_ms=0, bandwidth_mbps=bad)
                with self.assertRaises(ValueError):
                    ExperimentConfig(duration_s=bad)
                with self.assertRaises(ValueError):
                    ExperimentConfig(request_rate_per_s=bad)
                with self.assertRaises(ValueError):
                    NetworkProfile(name="x", hops=(Hop(0, 0, 10),),
                                   cover_ratio_per_edge=bad)
                with self.assertRaises(ValueError):
                    NetworkProfile(name="x", hops=(Hop(0, 0, 10),),
                                   cover_mode="fixed_rate", fixed_rate_mbps=bad)
        for bad in (math.nan, math.inf, 100.5, True, "100"):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    ExperimentConfig(bin_ms=bad)
                with self.assertRaises(ValueError):
                    ExperimentConfig(max_correlation_lag_ms=bad)
                with self.assertRaises(ValueError):
                    ExperimentConfig(seed=bad)



class HopProfileBoundsTests(unittest.TestCase):
    def test_hop_parameters_are_capped(self):
        for kwargs in (
            {"latency_ms": 60_001, "jitter_ms": 0, "bandwidth_mbps": 10},
            {"latency_ms": 0, "jitter_ms": 1e308, "bandwidth_mbps": 10},
            {"latency_ms": 0, "jitter_ms": 0, "bandwidth_mbps": 1e308},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                Hop(**kwargs)

    def test_bandwidth_floor_fails_closed(self):
        # Positive-but-denormal rates overflowed service-time math
        # (OverflowError) or yielded absurd latencies / a bottleneck
        # rounding to 0.0 instead of a clean rejection.
        for bad in (0, 0.0009, 1e-300, 5e-324):
            with self.subTest(bandwidth_mbps=bad), self.assertRaises(ValueError):
                Hop(latency_ms=1, jitter_ms=0, bandwidth_mbps=bad)
            with self.subTest(fixed_rate_mbps=bad), self.assertRaises(ValueError):
                NetworkProfile(name="p", hops=(Hop(1, 0, 10),),
                               cover_mode="fixed_rate", fixed_rate_mbps=bad)
        # Floor boundary and the 0 unset sentinel still pass, and a
        # boundary-rate simulation reports finite latency.
        hop = Hop(latency_ms=1, jitter_ms=0, bandwidth_mbps=0.001)
        NetworkProfile(name="p", hops=(hop,))
        result = simulate_profile(
            NetworkProfile(name="p", hops=(hop,)),
            ExperimentConfig(duration_s=10, request_rate_per_s=1.0),
            flows=[Flow(0.0, 1_000)])
        self.assertTrue(math.isfinite(result.p50_latency_ms))

    def test_profile_shape_and_cover_are_bounded(self):
        hop = Hop(latency_ms=1, jitter_ms=0, bandwidth_mbps=10)
        bad = (
            lambda: NetworkProfile(name=123, hops=(hop,)),
            lambda: NetworkProfile(name="x" * 201, hops=(hop,)),
            lambda: NetworkProfile(name="p", hops=[hop]),
            lambda: NetworkProfile(name="p", hops=tuple([hop] * 65)),
            lambda: NetworkProfile(name="p", hops=("hop",)),
            lambda: NetworkProfile(name="p", hops=(hop,), cover_ratio_per_edge=101),
            lambda: NetworkProfile(name="p", hops=(hop,), fixed_rate_mbps=1e308),
            lambda: NetworkProfile(name="p", hops=(hop,), description=123),
            lambda: NetworkProfile(name="p", hops=(hop,),
                                   description="x" * 1001),
            # Cover parameters outside their mode were silently ignored
            # by simulate_profile while the profile advertised them.
            lambda: NetworkProfile(name="p", hops=(hop,),
                                   cover_ratio_per_edge=1.5),
            lambda: NetworkProfile(name="p", hops=(hop,),
                                   fixed_rate_mbps=10),
            lambda: NetworkProfile(name="p", hops=(hop,),
                                   cover_mode="fixed_rate",
                                   fixed_rate_mbps=10,
                                   cover_ratio_per_edge=1.5),
            lambda: NetworkProfile(name="p", hops=(hop,),
                                   cover_mode="independent_noise",
                                   cover_ratio_per_edge=1.5,
                                   fixed_rate_mbps=10),
        )
        for make in bad:
            with self.assertRaises(ValueError):
                make()
        self.assertEqual(NetworkProfile(name="p", hops=(hop,)).bottleneck_mbps, 10)
    def test_invalid_flows_fail_closed(self) -> None:
        # Huge payload + negative start made _add_burst iterate
        # duration/bin_ms chunks effectively forever; NaN/negative
        # values were silently accepted into timings.
        for bad_start in (math.nan, math.inf, -1.0, -1e15, 86_400_000.1, True, "0", 10**400):
            with self.subTest(start_ms=repr(bad_start)):
                with self.assertRaises(ValueError):
                    Flow(start_ms=bad_start, payload_bytes=1_000)
        for bad_payload in (0, -5, 1_000_000_001, 10**18, True, 1.5, "1000"):
            with self.subTest(payload_bytes=repr(bad_payload)):
                with self.assertRaises(ValueError):
                    Flow(start_ms=0.0, payload_bytes=bad_payload)
        # Boundaries and generated-flow values stay accepted.
        Flow(start_ms=0.0, payload_bytes=1)
        Flow(start_ms=86_400_000.0, payload_bytes=1_000_000_000)
        Flow(start_ms=1_000.0, payload_bytes=160_000)


if __name__ == "__main__":
    unittest.main()


class LoopbackOnlyServerHardeningTests(unittest.TestCase):
    def test_lab_servers_refuse_non_loopback_bind_via_run_server(self):
        import asyncio
        from anonlab import echo_server, onion_relay, relay
        with self.assertRaises(ValueError):
            asyncio.run(asyncio.wait_for(echo_server.run_server("0.0.0.0", 0), 0.5))
        with self.assertRaises(ValueError):
            asyncio.run(asyncio.wait_for(relay.run_server("0.0.0.0", 0, "127.0.0.1", 9), 0.5))
        with self.assertRaises(ValueError):
            asyncio.run(asyncio.wait_for(relay.run_server("127.0.0.1", 0, "192.0.2.1", 9), 0.5))
        with self.assertRaises(ValueError):
            asyncio.run(asyncio.wait_for(onion_relay.run_server("0.0.0.0", 0, "relay-1", b"k" * 32, 9, True), 0.5))

    def test_echo_server_drops_idle_connections(self):
        import asyncio
        from anonlab import echo_server

        async def scenario():
            original = echo_server.IDLE_TIMEOUT_S
            echo_server.IDLE_TIMEOUT_S = 0.2
            try:
                server = await asyncio.start_server(echo_server._handle, "127.0.0.1", 0)
                port = server.sockets[0].getsockname()[1]
                try:
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    writer.write(b"ping")
                    await writer.drain()
                    self.assertEqual(await asyncio.wait_for(reader.readexactly(4), 2), b"ping")
                    # Idle now: server must close instead of holding the slot.
                    self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"")
                    writer.close()
                finally:
                    server.close()
                    await server.wait_closed()
            finally:
                echo_server.IDLE_TIMEOUT_S = original

        asyncio.run(scenario())

    def test_relay_drops_idle_connections(self):
        import asyncio
        from anonlab import echo_server, relay

        async def scenario():
            original = relay.IDLE_TIMEOUT_S
            relay.IDLE_TIMEOUT_S = 0.2
            try:
                upstream = await asyncio.start_server(echo_server._handle, "127.0.0.1", 0)
                upstream_port = upstream.sockets[0].getsockname()[1]
                server = await asyncio.start_server(
                    lambda r, w: relay._handle(r, w, "127.0.0.1", upstream_port),
                    "127.0.0.1", 0,
                )
                port = server.sockets[0].getsockname()[1]
                try:
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    writer.write(b"ping")
                    await writer.drain()
                    self.assertEqual(await asyncio.wait_for(reader.readexactly(4), 2), b"ping")
                    self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"")
                    writer.close()
                finally:
                    server.close()
                    upstream.close()
                    await server.wait_closed()
                    await upstream.wait_closed()
            finally:
                relay.IDLE_TIMEOUT_S = original

        asyncio.run(scenario())


class SimulatorCliHardeningTests(unittest.TestCase):
    def test_invalid_config_fails_closed_without_traceback(self):
        from anonlab.cli import main

        with self.assertRaises(SystemExit) as ctx:
            main(["--duration", "nan"])
        self.assertEqual(ctx.exception.code, 2)
        with self.assertRaises(SystemExit):
            main(["--duration", "999999999"])

    def test_output_symlink_is_refused(self):
        import tempfile
        from pathlib import Path

        from anonlab.cli import _write_output

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "victim.txt"
            target.write_text("keep", encoding="utf-8")
            link = Path(tmp) / "out.json"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                _write_output(link, "{}")
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")
            good = Path(tmp) / "good.json"
            _write_output(good, "{}")
            self.assertEqual(good.read_text(encoding="utf-8"), "{}\n")


class BurstWorkBoundTests(unittest.TestCase):
    def test_burst_spreading_work_is_bounded(self):
        # In-caps flows x bins at a floor-rate bottleneck: each burst
        # spreads over the whole 700-bin series, so 50k flows demand
        # 70M chunk writes across ingress+egress.
        slow = NetworkProfile(name="p", hops=(Hop(1, 0, 0.001),))
        config = ExperimentConfig(duration_s=60, request_rate_per_s=1.0)
        with self.assertRaises(ValueError):
            simulate_profile(slow, config, flows=[Flow(0.0, 1_000_000)] * 50_000)
        # Worst-case independent-noise bursts are counted too.
        noisy = NetworkProfile(name="p", hops=(Hop(1, 0, 0.001),),
                               cover_mode="independent_noise",
                               cover_ratio_per_edge=100)
        with self.assertRaises(ValueError):
            simulate_profile(noisy, config, flows=[Flow(0.0, 10_000_000)])
        # A single slow burst still simulates.
        result = simulate_profile(
            slow, ExperimentConfig(duration_s=10, request_rate_per_s=1.0),
            flows=[Flow(0.0, 1_000)])
        self.assertEqual(result.event_count, 1)


class SuiteSizeBoundTests(unittest.TestCase):
    def test_suite_profile_count_is_bounded(self):
        config = ExperimentConfig(duration_s=10, request_rate_per_s=1.0)
        with self.assertRaises(ValueError):
            run_suite(config, [DIRECT] * (MAX_SUITE_PROFILES + 1))
        # An infinite generator fails closed instead of simulating forever.
        def endless():
            while True:
                yield DIRECT
        with self.assertRaises(ValueError):
            run_suite(config, endless())
        with self.assertRaises(ValueError):
            run_suite(config, [object()])
        self.assertEqual(len(run_suite(config, [DIRECT])), 1)


class EntryPointRevalidationTests(unittest.TestCase):
    def test_fake_or_mutated_model_values_fail_closed(self):
        from types import SimpleNamespace
        config = ExperimentConfig(duration_s=10, request_rate_per_s=1.0)
        # Duck-typed fakes bypass every construction-time cap.
        fake_config = SimpleNamespace(
            duration_s=10, bin_ms=0, request_rate_per_s=1.0, seed=1,
            max_correlation_lag_ms=0)
        with self.assertRaises(ValueError):
            generate_workload(fake_config)
        with self.assertRaises(ValueError):
            simulate_profile(DIRECT, fake_config)
        fake_profile = SimpleNamespace(
            name="x", hops=(SimpleNamespace(
                latency_ms=math.nan, jitter_ms=0, bandwidth_mbps=100),),
            cover_mode="none", cover_ratio_per_edge=0.0,
            fixed_rate_mbps=0.0, bottleneck_mbps=100)
        with self.assertRaises(ValueError):
            simulate_profile(fake_profile, config)
        # Frozen instances mutated past their caps re-validate too.
        mutated_config = ExperimentConfig(duration_s=10, request_rate_per_s=1.0)
        object.__setattr__(mutated_config, "bin_ms", 0)
        with self.assertRaises(ValueError):
            run_suite(mutated_config, [DIRECT])
        hop = Hop(1, 0, 100)
        object.__setattr__(hop, "latency_ms", math.nan)
        with self.assertRaises(ValueError):
            simulate_profile(NetworkProfile(name="p", hops=(hop,)), config)
        flow = Flow(0.0, 1_000)
        object.__setattr__(flow, "payload_bytes", -1)
        with self.assertRaises(ValueError):
            simulate_profile(DIRECT, config, flows=[flow])
        # Valid values still simulate.
        self.assertEqual(simulate_profile(DIRECT, config).event_count > 0, True)


    def test_cover_and_burst_helpers_fail_closed(self):
        # Direct helper calls bypass profile/config caps: NaN rate
        # silently dumped a payload into one bin, negative fixed rate
        # wrote negative bins, empty noise series claimed cover added.
        config = ExperimentConfig(duration_s=10, request_rate_per_s=1.0)
        for bad_rate in (0, -1, math.nan, math.inf):
            with self.assertRaises(ValueError):
                _add_burst([0.0] * 10, 0, 1_000, bad_rate, 100)
            with self.assertRaises(ValueError):
                _fixed_rate_observations([0.0] * 3, [0.0] * 3, bad_rate, 100, 1)
            with self.assertRaises(ValueError):
                _add_independent_noise(
                    [0.0] * 10, [0.0] * 10, 10_000, config, 1, bad_rate)
        for args in (([0.0] * 10, math.nan, 1_000, 10, 100),
                     ([0.0] * 10, -1, 1_000, 10, 100),
                     ([0.0] * 10, 0, math.inf, 10, 100),
                     ([0.0] * 10, 0, -1, 10, 100),
                     ([0.0] * 10, 0, 1_000, 10, 0)):
            with self.assertRaises(ValueError):
                _add_burst(*args)
        with self.assertRaises(ValueError):
            _add_independent_noise([], [], 10_000, config, 1, 10)
        with self.assertRaises(ValueError):
            _fixed_rate_observations([0.0] * 3, [0.0] * 2, 10, 100, 1)
        mutated = ExperimentConfig(duration_s=10, request_rate_per_s=1.0)
        object.__setattr__(mutated, "bin_ms", 0)
        with self.assertRaises(ValueError):
            _add_independent_noise(
                [0.0] * 10, [0.0] * 10, 10_000, mutated, 1, 10)
        # Huge-but-finite payload overflowed duration to inf and
        # crashed; huge ints overflowed float(); poisoned bins silently
        # absorbed bursts. All must fail closed with no partial write.
        for args in (([0.0] * 10, 0, 1e308, 0.001, 100),
                     ([0.0] * 10, 0, 10**400, 10, 100),
                     ([0.0] * 10, 10**400, 1_000, 10, 100),
                     ([0.0] * 10, 0, 1_000, 10**400, 100),
                     ((0.0,) * 10, 0, 1_000, 10, 100)):
            with self.assertRaises(ValueError):
                _add_burst(*args)
        for bad_bin in (math.nan, math.inf, -5.0, True, "x"):
            series = [0.0, bad_bin] + [0.0] * 8
            with self.assertRaises(ValueError):
                _add_burst(series, 0, 1_000_000, 10, 100)
            self.assertEqual(series[0], 0.0)  # no partial spread
        # Noise target/seed fail closed too: a huge-int target crashed
        # in math.isfinite, a bool counted as a byte, and a None/str
        # seed silently broke reproducibility.
        for bad_target in (True, 10**400, "x", None, -1, math.nan):
            with self.assertRaises(ValueError):
                _add_independent_noise(
                    [0.0] * 10, [0.0] * 10, bad_target, config, 1, 10)
        for bad_seed in (True, None, "x", 1.5):
            with self.assertRaises(ValueError):
                _add_independent_noise(
                    [0.0] * 100, [0.0] * 100, 10_000, config, bad_seed, 10)
            with self.assertRaises(ValueError):
                _fixed_rate_observations(
                    [0.0] * 3, [0.0] * 3, 10, 100, bad_seed)
        # A poisoned egress bin must not leave partial cover in ingress.
        ingress, egress = [0.0] * 100, [0.0] * 99 + [math.nan]
        with self.assertRaises(ValueError):
            _add_independent_noise(ingress, egress, 50_000, config, 1, 10)
        self.assertEqual(sum(ingress), 0.0)
        # Cover accounting counts only bytes that landed in the series:
        # a series far shorter than the observation window previously
        # reported the full target while most bursts fell past its end.
        ingress, egress = [0.0] * 10, [0.0] * 10
        added = _add_independent_noise(ingress, egress, 50_000, config, 1, 10)
        self.assertAlmostEqual(added, sum(ingress) + sum(egress))
        self.assertLessEqual(added, 100_000)
        # _add_burst likewise reports truncation at the series end.
        series = [0.0] * 10
        written = _add_burst(series, 900, 1_000_000, 10, 100)
        self.assertAlmostEqual(written, sum(series))
        self.assertLess(written, 1_000_000)
        # Valid helpers still work and report only bytes actually added.
        series = [0.0] * 100
        _add_burst(series, 0, 10_000, 10, 100)
        self.assertAlmostEqual(sum(series), 10_000)
        ingress, egress = [0.0] * 100, [0.0] * 100
        added = _add_independent_noise(ingress, egress, 50_000, config, 1, 10)
        self.assertGreater(added, 0)
        _fixed_rate_observations(ingress, egress, 10, 100, 1)
        self.assertTrue(all(v > 0 for v in (*ingress, *egress)))


class ResultValidationTests(unittest.TestCase):
    def _result(self, **over):
        fields = dict(profile="p", event_count=1, payload_mb=0.001,
                      offered_load_mbps=0.1, bottleneck_mbps=100.0,
                      p50_latency_ms=1.0, p95_latency_ms=2.0,
                      max_lag_pearson=0.5, correlation_lag_ms=100,
                      cover_mb=0.0, traffic_overhead_ratio=0.0,
                      fixed_rate_mbps=None, interpretation="model only")
        fields.update(over)
        return ExperimentResult(**fields)

    def test_impossible_metrics_fail_closed(self):
        self.assertEqual(self._result().to_dict()["max_lag_pearson"], 0.5)
        self.assertIsNone(self._result(max_lag_pearson=None,
                                       correlation_lag_ms=None).max_lag_pearson)
        for over in (dict(payload_mb=math.nan), dict(max_lag_pearson=1.5),
                     dict(max_lag_pearson=math.inf), dict(event_count=0),
                     dict(p50_latency_ms=3.0), dict(cover_mb=-1.0),
                     dict(correlation_lag_ms=None),
                     dict(fixed_rate_mbps=math.inf), dict(interpretation=""),
                     dict(offered_load_mbps=0.0),
                     dict(cover_mb=0.001),  # overhead 0 != cover/payload
                     dict(traffic_overhead_ratio=2.0),  # cover 0
                     dict(fixed_rate_mbps=200.0),  # > bottleneck 100
                     dict(interpretation="x" * 1001),
                     dict(payload_mb=1001.0),  # >1e9 bytes for 1 event
                     dict(payload_mb=1e-7),  # <1 byte for 1 event
                     dict(offered_load_mbps=100.0),  # implied duration <1ms
                     dict(cover_mb=0.201, traffic_overhead_ratio=201.0),
                     dict(cover_mb=2_000_000.0,
                          traffic_overhead_ratio=2_000_000_000.0,
                          fixed_rate_mbps=100.0),  # > fixed-rate wire bytes
                     dict(cover_mb=0.001, traffic_overhead_ratio=1.0,
                          fixed_rate_mbps=10.0),  # understates fixed wire
                     dict(offered_load_mbps=1e-9)):  # implied duration >1 day
            with self.assertRaises(ValueError, msg=str(over)):
                self._result(**over)
        # Boundary cover values still validate: max noise overhead
        # (2 edges x 100) and a plausible fixed-rate cover.
        self.assertEqual(self._result(
            cover_mb=0.2, traffic_overhead_ratio=200.0).cover_mb, 0.2)
        self.assertEqual(self._result(
            cover_mb=12.6, traffic_overhead_ratio=12600.0,
            fixed_rate_mbps=10.0).fixed_rate_mbps, 10.0)
        # Mutated past construction, re-validated at reporting boundary.
        result = self._result()
        object.__setattr__(result, "max_lag_pearson", 0.99)
        object.__setattr__(result, "payload_mb", math.nan)
        with self.assertRaises(ValueError):
            result.to_dict()
