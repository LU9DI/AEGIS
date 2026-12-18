#!/usr/bin/env python3
"""Tests for happy_eyeballs_dialer (standalone, default off)."""
import unittest

from happy_eyeballs_dialer import (
    BLACKHOLE, CONNECTED, REFUSED, Candidate, HappyEyeballsConfig,
    Outcome, run_paired_model, simulate)

IDENT = "relay-pinned-identity"
CANDS = [Candidate("addr0", IDENT), Candidate("addr1", IDENT)]


def racing(**kw):
    base = dict(enabled=True, pinned_identity=IDENT,
                authenticated_handshake=True)
    base.update(kw)
    return HappyEyeballsConfig(**base)


class LegacyExactTests(unittest.TestCase):
    def test_default_off_blackhole_costs_full_timeout(self):
        r = simulate(CANDS, [Outcome(BLACKHOLE), Outcome(CONNECTED, 60)],
                     HappyEyeballsConfig())
        self.assertTrue(r.connected)
        self.assertEqual(r.winner, "addr1")
        self.assertEqual(r.elapsed_ms, 3060.0)
        self.assertEqual(r.attempts_started, 2)

    def test_default_off_healthy_first_never_contacts_second(self):
        r = simulate(CANDS, [Outcome(CONNECTED, 60), Outcome(CONNECTED, 10)],
                     HappyEyeballsConfig())
        self.assertEqual((r.winner, r.elapsed_ms, r.attempts_started),
                         ("addr0", 60.0, 1))

    def test_default_off_refusal_advances_immediately(self):
        r = simulate(CANDS, [Outcome(REFUSED, 5), Outcome(CONNECTED, 60)],
                     HappyEyeballsConfig())
        self.assertEqual(r.elapsed_ms, 65.0)

    def test_default_off_all_blackhole_fails_after_both_timeouts(self):
        r = simulate(CANDS, [Outcome(BLACKHOLE), Outcome(BLACKHOLE)],
                     HappyEyeballsConfig())
        self.assertFalse(r.connected)
        self.assertEqual(r.elapsed_ms, 6000.0)


class RacingTests(unittest.TestCase):
    def test_blackhole_first_wins_at_stagger_plus_latency(self):
        r = simulate(CANDS, [Outcome(BLACKHOLE), Outcome(CONNECTED, 60)],
                     racing())
        self.assertEqual((r.winner, r.elapsed_ms), ("addr1", 310.0))
        self.assertEqual(r.payload_bytes_to_losers, 0)

    def test_healthy_first_before_stagger_no_extra_probe(self):
        r = simulate(CANDS, [Outcome(CONNECTED, 60), Outcome(CONNECTED, 10)],
                     racing())
        self.assertEqual((r.winner, r.attempts_started), ("addr0", 1))

    def test_slow_first_second_can_win(self):
        r = simulate(CANDS, [Outcome(CONNECTED, 900), Outcome(CONNECTED, 60)],
                     racing())
        self.assertEqual((r.winner, r.elapsed_ms, r.attempts_started),
                         ("addr1", 310.0, 2))

    def test_fast_refusal_does_not_wait_out_stagger(self):
        r = simulate(CANDS, [Outcome(REFUSED, 5), Outcome(CONNECTED, 60)],
                     racing())
        self.assertEqual(r.elapsed_ms, 65.0)

    def test_both_blackhole_failure_bounded_by_stagger_not_timeout(self):
        r = simulate(CANDS, [Outcome(BLACKHOLE), Outcome(BLACKHOLE)],
                     racing())
        self.assertFalse(r.connected)
        self.assertEqual(r.elapsed_ms, 3250.0)  # stagger + one timeout

    def test_max_parallel_one_serialises_starts(self):
        cands = CANDS + [Candidate("addr2", IDENT)]
        outs = [Outcome(BLACKHOLE), Outcome(BLACKHOLE),
                Outcome(CONNECTED, 10)]
        r = simulate(cands, outs, racing(max_parallel=1))
        # Each attempt waits for the previous timeout (parallel cap),
        # so this degenerates to legacy timing -- declared cost of cap=1.
        self.assertEqual(r.elapsed_ms, 6000.0 + 10.0)

    def test_max_attempts_budget_never_contacts_beyond_cap(self):
        cands = CANDS + [Candidate("addr2", IDENT)]
        outs = [Outcome(BLACKHOLE), Outcome(BLACKHOLE),
                Outcome(CONNECTED, 10)]
        r = simulate(cands, outs, racing(max_attempts=2))
        self.assertFalse(r.connected)
        self.assertEqual(r.endpoints_contacted, 2)


class FailClosedTests(unittest.TestCase):
    def test_racing_distinct_identities_refused(self):
        cands = [Candidate("addr0", IDENT), Candidate("addr1", "other-relay")]
        with self.assertRaises(ValueError):
            simulate(cands, [Outcome(CONNECTED, 1)] * 2, racing())

    def test_racing_without_pinned_identity_refused(self):
        with self.assertRaises(ValueError):
            simulate(CANDS, [Outcome(CONNECTED, 1)] * 2,
                     racing(pinned_identity=""))

    def test_racing_without_authenticated_handshake_refused(self):
        with self.assertRaises(ValueError):
            simulate(CANDS, [Outcome(CONNECTED, 1)] * 2,
                     racing(authenticated_handshake=False))

    def test_invalid_config_and_inputs(self):
        ok = [Outcome(CONNECTED, 1)] * 2
        for cfg in (racing(stagger_ms=5), racing(stagger_ms=5000),
                    racing(connect_timeout_ms=0), racing(max_attempts=0),
                    racing(max_parallel=0),
                    racing(stagger_ms=250, connect_timeout_ms=250)):
            with self.assertRaises(ValueError):
                simulate(CANDS, ok, cfg)
        with self.assertRaises(ValueError):
            simulate([], [], racing())
        with self.assertRaises(ValueError):  # duplicate addresses
            simulate([CANDS[0], CANDS[0]], ok, racing())
        with self.assertRaises(ValueError):  # misaligned outcomes
            simulate(CANDS, ok[:1], racing())
        with self.assertRaises(ValueError):  # unknown kind
            simulate(CANDS, [Outcome("maybe", 1), ok[1]], racing())
        with self.assertRaises(ValueError):  # negative latency
            simulate(CANDS, [Outcome(CONNECTED, -1), ok[1]], racing())


class PairedModelTests(unittest.TestCase):
    def test_model_headline_and_negatives(self):
        m = run_paired_model(seed=20261218, trials=4000)
        s = m["scenarios"]
        bh = s["blackhole_first"]
        self.assertGreater(bh["legacy_sequential"]["connect_p50_ms"], 3000)
        self.assertLess(bh["racing"]["connect_p50_ms"], 400)
        # Negative: both healthy near the stagger -> many extra probes,
        # no p50 gain.
        hb = s["healthy_both_slow"]
        self.assertGreater(hb["racing"]["extra_endpoints_rate"], 0.25)
        self.assertEqual(hb["racing"]["connect_p50_ms"],
                         hb["legacy_sequential"]["connect_p50_ms"])
        # Negative: fast refusal -> racing gains nothing.
        rf = s["refused_first"]
        self.assertEqual(rf["racing"]["connect_p50_ms"],
                         rf["legacy_sequential"]["connect_p50_ms"])
        # Both blackhole: still failure, declared earlier but not fast.
        bb = s["both_blackhole"]
        self.assertEqual(bb["racing"]["success_rate"], 0.0)
        self.assertEqual(bb["mean_fail_elapsed_ms"]["racing"], 3250.0)

    def test_model_deterministic(self):
        self.assertEqual(run_paired_model(trials=200),
                         run_paired_model(trials=200))


if __name__ == "__main__":
    unittest.main()
