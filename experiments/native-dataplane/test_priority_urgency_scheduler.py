import unittest

from priority_urgency_scheduler import (
    PriorityConfig, PriorityUrgencyScheduler, run_paired_model)


def enabled(**kw):
    return PriorityUrgencyScheduler(PriorityConfig(
        enabled=True, authenticated_control=True, **kw))


def drain(sched):
    out = []
    while True:
        nxt = sched.next_frame()
        if nxt is None:
            return out
        out.append(nxt)


class LegacyTest(unittest.TestCase):
    def test_default_off_is_round_robin_ignoring_urgency(self):
        s = PriorityUrgencyScheduler()
        s.register(1, urgency=7, incremental=True)
        s.register(2, urgency=0, incremental=False)
        for sid in (1, 2):
            for _ in range(3):
                s.enqueue(sid, 100)
        self.assertEqual([sid for sid, _ in drain(s)],
                         [1, 2, 1, 2, 1, 2])

    def test_legacy_reprioritize_validated_and_ignored(self):
        s = PriorityUrgencyScheduler()
        s.register(1)
        self.assertFalse(s.reprioritize(1, 0, False))
        with self.assertRaises(ValueError):
            s.reprioritize(1, 8, False)


class AuthTest(unittest.TestCase):
    def test_enable_without_authenticated_control_refused(self):
        with self.assertRaises(ValueError):
            PriorityConfig(enabled=True)

    def test_unauthenticated_claim_refused_and_counted(self):
        s = enabled()
        with self.assertRaises(ValueError):
            s.register(1, urgency=0)
        self.assertEqual(s.stats.unauthenticated_claim_refused, 1)

    def test_unauthenticated_reprioritize_refused_both_directions(self):
        s = enabled()
        s.register(1, urgency=3, authenticated=True)
        for urg in (0, 7):
            with self.assertRaises(ValueError):
                s.reprioritize(1, urg, False)
        self.assertEqual(s.stats.unauthenticated_claim_refused, 2)
        self.assertTrue(s.reprioritize(1, 1, True, authenticated=True))


class DispatchTest(unittest.TestCase):
    def test_strict_priority_across_urgency(self):
        s = enabled(floor_bytes=10 ** 9)
        s.register(1, urgency=5, incremental=True, authenticated=True)
        s.register(2, urgency=1, authenticated=True)
        s.enqueue(1, 100); s.enqueue(2, 100); s.enqueue(1, 100)
        self.assertEqual([sid for sid, _ in drain(s)], [2, 1, 1])

    def test_nonincremental_sequential_oldest_first(self):
        s = enabled(floor_bytes=10 ** 9)
        s.register(1, urgency=2, authenticated=True)
        s.register(2, urgency=2, authenticated=True)
        for sid in (1, 2, 1, 2):
            s.enqueue(sid, 100)
        self.assertEqual([sid for sid, _ in drain(s)], [1, 1, 2, 2])

    def test_incremental_shares_by_quantum(self):
        s = enabled(floor_bytes=10 ** 9, quantum_bytes=250)
        for sid in (1, 2):
            s.register(sid, urgency=2, incremental=True,
                       authenticated=True)
            for _ in range(6):
                s.enqueue(sid, 100)
        order = [sid for sid, _ in drain(s)]
        # 3 frames (300B >= 250 quantum) per turn, alternating.
        self.assertEqual(order, [1, 1, 1, 2, 2, 2, 1, 1, 1, 2, 2, 2])

    def test_nonincremental_before_incremental_same_level(self):
        s = enabled(floor_bytes=10 ** 9)
        s.register(1, urgency=2, incremental=True, authenticated=True)
        s.register(2, urgency=2, incremental=False, authenticated=True)
        s.enqueue(1, 100); s.enqueue(2, 100); s.enqueue(1, 100)
        self.assertEqual([sid for sid, _ in drain(s)], [2, 1, 1])

    def test_floor_bounds_starvation_and_rotates(self):
        s = enabled(floor_bytes=300)
        s.register(1, urgency=0, authenticated=True)
        s.register(2, urgency=6, incremental=True, authenticated=True)
        s.register(3, urgency=6, incremental=True, authenticated=True)
        for _ in range(20):
            s.enqueue(1, 100)
        s.enqueue(2, 100); s.enqueue(3, 100)
        order = [sid for sid, _ in drain(s)]
        # After 300B of deprioritising dispatch, floor serves 2, then
        # after another 300B serves 3: neither waits for all of stream 1.
        self.assertEqual(order[:8], [1, 1, 1, 2, 1, 1, 1, 3])
        self.assertEqual(s.stats.floor_dispatches, 2)

    def test_no_floor_counter_when_nothing_deprioritised(self):
        s = enabled(floor_bytes=100)
        s.register(1, urgency=6, incremental=True, authenticated=True)
        for _ in range(5):
            s.enqueue(1, 100)
        drain(s)
        self.assertEqual(s.stats.floor_dispatches, 0)

    def test_empty_returns_none(self):
        self.assertIsNone(enabled().next_frame())
        self.assertIsNone(PriorityUrgencyScheduler().next_frame())


class ValidationTest(unittest.TestCase):
    def test_invalid_config_and_inputs(self):
        for kw in ({"quantum_bytes": 0}, {"floor_bytes": -1},
                    {"max_streams": True}, {"enabled": 1}):
            with self.assertRaises(ValueError):
                PriorityConfig(**kw)
        s = enabled()
        with self.assertRaises(ValueError):
            s.register(-1, authenticated=True)
        with self.assertRaises(ValueError):
            s.register(1, urgency=8, authenticated=True)
        s.register(1, authenticated=True)
        with self.assertRaises(ValueError):
            s.register(1, authenticated=True)
        with self.assertRaises(ValueError):
            s.enqueue(99, 100)
        with self.assertRaises(ValueError):
            s.enqueue(1, 0)
        with self.assertRaises(ValueError):
            s.enqueue(1, True)

    def test_caps_fail_closed_and_counted(self):
        s = enabled(max_queue_bytes=250, max_streams=1, max_frame_bytes=200)
        s.register(1, authenticated=True)
        with self.assertRaises(ValueError):
            s.register(2, authenticated=True)
        s.enqueue(1, 200)
        with self.assertRaises(ValueError):
            s.enqueue(1, 100)
        with self.assertRaises(ValueError):
            s.enqueue(1, 201)            # over max_frame_bytes
        self.assertEqual(s.stats.overflow_rejected, 3)
        self.assertEqual(s.queued_bytes, 200)   # nothing silently dropped


class ModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_paired_model(trials=20)["scenarios"]

    def test_mixed_interactive_gain_no_throughput_gain(self):
        m = self.r["mixed_bulk_interactive"]
        leg = m["legacy_rr"]["interactive"]["p95_s_median"]
        urg = m["urgency_floor"]["interactive"]["p95_s_median"]
        self.assertLess(urg, leg / 2)
        # Work-conserving: makespan identical, only completion order moves.
        self.assertEqual(m["legacy_rr"]["makespan_s_median"],
                         m["urgency_floor"]["makespan_s_median"])
        # Floor taxes interactive vs pure strict priority.
        self.assertGreater(
            urg, m["urgency_no_floor"]["interactive"]["p95_s_median"])

    def test_inflation_worse_than_legacy(self):
        m = self.r["mixed_bulk_interactive"]
        self.assertGreater(
            m["inflation_all_urgency0_noninc"]["interactive"]
            ["p95_s_median"],
            5 * m["legacy_rr"]["interactive"]["p95_s_median"])

    def test_floor_prevents_starvation_at_interactive_cost(self):
        m = self.r["saturating_interactive_starvation"]
        self.assertLess(m["urgency_floor"]["bulk"]["max_s_median"],
                        m["urgency_no_floor"]["bulk"]["max_s_median"] / 2)
        self.assertGreater(
            m["urgency_floor"]["interactive"]["p95_s_median"],
            m["urgency_no_floor"]["interactive"]["p95_s_median"])

    def test_misclassified_bulk_hurts_interactive(self):
        m = self.r["misclassified_bulk_urgency0"]
        self.assertGreater(
            m["urgency_floor"]["interactive"]["p95_s_median"],
            3 * m["legacy_rr"]["interactive"]["p95_s_median"])

    def test_same_urgency_head_of_line_and_incremental_fix(self):
        m = self.r["same_urgency_head_of_line"]
        self.assertGreater(m["urgency_floor"]["small"]["max_s_median"],
                           10 * m["legacy_rr"]["small"]["max_s_median"])
        self.assertAlmostEqual(
            m["large_marked_incremental"]["small"]["max_s_median"],
            m["legacy_rr"]["small"]["max_s_median"], places=3)

    def test_deterministic(self):
        self.assertEqual(run_paired_model(trials=3),
                         run_paired_model(trials=3))


if __name__ == "__main__":
    unittest.main()
