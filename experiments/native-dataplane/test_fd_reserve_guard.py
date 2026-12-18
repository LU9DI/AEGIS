"""Standalone unittest suite for the FD-reserve guard (no pytest needed)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fd_reserve_guard import FdReserveGuard, run_paired_model  # noqa: E402


def make(total=16, reserve=4):
    return FdReserveGuard(enabled=True, authenticated_control=True,
                          total_slots=total, reserve_slots=reserve)


class LegacyTest(unittest.TestCase):
    def test_off_admits_everything_ignoring_inputs(self):
        g = FdReserveGuard()  # default off
        for lane in ("data", "control", "bogus", None, 42):
            d = g.acquire(lane, authenticated_peer="nonsense")
            self.assertTrue(d.admitted)
            self.assertIsNone(d.token)
        self.assertEqual(g.counters, {})

    def test_off_ignores_invalid_config_and_release_is_noop(self):
        g = FdReserveGuard(enabled=False, total_slots=-5, reserve_slots=999)
        self.assertTrue(g.acquire("data").admitted)
        self.assertTrue(g.release(None))
        self.assertTrue(g.release(12345))
        self.assertEqual(g.counters, {})


class FailClosedTest(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            FdReserveGuard(enabled=True, total_slots=16, reserve_slots=4)
        with self.assertRaises(ValueError):
            FdReserveGuard(enabled=True, authenticated_control="yes",
                           total_slots=16, reserve_slots=4)

    def test_config_validation(self):
        for kwargs in ({"total_slots": 7, "reserve_slots": 1},
                       {"total_slots": 16, "reserve_slots": 0},
                       {"total_slots": 16, "reserve_slots": 9},   # > half
                       {"total_slots": True, "reserve_slots": 1},
                       {"total_slots": 16.0, "reserve_slots": 4},
                       {"total_slots": 2_000_000, "reserve_slots": 4}):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                FdReserveGuard(enabled=True, authenticated_control=True,
                               **kwargs)

    def test_malformed_api_types_raise(self):
        g = make()
        with self.assertRaises(ValueError):
            g.acquire("bulk")
        with self.assertRaises(ValueError):
            g.acquire(None)
        with self.assertRaises(ValueError):
            g.acquire("data", authenticated_peer=1)

    def test_unauthenticated_control_lane_denied_not_demoted(self):
        g = make()
        d = g.acquire("control", authenticated_peer=False)
        self.assertFalse(d.admitted)
        self.assertEqual(d.reason, "deny_unauthenticated_control_lane")
        self.assertEqual(g.in_use(), 0)  # no data slot consumed either


class PolicyTest(unittest.TestCase):
    def test_data_ceiling_leaves_reserve_for_control(self):
        g = make(total=16, reserve=4)
        tokens = [g.acquire("data").token for _ in range(12)]
        self.assertTrue(all(t is not None for t in tokens))
        d = g.acquire("data")
        self.assertFalse(d.admitted)
        self.assertEqual(d.reason, "deny_data_ceiling")
        self.assertEqual(g.counters["data_denied_reserve_idle"], 1)
        # Control still admitted into the reserve, up to the full budget.
        for _ in range(4):
            self.assertTrue(
                g.acquire("control", authenticated_peer=True).admitted)
        d = g.acquire("control", authenticated_peer=True)
        self.assertFalse(d.admitted)
        self.assertEqual(d.reason, "deny_budget_exhausted")
        self.assertEqual(g.in_use(), 16)

    def test_control_may_use_non_reserve_slots(self):
        g = make(total=16, reserve=4)
        for _ in range(16):
            self.assertTrue(
                g.acquire("control", authenticated_peer=True).admitted)
        self.assertEqual(g.in_use("control"), 16)
        self.assertFalse(g.acquire("data").admitted)

    def test_release_frees_exactly_once(self):
        g = make(total=8, reserve=2)
        tokens = [g.acquire("data").token for _ in range(6)]
        self.assertFalse(g.acquire("data").admitted)
        self.assertTrue(g.release(tokens[0]))
        self.assertTrue(g.acquire("data").admitted)
        self.assertFalse(g.release(tokens[0]))  # double release frees nothing
        self.assertEqual(g.in_use("data"), 6)

    def test_forged_release_cannot_inflate_capacity(self):
        g = make(total=8, reserve=2)
        for forged in (9999, -1, "1", None, True, 1.0):
            self.assertFalse(g.release(forged))
        self.assertEqual(g.in_use(), 0)
        self.assertEqual(g.counters["release_unknown_token"], 6)
        for _ in range(6):
            self.assertTrue(g.acquire("data").admitted)
        self.assertFalse(g.acquire("data").admitted)  # ceiling unchanged

    def test_tokens_are_unique_and_counters_track(self):
        g = make()
        seen = set()
        for _ in range(5):
            t = g.acquire("data").token
            self.assertNotIn(t, seen)
            seen.add(t)
        self.assertEqual(g.counters["admit_data"], 5)
        self.assertEqual(g.in_use("data"), 5)
        with self.assertRaises(ValueError):
            g.in_use("bulk")


class PairedModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_paired_model()

    def test_control_admission_improves_under_flood(self):
        legacy = self.r["legacy"]["legit_control"]["rate"]
        guard = self.r["guard"]["legit_control"]["rate"]
        self.assertLess(legacy, 0.9)          # flood really bites legacy
        self.assertGreater(guard, legacy)     # reserve helps
        self.assertGreaterEqual(guard, 0.99)

    def test_residuals_are_honest(self):
        # Compromised authenticated control is admitted (lane is gated by
        # authentication, not benignity) and legit data is still starved
        # inside the data lane by the slow-hold flood.
        self.assertGreater(
            self.r["guard"]["compromised_control"]["rate"], 0.5)
        self.assertLess(self.r["guard"]["legit_data"]["rate"], 0.9)
        self.assertGreater(
            self.r["guard_counters"]["data_denied_reserve_idle"], 0)

    def test_legit_data_cost_is_quantified_not_hidden(self):
        # Reserve is not free: legit data does no better than legacy and
        # the idle-reserve refusals are counted explicitly.
        self.assertLessEqual(self.r["guard"]["legit_data"]["rate"],
                             self.r["legacy"]["legit_data"]["rate"] + 0.02)

    def test_deterministic_and_same_stream_totals(self):
        again = run_paired_model()
        self.assertEqual(self.r, again)
        for kind in self.r["legacy"]:
            self.assertEqual(self.r["legacy"][kind]["total"],
                             self.r["guard"][kind]["total"])
        self.assertEqual(
            sum(v["total"] for v in self.r["legacy"].values()), 20000)


if __name__ == "__main__":
    unittest.main()
