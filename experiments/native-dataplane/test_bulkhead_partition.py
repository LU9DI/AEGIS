import random
import unittest

from bulkhead_partition import BulkheadPartition, run_paired_model


def make(pools=None, capacity=32):
    return BulkheadPartition(
        enabled=True, authenticated_control=True,
        total_capacity=capacity,
        pools=pools if pools is not None else {"A": (12, 20), "B": (8, 24)},
    )


def fill(gate, pool, n):
    return [gate.acquire(pool, authenticated=True) for _ in range(n)]


class LegacyTest(unittest.TestCase):
    def test_off_admits_everything_and_ignores_inputs(self):
        gate = BulkheadPartition(enabled=False, total_capacity="junk", pools="junk")
        for pool in ("A", "nope", None, 42):
            d = gate.acquire(pool)
            self.assertTrue(d.admitted)
            self.assertEqual(d.kind, "legacy")
        gate.release("nope")  # no-op, no raise
        gate.release(None)
        self.assertEqual(gate.total_in_flight, 0)
        self.assertTrue(all(v == 0 for v in gate.counters.values()))

    def test_default_is_off(self):
        self.assertTrue(BulkheadPartition().acquire("anything").admitted)


class FailClosedTest(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            BulkheadPartition(enabled=True, pools={"A": (1, 1)})

    def test_unauthenticated_acquire_refused_counted_state_intact(self):
        gate = make()
        d = gate.acquire("A")  # authenticated defaults False
        self.assertFalse(d.admitted)
        self.assertEqual(d.kind, "refused")
        self.assertEqual(gate.in_flight("A"), 0)
        self.assertEqual(gate.counters["refused_unauthenticated"], 1)

    def test_unauthenticated_release_refused_slot_kept(self):
        gate = make()
        fill(gate, "A", 1)
        gate.release("A")  # unauthenticated: must not free the slot
        self.assertEqual(gate.in_flight("A"), 1)
        self.assertEqual(gate.counters["refused_unauthenticated"], 1)

    def test_invalid_config_raises(self):
        bad = [
            dict(total_capacity=0, pools={"A": (0, 0)}),
            dict(total_capacity=True, pools={"A": (0, 1)}),
            dict(total_capacity=32, pools={}),
            dict(total_capacity=32, pools=None),
            dict(total_capacity=32, pools={"": (1, 1)}),
            dict(total_capacity=32, pools={"A": (5, 4)}),      # cap < guarantee
            dict(total_capacity=32, pools={"A": (-1, 4)}),     # negative guarantee
            dict(total_capacity=32, pools={"A": (1, 33)}),     # cap > total
            dict(total_capacity=32, pools={"A": (True, 4)}),   # bool is not int
            dict(total_capacity=32, pools={"A": (1.5, 4)}),
            dict(total_capacity=32, pools={"A": (20, 20), "B": (13, 13)}),  # sum g > C
        ]
        for kw in bad:
            with self.assertRaises(ValueError, msg=str(kw)):
                BulkheadPartition(enabled=True, authenticated_control=True, **kw)

    def test_unknown_pool_and_double_release_raise(self):
        gate = make()
        with self.assertRaises(ValueError):
            gate.acquire("Z", authenticated=True)
        with self.assertRaises(ValueError):
            gate.release("A", authenticated=True)  # nothing in flight
        with self.assertRaises(ValueError):
            gate.release("Z", authenticated=True)


class PolicyTest(unittest.TestCase):
    def test_guarantee_always_available_despite_neighbour_flood(self):
        gate = make()
        # B borrows as much as it can first.
        admitted_b = sum(d.admitted for d in fill(gate, "B", 40))
        # B: guarantee 8 + borrow while total < 32 - unused A guarantee (12)
        # => B ceiling 20 here (below its hard cap 24).
        self.assertEqual(admitted_b, 20)
        # A still gets its full guarantee immediately, no draining wait.
        kinds = [d.kind for d in fill(gate, "A", 12)]
        self.assertEqual(kinds, ["guaranteed"] * 12)
        self.assertEqual(gate.total_in_flight, 32)
        self.assertTrue(gate.invariant_holds())

    def test_borrowing_uses_slack_beyond_guarantees(self):
        gate = make()
        kinds = [d.kind for d in fill(gate, "A", 25)]
        # 12 guaranteed, then borrow while total < 32 - 8 (B unused) = 24,
        # but hard cap 20 binds first: 8 borrowed, rest shed.
        self.assertEqual(kinds.count("guaranteed"), 12)
        self.assertEqual(kinds.count("borrowed"), 8)
        self.assertEqual(kinds.count("shed"), 5)

    def test_hard_cap_sheds_even_with_free_slots(self):
        gate = make()
        fill(gate, "A", 20)
        self.assertLess(gate.total_in_flight, 32)  # slots free...
        self.assertEqual(gate.acquire("A", authenticated=True).kind, "shed")  # ...still shed

    def test_release_frees_for_borrower_and_guarantee(self):
        gate = make()
        fill(gate, "B", 20)  # B at borrowing ceiling, A guarantee untouched
        self.assertEqual(gate.acquire("B", authenticated=True).kind, "shed")
        fill(gate, "A", 12)
        gate.release("A", authenticated=True)
        # A below guarantee again: guaranteed admit, not borrowed.
        self.assertEqual(gate.acquire("A", authenticated=True).kind, "guaranteed")
        gate.release("B", authenticated=True)
        self.assertTrue(gate.acquire("B", authenticated=True).admitted)

    def test_zero_guarantee_pool_only_borrows(self):
        gate = make(pools={"A": (32, 32), "B": (0, 32)})
        # A guarantee reserves everything: B can borrow nothing while A idle.
        self.assertEqual(gate.acquire("B", authenticated=True).kind, "shed")
        fill(gate, "A", 32)
        gate.release("A", authenticated=True)
        # A now below guarantee by 1: that slot is A's, B still shed.
        self.assertEqual(gate.acquire("B", authenticated=True).kind, "shed")
        self.assertEqual(gate.acquire("A", authenticated=True).kind, "guaranteed")

    def test_invariant_under_random_ops(self):
        rng = random.Random(7)
        gate = make(pools={"A": (12, 20), "B": (8, 24), "C": (4, 10)})
        for _ in range(5000):
            pool = rng.choice("ABC")
            if rng.random() < 0.55:
                gate.acquire(pool, authenticated=True)
            elif gate.in_flight(pool) > 0:
                gate.release(pool, authenticated=True)
            self.assertTrue(gate.invariant_holds())
            self.assertLessEqual(gate.total_in_flight, 32)
            # A pool below guarantee can always admit (checked on a clone
            # would mutate; instead verify the arithmetic precondition).
            for name, (g, _h) in (("A", (12, 20)), ("B", (8, 24)), ("C", (4, 10))):
                if gate.in_flight(name) < g:
                    self.assertLess(gate.total_in_flight, 32)


class PairedModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_paired_model()

    def test_noisy_neighbour_protects_sensitive_pool(self):
        s = self.r["noisy_neighbour"]
        self.assertGreater(
            s["bulkhead"]["A"]["admit_rate"], s["legacy"]["A"]["admit_rate"] + 0.25)
        self.assertLess(
            s["bulkhead"]["B"]["admit_rate"], s["legacy"]["B"]["admit_rate"])

    def test_negative_idle_neighbour_strands_capacity(self):
        s = self.r["idle_neighbour"]
        self.assertLess(
            s["bulkhead"]["B"]["admit_rate"], s["legacy"]["B"]["admit_rate"] - 0.15)
        self.assertLess(s["bulkhead"]["utilisation"], s["legacy"]["utilisation"] - 0.2)

    def test_negative_own_burst_capped_by_hard_cap(self):
        s = self.r["own_burst_capped"]
        self.assertLess(
            s["bulkhead"]["A"]["admit_rate"], s["legacy"]["A"]["admit_rate"] - 0.15)
        self.assertLess(s["bulkhead"]["utilisation"], s["legacy"]["utilisation"])

    def test_both_quiet_is_noop(self):
        s = self.r["both_quiet"]
        for pool in ("A", "B"):
            self.assertEqual(s["legacy"][pool]["admitted"],
                             s["bulkhead"][pool]["admitted"])
        self.assertEqual(s["bulkhead"]["counters"]["shed"], 0)

    def test_deterministic_and_invariant(self):
        again = run_paired_model()
        self.assertEqual(self.r, again)
        for s in self.r.values():
            if isinstance(s, dict) and "bulkhead" in s:
                self.assertTrue(s["bulkhead"]["invariant_holds_at_end"])


if __name__ == "__main__":
    unittest.main()
