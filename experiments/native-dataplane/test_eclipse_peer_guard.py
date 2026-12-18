import unittest

from eclipse_peer_guard import EclipsePeerGuard


def guard(capacity=8, cap=2):
    return EclipsePeerGuard(
        enabled=True, authenticated_control=True,
        capacity=capacity, max_per_netgroup=cap,
    )


class TestLegacy(unittest.TestCase):
    def test_off_admits_everything_no_state(self):
        g = EclipsePeerGuard()
        self.assertTrue(g.admit("a", "g1"))
        self.assertTrue(g.admit(None, None))  # malformed: legacy exact
        self.assertTrue(g.admit("a", "other-group"))
        self.assertTrue(g.pin_anchor(None, None))
        self.assertTrue(g.remove(None))
        self.assertEqual(g.peers(), ())
        self.assertEqual(g.snapshot(), {})


class TestConstruction(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            EclipsePeerGuard(enabled=True)
        with self.assertRaises(ValueError):
            EclipsePeerGuard(enabled=True, authenticated_control="yes")

    def test_invalid_config(self):
        for kw in ({"capacity": 1}, {"capacity": True},
                   {"capacity": 8, "max_per_netgroup": 0},
                   {"capacity": 8, "max_per_netgroup": 8},
                   {"capacity": 8, "max_per_netgroup": 2.5}):
            with self.assertRaises(ValueError):
                EclipsePeerGuard(enabled=True, authenticated_control=True, **kw)


class TestAdmission(unittest.TestCase):
    def test_group_cap_even_with_free_slots(self):
        g = guard()
        self.assertTrue(g.admit("a1", "ga"))
        self.assertTrue(g.admit("a2", "ga"))
        self.assertFalse(g.admit("a3", "ga"))  # cap 2, table mostly empty
        self.assertEqual(g.stats()["refused_group_cap"], 1)
        self.assertTrue(g.admit("b1", "gb"))

    def test_malformed_raises_state_intact(self):
        g = guard()
        g.admit("a1", "ga")
        for bad in (("", "ga"), ("x", ""), (None, "ga"), (" x", "ga"),
                    ("x" * 129, "ga")):
            with self.assertRaises(ValueError):
                g.admit(*bad)
        self.assertEqual(g.peers(), ("a1",))

    def test_duplicate_idempotent_rebind_refused(self):
        g = guard()
        self.assertTrue(g.admit("a1", "ga"))
        self.assertTrue(g.admit("a1", "ga"))
        self.assertFalse(g.admit("a1", "gb"))  # identity rebind attempt
        self.assertEqual(g.snapshot()["a1"], ("ga", False))
        self.assertEqual(g.stats()["refused_rebind"], 1)

    def test_full_table_evicts_only_overrepresented(self):
        g = guard(capacity=4, cap=3)
        for pid, grp in (("a1", "ga"), ("a2", "ga"), ("a3", "ga"),
                         ("b1", "gb")):
            self.assertTrue(g.admit(pid, grp))
        # Candidate from new group (count 0) displaces oldest of ga (3).
        self.assertTrue(g.admit("c1", "gc"))
        self.assertNotIn("a1", g.peers())
        self.assertIn("b1", g.peers())
        self.assertEqual(g.stats()["evicted"], 1)

    def test_no_eviction_when_no_group_larger(self):
        g = guard(capacity=4, cap=2)
        for pid, grp in (("a1", "ga"), ("a2", "ga"), ("b1", "gb"),
                         ("b2", "gb")):
            self.assertTrue(g.admit(pid, grp))
        # New group count 0 < 2, so eviction IS allowed here...
        self.assertTrue(g.admit("c1", "gc"))
        # Now counts ga=1, gb=2, gc=1; candidate from ga (own=1) may
        # displace gb (2 > 1) but never ga/gc peers.
        self.assertTrue(g.admit("a3", "ga"))
        self.assertNotIn("b1", g.peers())
        self.assertIn("c1", g.peers())

    def test_flood_displaces_itself_not_honest(self):
        g = guard(capacity=8, cap=2)
        for i in range(4):
            self.assertTrue(g.admit(f"h{i}", f"gh{i}"))
        admitted = sum(g.admit(f"s{i}", "attacker") for i in range(50))
        self.assertEqual(admitted, 2)  # hard cap, flood or not
        for i in range(4):
            self.assertIn(f"h{i}", g.peers())


class TestAnchorsAndControl(unittest.TestCase):
    def test_anchor_never_evicted(self):
        g = guard(capacity=4, cap=3)
        self.assertTrue(g.pin_anchor("anchor", "ga", authenticated=True))
        for pid in ("a1", "a2", "a3"):
            g.admit(pid, "ga") if pid != "a3" else None
        g.admit("b1", "gb")
        self.assertEqual(len(g.peers()), 4)
        self.assertTrue(g.admit("c1", "gc"))  # evicts oldest non-anchor
        self.assertIn("anchor", g.peers())
        self.assertNotIn("a1", g.peers())

    def test_unauthenticated_control_ignored_counted(self):
        g = guard()
        g.admit("h1", "gh")
        self.assertFalse(g.pin_anchor("evil", "ge"))
        self.assertFalse(g.remove("h1"))
        self.assertIn("h1", g.peers())
        self.assertNotIn("evil", g.peers())
        self.assertEqual(g.stats()["unauthenticated_control"], 2)

    def test_anchor_counts_toward_group_occupancy(self):
        g = guard(capacity=8, cap=2)
        g.pin_anchor("anchor", "ga", authenticated=True)
        self.assertTrue(g.admit("a1", "ga"))
        self.assertFalse(g.admit("a2", "ga"))  # anchor + a1 = cap

    def test_anchor_over_cap_is_operator_override_counted(self):
        g = guard(capacity=8, cap=1)
        g.pin_anchor("a1", "ga", authenticated=True)
        self.assertTrue(g.pin_anchor("a2", "ga", authenticated=True))
        self.assertEqual(g.stats()["anchors_over_cap"], 1)
        self.assertFalse(g.admit("a3", "ga"))

    def test_pin_full_table_refused_no_silent_eviction(self):
        g = guard(capacity=2, cap=1)
        g.admit("a1", "ga"); g.admit("b1", "gb")
        self.assertFalse(g.pin_anchor("anchor", "gc", authenticated=True))
        self.assertEqual(set(g.peers()), {"a1", "b1"})

    def test_authenticated_remove_frees_slot(self):
        g = guard(capacity=2, cap=1)
        g.admit("a1", "ga"); g.admit("b1", "gb")
        self.assertTrue(g.remove("a1", authenticated=True))
        self.assertFalse(g.remove("a1", authenticated=True))
        self.assertTrue(g.admit("c1", "gc"))


if __name__ == "__main__":
    unittest.main()
