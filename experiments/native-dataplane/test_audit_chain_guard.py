import unittest
from dataclasses import replace

from audit_chain_guard import GENESIS, AuditChainGuard, paired_model

D = "a" * 64


def guard(max_entries=100):
    return AuditChainGuard(enabled=True, authenticated_control=True,
                           max_entries=max_entries)


def filled(n=5):
    g = guard()
    for i in range(n):
        assert g.append(D, "control", 100.0 + i, authenticated=True).allowed
    return g


class TestAuditChainGuard(unittest.TestCase):
    def test_off_is_exact_legacy(self):
        g = AuditChainGuard()
        self.assertTrue(g.append("junk", None, float("nan")).allowed)
        self.assertTrue(g.append(None, "", -1).allowed)
        self.assertEqual(g.entries(), ())
        self.assertIsNone(g.checkpoint(authenticated=True))

    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            AuditChainGuard(enabled=True)

    def test_unauthenticated_append_denied_fail_closed(self):
        g = guard()
        d = g.append(D, "control", 1.0)
        self.assertFalse(d.allowed)
        self.assertEqual(g.entries(), ())
        self.assertIsNone(g.checkpoint())

    def test_append_chain_and_checkpoint(self):
        g = filled(3)
        entries = g.entries()
        self.assertEqual(entries[0].prev, GENESIS)
        self.assertEqual(entries[1].prev, entries[0].entry_hash)
        seq, head = g.checkpoint(authenticated=True)
        self.assertEqual((seq, head), (2, entries[-1].entry_hash))
        self.assertTrue(AuditChainGuard.verify(entries, (seq, head)).allowed)

    def test_empty_checkpoint(self):
        self.assertEqual(guard().checkpoint(authenticated=True), (-1, GENESIS))
        self.assertTrue(AuditChainGuard.verify([], (-1, GENESIS)).allowed)

    def test_malformed_input_raises_state_untouched(self):
        g = filled(2)
        for bad in [("xyz", "c", 200.0), ("A" * 64, "c", 200.0),
                    (D, "", 200.0), (D, "a|b", 200.0), (D, "c", float("inf")),
                    (D, "c", True)]:
            with self.assertRaises(ValueError):
                g.append(*bad, authenticated=True)
        self.assertEqual(len(g.entries()), 2)

    def test_clock_regression_denied(self):
        g = filled(2)
        d = g.append(D, "control", 50.0, authenticated=True)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "clock_regression")
        self.assertEqual(len(g.entries()), 2)

    def test_capacity_fail_closed_no_rotation(self):
        g = guard(max_entries=2)
        g.append(D, "c", 1.0, authenticated=True)
        g.append(D, "c", 2.0, authenticated=True)
        d = g.append(D, "c", 3.0, authenticated=True)
        self.assertFalse(d.allowed)
        self.assertEqual(len(g.entries()), 2)  # history kept, not dropped

    def test_modify_detected_without_anchor(self):
        entries = list(filled().entries())
        entries[2] = replace(entries[2], payload_digest="f" * 64)
        self.assertFalse(AuditChainGuard.verify(entries).allowed)

    def test_delete_middle_and_reorder_detected(self):
        entries = list(filled().entries())
        self.assertFalse(AuditChainGuard.verify(entries[:2] + entries[3:]).allowed)
        swapped = entries[:2] + [entries[3], entries[2]] + entries[4:]
        self.assertFalse(AuditChainGuard.verify(swapped).allowed)

    def test_truncate_only_detected_with_anchor(self):
        g = filled()
        ckpt = g.checkpoint(authenticated=True)
        truncated = g.entries()[:3]
        self.assertTrue(AuditChainGuard.verify(truncated).allowed)  # honest limit
        self.assertFalse(AuditChainGuard.verify(truncated, ckpt).allowed)

    def test_full_rewrite_only_detected_with_anchor(self):
        # Attacker recomputes every hash: self-consistent, no MAC key.
        g2 = guard()
        for i in range(5):
            g2.append("b" * 64, "control", 100.0 + i, authenticated=True)
        ckpt = filled().checkpoint(authenticated=True)
        self.assertTrue(AuditChainGuard.verify(g2.entries()).allowed)
        self.assertFalse(AuditChainGuard.verify(g2.entries(), ckpt).allowed)

    def test_extension_after_checkpoint_ok(self):
        g = filled(3)
        ckpt = g.checkpoint(authenticated=True)
        g.append(D, "control", 200.0, authenticated=True)
        self.assertTrue(AuditChainGuard.verify(g.entries(), ckpt).allowed)

    def test_paired_model_shape_and_honest_split(self):
        r = paired_model(trials=40, n=50)
        self.assertEqual(r["benign_false_positive"], 0)
        det = r["guard_detected"]
        for s in ("modify_one", "delete_middle", "reorder_pair"):
            self.assertEqual(det[s]["no_anchor"], 40)
        for s in ("truncate_tail", "rewrite_all", "fork_suffix"):
            self.assertEqual(det[s]["no_anchor"], 0)   # no anchor, no evidence
            self.assertEqual(det[s]["anchored"], 40)   # anchor catches all
        self.assertTrue(all(v == 0 for v in r["legacy_detected"].values()))


if __name__ == "__main__":
    unittest.main()
