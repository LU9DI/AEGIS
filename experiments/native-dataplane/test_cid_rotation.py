import unittest

from cid_rotation import CidRotationConfig, CidRotator, paired_model

ID0 = b"\x00" * 8
IDS = [bytes([i]) * 8 for i in range(1, 40)]


def enabled(**kw):
    kw.setdefault("authenticated_control", True)
    return CidRotationConfig(enabled=True, **kw)


class TestCidRotation(unittest.TestCase):
    def test_default_off_is_legacy_static(self):
        r = CidRotator(ID0)
        self.assertEqual(r.add_issued_ids(IDS[:5]), 0)
        self.assertEqual(r.on_migration(10_000).action, "keep")
        self.assertEqual(r.on_bytes_sent(10**9, 10**7).action, "keep")
        self.assertEqual(r.active_id, ID0)
        self.assertEqual(r.rotations, 0)

    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            CidRotator(ID0, CidRotationConfig(enabled=True))

    def test_invalid_config_and_ids(self):
        with self.assertRaises(ValueError):
            CidRotator(b"short", enabled())
        with self.assertRaises(ValueError):
            CidRotator(ID0, enabled(grace_ms=-1))
        with self.assertRaises(ValueError):
            CidRotator(ID0, enabled(low_watermark=99, max_pool=4))
        r = CidRotator(ID0, enabled())
        with self.assertRaises(ValueError):
            r.add_issued_ids([b"x" * 21])

    def test_migration_rotates_and_grace_window(self):
        r = CidRotator(ID0, enabled(grace_ms=3000))
        r.add_issued_ids(IDS[:3])
        d = r.on_migration(10_000)
        self.assertEqual(d.action, "rotate")
        self.assertEqual(d.retired_id, ID0)
        self.assertNotEqual(d.active_id, ID0)
        self.assertTrue(r.is_acceptable(ID0, 12_999))   # in grace
        self.assertFalse(r.is_acceptable(ID0, 13_001))  # grace expired
        self.assertTrue(r.is_acceptable(d.active_id, 13_001))

    def test_never_reuse_and_duplicate_rejected(self):
        r = CidRotator(ID0, enabled())
        r.add_issued_ids(IDS[:2])
        r.on_migration(1000)
        with self.assertRaises(ValueError):
            r.add_issued_ids([ID0])          # retired id re-issued
        with self.assertRaises(ValueError):
            r.add_issued_ids([IDS[1]])       # already in pool

    def test_pool_exhaustion_fails_closed(self):
        r = CidRotator(ID0, enabled())
        d = r.on_migration(1000)             # empty pool, policy requires
        self.assertEqual(d.action, "do_not_migrate")
        self.assertEqual(r.active_id, ID0)   # no silent reuse/keep-migrating
        r2 = CidRotator(ID0, enabled(require_rotation_on_migration=False))
        d2 = r2.on_migration(1000)
        self.assertEqual(d2.action, "pool_exhausted")
        self.assertTrue(d2.refill_needed)

    def test_periodic_and_byte_budget_rotation(self):
        r = CidRotator(ID0, enabled(rotate_interval_ms=60_000,
                                    rotate_after_bytes=1000))
        r.add_issued_ids(IDS[:4])
        self.assertEqual(r.on_bytes_sent(500, 1000).action, "keep")
        d = r.on_bytes_sent(600, 2000)
        self.assertEqual((d.action, d.reason), ("rotate", "byte_budget"))
        d = r.on_bytes_sent(1, 2000 + 60_000)
        self.assertEqual((d.action, d.reason), ("rotate", "periodic"))

    def test_low_watermark_refill_signal(self):
        r = CidRotator(ID0, enabled(low_watermark=2))
        r.add_issued_ids(IDS[:3])
        d = r.on_migration(1000)
        self.assertEqual(d.pool_size, 2)
        self.assertTrue(d.refill_needed)

    def test_clock_regression_and_bad_args(self):
        r = CidRotator(ID0, enabled(), now_ms=5000)
        r.add_issued_ids(IDS[:2])
        r.on_migration(6000)
        with self.assertRaises(ValueError):
            r.on_migration(5999)
        with self.assertRaises(ValueError):
            r.on_bytes_sent(-1, 7000)
        with self.assertRaises(ValueError):
            r.on_bytes_sent(1.5, 7000)

    def test_paired_model_negatives_and_determinism(self):
        m1, m2 = paired_model(), paired_model()
        self.assertEqual(m1, m2)
        reg = m1["regimes"]
        for r in reg.values():
            self.assertEqual(r["link_prob_static_id"], 1.0)
        # crowded+identical: rotation ~ pure guessing
        self.assertLess(reg["crowded_identical"]["link_prob_rotating_id"], 0.05)
        # honest negatives: distinctive/sparse/alone still linkable
        self.assertGreater(reg["sparse_distinctive"]["link_prob_rotating_id"], 0.5)
        self.assertEqual(reg["alone"]["link_prob_rotating_id"], 1.0)
        self.assertEqual(m1["grace_loss"]["grace=0.0xRTT"], 1.0)
        self.assertEqual(m1["grace_loss"]["grace=2.0xRTT"], 0.0)


if __name__ == "__main__":
    unittest.main()
