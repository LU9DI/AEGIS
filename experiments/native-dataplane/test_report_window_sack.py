import struct, unittest
import report_window_sack as r
from range_sack import RangeTracker


def tracker_with_holes(holes, n=8192):
    tr = RangeTracker()
    for s in range(n):
        if s not in holes:
            tr.observe(s)
    return tr


class TestReportWindowSack(unittest.TestCase):
    def test_pages_partition_and_exact_holes(self):
        holes = set(range(3, 8192, 97))  # 85 holes -> many intervals
        tr = tracker_with_holes(holes)
        pg = r.pages(tr)
        self.assertGreater(len(pg), 1)
        self.assertEqual(pg[0][0], tr.base)
        for a, b in zip(pg, pg[1:]):
            self.assertEqual(a[1], b[0])  # no gap, no overlap
        union = set()
        for ws, we, blocks in pg:
            self.assertLessEqual(len(blocks), 32)
            union |= r.decode_payload(
                r.encode_payload(tr.base, ws, we, blocks))["holes"]
        self.assertEqual(union, {s for s in holes if s >= tr.base})

    def test_unknown_region_never_hole_or_acked(self):
        rep = r.decode_payload(r.encode_payload(10, 4010, 4020,
                                                [(1, 9)]))
        self.assertEqual(rep["holes"], {4010})
        self.assertNotIn(2000, rep["acked"])   # before window: unknown
        self.assertNotIn(2000, rep["holes"])
        self.assertNotIn(5000, rep["holes"])   # after window: unknown
        self.assertIn(9, rep["acked"])         # cumulative below base

    def test_rotation_cycles_all_pages(self):
        tr = tracker_with_holes(set(range(3, 8192, 97)))
        rep = r.RotatingReporter(tr)
        starts = [rep.next_report()["win_start"]
                  for _ in range(len(r.pages(tr)))]
        self.assertEqual(starts, sorted(starts))
        self.assertEqual(len(set(starts)), len(starts))

    def test_forged_windows_rejected(self):
        adv = r.adversarial()
        self.assertEqual(adv["forged_rejected"], adv["forged_total"])
        self.assertLessEqual(adv["forged_first"], adv["cap"])
        self.assertEqual(adv["cooldown_repeat"], 0)
        self.assertEqual(adv["unknown_region_rtx"], [])

    def test_wire_delta_is_4_bytes(self):
        from range_sack import sack_wire as wire2
        for n in (0, 1, 32):
            self.assertEqual(r.sack_wire(n) - wire2(n), 4)

    def test_gate_cells(self):
        out = r.run()
        self.assertEqual(out["gate"], "PASS", out)
        c1 = out["cells"]["0.01"]
        self.assertLess(c1["rotate"]["completion_ms"],
                        c1["first32"]["completion_ms"])
        self.assertLess(c1["rotate"]["all_holes_known_ms"],
                        c1["first32"]["all_holes_known_ms"])


if __name__ == "__main__":
    unittest.main()
