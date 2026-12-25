import sys, unittest
from dataclasses import replace
sys.path.insert(0, "src")
from anonlab.architecture_profiles import PROFILES, get_profile, validate_profile

class TestProfiles(unittest.TestCase):
    def test_three_explicit(self):
        self.assertEqual(set(PROFILES), {"rapido", "blindado", "streaming"})
    def test_targets(self):
        self.assertEqual(get_profile("blindado").cover_bandwidth_ratio, (2.0, 2.5))
        self.assertEqual(get_profile("streaming").cover_bandwidth_ratio, (1.10, 1.20))
        self.assertEqual(get_profile("streaming").added_latency_s, (2.0, 3.0))
        self.assertIn("Tor", get_profile("rapido").goal)
    def test_sacrifices_declared(self):
        for p in PROFILES.values():
            self.assertTrue(p.sacrifices); validate_profile(p)
    def test_trilemma_rejected(self):
        bad = replace(get_profile("rapido"), sacrifices=())
        with self.assertRaises(ValueError): validate_profile(bad)
        bad2 = replace(get_profile("blindado"), cover_bandwidth_ratio=(1.0, 1.1),
                       added_latency_s=(0.0, 0.1))
        with self.assertRaises(ValueError): validate_profile(bad2)
    def test_directory_policy(self):
        for p in PROFILES.values():
            self.assertIn("snapshot assinado local", p.directory)
    def test_unknown(self):
        with self.assertRaises(ValueError): get_profile("impossivel")
if __name__ == "__main__":
    unittest.main()
