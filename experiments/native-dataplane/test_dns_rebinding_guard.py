import unittest

from dns_rebinding_guard import DnsRebindingGuard, paired_model

PUB = "93.184.216.34"
PUB2 = "93.184.216.35"
META = "169.254.169.254"


def guard(**kw):
    return DnsRebindingGuard(enabled=True, authenticated_control=True, **kw)


class LegacyTest(unittest.TestCase):
    def test_off_is_exact_legacy(self):
        g = DnsRebindingGuard()  # default off, garbage config ignored
        d = g.check_resolution("anything", [META, "10.0.0.1"], 0, -5)
        self.assertEqual(d.action, "legacy_allow")
        self.assertEqual(d.pinned, (META, "10.0.0.1"))
        d = g.check_connect("anything", "127.0.0.1", -9)
        self.assertEqual(d.action, "legacy_allow")

    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            DnsRebindingGuard(enabled=True)
        with self.assertRaises(ValueError):
            DnsRebindingGuard(enabled=True, authenticated_control=1)


class ResolutionTest(unittest.TestCase):
    def test_public_answer_pinned_and_connectable(self):
        g = guard()
        d = g.check_resolution("Replica.Example.", [PUB], 60, 0)
        self.assertEqual(d.action, "allow")
        self.assertEqual(d.expires_at_ms, 60_000)
        self.assertEqual(
            g.check_connect("replica.example", PUB, 1_000).action, "allow")

    def test_rebind_inside_pin_denied_old_pin_stands(self):
        g = guard()
        g.check_resolution("replica.example", [PUB], 60, 0)
        d = g.check_resolution("replica.example", [META], 60, 1_000)
        self.assertEqual(d.action, "deny")
        self.assertEqual(d.pinned, (PUB,))
        self.assertEqual(
            g.check_connect("replica.example", META, 2_000).action, "deny")
        self.assertEqual(
            g.check_connect("replica.example", PUB, 2_000).action, "allow")

    def test_public_to_public_change_inside_pin_also_denied(self):
        g = guard()
        g.check_resolution("replica.example", [PUB], 60, 0)
        d = g.check_resolution("replica.example", [PUB2], 60, 1_000)
        self.assertEqual(d.action, "deny")
        self.assertEqual(g.counters["rebind_denied"], 1)

    def test_mixed_answer_rejected_whole(self):
        g = guard()
        d = g.check_resolution("replica.example", [PUB, "10.0.0.5"], 60, 0)
        self.assertEqual(d.action, "deny")
        self.assertEqual(g.counters["mixed_denied"], 1)
        # No partial pin was stored.
        self.assertEqual(
            g.check_connect("replica.example", PUB, 1).action, "deny")

    def test_private_variants_denied(self):
        for addr in ("127.0.0.1", "10.0.0.5", "192.168.1.1",
                     "100.64.0.1", META, "::1", "fe80::1", "fd00::1",
                     "::ffff:127.0.0.1", "2002:7f00:1::1"):
            g = guard()
            d = g.check_resolution("replica.example", [addr], 60, 0)
            self.assertEqual(d.action, "deny", addr)

    def test_never_dialable_even_allowlisted(self):
        g = guard(allow_private_hosts=["lan.example"])
        for addr in ("224.0.0.1", "0.0.0.0", "240.0.0.1"):
            d = g.check_resolution("lan.example", [addr], 60, 0)
            self.assertEqual(d.action, "deny", addr)

    def test_allowlisted_private_host(self):
        g = guard(allow_private_hosts=["lan.example"])
        d = g.check_resolution("lan.example", ["10.0.0.5"], 60, 0)
        self.assertEqual(d.action, "allow")
        # Allowlist is per exact host, not a blanket private pass.
        d = g.check_resolution("other.example", ["10.0.0.5"], 60, 1)
        self.assertEqual(d.action, "deny")

    def test_ttl_capped_and_pin_expiry_allows_rotation(self):
        g = guard(ttl_cap_s=300)
        d = g.check_resolution("replica.example", [PUB], 86_400, 0)
        self.assertEqual(d.expires_at_ms, 300_000)
        d = g.check_resolution("replica.example", [PUB2], 60, 300_000)
        self.assertEqual(d.action, "allow")
        self.assertEqual(d.pinned, (PUB2,))

    def test_ttl_floor_pin_not_shrunk_by_ttl_zero_style_answer(self):
        g = guard()
        d = g.check_resolution("replica.example", [PUB], 1, 0)
        self.assertEqual(d.expires_at_ms, 60_000)
        self.assertEqual(
            g.check_connect("replica.example", PUB, 30_000).action, "allow")

    def test_same_set_refresh_capped_by_max_pin(self):
        g = guard(ttl_cap_s=300, max_pin_s=600)
        g.check_resolution("replica.example", [PUB], 300, 0)
        d = g.check_resolution("replica.example", [PUB], 300, 250_000)
        self.assertEqual(d.expires_at_ms, 550_000)
        d = g.check_resolution("replica.example", [PUB], 300, 500_000)
        self.assertEqual(d.expires_at_ms, 600_000)  # not 800_000

    def test_literal_host_cannot_wander(self):
        g = guard()
        d = g.check_resolution(PUB, [PUB2], 60, 0)
        self.assertEqual(d.action, "deny")
        d = g.check_resolution(PUB, [PUB], 60, 1)
        self.assertEqual(d.action, "allow")
        d = g.check_resolution("127.0.0.1", ["127.0.0.1"], 60, 2)
        self.assertEqual(d.action, "deny")

    def test_pin_table_cap_fail_closed_no_eviction(self):
        g = guard(max_hosts=1)
        g.check_resolution("a.example", [PUB], 60, 0)
        d = g.check_resolution("b.example", [PUB2], 60, 1)
        self.assertEqual(d.action, "deny")
        self.assertEqual(g.check_connect("a.example", PUB, 2).action,
                         "allow")

    def test_connect_without_pin_or_after_expiry_denied(self):
        g = guard()
        self.assertEqual(
            g.check_connect("replica.example", PUB, 0).action, "deny")
        g.check_resolution("replica.example", [PUB], 60, 0)
        self.assertEqual(
            g.check_connect("replica.example", PUB, 60_000).action, "deny")


class MalformedTest(unittest.TestCase):
    def test_malformed_raises_state_untouched(self):
        g = guard()
        g.check_resolution("replica.example", [PUB], 60, 0)
        for call in (
                lambda: g.check_resolution("bad host!", [PUB], 60, 1),
                lambda: g.check_resolution("replica.example", [], 60, 1),
                lambda: g.check_resolution("replica.example",
                                           ["not-an-ip"], 60, 1),
                lambda: g.check_resolution("replica.example", [PUB], 0, 1),
                lambda: g.check_resolution("replica.example", [PUB] * 9,
                                           60, 1),
                lambda: g.check_resolution(
                    "replica.example", [PUB], 60, 1,
                    cname_chain=["a.example"] * 5),
                lambda: g.check_connect("replica.example", "junk", 1),
                lambda: g.check_connect("replica.example", PUB, -1)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(
            g.check_connect("replica.example", PUB, 2).action, "allow")

    def test_clock_regression_raises(self):
        g = guard()
        g.check_resolution("replica.example", [PUB], 60, 1_000)
        with self.assertRaises(ValueError):
            g.check_connect("replica.example", PUB, 999)

    def test_bad_config_raises(self):
        with self.assertRaises(ValueError):
            guard(ttl_cap_s=0)
        with self.assertRaises(ValueError):
            guard(ttl_cap_s=600, max_pin_s=300)


class PairedModelTest(unittest.TestCase):
    def test_model_shape_and_direction(self):
        r = paired_model(trials=200)
        self.assertGreater(r["legacy_rebind"]["inward_dial"], 0.5)
        self.assertEqual(r["guard_rebind"]["inward_dial"], 0.0)
        self.assertEqual(r["guard_rebind"]["connect_ok"], 1.0)
        # Honest negatives are present, not hidden.
        self.assertEqual(r["legit_rotation"]["connect_ok"], 0.0)
        self.assertGreater(r["legit_rotation"]["extra_wait_s"], 0)
        self.assertLess(r["legit_cdn"]["connect_ok"], 1.0)
        self.assertEqual(r["legit_private"]["connect_ok"], 0.0)


if __name__ == "__main__":
    unittest.main()
