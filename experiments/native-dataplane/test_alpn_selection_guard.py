import unittest

from alpn_selection_guard import AlpnSelectionGuard

OFFERED = ["aegis/2", "aegis/1"]
PREF = ("aegis/2", "aegis/1")


def on(**kw):
    kw.setdefault("authenticated_control", True)
    kw.setdefault("allowed", PREF)
    kw.setdefault("server_preference", PREF)
    return AlpnSelectionGuard(mode="on", **kw)


class LegacyOff(unittest.TestCase):
    def test_off_accepts_everything_unvalidated(self):
        g = AlpnSelectionGuard()  # default off
        for offered, selected in [(OFFERED, None), ([], "http/1.1"),
                                  ("garbage", 42), (None, None)]:
            d = g.decide(offered, selected)
            self.assertTrue(d.accepted)
            self.assertEqual(d.reason, "legacy_off")
        self.assertEqual(g.counts(), {})

    def test_bad_mode_rejected(self):
        with self.assertRaises(ValueError):
            AlpnSelectionGuard(mode="audit")


class FailClosedEnable(unittest.TestCase):
    def test_on_requires_authenticated_control(self):
        with self.assertRaises(PermissionError):
            AlpnSelectionGuard(mode="on")
        with self.assertRaises(PermissionError):
            AlpnSelectionGuard(mode="on", authenticated_control="yes")

    def test_bad_policy_rejected(self):
        with self.assertRaises(ValueError):
            on(allowed=())
        with self.assertRaises(ValueError):
            on(server_preference=("aegis/9",))  # not subset of allowed
        with self.assertRaises(ValueError):
            on(allowed=("aegis/2", "aegis/2"))


class Decisions(unittest.TestCase):
    def test_happy_path_strongest_mutual(self):
        d = on().decide(OFFERED, "aegis/2", authenticated_transcript=True)
        self.assertTrue(d.accepted)

    def test_stripped_alpn_refused_when_required(self):
        d = on().decide(OFFERED, None, authenticated_transcript=True)
        self.assertEqual((d.accepted, d.reason), (False, "missing_alpn"))

    def test_missing_alpn_fallback_only_when_not_required(self):
        d = on(required=False).decide(OFFERED, None, authenticated_transcript=True)
        self.assertEqual((d.accepted, d.reason), (True, "fallback_no_alpn"))

    def test_cross_protocol_not_offered_refused(self):
        d = on().decide(OFFERED, "http/1.1", authenticated_transcript=True)
        self.assertEqual((d.accepted, d.reason), (False, "not_offered"))

    def test_offered_but_not_allowed_refused(self):
        d = on().decide(["aegis/2", "exp/9"], "exp/9", authenticated_transcript=True)
        self.assertEqual(d.reason, "not_allowed")

    def test_preference_downgrade_refused_strict(self):
        d = on().decide(OFFERED, "aegis/1", authenticated_transcript=True)
        self.assertEqual((d.accepted, d.reason), (False, "preference_downgrade"))

    def test_weaker_mutual_accepted_when_not_strict(self):
        d = on(strict_preference=False).decide(
            OFFERED, "aegis/1", authenticated_transcript=True)
        self.assertTrue(d.accepted)

    def test_weaker_only_offer_accepted_strict(self):
        # No stronger mutual exists, so the weaker one IS the expectation.
        d = on().decide(["aegis/1"], "aegis/1", authenticated_transcript=True)
        self.assertTrue(d.accepted)

    def test_unauthenticated_transcript_refused(self):
        g = on()
        self.assertEqual(g.decide(OFFERED, "aegis/2").reason,
                         "unauthenticated_selection")
        self.assertEqual(
            g.decide(OFFERED, "aegis/2", authenticated_transcript=1).reason,
            "unauthenticated_selection")

    def test_case_sensitive_no_normalisation(self):
        d = on().decide(OFFERED, "AEGIS/2", authenticated_transcript=True)
        self.assertEqual(d.reason, "not_offered")

    def test_no_allowlist_any_offered_ok(self):
        g = AlpnSelectionGuard(mode="on", authenticated_control=True)
        self.assertTrue(g.decide(["x/1"], "x/1", authenticated_transcript=True).accepted)


class Malformed(unittest.TestCase):
    def test_malformed_raises_counts_intact(self):
        g = on()
        g.decide(OFFERED, "aegis/2", authenticated_transcript=True)
        before = g.counts()
        for offered, selected in [
            (["aegis/2", "aegis/2"], "aegis/2"),      # duplicate offer
            (["aegis /2"], "aegis /2"),               # space
            ([""], ""),                               # empty token
            (["é/1"], "é/1"),                         # non-ASCII
            (["a" * 256], "a" * 256),                 # too long
            ("aegis/2", "aegis/2"),                   # offered not a list
            (OFFERED, 7),                             # selected not str/None
            (["p%d" % i for i in range(17)], "p0"),   # over max_offered
        ]:
            with self.assertRaises(ValueError):
                g.decide(offered, selected, authenticated_transcript=True)
        self.assertEqual(g.counts(), before)

    def test_counts_accounting(self):
        g = on()
        g.decide(OFFERED, "aegis/2", authenticated_transcript=True)
        g.decide(OFFERED, None, authenticated_transcript=True)
        g.decide(OFFERED, None, authenticated_transcript=True)
        self.assertEqual(g.counts(), {"accepted": 1, "missing_alpn": 2})


if __name__ == "__main__":
    unittest.main()
