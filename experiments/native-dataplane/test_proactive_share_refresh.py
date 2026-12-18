"""Tests for proactive_share_refresh (standalone unittest)."""

import random
import unittest

from proactive_share_refresh import (
    Decision,
    ProactiveShareRefresh,
    Share,
    _lagrange_at,
    generate_contributions,
    paired_model,
    reconstruct,
    split_secret,
)

SECRET = b"epoch-key-material-32-bytes!!!!!"[:32]
XS = [1, 2, 3, 4, 5]
K = 3


def fresh_shares(seed=7):
    return split_secret(SECRET, XS, K, random.Random(seed))


def gate():
    return ProactiveShareRefresh(enabled=True, authenticated_control=True)


class SplitReconstructTest(unittest.TestCase):
    def test_any_k_reconstruct(self):
        shares = fresh_shares()
        self.assertEqual(reconstruct(shares[:K], K), SECRET)
        self.assertEqual(reconstruct(shares[2:], K), SECRET)
        self.assertEqual(reconstruct(shares, K), SECRET)

    def test_mixed_epoch_reconstruct_refused(self):
        shares = fresh_shares()
        mixed = shares[:2] + [Share(3, 1, shares[2].value)]
        with self.assertRaises(ValueError):
            reconstruct(mixed, K)

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):  # x=0 is the secret
            split_secret(SECRET, [0, 2, 3], K, random.Random(1))
        with self.assertRaises(ValueError):  # duplicate x
            split_secret(SECRET, [1, 1, 3], K, random.Random(1))
        with self.assertRaises(ValueError):  # k > n
            split_secret(SECRET, XS, 6, random.Random(1))
        with self.assertRaises(ValueError):  # k < 2
            split_secret(SECRET, XS, 1, random.Random(1))
        with self.assertRaises(ValueError):  # empty secret
            split_secret(b"", XS, K, random.Random(1))


class LegacyTest(unittest.TestCase):
    def test_off_is_exact_legacy(self):
        shares = fresh_shares()
        result = ProactiveShareRefresh().refresh(shares, None, K)
        self.assertEqual(result.decision, Decision.LEGACY_UNCHANGED)
        self.assertEqual(result.shares, tuple(shares))
        self.assertEqual(result.epoch, 0)

    def test_off_ignores_contributions(self):
        shares = fresh_shares()
        junk = {1: {1: b"x"}}
        result = ProactiveShareRefresh().refresh(shares, junk, K)
        self.assertEqual(result.shares, tuple(shares))

    def test_off_still_validates_shares(self):
        shares = fresh_shares()
        bad = shares[:2] + [Share(1, 0, shares[2].value)]
        with self.assertRaises(ValueError):
            ProactiveShareRefresh().refresh(bad, None, K)


class RefreshTest(unittest.TestCase):
    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            ProactiveShareRefresh(enabled=True)

    def test_refresh_preserves_secret_changes_shares(self):
        shares = fresh_shares()
        contrib = generate_contributions(
            XS, K, len(SECRET), random.Random(11))
        result = gate().refresh(shares, contrib, K)
        self.assertEqual(result.decision, Decision.REFRESHED)
        self.assertEqual(result.epoch, 1)
        for old, new in zip(shares, result.shares):
            self.assertNotEqual(old.value, new.value)
        self.assertEqual(reconstruct(list(result.shares[:K]), K), SECRET)
        self.assertEqual(reconstruct(list(result.shares[2:]), K), SECRET)

    def test_mixed_epoch_shares_reconstruct_garbage(self):
        # Raw interpolation (epoch check bypassed) of 2 new + 1 old
        # share must not yield the secret: epochs are different
        # polynomials. This is the mobile-adversary defence.
        shares = fresh_shares()
        contrib = generate_contributions(
            XS, K, len(SECRET), random.Random(11))
        new = gate().refresh(shares, contrib, K).shares
        mixed = [(new[0].x, new[0].value), (new[1].x, new[1].value),
                 (shares[2].x, shares[2].value)]
        self.assertNotEqual(_lagrange_at(mixed, 0), SECRET)

    def test_two_epochs_in_a_row(self):
        shares = fresh_shares()
        g = gate()
        r1 = g.refresh(shares, generate_contributions(
            XS, K, len(SECRET), random.Random(11)), K)
        r2 = g.refresh(list(r1.shares), generate_contributions(
            XS, K, len(SECRET), random.Random(12)), K)
        self.assertEqual(r2.epoch, 2)
        self.assertEqual(reconstruct(list(r2.shares[:K]), K), SECRET)
        self.assertEqual(g.stats()["refreshed"], 2)

    def test_missing_contributor_rejected_no_partial(self):
        shares = fresh_shares()
        contrib = generate_contributions(
            XS, K, len(SECRET), random.Random(11))
        del contrib[5]
        result = gate().refresh(shares, contrib, K)
        self.assertEqual(result.decision, Decision.REJECTED_INCOMPLETE)
        self.assertEqual(result.shares, ())

    def test_missing_recipient_rejected(self):
        shares = fresh_shares()
        contrib = generate_contributions(
            XS, K, len(SECRET), random.Random(11))
        del contrib[1][5]
        result = gate().refresh(shares, contrib, K)
        self.assertEqual(result.decision, Decision.REJECTED_INCOMPLETE)

    def test_none_contributions_rejected_when_enabled(self):
        result = gate().refresh(fresh_shares(), None, K)
        self.assertEqual(result.decision, Decision.REJECTED_INCOMPLETE)

    def test_nonzero_constant_contribution_rejected(self):
        # A contributor trying to change the secret: its row is a
        # valid degree k-1 polynomial but with constant term != 0.
        shares = fresh_shares()
        contrib = generate_contributions(
            XS, K, len(SECRET), random.Random(11))
        evil = split_secret(b"\x01" * len(SECRET), XS, K,
                            random.Random(13))
        contrib[1] = {s.x: s.value for s in evil}
        result = gate().refresh(shares, contrib, K)
        self.assertEqual(
            result.decision, Decision.REJECTED_BAD_CONTRIBUTION)

    def test_high_degree_contribution_rejected(self):
        # Row on a degree-4 polynomial with zero constant: passes the
        # constant check on some subsets, must fail degree check.
        shares = fresh_shares()
        contrib = generate_contributions(
            XS, K, len(SECRET), random.Random(11))
        rng = random.Random(17)
        row = {x: bytearray(len(SECRET)) for x in XS}
        from proactive_share_refresh import _eval_poly
        for t in range(len(SECRET)):
            coeffs = [0] + [rng.randrange(256) for _ in range(4)]
            for x in XS:
                row[x][t] = _eval_poly(coeffs, x)
        contrib[2] = {x: bytes(v) for x, v in row.items()}
        result = gate().refresh(shares, contrib, K)
        self.assertEqual(
            result.decision, Decision.REJECTED_BAD_CONTRIBUTION)

    def test_wrong_length_contribution_rejected(self):
        shares = fresh_shares()
        contrib = generate_contributions(
            XS, K, len(SECRET), random.Random(11))
        contrib[3][3] = b"short"
        result = gate().refresh(shares, contrib, K)
        self.assertEqual(
            result.decision, Decision.REJECTED_BAD_CONTRIBUTION)

    def test_all_zero_contributions_rejected_as_noop(self):
        shares = fresh_shares()
        zero = {c: {x: bytes(len(SECRET)) for x in XS} for c in XS}
        result = gate().refresh(shares, zero, K)
        self.assertEqual(result.decision, Decision.REJECTED_NOOP)
        self.assertEqual(result.zero_contributors, len(XS))

    def test_one_zero_contributor_counted_not_fatal(self):
        shares = fresh_shares()
        contrib = generate_contributions(
            XS, K, len(SECRET), random.Random(11))
        contrib[4] = {x: bytes(len(SECRET)) for x in XS}
        result = gate().refresh(shares, contrib, K)
        self.assertEqual(result.decision, Decision.REFRESHED)
        self.assertEqual(result.zero_contributors, 1)
        self.assertEqual(
            reconstruct(list(result.shares[:K]), K), SECRET)

    def test_mixed_epoch_input_rejected(self):
        shares = fresh_shares()
        shares[0] = Share(shares[0].x, 9, shares[0].value)
        contrib = generate_contributions(
            XS, K, len(SECRET), random.Random(11))
        result = gate().refresh(shares, contrib, K)
        self.assertEqual(result.decision, Decision.REJECTED_MIXED_EPOCH)
        self.assertEqual(result.shares, ())

    def test_length_mismatch_shares_raise(self):
        shares = fresh_shares()
        shares[0] = Share(1, 0, b"tiny")
        with self.assertRaises(ValueError):
            gate().refresh(shares, None, K)


class PairedModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = paired_model()

    def test_refresh_beats_legacy_by_large_margin(self):
        m = self.model
        self.assertGreater(m["legacy_breach_rate"], 0.4)
        self.assertLess(m["refresh_breach_rate"], 0.05)
        self.assertLess(m["refresh_breach_rate"],
                        m["legacy_breach_rate"] / 10)

    def test_no_deletion_equals_legacy_exactly(self):
        m = self.model
        self.assertEqual(m["no_deletion_breach_rate"],
                         m["legacy_breach_rate"])

    def test_liveness_failure_erodes_but_does_not_erase(self):
        m = self.model
        self.assertGreater(m["refresh_failure_rate_per_epoch"], 0.05)
        self.assertGreaterEqual(m["refresh_liveness_breach_rate"],
                                m["refresh_breach_rate"])
        self.assertLess(m["refresh_liveness_breach_rate"],
                        m["legacy_breach_rate"])

    def test_fast_adversary_defeats_refresh(self):
        m = self.model
        self.assertGreater(m["refresh_fast_breach_rate"], 0.9)
        self.assertGreaterEqual(m["legacy_fast_breach_rate"],
                                m["refresh_fast_breach_rate"])

    def test_global_event_floors_both_arms(self):
        m = self.model
        self.assertGreater(m["refresh_global_breach_rate"], 0.15)
        self.assertGreater(m["legacy_global_breach_rate"],
                           m["refresh_global_breach_rate"])

    def test_cost_scales_n_squared(self):
        m = self.model
        self.assertEqual(m["contribution_messages_per_epoch"], 25)
        self.assertEqual(
            m["contribution_bytes_per_epoch_1MiB_share"], 25 * 1024 * 1024)

    def test_deterministic(self):
        self.assertEqual(paired_model(trials=2000),
                         paired_model(trials=2000))


if __name__ == "__main__":
    unittest.main()
