import hashlib
import unittest

from client_puzzle_gate import (
    ClientPuzzleGate,
    leading_zero_bits,
    run_paired_model,
    solution_digest,
    solve,
)

CH = bytes(range(16))
CH2 = bytes(range(16, 32))
RD = hashlib.sha256(b"request-a").digest()
RD2 = hashlib.sha256(b"request-b").digest()


def gate(**kw):
    kw.setdefault("difficulty_bits", 10)
    kw.setdefault("min_difficulty_bits", 8)
    return ClientPuzzleGate(enabled=True, authenticated_control=True, **kw)


def issued(g, now=0.0, challenge=CH, epoch=1):
    out = g.issue(now, challenge, epoch=epoch, authenticated=True)
    assert out is not None
    return out


class TestClientPuzzleGate(unittest.TestCase):
    def test_off_is_exact_legacy_and_ignores_everything(self):
        g = ClientPuzzleGate()  # default off
        self.assertIsNone(g.issue(0.0, b"x", epoch=99))  # unauthenticated, garbage
        g.reconfigure(epoch=99, difficulty_bits=24)  # ignored, no raise
        d = g.verify(0.0, b"garbage", b"short", -5)
        self.assertTrue(d.admitted)
        self.assertEqual(d.reason, "legacy")
        self.assertIsNone(d.difficulty_bits)
        self.assertEqual(g.pending_count, 0)

    def test_enabling_without_authenticated_control_refused(self):
        with self.assertRaises(ValueError):
            ClientPuzzleGate(enabled=True)

    def test_issue_and_reconfigure_require_authentication(self):
        g = gate()
        with self.assertRaises(ValueError):
            g.issue(0.0, CH, epoch=1)  # authenticated=False
        with self.assertRaises(ValueError):
            g.reconfigure(epoch=2, difficulty_bits=12)
        self.assertEqual(g.stats["unauthenticated_control_refused"], 2)
        self.assertEqual(g.pending_count, 0)

    def test_valid_solution_admits_and_is_single_use(self):
        g = gate()
        issued(g)
        nonce, trials = solve(CH, RD, 10)
        self.assertGreaterEqual(trials, 1)
        d = g.verify(100.0, CH, RD, nonce)
        self.assertTrue(d.admitted)
        self.assertEqual(d.reason, "admitted")
        replay = g.verify(101.0, CH, RD, nonce)
        self.assertFalse(replay.admitted)
        self.assertEqual(replay.reason, "unknown_challenge")
        self.assertEqual(g.stats["admitted"], 1)

    def test_solution_bound_to_request_digest(self):
        g = gate()
        issued(g)
        nonce, _ = solve(CH, RD, 10)
        # Find (deterministically) that this nonce does not also
        # satisfy the puzzle for a different request; if it happened
        # to, the binding claim would be untestable with this nonce.
        if leading_zero_bits(solution_digest(CH, RD2, nonce)) >= 10:
            self.skipTest("nonce coincidentally valid for both digests")
        d = g.verify(100.0, CH, RD2, nonce)
        self.assertFalse(d.admitted)
        self.assertEqual(d.reason, "bad_solution")

    def test_bad_solution_attempts_capped_then_challenge_burned(self):
        g = gate(max_attempts_per_challenge=3)
        issued(g)
        bad = next(
            n for n in range(10000)
            if leading_zero_bits(solution_digest(CH, RD, n)) < 10
        )
        self.assertEqual(g.verify(1.0, CH, RD, bad).reason, "bad_solution")
        self.assertEqual(g.verify(2.0, CH, RD, bad).reason, "bad_solution")
        self.assertEqual(g.verify(3.0, CH, RD, bad).reason, "attempts_exhausted")
        nonce, _ = solve(CH, RD, 10)
        self.assertEqual(g.verify(4.0, CH, RD, nonce).reason, "unknown_challenge")

    def test_expired_challenge_rejected(self):
        g = gate(challenge_ttl_ms=1000.0)
        issued(g, now=0.0)
        nonce, _ = solve(CH, RD, 10)
        d = g.verify(1000.1, CH, RD, nonce)
        self.assertFalse(d.admitted)
        self.assertEqual(d.reason, "expired")
        self.assertEqual(g.pending_count, 0)

    def test_epoch_advance_burns_outstanding_challenges(self):
        g = gate()
        issued(g, epoch=1)
        nonce, _ = solve(CH, RD, 10)
        g.reconfigure(epoch=2, difficulty_bits=12, authenticated=True)
        d = g.verify(10.0, CH, RD, nonce)  # pre-solved easy solution
        self.assertFalse(d.admitted)
        self.assertEqual(d.reason, "unknown_challenge")
        self.assertEqual(g.difficulty_bits, 12)

    def test_epoch_regression_and_reuse_refused(self):
        g = gate()
        issued(g, epoch=5)
        with self.assertRaises(ValueError):
            g.reconfigure(epoch=4, difficulty_bits=10, authenticated=True)
        with self.assertRaises(ValueError):
            g.reconfigure(epoch=5, difficulty_bits=12, authenticated=True)

    def test_difficulty_bounds_and_step_cap(self):
        with self.assertRaises(ValueError):
            gate(difficulty_bits=25)  # above max 24
        with self.assertRaises(ValueError):
            gate(difficulty_bits=4)  # below min 8
        g = gate()
        issued(g, epoch=1)
        with self.assertRaises(ValueError):
            g.reconfigure(epoch=2, difficulty_bits=20, authenticated=True)  # step > 4
        g.reconfigure(epoch=2, difficulty_bits=14, authenticated=True)  # step = 4 ok
        self.assertEqual(g.difficulty_bits, 14)

    def test_challenge_entropy_and_reuse_refused(self):
        g = gate()
        with self.assertRaises(ValueError):
            g.issue(0.0, b"short", epoch=1, authenticated=True)
        issued(g)
        with self.assertRaises(ValueError):
            g.issue(1.0, CH, epoch=1, authenticated=True)

    def test_pending_cap_fail_closed_and_recovers_after_expiry(self):
        g = gate(max_pending=2, challenge_ttl_ms=100.0)
        issued(g, now=0.0, challenge=CH)
        issued(g, now=0.0, challenge=CH2)
        third = bytes(range(32, 48))
        self.assertIsNone(g.issue(1.0, third, epoch=1, authenticated=True))
        self.assertEqual(g.stats["pending_cap_refused"], 1)
        # After TTL the table drains and issue works again.
        self.assertIsNotNone(g.issue(200.0, third, epoch=1, authenticated=True))

    def test_clock_regression_refused(self):
        g = gate()
        issued(g, now=100.0)
        with self.assertRaises(ValueError):
            g.verify(99.0, CH, RD, 0)

    def test_invalid_verify_inputs_refused(self):
        g = gate()
        issued(g)
        with self.assertRaises(ValueError):
            g.verify(1.0, CH, b"short-digest", 0)
        with self.assertRaises(ValueError):
            g.verify(1.0, CH, RD, -1)
        with self.assertRaises(ValueError):
            g.verify(1.0, CH, RD, 1 << 64)

    def test_leading_zero_bits_exact(self):
        self.assertEqual(leading_zero_bits(b"\xff"), 0)
        self.assertEqual(leading_zero_bits(b"\x0f\xff"), 4)
        self.assertEqual(leading_zero_bits(b"\x00\x80"), 8)
        self.assertEqual(leading_zero_bits(b"\x00\x01"), 15)
        self.assertEqual(leading_zero_bits(b"\x00\x00"), 16)

    def test_solver_respects_trial_cap(self):
        self.assertIsNone(solve(CH, RD, 24, max_trials=10))

    def test_higher_difficulty_solution_also_satisfies_lower(self):
        # Monotonicity sanity: a d=12 solution is a d=10 solution.
        nonce, _ = solve(CH, RD, 12)
        self.assertGreaterEqual(
            leading_zero_bits(solution_digest(CH, RD, nonce)), 12
        )

    def test_model_direction_flood(self):
        m = run_paired_model()
        self.assertLess(m["flood"]["legacy_legit_success"], 0.10)
        self.assertGreater(m["flood"]["puzzle_legit_success"], 0.99)
        self.assertLess(m["flood"]["attacker_admitted_per_s"], 400)

    def test_model_negatives_honest(self):
        m = run_paired_model()
        # Calm: puzzle is a pure tax (success down, latency up).
        self.assertEqual(m["calm_no_attack"]["legacy_legit_success"], 1.0)
        self.assertLess(
            m["calm_no_attack"]["puzzle_legit_success"], 1.0
        )
        self.assertGreater(m["calm_no_attack"]["legit_solve_p95_s"], 0.9)
        # Rich attacker: no better than legacy (slightly worse).
        self.assertLessEqual(
            m["rich_attacker_100x_hash"]["puzzle_legit_success"],
            m["rich_attacker_100x_hash"]["legacy_legit_success"],
        )
        # Weak device: majority miss the deadline under the flood.
        self.assertGreater(m["weak_legit_device"]["legit_deadline_miss_frac"], 0.5)
        self.assertLess(m["weak_legit_device"]["puzzle_legit_success"], 0.5)
        # Difficulty sweep: too low does not stop the flood, too high
        # prices out the legit device. No free lunch at either end.
        sweep = m["difficulty_sweep_flood"]
        self.assertLess(sweep["d12"]["puzzle_legit_success"], 0.25)
        self.assertLess(sweep["d20"]["puzzle_legit_success"], 0.4)
        self.assertGreater(
            sweep["d16"]["puzzle_legit_success"], sweep["d12"]["puzzle_legit_success"]
        )
        # Stockpile bound from TTL + request binding.
        self.assertGreater(
            m["stockpile"]["unbounded_1h_presolve"],
            100 * m["stockpile"]["ttl_30s_bound"],
        )

    def test_model_deterministic(self):
        self.assertEqual(run_paired_model(), run_paired_model())


if __name__ == "__main__":
    unittest.main()
