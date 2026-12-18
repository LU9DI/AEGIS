import unittest

from connection_drain_gate import DrainConfig, DrainGate, run_paired_model


def enabled(**kw):
    return DrainGate(DrainConfig(enabled=True, authenticated_ack=True, **kw))


class DrainGateTests(unittest.TestCase):
    def test_default_off_is_legacy_exact(self):
        g = DrainGate()
        self.assertEqual(g.admit_new_data(0.0, 100).action, "legacy_passthrough")
        self.assertEqual(g.begin_close(1.0, final_seq=8, unacked_bytes=9600,
                                       rto_s=0.2).action, "legacy_close_immediate")
        self.assertEqual(g.on_ack(2.0, 8, authenticated=False).action,
                         "legacy_passthrough")
        self.assertEqual(g.on_control(3.0, "fin_ack", authenticated=False).action,
                         "legacy_passthrough")
        self.assertEqual(g.poll(4.0).action, "legacy_passthrough")
        self.assertEqual(g.state, "open")  # gate keeps no state when off

    def test_enable_requires_authenticated_ack(self):
        with self.assertRaises(ValueError):
            DrainConfig(enabled=True, authenticated_ack=False)
        with self.assertRaises(ValueError):
            DrainConfig(enabled=True, authenticated_ack=True, min_drain_s=10,
                        max_drain_s=1)
        with self.assertRaises(ValueError):
            DrainConfig(enabled=True, authenticated_ack=True,
                        max_retransmit_rounds=-1)

    def test_drain_completes_only_on_authenticated_final_ack(self):
        g = enabled()
        d = g.begin_close(0.0, final_seq=8, unacked_bytes=9600, rto_s=0.2)
        self.assertEqual(d.action, "draining")
        self.assertAlmostEqual(d.deadline_s, 1.2)  # 6 * RTO, above 1 s floor
        self.assertEqual(g.on_ack(0.1, 8, authenticated=False).action,
                         "ignore_unauthenticated_ack")
        self.assertEqual(g.state, "draining")
        self.assertEqual(g.on_control(0.1, "fin_ack", authenticated=False).action,
                         "ignore_unauthenticated_control")
        self.assertEqual(g.state, "draining")  # attacker cannot truncate/fake
        d = g.on_ack(0.2, 8, authenticated=True)
        self.assertEqual((d.action, d.complete), ("closed_complete", True))
        self.assertEqual(g.retained_bytes, 0)

    def test_nothing_unacked_closes_complete_immediately(self):
        g = enabled()
        d = g.begin_close(0.0, final_seq=0, unacked_bytes=0, rto_s=0.2)
        self.assertEqual((d.action, d.complete), ("closed_complete", True))

    def test_new_data_rejected_half_close_inbound_allowed_no_extension(self):
        g = enabled()
        g.begin_close(0.0, final_seq=8, unacked_bytes=9600, rto_s=0.2)
        self.assertEqual(g.admit_new_data(0.1, 100).action, "reject_new_data")
        self.assertEqual(g.admit_inbound(0.1, 500, authenticated=True).action,
                         "allow_inbound")
        self.assertEqual(g.admit_inbound(0.1, 500, authenticated=False).action,
                         "reject_unauthenticated")
        self.assertAlmostEqual(g.deadline_s, 1.2)  # inbound never extends
        self.assertEqual(g.counters["inbound_half_close_bytes"], 500)

    def test_duplicate_close_never_extends_deadline(self):
        g = enabled()
        g.begin_close(0.0, final_seq=8, unacked_bytes=9600, rto_s=0.2)
        d = g.begin_close(0.9, final_seq=8, unacked_bytes=9600, rto_s=5.0)
        self.assertEqual(d.action, "already_draining")
        self.assertAlmostEqual(g.deadline_s, 1.2)
        self.assertEqual(g.counters["duplicate_close"], 1)

    def test_deadline_declares_incomplete_explicitly(self):
        g = enabled()
        g.begin_close(0.0, final_seq=8, unacked_bytes=9600, rto_s=0.2)
        d = g.poll(g.deadline_s)
        self.assertEqual((d.action, d.complete), ("closed_incomplete", False))
        self.assertIn("declared", d.reason)

    def test_retransmit_budget_bounded_then_waits_deadline(self):
        g = enabled(max_retransmit_rounds=2)
        g.begin_close(0.0, final_seq=8, unacked_bytes=9600, rto_s=0.2)
        self.assertEqual(g.poll(0.1).action, "wait")
        self.assertEqual(g.poll(0.2).action, "retransmit_unacked")
        self.assertEqual(g.poll(0.4).action, "retransmit_unacked")
        self.assertEqual(g.poll(0.61).action, "wait_deadline_budget_exhausted")
        self.assertEqual(g.retransmit_rounds, 2)

    def test_ack_beyond_final_and_regression_never_complete(self):
        g = enabled()
        g.on_ack(0.0, 4, authenticated=True)
        g.begin_close(0.1, final_seq=8, unacked_bytes=4800, rto_s=0.2)
        self.assertEqual(g.on_ack(0.2, 99, authenticated=True).action,
                         "ignore_ack_beyond_final")
        self.assertEqual(g.on_ack(0.2, 2, authenticated=True).action,
                         "ignore_ack_regression")
        self.assertEqual(g.state, "draining")
        self.assertIsNone(g.complete)

    def test_over_cap_tail_refused_before_teardown(self):
        g = enabled(max_retained_bytes=1000)
        with self.assertRaises(ValueError):
            g.begin_close(0.0, final_seq=8, unacked_bytes=9600, rto_s=0.2)
        self.assertEqual(g.state, "open")  # fail-closed, nothing torn down

    def test_peer_fin_noted_but_never_completes_or_extends(self):
        g = enabled()
        g.begin_close(0.0, final_seq=8, unacked_bytes=9600, rto_s=0.2)
        d = g.on_control(0.5, "peer_fin", authenticated=True)
        self.assertEqual(d.action, "control_noted")
        self.assertEqual(g.state, "draining")
        self.assertAlmostEqual(g.deadline_s, 1.2)

    def test_invalid_inputs_and_clock_regression_fail_closed(self):
        g = enabled()
        with self.assertRaises(ValueError):
            g.begin_close(0.0, final_seq=8, unacked_bytes=9600, rto_s=0)
        with self.assertRaises(ValueError):
            g.admit_new_data(0.0, 0)
        with self.assertRaises(ValueError):
            g.on_control(0.0, "rst", authenticated=True)
        g.begin_close(1.0, final_seq=8, unacked_bytes=9600, rto_s=0.2)
        with self.assertRaises(ValueError):
            g.poll(0.5)

    def test_deadline_clamped_to_min_and_max(self):
        g = enabled()
        d = g.begin_close(0.0, final_seq=8, unacked_bytes=9600, rto_s=0.01)
        self.assertAlmostEqual(d.deadline_s, 1.0)  # min floor
        g2 = enabled()
        d2 = g2.begin_close(0.0, final_seq=8, unacked_bytes=9600, rto_s=100.0)
        self.assertAlmostEqual(d2.deadline_s, 30.0)  # max cap, anti-linger

    def test_paired_model_direction_and_negatives(self):
        r = run_paired_model(trials=800)
        s = r["scenarios"]
        # Benefit: truncation under loss/attacker removed by draining.
        self.assertGreater(s["loss_5pct"]["legacy"]["truncated_rate"], 0.25)
        self.assertEqual(s["loss_5pct"]["drain"]["incomplete_rate"], 0.0)
        self.assertLess(s["loss_5pct"]["drain"]["complete_s"]["mean"],
                        s["loss_5pct"]["legacy"]["complete_s"]["mean"])
        self.assertEqual(s["unauth_fin_ack_attacker"]["legacy"]["truncated_rate"], 1.0)
        self.assertEqual(s["unauth_fin_ack_attacker"]["drain"]["unauth_ignored_mean"], 1.0)
        # Negatives: clean path buys nothing, costs state-seconds.
        self.assertEqual(s["clean"]["legacy"]["truncated_rate"], 0.0)
        self.assertGreater(s["clean"]["drain"]["state_s_mean"], 0.0)
        self.assertAlmostEqual(s["clean"]["drain"]["complete_s"]["mean"],
                               s["clean"]["legacy"]["complete_s"]["mean"], places=3)
        # Lost final ACK => duplicate retransmission of delivered tail.
        self.assertGreater(s["final_ack_loss_30pct"]["drain"]["dup_bytes_mean"], 0)
        # Blackhole: drain still fails, explicitly, holding state meanwhile.
        self.assertGreater(s["blackhole_50pct"]["drain"]["incomplete_rate"], 0)
        self.assertGreater(s["blackhole_50pct"]["drain"]["state_s_mean"],
                           s["clean"]["drain"]["state_s_mean"])

    def test_paired_model_deterministic(self):
        self.assertEqual(run_paired_model(trials=200), run_paired_model(trials=200))


if __name__ == "__main__":
    unittest.main()
