import unittest

from aead_key_update import KeyUpdateConfig, KeyUpdateGate, paired_model


def gate(**kw):
    base = dict(enabled=True, authenticated_control=True,
                soft_packet_limit=10, hard_packet_limit=14,
                soft_byte_limit=10**9, max_key_age_s=100.0,
                min_packets_between_updates=3, min_interval_s=1.0,
                old_key_grace_packets=2)
    base.update(kw)
    return KeyUpdateGate(KeyUpdateConfig(**base), now=0.0)


def send_n(g, n, t=0.0):
    return [g.on_send(1200, t + i * 0.01) for i in range(n)]


class TestKeyUpdate(unittest.TestCase):
    def test_default_off_legacy_exact_and_stop_at_hard(self):
        g = KeyUpdateGate(KeyUpdateConfig(
            soft_packet_limit=2, hard_packet_limit=3), now=0.0)
        vs = send_n(g, 4)
        self.assertEqual([v.action for v in vs],
                         ["send", "send", "send", "stop"])
        self.assertTrue(all(v.epoch == 0 for v in vs))
        self.assertEqual(g.updates_initiated, 0)

    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            KeyUpdateGate(KeyUpdateConfig(enabled=True), now=0.0)

    def test_invalid_config_fail_closed(self):
        for kw in (dict(soft_packet_limit=14, hard_packet_limit=14),
                   dict(soft_packet_limit=0), dict(max_key_age_s=0),
                   dict(min_interval_s=float("inf"))):
            with self.assertRaises(ValueError):
                gate(**kw)

    def test_soft_limit_initiates_update_and_phase_toggles(self):
        g = gate()
        vs = send_n(g, 11)
        self.assertEqual(vs[-1].action, "initiate_update_then_send")
        self.assertEqual((vs[-1].epoch, vs[-1].phase), (1, 1))
        self.assertEqual(vs[-1].reason, "soft_packet_limit")

    def test_no_second_update_until_authenticated_ack(self):
        g = gate()
        send_n(g, 11)                      # epoch 1, awaiting ack
        vs = send_n(g, 10, t=1.0)          # soft again, still unacked
        self.assertTrue(all(v.action == "send" and v.epoch == 1 for v in vs))
        self.assertTrue(any("awaiting" in v.reason for v in vs))
        with self.assertRaises(ValueError):
            g.on_authenticated_ack(1, 2.0, authenticated=False)
        self.assertTrue(g.on_authenticated_ack(1, 2.0, authenticated=True))
        v = g.on_send(1200, 2.5)
        self.assertEqual((v.action, v.epoch, v.phase),
                         ("initiate_update_then_send", 2, 0))

    def test_hard_limit_stops_even_while_awaiting_ack(self):
        g = gate()
        send_n(g, 11)                      # epoch 1
        vs = send_n(g, 20, t=1.0)
        self.assertIn("stop", [v.action for v in vs])
        stop = vs[[v.action for v in vs].index("stop")]
        self.assertEqual(stop.epoch, 1)    # never sent past hard limit

    def test_ack_after_hard_limit_recovers_via_update(self):
        g = gate()
        send_n(g, 11)                      # epoch 1, awaiting ack
        vs = send_n(g, 20, t=1.0)
        self.assertIn("stop", [v.action for v in vs])
        g.on_authenticated_ack(1, 3.0, authenticated=True)
        v = g.on_send(1200, 3.1)           # due + acked: roll, not stuck
        self.assertEqual((v.action, v.epoch),
                         ("initiate_update_then_send", 2))

    def test_byte_and_age_triggers(self):
        g = gate(soft_byte_limit=2400)
        vs = send_n(g, 3)
        self.assertEqual(vs[-1].reason, "soft_byte_limit")
        g = gate(max_key_age_s=5.0)
        self.assertEqual(g.on_send(100, 5.0).reason, "max_key_age")

    def test_churn_floor_blocks_instant_rekey(self):
        g = gate(min_packets_between_updates=100, min_interval_s=60.0)
        send_n(g, 11)
        g.on_authenticated_ack(1, 0.2, authenticated=True)
        vs = send_n(g, 10, t=1.0)          # due again, floor blocks
        self.assertTrue(all(v.action == "send" and v.epoch == 1 for v in vs))

    def test_ack_future_epoch_and_stale_ack(self):
        g = gate()
        with self.assertRaises(ValueError):
            g.on_authenticated_ack(1, 0.0, authenticated=True)
        send_n(g, 11)
        self.assertFalse(g.on_authenticated_ack(0, 0.2, authenticated=True))
        self.assertTrue(g.on_authenticated_ack(1, 0.3, authenticated=True))
        self.assertFalse(g.on_authenticated_ack(1, 0.4, authenticated=True))

    def test_receiver_current_next_previous_grace_then_reject(self):
        g = gate()
        self.assertEqual(g.on_receive(0, 0.0).key_trials, 1)
        v = g.on_receive(1, 0.1)           # peer updated first
        self.assertTrue(v.accepted)
        self.assertEqual(v.key_trials, 2)
        self.assertTrue(g.on_receive(0, 0.2).accepted)   # grace
        self.assertTrue(g.on_receive(1, 0.3).accepted)   # spends grace
        v = g.on_receive(0, 0.4)           # grace exhausted
        self.assertFalse(v.accepted)

    def test_receiver_rejects_epoch_jump_and_stale(self):
        g = gate()
        self.assertFalse(g.on_receive(2, 0.0).accepted)
        g.on_receive(1, 0.1)
        g.on_receive(2, 0.2)
        self.assertFalse(g.on_receive(0, 0.3).accepted)  # older than prev

    def test_receiver_legacy_rejects_any_other_epoch(self):
        g = KeyUpdateGate(KeyUpdateConfig(), now=0.0)
        self.assertTrue(g.on_receive(0, 0.0).accepted)
        self.assertFalse(g.on_receive(1, 0.1).accepted)

    def test_peer_update_requires_auth_and_enabled(self):
        g = gate()
        with self.assertRaises(ValueError):
            g.on_peer_update(0.0, authenticated=False)
        g.on_peer_update(0.0, authenticated=True)
        off = KeyUpdateGate(KeyUpdateConfig(), now=0.0)
        with self.assertRaises(ValueError):
            off.on_peer_update(0.0, authenticated=True)

    def test_invalid_inputs_and_clock_regression(self):
        g = gate()
        for bad in (0, -1, 70000, True):
            with self.assertRaises(ValueError):
                g.on_send(bad, 0.0)
        g.on_send(100, 1.0)
        with self.assertRaises(ValueError):
            g.on_send(100, 0.5)
        with self.assertRaises(ValueError):
            g.on_receive(-1, 1.0)

    def test_paired_model_negatives_and_determinism(self):
        r1 = paired_model(trials=3)
        r2 = paired_model(trials=3)
        self.assertEqual(r1, r2)
        fast = r1["scenarios"]["long_bulk_fast_ack"]
        self.assertEqual(fast["gate"]["delivered_mean"], 20000)
        self.assertEqual(fast["gate"]["stalls_mean"], 0)
        self.assertGreater(fast["legacy"]["stalls_mean"], 0)
        self.assertLessEqual(fast["gate"]["max_packets_per_key_max"], 6000)
        self.assertLess(fast["gate"]["stall_s_mean"],
                        fast["legacy"]["stall_s_mean"])
        slow = r1["scenarios"]["long_bulk_slow_ack"]
        # honest negative: headroom (1000 pkts = 20 ms at rate) far
        # below ack delay (2 s) -> gate stalls worse than reconnect
        self.assertGreater(slow["gate"]["stall_s_mean"],
                           slow["legacy"]["stall_s_mean"])
        short = r1["scenarios"]["short_conn"]
        # honest negative: short connection gains nothing from the gate
        self.assertEqual(short["gate"]["rekeys_mean"], 0)
        self.assertEqual(short["gate"]["delivered_mean"],
                         short["legacy"]["delivered_mean"])


if __name__ == "__main__":
    unittest.main()
