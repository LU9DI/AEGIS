import unittest

from transport_param_guard import (
    ACTIVE_CONNECTION_ID_LIMIT,
    ACK_DELAY_EXPONENT,
    DEFAULTS,
    DISABLE_ACTIVE_MIGRATION,
    INITIAL_MAX_DATA,
    INITIAL_MAX_STREAMS_BIDI,
    INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
    MAX_ACK_DELAY_MS,
    MAX_DATAGRAM_FRAME_SIZE,
    MAX_IDLE_TIMEOUT_MS,
    MAX_UDP_PAYLOAD_SIZE,
    TransportParamGuard,
)

HONEST = [
    (MAX_IDLE_TIMEOUT_MS, 30_000),
    (MAX_UDP_PAYLOAD_SIZE, 1452),
    (INITIAL_MAX_DATA, 1 << 20),
    (INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, 1 << 18),
    (INITIAL_MAX_STREAMS_BIDI, 100),
    (ACK_DELAY_EXPONENT, 3),
    (MAX_ACK_DELAY_MS, 25),
    (ACTIVE_CONNECTION_ID_LIMIT, 4),
]


def enabled(**kw):
    return TransportParamGuard(enabled=True, authenticated_control=True, **kw)


def ev(guard, params):
    return guard.evaluate(params, authenticated_transcript=True)


class TestTransportParamGuard(unittest.TestCase):
    def test_default_off_is_exact_legacy(self):
        g = TransportParamGuard()
        d = g.evaluate([("garbage", None), (MAX_ACK_DELAY_MS, 999_999)])
        self.assertTrue(d.accepted)
        self.assertEqual(d.effective, {})
        self.assertEqual(sum(g.counters.values()), 0)

    def test_enabling_without_authenticated_control_fails_closed(self):
        with self.assertRaises(ValueError):
            TransportParamGuard(enabled=True)

    def test_unauthenticated_transcript_rejected_not_legacy(self):
        g = enabled()
        d = g.evaluate(HONEST)  # authenticated_transcript defaults False
        self.assertFalse(d.accepted)
        self.assertEqual(d.reasons, ("unauthenticated_params",))
        self.assertEqual(g.counters["rejected"], 1)

    def test_honest_accepted_with_defaults_filled(self):
        g = enabled()
        d = ev(g, HONEST)
        self.assertTrue(d.accepted, d.reasons)
        self.assertEqual(d.effective[MAX_ACK_DELAY_MS], 25)
        self.assertEqual(
            d.effective[MAX_DATAGRAM_FRAME_SIZE],
            DEFAULTS[MAX_DATAGRAM_FRAME_SIZE],
        )
        self.assertEqual(g.counters["accepted"], 1)

    def test_empty_params_accepted_as_all_defaults(self):
        d = ev(enabled(), [])
        self.assertTrue(d.accepted)
        self.assertEqual(d.effective, DEFAULTS)

    def test_unknown_and_grease_ignored_and_counted(self):
        g = enabled()
        d = ev(g, HONEST + [(0x1234, 7), (27, 1), (58, 2)])  # 27, 58 = grease
        self.assertTrue(d.accepted, d.reasons)
        self.assertEqual((d.unknown_ignored, d.grease_ignored), (1, 2))
        self.assertEqual(g.counters["unknown_ignored"], 1)
        self.assertEqual(g.counters["grease_ignored"], 2)

    def test_duplicate_param_rejected_even_if_values_agree(self):
        d = ev(enabled(), HONEST + [(MAX_ACK_DELAY_MS, 25)])
        self.assertFalse(d.accepted)
        self.assertIn("duplicate_param", d.reasons)

    def test_too_many_params_rejected(self):
        g = enabled(max_params=4)
        d = ev(g, HONEST)
        self.assertEqual(d.reasons, ("too_many_params",))

    def test_max_udp_payload_bounds(self):
        small = ev(enabled(), [(MAX_UDP_PAYLOAD_SIZE, 1199)])
        self.assertIn("max_udp_payload_too_small", small.reasons)
        large = ev(enabled(), [(MAX_UDP_PAYLOAD_SIZE, 65528)])
        self.assertIn("max_udp_payload_too_large", large.reasons)
        edge = ev(enabled(), [(MAX_UDP_PAYLOAD_SIZE, 1200)])
        self.assertTrue(edge.accepted)

    def test_ack_delay_exponent_and_max_ack_delay(self):
        d = ev(enabled(), [(ACK_DELAY_EXPONENT, 21)])
        self.assertIn("ack_delay_exponent_too_large", d.reasons)
        d = ev(enabled(), [(MAX_ACK_DELAY_MS, 1 << 14)])
        self.assertIn("max_ack_delay_out_of_range", d.reasons)
        d = ev(enabled(), [(MAX_ACK_DELAY_MS, 5000)])
        self.assertIn("max_ack_delay_above_cap", d.reasons)
        # Operator may raise the cap explicitly.
        d = ev(enabled(max_ack_delay_cap_ms=10_000), [(MAX_ACK_DELAY_MS, 5000)])
        self.assertTrue(d.accepted)

    def test_active_connection_id_limit_floor(self):
        d = ev(enabled(), [(ACTIVE_CONNECTION_ID_LIMIT, 1)])
        self.assertIn("active_connection_id_limit_too_small", d.reasons)

    def test_stream_count_and_flag_and_idle_cap(self):
        d = ev(
            enabled(),
            [(INITIAL_MAX_DATA, 1), (INITIAL_MAX_STREAMS_BIDI, (1 << 60) + 1)],
        )
        self.assertIn("initial_max_streams_too_large", d.reasons)
        d = ev(enabled(), [(DISABLE_ACTIVE_MIGRATION, 2)])
        self.assertIn("disable_active_migration_not_flag", d.reasons)
        d = ev(
            enabled(max_idle_timeout_cap_ms=60_000),
            [(MAX_IDLE_TIMEOUT_MS, 3_600_000)],
        )
        self.assertIn("max_idle_timeout_above_cap", d.reasons)
        # Idle timeout 0 = disabled stays allowed even with a cap.
        d = ev(enabled(max_idle_timeout_cap_ms=60_000), [(MAX_IDLE_TIMEOUT_MS, 0)])
        self.assertTrue(d.accepted)

    def test_stream_credit_without_connection_credit_is_deadlock(self):
        d = ev(enabled(), [(INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, 1024)])
        self.assertIn("stream_credit_without_connection_credit", d.reasons)
        d = ev(enabled(), [(INITIAL_MAX_STREAMS_BIDI, 10)])
        self.assertIn("stream_credit_without_connection_credit", d.reasons)
        # Zero everything is a valid (if useless) advertisement, not deadlock.
        self.assertTrue(ev(enabled(), []).accepted)

    def test_operator_floor_rejects_tiny_peer_only_when_asked(self):
        tiny = [(INITIAL_MAX_DATA, 4096), (INITIAL_MAX_STREAMS_BIDI, 4)]
        self.assertTrue(ev(enabled(), tiny).accepted)
        d = ev(enabled(min_initial_max_data=65_536), tiny)
        self.assertIn("initial_max_data_below_floor", d.reasons)

    def test_max_datagram_frame_too_small(self):
        d = ev(enabled(), [(MAX_DATAGRAM_FRAME_SIZE, 512)])
        self.assertIn("max_datagram_frame_too_small", d.reasons)
        self.assertTrue(ev(enabled(), [(MAX_DATAGRAM_FRAME_SIZE, 0)]).accepted)
        self.assertTrue(ev(enabled(), [(MAX_DATAGRAM_FRAME_SIZE, 1200)]).accepted)

    def test_multiple_reasons_collected_and_counted(self):
        g = enabled()
        d = ev(g, [(MAX_UDP_PAYLOAD_SIZE, 100), (ACK_DELAY_EXPONENT, 99)])
        self.assertFalse(d.accepted)
        self.assertEqual(len(d.reasons), 2)
        self.assertEqual(g.rejection_reasons["ack_delay_exponent_too_large"], 1)

    def test_malformed_raises_and_counters_untouched(self):
        g = enabled()
        bad_inputs = [
            [(MAX_ACK_DELAY_MS, True)],
            [(MAX_ACK_DELAY_MS, -1)],
            [(MAX_ACK_DELAY_MS, 1 << 62)],
            [(MAX_ACK_DELAY_MS, 25.0)],
            [(-1, 25)],
            [(MAX_ACK_DELAY_MS,)],
            ["not-a-pair"],
            "not-pairs",
            None,
        ]
        for bad in bad_inputs:
            with self.assertRaises(ValueError, msg=repr(bad)):
                ev(g, bad)
        self.assertEqual(sum(g.counters.values()), 0)
        self.assertEqual(g.rejection_reasons, {})

    def test_bad_config_rejected(self):
        for kw in (
            {"max_params": 0},
            {"max_ack_delay_cap_ms": -1},
            {"min_max_udp_payload_size": 70000},
            {"min_initial_max_data": True},
        ):
            with self.assertRaises(ValueError, msg=repr(kw)):
                enabled(**kw)


if __name__ == "__main__":
    unittest.main()
