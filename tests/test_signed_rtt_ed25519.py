#!/usr/bin/env python3
"""Tests for Ed25519 signed link RTTs + opt-in route wiring (not WAN)."""
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from anonlab.route_selection import (
    Endpoint,
    RelayCandidate,
    RoutePolicy,
    select_route,
)
from anonlab.signed_rtt_ed25519 import (
    SignedRttVerifier,
    public_key_bytes,
    select_route_with_signed_rtts,
    sign_report,
)

EPOCH = 100


def _keys(*names):
    private = {n: Ed25519PrivateKey.generate() for n in names}
    trusted = {n: public_key_bytes(k) for n, k in private.items()}
    return private, trusted


def _report(private, measurer, source="a", target="b", rtt=10.0, epoch=EPOCH):
    return sign_report(private[measurer], measurer=measurer, source=source,
                       target=target, rtt_ms=rtt, epoch=epoch)


class SignedRttEd25519Test(unittest.TestCase):
    def setUp(self):
        self.private, self.trusted = _keys("m0", "m1", "m2")
        self.verifier = SignedRttVerifier(self.trusted)

    def test_quorum_median_and_fail_closed_below_quorum(self):
        reports = [_report(self.private, "m0", rtt=1.0),
                   _report(self.private, "m1", rtt=12.0),
                   _report(self.private, "m2", rtt=11.0)]
        self.assertEqual(
            self.verifier.link_rtts(reports, now_epoch=EPOCH), {("a", "b"): 11.0})
        fresh = SignedRttVerifier(self.trusted)
        self.assertEqual(fresh.link_rtts(reports[:1], now_epoch=EPOCH), {})
        with self.assertRaises(ValueError):
            fresh.link_rtts(reports, now_epoch=EPOCH, quorum=1)

    def test_forgery_battery_all_rejected(self):
        good = _report(self.private, "m0")
        attacker_key = Ed25519PrivateKey.generate()
        cases = [
            dict(good, rtt_ms=0.001),                       # tampered RTT
            dict(good, target="victim"),                    # tampered target
            dict(good, epoch=EPOCH + 1),                    # tampered epoch
            dict(good, signature="00" * 64),                # junk signature
            dict(good, signature="zz" * 64),                # non-hex signature
            dict(good, extra=1),                            # schema extra
            {k: v for k, v in good.items() if k != "epoch"},  # schema missing
            # Attacker signs with own key but claims to be measurer m0:
            # the verifier (public keys only) cannot be made to accept,
            # and holding all verifier state gives no forgery ability.
            sign_report(attacker_key, measurer="m0", source="a", target="b",
                        rtt_ms=0.001, epoch=EPOCH),
            # Unknown measurer, honestly signed by its own key.
            sign_report(attacker_key, measurer="mallory", source="a",
                        target="b", rtt_ms=0.001, epoch=EPOCH),
            _report(self.private, "m0", epoch=EPOCH - 3),   # stale
            _report(self.private, "m0", epoch=EPOCH + 1),   # future
            _report(self.private, "m0", rtt=-1.0),          # out of range
            _report(self.private, "m0", source="b", target="b"),  # self-link
        ]
        for case in cases:
            self.assertIsNone(self.verifier.accept(case, now_epoch=EPOCH), case)
        self.assertEqual(sum(self.verifier.rejected.values()), len(cases))

    def test_relay_self_report_rejected_even_if_trusted(self):
        private, trusted = _keys("relay-x", "m1")
        verifier = SignedRttVerifier(trusted)
        self.assertIsNone(verifier.accept(
            _report(private, "relay-x", source="relay-x", target="b"),
            now_epoch=EPOCH))
        self.assertEqual(verifier.rejected, {"self_report": 1})

    def test_small_order_trusted_key_rejected_at_init(self):
        # Identity point encoding: anyone could forge under this key.
        with self.assertRaises(ValueError):
            SignedRttVerifier({"m0": b"\x01" + b"\x00" * 31})

    def test_replay_and_conflict_survive_export(self):
        self.assertEqual(self.verifier.accept(
            _report(self.private, "m0", rtt=10.0, epoch=EPOCH + 1),
            now_epoch=EPOCH + 1), 10.0)
        restored = SignedRttVerifier(
            self.trusted, state=self.verifier.export_state())
        self.assertIsNone(restored.accept(  # replayed older epoch
            _report(self.private, "m0", rtt=1.0, epoch=EPOCH),
            now_epoch=EPOCH + 1))
        self.assertIsNone(restored.accept(  # same epoch, conflicting value
            _report(self.private, "m0", rtt=1.0, epoch=EPOCH + 1),
            now_epoch=EPOCH + 1))
        self.assertEqual(restored.rejected,
                         {"replay_old_epoch": 1, "same_epoch_conflict": 1})


def _relay(relay_id, roles, lat, lon, group, guard=False):
    return RelayCandidate(
        relay_id=relay_id, roles=frozenset(roles), latitude=lat,
        longitude=lon, bandwidth_mbps=100.0, asn_group=f"asn-{group}",
        family_id=f"fam-{group}", subnet_group=f"sub-{group}",
        country_code=f"C{group}", confirmed_guard=guard)


class SignedRouteWiringTest(unittest.TestCase):
    def test_forged_fast_link_cannot_capture_selection(self):
        # Attacker middle is far away (geometry estimate is slow) but an
        # unsigned/forged 0.001 ms claim would make it win. Through the
        # signed path the forged report is dropped and the honest,
        # quorum-measured middle wins.
        client = Endpoint("client", 0.0, 0.0)
        destination = Endpoint("dest", 0.0, 1.0)
        candidates = [
            _relay("guard", {"guard"}, 0.0, 0.1, 1, guard=True),
            _relay("honest-middle", {"middle"}, 0.0, 0.5, 2),
            _relay("attacker-middle", {"middle"}, 0.0, 40.0, 3),
            _relay("exit", {"exit"}, 0.0, 0.9, 4),
        ]
        policy = RoutePolicy(pinned_guard_id="guard")
        # Baseline hazard: unsigned caller RTTs (existing default path)
        # do let the far attacker win -- that is the gap being closed.
        unsigned = select_route(
            candidates=candidates, client=client, destination=destination,
            link_rtts_ms={("guard", "attacker-middle"): 0.001,
                          ("attacker-middle", "exit"): 0.001},
            policy=policy)
        self.assertEqual(unsigned.relay_ids[1], "attacker-middle")

        private, trusted = _keys("m0", "m1")
        attacker_key = Ed25519PrivateKey.generate()
        reports = []
        for measurer in ("m0", "m1"):
            reports.append(_report(private, measurer, source="guard",
                                   target="honest-middle", rtt=5.0))
            reports.append(_report(private, measurer, source="honest-middle",
                                   target="exit", rtt=5.0))
        # Forged: attacker claims measurer m0 measured it at 0.001 ms.
        reports.append(sign_report(
            attacker_key, measurer="m0", source="guard",
            target="attacker-middle", rtt_ms=0.001, epoch=EPOCH))
        reports.append(sign_report(
            attacker_key, measurer="m1", source="attacker-middle",
            target="exit", rtt_ms=0.001, epoch=EPOCH))
        plan = select_route_with_signed_rtts(
            candidates=candidates, client=client, destination=destination,
            reports=reports, verifier=SignedRttVerifier(trusted),
            now_epoch=EPOCH, policy=policy)
        self.assertEqual(plan.relay_ids[1], "honest-middle")
        self.assertEqual(plan.measured_link_count, 2)


if __name__ == "__main__":
    unittest.main()
