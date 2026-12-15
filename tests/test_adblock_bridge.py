"""ADR-0001 reconciliation: bridge, inventory, sponsored policy."""
import hashlib
import json
import unittest
from unittest import mock
from pathlib import Path

from anonlab import adblock_bridge
from anonlab.adblock_bridge import (
    EngineUnavailable, InventoryError, ListInventoryEntry, NetworkBlocker,
    blocker_exception_for_payment, sponsored_placement_allowed)

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/easylist-syntax-fixture.txt"


class _FakeNative:
    """Stands in for the PyO3 binding; records the exact contract."""
    class Engine:
        def __init__(self, rules):
            self.rules = rules

        def check_network_urls(self, url, source_url, resource_type):
            if "ads.example.net" in url and "/house" not in url:
                return (True, False, None, None)
            return (False, False, None, None)


class BridgeTests(unittest.TestCase):
    def rules(self):
        return FIXTURE.read_text().splitlines()

    def test_native_path_labelled_adblock_rust(self):
        b = NetworkBlocker(self.rules(), native_module=_FakeNative)
        d = b.check("https://ads.example.net/b.js",
                    source_url="https://news.example/", resource_type="script")
        self.assertTrue(d.blocked)
        self.assertEqual(d.engine, "adblock-rust")

    def test_no_silent_fallback(self):
        # Force native-absent: result must not depend on whether the
        # compiled binding happens to be installed in this environment.
        with mock.patch.object(adblock_bridge.importlib, "import_module",
                               side_effect=ImportError("absent")):
            with self.assertRaises(EngineUnavailable):
                NetworkBlocker(self.rules())

    def test_real_native_binding_when_built(self):
        try:
            import aegis_adblock_rust  # noqa: F401
        except ImportError:
            self.skipTest("native binding not built in this environment")
        b = NetworkBlocker(self.rules())
        self.assertEqual(b.engine_name, "adblock-rust")
        self.assertTrue(b.check(
            "https://ads.example.net/b.js",
            source_url="https://news.example/",
            resource_type="script").blocked)
        house = b.check("https://ads.example.net/house",
                        source_url="https://news.example/",
                        resource_type="script")
        self.assertFalse(house.blocked)
        self.assertEqual(house.exception, "@@||ads.example.net/house")
        self.assertTrue(b.check(
            "https://tracker.example.com/p.gif",
            source_url="https://news.example/",
            resource_type="image").blocked)

    def test_legacy_fallback_explicit_and_labelled(self):
        with mock.patch.object(adblock_bridge.importlib, "import_module",
                               side_effect=ImportError("absent")):
            with self.assertWarns(RuntimeWarning):
                b = NetworkBlocker(self.rules(),
                                   allow_legacy_smoke_fallback=True)
        d = b.check("https://ads.example.net/b.js",
                    source_url="https://news.example/", resource_type="script")
        self.assertTrue(d.blocked)
        self.assertEqual(d.engine, "legacy-python-smoke")
        self.assertFalse(b.check(
            "https://ads.example.net/house",
            source_url="https://news.example/",
            resource_type="script").blocked)


class InventoryTests(unittest.TestCase):
    def test_fixture_hash_matches_inventory(self):
        inv = json.loads((ROOT / "docs/ADBLOCK-LIST-INVENTORY.json")
                         .read_text())
        entry = inv["lists"][0]
        self.assertEqual(entry["sha256"],
                         hashlib.sha256(FIXTURE.read_bytes()).hexdigest())
        self.assertFalse(any(e["vendored"] for e in inv["lists"]))
        self.assertEqual(inv["engine"]["version"], "0.13.7")

    def test_vendoring_requires_https_and_license(self):
        with self.assertRaises(InventoryError):
            ListInventoryEntry("x", "http://x", "r", "0" * 64, "L", "A",
                               vendored=True).validate()
        with self.assertRaises(InventoryError):
            ListInventoryEntry("x", "https://x", "r", "bad", "L", "A",
                               vendored=True).validate()


class PolicyTests(unittest.TestCase):
    def test_monetization_disabled_by_default(self):
        self.assertFalse(sponsored_placement_allowed(
            tier="free", advertiser_paid=True))

    def test_free_sees_paid_no_opt_out_pro_blocks_all(self):
        # ADR-0002 Lucas final model (supersedes opt-in/opt-out).
        kw = dict(monetization_enabled=True, public_policy_published=True)
        self.assertTrue(sponsored_placement_allowed(
            tier="free", advertiser_paid=True, **kw))
        self.assertFalse(sponsored_placement_allowed(
            tier="free", advertiser_paid=False, **kw))
        self.assertFalse(sponsored_placement_allowed(
            tier="pro", advertiser_paid=True, **kw))

    def test_payment_never_unblocks(self):
        self.assertFalse(blocker_exception_for_payment(
            advertiser_paid=True, pro_subscriber=True))


if __name__ == "__main__":
    unittest.main()
