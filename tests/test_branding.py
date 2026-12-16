from __future__ import annotations

import contextlib
import io
import os
import tempfile
import pathlib
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from anonlab import cli, directory, ntor_experiment, telescoping

ROOT = Path(__file__).resolve().parents[1]


class AegisBrandingTests(unittest.TestCase):
    def test_cli_uses_aegis_as_canonical_program_name(self) -> None:
        self.assertEqual(cli.build_parser().prog, "aegis")

    def test_simulator_output_uses_current_brand(self) -> None:
        stdout = io.StringIO()
        with patch("sys.argv", ["aegis", "--duration", "1", "--request-rate", "1.4", "--seed", "7", "--bin-ms", "100"]):
            with contextlib.redirect_stdout(stdout):
                cli.main()
        import json
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["metadata"]["simulator"], "AEGIS Anonymous Encrypted Garlic-routed Internet Shield Research Lab")
        self.assertFalse(payload["metadata"]["is_live_network_test"])
        self.assertFalse(payload["metadata"]["is_security_proof"])

    def test_distribution_and_compatibility_scripts_are_declared(self) -> None:
        config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(config["project"]["name"], "aegis-anon-lab")
        scripts = config["project"]["scripts"]
        self.assertEqual(scripts["aegis"], "anonlab.cli:main")
        self.assertEqual(scripts["aegis-window-update-timer-bench"], "anonlab.window_update_timer_benchmark:main")
        self.assertEqual(scripts["rea-anon-lab"], "anonlab.cli:main")
        self.assertEqual(scripts["rea-anon-window-update-timer-bench"], "anonlab.window_update_timer_benchmark:main")


    def test_every_legacy_console_script_has_a_matching_aegis_alias(self) -> None:
        config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        scripts = config["project"]["scripts"]
        legacy_entries = {name: target for name, target in scripts.items() if name.startswith("rea-anon-")}
        self.assertGreaterEqual(len(legacy_entries), 18)
        for legacy_name, target in legacy_entries.items():
            suffix = legacy_name[len("rea-anon-"):]
            aegis_name = "aegis" if legacy_name == "rea-anon-lab" else f"aegis-{suffix}"
            self.assertEqual(scripts.get(aegis_name), target, f"missing/mismatched alias for {legacy_name}")


    def test_v025_experimental_components_are_declared(self) -> None:
        config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(config["project"]["version"], "0.26.0")
        scripts = config["project"]["scripts"]
        self.assertEqual(scripts["aegis-route-select"], "anonlab.route_selection:main")
        self.assertEqual(scripts["aegis-pir-demo"], "anonlab.pir:main")
        self.assertEqual(scripts["aegis-share-demo"], "anonlab.secret_sharing:main")
        self.assertEqual(scripts["aegis-pir-rpc-demo"], "anonlab.pir_rpc_demo:main")
        self.assertEqual(scripts["aegis-pir-rpc-tls-demo"], "anonlab.pir_rpc_tls_demo:main")

    def test_v1_protocol_domain_separation_is_preserved(self) -> None:
        # Branding must not silently change key derivation, AAD or relay identities.
        self.assertEqual(telescoping.LINK_CLIENT_DOMAIN, b"MALEBOLGE/link-auth/client/v1\x00")
        self.assertEqual(directory.PROTOCOL, "malebolge-lab-ntor-v1")
        self.assertIn(b"MALEBOLGE_AEAD_v1", ntor_experiment._MALEBOLGE_KDF_INFO)

    def test_brand_transition_documents_garlic_routing_status(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        transition = (ROOT / "docs" / "BRAND_TRANSITION.md").read_text(encoding="utf-8")
        self.assertIn("Anonymous Encrypted Garlic-routed Internet Shield", readme)
        self.assertIn("does **not** yet implement garlic routing", transition)
        self.assertIn("domain-separation strings", transition)


class NonClaimsAndReplayTests(unittest.TestCase):
    """Pin docs/NON-CLAIMS.md and anti-replay scope outside telescoping.

    Relay/telescoping link replay is covered by tests/test_telescoping.py
    and intentionally not duplicated here. Kept in this existing file to
    preserve the CI test-file inventory (26).
    """

    def _read(self, rel: str) -> str:
        return (ROOT / rel).read_text(encoding="utf-8")

    def test_non_claims_spec_and_ledger(self) -> None:
        doc = self._read("docs/NON-CLAIMS.md")
        for phrase in (
            "95% target was **not met (reprovada)**",
            "Joint privacy is not proven",
            "no implemented zero-knowledge proof, STARK or otherwise",
            "process-local and reset on restart",
            "Not production-ready",
            "random-guessing baseline of 1/N",
            "## Claims ledger",
            "| NC-3 | real ZK/STARK | not implemented |",
            "a claim absent from the ledger is not made",
        ):
            self.assertIn(phrase, doc)

    def test_code_still_disclaims_zk(self) -> None:
        self.assertIn('"uses_zero_knowledge_proofs": False', self._read("src/anonlab/pir.py"))
        self.assertIn('"uses_zero_knowledge_proofs": False', self._read("src/anonlab/route_selection.py"))
        self.assertIn("NOT a zero-knowledge proof, STARK or otherwise", self._read("src/anonlab/pir_commitment.py"))
        self.assertIn("not yet production-ready or independently audited", self._read("README.md"))

    def test_onion_guard_never_evicts_and_malformed_claims_take_no_slot(self) -> None:
        from anonlab.onion_protocol import CircuitReplayGuard
        guard = CircuitReplayGuard(max_circuits=2)
        for bad in (bytearray(16), "a" * 16, b"short", None):
            with self.assertRaises(ValueError):
                guard.claim(bad)  # type: ignore[arg-type]
        self.assertEqual(guard.count, 0)
        guard.claim(b"a" * 16)
        guard.claim(b"b" * 16)
        with self.assertRaisesRegex(ValueError, "fail closed"):
            guard.claim(b"c" * 16)
        with self.assertRaisesRegex(ValueError, "replayed"):
            guard.claim(b"a" * 16)
        self.assertEqual(guard.count, 2)

    def test_guards_reset_on_restart_is_the_documented_non_claim(self) -> None:
        from anonlab.onion_protocol import CircuitReplayGuard
        CircuitReplayGuard().claim(b"d" * 16)
        CircuitReplayGuard().claim(b"d" * 16)  # restart: no memory of it
        ntor_experiment.NtorReplayGuard().claim(b"i" * 20, bytes(32))
        ntor_experiment.NtorReplayGuard().claim(b"i" * 20, bytes(32))

    def test_ntor_guard_scope_without_eviction(self) -> None:
        guard = ntor_experiment.NtorReplayGuard(max_handshakes=2)
        guard.claim(b"i" * 20, bytes(32))
        with self.assertRaisesRegex(ValueError, "replayed"):
            guard.claim(b"i" * 20, bytes(32))
        guard.claim(b"j" * 20, bytes(32))  # distinct relay identity
        with self.assertRaisesRegex(ValueError, "fail closed"):
            guard.claim(b"k" * 20, bytes(32))
        with self.assertRaisesRegex(ValueError, "replayed"):
            guard.claim(b"i" * 20, bytes(32))
        fresh = ntor_experiment.NtorReplayGuard(max_handshakes=1)
        with self.assertRaises(ValueError):
            fresh.claim(bytearray(20), bytes(32))  # type: ignore[arg-type]
        self.assertEqual(fresh.count, 0)

    def test_durable_replay_survives_restart_and_overlap(self) -> None:
        # Issue #30 / NC-4 opt-in: state_path persists across instances
        # (restart) and overlapping guards (old/new process), fail-closed.
        from anonlab.onion_protocol import CircuitReplayGuard
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "onion-replay.log")
            g1 = CircuitReplayGuard(max_circuits=2, state_path=path)
            g1.claim(b"a" * 16)
            g2 = CircuitReplayGuard(max_circuits=2, state_path=path)  # overlap
            with self.assertRaisesRegex(ValueError, "replayed"):
                g2.claim(b"a" * 16)
            g2.claim(b"b" * 16)
            with self.assertRaisesRegex(ValueError, "fail closed"):
                g1.claim(b"c" * 16)  # capacity seen across instances
            g1.close(); g2.close()
            g3 = CircuitReplayGuard(max_circuits=2, state_path=path)  # restart
            self.assertEqual(g3.count, 2)
            with self.assertRaisesRegex(ValueError, "replayed"):
                g3.claim(b"a" * 16)
            g3.close()
            raw = pathlib.Path(path).read_bytes()
            self.assertNotIn(b"a" * 16, raw)  # hashes only, no raw ids
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_durable_ntor_replay_and_domain_separation(self) -> None:
        from anonlab.onion_protocol import CircuitReplayGuard
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "ntor-replay.log")
            g = ntor_experiment.NtorReplayGuard(max_handshakes=2, state_path=path)
            with self.assertRaises(ValueError):
                g.claim(bytearray(20), bytes(32))  # type: ignore[arg-type]
            self.assertEqual(g.count, 0)  # malformed takes no durable slot
            g.claim(b"i" * 20, bytes(32))
            g.close()
            g2 = ntor_experiment.NtorReplayGuard(max_handshakes=2, state_path=path)
            with self.assertRaisesRegex(ValueError, "replayed"):
                g2.claim(b"i" * 20, bytes(32))
            g2.claim(b"j" * 20, bytes(32))  # distinct relay identity
            g2.close()
            with self.assertRaisesRegex(ValueError, "corrupt"):
                CircuitReplayGuard(state_path=path)  # cross-domain sharing

    def test_durable_replay_corrupt_symlink_and_torn_fail_closed(self) -> None:
        from anonlab.onion_protocol import CircuitReplayGuard
        with tempfile.TemporaryDirectory() as td:
            for name, blob in (("garbage", b"junk\n"),
                               ("torn", b"onion " + b"ab" * 32),  # no newline
                               ("dup", (b"onion " + b"ab" * 32 + b"\n") * 2),
                               ("oversize", b"x" * 10_000)):
                path = os.path.join(td, name)
                pathlib.Path(path).write_bytes(blob)
                with self.assertRaises(ValueError, msg=name):
                    CircuitReplayGuard(max_circuits=2, state_path=path)
            target = os.path.join(td, "target"); pathlib.Path(target).write_bytes(b"")
            link = os.path.join(td, "link"); os.symlink(target, link)
            with self.assertRaises(ValueError):
                CircuitReplayGuard(state_path=link)
            with self.assertRaises(ValueError):
                CircuitReplayGuard(state_path=os.path.join(td, "missing-dir", "x"))


if __name__ == "__main__":
    unittest.main()
