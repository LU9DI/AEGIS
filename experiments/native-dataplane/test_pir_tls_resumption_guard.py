"""Tests for the opt-in PIR TLS no-resumption guard (experiment).

Live loopback tests generate a throwaway self-signed certificate with the
openssl CLI into a temp dir; they are skipped if openssl is unavailable.
They prove local stack behaviour only -- no WAN/anonymity claim.
"""

from __future__ import annotations

import os
import shutil
import ssl
import subprocess
import tempfile
import unittest

from pir_tls_resumption_guard import (
    ResumptionPolicyError,
    harden_server_context,
    linkability_model,
    probe_resumption,
    require_distinct_client_contexts,
    validate_no_resumption_server_context,
)

_CERT: str | None = None
_KEY: str | None = None
_TMP: tempfile.TemporaryDirectory | None = None


def setUpModule() -> None:
    global _CERT, _KEY, _TMP
    if shutil.which("openssl") is None:
        return
    _TMP = tempfile.TemporaryDirectory()
    _CERT = os.path.join(_TMP.name, "cert.pem")
    _KEY = os.path.join(_TMP.name, "key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", _KEY, "-out", _CERT, "-days", "1", "-nodes",
            "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )


def tearDownModule() -> None:
    if _TMP is not None:
        _TMP.cleanup()


def _server_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


class PolicyValidationTests(unittest.TestCase):
    def test_default_context_fails_closed(self) -> None:
        with self.assertRaises(ResumptionPolicyError):
            validate_no_resumption_server_context(_server_context())

    def test_harden_then_validate_passes(self) -> None:
        context = _server_context()
        report = harden_server_context(context)
        self.assertEqual(report.minimum_version, "TLSv1_3")
        self.assertEqual(report.num_tickets, 0)
        self.assertTrue(report.no_ticket_option)
        validate_no_resumption_server_context(context)

    def test_tls12_floor_fails_even_with_no_ticket(self) -> None:
        # Residual measured live below: session-ID cache still resumes.
        context = _server_context()
        context.options |= ssl.OP_NO_TICKET
        if hasattr(context, "num_tickets"):
            context.num_tickets = 0
        with self.assertRaises(ResumptionPolicyError):
            validate_no_resumption_server_context(context)

    def test_ticket_issuance_fails(self) -> None:
        context = _server_context()
        harden_server_context(context)
        context.num_tickets = 2
        with self.assertRaises(ResumptionPolicyError):
            validate_no_resumption_server_context(context)

    def test_missing_no_ticket_option_fails(self) -> None:
        context = _server_context()
        harden_server_context(context)
        context.options &= ~ssl.OP_NO_TICKET
        with self.assertRaises(ResumptionPolicyError):
            validate_no_resumption_server_context(context)

    def test_client_context_rejected_as_server(self) -> None:
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with self.assertRaises(ResumptionPolicyError):
            harden_server_context(client)
        with self.assertRaises(ResumptionPolicyError):
            validate_no_resumption_server_context(client)

    def test_non_context_rejected(self) -> None:
        with self.assertRaises(ResumptionPolicyError):
            validate_no_resumption_server_context(object())  # type: ignore[arg-type]


class DistinctClientContextTests(unittest.TestCase):
    def test_shared_context_object_fails(self) -> None:
        context = ssl.create_default_context()
        with self.assertRaises(ResumptionPolicyError):
            require_distinct_client_contexts([context, context])

    def test_distinct_contexts_pass(self) -> None:
        require_distinct_client_contexts(
            [ssl.create_default_context(), ssl.create_default_context()]
        )


class LinkabilityModelTests(unittest.TestCase):
    def test_exact_counts(self) -> None:
        model = linkability_model([20] * 50)
        self.assertEqual(model["retrievals"], 1000)
        # 50 clients * C(20,2) = 50*190
        self.assertEqual(model["same_client_query_pairs_per_replica"], 9500)
        self.assertEqual(model["linked_pairs_ticket_reuse_per_replica"], 9500)
        self.assertEqual(model["linked_pairs_no_resumption_per_replica"], 0)
        self.assertEqual(
            model["cross_replica_share_pairs_if_ticket_key_shared"], 1000
        )
        self.assertEqual(model["cross_replica_share_pairs_no_resumption"], 0)

    def test_single_query_client_has_no_pairs(self) -> None:
        model = linkability_model([1, 0, 2])
        self.assertEqual(model["same_client_query_pairs_per_replica"], 1)

    def test_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            linkability_model([-1])
        with self.assertRaises(ValueError):
            linkability_model([1], replicas=0)


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI required")
class LiveLoopbackProbeTests(unittest.TestCase):
    def test_tls13_default_issues_ticket_and_resumes(self) -> None:
        result = probe_resumption(_CERT, _KEY, harden=False)
        first, second = result["connections"]
        self.assertEqual(first["version"], "TLSv1.3")
        self.assertTrue(first["has_ticket"])
        self.assertTrue(second["session_reused"])

    def test_tls13_hardened_no_ticket_no_resumption(self) -> None:
        result = probe_resumption(_CERT, _KEY, harden=True)
        first, second = result["connections"]
        self.assertEqual(first["version"], "TLSv1.3")
        self.assertFalse(first["has_ticket"])
        self.assertFalse(second["session_reused"])
        self.assertFalse(second["has_ticket"])

    def test_tls12_no_ticket_still_resumes_via_session_id_cache(self) -> None:
        # The residual that forces the TLS 1.3 floor in the policy.
        result = probe_resumption(_CERT, _KEY, harden=True, tls12_only=True)
        first, second = result["connections"]
        self.assertEqual(first["version"], "TLSv1.2")
        self.assertFalse(first["has_ticket"])
        self.assertTrue(second["session_reused"])


if __name__ == "__main__":
    unittest.main()
