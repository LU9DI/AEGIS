"""Issue #30: PIR replay protection must survive process restarts.

A captured authenticated request must stay rejected after the endpoint
restarts (or an overlapping replacement process starts) while its signed
``issued_at`` is still inside the accepted skew window.
"""
from __future__ import annotations

import os
from pathlib import Path
import secrets
import stat
import tempfile
import unittest
from unittest import mock

import anonlab.pir_rpc as rpc
from anonlab.pir_rpc import AuthenticatedPirRpcServer, PirRpcProtocolError

RECORDS = tuple(bytes([i]) * 4 for i in range(32))


def _server(state_path=None, **kwargs):
    return AuthenticatedPirRpcServer(
        RECORDS, server_id="replica-a", shared_key=secrets.token_bytes(32),
        replay_state_path=state_path, **kwargs,
    )


def _accept_at(server, nonce, issued_at, wall, monotonic):
    with (
        mock.patch.object(rpc.time, "time", return_value=wall),
        mock.patch.object(rpc.time, "monotonic", return_value=monotonic),
    ):
        server._accept_nonce(nonce, issued_at)


class PirReplayPersistenceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state = Path(self._tmp.name) / "replay-state.json"

    def test_replay_after_restart_is_rejected(self):
        nonce = secrets.token_bytes(32)
        _accept_at(_server(self.state), nonce, 1_000, wall=1_000.0, monotonic=0.0)
        # New process/instance, same state file: captured request replays.
        restarted = _server(self.state)
        with self.assertRaises(PirRpcProtocolError):
            _accept_at(restarted, nonce, 1_000, wall=1_010.0, monotonic=5.0)

    def test_overlapping_instances_cannot_both_admit_same_nonce(self):
        nonce = secrets.token_bytes(32)
        old, new = _server(self.state), _server(self.state)
        _accept_at(old, nonce, 1_000, wall=1_000.0, monotonic=0.0)
        with self.assertRaises(PirRpcProtocolError):
            _accept_at(new, nonce, 1_000, wall=1_001.0, monotonic=1.0)
        # And the reverse direction for a nonce admitted by the new instance.
        other = secrets.token_bytes(32)
        _accept_at(new, other, 1_002, wall=1_002.0, monotonic=2.0)
        with self.assertRaises(PirRpcProtocolError):
            _accept_at(old, other, 1_002, wall=1_003.0, monotonic=3.0)

    def test_wall_clock_high_water_survives_restart(self):
        _accept_at(_server(self.state), secrets.token_bytes(32), 1_200,
                   wall=1_200.0, monotonic=0.0)
        restarted = _server(self.state)
        # Clock rolled back while the process was down: fail closed.
        with self.assertRaises(PirRpcProtocolError):
            _accept_at(restarted, secrets.token_bytes(32), 1_000,
                       wall=1_000.0, monotonic=10.0)

    def test_nonce_reusable_after_expiry_windows_pass_post_restart(self):
        nonce = secrets.token_bytes(32)
        _accept_at(_server(self.state), nonce, 1_000, wall=1_000.0, monotonic=0.0)
        with mock.patch.object(rpc.time, "monotonic", return_value=500.0):
            restarted = _server(self.state)
        # Well past wall expiry and any post-restart retention window.
        _accept_at(restarted, nonce, 1_400, wall=1_400.0, monotonic=1_000.0)

    def test_capacity_stays_bounded_and_fail_closed_after_restart(self):
        first = _server(self.state, replay_cache_capacity=1)
        victim = secrets.token_bytes(32)
        _accept_at(first, victim, 1_000, wall=1_000.0, monotonic=0.0)
        restarted = _server(self.state, replay_cache_capacity=1)
        with self.assertRaises(PirRpcProtocolError):
            _accept_at(restarted, secrets.token_bytes(32), 1_001,
                       wall=1_001.0, monotonic=1.0)
        with self.assertRaises(PirRpcProtocolError):
            _accept_at(restarted, victim, 1_000, wall=1_001.0, monotonic=1.0)

    def test_corrupt_state_fails_closed_at_startup(self):
        self.state.write_bytes(b"{not json")
        self.state.chmod(0o600)
        with self.assertRaises(ValueError):
            _server(self.state)

    def test_state_for_other_server_id_is_rejected(self):
        _accept_at(_server(self.state), secrets.token_bytes(32), 1_000,
                   wall=1_000.0, monotonic=0.0)
        with self.assertRaises(ValueError):
            AuthenticatedPirRpcServer(
                RECORDS, server_id="replica-b",
                shared_key=secrets.token_bytes(32), replay_state_path=self.state,
            )

    @unittest.skipUnless(os.name == "posix", "POSIX permissions/symlinks")
    def test_symlink_state_path_is_rejected_and_target_untouched(self):
        target = Path(self._tmp.name) / "target.json"
        target.write_bytes(b"untouched")
        self.state.symlink_to(target)
        with self.assertRaises(ValueError):
            _server(self.state)
        self.assertEqual(target.read_bytes(), b"untouched")

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_state_file_is_created_mode_0600(self):
        _accept_at(_server(self.state), secrets.token_bytes(32), 1_000,
                   wall=1_000.0, monotonic=0.0)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o600)

    @unittest.skipUnless(os.name == "posix", "fork-based race test")
    def test_concurrent_processes_admit_duplicate_nonce_exactly_once(self):
        import multiprocessing

        nonce = secrets.token_bytes(32)
        issued_at = int(rpc.time.time())
        barrier = multiprocessing.Barrier(2)
        results = multiprocessing.Queue()

        def worker():
            try:
                server = _server(self.state)
                barrier.wait(timeout=10)
                server._accept_nonce(nonce, issued_at)
                results.put("accepted")
            except PirRpcProtocolError:
                results.put("rejected")
            except BaseException as exc:  # surface unexpected failures
                results.put(f"error:{exc!r}")

        processes = [multiprocessing.Process(target=worker) for _ in range(2)]
        for process in processes:
            process.start()
        outcomes = sorted(results.get(timeout=15) for _ in processes)
        for process in processes:
            process.join(timeout=15)
        self.assertEqual(outcomes, ["accepted", "rejected"])

    def test_require_persistent_replay_state_without_path_is_rejected(self):
        with self.assertRaises(ValueError):
            _server(None, require_persistent_replay_state=True)


if __name__ == "__main__":
    unittest.main()
