"""NC-4 relay wiring: opt-in durable replay state, fail-closed.

Default relays stay process-local (no durable claim, no 95%/ZK claim).
Adversarial: traversal, symlink, permissions, corruption, overlap,
restart, capacity, cross-domain sharing, guard/dir conflict.
"""
import os
import pathlib
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from anonlab.onion_protocol import CircuitReplayGuard
from anonlab.telescoping import LinkReplayGuard, RelayNode

PEER = b"p" * 20
NONCE = b"n" * 32


def _node(**kw):
    return RelayNode(os.urandom(20), X25519PrivateKey.generate(), **kw)


def _private_dir(td):
    d = pathlib.Path(td) / "state"
    d.mkdir(mode=0o700)
    return d


class RelayDurableStateTests(unittest.TestCase):
    def test_restart_and_overlap_reject_peer_and_ntor_replay(self):
        with tempfile.TemporaryDirectory() as td:
            d = _private_dir(td)
            a = _node(replay_state_dir=d)
            a.link_replay_guard.claim(PEER, NONCE)
            a.replay_guard.claim(b"i" * 20, bytes(32))
            b = _node(replay_state_dir=str(d))  # overlap old/new
            with self.assertRaisesRegex(ValueError, "replayed"):
                b.link_replay_guard.claim(PEER, NONCE)
            with self.assertRaisesRegex(ValueError, "replayed"):
                b.replay_guard.claim(b"i" * 20, bytes(32))
            b.link_replay_guard.claim(PEER, b"m" * 32)
            self.assertEqual(a.link_replay_guard.stats()["peer_tokens"], 2)  # overlap seen
            a.link_replay_guard.close(); a.replay_guard.close()
            b.link_replay_guard.close(); b.replay_guard.close()
            c = _node(replay_state_dir=d)  # restart
            with self.assertRaisesRegex(ValueError, "replayed"):
                c.link_replay_guard.claim(PEER, b"m" * 32)
            raw = (d / "link-replay.log").read_bytes()
            self.assertNotIn(NONCE, raw)  # hashes only
            self.assertEqual(os.stat(d / "link-replay.log").st_mode & 0o777, 0o600)
            c.link_replay_guard.close(); c.replay_guard.close()

    def test_default_relay_resets_and_anonymous_not_persisted(self):
        a, b = _node(), _node()  # default: process-local characterization
        a.link_replay_guard.claim(PEER, NONCE)
        b.link_replay_guard.claim(PEER, NONCE)  # reset: no durable claim
        with tempfile.TemporaryDirectory() as td:
            d = _private_dir(td)
            g1 = LinkReplayGuard(state_path=d / "link.log")
            g1.claim(bytes(20), NONCE, anonymous=True)
            g1.close()
            g2 = LinkReplayGuard(state_path=d / "link.log")
            g2.claim(bytes(20), NONCE, anonymous=True)  # mode-0 by design
            g2.close(); g2.close()  # idempotent, no in-memory downgrade
            with self.assertRaisesRegex(ValueError, "closed"):
                g2.claim(PEER, NONCE)

    def test_capacity_and_malformed_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            d = _private_dir(td)
            g = LinkReplayGuard(max_authentications=1, state_path=d / "l.log")
            with self.assertRaises(ValueError):
                g.claim(b"short", NONCE)
            self.assertEqual(len(g), 0)  # malformed takes no durable slot
            g.claim(PEER, NONCE, peer_retention_seconds=361.0)  # mode-2
            with self.assertRaisesRegex(ValueError, "fail closed"):
                g.claim(PEER, b"m" * 32)
            g.close()
            g2 = LinkReplayGuard(max_authentications=1, state_path=d / "l.log")
            with self.assertRaisesRegex(ValueError, "replayed"):
                g2.claim(PEER, NONCE)  # durable: no expiry shrink
            g2.close()

    def test_traversal_symlink_permissions_corruption(self):
        with tempfile.TemporaryDirectory() as td:
            d = _private_dir(td)
            for bad in ("relative/state", str(d / ".." / "state"),
                        str(pathlib.Path(td) / "missing")):
                with self.assertRaises(ValueError, msg=bad):
                    _node(replay_state_dir=bad)
            link = pathlib.Path(td) / "linkdir"
            link.symlink_to(d, target_is_directory=True)
            with self.assertRaises(ValueError):
                _node(replay_state_dir=link)
            with self.assertRaises(ValueError):  # symlinked parent component
                LinkReplayGuard(state_path=link / "x.log")
            with self.assertRaises(ValueError):  # traversal in guard path
                LinkReplayGuard(state_path=str(d / ".." / "x.log"))
            loose = pathlib.Path(td) / "loose"; loose.mkdir(mode=0o755)
            os.chmod(loose, 0o755)
            with self.assertRaisesRegex(ValueError, "0700"):
                _node(replay_state_dir=loose)
            # Pre-existing permissive/corrupt/cross-domain files: never
            # silently chmodded or trusted.
            for name, blob, mode in (
                    ("perm.log", b"", 0o644),
                    ("torn.log", b"link " + b"ab" * 32, 0o600),
                    ("dup.log", (b"link " + b"ab" * 32 + b"\n") * 2, 0o600),
                    ("fifo.log", None, None)):
                p = d / name
                if blob is None:
                    os.mkfifo(p, 0o600)
                else:
                    p.write_bytes(blob); os.chmod(p, mode)
                with self.assertRaises(ValueError, msg=name):
                    LinkReplayGuard(state_path=p)
            hard = d / "hard.log"; hard.write_bytes(b""); os.chmod(hard, 0o600)
            os.link(hard, d / "hard2.log")
            with self.assertRaises(ValueError):
                LinkReplayGuard(state_path=hard)
            g = LinkReplayGuard(state_path=d / "shared.log")
            g.claim(PEER, NONCE); g.close()
            with self.assertRaisesRegex(ValueError, "corrupt"):
                CircuitReplayGuard(state_path=d / "shared.log")

    def test_conflict_and_wrong_guard_type_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            d = _private_dir(td)
            with self.assertRaisesRegex(ValueError, "conflicts"):
                _node(replay_state_dir=d, link_replay_guard=LinkReplayGuard())
            with self.assertRaises(ValueError):
                _node(replay_guard=object())  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
