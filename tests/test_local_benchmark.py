from __future__ import annotations

import asyncio
import hashlib
import socket
import threading
import unittest

from anonlab.local_benchmark import run_local_benchmark


class LocalRelayBenchmarkTests(unittest.TestCase):
    def test_three_hop_loopback_chain_forwards_bytes_and_reports_limitations(self) -> None:
        result = asyncio.run(
            run_local_benchmark(
                hop_count=3,
                payload_bytes=128_000,
                trials=1,
                latency_samples=3,
                seed=123,
            )
        )
        self.assertEqual(result["topology"]["relay_count"], 3)
        self.assertFalse(result["is_anonymity_test"])
        self.assertTrue(result["results"]["integrity_verified"])
        self.assertGreater(result["results"]["rtt_p50_ms"], 0)
        self.assertGreater(result["results"]["echo_goodput_mbps_median"], 0)
        self.assertEqual(len(result["results"]["transfer_trials"]), 1)
        self.assertTrue(any("plaintext" in item for item in result["limitations"]))

    def test_invalid_hop_count_rejected(self) -> None:
        with self.assertRaises(ValueError):
            asyncio.run(run_local_benchmark(hop_count=0, payload_bytes=4096, trials=1, latency_samples=3))

    def test_pipeline_splice_relay_exact_and_loopback_only(self):
        """Cycles 1348-1367: splice pipeline relay attack."""
        from anonlab import relay
        # Non-loopback refused before binding.
        with self.assertRaises(ValueError):
            relay.run_pipeline_server(
                "0.0.0.0", 0, "127.0.0.1", 9)
        with self.assertRaises(ValueError):
            relay.run_pipeline_server(
                "127.0.0.1", 0, "192.0.2.1", 9)

        def free_port():
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                return sock.getsockname()[1]

        echo_port, relay_port = free_port(), free_port()
        echo = socket.socket()
        echo.setsockopt(
            socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        echo.bind(("127.0.0.1", echo_port))
        echo.listen(8)

        def echo_loop():
            while True:
                try:
                    conn, _ = echo.accept()
                except OSError:
                    return
                def handle(c=conn):
                    try:
                        while True:
                            data = c.recv(65536)
                            if not data:
                                break
                            c.sendall(data)
                    except OSError:
                        pass
                    finally:
                        c.close()
                threading.Thread(
                    target=handle, daemon=True).start()

        threading.Thread(target=echo_loop, daemon=True).start()
        threading.Thread(
            target=relay.run_pipeline_server,
            args=("127.0.0.1", relay_port,
                  "127.0.0.1", echo_port),
            daemon=True).start()
        payload = bytes(range(256)) * 1024  # 256 KiB
        client = None
        for _ in range(100):
            try:
                client = socket.create_connection(
                    ("127.0.0.1", relay_port), timeout=2)
                break
            except OSError:
                threading.Event().wait(0.05)
        self.assertIsNotNone(client)
        with client:
            sender = threading.Thread(
                target=client.sendall, args=(payload,))
            sender.start()
            got = bytearray()
            while len(got) < len(payload):
                chunk = client.recv(65536)
                self.assertTrue(chunk)
                got += chunk
            sender.join(timeout=5)
        self.assertEqual(
            hashlib.sha256(bytes(got)).hexdigest(),
            hashlib.sha256(payload).hexdigest())
        echo.close()


    def test_splice_pipe_gift_full_chunk_exact(self):
        """Cycles 1868-1887: F_GIFT full-chunk exactness."""
        from anonlab import relay
        if not relay.splice_available():
            self.skipTest("splice unavailable")
        src_a, src_b = socket.socketpair()
        dst_a, dst_b = socket.socketpair()
        # Two full chunks plus a partial tail.
        payload = bytes(range(256)) * 512 + b"tail"
        worker = threading.Thread(
            target=relay._splice_pipe,
            args=(src_b, dst_a), daemon=True)
        worker.start()
        sender = threading.Thread(
            target=src_a.sendall, args=(payload,),
            daemon=True)
        sender.start()
        got = bytearray()
        dst_b.settimeout(5)
        while len(got) < len(payload):
            chunk = dst_b.recv(65536)
            self.assertTrue(chunk)
            got += chunk
        sender.join(timeout=5)
        self.assertEqual(
            hashlib.sha256(bytes(got)).hexdigest(),
            hashlib.sha256(payload).hexdigest())
        for sock in (src_a, src_b, dst_a, dst_b):
            sock.close()

    def test_threaded_pipe_msg_more_exact(self):
        """Cycles 1508-1527: MSG_MORE fallback exactness."""
        from anonlab import relay
        src_a, src_b = socket.socketpair()
        dst_a, dst_b = socket.socketpair()
        payload = bytes(range(256)) * 512 + b"tail"
        worker = threading.Thread(
            target=relay._threaded_pipe,
            args=(src_b, dst_a), daemon=True)
        worker.start()
        sender = threading.Thread(
            target=src_a.sendall, args=(payload,),
            daemon=True)
        sender.start()
        got = bytearray()
        while len(got) < len(payload):
            chunk = dst_b.recv(65536)
            self.assertTrue(chunk)
            got += chunk
        sender.join(timeout=5)
        self.assertEqual(
            hashlib.sha256(bytes(got)).hexdigest(),
            hashlib.sha256(payload).hexdigest())
        for sock in (src_a, src_b, dst_a, dst_b):
            sock.close()


if __name__ == "__main__":
    unittest.main()
