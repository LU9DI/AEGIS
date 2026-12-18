import socket, unittest
import warm_dataplane as w


class WarmDataplaneTest(unittest.TestCase):
    def test_tamper_fail_closed(self):
        a, b = socket.socketpair()
        ca, cb = w._FrameConn(a), w._FrameConn(b)
        ca.send_frame(w.KEYS[0], 1, b"hello")
        seq, payload = cb.recv_frame(w.KEYS[0])
        self.assertEqual((seq, bytes(payload)), (1, b"hello"))
        # wrong key = tag mismatch, nothing delivered
        ca.send_frame(w.KEYS[1], 2, b"hello")
        with self.assertRaises(ConnectionError):
            cb.recv_frame(w.KEYS[0])
        a.close(); b.close()

    def test_oversize_fail_closed(self):
        a, b = socket.socketpair()
        cb = w._FrameConn(b)
        a.sendall(w.HDR.pack(w.MAX_PAYLOAD + 1, 1))
        with self.assertRaises(ConnectionError):
            cb.recv_frame(w.KEYS[0])
        a.close(); b.close()

    def test_small_run_shape_and_verdict(self):
        out = w.run(n_warm=6, n_cold=4, warmup=2)
        self.assertEqual(out["scope"],
                         "loopback_warm_pool_rehearsal_not_wan")
        self.assertEqual(len(out["cells"]), 8)
        for cell in out["cells"].values():
            for key in ("surface_ms", "aegis_ms", "overhead_ms",
                        "loopback_ratio", "wan80_model_ratio"):
                self.assertIn("p50", cell[key])
                self.assertIn("p95", cell[key])
                self.assertIn("p99", cell[key])
        self.assertEqual(out["verdict"]["errors"], 0)
        self.assertIn("pooling_correlation_risk", out)
        self.assertEqual(len(out["hop_timestamps"]), 3)


if __name__ == "__main__":
    unittest.main()
