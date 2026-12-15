import random, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_mpprs import (MpprsHintClient, HintMiss,
    EpochExhausted, mpprs_server_answers)

def make(ell=(0,1,1,1), n=1000, hints=3000, backups=200, seed=1):
    rng = random.Random(seed)
    records = [rng.randbytes(32) for _ in range(n)]
    c = MpprsHintClient(records, ell=ell, hints=hints,
        backups=backups, rng=random.Random(seed+1),
        allow_insecure_rng_for_testing=True)
    return records, c

class TestMpprs(unittest.TestCase):
    def test_exact_and_accounting_s4(self):
        records, c = make()
        self.assertEqual(c.download_records(), 6)
        self.assertEqual(c.server_xors(), 14)
        self.assertLessEqual(c.upload_bytes(), 40)
        rng = random.Random(9); answered = 0
        for _ in range(150):
            x = rng.randrange(len(records))
            try: p = c.begin_query(x)
            except HintMiss: continue
            ans = [mpprs_server_answers(c, s, p.sks[s-1])
                   for s in range(1, c.servers)]
            self.assertEqual(c.finish_query(p, ans), records[x])
            answered += 1
        self.assertGreater(answered, 100)

    def test_exact_s5(self):
        records, c = make(ell=(0,0,1,1,1))
        self.assertEqual(c.download_records(), 7)
        rng = random.Random(3); answered = 0
        for _ in range(100):
            x = rng.randrange(len(records))
            try: p = c.begin_query(x)
            except HintMiss: continue
            ans = [mpprs_server_answers(c, s, p.sks[s-1])
                   for s in range(1, c.servers)]
            self.assertEqual(c.finish_query(p, ans), records[x])
            answered += 1
        self.assertGreater(answered, 50)

    def test_miss_and_exhaustion_explicit(self):
        records, c = make(hints=1, backups=0)
        with self.assertRaises(EpochExhausted):
            c.begin_query(0)
        records, c = make(hints=1, backups=5)
        misses = 0
        for x in range(200):
            try: c.begin_query(x)
            except HintMiss: misses += 1
        self.assertGreater(misses, 150)

    def test_update(self):
        records, c = make()
        new = bytes([records[5][0] ^ 0xFF]) + records[5][1:]
        c.apply_update(5, records[5], new); records[5] = new
        ok = 0
        for _ in range(50):
            try: p = c.begin_query(5)
            except HintMiss: break
            ok += 1
            ans = [mpprs_server_answers(c, s, p.sks[s-1])
                   for s in range(1, c.servers)]
            self.assertEqual(c.finish_query(p, ans), new)
        self.assertGreater(ok, 0)

    def test_rng_guard(self):
        with self.assertRaises(ValueError):
            MpprsHintClient([b"x"*8]*16, ell=(0,1,1,1), hints=1,
                            backups=1, rng=random.Random(1))

if __name__ == "__main__":
    unittest.main()
