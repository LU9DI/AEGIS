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

class TestConditionedPromotion(unittest.TestCase):
    def make_pol(self, promotion, backups=300, seed=3):
        rng = random.Random(seed)
        records = [rng.randbytes(32) for _ in range(1000)]
        c = MpprsHintClient(records, ell=(0, 1, 1, 1), hints=3000,
            backups=backups, rng=random.Random(seed + 1),
            allow_insecure_rng_for_testing=True,
            promotion=promotion)
        return records, c

    def run_queries(self, records, c, n=200, seed=9):
        rng = random.Random(seed); answered = 0
        for _ in range(n):
            x = rng.randrange(len(records))
            try: p = c.begin_query(x)
            except HintMiss: continue
            ans = [mpprs_server_answers(c, s, p.sks[s - 1])
                   for s in range(1, c.servers)]
            self.assertEqual(c.finish_query(p, ans), records[x])
            answered += 1
            if c.promotion != "unconditional" and \
                    p.hint_id in c.hint_origin:
                # conditioned promotion: new hint contains x
                self.assertEqual(c.hint_origin[p.hint_id], x)
                self.assertIn(x, c.hints[p.hint_id][2])
        return answered

    def test_conditioned_exact_and_contains_target(self):
        records, c = self.make_pol("conditioned")
        self.assertGreater(self.run_queries(records, c), 150)
        self.assertGreater(c.promotions, 150)

    def test_greedy_exact_update_and_fallback_counted(self):
        records, c = self.make_pol("greedy")
        self.assertGreater(self.run_queries(records, c), 150)
        old = records[7]; new = bytes([old[0] ^ 1]) + old[1:]
        c.apply_update(7, old, new); records[7] = new
        self.assertGreater(self.run_queries(records, c, 50, 11), 30)
        # starvation: empty the pool for a target, force fallback
        records2, c2 = self.make_pol("conditioned", backups=5)
        x = next(i for i in range(1000) if c2.pos[i])
        for b in list(c2.backup_pos[x]):
            for idx in c2.backups[b][2]:
                if idx < c2.n:
                    c2.backup_pos[idx].discard(b)
        before = c2.fallbacks
        p = c2.begin_query(x)
        ans = [mpprs_server_answers(c2, s, p.sks[s - 1])
               for s in range(1, c2.servers)]
        self.assertEqual(c2.finish_query(p, ans), records2[x])
        self.assertEqual(c2.fallbacks, before + 1)

    def test_invalid_promotion_rejected(self):
        with self.assertRaises(ValueError):
            self.make_pol("bogus")

class TestGreedyConsume(unittest.TestCase):
    def test_exact_no_conditioning(self):
        rng = random.Random(5)
        records = [rng.randbytes(32) for _ in range(1000)]
        c = MpprsHintClient(records, ell=(0, 1, 1, 1), hints=3000,
            backups=300, rng=random.Random(6),
            allow_insecure_rng_for_testing=True,
            promotion="greedy_consume")
        rng = random.Random(9); answered = 0
        for _ in range(200):
            x = rng.randrange(1000)
            try: p = c.begin_query(x)
            except HintMiss: continue
            ans = [mpprs_server_answers(c, s, p.sks[s - 1])
                   for s in range(1, c.servers)]
            self.assertEqual(c.finish_query(p, ans), records[x])
            answered += 1
        self.assertGreater(answered, 150)
        self.assertEqual(c.fallbacks, 0)
        self.assertEqual(c.hint_origin, {})
