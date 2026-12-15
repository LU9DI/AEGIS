"""Answer authenticity, pre-registered
experiments/AEGIS-PIR-ANSWER-AUTHENTICITY-2026-12-15.md."""
import copy, random, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_backup_swap import (
    AnswerAuthenticityError, BackupSwapHintClient, bucket_answer)
from anonlab.pir_hint_mpprs_cache import CachedHintClient

def make(auth=True, capacity=8, seed=1):
    rng = random.Random(seed)
    records = [rng.randbytes(32) for _ in range(1000)]
    c = BackupSwapHintClient(records, chunks=20, hints=2000,
        backups=500, servers=4, rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True, single_sided=True,
        authenticate_answers=auth)
    w = CachedHintClient(c, capacity=capacity,
        rng=random.Random(seed + 2),
        allow_insecure_rng_for_testing=True)
    return records, c, w

def answers(records, c, p, flip=None):
    # flip=(server, "real"|"junk", byte)
    out = []
    for s, pair in enumerate(c.server_buckets(p)):
        pair = [bytearray(bucket_answer(
            records, chunk_size=c.chunk_size, bucket=b))
            for b in pair]
        if flip and flip[0] == s:
            idx = (1 if p.bucket_flip[s] else 0) \
                if flip[1] == "real" else \
                (0 if p.bucket_flip[s] else 1)
            pair[idx][flip[2]] ^= 1
        out.append(tuple(bytes(b) for b in pair))
    return out

def snapshot(c):
    return (len(c.backups), copy.deepcopy(c.pos),
            list(c.parity), c.queries, copy.deepcopy(c.hint_coord))

class TestAnswerAuthenticity(unittest.TestCase):
    def test_honest_exact_and_state_priced(self):
        records, c, w = make()
        _, c0, _ = make(auth=False)
        self.assertEqual(c.state_bytes() - c0.state_bytes(),
                         32 * len(records))
        xs = [i for i in range(len(records)) if c.pos[i]][:50]
        for x in xs:
            p = c.begin_query(x)
            self.assertEqual(c.finish_query(
                p, answers(records, c, p)), records[x])

    def test_real_bucket_flip_detected_zero_mutation(self):
        records, c, w = make()
        x = next(i for i in range(len(records)) if c.pos[i])
        for s in range(4):
            p = c.begin_query(x)
            before = snapshot(c)
            with self.assertRaises(AnswerAuthenticityError):
                c.finish_query(p, answers(
                    records, c, p, flip=(s, "real", 0)))
            self.assertEqual(snapshot(c), before)
            # state semantics: honest finish still exact
            self.assertEqual(c.finish_query(
                p, answers(records, c, p)), records[x])

    def test_junk_bucket_flip_harmless(self):
        records, c, w = make()
        x = next(i for i in range(len(records)) if c.pos[i])
        for s in range(4):
            p = c.begin_query(x)
            self.assertEqual(c.finish_query(p, answers(
                records, c, p, flip=(s, "junk", 3))), records[x])

    def test_cache_tampered_real_not_cached_next_slot_ok(self):
        records, c, w = make()
        x = next(i for i in range(len(records)) if c.pos[i])
        p = w.begin_request(x)
        with self.assertRaises(AnswerAuthenticityError):
            w.finish_request(p, answers(
                records, c, p, flip=(0, "real", 1)))
        self.assertNotIn(x, w.cache)
        p = w.begin_request(x)  # pending cleared, not wedged
        self.assertEqual(w.finish_request(
            p, answers(records, c, p)), records[x])
        self.assertEqual(w.last_kind, "real")

    def test_cache_tampered_dummy_not_served_next_slot_ok(self):
        records, c, w = make()
        x = next(i for i in range(len(records)) if c.pos[i])
        p = w.begin_request(x)
        w.finish_request(p, answers(records, c, p))
        p = w.begin_request(x)
        self.assertEqual(w.last_kind, "dummy")
        with self.assertRaises(AnswerAuthenticityError):
            w.finish_request(p, answers(
                records, c, p, flip=(2, "real", 0)))
        p = w.begin_request(x)
        self.assertEqual(w.finish_request(
            p, answers(records, c, p)), records[x])

    def test_update_wrong_old_rejected_then_correct(self):
        records, c, w = make()
        x = next(i for i in range(len(records)) if c.pos[i])
        p = w.begin_request(x)
        w.finish_request(p, answers(records, c, p))
        new = bytes(b ^ 0xFF for b in records[x])
        before = snapshot(c)
        with self.assertRaises(AnswerAuthenticityError):
            w.apply_update(x, new, records[x])  # wrong old
        self.assertEqual(snapshot(c), before)
        self.assertIn(x, w.cache)  # not invalidated on failure
        w.apply_update(x, records[x], new)
        records[x] = new
        for kind in ("real", "dummy"):
            p = w.begin_request(x)
            self.assertEqual(w.last_kind, kind)
            self.assertEqual(w.finish_request(
                p, answers(records, c, p)), new)

    def test_flag_off_unchanged_no_detection(self):
        records, c, w = make(auth=False)
        x = next(i for i in range(len(records)) if c.pos[i])
        p = c.begin_query(x)
        got = c.finish_query(p, answers(
            records, c, p, flip=(0, "real", 0)))
        self.assertNotEqual(got, records[x])  # legacy behavior

if __name__ == "__main__":
    unittest.main()
