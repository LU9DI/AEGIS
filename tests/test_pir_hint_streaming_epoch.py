"""Streaming epoch build, pre-registered
experiments/AEGIS-PIR-STREAMING-EPOCH-TOTAL-COST-2026-12-15.md."""
import random, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_backup_swap import BackupSwapHintClient, bucket_answer

def records(seed=1, n=1000, rec_len=32):
    rng = random.Random(seed)
    return [rng.randbytes(rec_len) for _ in range(n)]

def build(recs, stream, **kw):
    args = dict(chunks=20, hints=300, backups=200, servers=4,
                rng=random.Random(7),
                allow_insecure_rng_for_testing=True, **kw)
    if stream:
        return BackupSwapHintClient.from_stream(
            iter(recs), n=len(recs), rec_len=len(recs[0]), **args)
    return BackupSwapHintClient(recs, **args)

class StreamingEpochTest(unittest.TestCase):
    def test_equivalence_all_variants(self):
        recs = records()
        for kw in (dict(single_sided=True),
                   dict(single_sided=False),
                   dict(single_sided=True, authenticate_answers=True),
                   dict(single_sided=False, authenticate_answers=True)):
            a, b = build(recs, False, **kw), build(recs, True, **kw)
            self.assertEqual(a.hint_chunks, b.hint_chunks)
            self.assertEqual(a.hint_coord, b.hint_coord)
            self.assertEqual(a.parity, b.parity)
            self.assertEqual(a.backups, b.backups)
            self.assertEqual(a.pos, b.pos)
            self.assertEqual(a._record_hashes, b._record_hashes)
            self.assertEqual(a.state_bytes(), b.state_bytes())
            self.assertEqual(a._eligible, b._eligible)

    def test_streaming_queries_exact(self):
        recs = records()
        c = build(recs, True, single_sided=True,
                  authenticate_answers=True)
        for target in (0, 1, 500, 999):
            if not c.pos[target]:
                continue
            p = c.begin_query(target)
            answers = [tuple(bucket_answer(
                recs, chunk_size=c.chunk_size, bucket=bk)
                for bk in pair) for pair in c.server_buckets(p)]
            self.assertEqual(c.finish_query(p, answers), recs[target])

    def test_fail_closed(self):
        recs = records()
        base = dict(chunks=20, hints=10, backups=10, servers=4,
                    rng=random.Random(7),
                    allow_insecure_rng_for_testing=True)
        with self.assertRaises(ValueError):  # truncated
            BackupSwapHintClient.from_stream(
                iter(recs[:-1]), n=1000, rec_len=32, **base)
        with self.assertRaises(ValueError):  # extra
            BackupSwapHintClient.from_stream(
                iter(recs + [recs[0]]), n=1000, rec_len=32, **base)
        bad = recs[:500] + [b"x" * 31] + recs[501:]
        with self.assertRaises(ValueError):  # wrong length
            BackupSwapHintClient.from_stream(
                iter(bad), n=1000, rec_len=32, **base)
        with self.assertRaises(ValueError):  # geometry
            BackupSwapHintClient.from_stream(
                iter(recs), n=999, rec_len=32, **base)

if __name__ == "__main__":
    unittest.main()
