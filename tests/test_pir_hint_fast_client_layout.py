"""Opt-in fast client layout: distribution-preserving only.

Exact retrieval, auth fail-closed, exhaustion, state parity,
batched-uniform sanity. See experiments/
AEGIS-PIR-CLIENT-LAYOUT-2026-12-15.md. Default remains off;
no wire/download/model change."""
import copy
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    AnswerAuthenticityError, BackupSwapHintClient, EpochExhausted,
    HintMiss, _batched_randbelow, bucket_answer)

N, C, REC = 400, 20, 32
M = N // C


def make(fast=True, backups=400, single_sided=True, auth=True):
    rng = random.Random(7)
    records = [rng.randbytes(REC) for _ in range(N)]
    client = BackupSwapHintClient(
        records, chunks=C, hints=300, backups=backups, servers=4,
        rng=random.Random(8), allow_insecure_rng_for_testing=True,
        single_sided=single_sided, authenticate_answers=auth,
        fast_client_layout=fast)
    return records, client


def answer(records, client, pending):
    return [tuple(bucket_answer(records, chunk_size=M, bucket=b)
                  for b in pair)
            for pair in client.server_buckets(pending)]


class FastClientLayoutTest(unittest.TestCase):
    def test_exact_single_and_double_sided(self):
        for single in (True, False):
            records, c = make(single_sided=single)
            done = 0
            for x in range(N):
                if done >= 150:
                    break
                try:
                    p = c.begin_query(x)
                except HintMiss:
                    continue
                # Junk coords in range; real coords are hint's.
                self.assertTrue(all(0 <= v < M for v in p.vector))
                for ch in p.real:
                    self.assertEqual(
                        p.vector[ch], c.hint_coord[p.hint_id][ch])
                self.assertEqual(
                    c.finish_query(p, answer(records, c, p)),
                    records[x])
                self.assertEqual(len(c._backup_sides),
                                 len(c.backups))
                done += 1
            self.assertEqual(done, 150)

    def test_auth_fail_closed_no_mutation(self):
        records, c = make()
        x = next(i for i in range(N) if c.pos[i])
        p = c.begin_query(x)
        before = (len(c.backups), len(c._backup_sides),
                  list(c.parity), copy.deepcopy(c.pos),
                  copy.deepcopy(c.hint_coord), c.queries)
        bad = [list(a) for a in answer(records, c, p)]
        for b in (0, 1):  # flip both: real bucket is one of them
            bad[0][b] = bytes([bad[0][b][0] ^ 1]) + bad[0][b][1:]
        with self.assertRaises(AnswerAuthenticityError):
            c.finish_query(p, [tuple(a) for a in bad])
        after = (len(c.backups), len(c._backup_sides),
                 list(c.parity), c.pos, c.hint_coord, c.queries)
        self.assertEqual(before, after)

    def test_exhaustion_and_state_parity(self):
        _, fast = make(backups=5)
        _, slow = make(fast=False, backups=5)
        self.assertEqual(fast.state_bytes(), slow.state_bytes())
        records, c = make(backups=2, single_sided=False)
        for _ in range(2):
            x = next(i for i in range(N) if c.pos[i])
            p = c.begin_query(x)
            c.finish_query(p, answer(records, c, p))
        x = next(i for i in range(N) if c.pos[i])
        with self.assertRaises(EpochExhausted):
            c.begin_query(x)

    def test_from_stream_fast(self):
        rng = random.Random(11)
        records = [rng.randbytes(REC) for _ in range(N)]
        c = BackupSwapHintClient.from_stream(
            iter(records), n=N, rec_len=REC, chunks=C, hints=300,
            backups=100, servers=4, rng=random.Random(12),
            allow_insecure_rng_for_testing=True, single_sided=True,
            authenticate_answers=True, fast_client_layout=True)
        done = 0
        for x in range(N):
            if done >= 50:
                break
            try:
                p = c.begin_query(x)
            except HintMiss:
                continue
            self.assertEqual(c.finish_query(p, answer(records, c, p)),
                             records[x])
            done += 1
        self.assertEqual(done, 50)

    def test_apply_update_fast(self):
        records, c = make()
        x = next(i for i in range(N) if c.pos[i])
        new = bytes([records[x][0] ^ 0xFF]) + records[x][1:]
        touched = c.apply_update(x, records[x], new)
        self.assertGreaterEqual(touched, 1)
        records[x] = new
        done = 0
        for y in range(N):
            if done >= 80:
                break
            try:
                p = c.begin_query(y)
            except HintMiss:
                continue
            self.assertEqual(
                c.finish_query(p, answer(records, c, p)),
                records[y])
            done += 1
        self.assertEqual(done, 80)

    def test_chunks_guard(self):
        records = [bytes(REC)] * (300 * 4)
        with self.assertRaises(ValueError):
            BackupSwapHintClient(
                records, chunks=300, hints=10, backups=10, servers=4,
                rng=random.Random(1),
                allow_insecure_rng_for_testing=True,
                fast_client_layout=True)

    def test_batched_randbelow_uniform(self):
        rng = random.Random(20261215)
        vals = _batched_randbelow(rng, 100, 20_000)
        self.assertTrue(all(0 <= v < 100 for v in vals))
        counts = [vals.count(v) for v in range(100)]
        # Expected 200, sd ~14; bounds are +-4.3 sd.
        self.assertTrue(all(140 <= n <= 260 for n in counts),
                        (min(counts), max(counts)))
        self.assertEqual(_batched_randbelow(rng, 1, 5), [0] * 5)
        vals = _batched_randbelow(rng, 64, 1_000)
        self.assertTrue(all(0 <= v < 64 for v in vals))


if __name__ == "__main__":
    unittest.main()
