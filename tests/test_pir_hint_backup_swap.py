"""Backup-swap hint PIR: exactness, burn/promote, exhaustion,
update, and link+diff attack regression (fix for known leakage)."""
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]
                       / "experiments"))
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    BackupSwapHintClient, EpochExhausted, HintMiss, bucket_answer)
import bench_hint_leakage_zk as bench  # noqa: E402
from bench_hint_leakage_zk import LinkAdversary  # noqa: E402

N, C, REC = 400, 20, 32
M = N // C


def make(backups=3000, hints=300):
    rng = random.Random(7)
    records = [rng.randbytes(REC) for _ in range(N)]
    client = BackupSwapHintClient(
        records, chunks=C, hints=hints, backups=backups,
        rng=random.Random(8), allow_insecure_rng_for_testing=True)
    return records, client


def ask(records, client, x):
    p = client.begin_query(x)
    answers = [tuple(bucket_answer(records, chunk_size=M, bucket=b)
                     for b in pair)
               for pair in client.server_buckets(p)]
    return p, client.finish_query(p, answers)


class TestBackupSwap(unittest.TestCase):
    def test_exact_many_queries_and_attack_fails(self):
        records, client = make()
        rng = random.Random(9)
        adv = LinkAdversary(C, 0)
        old, bench.M = bench.M, M
        try:
            exact = answered = 0
            for _ in range(3000):
                x = rng.randrange(N)
                try:
                    p, got = ask(records, client, x)
                except HintMiss:
                    continue
                self.assertEqual(got, records[x])
                exact += adv.observe(p.vector) == x
                answered += 1
        finally:
            bench.M = old
        self.assertGreater(answered, 2900)
        self.assertLessEqual(exact / answered, 0.01)

    def test_epoch_exhaustion_explicit(self):
        records, client = make(backups=1)
        # find a covered target, consume the only backup
        x = next(i for i in range(N) if client.pos[i])
        ask(records, client, x)
        with self.assertRaises(EpochExhausted):
            client.begin_query(x)

    def test_update_then_query_exact(self):
        records, client = make()
        x = next(i for i in range(N) if client.pos[i])
        new = bytes([records[x][0] ^ 1]) + records[x][1:]
        client.apply_update(x, records[x], new)
        records[x] = new
        _, got = ask(records, client, x)
        self.assertEqual(got, new)

    def test_single_sided_exact_and_state(self):
        rng = random.Random(7)
        records = [rng.randbytes(REC) for _ in range(N)]
        kw = dict(chunks=C, hints=300, backups=3000,
                  allow_insecure_rng_for_testing=True)
        base = BackupSwapHintClient(records, rng=random.Random(8), **kw)
        single = BackupSwapHintClient(records, rng=random.Random(8),
                                      single_sided=True, **kw)
        self.assertLess(single.state_bytes(), 0.65 * base.state_bytes())
        rng = random.Random(9)
        adv = LinkAdversary(C, 0)
        old, bench.M = bench.M, M
        try:
            exact = answered = 0
            for _ in range(3000):
                x = rng.randrange(N)
                try:
                    p, got = ask(records, single, x)
                except (HintMiss, EpochExhausted):
                    continue
                self.assertEqual(got, records[x])
                exact += adv.observe(p.vector) == x
                answered += 1
        finally:
            bench.M = old
        self.assertGreater(answered, 2900)
        self.assertLessEqual(exact / answered, 0.01)

    def test_single_sided_update_exact(self):
        rng = random.Random(7)
        records = [rng.randbytes(REC) for _ in range(N)]
        client = BackupSwapHintClient(
            records, chunks=C, hints=300, backups=3000,
            rng=random.Random(8), allow_insecure_rng_for_testing=True,
            single_sided=True)
        x = next(i for i in range(N) if client.pos[i])
        new = bytes([records[x][0] ^ 1]) + records[x][1:]
        client.apply_update(x, records[x], new)
        records[x] = new
        _, got = ask(records, client, x)
        self.assertEqual(got, new)

    def test_rng_guard(self):
        records, _ = make(backups=0, hints=1)
        with self.assertRaises(ValueError):
            BackupSwapHintClient(records, chunks=C, hints=1,
                                 backups=0, rng=random.Random(1))

    def test_lazy_delta_double_update_and_promotion(self):
        # Update many records twice (incl. revert), then query a lot:
        # promoted hints must reflect accumulated deltas exactly.
        for single in (False, True):
            rng = random.Random(7)
            records = [rng.randbytes(REC) for _ in range(N)]
            client = BackupSwapHintClient(
                records, chunks=C, hints=300, backups=3000,
                rng=random.Random(8),
                allow_insecure_rng_for_testing=True,
                single_sided=single)
            orig = list(records)
            for i in range(0, N, 3):
                new = bytes([records[i][0] ^ 0xFF]) + records[i][1:]
                client.apply_update(i, records[i], new)
                records[i] = new
            for i in range(0, N, 6):  # revert half of those
                client.apply_update(i, records[i], orig[i])
                records[i] = orig[i]
            rng = random.Random(11)
            answered = 0
            for _ in range(2000):
                x = rng.randrange(N)
                try:
                    _, got = ask(records, client, x)
                except (HintMiss, EpochExhausted):
                    continue
                self.assertEqual(got, records[x])
                answered += 1
            self.assertGreater(answered, 1900)

    def test_single_sided_eligibility_exhaustion(self):
        records, client = make(backups=0)
        client.single_sided = True
        x = next(i for i in range(N) if client.pos[i])
        with self.assertRaises(EpochExhausted):
            client.begin_query(x)


if __name__ == "__main__":
    unittest.main()
