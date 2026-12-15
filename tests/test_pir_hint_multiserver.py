import random
import unittest

from anonlab.pir_hint_multiserver import (
    HintMiss, MultiServerHintClient, hint_server_answer)

N, C, REC = 400, 20, 32
M = N // C


def make_client(hints=300, pool=3, seed=7):
    rng = random.Random(seed)
    records = [rng.randbytes(REC) for _ in range(N)]
    client = MultiServerHintClient(
        records, chunks=C, hints=hints, pool_per_chunk=pool,
        rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True)
    return records, client


def run_query(records, client, target):
    pending = client.begin_query(target)
    per = C // client.servers
    answers = [hint_server_answer(
        records, chunk_size=M, first_chunk=s * per, vector=v)
        for s, v in enumerate(client.server_vectors(pending))]
    return client.finish_query(pending, answers)


class TestHintMultiserver(unittest.TestCase):
    def test_exact_self_refresh_long_run(self):
        records, client = make_client()
        rng = random.Random(99)
        pool_sizes = [len(p) for p in client.pool]
        exact = misses = 0
        for _ in range(3000):  # 10x hints: refresh must sustain epoch
            x = rng.randrange(N)
            try:
                got = run_query(records, client, x)
            except HintMiss:
                misses += 1
                continue
            self.assertEqual(got, records[x])
            exact += 1
        self.assertEqual([len(p) for p in client.pool], pool_sizes)
        self.assertLessEqual(misses, 3)  # <=0.1% pre-registered bound
        self.assertGreater(exact, 2990)

    def test_partition_and_vector_shape(self):
        records, client = make_client()
        pending = client.begin_query(123)
        vecs = client.server_vectors(pending)
        self.assertEqual(len(vecs), 4)
        self.assertTrue(all(len(v) == C // 4 for v in vecs))
        self.assertTrue(all(0 <= j < M for v in vecs for j in v))

    def test_update_delta_preserves_exactness(self):
        records, client = make_client()
        rng = random.Random(5)
        for _ in range(50):
            i = rng.randrange(N)
            new = rng.randbytes(REC)
            touched = client.apply_update(i, records[i], new)
            self.assertEqual(touched, len(client.pos[i]))
            records[i] = new
        for _ in range(500):
            x = rng.randrange(N)
            try:
                self.assertEqual(run_query(records, client, x),
                                 records[x])
            except HintMiss:
                pass

    def test_miss_is_explicit(self):
        records, client = make_client(hints=1, pool=1)
        uncovered = [i for i in range(N) if not client.pos[i]]
        self.assertTrue(uncovered)
        with self.assertRaises(HintMiss):
            client.begin_query(uncovered[0])
        self.assertEqual(client.misses, 1)

    def test_rng_guard_and_validation(self):
        records, _ = make_client()
        with self.assertRaises(ValueError):
            MultiServerHintClient(records, chunks=C, hints=10,
                                  pool_per_chunk=1,
                                  rng=random.Random(1))
        with self.assertRaises(ValueError):
            MultiServerHintClient(records, chunks=7, hints=10,
                                  pool_per_chunk=1,
                                  rng=random.Random(1),
                                  allow_insecure_rng_for_testing=True)

    def test_state_bytes_counts_pool(self):
        _, client = make_client(hints=300, pool=3)
        self.assertEqual(client.state_bytes(),
                         300 * REC + 300 * C * 4 + C * 3 * (REC + 4))


if __name__ == "__main__":
    unittest.main()
