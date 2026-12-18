"""Adversarial tests for pir_threshold_byzantine (model, not WAN/ZK).

Run: python3 -m unittest test_pir_threshold_byzantine -v
(from experiments/native-dataplane; standalone, no src import, so the
recovered-source inventory pin is untouched.)
"""
from __future__ import annotations

import itertools
import random
import unittest
from collections import Counter

from pir_threshold_byzantine import (
    AbortError, _decode_no_tag, augment_records, decode_threshold_answers,
    make_threshold_queries, paired_evaluation, record_tag,
    retrieve_threshold, server_answer,
)

KEY = b"test-authority-key-32-bytes-long!!"[:32]
XS = (1, 2, 3, 4, 5, 6, 7)  # N=7, k=3 => e_max=2, collusion <=2 shares
K = 3


def records(n=64, width=32, seed=99):
    rng = random.Random(seed)
    return tuple(rng.randbytes(width) for _ in range(n))


class ThresholdByzantineTests(unittest.TestCase):
    def retrieve(self, recs, target, faults=None, xs=XS, k=K, seed=1):
        return retrieve_threshold(
            recs, target, xs, k, authority_key=KEY, epoch=7,
            rng=random.Random(seed), allow_insecure_rng_for_testing=True,
            faults=faults)

    def test_honest_all_indices(self):
        recs = records()
        for target in range(len(recs)):
            res = self.retrieve(recs, target, seed=target)
            self.assertEqual(res.record, recs[target])
            self.assertEqual(res.errors_corrected, 0)
            self.assertEqual(res.query_bytes_per_server, len(recs))

    def test_two_byzantine_every_position_pair_every_transform(self):
        recs = records()
        target = 41
        augmented = augment_records(recs, KEY, 7)
        queries = make_threshold_queries(
            len(recs), target, XS, K, rng=random.Random(5),
            allow_insecure_rng_for_testing=True)
        honest = [server_answer(augmented, q) for q in queries]
        stale = augment_records(recs, KEY, 6)
        transforms = [
            lambda pos: bytes(b ^ (0xA5 ^ pos * 37 & 0xFF or 1)
                              for b in honest[pos]),
            lambda pos: bytes(len(honest[pos])),
            lambda pos: server_answer(stale, queries[pos]),
            lambda pos: server_answer(  # answer for a different index
                augmented,
                make_threshold_queries(len(recs), target + 1, XS, K,
                                       rng=random.Random(pos),
                                       allow_insecure_rng_for_testing=True)[pos]),
            lambda pos: None,  # erasure counts half an error
        ]
        checked = 0
        for positions in itertools.combinations(range(7), 2):
            for ti, transform in enumerate(transforms):
                faults = {pos: transform(pos) for pos in positions}
                res = self.retrieve(recs, target, faults=faults, seed=5)
                self.assertEqual(res.record, recs[target],
                                 f"positions={positions} transform={ti}")
                checked += 1
        self.assertEqual(checked, 21 * 5)

    def test_error_erasure_mix_at_budget_edge(self):
        # 2e + s <= N-k = 4: 1 Byzantine + 2 erasures recovers;
        # 2 Byzantine + 1 erasure (2*2+1=5 > 4) must abort, not guess.
        recs = records()
        res = self.retrieve(recs, 3, faults={0: b"\xff" * 48, 1: None, 2: None})
        self.assertEqual(res.record, recs[3])
        with self.assertRaises(AbortError):
            self.retrieve(recs, 3,
                          faults={0: b"\xff" * 48, 1: b"\x00" * 48, 2: None})

    def test_coordinated_miscorrection_aborts_with_tag_wrong_without(self):
        # Attacker replaces 5 of 7 answers with a consistent codeword for
        # a DIFFERENT record: received word is within e=2 of the wrong
        # codeword. RS-only decoding returns the wrong record silently;
        # the authority tag turns it into abort. This is the case the
        # tag exists for -- random faults almost never miscorrect.
        recs = records()
        target, other = 10, 11
        augmented = augment_records(recs, KEY, 7)
        q_target = make_threshold_queries(len(recs), target, XS, K,
                                          rng=random.Random(3),
                                          allow_insecure_rng_for_testing=True)
        q_other = make_threshold_queries(len(recs), other, XS, K,
                                         rng=random.Random(4),
                                         allow_insecure_rng_for_testing=True)
        answers = [server_answer(augmented, q) for q in q_target]
        for pos in range(5):
            answers[pos] = server_answer(augmented, q_other[pos])
        self.assertEqual(_decode_no_tag(XS, answers, K, recs[target]), "wrong")
        with self.assertRaises(AbortError):
            decode_threshold_answers(XS, tuple(answers), K,
                                     authority_key=KEY, epoch=7, target=target)

    def test_three_random_byzantine_never_wrong_record(self):
        recs = records()
        for trial in range(30):
            rng = random.Random(trial)
            faults = {pos: rng.randbytes(48) for pos in (0, 3, 6)}
            try:
                res = self.retrieve(recs, 20, faults=faults, seed=trial)
                self.assertEqual(res.record, recs[20])
            except AbortError:
                pass

    def test_collusion_below_k_shares_uniform_exhaustive(self):
        # k=2: enumerate all random-coefficient vectors;
        # a single share's distribution must not depend on the target.
        class ExhaustiveRng(random.Random):
            def __init__(self, coeffs):
                super().__init__(0)
                self._coeffs = coeffs

            def randbytes(self, n):
                assert n == len(self._coeffs)
                return self._coeffs

        # Full enumeration, n=2 records, k=2: all 65536 coefficient
        # pairs; each single share value occurs exactly once, for
        # either target -- distribution independent of target.
        for target in range(2):
            dist = Counter()
            for coeffs_int in range(65536):
                q = make_threshold_queries(
                    2, target, (5, 9), 2,
                    rng=ExhaustiveRng(coeffs_int.to_bytes(2, "little")),
                    allow_insecure_rng_for_testing=True)
                dist[q[0]] += 1
            self.assertEqual(len(dist), 65536)
            self.assertEqual(set(dist.values()), {1})

    def test_k_shares_do_recover_index_boundary(self):
        # Honest boundary: k colluding replicas CAN recover. No claim past k-1.
        recs = records(16, 8)
        queries = make_threshold_queries(16, 9, XS, K, rng=random.Random(2),
                                         allow_insecure_rng_for_testing=True)
        # Interpolate each record's share polynomial at x=0 from k shares.
        from pir_threshold_byzantine import _bw_decode_byte
        one_hot = bytes(_bw_decode_byte(list(XS[:K]),
                                        [queries[s][j] for s in range(K)],
                                        K, 0)[0] for j in range(16))
        self.assertEqual(one_hot, bytes(1 if j == 9 else 0 for j in range(16)))

    def test_rejects_leaky_or_degenerate_parameters(self):
        recs = records(8, 8)
        with self.assertRaises(ValueError):  # x=0 share is the one-hot
            make_threshold_queries(8, 0, (0, 1, 2), 2)
        with self.assertRaises(ValueError):  # duplicate x
            make_threshold_queries(8, 0, (1, 1, 2), 2)
        with self.assertRaises(ValueError):  # k=1: no privacy
            make_threshold_queries(8, 0, (1, 2), 1)
        with self.assertRaises(ValueError):  # seeded rng on production path
            make_threshold_queries(8, 0, (1, 2, 3), 2, rng=random.Random(1))
        with self.assertRaises(ValueError):  # short authority key
            record_tag(b"short", 1, 0, b"x")
        with self.assertRaises(AbortError):  # fewer answers than k
            self.retrieve(recs, 0, faults={i: None for i in range(5)})

    def test_wrong_epoch_or_key_aborts(self):
        recs = records()
        augmented = augment_records(recs, KEY, 7)
        queries = make_threshold_queries(len(recs), 1, XS, K,
                                         rng=random.Random(8),
                                         allow_insecure_rng_for_testing=True)
        answers = tuple(server_answer(augmented, q) for q in queries)
        with self.assertRaises(AbortError):
            decode_threshold_answers(XS, answers, K, authority_key=KEY,
                                     epoch=8, target=1)
        with self.assertRaises(AbortError):
            decode_threshold_answers(XS, answers, K,
                                     authority_key=b"other-key-32-bytes-long-xxxxxx"[:32],
                                     epoch=7, target=1)

    def test_paired_evaluation_gate(self):
        out = paired_evaluation()
        arms = out["arms"]
        # Pre-registered: C recovers every <=2-fault trial (116), aborts
        # every 3-fault trial (140), never wrong; A recovers only honest.
        self.assertEqual(arms["C_threshold_tag"],
                         {"recovered": 116, "wrong": 0, "abort": 140})
        self.assertEqual(arms["A_shared_mask_NofN"]["recovered"], 4)
        self.assertEqual(arms["A_shared_mask_NofN"]["wrong"], 0)


if __name__ == "__main__":
    unittest.main()
