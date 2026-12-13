"""Empirical PIR leakage probe: size / scanned-rows / access observables.

Pre-registered failure criterion (written before measuring): FAIL if, for a
single non-colluding server, the best deterministic guess of the requested
index from observables (query length, response length, rows touched =
popcount of the query) beats random guessing (1/n) over the exhaustive
mask space, or if query/response sizes vary with the index. Timing is
proxied by rows scanned (always n in answer_query); wall-clock is not
measured and no privacy claim is made. Colluding servers recover the
index by XOR -- that is asserted, not hidden.
"""
from __future__ import annotations
from collections import Counter
from anonlab.pir import answer_query, create_queries

def probe(record_count: int = 8, row: bytes = b"abcd") -> dict:
    records = [row] * record_count
    sizes, scanned = set(), set()
    correct = total = 0
    # Exhaustive masks via the testing hook; observable = popcount(query_a).
    # Best guess per observable value is scored against the true index.
    joint: Counter = Counter(); joint_b: Counter = Counter(); joint_both: Counter = Counter()
    for index in range(record_count):
        for mask in range(1 << record_count):
            pair = create_queries(record_count, index, _mask_value_for_testing=mask)
            sizes.add((len(pair.server_a), len(answer_query(pair.server_a, records))))
            scanned.add(record_count)
            oa=bin(int.from_bytes(pair.server_a, "little")).count("1")
            ob=bin(int.from_bytes(pair.server_b, "little")).count("1")
            joint[(oa, index)] += 1; joint_b[(ob, index)] += 1
            joint_both[((oa, ob), index)] += 1
            total += 1
    by_obs: dict[int, Counter] = {}
    for (obs, index), count in joint.items():
        by_obs.setdefault(obs, Counter())[index] += count
    correct = sum(max(c.values()) for c in by_obs.values())
    def acc(j):
        d={}
        for (o,i),c in j.items(): d.setdefault(o,Counter())[i]+=c
        return sum(max(c.values()) for c in d.values())/total
    return {
        "record_count": record_count,
        "sizes_constant": len(sizes) == 1,
        "rows_scanned": sorted(scanned),
        "best_guess_accuracy": correct / total,
        "server_b_best_guess_accuracy": acc(joint_b),
        "colluding_popcount_accuracy": acc(joint_both),
        "random_accuracy": 1 / record_count,
        "privacy_claim": False,
        "warning": "Single-server observables only; collusion/timing/network metadata not covered.",
    }

if __name__ == "__main__":
    print(probe())
