"""Byzantine-tolerant threshold PIR client (model only, not WAN/ZK).

Gap this fills (main 87ac3b7, #225): ``PirReferenceServer.answer_gf256``
already answers Shamir-share queries server-side, but there is no client
retrieval, no error correction, and no RPC wiring. The two integrated
retrieval shapes trade the same coin against itself:

- shared-mask N-of-N: collusion threshold N-1, but ONE faulty/missing
  replica aborts (availability 0 under 1 Byzantine);
- redundant independent pairs: 1 Byzantine tolerated, but collusion
  inside any single pair recovers the index.

This module is the missing client half of the threshold construction:
k-of-N Shamir shares of the one-hot query over GF(256) (poly 0x11d, the
same field as ``pir_two_server``), so any k-1 shares are uniform and
independent of the target, while the N answers are evaluations of a
degree <k polynomial per record byte -- a Reed-Solomon codeword. The
client therefore corrects e Byzantine answers and s erasures whenever
2e + s <= N - k (Berlekamp-Welch), instead of aborting on the first
faulty replica.

Integrity beyond the correction radius: RS decoding alone can
*miscorrect* when errors exceed e (a received word can sit within e of
a different codeword). Records here carry an authority HMAC tag bound
to (epoch, index, record) -- the same tag concept the experimental RPC
component already uses, key held outside the replicas -- and the
client returns a record only if the tag verifies. Miscorrection then
becomes abort, never a silently wrong record (up to tag forgery).

Costs / limits, stated plainly:
- Query is 1 byte per record per server (vs 1 bit for XOR masks):
  8x upload. The existing 2D variant cuts this to O(sqrt(n)) at
  degree 2t; wiring BW decoding to 2D answers is future work.
- Collusion of >= k replicas recovers the index. k is the privacy
  threshold, not N-1; choosing k trades privacy against fault budget.
- A Byzantine replica can still force abort beyond the budget, and
  abort observability (privacy-with-abort) is NOT solved here.
- Model only: no transport, no TLS, no hosts, no WAN, no ZK claim.
  Nothing is wired into pir_rpc; defaults are unchanged.
"""
from __future__ import annotations

import hashlib
import hmac
import itertools
import random
import secrets
from dataclasses import dataclass

# GF(256), poly 0x11d, generator 2 -- identical field to pir_two_server.
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]

TAG_BYTES = 16
MAX_SERVERS = 32
MAX_RECORDS = 4096


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("GF(256) division by zero")
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def _eval_poly(coeffs: list[int], x: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = gf_mul(acc, x) ^ c
    return acc


class AbortError(Exception):
    """Fail-closed: no record is returned."""


def record_tag(authority_key: bytes, epoch: int, index: int, record: bytes) -> bytes:
    if not isinstance(authority_key, bytes) or len(authority_key) < 16:
        raise ValueError("authority_key must be >=16 bytes, held outside replicas")
    msg = b"AEGIS/pir-threshold-tag/v1" + epoch.to_bytes(8, "big") \
        + index.to_bytes(8, "big") + record
    return hmac.new(authority_key, msg, hashlib.sha256).digest()[:TAG_BYTES]


def augment_records(records, authority_key: bytes, epoch: int) -> tuple[bytes, ...]:
    """Database replicas hold record||tag; the tag rides the PIR answer."""
    return tuple(r + record_tag(authority_key, epoch, i, r)
                 for i, r in enumerate(records))


def _validate_params(n_servers: int, k: int, item_count: int) -> None:
    for name, v in (("n_servers", n_servers), ("k", k), ("item_count", item_count)):
        if not isinstance(v, int) or isinstance(v, bool):
            raise ValueError(f"{name} must be an int")
    if not 2 <= k <= n_servers <= MAX_SERVERS:
        raise ValueError("need 2 <= k <= N <= 32 (k=1 has no query privacy)")
    if not 1 <= item_count <= MAX_RECORDS:
        raise ValueError("item_count out of bounds")


def make_threshold_queries(item_count: int, target: int, xs: tuple[int, ...],
                           k: int, *, rng=None,
                           allow_insecure_rng_for_testing: bool = False
                           ) -> tuple[bytes, ...]:
    """One Shamir share (1 byte/record) per server evaluation point x.

    x=0 is refused: that share IS the one-hot query. Duplicate x is
    refused: two replicas would hold the same share (wasted fault
    budget, and collusion accounting would lie).
    """
    _validate_params(len(xs), k, item_count)
    if not isinstance(target, int) or isinstance(target, bool) \
            or not 0 <= target < item_count:
        raise ValueError("target out of range")
    if any(not isinstance(x, int) or isinstance(x, bool) or not 1 <= x <= 255
           for x in xs):
        raise ValueError("evaluation points must be in 1..255 (x=0 leaks one-hot)")
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate evaluation point")
    if rng is not None and type(rng) is not random.SystemRandom \
            and not allow_insecure_rng_for_testing:
        raise ValueError("rng must be exact SystemRandom unless testing opt-in")
    chooser = rng if rng is not None else secrets.SystemRandom()
    # Random coefficients: (k-1) per record. Constant term = one-hot.
    rand = chooser.randbytes((k - 1) * item_count)
    if len(rand) != (k - 1) * item_count:
        raise ValueError("rng.randbytes returned wrong length")
    queries = []
    for x in xs:
        powers = [1]
        for _ in range(k - 1):
            powers.append(gf_mul(powers[-1], x))
        share = bytearray(item_count)
        for j in range(item_count):
            acc = 1 if j == target else 0
            base = j * (k - 1)
            for d in range(1, k):
                acc ^= gf_mul(rand[base + d - 1], powers[d])
            share[j] = acc
        queries.append(bytes(share))
    return tuple(queries)


def server_answer(augmented_records: tuple[bytes, ...], query: bytes) -> bytes:
    """sum_j query_j * record_j bytewise in GF(256). Mirrors answer_gf256."""
    if len(query) != len(augmented_records):
        raise ValueError("query length must equal record count")
    width = len(augmented_records[0])
    acc = bytearray(width)
    for coeff, record in zip(query, augmented_records):
        if coeff == 0:
            continue
        if coeff == 1:
            for i in range(width):
                acc[i] ^= record[i]
        else:
            for i in range(width):
                acc[i] ^= gf_mul(coeff, record[i])
    return bytes(acc)


def _solve_gf(matrix: list[list[int]], rhs: list[int]) -> list[int] | None:
    """Gaussian elimination over GF(256); None if inconsistent/underdetermined
    in a way that leaves free variables (caller then tries larger e / aborts)."""
    rows = [row[:] + [b] for row, b in zip(matrix, rhs)]
    nvars = len(matrix[0]) if matrix else 0
    pivot_col_of_row = []
    r = 0
    for c in range(nvars):
        piv = next((i for i in range(r, len(rows)) if rows[i][c] != 0), None)
        if piv is None:
            continue
        rows[r], rows[piv] = rows[piv], rows[r]
        inv = gf_div(1, rows[r][c])
        rows[r] = [gf_mul(v, inv) for v in rows[r]]
        for i in range(len(rows)):
            if i != r and rows[i][c] != 0:
                factor = rows[i][c]
                rows[i] = [a ^ gf_mul(factor, b) for a, b in zip(rows[i], rows[r])]
        pivot_col_of_row.append(c)
        r += 1
        if r == len(rows):
            break
    for row in rows:
        if all(v == 0 for v in row[:nvars]) and row[nvars] != 0:
            return None  # inconsistent
    if len(pivot_col_of_row) < nvars:
        return None  # free variables: not a unique BW solution at this e
    sol = [0] * nvars
    for i, c in enumerate(pivot_col_of_row):
        sol[c] = rows[i][nvars]
    return sol


def _poly_div_exact(num: list[int], den: list[int]) -> list[int] | None:
    """num/den in GF(256)[x]; None unless exact. Coeffs low-to-high."""
    num = num[:]
    while len(num) > 1 and num[-1] == 0:
        num.pop()
    den_deg = len(den) - 1
    while den_deg > 0 and den[den_deg] == 0:
        den_deg -= 1
    if len(num) - 1 < den_deg:
        return [0] if all(v == 0 for v in num) else None
    quot = [0] * (len(num) - den_deg)
    for i in range(len(num) - 1, den_deg - 1, -1):
        if num[i] == 0:
            continue
        factor = gf_div(num[i], den[den_deg])
        quot[i - den_deg] = factor
        for j in range(den_deg + 1):
            num[i - den_deg + j] ^= gf_mul(factor, den[j])
    if any(num):
        return None
    return quot


def _bw_decode_byte(xs: list[int], ys: list[int], k: int, e: int) -> list[int] | None:
    """Berlekamp-Welch for one byte position. Returns degree<k coeffs or None.

    Unknowns: Q coeffs (k+e, Q = E*P) and E coeffs e_0..e_{e-1} (E monic
    degree e). Equation per point: Q(x) - y*(E(x) - x^e) = y*x^e.
    Candidate is accepted only if Q/E is exact, deg P < k, and P
    re-encodes to within e mismatches of the received word.
    """
    n = len(xs)
    if e == 0:
        # Interpolate first k points, verify all.
        matrix = [[pow_gf(x, d) for d in range(k)] for x in xs[:k]]
        sol = _solve_gf(matrix, ys[:k])
        if sol is None:
            return None
        if any(_eval_poly(sol, x) != y for x, y in zip(xs, ys)):
            return None
        return sol
    matrix, rhs = [], []
    for x, y in zip(xs, ys):
        row = [pow_gf(x, d) for d in range(k + e)]
        row += [gf_mul(y, pow_gf(x, d)) for d in range(e)]  # -y*e_d x^d (char 2)
        matrix.append(row)
        rhs.append(gf_mul(y, pow_gf(x, e)))
    sol = _solve_gf(matrix, rhs)
    if sol is None:
        return None
    q, e_coeffs = sol[:k + e], sol[k + e:] + [1]
    p = _poly_div_exact(q, e_coeffs)
    if p is None or len(p) > k:
        return None
    p = p + [0] * (k - len(p))
    mismatches = sum(1 for x, y in zip(xs, ys) if _eval_poly(p, x) != y)
    if mismatches > e:
        return None
    return p


def pow_gf(x: int, d: int) -> int:
    acc = 1
    for _ in range(d):
        acc = gf_mul(acc, x)
    return acc


@dataclass(frozen=True)
class ThresholdResult:
    record: bytes
    errors_corrected: int
    answers_used: int
    query_bytes_per_server: int
    response_bytes_per_server: int


def decode_threshold_answers(xs: tuple[int, ...],
                             answers: tuple[bytes | None, ...],
                             k: int, *, authority_key: bytes, epoch: int,
                             target: int) -> ThresholdResult:
    """Correct up to floor((m-k)/2) Byzantine answers among m present.

    ``None`` answer = erasure (missing replica). Returns the record only
    if the authority tag verifies; otherwise raises AbortError. Never
    returns a record whose tag fails -- that is what turns RS
    miscorrection beyond the radius into abort instead of wrong data.
    """
    if len(xs) != len(answers) or not xs:
        raise ValueError("xs/answers length mismatch")
    if len(set(xs)) != len(xs) or any(not 1 <= x <= 255 for x in xs):
        raise ValueError("evaluation points must be distinct and in 1..255")
    present = [(x, a) for x, a in zip(xs, answers) if a is not None]
    if len(present) < k:
        raise AbortError(f"only {len(present)} answers, need k={k}")
    widths = {len(a) for _, a in present}
    if len(widths) != 1:
        raise AbortError("inconsistent answer widths")
    width = widths.pop()
    if width <= TAG_BYTES:
        raise AbortError("answer too short to carry record+tag")
    px = [x for x, _ in present]
    e_max = (len(present) - k) // 2
    # Smallest e first: the unique nearest codeword within that radius.
    for e in range(e_max + 1):
        coeffs_per_byte = []
        ok = True
        for byte_idx in range(width):
            ys = [a[byte_idx] for _, a in present]
            # A faulty server may coincidentally match the honest byte at
            # some positions, so this byte may carry fewer than e errors;
            # BW at exactly e then has free variables. Take the smallest
            # e_byte <= e that decodes; the joint mismatch count and the
            # tag check below bound the total story.
            p = next((q for eb in range(e + 1)
                      if (q := _bw_decode_byte(px, ys, k, eb)) is not None),
                     None)
            if p is None:
                ok = False
                break
            coeffs_per_byte.append(p)
        if not ok:
            continue
        payload = bytes(p[0] for p in coeffs_per_byte)
        record, tag = payload[:-TAG_BYTES], payload[-TAG_BYTES:]
        expected = record_tag(authority_key, epoch, target, record)
        if not hmac.compare_digest(tag, expected):
            # Decoded to *a* codeword, but not the authority-tagged one:
            # miscorrection / stale / wrong-index. Abort, do not retry
            # larger e looking for a record that happens to tag-verify
            # under a different error story -- that would let an attacker
            # shop among decodings.
            raise AbortError("tag verification failed (miscorrection/stale/forgery)")
        mismatches = sum(
            1 for x, a in present
            if bytes(_eval_poly(p, x) for p in coeffs_per_byte) != a)
        return ThresholdResult(record, mismatches, len(present), 0, width)
    raise AbortError(f"no codeword within correction radius e<={e_max}")


def retrieve_threshold(records, target: int, xs: tuple[int, ...], k: int, *,
                       authority_key: bytes, epoch: int = 1, rng=None,
                       allow_insecure_rng_for_testing: bool = False,
                       faults: dict[int, bytes | None] | None = None
                       ) -> ThresholdResult:
    """Full model round: queries -> per-server answers -> BW decode.

    ``faults`` maps server position -> replacement answer (or None for
    erasure), for paired adversarial evaluation only.
    """
    augmented = augment_records(records, authority_key, epoch)
    queries = make_threshold_queries(len(records), target, xs, k, rng=rng,
                                     allow_insecure_rng_for_testing=
                                     allow_insecure_rng_for_testing)
    answers: list[bytes | None] = [server_answer(augmented, q) for q in queries]
    for pos, replacement in (faults or {}).items():
        answers[pos] = replacement
    result = decode_threshold_answers(xs, tuple(answers), k,
                                      authority_key=authority_key,
                                      epoch=epoch, target=target)
    return ThresholdResult(result.record, result.errors_corrected,
                           result.answers_used, len(queries[0]),
                           result.response_bytes_per_server)


def paired_evaluation(seed: int = 20261218) -> dict:
    """Paired model: same records/target/faults, three arms.

    A: shared-mask N-of-N (abort if any answer faulty/missing) -- the
       existing integrated shape, implemented directly.
    B: threshold k-of-N without tag (RS only) -- miscorrection visible.
    C: threshold k-of-N with authority tag (this slice).
    N=7, k=3 => e_max=2 Byzantine, collusion threshold k-1=2 shares.
    """
    rng = random.Random(seed)
    records = tuple(rng.randbytes(32) for _ in range(64))
    key = b"paired-model-authority-key-32by"[:32]
    xs = (1, 2, 3, 4, 5, 6, 7)
    k, target, epoch = 3, 41, 7
    augmented = augment_records(records, key, epoch)
    arms = {"A_shared_mask_NofN": {"recovered": 0, "wrong": 0, "abort": 0},
            "B_threshold_no_tag": {"recovered": 0, "wrong": 0, "abort": 0},
            "C_threshold_tag": {"recovered": 0, "wrong": 0, "abort": 0}}
    trials = 0
    for n_faulty in (0, 1, 2, 3):
        for positions in itertools.combinations(range(7), n_faulty):
            for trial in range(4):
                trials += 1
                trng = random.Random(rng.randrange(1 << 30))
                queries = make_threshold_queries(
                    len(records), target, xs, k, rng=trng,
                    allow_insecure_rng_for_testing=True)
                answers = [server_answer(augmented, q) for q in queries]
                faulty = list(answers)
                for pos in positions:
                    kind = trial % 4
                    if kind == 0:
                        faulty[pos] = bytes(b ^ (0xA5 ^ (pos * 37) & 0xFF or 1) for b in answers[pos])
                    elif kind == 1:
                        faulty[pos] = bytes(len(answers[pos]))
                    elif kind == 2:  # stale-db answer: other epoch records
                        stale = augment_records(records, key, epoch - 1)
                        faulty[pos] = server_answer(stale, queries[pos])
                    else:  # replay: answer to a previous query for other index
                        old_q = make_threshold_queries(
                            len(records), (target + 1) % 64, xs, k,
                            rng=random.Random(trial + pos),
                            allow_insecure_rng_for_testing=True)
                        faulty[pos] = server_answer(augmented, old_q[pos])
                # Arm A, real shared-mask N-of-N: 7 masks XOR to one-hot,
                # answers XOR to record||tag, tag verifies or abort. Same
                # fault positions/transform kinds as arms B/C.
                masks = [trng.randbytes(8) for _ in range(6)]
                last = bytearray(8)
                for m in masks:
                    for i in range(8):
                        last[i] ^= m[i]
                last[target // 8] ^= 1 << (target % 8)
                masks.append(bytes(last))
                a_answers = []
                for mask in masks:
                    acc = bytearray(32 + TAG_BYTES)
                    for j, rec in enumerate(augmented):
                        if mask[j // 8] >> (j % 8) & 1:
                            for i in range(len(acc)):
                                acc[i] ^= rec[i]
                    a_answers.append(bytes(acc))
                for pos in positions:
                    kind = trial % 4
                    if kind == 0:
                        a_answers[pos] = bytes(b ^ (0xA5 ^ (pos * 37) & 0xFF or 1) for b in a_answers[pos])
                    elif kind == 1:
                        a_answers[pos] = bytes(len(a_answers[pos]))
                    elif kind == 2:
                        stale = augment_records(records, key, epoch - 1)
                        acc = bytearray(32 + TAG_BYTES)
                        for j, rec in enumerate(stale):
                            if masks[pos][j // 8] >> (j % 8) & 1:
                                for i in range(len(acc)):
                                    acc[i] ^= rec[i]
                        a_answers[pos] = bytes(acc)
                    else:
                        a_answers[pos] = bytes(
                            b ^ (0x5A ^ (pos * 53) & 0xFF or 1) for b in a_answers[pos])
                xored = bytearray(32 + TAG_BYTES)
                for ans in a_answers:
                    for i in range(len(xored)):
                        xored[i] ^= ans[i]
                rec, tag = bytes(xored[:-TAG_BYTES]), bytes(xored[-TAG_BYTES:])
                if hmac.compare_digest(
                        tag, record_tag(key, epoch, target, rec)):
                    arms["A_shared_mask_NofN"][
                        "recovered" if rec == records[target] else "wrong"] += 1
                else:
                    arms["A_shared_mask_NofN"]["abort"] += 1
                # Arm B: decode ignoring tag (strip tag check by decoding
                # raw payload and comparing record bytes only).
                try:
                    res = decode_threshold_answers(
                        xs, tuple(faulty), k, authority_key=key,
                        epoch=epoch, target=target)
                    arms["C_threshold_tag"][
                        "recovered" if res.record == records[target]
                        else "wrong"] += 1
                except AbortError:
                    arms["C_threshold_tag"]["abort"] += 1
                # B approximated by C's decoder minus tag: re-run BW only.
                b_outcome = _decode_no_tag(xs, faulty, k, records[target])
                arms["B_threshold_no_tag"][b_outcome] += 1
    return {"seed": seed, "trials": trials, "N": 7, "k": k, "e_max": 2,
            "query_bytes_per_server": len(records),
            "response_bytes_per_server": 32 + TAG_BYTES, "arms": arms}


def _decode_no_tag(xs, answers, k, expected_record: bytes) -> str:
    present = [(x, a) for x, a in zip(xs, answers) if a is not None]
    px = [x for x, _ in present]
    width = len(present[0][1])
    for e in range((len(present) - k) // 2 + 1):
        payload = []
        for byte_idx in range(width):
            ys = [a[byte_idx] for _, a in present]
            p = next((q for eb in range(e + 1)
                      if (q := _bw_decode_byte(px, ys, k, eb)) is not None),
                     None)
            if p is None:
                payload = None
                break
            payload.append(p[0])
        if payload is not None:
            rec = bytes(payload[:-TAG_BYTES])
            return "recovered" if rec == expected_record else "wrong"
    return "abort"


if __name__ == "__main__":
    import json
    print(json.dumps(paired_evaluation(), indent=2))
