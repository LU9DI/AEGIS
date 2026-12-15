"""Small, transparent two-server information-theoretic PIR reference prototype.

Two servers hold identical fixed-length records and are assumed not to collude.
Each server receives an individually uniform random bitmask; XORing the two
masked-XOR answers yields the requested record. This is intentionally a small
reference algorithm, not an efficient single-server PIR, encrypted protocol, or
website-fetch implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import reduce
from itertools import compress, repeat
import math
from operator import getitem, xor
import secrets
from typing import Sequence
import random

MAX_RECORDS = 16384  # raised 2026-12-15 for 10k-entry two-node benchmark; DB byte cap still bounds memory/work
MAX_RECORD_BYTES = 1_048_576
MAX_DATABASE_BYTES = 64 * 1024 * 1024
# Threshold (k-of-N Shamir over GF(256), poly 0x11d) answer work cap:
# coefficients are one byte per record, so bound item_count*record_bytes.
MAX_THRESHOLD_WORK_BYTES = 16 * 1024 * 1024
# Cycles 1248-1267 benchmark attack: optional answer-block
# precomputation trades bounded memory for fewer record-sized
# XORs per answer. The cap is on estimated stored bytes;
# exceeding it refuses instead of silently ballooning memory.
MAX_PRECOMPUTE_BYTES = 64 * 1024 * 1024

_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _xor_bytes(left: bytes, right: bytes) -> bytes:
    """Bytewise XOR via big-int XOR (cycle 97).

    The generator form costs a Python iteration per byte --
    ~100ms at 256KiB under load against ~1ms here -- and
    record reconstruction pays it on every query. Lengths
    must match exactly; leading zero bytes are preserved
    by the explicit output length.
    """
    if len(left) != len(right):
        raise ValueError("XOR operands must have equal length")
    return (int.from_bytes(left, "little")
            ^ int.from_bytes(right, "little")).to_bytes(
                len(left), "little")


def gf256_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


_GF_TABLES: dict[int, bytes] = {}


def gf256_table(coeff: int) -> bytes:
    """Cached bytes.translate table scaling every byte by coeff."""
    table = _GF_TABLES.get(coeff)
    if table is None:
        table = _GF_TABLES[coeff] = bytes(gf256_mul(coeff, b) for b in range(256))
    return table


def gf256_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("GF(256) division by zero")
    if a == 0:
        return 0
    return _GF_EXP[(_GF_LOG[a] - _GF_LOG[b]) % 255]


def _mask_size(item_count: int) -> int:
    if not isinstance(item_count, int) or isinstance(item_count, bool) or not 1 <= item_count <= MAX_RECORDS:
        raise ValueError(f"item_count must be an integer in [1, {MAX_RECORDS}]")
    return (item_count + 7) // 8


def make_query_pair(
    item_count: int,
    target_index: int,
    *,
    rng: random.Random | random.SystemRandom | None = None,
    allow_insecure_rng_for_testing: bool = False,
) -> tuple[bytes, bytes]:
    """Create two fixed-size queries whose XOR is the target's one-hot mask.

    Pre-registered failure criterion (probe before this guard): FAIL if a
    seeded/predictable RNG is accepted on the production path -- measured
    repeat-query linkage 12/12 and known-seed index recovery 12/12 at n=12
    (random: 2**-12 linkage, 1/12 index guess), because q_b XOR the known
    mask is the one-hot target. Fail closed: only an exact OS-backed
    SystemRandom (no subclass overriding randbytes) is accepted unless the
    caller explicitly opts into insecure testing RNGs. The RPC path passes
    no RNG and always uses fresh SystemRandom masks. No privacy/ZK claim
    beyond the two-server non-collusion model.
    """
    if not isinstance(allow_insecure_rng_for_testing, bool):
        raise ValueError("allow_insecure_rng_for_testing must be a bool")
    if rng is not None and type(rng) is not random.SystemRandom \
            and not allow_insecure_rng_for_testing:
        raise ValueError(
            "rng must be an exact SystemRandom; seeded/predictable RNGs leak "
            "the index (pass allow_insecure_rng_for_testing=True only in tests)"
        )
    mask_size = _mask_size(item_count)
    if not isinstance(target_index, int) or isinstance(target_index, bool) or not 0 <= target_index < item_count:
        raise ValueError("target_index must be within the database")
    chooser = rng if rng is not None else secrets.SystemRandom()
    raw_mask = chooser.randbytes(mask_size)
    if not isinstance(raw_mask, bytes) or len(raw_mask) != mask_size:
        raise ValueError("rng.randbytes must return exactly mask_size bytes")
    return _pair_from_raw(item_count, target_index, raw_mask)


def _pair_from_raw(item_count: int, target_index: int,
                   raw_mask: bytes) -> tuple[bytes, bytes]:
    first = bytearray(raw_mask)
    remainder = item_count % 8
    if remainder:
        first[-1] &= (1 << remainder) - 1
    second = bytearray(first)
    second[target_index // 8] ^= 1 << (target_index % 8)
    return bytes(first), bytes(second)


class PirMaskPool:
    """Batch CSPRNG masks, single-use slices (cycles 1288-1307).

    Client/mask overhead attack: one secrets.token_bytes
    batch amortizes per-query RNG setup; each slice is
    handed out once, zeroed in the buffer after slicing,
    and the remainder is discarded (never reused) on
    refill. Slices of one CSPRNG stream are uniform and
    independent, so each mask keeps the same distribution
    as a fresh randbytes call. Bound: unused pooled masks
    are sensitive -- whoever reads the pool predicts future
    queries -- so the batch is capped and close() wipes it.
    No privacy claim beyond the two-server model."""

    def __init__(self, batch_bytes: int = 65_536):
        if not isinstance(batch_bytes, int) or isinstance(
                batch_bytes, bool) \
                or not 1024 <= batch_bytes <= 1_048_576:
            raise ValueError(
                "batch_bytes must be an integer in 1024..1048576")
        self._batch = batch_bytes
        self._buf = bytearray(secrets.token_bytes(batch_bytes))
        self._off = 0
        self._closed = False

    def next_mask(self, size: int) -> bytes:
        if self._closed:
            raise ValueError("mask pool is closed")
        if not isinstance(size, int) or isinstance(size, bool) \
                or not 1 <= size <= (MAX_RECORDS + 7) // 8:
            raise ValueError("mask size out of bounds")
        if self._off + size > len(self._buf):
            # Discard the remainder: never wrap/reuse slices.
            self._buf[:] = bytes(len(self._buf))
            self._buf = bytearray(
                secrets.token_bytes(self._batch))
            self._off = 0
        start = self._off
        self._off += size
        mask = bytes(self._buf[start:self._off])
        self._buf[start:self._off] = bytes(size)
        return mask

    def query_pair(self, item_count: int,
                   target_index: int) -> tuple[bytes, bytes]:
        mask_size = _mask_size(item_count)
        if not isinstance(target_index, int) or isinstance(
                target_index, bool) \
                or not 0 <= target_index < item_count:
            raise ValueError(
                "target_index must be within the database")
        return _pair_from_raw(
            item_count, target_index, self.next_mask(mask_size))

    def close(self) -> None:
        self._buf[:] = bytes(len(self._buf))
        self._off = len(self._buf)
        self._closed = True


# Mask byte -> its 8 selector bytes (0/1, LSB first) for compress().
_MASK_BIT_TABLE = tuple(
    bytes((byte >> bit) & 1 for bit in range(8)) for byte in range(256))
# Mask byte -> per-block subset selectors (LSB-first) for block widths
# 2 and 4; width 8 selectors are the mask bytes themselves.
_BLOCK_SELECTOR_TABLES = {
    2: tuple(bytes((byte >> shift) & 3 for shift in (0, 2, 4, 6))
             for byte in range(256)),
    4: tuple(bytes((byte & 15, byte >> 4)) for byte in range(256)),
}


def _validate_records(records: Sequence[bytes]) -> tuple[bytes, ...]:
    if not isinstance(records, (tuple, list)) or not records:
        raise ValueError("records must be a non-empty tuple or list")
    _mask_size(len(records))
    item_count = len(records)
    # Fast path: set(map(...)) scans in C. Any doubt falls through
    # to the loop below, preserving exact messages/index/precedence.
    if all(issubclass(kind, bytes) for kind in set(map(type, records))):
        lengths = set(map(len, records))
        if len(lengths) == 1:
            record_length = lengths.pop()
            if (1 <= record_length <= MAX_RECORD_BYTES
                    and item_count * record_length <= MAX_DATABASE_BYTES):
                return tuple(records)
    normalized: list[bytes] = []
    for index, item in enumerate(records):
        if not isinstance(item, bytes):
            raise ValueError(f"record {index} must be bytes")
        if not 1 <= len(item) <= MAX_RECORD_BYTES:
            raise ValueError(f"record {index} length must be within 1..{MAX_RECORD_BYTES} bytes")
        normalized.append(item)
    record_length = len(normalized[0])
    if any(len(item) != record_length for item in normalized):
        raise ValueError("all records must have the same fixed length")
    if item_count * record_length > MAX_DATABASE_BYTES:
        raise ValueError(f"database exceeds {MAX_DATABASE_BYTES} bytes")
    return tuple(normalized)


_NATIVE_LIB = None


def _alloc_native_table(size: int):
    """(keepalive, address) for the subset table.

    Best-effort anonymous mmap + MADV_HUGEPAGE: the table is tens of
    MiB of randomly-selected 1KiB rows, so TLB reach matters
    (measured 0.191 vs 0.217ms at N=10,000x1KiB, before prefetch).
    Any failure falls back to a plain ctypes buffer; correctness
    never depends on hugepages being granted."""
    import ctypes
    try:
        import mmap
        buf = mmap.mmap(-1, size, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        addr = ctypes.addressof((ctypes.c_char * size).from_buffer(buf))
        try:
            libc = ctypes.CDLL(None)
            libc.madvise(ctypes.c_void_p(addr),
                         ctypes.c_size_t(size), 14)  # MADV_HUGEPAGE
        except Exception:
            pass
        return buf, addr
    except Exception:
        buf = ctypes.create_string_buffer(size)
        return buf, ctypes.addressof(buf)


def _load_native_pir_lib():
    """Compile (once, cached by source hash) and load pir_native.c.

    Fail-closed: no compiler or a failed build raises RuntimeError
    and no fast path is enabled. The cache lives under the system
    temp dir; the .so is rebuilt whenever the shipped source
    changes. Only fixed argv is passed to the compiler."""
    global _NATIVE_LIB
    if _NATIVE_LIB is not None:
        return _NATIVE_LIB
    import ctypes
    import hashlib
    import os
    import shutil
    import subprocess
    import tempfile
    source = os.path.join(os.path.dirname(__file__), "pir_native.c")
    with open(source, "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()[:16]
    cache = os.path.join(
        tempfile.gettempdir(), f"aegis-pir-native-{digest}")
    os.makedirs(cache, exist_ok=True)
    lib_path = os.path.join(cache, "pir_native.so")
    if not os.path.exists(lib_path):
        compiler = None
        for candidate in (os.environ.get("CC"), "cc", "gcc", "clang"):
            if candidate and shutil.which(candidate):
                compiler = candidate
                break
        if compiler is None:
            raise RuntimeError(
                "native PIR answer needs a C compiler (cc/gcc/clang)")
        tmp_path = f"{lib_path}.{os.getpid()}.tmp"
        for flags in (["-O3", "-march=native"], ["-O3"]):
            proc = subprocess.run(
                [compiler, *flags, "-shared", "-fPIC",
                 "-o", tmp_path, source],
                capture_output=True, text=True, timeout=120)
            if proc.returncode == 0:
                break
        else:
            raise RuntimeError(
                f"native PIR build failed: {proc.stderr.strip()[:200]}")
        os.replace(tmp_path, lib_path)
    lib = ctypes.CDLL(lib_path)
    # Explicit pointer argtypes: without them ctypes truncates raw
    # addresses to C int and the native call segfaults.
    lib.aegis_pir_build_subsets.argtypes = (
        [ctypes.c_void_p] * 2 + [ctypes.c_int] * 4)
    lib.aegis_pir_answer_subset.argtypes = (
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p]
        + [ctypes.c_int] * 3)
    lib.aegis_pir_answer_subset_v2.argtypes = (
        lib.aegis_pir_answer_subset.argtypes)
    for name in ("aegis_pir_build_subsets", "aegis_pir_answer_subset",
                 "aegis_pir_answer_subset_v2"):
        getattr(lib, name).restype = None
    _NATIVE_LIB = lib
    return lib


class PirReferenceServer:
    """Stateless server side for the two-server PIR demo; never receives an index."""

    def __init__(self, records: Sequence[bytes]) -> None:
        validated = _validate_records(records)
        # Single representation: ints serve grouped GF(256) and mask XOR.
        # map() + native "little": XOR/GF(256) are bytewise, so the
        # internal endian never changes answer bytes.
        self._record_ints = tuple(
            map(int.from_bytes, validated, repeat("little")))
        self.item_count = len(validated)
        self.record_bytes = len(validated[0])
        self.query_bytes = _mask_size(self.item_count)
        self._gf_xtime_masks: tuple[int, int] | None = None
        self._block_xors: tuple[tuple[int, ...], ...] | None = None
        self._block_records = 0
        self._numpy_subsets = None  # (array, block_index, np module)
        self._native = None  # (lib, table_buf, blocks, width, words)
        import threading
        self._native_out = threading.local()

    def validate_query_mask(self, query_mask: bytes) -> None:
        """Side-effect-free query-shape check (issue #18).

        Admission layers (rate limiter, replay cache) must run this before
        reserving any capacity, so a malformed mask -- wrong length or bits
        set beyond the database size -- cannot burn a rate token or a
        replay-cache entry. ``answer`` re-validates through this same helper
        so the two checks can never drift apart.
        """
        if not isinstance(query_mask, bytes) or len(query_mask) != self.query_bytes:
            raise ValueError(f"query mask must be exactly {self.query_bytes} bytes")
        remainder = self.item_count % 8
        if remainder and query_mask[-1] & ~((1 << remainder) - 1):
            raise ValueError("query mask sets bits beyond the database size")

    def validate_gf256_query(self, coefficients: bytes) -> None:
        """Side-effect-free shape check for a threshold query: exactly one
        GF(256) coefficient per record, bounded total answer work."""
        if not isinstance(coefficients, bytes) or len(coefficients) != self.item_count:
            raise ValueError(
                f"threshold query must be exactly {self.item_count} bytes")
        if self.item_count * self.record_bytes > MAX_THRESHOLD_WORK_BYTES:
            raise ValueError("database exceeds threshold-answer work cap")

    @staticmethod
    def threshold_2d_dimensions(item_count: int) -> tuple[int, int]:
        """(rows, cols) grid for the 2D threshold query: rows=ceil(sqrt(n)),
        cols=ceil(n/rows), so a query is rows+cols = O(sqrt(n)) bytes."""
        _mask_size(item_count)
        rows = math.isqrt(item_count - 1) + 1
        return rows, (item_count + rows - 1) // rows

    def validate_gf256_2d_query(self, query: bytes) -> None:
        """Shape check for a 2D threshold query: row share || column share,
        exactly rows+cols bytes, same total-work cap as the 1D mode."""
        rows, cols = self.threshold_2d_dimensions(self.item_count)
        if not isinstance(query, bytes) or len(query) != rows + cols:
            raise ValueError(
                f"2D threshold query must be exactly {rows + cols} bytes")
        if self.item_count * self.record_bytes > MAX_THRESHOLD_WORK_BYTES:
            raise ValueError("database exceeds threshold-answer work cap")

    def answer_gf256_2d(self, query: bytes) -> bytes:
        """Linear answer sum_ij row_i * col_j * record_ij in GF(256).

        With degree-t Shamir shares of the target row/column one-hots as
        row/col, each product is a degree-2t polynomial whose value at 0
        is the target one-hot, so any 2t+1 answers interpolate at x=0 to
        the target record; t or fewer shares are uniform in the model."""
        self.validate_gf256_2d_query(query)
        rows, cols = self.threshold_2d_dimensions(self.item_count)
        row, col = query[:rows], query[rows:]
        # Per-record coefficients row_i*col_j, truncated past item_count.
        coeffs = b"".join(
            col.translate(gf256_table(r)) for r in row)[:self.item_count]
        return self._gf256_linear_answer(coeffs)

    def _gf256_linear_answer_window4(self, coeffs: bytes) -> bytes:
        """Window-4 form of _gf256_linear_answer (cycle 108).

        Supersedes window-2 (cycle 107): grouping by nibble
        halves the per-item record-sized XORs (2 vs 4) at
        the same 10 bit-sliced xtime. With v a nibble window
        of a coefficient, sum over records with window v of
        v*record = A1 ^ xtime(A2) ^ xtime^2(A4) ^
        xtime^3(A8), Ab the XOR of groups whose v has bit b
        (v = sum of its bits times powers of x); Horner in
        x^4 combines hi/lo. Identical by distributivity."""
        masks = self._gf_xtime_masks
        if masks is None:
            masks = self._gf_xtime_masks = (
                int.from_bytes(b"\xfe" * self.record_bytes,
                               "little"),
                int.from_bytes(b"\x01" * self.record_bytes,
                               "little"))
        fe_mask, one_mask = masks

        def xtime(value: int) -> int:
            return ((value << 1) & fe_mask) ^ (
                ((value >> 7) & one_mask) * 0x1D)

        lo_groups = [0] * 16
        hi_groups = [0] * 16
        for coeff, record in zip(coeffs, self._record_ints):
            lo_groups[coeff & 15] ^= record
            hi_groups[coeff >> 4] ^= record

        def combine(g: list[int]) -> int:
            # Bit planes of the nibble, Horner in x.
            return (g[1] ^ g[3] ^ g[5] ^ g[7] ^ g[9] ^ g[11]
                    ^ g[13] ^ g[15]) ^ xtime(
                (g[2] ^ g[3] ^ g[6] ^ g[7] ^ g[10] ^ g[11]
                 ^ g[14] ^ g[15]) ^ xtime(
                    (g[4] ^ g[5] ^ g[6] ^ g[7] ^ g[12] ^ g[13]
                     ^ g[14] ^ g[15]) ^ xtime(
                        g[8] ^ g[9] ^ g[10] ^ g[11] ^ g[12]
                        ^ g[13] ^ g[14] ^ g[15])))

        acc = combine(hi_groups)
        for _ in range(4):
            acc = xtime(acc)
        return (acc ^ combine(lo_groups)).to_bytes(
            self.record_bytes, "little")

    def _gf256_linear_answer(self, coeffs: bytes) -> bytes:
        """sum_i coeff_i*record_i, grouping records by coefficient.

        Only <=255 nonzero GF(256) coefficients exist, so XOR same-
        coefficient records first and scale <=255 aggregates instead of
        translating every record (identical by distributivity)."""
        # Cycle 107: large-record/few-item shapes take the
        # window-4 path; the Python grouping loop there
        # loses when items are many and records small, so
        # the condition keeps this path for those shapes.
        if self.record_bytes >= 32768 \
                and self.record_bytes >= 64 * self.item_count:
            return self._gf256_linear_answer_window4(coeffs)
        # List indexed by coefficient: no hashing/dict.get per record.
        groups = [0] * 256
        # Branchless grouping: groups[0] accumulates coeff-0 records
        # and is ignored below; dropping the per-record branch and
        # zip strict check speeds the 4096-iteration loop.
        for coeff, record in zip(coeffs, self._record_ints):
            groups[coeff] ^= record
        # Nibble split: coeff = lo XOR (hi << 4) in GF(256), so combine
        # groups by nibble and scale <=30 aggregates instead of <=254
        # (identical by distributivity; scaling conversions dominate).
        lo_groups = [0] * 16
        hi_groups = [0] * 16
        for coeff in range(1, 256):
            aggregate = groups[coeff]
            if aggregate:
                lo_groups[coeff & 15] ^= aggregate
                hi_groups[coeff >> 4] ^= aggregate
        acc = lo_groups[1]
        for nibble in range(2, 16):
            aggregate = lo_groups[nibble]
            if aggregate:
                acc ^= int.from_bytes(
                    aggregate.to_bytes(self.record_bytes, "little").translate(
                        gf256_table(nibble)), "little")
        for nibble in range(1, 16):
            aggregate = hi_groups[nibble]
            if aggregate:
                acc ^= int.from_bytes(
                    aggregate.to_bytes(self.record_bytes, "little").translate(
                        gf256_table(nibble << 4)), "little")
        return acc.to_bytes(self.record_bytes, "little")

    def answer_gf256(self, coefficients: bytes) -> bytes:
        """Linear answer sum_i coeff_i * record_i in GF(256) (bytewise).

        With Shamir shares of the one-hot vector as coefficients, any k
        such answers interpolate at x=0 to the target record; fewer than
        k shares are uniform and independent of the target."""
        self.validate_gf256_query(coefficients)
        return self._gf256_linear_answer(coefficients)

    def precompute_answer_blocks(
            self, block_records: int = 4) -> int:
        """Precompute every subset XOR per block of records.

        Opt-in only (never called by default): answer() then
        XORs one precomputed value per block instead of one
        per selected record. Returns the estimated stored
        bytes; refuses above MAX_PRECOMPUTE_BYTES. This is a
        memory/time tradeoff on identical answers -- it does
        not change the query, the model, or any claim."""
        if not isinstance(block_records, int) or isinstance(
                block_records, bool) or block_records not in (2, 4, 8):
            raise ValueError("block_records must be 2, 4 or 8")
        blocks = (self.item_count + block_records - 1) // block_records
        estimated = blocks * (1 << block_records) * self.record_bytes
        if estimated > MAX_PRECOMPUTE_BYTES:
            raise ValueError(
                "precomputation exceeds memory cap "
                f"({estimated} > {MAX_PRECOMPUTE_BYTES} bytes)")
        built = []
        for base in range(0, self.item_count, block_records):
            chunk = self._record_ints[base:base + block_records]
            subsets = [0] * (1 << block_records)
            for mask in range(1, 1 << block_records):
                low = mask & -mask
                bit = low.bit_length() - 1
                subsets[mask] = subsets[mask ^ low] ^ (
                    chunk[bit] if bit < len(chunk) else 0)
            built.append(tuple(subsets))
        self._block_xors = tuple(built)
        self._block_records = block_records
        return estimated

    def precompute_numpy_blocks(self, block_records: int = 4) -> int:
        """Optional numpy-accelerated answer (2026-12-15 throughput slice).

        Pre-registered bar (before measurement): in the unchanged
        two-node bench fixture (N=10,000 x 1 KiB, 200 samples), the
        fast mode must reach >=1.5x the plain PIR mode's throughput
        in the same run, exact record every sample; the integral
        95%-of-direct bar is unchanged and reported separately.
        Same queries, wire bytes, answers and non-collusion model --
        only the server-side XOR reduction moves to a vectorized
        gather+reduce over precomputed 4-record subset XORs, so no
        per-record Python allocation. Opt-in, bounded by
        MAX_PRECOMPUTE_BYTES, requires the optional ``pir-fast``
        extra (numpy); without it this raises and answer() keeps
        the stdlib path. Returns estimated stored bytes."""
        if block_records != 4:
            raise ValueError("numpy fast answer supports block_records=4")
        if self._numpy_subsets is not None or self._native is not None:
            raise ValueError("a fast answer path is already enabled")
        try:
            import numpy as np
        except ImportError as exc:
            raise RuntimeError(
                "numpy fast answer needs the optional pir-fast extra"
            ) from exc
        blocks = (self.item_count + 3) // 4
        words = (self.record_bytes + 7) // 8
        estimated = blocks * 16 * words * 8
        if estimated > MAX_PRECOMPUTE_BYTES:
            raise ValueError(
                "precomputation exceeds memory cap "
                f"({estimated} > {MAX_PRECOMPUTE_BYTES} bytes)")
        padded = b"".join(
            value.to_bytes(self.record_bytes, "little")
            + bytes(words * 8 - self.record_bytes)
            for value in self._record_ints)
        padded += bytes((blocks * 4 - self.item_count) * words * 8)
        db = np.frombuffer(padded, dtype="<u8").reshape(blocks, 4, words)
        subsets = np.zeros((blocks, 16, words), dtype="<u8")
        for mask in range(1, 16):
            low = mask & -mask
            subsets[:, mask] = subsets[:, mask ^ low] ^ db[:, low.bit_length() - 1]
        # Flat-row layout (2026-12-15, second fast slice): store the
        # table as (blocks*16, words) plus per-block row offsets, so
        # answer() gathers with a single 1-D fancy index instead of
        # 2-D (block, selector) indexing. Same table bytes, same
        # answers; micro-bench (N=10,000x1KiB, shared CPU, 4 runs)
        # 1.19-1.31x the 2-D gather. Grouped-by-selector, uint8-view,
        # chunked, batch-8 and unpackbits variants were measured and
        # not integrated (slower or noise-level).
        self._numpy_subsets = (
            subsets.reshape(blocks * 16, words),
            np.arange(blocks, dtype=np.intp) * 16, np)
        return estimated

    def precompute_native_blocks(self, block_records: int = 5) -> int:
        """Optional native (C/ctypes) subset-XOR answer, opt-in only.

        Pre-registered bar (experiments/AEGIS-PIR-NATIVE-ANSWER-
        2026-12-15.md, written before measurement): in-process median
        >=2.0x the numpy flat-row answer on the unchanged fixture
        (N=10,000x1KiB, interleaved, byte-identical answers) AND
        two-node bench native throughput >=1.5x pir_fast_http in the
        same run; the integral 95%-of-direct bar is unchanged and
        reported separately. Width 5 is the widest whose table fits
        MAX_PRECOMPUTE_BYTES at that fixture (65,536,000 B); width 8
        (327.7 MB) is refused by the cap, not silently allowed.
        Same queries, wire, answers and non-collusion model; no
        ZK/verifiable/anonymity claim. The shipped pir_native.c is
        compiled locally with $CC/cc/gcc/clang (-O3 -march=native,
        falling back to plain -O3) into a per-user cache keyed by
        source hash; nothing is downloaded. Without a compiler this
        raises and answer() keeps the stdlib/numpy path. Returns
        estimated stored bytes."""
        if not isinstance(block_records, int) or isinstance(
                block_records, bool) or not 2 <= block_records <= 8:
            raise ValueError("block_records must be an integer in 2..8")
        if self._native is not None or self._numpy_subsets is not None:
            raise ValueError("a fast answer path is already enabled")
        blocks = (self.item_count + block_records - 1) // block_records
        words = (self.record_bytes + 7) // 8
        estimated = blocks * (1 << block_records) * words * 8
        if estimated > MAX_PRECOMPUTE_BYTES:
            raise ValueError(
                "precomputation exceeds memory cap "
                f"({estimated} > {MAX_PRECOMPUTE_BYTES} bytes)")
        lib = _load_native_pir_lib()
        import ctypes
        padded = b"".join(
            value.to_bytes(self.record_bytes, "little")
            + bytes(words * 8 - self.record_bytes)
            for value in self._record_ints)
        db = ctypes.create_string_buffer(padded, len(padded))
        table, table_addr = _alloc_native_table(estimated)
        lib.aegis_pir_build_subsets(
            db, table_addr, blocks, block_records, words,
            self.item_count)
        # Raw addresses: per-call ctypes buffer/bytes conversion cost
        # ~20us at this fixture, a tenth of the answer itself.
        self._native = (lib, table, blocks, block_records, words,
                        table_addr)
        return estimated

    def answer(self, query_mask: bytes) -> bytes:
        self.validate_query_mask(query_mask)
        if self._native is not None:
            lib, _table, blocks, width, words, table_addr = self._native
            import ctypes
            out = getattr(self._native_out, "buf", None)
            if out is None:
                out = self._native_out.buf = ctypes.create_string_buffer(
                    words * 8)
                self._native_out.addr = ctypes.addressof(out)
            # +8 padding bytes: the C bit reader may load past the
            # logical mask end for selectors beyond item_count.
            lib.aegis_pir_answer_subset_v2(
                table_addr, query_mask + bytes(8),
                self._native_out.addr, blocks, width, words)
            return ctypes.string_at(
                self._native_out.addr, self.record_bytes)
        if self._numpy_subsets is not None:
            subsets, block_offsets, np = self._numpy_subsets
            mask_bytes = np.frombuffer(query_mask, dtype=np.uint8)
            selectors = np.empty(len(mask_bytes) * 2, dtype=np.intp)
            selectors[0::2] = mask_bytes & 15
            selectors[1::2] = mask_bytes >> 4
            gathered = subsets[block_offsets
                               + selectors[:len(block_offsets)]]
            return np.bitwise_xor.reduce(
                gathered, axis=0).tobytes()[:self.record_bytes]
        if self._block_xors is not None:
            # Selector expansion in C (table join) + map/getitem +
            # reduce/xor in C loops instead of a per-block Python
            # loop (2026-12-15: block-4 loop was slower than the
            # plain path). Query bit i (LSB-first) is record i;
            # block width divides 8, so blocks never cross a mask
            # byte; map stops at the shorter block tuple.
            width = self._block_records
            if width == 8:
                selectors = query_mask
            else:
                selectors = b"".join(map(
                    _BLOCK_SELECTOR_TABLES[width].__getitem__,
                    query_mask))
            acc = reduce(xor, map(getitem, self._block_xors,
                                  selectors), 0)
            return acc.to_bytes(self.record_bytes, "little")
        # Expand mask to 0/1 selector bytes (C join over a 256-entry
        # table) and let compress/reduce select and XOR in C loops
        # instead of a per-record Python loop with div/mod bit tests.
        # Selector may exceed item_count; compress stops at the
        # shorter record tuple and validation rejects excess bits.
        bits = b"".join(map(_MASK_BIT_TABLE.__getitem__, query_mask))
        acc = reduce(xor, compress(self._record_ints, bits), 0)
        return acc.to_bytes(self.record_bytes, "little")


@dataclass(frozen=True, slots=True)
class PirTransfer:
    record: bytes
    query_bytes_per_server: int
    response_bytes_per_server: int
    server_count: int = 2


def retrieve_two_server_pir(
    server_a: PirReferenceServer,
    server_b: PirReferenceServer,
    target_index: int,
    *,
    rng: random.Random | random.SystemRandom | None = None,
    allow_insecure_rng_for_testing: bool = False,
    mask_pool: PirMaskPool | None = None,
) -> PirTransfer:
    """Retrieve a record from two replicated, non-colluding servers.

    Correctness requires the databases at A and B to be identical. The servers
    do not receive target_index; only the client uses it to make the masks.
    If servers collude, XORing their masks directly reveals the requested index.
    """
    if server_a is server_b:
        # One server receiving both masks XORs them and recovers the
        # target index: collusion by construction, not two replicas.
        raise ValueError("PIR replicas must be distinct servers")
    if server_a.item_count != server_b.item_count or server_a.record_bytes != server_b.record_bytes:
        raise ValueError("PIR replicas must have the same shape")
    if mask_pool is not None:
        if rng is not None:
            raise ValueError("pass rng or mask_pool, not both")
        if not isinstance(mask_pool, PirMaskPool):
            raise ValueError("mask_pool must be a PirMaskPool")
        query_a, query_b = mask_pool.query_pair(
            server_a.item_count, target_index)
    else:
        query_a, query_b = make_query_pair(
            server_a.item_count, target_index, rng=rng,
            allow_insecure_rng_for_testing=allow_insecure_rng_for_testing)
    response_a = server_a.answer(query_a)
    response_b = server_b.answer(query_b)
    record = _xor_bytes(response_a, response_b)
    return PirTransfer(
        record=record,
        query_bytes_per_server=len(query_a),
        response_bytes_per_server=len(response_a),
    )


def _require_shard_opt_in(declared_shard_opt_in: object) -> None:
    if declared_shard_opt_in is not True:
        raise ValueError(
            "sharded PIR leaks which shard is queried; it is "
            "opt-in only and requires "
            "declared_shard_opt_in=True")


def make_shard_server_pairs(
    records: Sequence[bytes],
    shard_size: int,
    *,
    declared_shard_opt_in: bool = False,
    precompute_block_records: int | None = None,
) -> tuple[tuple[PirReferenceServer, PirReferenceServer], ...]:
    """Split records into declared public shards (opt-in only).

    Cycles 1248-1267 benchmark attack: querying one shard of
    S records costs O(S) answer work instead of O(N), but the
    shard identity itself is visible to the replicas and to
    anyone who sees which shard pair is queried -- that leak
    is the declared tradeoff, so this is never the default
    and refuses without explicit declared_shard_opt_in=True.
    Within a shard the two-server non-collusion model is the
    same as retrieve_two_server_pir; no broader privacy or
    speed claim is made.

    Cycles 1268-1287: precompute_block_records optionally
    amortizes answer-block precomputation over the shard
    servers at construction (setup paid once, bounded by
    MAX_PRECOMPUTE_BYTES per server, identical answers).
    Smaller declared shards make larger blocks fit the cap;
    the shard leak above is unchanged."""
    _require_shard_opt_in(declared_shard_opt_in)
    validated = _validate_records(records)
    if not isinstance(shard_size, int) or isinstance(
            shard_size, bool) or not 1 <= shard_size <= len(validated):
        raise ValueError("shard_size must be within the database")
    pairs = tuple(
        (PirReferenceServer(validated[base:base + shard_size]),
         PirReferenceServer(validated[base:base + shard_size]))
        for base in range(0, len(validated), shard_size))
    if precompute_block_records is not None:
        for pair in pairs:
            for server in pair:
                server.precompute_answer_blocks(
                    precompute_block_records)
    return pairs


def _validate_shard_pairs(shard_pairs, shard_size: int) -> int:
    """Validate shard shapes once; return total record count."""
    if not isinstance(shard_pairs, (tuple, list)) or not shard_pairs:
        raise ValueError("shard_pairs must be a non-empty sequence")
    if not isinstance(shard_size, int) or isinstance(
            shard_size, bool) or shard_size < 1:
        raise ValueError("shard_size must be a positive integer")
    record_bytes = None
    for index, pair in enumerate(shard_pairs):
        if not isinstance(pair, (tuple, list)) or len(pair) != 2 \
                or not all(isinstance(server, PirReferenceServer)
                           for server in pair):
            raise ValueError("each shard must be a server pair")
        expected = shard_size if index < len(shard_pairs) - 1 \
            else pair[0].item_count
        if pair[0].item_count != expected \
                or pair[1].item_count != expected \
                or not 1 <= expected <= shard_size:
            raise ValueError("malformed shard shape")
        if record_bytes is None:
            record_bytes = pair[0].record_bytes
        if pair[0].record_bytes != record_bytes \
                or pair[1].record_bytes != record_bytes:
            raise ValueError("shards must share record_bytes")
    return shard_size * (len(shard_pairs) - 1) \
        + shard_pairs[-1][0].item_count


class PirShardPlan:
    """Declared shard pairs validated once (cycles 1288-1307).

    Client overhead attack: retrieve_two_server_pir_sharded
    revalidates every pair on every query -- O(shards)
    Python work that became the floor once shards shrank.
    A plan pays that validation once at construction and
    each retrieve() goes straight to the target shard.
    The shard leak and opt-in requirement are unchanged
    (never the default); the plan trusts its pairs after
    construction, so do not mutate/replace them behind it.
    No privacy/speed claim beyond the measured fixture."""

    def __init__(self, shard_pairs, *, shard_size: int,
                 declared_shard_opt_in: bool = False,
                 precompute_block_records: int | None = None):
        _require_shard_opt_in(declared_shard_opt_in)
        self._total = _validate_shard_pairs(
            shard_pairs, shard_size)
        self._pairs = tuple(
            (pair[0], pair[1]) for pair in shard_pairs)
        self._shard_size = shard_size
        self._precompute_bytes = 0
        if precompute_block_records is not None:
            # Cycles 1308-1327: opt-in answer-block
            # precomputation across the plan, with the
            # memory cap on the AGGREGATE over every shard
            # server (per-server caps alone would let 64
            # servers each spend the full cap). Estimate
            # and refuse BEFORE mutating any server, so a
            # refused plan leaves every pair untouched.
            if not isinstance(precompute_block_records, int) \
                    or isinstance(precompute_block_records, bool) \
                    or precompute_block_records not in (2, 4, 8):
                raise ValueError(
                    "precompute_block_records must be 2, 4 or 8")
            servers = [server for pair in self._pairs
                       for server in pair]
            if any(server._block_xors is not None
                   for server in servers):
                raise ValueError(
                    "shard servers already precomputed; "
                    "build the plan without precomputation")
            width = precompute_block_records
            estimated = sum(
                ((server.item_count + width - 1) // width)
                * (1 << width) * server.record_bytes
                for server in servers)
            if estimated > MAX_PRECOMPUTE_BYTES:
                raise ValueError(
                    "aggregate precomputation exceeds memory "
                    f"cap ({estimated} > "
                    f"{MAX_PRECOMPUTE_BYTES} bytes)")
            for server in servers:
                server.precompute_answer_blocks(width)
            self._precompute_bytes = estimated

    @property
    def total_records(self) -> int:
        return self._total

    @property
    def estimated_precompute_bytes(self) -> int:
        """Aggregate answer-block memory spent by this plan."""
        return self._precompute_bytes

    def retrieve(self, target_index: int, *,
                 rng: random.Random | random.SystemRandom
                 | None = None,
                 allow_insecure_rng_for_testing: bool = False,
                 mask_pool: PirMaskPool | None = None
                 ) -> PirTransfer:
        if not isinstance(target_index, int) or isinstance(
                target_index, bool) \
                or not 0 <= target_index < self._total:
            raise ValueError(
                "target_index must be within the database")
        server_a, server_b = self._pairs[
            target_index // self._shard_size]
        return retrieve_two_server_pir(
            server_a, server_b,
            target_index % self._shard_size, rng=rng,
            allow_insecure_rng_for_testing=(
                allow_insecure_rng_for_testing),
            mask_pool=mask_pool)

    def retrieve_covered(self, target_index: int, *,
                         cover_count: int | None = None,
                         rng: random.Random
                         | random.SystemRandom | None = None,
                         allow_insecure_rng_for_testing:
                         bool = False) -> PirTransfer:
        """Retrieve without revealing the shard in the
        query pattern (cycles 1328-1347 attack).

        Plain sharded retrieve queries exactly one pair,
        so anyone who sees which pair is queried learns
        the shard. Here cover_count pairs are queried --
        the target pair for real, the others with a valid
        query pair for a random dummy index whose answers
        are discarded -- in shuffled order, so the pattern
        shows only a cover set of that size (cover_count=
        all pairs shows no shard at all in the pattern).
        The price is cover_count times the shard answer
        work: full cover costs about a full-database PIR,
        which is the measured tradeoff, not a free win.
        Timing and A/B collusion are outside this model;
        no privacy claim beyond the two-server model.
        """
        if not isinstance(target_index, int) or isinstance(
                target_index, bool) \
                or not 0 <= target_index < self._total:
            raise ValueError(
                "target_index must be within the database")
        total_pairs = len(self._pairs)
        if cover_count is None:
            cover_count = total_pairs
        if not isinstance(cover_count, int) or isinstance(
                cover_count, bool) \
                or not 1 <= cover_count <= total_pairs:
            raise ValueError(
                "cover_count must be within the shard pairs")
        if not isinstance(allow_insecure_rng_for_testing,
                          bool):
            raise ValueError(
                "allow_insecure_rng_for_testing must be a bool")
        if rng is not None and type(rng) is not \
                random.SystemRandom \
                and not allow_insecure_rng_for_testing:
            raise ValueError(
                "rng must be an exact SystemRandom; "
                "seeded/predictable RNGs leak the index "
                "(pass allow_insecure_rng_for_testing=True "
                "only in tests)")
        chooser = rng if rng is not None \
            else secrets.SystemRandom()
        target_pair = target_index // self._shard_size
        others = [i for i in range(total_pairs)
                  if i != target_pair]
        cover = [target_pair] + chooser.sample(
            others, cover_count - 1)
        chooser.shuffle(cover)
        record = None
        query_bytes = response_bytes = 0
        for pair_index in cover:
            server_a, server_b = self._pairs[pair_index]
            if pair_index == target_pair:
                index = target_index % self._shard_size
            else:
                index = chooser.randrange(
                    server_a.item_count)
            query_a, query_b = make_query_pair(
                server_a.item_count, index, rng=rng,
                allow_insecure_rng_for_testing=(
                    allow_insecure_rng_for_testing))
            response_a = server_a.answer(query_a)
            response_b = server_b.answer(query_b)
            if pair_index == target_pair:
                record = _xor_bytes(response_a, response_b)
                query_bytes = len(query_a)
                response_bytes = len(response_a)
        return PirTransfer(
            record=record,
            query_bytes_per_server=query_bytes,
            response_bytes_per_server=response_bytes,
            server_count=2 * cover_count)


def retrieve_two_server_pir_sharded(
    shard_pairs: Sequence[
        tuple[PirReferenceServer, PirReferenceServer]],
    target_index: int,
    *,
    shard_size: int,
    declared_shard_opt_in: bool = False,
    rng: random.Random | random.SystemRandom | None = None,
    allow_insecure_rng_for_testing: bool = False,
    mask_pool: PirMaskPool | None = None,
) -> PirTransfer:
    """Retrieve via the target's declared shard (opt-in only).

    The chosen shard pair reveals the shard; see
    make_shard_server_pairs. Refuses without explicit
    declared_shard_opt_in=True, on malformed shard shapes,
    and on an out-of-range target. Validates on every call;
    PirShardPlan is the validate-once form."""
    return PirShardPlan(
        shard_pairs, shard_size=shard_size,
        declared_shard_opt_in=declared_shard_opt_in).retrieve(
            target_index, rng=rng,
            allow_insecure_rng_for_testing=(
                allow_insecure_rng_for_testing),
            mask_pool=mask_pool)


class PirCanaryError(ValueError):
    """A canary answer mismatched: fail closed, record withheld."""


@dataclass(frozen=True)
class PirCheckedTransfer:
    record: bytes
    canary_count: int
    query_count: int


def retrieve_two_server_pir_checked(
    server_a: PirReferenceServer,
    server_b: PirReferenceServer,
    target_index: int,
    canaries,
    *,
    rng: random.Random | random.SystemRandom | None = None,
    allow_insecure_rng_for_testing: bool = False,
) -> PirCheckedTransfer:
    """Two-server PIR with known-answer canary queries (detection, not proof).

    The client mixes one real query with ``len(canaries)`` queries to
    indices whose records it already knows from an authenticated source
    (e.g. a signed snapshot manifest), shuffles the batch, and withholds
    the record unless every canary reconstructs exactly. A wrong-length,
    omitted (zeroed) or flipped answer to any canary raises
    PirCanaryError instead of returning a possibly-corrupt record.

    Honest boundary: this is probabilistic detection, NOT verifiable PIR
    and NOT zero-knowledge. It only helps if canary indices are
    indistinguishable from the target to the servers; a server that
    knows the canary set can cheat solely on non-canary queries and is
    never caught, and aborting is itself observable (privacy-with-abort).
    Pre-registered threshold (2026-12-15, before measurement): with 7
    canaries and a server corrupting exactly 1 of the 8 indistinguishable
    queries uniformly, detection >= 80% over 800 seeded trials (theory
    7/8 = 87.5%); corrupting every answer detected 100/100; honest
    servers false-positive 0/200. Remote PIR stays disabled; the ZK /
    verifiable-linear-query construction choice remains open.
    """
    if server_a is server_b:
        raise ValueError("PIR replicas must be distinct servers")
    if server_a.item_count != server_b.item_count or \
            server_a.record_bytes != server_b.record_bytes:
        raise ValueError("PIR replicas must have the same shape")
    if not isinstance(allow_insecure_rng_for_testing, bool):
        raise ValueError("allow_insecure_rng_for_testing must be a bool")
    if rng is not None and type(rng) is not random.SystemRandom \
            and not allow_insecure_rng_for_testing:
        raise ValueError(
            "rng must be an exact SystemRandom; seeded/predictable RNGs "
            "leak the index (pass allow_insecure_rng_for_testing=True "
            "only in tests)")
    try:
        items = list(canaries.items())
    except AttributeError:
        raise ValueError("canaries must be a mapping index -> record") from None
    if not items:
        raise ValueError("at least one canary is required")
    seen = set()
    for index, expected in items:
        if not isinstance(index, int) or isinstance(index, bool) \
                or not 0 <= index < server_a.item_count:
            raise ValueError("canary index must be within the database")
        if index == target_index or index in seen:
            raise ValueError("canary indices must differ from target/each other")
        if not isinstance(expected, bytes) \
                or len(expected) != server_a.record_bytes:
            raise ValueError("canary record must be record_bytes long")
        seen.add(index)
    # (index, expected-or-None); None marks the real query.
    batch = [(target_index, None)] + items
    shuffler = rng if rng is not None else secrets.SystemRandom()
    shuffler.shuffle(batch)
    record = None
    for index, expected in batch:
        query_a, query_b = make_query_pair(
            server_a.item_count, index, rng=rng,
            allow_insecure_rng_for_testing=allow_insecure_rng_for_testing)
        try:
            recovered = _xor_bytes(server_a.answer(query_a),
                                   server_b.answer(query_b))
        except Exception as exc:
            raise PirCanaryError(
                "malformed/omitted PIR answer; record withheld") from exc
        if expected is None:
            record = recovered
        elif not secrets.compare_digest(recovered, expected):
            raise PirCanaryError(
                "canary answer mismatch; record withheld")
    return PirCheckedTransfer(record=record, canary_count=len(items),
                              query_count=len(batch))


# --- Merkle-bound records: deterministic result verification (2026-12-15) ---
# Each augmented record is record || sibling_0 || ... || sibling_{d-1}
# (d = ceil(log2(N)) Merkle siblings from AuthenticatedSnapshot; sides are
# derived from the index bits, so they are not stored). PIR retrieves the
# augmented record without revealing the index to either replica, and the
# client verifies the recovered record against an authenticated root.
# Honest boundary: this verifies the *result* (recovered bytes are exactly
# DB[index] under that root, up to SHA-256 collision resistance) -- any
# corruption of the recovered record or path is detected deterministically,
# unlike canary detection (probabilistic). It does NOT prove a replica
# computed its answer correctly, is NOT zero-knowledge, requires the root
# to be authenticated out of band (e.g. signed snapshot manifest), and
# aborting on mismatch is observable (privacy-with-abort). Cost:
# +32*d bytes per record, answer work scales with the larger record.
@dataclass(frozen=True)
class PirMerkleTransfer:
    record: bytes
    proof_bytes: int
    depth: int


def _merkle_depth(item_count: int) -> int:
    depth, width = 0, item_count
    while width > 1:
        depth += 1
        width = (width + 1) // 2
    return depth


def build_merkle_bound_records(records):
    """Return (augmented_records, root) for Merkle-checked PIR retrieval."""
    from anonlab.pir_commitment import AuthenticatedSnapshot
    validated = _validate_records(records)
    snapshot = AuthenticatedSnapshot.build(validated)
    augmented = tuple(
        record + b"".join(sib for _side, sib in snapshot.proof(i).siblings)
        for i, record in enumerate(validated))
    return augmented, snapshot.root


def retrieve_two_server_pir_merkle_checked(
    server_a, server_b, target_index, root, record_bytes, *,
    rng=None, allow_insecure_rng_for_testing=False,
) -> PirMerkleTransfer:
    """Two-server PIR over Merkle-bound records; fail closed on mismatch."""
    from anonlab.pir_commitment import InclusionProof, verify_inclusion
    if not isinstance(record_bytes, int) or isinstance(record_bytes, bool) \
            or record_bytes < 1:
        raise ValueError("record_bytes must be a positive int")
    depth = _merkle_depth(server_a.item_count)
    if server_a.record_bytes != record_bytes + 32 * depth:
        raise ValueError("servers must hold Merkle-bound records "
                         "(record_bytes + 32*depth)")
    transfer = retrieve_two_server_pir(
        server_a, server_b, target_index, rng=rng,
        allow_insecure_rng_for_testing=allow_insecure_rng_for_testing)
    record, path = transfer.record[:record_bytes], transfer.record[record_bytes:]
    siblings = tuple(
        ("left" if (target_index >> level) & 1 else "right",
         path[level * 32:(level + 1) * 32])
        for level in range(depth))
    proof = InclusionProof(target_index, server_a.item_count, record, siblings)
    if not verify_inclusion(root, proof):
        raise PirCanaryError(
            "Merkle verification failed; record withheld")
    return PirMerkleTransfer(record=record, proof_bytes=len(path), depth=depth)


class PirTransportError(RuntimeError):
    """Keep-alive PIR transport failed; connection is unusable after."""


class _KaConn:
    """One persistent HTTP/1.1 connection, strict response framing."""

    __slots__ = ("sock", "buf", "host_header")

    def __init__(self, host: str, port: int, timeout: float):
        import socket
        self.host_header = f"{host}:{port}"
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.setblocking(False)
        self.buf = bytearray()

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _ka_send_all(conns, payloads, deadline: float) -> None:
    import select
    import time
    pending = [(c, memoryview(p)) for c, p in zip(conns, payloads)]
    while pending:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise PirTransportError("keep-alive send timed out")
        _, writable, _ = select.select(
            [], [c.sock for c, _ in pending], [], remaining)
        ready = set(writable)
        nxt = []
        for conn, view in pending:
            if conn.sock in ready:
                sent = conn.sock.send(view)
                if sent == 0:
                    raise PirTransportError("connection closed on send")
                view = view[sent:]
            if view:
                nxt.append((conn, view))
        pending = nxt


def _ka_read_responses(conns, expected_len: int, deadline: float):
    """Read one exact-length 200 response per conn, in parallel.

    Fail closed on any framing deviation (status, Content-Length,
    Transfer-Encoding, trailing bytes): a desynced keep-alive stream
    must never be reused, and masks are never replayed on retry.
    """
    import select
    import time
    bodies: dict[int, bytes] = {}
    header_len: dict[int, int] = {}
    pending = list(range(len(conns)))
    for i in pending:
        if conns[i].buf:
            raise PirTransportError("unsolicited bytes on idle connection")
    while pending:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise PirTransportError("keep-alive read timed out")
        readable, _, _ = select.select(
            [conns[i].sock for i in pending], [], [], remaining)
        ready = set(readable)
        nxt = []
        for i in pending:
            conn = conns[i]
            if conn.sock in ready:
                chunk = conn.sock.recv(65536)
                if not chunk:
                    raise PirTransportError("connection closed by peer")
                conn.buf += chunk
            if i not in header_len:
                end = conn.buf.find(b"\r\n\r\n")
                if end < 0:
                    if len(conn.buf) > 8192:
                        raise PirTransportError("response headers too large")
                    nxt.append(i)
                    continue
                head = bytes(conn.buf[:end]).decode("latin-1")
                lines = head.split("\r\n")
                if not lines[0].startswith("HTTP/1.1 200"):
                    raise PirTransportError(
                        f"unexpected status line: {lines[0]!r}")
                lengths = [ln.split(":", 1)[1].strip() for ln in lines[1:]
                           if ln.lower().startswith("content-length:")]
                if len(lengths) != 1 or lengths[0] != str(expected_len):
                    raise PirTransportError(
                        f"Content-Length {lengths} != {expected_len}")
                if any(ln.lower().startswith("transfer-encoding:")
                       for ln in lines[1:]):
                    raise PirTransportError("Transfer-Encoding not accepted")
                header_len[i] = end + 4
            total = header_len[i] + expected_len
            if len(conn.buf) > total:
                raise PirTransportError("trailing bytes after response body")
            if len(conn.buf) < total:
                nxt.append(i)
            else:
                bodies[i] = bytes(conn.buf[header_len[i]:total])
                conn.buf.clear()
        pending = nxt
    return [bodies[i] for i in range(len(conns))]


class KeepAliveHttpConnection:
    """Single persistent HTTP/1.1 connection (baseline/utility).

    Same strict framing as the PIR client, so a direct-HTTP baseline
    measured through it pays the same transport cost class.
    """

    def __init__(self, host: str, port: int, *, timeout: float = 30.0):
        self._conn = _KaConn(host, port, timeout)
        self._timeout = timeout
        self._broken = False

    def request(self, method: str, path: str, body: bytes,
                expected_len: int) -> bytes:
        import time
        if self._broken:
            raise PirTransportError("connection already failed; not reused")
        head = (f"{method} {path} HTTP/1.1\r\n"
                f"Host: {self._conn.host_header}\r\n"
                f"Content-Length: {len(body)}\r\n\r\n").encode("latin-1")
        try:
            deadline = time.monotonic() + self._timeout
            _ka_send_all([self._conn], [head + body], deadline)
            return _ka_read_responses(
                [self._conn], expected_len, deadline)[0]
        except (PirTransportError, OSError) as exc:
            self._broken = True
            self._conn.close()
            if isinstance(exc, PirTransportError):
                raise
            raise PirTransportError(str(exc)) from exc

    def close(self) -> None:
        self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class PirKeepAliveClient:
    """Opt-in persistent-connection two-node PIR client.

    Removes per-request TCP connect/close, server thread spawn and
    client thread-pool wakeups: one reused HTTP/1.1 connection per
    node, both masks dispatched in parallel from one thread via
    select. Same masks/wire/answers/model as the per-request path.

    LIMITATION: a persistent connection links successive queries to
    one transport session (metadata), even though each mask is
    individually uniform. Deploy only over an already-anonymous
    persistent channel (e.g. a circuit) or with explicit acceptance
    of session linkage. No anonymity/ZK/verifiability claim. On any
    transport error both connections are closed and the client is
    unusable; masks are never silently replayed.
    """

    def __init__(self, endpoints, item_count: int, record_bytes: int,
                 *, path: str = "/pir", timeout: float = 30.0):
        endpoints = tuple(endpoints)
        if len(endpoints) != 2 or endpoints[0] == endpoints[1]:
            raise ValueError(
                "need two distinct replica endpoints; one endpoint "
                "receiving both masks recovers the target index")
        _mask_size(item_count)  # validates range/type
        if not isinstance(record_bytes, int) \
                or isinstance(record_bytes, bool) \
                or not 1 <= record_bytes <= MAX_RECORD_BYTES:
            raise ValueError("record_bytes out of range")
        self.item_count = item_count
        self.record_bytes = record_bytes
        self._path = path
        self._timeout = timeout
        self._conns = [_KaConn(host, port, timeout)
                       for host, port in endpoints]
        self._broken = False

    def fetch(self, target_index: int) -> bytes:
        import time
        if self._broken:
            raise PirTransportError("client already failed; not reused")
        query_a, query_b = make_query_pair(self.item_count, target_index)
        payloads = []
        for conn, query in zip(self._conns, (query_a, query_b)):
            head = (f"POST {self._path} HTTP/1.1\r\n"
                    f"Host: {conn.host_header}\r\n"
                    f"Content-Length: {len(query)}\r\n\r\n").encode("latin-1")
            payloads.append(head + query)
        try:
            deadline = time.monotonic() + self._timeout
            _ka_send_all(self._conns, payloads, deadline)
            ans_a, ans_b = _ka_read_responses(
                self._conns, self.record_bytes, deadline)
        except (PirTransportError, OSError) as exc:
            self._broken = True
            self.close()
            if isinstance(exc, PirTransportError):
                raise
            raise PirTransportError(str(exc)) from exc
        return _xor_bytes(ans_a, ans_b)

    def close(self) -> None:
        for conn in self._conns:
            conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# --- Framed transport (2026-12-15, pre-registered in
# experiments/AEGIS-PIR-FRAMED-2026-12-15.md) ---
# Fixed-size frames, no length field: header + payload whose size is
# fixed by configuration on both sides, so no peer-controlled length
# can drive allocation. Lab/opt-in only: NOT a pir_rpc replacement
# (no auth/encryption/MAC/nonce/rate-limit/TLS/hybrid envelope); run
# only inside an already anonymous + authenticated channel. A
# persistent connection links successive queries to one transport
# session (metadata), as with the keep-alive client.
PIR_FRAME_QUERY_HEADER = b"AP\x01\x01"   # magic, version 1, query
PIR_FRAME_ANSWER_HEADER = b"AP\x01\x02"  # magic, version 1, answer


def _framed_read_answers(conns, record_bytes: int, deadline: float,
                         count: int = 1):
    """Read `count` exact answer frames per conn, in parallel.

    Fail closed on any deviation. Returns one body per conn when
    count == 1, else a list of `count` bodies per conn.
    """
    import select
    import time
    frame = len(PIR_FRAME_ANSWER_HEADER) + record_bytes
    total = frame * count
    bodies: dict[int, list] = {}
    pending = list(range(len(conns)))
    for i in pending:
        if conns[i].buf:
            raise PirTransportError("unsolicited bytes on idle connection")
    while pending:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise PirTransportError("framed read timed out")
        readable, _, _ = select.select(
            [conns[i].sock for i in pending], [], [], remaining)
        ready = set(readable)
        nxt = []
        for i in pending:
            conn = conns[i]
            if conn.sock in ready:
                chunk = conn.sock.recv(total - len(conn.buf) + 1)
                if not chunk:
                    raise PirTransportError("connection closed by peer")
                conn.buf += chunk
            if len(conn.buf) > total:
                raise PirTransportError("trailing bytes after answer frame")
            if len(conn.buf) < total:
                nxt.append(i)
            else:
                frames = []
                for k in range(count):
                    off = k * frame
                    if bytes(conn.buf[off:off + 4]) \
                            != PIR_FRAME_ANSWER_HEADER:
                        raise PirTransportError("bad answer frame header")
                    frames.append(bytes(conn.buf[off + 4:off + frame]))
                bodies[i] = frames
                conn.buf.clear()
        pending = nxt
    if count == 1:
        return [bodies[i][0] for i in range(len(conns))]
    return [bodies[i] for i in range(len(conns))]


class PirFramedClient:
    """Opt-in persistent framed-transport two-node PIR client.

    Same masks/answers/model as the keep-alive client, minus HTTP
    parsing on both sides. On any transport error both connections
    are closed and the client is unusable; masks are never silently
    replayed. Session-linkage limitation in the module comment above
    applies; no anonymity/ZK/verifiability claim.
    """

    def __init__(self, endpoints, item_count: int, record_bytes: int,
                 *, timeout: float = 30.0,
                 mask_pool: PirMaskPool | None = None):
        endpoints = tuple(endpoints)
        if len(endpoints) != 2 or endpoints[0] == endpoints[1]:
            raise ValueError(
                "need two distinct replica endpoints; one endpoint "
                "receiving both masks recovers the target index")
        _mask_size(item_count)  # validates range/type
        if not isinstance(record_bytes, int) \
                or isinstance(record_bytes, bool) \
                or not 1 <= record_bytes <= MAX_RECORD_BYTES:
            raise ValueError("record_bytes out of range")
        if mask_pool is not None \
                and not isinstance(mask_pool, PirMaskPool):
            raise ValueError("mask_pool must be a PirMaskPool")
        self.item_count = item_count
        self.record_bytes = record_bytes
        self._timeout = timeout
        self._mask_pool = mask_pool  # caller-owned; not closed here
        self._conns = [_KaConn(host, port, timeout)
                       for host, port in endpoints]
        self._broken = False

    def fetch(self, target_index: int) -> bytes:
        import time
        if self._broken:
            raise PirTransportError("client already failed; not reused")
        if self._mask_pool is not None:
            query_a, query_b = self._mask_pool.query_pair(
                self.item_count, target_index)
        else:
            query_a, query_b = make_query_pair(
                self.item_count, target_index)
        payloads = [PIR_FRAME_QUERY_HEADER + query_a,
                    PIR_FRAME_QUERY_HEADER + query_b]
        try:
            deadline = time.monotonic() + self._timeout
            _ka_send_all(self._conns, payloads, deadline)
            ans_a, ans_b = _framed_read_answers(
                self._conns, self.record_bytes, deadline)
        except (PirTransportError, OSError) as exc:
            self._broken = True
            self.close()
            if isinstance(exc, PirTransportError):
                raise
            raise PirTransportError(str(exc)) from exc
        return _xor_bytes(ans_a, ans_b)

    def fetch_many(self, target_indices) -> list:
        """Pipeline 1..64 independent queries over both connections.

        Pre-registered in experiments/AEGIS-PIR-FRAMED-BATCH-2026-12-15.md.
        All indices validated before any mask/byte is dispatched;
        independent fresh mask pair per index. Whole batch fail-closed
        (no partial result, no replay). Batch size/timing are visible
        to both nodes and the K queries link to one transport session;
        throughput mode, not a latency/95%-surface claim.
        """
        import time
        if self._broken:
            raise PirTransportError("client already failed; not reused")
        if not isinstance(target_indices, (tuple, list)) \
                or not 1 <= len(target_indices) <= 64:
            raise ValueError("batch must hold 1..64 indices")
        for idx in target_indices:
            if not isinstance(idx, int) or isinstance(idx, bool) \
                    or not 0 <= idx < self.item_count:
                raise ValueError("target_index must be within the database")
        frames_a, frames_b = [], []
        for idx in target_indices:
            if self._mask_pool is not None:
                qa, qb = self._mask_pool.query_pair(self.item_count, idx)
            else:
                qa, qb = make_query_pair(self.item_count, idx)
            frames_a.append(PIR_FRAME_QUERY_HEADER + qa)
            frames_b.append(PIR_FRAME_QUERY_HEADER + qb)
        try:
            deadline = time.monotonic() + self._timeout
            _ka_send_all(self._conns,
                         [b"".join(frames_a), b"".join(frames_b)], deadline)
            got = _framed_read_answers(
                self._conns, self.record_bytes, deadline,
                count=len(target_indices))
            ans_a, ans_b = ([got[0]], [got[1]]) \
                if len(target_indices) == 1 else got
        except (PirTransportError, OSError) as exc:
            self._broken = True
            self.close()
            if isinstance(exc, PirTransportError):
                raise
            raise PirTransportError(str(exc)) from exc
        return [_xor_bytes(a, b) for a, b in zip(ans_a, ans_b)]

    def close(self) -> None:
        for conn in self._conns:
            conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class PirFramedServer:
    """Opt-in framed-transport PIR node (one replica).

    Thread per connection, capped concurrency (excess connections
    closed immediately), per-read timeout, bounded requests per
    connection. Any framing/mask deviation closes the connection
    with no error frame (no oracle); masks are never logged. See
    the module comment above: unauthenticated/unencrypted lab
    transport, not a pir_rpc replacement.
    """

    def __init__(self, pir: PirReferenceServer, host: str = "127.0.0.1",
                 port: int = 0, *, max_connections: int = 32,
                 timeout: float = 30.0,
                 max_requests_per_connection: int = 100_000):
        import socket
        import threading
        for name, value in (("max_connections", max_connections),
                            ("max_requests_per_connection",
                             max_requests_per_connection)):
            if not isinstance(value, int) or isinstance(value, bool) \
                    or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        self._pir = pir
        self._timeout = timeout
        self._max_requests = max_requests_per_connection
        self._slots = threading.BoundedSemaphore(max_connections)
        self._conns: set = set()
        self._lock = threading.Lock()
        self._closed = False
        self._listener = socket.create_server((host, port))
        self._listener.settimeout(0.5)
        self.host, self.port = self._listener.getsockname()[:2]
        self._thread = threading.Thread(
            target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        import socket
        import threading
        while not self._closed:
            try:
                conn, _addr = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if not self._slots.acquire(blocking=False):
                conn.close()  # at cap: refuse, never queue unbounded
                continue
            with self._lock:
                self._conns.add(conn)
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _handle(self, conn) -> None:
        import socket
        frame_len = len(PIR_FRAME_QUERY_HEADER) + self._pir.query_bytes
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(self._timeout)
            # Slice 3b: drain already-arrived bytes per bounded recv,
            # answer every complete frame in hand in order, one
            # joined sendall. Never waits for more frames; a partial
            # frame is retained. Per-frame max_requests counting and
            # fail-closed/no-oracle semantics as before: answers
            # collected before a deviating frame are sent, then close.
            buf = bytearray()
            served = 0
            while served < self._max_requests:
                chunk = conn.recv(65536)
                if not chunk:
                    return  # EOF (clean or mid-frame): just close
                buf += chunk
                answers = []
                deviated = False
                while len(buf) >= frame_len \
                        and served < self._max_requests:
                    frame = bytes(buf[:frame_len])
                    del buf[:frame_len]
                    if frame[:4] != PIR_FRAME_QUERY_HEADER:
                        deviated = True
                        break
                    try:
                        # answer() validates mask length/bits;
                        # ValueError closes with no error oracle.
                        answers.append(PIR_FRAME_ANSWER_HEADER
                                       + self._pir.answer(frame[4:]))
                    except ValueError:
                        deviated = True
                        break
                    served += 1
                if answers:
                    conn.sendall(b"".join(answers))
                if deviated or served >= self._max_requests:
                    return
        except (OSError, ValueError):
            pass
        finally:
            with self._lock:
                self._conns.discard(conn)
            try:
                conn.close()
            except OSError:
                pass
            self._slots.release()

    def close(self) -> None:
        self._closed = True
        try:
            self._listener.close()
        except OSError:
            pass
        with self._lock:
            conns = list(self._conns)
        for conn in conns:
            try:
                conn.shutdown(2)
            except OSError:
                pass
            conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
