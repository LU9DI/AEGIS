"""Opt-in entropy-source health guard (clean-room, seeded model, not WAN).

Decision-only slice: given batches of raw byte samples from an entropy
source that feeds key/nonce generation, decide admit/deny for the whole
batch.  Two continuous health tests in the spirit of NIST SP 800-90B
(not a port, not a compliance claim, no certification):

* Repetition Count Test (RCT): fail when the same byte repeats
  ``rct_cutoff`` times consecutively.  Catches a stuck source fast.
* Adaptive Proportion Test (APT, max-frequency variant): fail when any
  byte value occurs more than ``apt_cutoff`` times inside one
  non-overlapping window of ``apt_window`` samples.  The check fires as
  soon as the count crosses the cutoff, not only at window end.
  (SP 800-90B counts occurrences of the window's first value; counting
  the maximum is a declared deviation, compensated by a union bound
  over the 256 byte values in the cutoff computation.)

Cutoffs derive from two declared assumptions: the source's claimed
min-entropy ``min_entropy_bits`` per byte sample (H) and a false-alarm
budget ``alpha_bits`` (alpha = 2**-alpha_bits per test):

* RCT cutoff = 1 + ceil(alpha_bits / H): a run of C identical samples
  has probability at most 2**(-H*(C-1)) <= alpha under the claim.
* APT cutoff = smallest c with P[Binomial(window, 2**-H) >= c]
  <= 2**(-(alpha_bits + 8)); the +8 is the union bound over 256 values.

A failure latches: every later batch is denied until an authenticated
reset, and resets are budgeted (``max_resets``) so an operator loop
cannot keep re-admitting a dead source.  Health tests are a tripwire,
not an entropy proof: a deterministic counter passes both tests
forever (see the paired model).  Keys must still come from a CSPRNG
seeded by a source whose entropy is established by other means.

Default ``enabled=False`` is the exact legacy behaviour (labelled
hypothesis of the model, not verified wire behaviour): every batch is
admitted, inputs and configuration are ignored, no state or counters
are kept.  Enabling requires ``authenticated_control=True`` at
construction and ``authenticated=True`` on every call (fail-closed):
forged healthy samples could mask a stuck source, forged bad samples
or a forged reset could latch/unlatch the guard at will.  Refused
calls are counted and change nothing.

No wiring in sender/RACK/TLP/framing/``pir_rpc``, no wire format, no
I/O, no cryptography.  The caller owns the source, must discard a
denied batch in full (including samples before the failure point),
and must treat ``admitted=False`` as "do not generate keys".
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass

__all__ = ["EntropyHealthGuard", "HealthDecision", "run_paired_model"]


@dataclass(frozen=True)
class HealthDecision:
    admitted: bool
    state: str  # "legacy_off" | "healthy" | "latched_failed" | "refused"
    reason: str
    samples_seen: int  # samples consumed by the guard from this batch


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _binomial_tail_at_least(n: int, p: float, c: int) -> float:
    """P[X >= c] for X ~ Binomial(n, p), via pmf recurrence (stable here)."""
    if c <= 0:
        return 1.0
    if c > n:
        return 0.0
    # pmf at k=0, then recur upward; n <= 8192 and p <= 0.5 by config.
    pmf = (1.0 - p) ** n
    cdf_below = pmf
    ratio = p / (1.0 - p)
    for k in range(0, c - 1):
        pmf *= ratio * (n - k) / (k + 1)
        cdf_below += pmf
    return max(0.0, 1.0 - cdf_below)


class EntropyHealthGuard:
    """Admit/deny entropy sample batches; see module docstring."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_control: bool = False,
        min_entropy_bits: float = 4.0,
        alpha_bits: float = 20.0,
        apt_window: int = 512,
        max_resets: int = 3,
    ) -> None:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a bool")
        self._enabled = enabled
        self._counters = {
            "batches_submitted": 0,
            "batches_admitted": 0,
            "batches_denied": 0,
            "unauthenticated_refused": 0,
            "rct_failures": 0,
            "apt_failures": 0,
            "resets": 0,
            "reset_budget_exhausted": 0,
        }
        self._latched = False
        self._run_value = -1
        self._run_length = 0
        self._window_counts = [0] * 256
        self._window_filled = 0
        self._resets_used = 0
        if not enabled:
            # Legacy exact: configuration is ignored entirely.
            self._rct_cutoff = 0
            self._apt_cutoff = 0
            self._apt_window = 0
            self._max_resets = 0
            return
        if authenticated_control is not True:
            raise ValueError(
                "enabling the entropy health guard requires "
                "authenticated_control=True (fail-closed)"
            )
        if not _is_number(min_entropy_bits) or not math.isfinite(min_entropy_bits):
            raise ValueError("min_entropy_bits must be a finite number")
        if not 1.0 <= float(min_entropy_bits) <= 8.0:
            raise ValueError("min_entropy_bits must be in [1, 8] bits per byte")
        if not _is_number(alpha_bits) or not math.isfinite(alpha_bits):
            raise ValueError("alpha_bits must be a finite number")
        if not 8.0 <= float(alpha_bits) <= 40.0:
            raise ValueError("alpha_bits must be in [8, 40]")
        if isinstance(apt_window, bool) or not isinstance(apt_window, int):
            raise ValueError("apt_window must be an int")
        if not 64 <= apt_window <= 8192:
            raise ValueError("apt_window must be in [64, 8192]")
        if isinstance(max_resets, bool) or not isinstance(max_resets, int):
            raise ValueError("max_resets must be an int")
        if not 0 <= max_resets <= 100:
            raise ValueError("max_resets must be in [0, 100]")
        h = float(min_entropy_bits)
        alpha = float(alpha_bits)
        self._rct_cutoff = 1 + math.ceil(alpha / h)
        p_max = 2.0 ** (-h)
        tail_budget = 2.0 ** (-(alpha + 8.0))  # union bound over 256 values
        cutoff = apt_window + 1
        # Smallest c whose upper tail fits the budget; scan from the mean up.
        start = max(1, int(apt_window * p_max))
        for c in range(start, apt_window + 2):
            if _binomial_tail_at_least(apt_window, p_max, c) <= tail_budget:
                cutoff = c
                break
        self._apt_cutoff = cutoff
        self._apt_window = apt_window
        self._max_resets = max_resets

    # -- introspection -------------------------------------------------
    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def latched_failed(self) -> bool:
        return self._enabled and self._latched

    @property
    def rct_cutoff(self) -> int:
        return self._rct_cutoff

    @property
    def apt_cutoff(self) -> int:
        return self._apt_cutoff

    def counters(self) -> dict:
        """Counter snapshot; all zero while disabled (legacy keeps none)."""
        return dict(self._counters)

    # -- decisions -----------------------------------------------------
    def submit(self, samples, *, authenticated: bool = False) -> HealthDecision:
        """Admit or deny one batch of raw byte samples (whole batch)."""
        if not self._enabled:
            return HealthDecision(True, "legacy_off", "guard disabled", 0)
        if authenticated is not True:
            self._counters["unauthenticated_refused"] += 1
            return HealthDecision(
                False, "refused", "unauthenticated sample batch refused", 0
            )
        if not isinstance(samples, (bytes, bytearray, memoryview)):
            raise ValueError("samples must be a bytes-like object")
        data = bytes(samples)
        if not data:
            raise ValueError("samples must be non-empty")
        self._counters["batches_submitted"] += 1
        if self._latched:
            self._counters["batches_denied"] += 1
            return HealthDecision(
                False, "latched_failed", "guard latched after health failure", 0
            )
        for i, value in enumerate(data):
            if value == self._run_value:
                self._run_length += 1
            else:
                self._run_value = value
                self._run_length = 1
            if self._run_length >= self._rct_cutoff:
                return self._fail("rct", i + 1)
            self._window_counts[value] += 1
            self._window_filled += 1
            if self._window_counts[value] >= self._apt_cutoff:
                return self._fail("apt", i + 1)
            if self._window_filled >= self._apt_window:
                self._window_counts = [0] * 256
                self._window_filled = 0
        self._counters["batches_admitted"] += 1
        return HealthDecision(True, "healthy", "health tests passed", len(data))

    def _fail(self, test: str, consumed: int) -> HealthDecision:
        self._latched = True
        self._counters[f"{test}_failures"] += 1
        self._counters["batches_denied"] += 1
        return HealthDecision(
            False,
            "latched_failed",
            f"{test.upper()} health test failed; batch denied in full",
            consumed,
        )

    def reset(self, *, authenticated: bool = False) -> bool:
        """Clear a latched failure; budgeted and authenticated only."""
        if not self._enabled:
            return True  # legacy: nothing to reset, call ignored
        if authenticated is not True:
            self._counters["unauthenticated_refused"] += 1
            return False
        if not self._latched:
            return True  # no-op, does not spend reset budget
        if self._resets_used >= self._max_resets:
            self._counters["reset_budget_exhausted"] += 1
            return False
        self._resets_used += 1
        self._counters["resets"] += 1
        self._latched = False
        self._run_value = -1
        self._run_length = 0
        self._window_counts = [0] * 256
        self._window_filled = 0
        return True


# ----------------------------------------------------------------------
# Paired seeded model (emulation, labelled, not WAN, not a compliance
# measurement).  Identical pre-generated streams feed both arms; the
# legacy arm admits everything, the guard arm drives the real class.
# ----------------------------------------------------------------------

def _stream_uniform(rng: random.Random, n: int) -> bytes:
    return rng.randbytes(n)


def _stream_biased(rng: random.Random, n: int, p_hot: float) -> bytes:
    out = bytearray()
    for _ in range(n):
        if rng.random() < p_hot:
            out.append(0xA5)
        else:
            out.append(rng.randrange(256))
    return bytes(out)


def _stream_markov_repeat(rng: random.Random, n: int, p_repeat: float) -> bytes:
    out = bytearray()
    value = rng.randrange(256)
    for _ in range(n):
        if rng.random() >= p_repeat:
            value = rng.randrange(256)
        out.append(value)
    return bytes(out)


def _feed(guard: EntropyHealthGuard, stream: bytes, batch: int = 32) -> dict:
    """Feed a stream in batches until latch or exhaustion."""
    admitted_samples = 0
    consumed = 0
    for off in range(0, len(stream), batch):
        chunk = stream[off : off + batch]
        decision = guard.submit(chunk, authenticated=True)
        consumed += decision.samples_seen
        if decision.admitted:
            admitted_samples += len(chunk)
        else:
            return {
                "latched": True,
                "samples_to_detection": consumed,
                "samples_admitted_before_latch": admitted_samples,
            }
    return {
        "latched": False,
        "samples_to_detection": None,
        "samples_admitted_before_latch": admitted_samples,
    }


def _guard(**kw) -> EntropyHealthGuard:
    return EntropyHealthGuard(enabled=True, authenticated_control=True, **kw)


def run_paired_model(seed: int = 20261218) -> dict:
    rng = random.Random(seed)
    results: dict = {"seed": seed, "label": "seeded emulation, not WAN"}

    probe = _guard()
    results["cutoffs_default"] = {
        "min_entropy_bits": 4.0,
        "alpha_bits": 20.0,
        "rct_cutoff": probe.rct_cutoff,
        "apt_window": 512,
        "apt_cutoff": probe.apt_cutoff,
    }

    # Healthy uniform source: false-latch rate over long streams.
    trials, length = 100, 32768
    false_latches = 0
    for _ in range(trials):
        stream = _stream_uniform(rng, length)
        if _feed(_guard(), stream)["latched"]:
            false_latches += 1
    results["healthy_uniform"] = {
        "trials": trials,
        "samples_per_trial": length,
        "legacy_admitted_fraction": 1.0,
        "guard_false_latches": false_latches,
    }

    # Stuck source: constant byte.
    stream = bytes([0x5A]) * 4096
    results["stuck_constant"] = {
        "legacy_admitted": len(stream),
        "guard": _feed(_guard(), stream),
    }

    # Deterministic counter: zero entropy, passes both tests (negative).
    stream = bytes(i % 256 for i in range(65536))
    results["deterministic_counter"] = {
        "legacy_admitted": len(stream),
        "guard": _feed(_guard(), stream),
    }

    # Biased source at several hot-byte probabilities (H claim = 4 bits,
    # i.e. p_max = 1/16 = 0.0625; p_hot adds on top of uniform residue).
    for p_hot in (0.5, 0.25, 0.1, 0.03):
        trials_b, length_b = 100, 8192
        detected, detect_samples = 0, []
        for _ in range(trials_b):
            stream = _stream_biased(rng, length_b, p_hot)
            outcome = _feed(_guard(), stream)
            if outcome["latched"]:
                detected += 1
                detect_samples.append(outcome["samples_to_detection"])
        detect_samples.sort()
        results[f"biased_p{p_hot}"] = {
            "trials": trials_b,
            "samples_per_trial": length_b,
            "legacy_admitted_fraction": 1.0,
            "guard_detected": detected,
            "median_samples_to_detection": (
                detect_samples[len(detect_samples) // 2] if detect_samples else None
            ),
        }

    # Markov source that repeats the previous byte with p=0.9.
    trials_m, length_m = 100, 4096
    detected, detect_samples = 0, []
    for _ in range(trials_m):
        stream = _stream_markov_repeat(rng, length_m, 0.9)
        outcome = _feed(_guard(), stream)
        if outcome["latched"]:
            detected += 1
            detect_samples.append(outcome["samples_to_detection"])
    detect_samples.sort()
    results["markov_repeat_0.9"] = {
        "trials": trials_m,
        "legacy_admitted_fraction": 1.0,
        "guard_detected": detected,
        "median_samples_to_detection": (
            detect_samples[len(detect_samples) // 2] if detect_samples else None
        ),
    }

    # Over-claimed min-entropy: healthy-ish source with true H=2 bits
    # (16 equiprobable values) judged against an H=4 claim, and against
    # an honest H=2 claim.  Shows cutoff sensitivity to the claim.
    for claim in (4.0, 2.0):
        trials_c, length_c = 100, 8192
        latched = 0
        for _ in range(trials_c):
            stream = bytes(rng.randrange(4) for _ in range(length_c))
            if _feed(_guard(min_entropy_bits=claim), stream)["latched"]:
                latched += 1
        results[f"true_H2_claimed_H{int(claim)}"] = {
            "trials": trials_c,
            "samples_per_trial": length_c,
            "guard_latched": latched,
        }

    # Unauthenticated masking / reset attempts change nothing.
    guard = _guard()
    guard.submit(bytes([7]) * 5, authenticated=True)  # run of 5, cutoff 6
    forged = guard.submit(_stream_uniform(rng, 512), authenticated=False)
    last = guard.submit(bytes([7]), authenticated=True)
    forged_reset = guard.reset(authenticated=False)
    results["unauthenticated_masking"] = {
        "forged_batch_admitted": forged.admitted,
        "stuck_source_still_detected": last.state == "latched_failed",
        "forged_reset_accepted": forged_reset,
        "still_latched": guard.latched_failed,
        "unauthenticated_refused": guard.counters()["unauthenticated_refused"],
    }

    # Authenticated reset abuse is budgeted: stuck source re-latches
    # after each reset until the budget is exhausted.
    guard = _guard()  # max_resets=3
    cycles = 0
    while True:
        guard.submit(bytes([9]) * 64, authenticated=True)
        cycles += 1
        if not guard.reset(authenticated=True):
            break
    results["reset_abuse"] = {
        "latch_cycles_before_permanent": cycles,
        "resets_used": guard.counters()["resets"],
        "permanently_latched": guard.latched_failed,
    }

    # No-op exactness: guard disabled == legacy on every stream above.
    off = EntropyHealthGuard()
    results["disabled_is_legacy"] = {
        "stuck_admitted": off.submit(bytes([1]) * 4096).admitted,
        "counter_admitted": off.submit(bytes(range(256)) * 16).admitted,
        "counters_all_zero": all(v == 0 for v in off.counters().values()),
    }
    return results


if __name__ == "__main__":
    import json

    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
