"""Opt-in nullifier double-signal guard -- decision only.

Clean-room experiment. No wiring into sender/RACK/TLP/framing/pir_rpc,
no wire format, no I/O, no clock, no proof system: the caller owns
membership proofs, identity registration and message delivery, and
asks this guard whether one anonymous signal may be admitted in the
current epoch.

Why: an anonymous channel that cannot tell *who* sent a signal also
cannot rate-limit by identity, so one registered member can flood it.
The rate-limiting-nullifier idea gives each member one signal per
epoch without naming them: a signal carries a share
``y = s + r*x (mod p)`` of the member secret ``s``, where ``x`` is a
hash of the message, ``r`` is an epoch-bound slope only the member
can derive, and a ``nullifier`` label binds shares from the same
member and epoch without (by itself) revealing ``s``. One share
reveals nothing about ``s`` (any ``s`` fits some ``r``). Two shares
with distinct ``x`` under one nullifier determine the line, hence
``s``: the second signal is refused and the recovered secret is
returned so the caller can slash/blocklist that member. Staying
within one signal per epoch is therefore self-enforcing, and the
guard never needs to know who anyone is.

What this guard does *not* do: verify membership proofs, derive
nullifiers/slopes, or check that a share belongs to a registered
member. That is the caller's authenticated feedback, and it is
fail-closed: a signal submitted without ``proof_verified=True`` is
refused and *not stored* (an unverified planted first share could
otherwise frame an honest member or burn their one slot). Enabling
likewise requires ``authenticated_control=True`` at construction, and
epoch advancement requires an authenticated caller.

Legacy behaviour (``enabled=False``, the default) is exact: every
signal is admitted, inputs are not validated, epoch control is a
no-op, and no state is kept.

Enabled rules:
  * Signals are accepted only for the current epoch. Advancing the
    epoch (authenticated, strictly monotonic) purges all stored
    shares; slashing enforcement across epochs is the caller's
    blocklist of recovered secrets, not this guard's memory.
  * First share under a nullifier: admitted and stored.
  * Exact duplicate share (same ``x``, same ``y``): refused as
    ``duplicate`` -- a retry must not be redelivered, and it is not
    punished.
  * Second share with distinct ``x``: refused as ``double_signal``,
    the member secret is recovered from the two shares and returned
    exactly once; later signals under that nullifier are refused as
    ``slashed`` without re-revealing the secret.
  * Same ``x``, different ``y``: refused as ``share_conflict`` and
    counted; no secret is recovered (the algebra is undefined) and
    the original share stands.
  * Storage is capped (``max_nullifiers``) and never evicts: evicting
    a stored share would reopen double-signalling. When full, new
    nullifiers are refused as ``storage_full`` (fail-closed), while
    duplicates/double-signals of known nullifiers still process.
  * Malformed input raises ``ValueError`` with state intact. In
    particular ``x == 0`` is rejected: its share would be ``y == s``,
    the secret itself.

Honest limits: this caps signals per *registered identity* per epoch;
it does nothing if identities are free to mint (Sybil), nothing
against a member who stays at one signal per epoch, and it punishes
an honest member who sends a second distinct signal in an epoch
exactly as it punishes a spammer. Nullifiers are linkable within an
epoch by design. See docs/NULLIFIER-DOUBLE-SIGNAL-GUARD.md.

Not thread-safe: the caller serializes calls.
"""

from dataclasses import dataclass

# Known Mersenne primes; restricting the field to these avoids a
# primality oracle for operator-supplied moduli. The default is
# 2**127 - 1.
KNOWN_PRIMES = frozenset({2**61 - 1, 2**89 - 1, 2**107 - 1, 2**127 - 1})
DEFAULT_PRIME = 2**127 - 1
MAX_NULLIFIER_LEN = 128


@dataclass(frozen=True)
class Decision:
    admitted: bool
    reason: str
    duplicate: bool = False
    recovered_secret: int | None = None


def _check_field(value, prime, name, *, nonzero=False):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int")
    if not 0 <= value < prime or (nonzero and value == 0):
        raise ValueError(f"{name} out of field range")
    return value


def make_share(secret, slope, x, prime=DEFAULT_PRIME):
    """Caller-side helper: y = secret + slope*x (mod prime)."""
    if prime not in KNOWN_PRIMES:
        raise ValueError("prime must be a known Mersenne prime")
    _check_field(secret, prime, "secret", nonzero=True)
    _check_field(slope, prime, "slope", nonzero=True)
    _check_field(x, prime, "x", nonzero=True)
    return (secret + slope * x) % prime


def recover_secret(x1, y1, x2, y2, prime=DEFAULT_PRIME):
    """Recover the intercept s from two shares with distinct x."""
    if prime not in KNOWN_PRIMES:
        raise ValueError("prime must be a known Mersenne prime")
    _check_field(x1, prime, "x1", nonzero=True)
    _check_field(x2, prime, "x2", nonzero=True)
    _check_field(y1, prime, "y1")
    _check_field(y2, prime, "y2")
    if x1 == x2:
        raise ValueError("shares with equal x do not determine a secret")
    return ((x2 * y1 - x1 * y2) * pow(x2 - x1, -1, prime)) % prime


class NullifierDoubleSignalGuard:
    def __init__(self, enabled=False, authenticated_control=False,
                 field_prime=DEFAULT_PRIME, max_nullifiers=100_000,
                 current_epoch=0):
        if enabled is not True and enabled is not False:
            raise ValueError("enabled must be a bool")
        self._enabled = enabled
        if not enabled:
            self._shares = {}
            self._slashed = set()
            self._stats = {}
            self._epoch = None
            return
        if authenticated_control is not True:
            raise ValueError(
                "enabling requires authenticated_control=True (fail-closed)")
        if field_prime not in KNOWN_PRIMES:
            raise ValueError("field_prime must be a known Mersenne prime")
        if (isinstance(max_nullifiers, bool)
                or not isinstance(max_nullifiers, int)
                or max_nullifiers < 1):
            raise ValueError("max_nullifiers must be a positive int")
        if (isinstance(current_epoch, bool)
                or not isinstance(current_epoch, int) or current_epoch < 0):
            raise ValueError("current_epoch must be a non-negative int")
        self._prime = field_prime
        self._max_nullifiers = max_nullifiers
        self._epoch = current_epoch
        self._shares = {}      # nullifier -> (x, y)
        self._slashed = set()  # nullifiers that double-signalled
        self._stats = {
            "admitted": 0, "duplicates": 0, "double_signals": 0,
            "slashed_refusals": 0, "share_conflicts": 0,
            "unauthenticated_refusals": 0, "storage_full_refusals": 0,
            "wrong_epoch_refusals": 0, "unauthenticated_control": 0,
            "epochs_advanced": 0, "shares_purged": 0,
        }

    def submit(self, nullifier, epoch, x, y, proof_verified=False):
        """Decide admission of one signal share. See module docstring."""
        if not self._enabled:
            return Decision(True, "legacy")
        if proof_verified is not True:
            # Fail-closed, before validation and without storing: an
            # unverified share must not plant state under a nullifier.
            self._stats["unauthenticated_refusals"] += 1
            return Decision(False, "unauthenticated")
        if (not isinstance(nullifier, str) or not nullifier
                or len(nullifier) > MAX_NULLIFIER_LEN):
            raise ValueError("nullifier must be a non-empty bounded string")
        if isinstance(epoch, bool) or not isinstance(epoch, int):
            raise ValueError("epoch must be an int")
        _check_field(x, self._prime, "x", nonzero=True)
        _check_field(y, self._prime, "y")
        if epoch != self._epoch:
            self._stats["wrong_epoch_refusals"] += 1
            return Decision(False, "wrong_epoch")
        if nullifier in self._slashed:
            self._stats["slashed_refusals"] += 1
            return Decision(False, "slashed")
        prior = self._shares.get(nullifier)
        if prior is None:
            if len(self._shares) >= self._max_nullifiers:
                self._stats["storage_full_refusals"] += 1
                return Decision(False, "storage_full")
            self._shares[nullifier] = (x, y)
            self._stats["admitted"] += 1
            return Decision(True, "admitted")
        px, py = prior
        if (x, y) == (px, py):
            self._stats["duplicates"] += 1
            return Decision(False, "duplicate", duplicate=True)
        if x == px:
            self._stats["share_conflicts"] += 1
            return Decision(False, "share_conflict")
        secret = recover_secret(px, py, x, y, self._prime)
        self._slashed.add(nullifier)
        self._stats["double_signals"] += 1
        return Decision(False, "double_signal", recovered_secret=secret)

    def advance_epoch(self, new_epoch, authenticated=False):
        """Move to a later epoch, purging stored shares.

        Returns True on success. Unauthenticated attempts are counted
        and ignored, never a legacy fallback.
        """
        if not self._enabled:
            return True
        if authenticated is not True:
            self._stats["unauthenticated_control"] += 1
            return False
        if (isinstance(new_epoch, bool) or not isinstance(new_epoch, int)
                or new_epoch <= self._epoch):
            raise ValueError("new_epoch must be an int > current epoch")
        self._stats["shares_purged"] += len(self._shares)
        self._shares.clear()
        self._slashed.clear()
        self._epoch = new_epoch
        self._stats["epochs_advanced"] += 1
        return True

    def snapshot(self):
        if not self._enabled:
            return {}
        return {
            "epoch": self._epoch,
            "stored_nullifiers": len(self._shares),
            "slashed_nullifiers": len(self._slashed),
            **self._stats,
        }
