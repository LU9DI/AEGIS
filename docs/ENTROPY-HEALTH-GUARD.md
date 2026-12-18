# Entropy health guard (opt-in experiment, seeded model, not WAN)

Decision-only slice: admit/deny batches of raw byte samples from an
entropy source feeding key/nonce generation, using two continuous
health tests in the spirit of NIST SP 800-90B. Clean-room, not a port,
no compliance or certification claim. No wiring in
sender/RACK/TLP/framing/`pir_rpc`, no wire format, no I/O, no
cryptography. Default off is the exact legacy behaviour (labelled
hypothesis of the model): every batch admitted, inputs/configuration
ignored, no state or counters.

## Tests

- **RCT** (repetition count): fail when one byte repeats
  `1 + ceil(alpha_bits / H)` times consecutively (default H=4 bits,
  alpha=2^-20 → cutoff 6). Catches a stuck source in 6 samples.
- **APT** (adaptive proportion, max-frequency variant — a declared
  deviation from SP 800-90B, which counts the window's first value):
  fail when any byte occurs at least `apt_cutoff` times in a
  non-overlapping 512-sample window, firing as soon as the count
  crosses. Default cutoff 69, from
  P[Binomial(512, 2^-4) >= 69] <= 2^-28 (alpha budget plus a union
  bound over 256 byte values).

Failure latches: later batches are denied until an authenticated
reset, and resets are budgeted (`max_resets`, default 3) so an
operator loop cannot keep re-admitting a dead source. Enabling
requires `authenticated_control=True` and every call requires
`authenticated=True` (fail-closed): forged healthy samples could mask
a stuck source; forged bad samples or a forged reset could
latch/unlatch at will. Refused calls are counted and change nothing.
The caller must discard a denied batch in full, including samples
before the failure point, and must not generate keys from it.

## Seeded paired model (emulation, labelled, not WAN)

Seed 20261218, identical pre-generated streams in both arms, legacy
admits everything, guard arm drives the real class. Defaults above.

| scenario | legacy | guard |
|---|---|---|
| healthy uniform, 100×32768 samples | admits all | 0 false latches |
| stuck constant byte | admits 4096 | latches at sample 6, 0 admitted |
| Markov repeat p=0.9, 100 trials | admits all | 100/100 detected, median 6 samples |
| biased hot byte p=0.5 / 0.25 | admits all | 100/100, median 100 / 274 samples |
| biased hot byte p=0.1 (H≈3.3 vs claim 4) | admits all | **19/100** within 8192 samples, median 3562 among detected |
| biased hot byte p=0.03 (within claim) | admits all | 0/100 — undetectable by design |
| true H=2 claimed as H=4 / as H=2 | admits all | 100/100 latched / 0/100 |
| deterministic counter, 65536 samples | admits all | **never latches, admits all** |
| unauthenticated masking + forged reset | n/a | refused, stuck source still detected, still latched |
| authenticated reset abuse | n/a | 3 resets, 4th latch permanent |

## Honest negatives / limits

1. **Health tests are not an entropy proof.** A deterministic counter
   (zero entropy) passes both tests forever and is admitted in full.
   Any structured-but-balanced source does the same. Keys must still
   come from a CSPRNG seeded by a source whose entropy is established
   by other means; this guard only trips on gross failure.
2. **Mild bias escapes for long.** A source at H≈3.3 bits against a
   4-bit claim was caught in only 19% of 8192-sample trials; bias
   inside the claimed bound (p=0.03) is invisible by construction.
   The APT window/cutoff trade false alarms against exactly this
   detection lag; samples admitted before detection are already
   consumed by the caller.
3. **Cutoffs are only as honest as the H claim.** True H=2 claimed as
   H=4 latches 100/100 (good), but the symmetric error — claiming
   H=2 for a source that later degrades to H=2 from H=4 — is
   admitted by design. Nothing here measures H.
4. **Latching is an availability risk.** One transient glitch denies
   all key generation until an authenticated reset, and the reset
   budget makes the 4th latch permanent for the process lifetime.
   Sizing `max_resets` and the reset path is an operational decision
   not modelled here.
5. Byte-sample assumption: sources delivering wider symbols, or
   conditioned output, need re-derivation of both cutoffs; feeding
   CSPRNG output (instead of raw source samples) would make both
   tests vacuous. Distributions are invented and declared;
   dimensioning needs traces from the real source.

## Non-claims

Seeded emulation of the decision rule only. No claim of WAN
behaviour, 95%, ZK, anonymity, privacy, entropy quality, or
SP 800-90B compliance. WAN real/hosts/cost and the ZK backend remain
Lucas's gates. PIR stays control/discovery only, bulk stays 1 hop,
and 1 hop stays mandatory when policy requires IP anonymity.
Promotion requires a real entropy source, an honest min-entropy
assessment, and measurement on real hosts (gate: hosts/cost).
