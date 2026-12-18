# FD-reserve guard (opt-in, experiment)

Status: local experiment slice (night68, 2026-12-18). Default **off** =
exact legacy. No wiring into any accept loop, sender/RACK/TLP/framing, or
`pir_rpc`; no wire format; the module never opens a descriptor itself.

## Problem

A process has a finite file-descriptor budget (EMFILE). Data-plane and
pre-auth peer connections are attacker-influenced in count and holding
time (slow-hold / idle-connection floods). In a single first-come pool
they can occupy every slot, after which the authenticated control plane
cannot even accept the connection that would drain or shut the node down,
and internal opens fail with the same EMFILE. Neighbouring slices bound
credit (night46), concurrent work (night50), queueing time (night51),
pre-auth cost (night54), and control rate (night45) — none reserves
descriptor slots that only authenticated control may use.

## Policy (when enabled)

- Enabling requires `authenticated_control=True` at construction; the
  budget/reserve is a security knob. Config is validated strictly:
  `8 <= total_slots <= 1_000_000`, `1 <= reserve_slots <= total_slots/2`.
- Lane `data` may use at most `total_slots - reserve_slots` slots. Lane
  `control` may use any slot, including the reserve.
- The `control` lane requires `authenticated_peer=True` on every acquire;
  an unauthenticated claim is denied, never demoted to data.
- Each admitted acquire returns an opaque single-use token; `release`
  frees exactly that slot exactly once. Unknown/forged/double-released
  tokens free nothing — release forgery cannot inflate capacity.
- Malformed API types raise `ValueError`; capacity/lane violations
  return deny decisions (`deny_data_ceiling`, `deny_budget_exhausted`,
  `deny_unauthenticated_control_lane`). Data refusals while reserve slots
  sit idle are counted separately (`data_denied_reserve_idle`): the cost
  of the reserve is explicit, not hidden.
- Default off: every acquire admitted as today, inputs ignored, no token,
  release is a no-op, no counters.

## Seeded paired model (policy emulation, NOT WAN, NOT measurement)

Seed 20261218, 20,000 arrivals, same stream in both arms, budget 100
slots, reserve 16. Mix: 55% legit data (mean hold 20 ticks), 35%
attacker data slow-hold (400), 9% legit authenticated control (5), 1%
compromised authenticated control (400).

| kind | legacy admitted | guard admitted |
|---|---|---|
| legit control | 65.01% (1,174/1,806) | 100% (1,806/1,806) |
| legit data | 65.84% (7,263/11,031) | 56.76% (6,261/11,031) |
| attacker data | 65.64% (4,567/6,958) | 57.10% (3,973/6,958) |
| compromised control | 62.44% (128/205) | 100% (205/205) |

Data refusals at the ceiling with reserve idle: 7,755 (all data denies
in this run — control occupancy stayed low).

## Honest negatives / limits

1. **The reserve is not free.** Legit data admission drops 9.08 pp in the
   modelled mix because 16% of the budget sits idle for control. Sizing
   the reserve is a real tradeoff; 16/100 here is a placeholder, not a
   recommendation.
2. **No fairness inside the data lane.** A slow-hold flood still starves
   legit data within the non-reserve pool (56.76% admitted). This guard
   protects control's ability to act; it does not protect data peers
   from each other (puzzle/fairness slices are separate).
3. **Compromised authenticated control is helped, not hindered** (100%
   admitted): authentication gates the lane, it does not make the holder
   benign. A compromised control peer holding slots long enough can
   still fill the reserve; rate/revocation remain separate slices.
4. Mix and hold times are invented and declared; numbers are policy
   evidence, not measurement. Promotion requires real descriptor budgets
   and connection-hold distributions from the actual accept paths, plus
   measurement on real hosts (Lucas's hosts/cost gate).

## Non-claims

No claim WAN/95%/ZK/anonymity/privacy. PIR remains control/discovery
only and bulk stays 1 hop. Hosts/cost WAN and the ZK backend remain
Lucas's gates, untouched.
