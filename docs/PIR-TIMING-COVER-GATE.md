# PIR timing cover gate (experiment, opt-in, default off)

Status: isolated model in `experiments/native-dataplane/pir_timing_cover.py`.
Not wired into `pir_rpc`; no default behaviour changes. Promotion requires
the criteria at the end plus operator decisions (slot/batch, dummy validity
at the replica). Hosts/cost for any WAN measurement and any ZK backend
remain separate gates; nothing here claims WAN behaviour, 95%-of-surface
speed, ZK, or anonymity.

## Leak addressed

Size padding, TLS no-resumption, mTLS admission, blind quota and threshold
answers do not hide *when* and *how many* PIR queries a client emits.
PIR is the control plane (private discovery, bulk 1 hop), so query timing
reveals activity pattern and burst size to a link observer or the replica.

## Mechanism modelled

Fixed slots (`slot_seconds`), exactly `batch` fixed-size frames per slot,
real queries FIFO to the next slot boundary, dummy fill, fail-closed queue
overflow (no burst) and clock regression (no early emission). Real/dummy
distinction is local bookkeeping only; wire frames share length, header
layout and HMAC tag form. Modes: `off` (default), `active` (cover only
while real work is due), `always` (cover the whole window from slot 0).

## Paired evidence (exact enumeration, labelled classes)

Window 60 s, slot 1 s, batch 2, uniform prior over idle / sparse (6) /
bursty (12 in 0.11 s) / steady (30). Observer sees emission times/count
only; accuracy is exact Bayes accuracy over identical traces.

| Mode | Identification accuracy | Emitted frames (idle/sparse/bursty/steady) | Added latency |
|---|---|---|---|
| off | 1.00 | 0 / 6 / 12 / 30 | 0 |
| active | **1.00** | 0 / 12 / 12 / 60 | mean 0.50 s sparse/steady; bursty mean 3.35 s, max 5.80 s |
| always | 0.25 (= prior) | 120 / 120 / 120 / 120 | same as active |

Honest negative: `active` quantization alone does not hide the class on
these workloads — cover start/stop and total count still identify it.
Only `always` makes the trace workload-independent, at 2 frames/s
continuously (120 frames/min at 1 KiB = 120 KiB/min per client before
transport overhead) even when idle. Whether that cost is acceptable is an
operator decision, not a default.

## Non-claims / open problems

- Emission time/count channel only. Endpoints, TLS fingerprint, replica
  response timing, and correlation with the subsequent bulk flow are not
  modelled and still leak.
- Dummy indistinguishability *to the replica* is unsolved: a dummy must
  carry a valid PIR share, quota token and replay state, or the replica
  can label it. This model only equalizes wire length/header/tag form.
- Throughput cap is `batch/slot` real queries/s; bursts queue (latency
  above) or are refused at `max_queue`. Sizing needs the real discovery
  rate distribution.
- No WAN, 95%, ZK or anonymity claim; loopback/model numbers only.

## Promotion criteria

1. Dummy-query validity design reviewed against quota/replay/threshold
   slices (replica must not be able to label dummies).
2. Slot/batch/frame sizing from measured discovery-rate distribution,
   with the always-on bandwidth cost explicitly accepted by the operator.
3. Wiring behind an opt-in flag in `pir_rpc`, default off, with the
   adversarial tests here ported to the repo suite and CI green.
4. Response-timing and bulk-correlation channels assessed separately
   before any privacy wording stronger than "emission-timing model".
