# PIR size-bucket padding gate (opt-in, emulation only)

Status: local experiment slice, **not wired** into `pir_rpc`; every
existing default is unchanged. No WAN, 95%-of-surface, ZK, or anonymity
claim is made or implied. Hosts/cost for any real deployment and any ZK
backend remain Lucas's gates.

## Problem

TLS hides PIR payload contents, not lengths. A query mask grows with
database size and an answer grows with record size, so an on-path
observer reads the exact length from TLS record sizes and identifies
the dataset/record class, even though the queried index stays private.
Repo docs already list size/timing leakage as unimplemented
(`docs/SECURITY_REVIEW_V0.7.0.md`, roadmap padding items); no PIR
payload padding exists in `src/`, `experiments/`, or the queued local
slices.

## Slice

`experiments/native-dataplane/pir_size_padding.py`: opt-in framing of a
payload into the smallest configured size bucket, with random pad and
an HMAC-SHA256 tag (standard library only) binding header, payload,
pad, direction, and a caller context (replica id + dataset epoch).

Fail-closed rules: disabled by default; oversize payloads are rejected
(never fragmented — a fragment count would leak length); frames in a
larger-than-canonical bucket are rejected even with a valid tag
(bucket choice must not become a signalling channel); reflection
(query as response) and cross-replica/epoch replay under one key fail
tag verification; short keys and empty contexts are refused.

## Paired model (exact enumeration, length channel only)

Classes 256 / 1024 / 4096 / 16384 bytes, uniform prior, observer sees
only wire length (`paired-results.json`):

| Arm | Distinct wire lengths | Identification accuracy | Mean wire/payload |
|---|---|---|---|
| Unpadded | 4 | 1.00 | 1.0× |
| Power-of-two buckets | 4 | 1.00 | 2.0× |
| Single fixed bucket (32 KiB) | 1 | 0.25 (= prior) | 42.5× |

Honest reading: power-of-two buckets buy **nothing** when classes are
spaced 4× apart — they only merge neighbouring sizes (e.g. classes
300/400/5000/6000 under buckets 1024/8192 drop accuracy to 0.50).
Hiding the class entirely costs a fixed bucket sized for the largest
payload, here 42.5× mean overhead. Bucket policy is therefore an
operator decision driven by the real class distribution, not a
default to flip on.

## Limits / non-claims

- Hides only exact length within a bucket. Timing, query count,
  endpoints, and total volume still leak; this is not cover traffic
  or mixing and gives no traffic-correlation resistance by itself.
- Emulation/exact enumeration only; no WAN or throughput measurement,
  no 95% claim, no ZK.
- The HMAC key must come from the authenticated transport/session
  setup; key distribution/rotation is out of scope here.
- Promotion requires: wiring into the PIR RPC path behind an explicit
  operator flag, bucket sizing from real payload distributions,
  interaction review with quota/mTLS/threshold slices, and CI green.
