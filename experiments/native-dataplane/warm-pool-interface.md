# Native warm-pool dataplane interface (prepared 2026-12-18)

Reference: `warm_pool_bench.c` (this directory), wire-compatible in
semantics with `experiments/surface-benchmark/warm_dataplane.py`.

## Contract for the production native arm
- Frame: `hdr(len u32 BE, seq u64 BE) || payload || tag16`;
  tag = HMAC-SHA256(hop_key, hdr||payload)[:16] in the bench; production
  must use reviewed AEAD (compact_framing.py design), same fail-closed
  rule: bad length/tag/replay closes the connection, nothing forwarded,
  no partial delivery.
- Sockets: TCP_NODELAY, 256 KiB SO_RCVBUF/SO_SNDBUF, one writev per
  frame, reusable buffers, no per-frame allocation in the hot path.
- Pooling: persistent circuit connections reused across requests.
  Correlation risk declared: reuse links requests by timing/size/volume
  at guard+exit. Production must bound it (rotation budget by
  requests/bytes/time, padding, mixing) before any privacy claim;
  bench implements none of those mitigations.
- Relay: synchronous request/response per connection in the bench
  (kills pump-thread tail); production event loop must preserve the
  no-extra-wakeup property and per-hop timestamp instrumentation
  (recv+verify, retag+send) behind a compile/runtime flag.
- Measured on 4 shared vCPU loopback: chunking 16/64 KiB hurt vs one
  256 KiB frame; do not reintroduce chunking without re-measuring.
- Targets (preregistered): warm overhead p95 <= 1.5 ms, warm p99
  < 45 ms, ratio >= 0.95 only under declared WAN RTT 80 ms model.
  Loopback numbers never pass the 95 gate; real WAN paired run required.
  Audit 2026-12-18 (docs/WAN-METRIC-AUDIT-20261218.md): p99 < 45 ms is an
  absolute loopback ceiling, not 95% tail (p99 ratio vs surface 0.217 at
  256 KiB); WAN80 ratio adds 80 ms equally to both sides (zero detour,
  warm-only gate, cold 256 KiB p5 0.9204 excluded) — model arithmetic,
  not WAN measurement.
- Route/profile layer: experiments/surface-benchmark/route_profiles.py
  (same-region selection, distinct operator+ASN fail-closed, circuit
  life/volume limits, speed/balanced/privacy declared tradeoffs).
- Transport: persistent QUIC/UDP, TLP probe 2*SRTT, RACK reo window SRTT/4, buffers/flow-control sized to BDP (route_profiles.transport_params). Zero-copy: sendmsg/writev, reusable buffers, no per-frame allocation, no payload copy in relay hot path beyond kernel. Reserve pool short TTL, randomized anti-concentration route draw below latency ceiling inside geographic corridor.

## Update 2026-12-18: pipelined relays + AES-256-GCM AEAD

Root cause of warm 256 KiB overhead p95 4.025 ms: synchronous
store-and-forward serialised 8 whole-frame transfers, and HMAC-SHA256
verify+retag hashed 512 KiB/hop at ~0.9 GB/s. Fix in
`warm_pool_bench.c`: full-duplex pipelined relays forwarding 128 KiB
chunks as they arrive (hops overlap, verify-before-forward per chunk
unchanged), AES-256-GCM AEAD per chunk (hardware AES ~9.7 GB/s here,
AAD=header, nonce=hop-salt||monotonic seq), 1 MiB socket buffers,
thread-local EVP contexts. Chunk sweep overhead p95 at 256 KiB:
16K 1.13 / 32K 1.07 / 64K 1.22 / 128K 0.57 / 256K 0.90 ms.
Three full paired runs (60 warm/30 cold): warm overhead p95 max
0.70 / 0.80 / 1.45 ms, all <= 1.5 ms target, errors 0. Evidence:
`warm-pool-pipelined-aead-20261218.json`. Loopback only, 4 shared
vCPU; not a WAN, privacy or 95% claim. Production still needs
replay window, circuit rotation budget and reviewed key schedule;
bench keys/nonces are not production cryptography design.
