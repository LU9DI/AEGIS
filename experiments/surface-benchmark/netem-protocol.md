# Netem comparison protocol: surface / Tor / Loopix / AEGIS

Preregistered 2026-12-18. Das trilemma: strong anonymity + low latency
+ low overhead are not promised simultaneously; each AEGIS profile
declares its sacrifice (adaptive_shaping.trilemma_declaration).

## Hypotheses
- H1 adaptive shaping window lowers WF/flow-matching at bounded overhead.
- H2 native dataplane warm overhead < 1.5 ms/hop.
- H3 RACK-TLP recovers tail loss faster than RTO-only under netem loss.
- H4 randomized corridors raise route entropy under latency ceiling.
- H5 anti-WF edge shaping is fail-closed (failure blocks, never raw).

## Setup (tc netem, same host/conditions, paired interleaved)
Profiles: N1 LAN clean; N2 delay 120ms jitter 30ms loss 1%;
N3 delay 200ms jitter 80ms loss 5% duplicate 1% reorder 2%;
N4 partition 100% loss one hop 45s then restore.
Arms: surface direct, Tor, Loopix/mixnet reference, AEGIS
speed/balanced/privacy. Same payloads 64B/1KiB/32KiB/256KiB, n>=30
pairs/arm/profile, warmup discarded, order interleaved.

## Metrics, reported separately (never blended into one score)
- Latency p50/p95/p99 absolute + paired overhead vs surface.
- Throughput ratio vs surface; error rate.
- Overhead % bytes (padding/cover/framing).
- WF: classifier accuracy/AUC on shaped vs unshaped traces.
- Flow matching: adversary entry/exit correlation success rate.
- Route entropy bits (H4); recovery time after N4, corrupted bytes=0.

## Evidence manifest (evidence_manifest/v1)
Required: commit_sha, dirty=false, inputs_sha256, seeds, environment,
netem profile, arm, metrics above, gates.failed. license_spdx null
caps verdict at pass-with-restrictions, never plain PASS. Loopback/
netem is not WAN evidence; no anonymity claim from latency numbers.
