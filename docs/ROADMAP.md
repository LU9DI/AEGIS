# AEGIS Research Roadmap

**Current experimental release: v0.24.0.** The previous v0.22.0 line remains the transport-performance baseline.

## v0.24.0 additions

- Added loopback-only two-endpoint PIR RPC with per-replica HMAC-SHA256 authentication, request/response domain separation, timestamp and bounded-nonce replay checks, and replica snapshot comparison. The demo binds only to loopback and is not encrypted or production-deployable.

## v0.23.0 additions

- Offline route scoring uses observed link RTT, a geometry-only lower bound for missing data, load/bandwidth/failure penalties, and hard relay family/ASN/subnet diversity. A pinned confirmed guard is required.
- Two-server XOR PIR reference implementation for fixed-width replicated records, with an exhaustive small-domain test showing each server's query distribution is independent of selected index.
- Chunk-level 2-of-2 XOR secret-sharing primitive with client-local manifest and SHA-256 reconstruction integrity check.
- CLI demos and threat/limits documentation. None of these components has been wired into live circuit forwarding.

## Existing transport baseline

- Experimental, local loopback three-relay TCP circuit with layered per-hop encryption, authenticated framing, bounded full-duplex streams, flow control, write batching/pipelining, signed relay descriptors and optional fairness scheduling.
- Previous network-shaper tests shape TCP byte streams and are not real IP packet loss or a WAN model.
- 64 KiB receive-credit threshold and 2 ms sparse-write flush timer remain the current defaults; experiments found no consistent reason to change these settings.

## Next work, in order

1. ~~Stress/benchmark route scoring over generated topologies: stale or falsified relay metrics, guard loss, topology churn, speed/privacy trade-offs, and concentration of selected relays.~~ Done as a deterministic research harness (`experiments/route_selection_stress.py`, report in `experiments/ROUTE-SELECTION-STRESS-REPORT-v0.27.md`): guard loss fails closed 500/500, diversity never violated, but a middle/exit pair advertising physically impossible RTTs captures a median 100% of selections. Follow-up measured (`experiments/rtt_floor_policies.py`, report in `experiments/RTT-FLOOR-POLICIES-REPORT-v0.27.md`): clamping forged RTTs to the floor still leaves median 34% capture, while dropping impossible links (0%) or penalizing the deficit (4%, baseline) works, with ~0 honest-link flags under ~100 km coordinate error. Implemented as opt-in `RoutePolicy.rtt_floor_mode` (`off` default, `penalize`, or `drop`; tolerance floor - max(2 ms, 15%), penalty factor 2x, flagged-link count surfaced on `RoutePlan`): enabling it by default remains an operator policy decision, and adaptive forgery measured (`experiments/rtt_adaptive_forgery.py`, report in `experiments/RTT-ADAPTIVE-FORGERY-REPORT-v0.27.md`): a tolerance-aware attacker advertising at the flagging threshold still captures a median 40% of selections (10x the 4% baseline) identically under off/penalize/drop, and even floor x1.3 captures 24%; floor validation bounds lying but plausible-but-false RTTs need measured/signed directory metrics.
2. Replace the loopback PIR RPC harness with a reviewed authenticated-confidential transport for independently hosted replicas; establish opaque/signed database-version commitments, quotas, privacy-preserving logs, and malicious/colluding-replica tests. The current HMAC demo is not suitable for public clients and does not encrypt traffic. Do not send actual web requests through the same identity-visible transport and then claim IP anonymity.
3. ~~Test 2-of-2 shares under simulated reordered/lost/corrupted chunks and disjoint-path failure.~~ Done as a deterministic fault-injection harness (`experiments/secret_sharing_faults.py`, report in `experiments/SECRET-SHARING-FAULTS-REPORT-v0.27.md`): loss/path failure, payload corruption, and cross-session splicing fail closed 200/200 each with 0 silently wrong plaintext, but reordering is unrecoverable without sequence binding and availability is all-or-nothing (`(1-p)**(2n)`). Add authenticated share framing only after protocol review — still pending that review; no framing was added to `src/`.
4. Build a Rust QUIC transport as a separate crate once toolchain/package access is available. Retain current TCP as the A/B control until cross-host protocol tests pass.
5. Design anonymous access credentials and ZK proof goals explicitly; no ZK cryptography is added until proof statements, issuers, revocation, replay prevention and unlinkability are defined. Partial preparation (2026-12-12): the verifiable-PIR answer statement, reference relation oracle and fail-closed backend interface are fixed in `anonlab.pir_commitment` (issues #2/#9); no proof system is selected or implemented, and anonymous credentials remain undesigned.
6. ~~Benchmark any application-specific FHE use against PIR/plain encrypted fetch; no generic FHE claim for full-page browsing.~~ Baselines done as a deterministic research harness (`experiments/pir_cost_benchmark.py`, report in `experiments/PIR-COST-BENCHMARK-REPORT-v0.27.md`): two-server PIR costs ~2x the download bytes of plain encrypted fetch and N/2x expected server XOR work per replica, while beating full-database download on wire bytes for N>=2 at R=4096. No FHE backend exists in this repo, so no FHE was measured; a future FHE proposal must beat these baselines at equal (N, R).
7. Research WebAssembly/WebTransport as a browser frontend only after transport, browser threat model, and deployment compatibility are specified.
8. Conduct independent cryptographic and traffic-analysis review before public network access.

## Non-goals and claims

AEGIS does not currently implement full garlic routing, FHE, ZK credentials, native QUIC, a WebAssembly browser client or live multipath transfer. No proof of absolute anonymity, clearnet-equivalent latency, or resistance to a global passive observer is claimed. The v0.24.0 PIR RPC is loopback-only and must not be interpreted as a remotely deployable authenticated service.
