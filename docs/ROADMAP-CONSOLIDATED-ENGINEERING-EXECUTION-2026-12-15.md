# AEGIS — Consolidated Engineering Execution Roadmap

**Date:** 2026-12-15  
**Status:** Recorded plan; implementation and evidence gates remain open  
**Default branch baseline:** `main` at `0e56befb6eb194af0770aafcd04cd99a0175d139` when this roadmap branch was created  
**Authority:** ADR-0001 and ADR-0002 merged by PR #159; issues #160–#170 track implementation/research work.

> This roadmap consolidates accepted decisions, hypotheses, dependencies and acceptance gates. A recorded issue or ADR is not evidence that a feature is implemented, tested, deployed or production-ready. Preserve failed and inconclusive results.

## 1. Executive priorities

1. **Transport rigor first:** P4c.1 deterministic simulation, then adversarial fuzzing, then P4d flow-control design and experiments.
2. **Edge research remains isolated:** complete EDGE-01 threat model before any EDGE-02 prototype; evaluate traffic-correlation mitigations in EDGE-03; compare architectures in EDGE-04.
3. **Browser ad blocking is a separate, narrow client workstream:** use Brave `adblock-rust`; v0.1 network blocking, v0.2 cosmetic filtering, v0.3 one or two measured site adapters.
4. **Commercial advertising remains disabled:** no user charge, no pay-to-unblock, no tracking. Static creative requirements and governance must be implemented and audited before accepting money.
5. **WAN benchmark is blocked:** do not publish AEGIS external performance figures until a real, deployable AEGIS path exists outside loopback.

The stated performance goals (including >=90% of direct Surface performance for external latency/goodput) remain separate from PIR performance objectives. A benchmark does not prove anonymity or query privacy.

## 2. Transport Core — P4c.1 → P4d

### Current implementation facts

The inspected `src/anonlab/telescoping.py` on `main` is Python `asyncio`, not a Rust/Tokio transport. Relevant facts from the inspected revision:

- `LinkReplayGuard` already accepts an injectable monotonic clock.
- `TelescopingClient` still calls real `time.monotonic()` for activity/lifetime checks.
- Network waits use direct `asyncio.wait_for`; connections use `asyncio.open_connection`; relay serving uses `asyncio.start_server`.
- Tasks, Events, Locks and Conditions are created directly in multiple code paths.
- The current `WINDOW_UPDATE` command is **incremental**: the decoder reads an amount and relay state applies `state.read_credit += amount`. It is not a cumulative offset protocol.

Inspected source blob at baseline: `8081f09da534e601a59028db75b6331f758cd35f`; test file blob: `6ee96611ca5070f9ebcb461001594ef99341bb95`. Reconfirm against the exact commit used by each experiment.

### P4c.1 — deterministic simulation (#160)

Introduce small, portable event-driven contracts while retaining the production `asyncio` runtime:

- `Clock`: monotonic virtual time; wall clock only for protocol timestamps; high-resolution counter for real profiling.
- `Scheduler`: deterministic event ordering; stable tie-break by monotonically increasing event sequence; virtual timer advancement.
- `Transport`: abstract endpoint/frame send/receive/close; real asyncio-socket adapter and bounded in-memory adapter.
- `FaultInjector`: seeded delay, drop, duplicate, reorder, backpressure, write/read failure, abrupt close and half-close.
- `Seed`: deterministic synthetic fixtures and simulator decisions only. Never replace `os.urandom` or production CSPRNGs with predictable randomness.

Phases:
- **P4c.1-A:** inject clocks into replay and client lifetime/idle/flush timeouts.
- **P4c.1-B:** bounded in-memory transport with explicit backpressure.
- **P4c.1-C:** deterministic scheduler, fault injection and JSONL event log.
- **P4c.1-D:** CI repeats fixed seeds and checks event-log/result digests; real socket integration stays a separate suite.

Required invariant: same source revision + configuration + seed yields the same virtual event sequence and result. A deterministic scenario must not accidentally call real sockets, real sleep or real-clock timeouts. Real-network integration is not claimed to be deterministic.

### Atheris fuzzing (#161)

Use **Atheris** for current Python decoder/state-machine targets. Do not run `cargo-fuzz` against Python. Reserve cargo-fuzz for any future Rust parser/component.

Separate targets:
1. Frame decoder and nested length/envelope parser.
2. `WINDOW_UPDATE` body decoder.
3. Duplex stream state machine: duplicates, reordering, bursts/micro-updates, EOF, half-close, cancel, timeout, abrupt close and concurrent cleanup.
4. Lifecycle/backpressure paths: bounded queues, pending ACKs, waiters and task shutdown.

Preserve minimized reproductions as regression fixtures. Fuzzing is not a proof of no memory leak; use resource checks and native sanitizers when a native component exists.

### P4d — bounded BDP-aware flow control (#162)

First preserve the current incremental semantics. Any cumulative-offset design is a **wire-protocol change** requiring explicit versioning/negotiation and a formal state machine. Never mix relative increments and absolute offsets.

Research formula:

`BDP = estimated_goodput_bytes_per_second × estimated_RTT_seconds`

`W_target = clamp(BDP + burst_budget, W_min, W_max)`

The rate and RTT estimates are bounded/smoothed. A harness-provided BDP is experimental configuration, never trusted peer input.

Four independent hard bounds:
1. Bytes per stream.
2. Bytes per connection/circuit.
3. In-flight control-update count.
4. Maximum bytes per individual update.

Specify duplicate/reorder idempotency, monotonicity, overflow/wraparound, backpressure, fairness/starvation, sparse streams, cancellation, EOF and fail-closed behavior. Validate in deterministic simulation and Atheris before changing defaults.

## 3. Oblivious Edge — EDGE-01 → EDGE-04

Research documents already exist:
- `docs/research/oblivious-edge/EDGE-01-FEASIBILITY-THREAT-MODEL.md`
- `docs/research/oblivious-edge/OBLIVIOUS-EDGE-FIVE-LAYER-ROADMAP.md`

These documents expressly separate research from implementation.

### EDGE-01 — trust model and reproducible attestation builds (#163)

Investigate heterogeneity across hardware, operators, firmware, ASNs, facilities, cloud accounts, administration and attestation authorities. Candidate platforms may include AWS Nitro/ARM for ingress and AMD SEV-SNP or Intel TDX for egress, but diversity of CPU vendor alone is not independent trust.

Use hermetic Nix/Bazel builds, pinned toolchains/dependencies, independent rebuilds and signed provenance. Bind source revision and artifact digest to each platform's native attestation measurement. Do not treat Nitro PCRs, SEV-SNP launch measurement and TDX MRTD/RTMR values as interchangeable. Validate nonce freshness, ephemeral-session-key binding, certificate chain, TCB/revocation, debug state, update and rollback policy.

**Gate:** approve, reject or mark inconclusive before EDGE-02. No production implementation authorization is implied.

### EDGE-02 — isolated prototype (#164)

Only after EDGE-01 approval. Prototype ingress/egress separation, attestation and ephemeral key binding in an isolated environment. Measure TTFB, FCP, LCP, full page load, RTT, goodput, setup, failures, CPU, RAM and transferred bytes. Distinguish loopback, emulated network and WAN. Test compromised ingress/egress, collusion, replay, invalid quotes, key mismatch, update/rollback and failure behavior.

No production path or anonymity claim.

### EDGE-03 — cover-traffic experiments (#165)

Compare four predeclared regimes:
1. No cover traffic.
2. Fixed cadence.
3. Adaptive traffic with smoothed transitions.
4. Crowd/session-threshold activation.

A count of k sessions does not prove k-anonymity. Abrupt enable/disable transitions may leak low occupancy and are explicit adversarial test cases.

Measure correlation attack top-1/top-k, false matches, calibration, confidence, bandwidth overhead, latency, CPU/RAM/energy and low/medium/high concurrency. Include single-side and two-sided observers, malicious nodes, collusion, adaptive/open-world attackers, multiple seeds and group-disjoint data. Do not adopt a regime from intuition or a toy classifier.

### EDGE-04 — architecture comparison (#166)

Compare AEGIS-native Oblivious Edge, multi-stage/multi-hop and hybrid candidates under one explicit AEGIS threat model. Evaluate privacy, correlation, trust domains, performance, cost, scalability, availability and operational complexity. Tor may be an external reference, not the architecture target. No predetermined winner.

## 4. Browser Ad Blocking — v0.1 → v0.3

### Accepted decisions

PR #159 merged these decisions into `main`:
- [ADR-0001 — adblock-rust and narrow v0.x scope](adr/ADR-0001-adblock-rust-and-v0.1-scope.md)
- [ADR-0002 — advertiser policy before monetization](adr/ADR-0002-advertiser-policy-before-monetization.md)

### Implementation gate (#168)

Use Brave `adblock-rust` in-process; use ABP/EasyList and compatible uBlock resources. Do not expand the custom Python parser into a competing production rules engine.

- **v0.1:** network filtering with selected, pinned EasyList/EasyPrivacy and compatible uAssets.
- **v0.2:** supported cosmetic selectors plus browser DOM/mutation-observer application.
- **v0.3:** one or two high-value site adapters with versioned regression tests.
- Semantic classification, Android-wide filtering and YouTube/video-specific work remain later research.

### Uniform compiled profile

Use one canonical default rules profile per release cohort; retain per-user exceptions locally only. If using `Engine::serialize()`, treat it as a cache artifact whose compatibility is bound to the exact engine version/features/target; do not assume cross-minor compatibility.

Signed manifest must bind crate version, features, target/runtime, source revision, list URLs/revisions/hashes, build toolchain, serialized format, artifact size/digest and signing key. Verify signature/digest before deserialization; reject unsupported/corrupt data; retain last-known-good artifact.

### Filter-list canary

Every candidate update runs against a versioned, permissioned corpus before promotion. Check false positives, allowed/blocked requests, navigation, login, forms, downloads, media, layout, DOM, console errors, page-load impact, CPU, memory and filter-decision latency. Pre-register severe-regression thresholds; reject failing updates and preserve the previous known-good snapshot.

### PR #158 reconciliation

PR #158 remains an **open experimental PR** containing a custom parser and semantic classifier. This conflicts with the accepted ADR's production-engine and scope decisions. Do not merge it unchanged. Review whether its tests/corpus can remain as research fixtures, then either refactor its production path to `adblock-rust` or keep/close the experimental branch with its limitations clearly documented. No automatic deletion of research artifacts.

### Preconnect (#169)

Do not transfer flow-control credits saved by blocked ad requests: those credits are scoped to a stream/connection, not fungible bandwidth. A separate, opt-in research experiment may evaluate conservative same-origin preconnect to the user-selected primary origin, subject to socket/DNS/TLS limits, cancellation, relay-policy compliance and metadata-leak analysis. No speculative third-party preconnect and no default enablement without evidence.

## 5. Monetization and advertiser governance

ADR-0002 is binding design direction, not a launched marketplace:
- Free pays zero money, blocks ordinary ads/trackers, sees company-paid ads in separate AEGIS inventory with **no opt-out** (Lucas final model); optional Pro blocks everything incl. paid ads.
- Payment never creates exceptions to blocker, tracker, anti-fingerprinting or site rules.
- No tracking, fingerprinting, cookies, pixels, beacons, per-user impression callbacks or user-level reports.
- Company payment may later use per permitted impression or monthly subscription. CPM anchor and percentage X remain undecided.
- No billing or paid inventory until public eligibility/creative/review/appeal rules, technical isolation, identified+capped no-tracking ads, aggregate anti-fraud accounting, audit and legal review exist.

### Static creative standard (#170)

Draft initial profile:
- Text plus raster JPEG/PNG/WebP only.
- No JavaScript, HTML executable content, inline handlers, active CSS/SVG, WebAssembly, iframe, worker, embedded media, remote resources, cookies, pixels, beacons, impression callbacks or click-tracking redirects.
- Catalog batch download; selection and rendering local.
- One declared landing URL opened only after explicit user action; blocker remains active.
- Preliminary maximum 128 KiB per creative, subject to legibility/accessibility/device validation.
- Public signed/versioned record includes creative ID, exact payload SHA-256, advertiser accountability, approval signature, policy version, category, MIME, size, landing domain, validity, expiry/revocation and catalog/signing-key version.

A hash proves payload identity, not truthfulness, legality or safety. No money or paid serving until conformance tests and governance gates pass.

### Optional AEGIS Pro — proposed advertiser suppression (#173)

A new proposal is tracked in [ADR-0003](adr/ADR-0003-pro-tier-advertiser-suppression.md) and [Issue #173](https://github.com/LU9DI/AEGIS/issues/173):

- A valid Pro entitlement suppresses all AEGIS-owned paid/sponsored placements across first-party surfaces, regardless of advertiser payment, bid, campaign or prior Free-tier display preference.
- Advertisers cannot identify Pro users, buy a Pro audience, receive a suppression signal or obtain impression data for Pro users.
- Pro does not buy stronger network blocking, tracker protection or anti-fingerprinting; those protections remain identical and free.
- **Lucas final model (supersedes opt-in/opt-out):** Free blocks ordinary ads/trackers, sees company-paid AEGIS-channel ads with **no opt-out**, never pays money; companies pay % of ad value or monthly company subscription. Pro (optional, never forced) blocks everything incl. paid ads + 20 domains/short-domain priority + capacity/control benefits (larger custom quotas, expanded encrypted sync, more devices/profiles, larger bounded PIR quotas, advanced local controls, support). No Free degradation to push upgrades; no untested network-priority/latency promise. Expiration/cancellation returns to Free, disclosed in advance.
- Guardrails: paid ads identified, frequency/format-capped, no tracking; payment never unlocks tracker/blocker exception; AEGIS spaces only, no ads over third-party content without authorization; monetization only after public policy. Honest risk: Free-no-opt-out is more coercive than Brave's opt-in Rewards — expect rejection/churn, measure it.

ADR-0003 is Proposed; it does not silently supersede ADR-0002 or authorize billing.

## 6. External benchmark — Surface vs Tor vs AEGIS (#167)

Blocked until AEGIS has a deployable external path beyond loopback. Use one controlled endpoint, identical payloads/workloads, randomized/interleaved arm order, registered warmups, immutable trials and failures. Measure TTFB, goodput, RTT/jitter, p50/p95/p99, completion, stability/errors, setup, bytes, CPU and memory across residential/mobile providers and regions.

Opt-in synthetic benchmark client only; no browsing history or unnecessary personal telemetry. Keep loopback/emulated/WAN tiers distinct. >=90% criteria for external latency/goodput are predeclared and separate from PIR objectives. The benchmark is not anonymity proof.

## 7. Dependency graph and work order

```text
P4c.1 deterministic simulation (#160)
        |
        +--> Atheris fuzzing (#161)
                    |
                    +--> P4d flow-control design/implementation (#162)

EDGE-01 trust model/build/attestation (#163)
        |
        +--> EDGE-02 isolated prototype (#164)
        |          |
        |          +--> EDGE-04 architecture comparison (#166)
        |
        +--> EDGE-03 cover traffic (#165)
                   (may begin as threat/experiment design; realistic traces depend on EDGE-02)

adblock-rust implementation + signed profile/canary (#168)
        |
        +--> v0.2 cosmetics
                  |
                  +--> v0.3 site adapters

Static creative conformance (#170)
        |
        +--> only after blocker and advertiser governance gates

Preconnect hypothesis (#169) is independent; never reuse flow-control credit.

External benchmark (#167) is blocked on a real deployable AEGIS WAN path.
```

## 8. Issue register

| Issue | Workstream | Current status |
|---|---|---|
| [#160](https://github.com/LU9DI/AEGIS/issues/160) | P4c.1 deterministic simulation | Open — specified |
| [#161](https://github.com/LU9DI/AEGIS/issues/161) | Atheris fuzzing | Open — blocked on P4c.1 seams |
| [#162](https://github.com/LU9DI/AEGIS/issues/162) | P4d BDP-aware flow control | Open — design/implementation gate |
| [#163](https://github.com/LU9DI/AEGIS/issues/163) | EDGE-01 heterogeneous TEE/builds | Open — research |
| [#164](https://github.com/LU9DI/AEGIS/issues/164) | EDGE-02 isolated prototype | Open — gated on EDGE-01 |
| [#165](https://github.com/LU9DI/AEGIS/issues/165) | EDGE-03 cover traffic | Open — research |
| [#166](https://github.com/LU9DI/AEGIS/issues/166) | EDGE-04 architecture comparison | Open — gated on evidence |
| [#167](https://github.com/LU9DI/AEGIS/issues/167) | External Surface/Tor/AEGIS benchmark | Open — blocked on WAN path |
| [#168](https://github.com/LU9DI/AEGIS/issues/168) | Adblock v0.1 engine/profile/canary | Open — ADR implementation |
| [#169](https://github.com/LU9DI/AEGIS/issues/169) | Safe same-origin preconnect research | Open — separate experiment |
| [#170](https://github.com/LU9DI/AEGIS/issues/170) | Static creative conformance | Open — monetization gate |\n| [#173](https://github.com/LU9DI/AEGIS/issues/173) | Pro entitlement and absolute sponsored-placement suppression | Open — product/ADR proposal |

## 9. Completed records and uncompleted work

- **PR #159:** merged to `main` as `0e56befb6eb194af0770aafcd04cd99a0175d139`; records ADR-0001 and ADR-0002. It changed documentation only.
- **Issue #160:** created with detailed P4c.1 implementation contract. No source change or tests are claimed by that issue.
- **Issues #161–#170:** registered as the remaining work packages described above.
- **PR #158:** still open at the time of this roadmap; reconcile against ADR-0001 before merge.
- No implementation, CI campaign, fuzz run, BDP experiment, TEE build, dummy-traffic result, WAN measurement, ad marketplace, billing or deployment is claimed completed by this roadmap.

## 10. Evidence discipline

Every implementation or experiment must identify exact branch/commit, clean/dirty state, commands, environment, fixtures/dataset, seeds, sample counts, raw artifacts and SHA-256 digests. Separate assumptions, measured results, derived metrics and interpretation. Preserve failures and inconclusive runs. A local loopback result is not a WAN result; a TEE quote is not proof of bug-free code; a successful fuzz campaign is not formal verification; a signed list is not proof of no false positives.
