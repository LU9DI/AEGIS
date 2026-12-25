# AEGIS — Product and Architecture Idea Register

**Date:** 2026-12-15  
**Status:** Consolidated idea inventory; not a release authorization  
**Scope:** Product intent, privacy guarantees, network architecture, research directions, monetization and release constraints.

> This register preserves the ideas and design directions discussed for AEGIS and links them to the existing engineering documents. It deliberately distinguishes product invariants from candidate mechanisms and from implemented code. An idea appearing here is not evidence that it is implemented, secure, independently reviewed or production-ready.

## 1. Product purpose

AEGIS is intended to become a privacy- and anonymity-oriented browsing/network product: users should be able to access the ordinary Internet while reducing the ability of websites, trackers, network intermediaries and infrastructure operators to identify them or correlate their activity.

The product goal is practical everyday use, not merely encryption of payloads. The design must consider identity, IP addresses, destinations, query indices, timing, traffic volume, packet sizes, connection patterns, browser fingerprinting, logs and cross-service correlation.

**Non-claims:** AEGIS is not currently a production-ready anonymity network, does not provide a proven defense against a global passive observer, and must not be described as equivalent to Tor or as guaranteeing anonymity until the protocol and independent review gates are met.

## 2. Product and privacy invariants

1. Privacy and security are defaults, not premium add-ons.
2. Core browsing and baseline tracker/ad blocking must remain useful on Free.
3. No user should be forced to subscribe to obtain basic privacy, security, normal browsing or an ad-free choice.
4. No advertiser payment can buy access to a person, user profile, browsing history, device identity, tracking permission or exception to a blocker.
5. AEGIS must minimize data collection and retention; pseudonymous identifiers are still potentially correlatable.
6. Product, network and payment systems should be designed so that no single service can link payer identity, browsing activity and entitlement redemption.
7. Claims must be scoped to measured and reviewed evidence. A successful unit test, local simulator or cryptographic channel does not prove network anonymity.

## 3. Network architecture ideas

### 3.1 Multi-hop onion/garlic-routed network

The intended network direction is a multi-hop circuit with entry/guard, middle and exit roles. Each relay should learn only the information required for its adjacent hop; later-hop descriptors and destination details must remain hidden from earlier relays. Circuit extension should travel through the existing circuit rather than have the client independently contact every relay, which would disclose the route to the access network.

Candidate/required properties:
- layered authenticated encryption and independent directional keys per hop;
- forward-secret key establishment and explicit key rotation/erasure;
- authenticated, signed, expiring and revocable relay descriptors;
- mutually authenticated relay-to-relay links and identity binding;
- replay protection, circuit/stream isolation, sequence spaces and robust teardown;
- bounded hops, concurrency, memory, queues, timeouts and failure recovery;
- exit isolation and a separately defined safe exit policy;
- no leakage of future-hop metadata through plaintext, errors, logs, metrics or frame lengths.

The existing telescoping design and loopback POC are research foundations, not a distributed production protocol. The custom KDF and protocol require independent cryptographic review; do not claim Tor-wire compatibility.

### 3.2 Traffic-analysis resistance

Encryption alone does not hide timing, volume, direction, packet size, connection lifetime or access patterns. Research directions include:
- cover traffic and padding, including fixed-cadence and adaptive regimes;
- batching and mixing, with explicit delay/latency and congestion costs;
- multi-user relay pools so dummy traffic is not merely independent noise from one circuit;
- route diversity and guard/ASN/family constraints;
- evaluation against entry/exit collusion, multi-point observers and broad passive observers.

No cover-traffic regime is selected as a production default. Compare privacy benefit, bandwidth overhead, latency tails, queueing and classifier success with reproducible experiments. A count of sessions is not a proof of k-anonymity.

### 3.3 Peer and infrastructure diversity

Evaluate independent operators, networks/ASNs, hardware, firmware, regions and attestation roots. Avoid relying on multiple nominal servers that share the same administrator, cloud account, region, software supply chain or failure domain. Document Sybil, eclipse, collusion and common-mode risks.

## 4. Private information retrieval and private data access

PIR is intended to let a client retrieve an indexed record without revealing the requested index to an individual server, supporting private access to selected network metadata/catalogue records. It is not a general mechanism for fetching arbitrary web pages at line speed.

Recorded research directions:
- two-server XOR PIR as a simple reference construction, with the explicit non-collusion assumption;
- multi-server/four-server consistency approaches as a separate research line, with operator independence and collusion thresholds specified;
- single-server lattice-PIR candidates (for example, SimplePIR/DoublePIR, Spiral and SealPIR) for comparison;
- MPC/secret-sharing approaches, with protocol-specific costs rather than assuming Shamir sharing alone defines efficient PIR;
- authenticated immutable snapshots and signed manifests;
- freshness, epochs, nonces, anti-replay, anti-rollback and durable authority state;
- verifiable answers that bind the hidden query, answer, snapshot root, epoch, schema and request nonce without revealing the query index.

**Critical distinction:** TLS authenticates a channel; a signature or Merkle root authenticates data/snapshot state; neither proves that a replica computed the PIR answer correctly. A Merkle inclusion proof that exposes the row index is not a privacy-preserving PIR proof.

Candidate proof directions include ZK/SNARK/STARK constructions, verifiable linear-query commitments and validation-query privacy-with-abort. No proof backend is approved merely by being listed here. The proof statement, setup assumptions, soundness, privacy leakage, proof size, prover/verifier cost and failure behavior must be evaluated.

A historical four-server consistency / proof-of-parity idea is retained as a research direction, not a validated security construction. Its exact threat model, collusion threshold, proof semantics and source artifacts must be reconciled before it can be considered an approved protocol.

## 5. Data integrity, state and resilience

Candidate controls across the network and PIR control plane:
- Ed25519 or another reviewed signature scheme for manifests/descriptors, with explicit key IDs and rotation;
- monotonic epochs/sequences and fresh nonces to reject replay and rollback;
- append-only or otherwise auditable authority journals where required;
- authenticated snapshot roots and strict schema/record-width binding;
- fail-closed behavior for stale, mismatched, malformed or unverifiable data;
- bounded replay caches and durable replay state where the threat model requires survival across restarts;
- explicit recovery, revocation, key-compromise and rollback procedures.

These controls must be integrated and tested at the relevant trust boundary. A local journal or signature alone does not solve distributed consensus or malicious-replica correctness.

## 6. Transport, routing and latency research

The following are complementary candidates or experiments, not a single selected stack:
- QUIC/HTTP/3 and stream multiplexing;
- Multipath QUIC only where library/protocol support is verified;
- OHTTP relay/gateway separation for selected requests;
- application-layer E2EE with endpoint-held keys;
- blind tokens / Privacy Pass-style credentials for unlinkable authorization;
- cache, local indexes and privacy-reviewed prefetch;
- fountain/erasure coding for suitable large transfers;
- reverse proxies and edge execution, with provider visibility and trust boundaries documented;
- WireGuard/Tailscale for node/admin connectivity, not as an anonymity guarantee;
- FHE for narrowly scoped control-plane computations, not as a default per-packet data plane;
- mesh transport as an optional access/last-mile layer, not a claim that local radios create a global anonymous Internet.

Every candidate requires reproducible benchmarks, explicit fallback, privacy leakage analysis and failure testing. Do not infer lower latency from protocol names or vendor claims.

## 7. Browser-side blocking and compatibility

The browser-side protection workstream is deliberately separate from the anonymity transport:
- Brave `adblock-rust` is the selected v0.x filtering engine direction;
- upstream ABP/EasyList and compatible uAssets rules are preferred over a bespoke rules language;
- network blocking precedes cosmetic filtering and narrowly scoped site adapters;
- per-site exceptions remain local;
- signed, versioned, reproducible filter artifacts and staged canary updates are required;
- unsupported syntax and compatibility gaps must be reported, not silently reinterpreted;
- normal navigation, login, media, downloads, forms and benign page behavior must remain functional.

Do not promise universal or permanent blocking, YouTube/SSAI separation, DNS/VPN-wide protection or arbitrary video-ad removal without separate evidence and platform-specific work. Blocking must not be coupled to PIR semantics.

## 8. Monetization: two independent optional streams

### 8.1 Company-funded AEGIS inventory

Companies may pay for reviewed placements in a separate AEGIS-controlled inventory, potentially by permitted aggregate impression value (reference CPM × a still-undecided percentage) or a monthly company subscription.

This is not permission to:
- whitelist an advertiser's ordinary third-party ads;
- bypass network, cosmetic, tracker or anti-fingerprinting rules;
- inject ads into third-party pages or video streams;
- track, profile, fingerprint or identify users;
- expose user-level browsing or impression histories to advertisers.

**Lucas final model (supersedes opt-in/opt-out):** Free blocks ordinary ads/trackers, sees company-paid ads in this separately identified inventory **with no opt-out**, and never pays money; companies pay a percentage of ad value or a monthly company subscription. Ads must be identified, frequency/format-capped, non-autoplay, no-tracking; selection local; reporting aggregate-only. Channel starts in AEGIS spaces — no ads over third-party content without authorization; payment never unlocks a tracker/blocker exception; monetization only after public policy. Honest risk: Free-no-opt-out is more coercive than Brave's opt-in Rewards and may drive rejection/churn; measure it, don't assume mainstream adoption.

### 8.2 AEGIS Pro subscription

Pro is an optional, higher-priced and deliberately selective premium tier. It is not a paywall for privacy and must not be justified by degrading Free.

The intended Pro distinction (optional, never forced):
- blocks everything, including absolute exclusion of advertiser-funded placements regardless of advertiser spend or contract;
- 20 domains with priority for short domains;
- capacity/control benefits: larger custom rule/domain quotas, expanded encrypted sync, more devices/profiles, larger bounded PIR quotas, advanced local controls, and support. No Free degradation to push upgrades; no network-priority/latency promise until measured.

Those capabilities are candidates, not an approved final bundle. Exact price, quotas, billing period and service levels remain undecided and require product research and cost modelling. Pro must not automatically mean faster routing, priority network treatment or a dedicated TEE, because observable tier differences may harm anonymity and fairness.

### 8.3 Free-tier guarantee

Free must remain a complete, genuinely useful product:
- core privacy, tracker blocking, essential security and normal browsing remain available;
- users see company-paid AEGIS ads with no opt-out (final model) and never pay money;
- no artificial degradation of privacy, performance, reliability, update access or usability to force upgrades;
- no dark patterns, forced account creation or subscription pressure;
- limits must be proportionate, technically justified, transparent and not artificial friction.

Earlier opt-in/opt-out variants are superseded by Lucas's final model. Pro cannot be the only way to obtain basic privacy/tracker protection, which Free keeps in full; Pro adds total ad suppression plus capacity/controls.

## 9. Payment privacy and anonymous entitlement

Payment privacy should approach the network's privacy goals. The target is unlinkability between payer identity, Pro entitlement redemption and network activity, subject to payment-provider, legal, fraud and operational limits.

Candidate architecture:
- separate billing processor, entitlement issuer and anonymous redemption service;
- blind-signed or otherwise unlinkable, short-lived, scoped entitlement credentials, only after protocol review;
- the issuer should not learn where/when a credential is redeemed; redemption should not learn payer identity;
- no names, emails, card/PIX references, invoices, billing customer IDs or stable subscriber IDs in transport, PIR, ad-selection or browsing logs;
- minimize retention and staff access, and document what the payment provider versus AEGIS can see.

Threats include timing/IP correlation, device identifiers, support/recovery workflows, token theft/replay/double-spending, expiry/revocation, refunds/chargebacks, issuer compromise and issuer/redemption collusion. Cards, PIX, app-store billing and cryptocurrency are not presumed anonymous. Do not claim absolute anonymity where the payment rail or law does not permit it.

## 10. Advertising payload safety and accountability

The initial permitted creative direction is static text plus allowlisted raster media; no executable HTML/JS/CSS/SVG/WASM, remote subresources, pixels, beacons or per-view callbacks. Catalogs should be fetched and cached in batches; selection/rendering stays local. A declared landing URL opens only after user action and without click-tracking redirects.

Signed, versioned public approval/revocation records should bind payload hash, advertiser accountability, policy version, MIME/size, landing-domain policy, validity and signing key. Aggregate accounting must define cohort thresholds, anti-fraud, replay/double-counting and rare-category leakage. No paid inventory launches before public policy/governance, technical isolation, audit and legal prerequisites pass.

## 11. Product and network indistinguishability

Free and Pro should avoid network-visible differences that reveal subscription status. In particular, catalog/manifest retrieval cadence, batch structure and update behavior should be equivalent where feasible; Pro suppression should happen locally. Test packet sizes, timing, connections, cache behavior, retries and update cadence. If indistinguishability cannot be achieved, document the residual leakage rather than claiming it.

The same principle applies to payment: avoid a stable subscriber identifier that can be correlated across billing, entitlement, PIR and transport services.

## 12. Research and validation programme

Required evidence tracks include:
- deterministic transport simulation with injectable clock/scheduler/transport/fault injector/seed;
- adversarial fuzzing of frame decoders and stream state machines;
- bounded BDP-aware flow control with explicit stream/connection limits;
- diverse TEE and attestation-root evaluation, reproducible builds and supply-chain review;
- cover-traffic classifier evaluation under multiple regimes;
- common-workload Surface vs Tor vs AEGIS WAN benchmarks only after a deployable AEGIS path exists;
- browser filter-list canaries and real compatibility corpus;
- independent cryptographic, protocol, privacy, abuse and operational review.

Preserve failed and inconclusive results. Report p50/p95/p99, goodput, TTFB, jitter, errors, CPU, memory, packet sizes and overhead. A benchmark is not an anonymity proof.

## 13. Governance and release gates

- Keep product decisions, research hypotheses, implementation status and measured evidence separately labeled.
- Do not enable advertiser billing or paid placements before public policy, separation, aggregate accounting, anti-fraud, legal review and independent audit.
- Do not enable remote PIR for sensitive use until answer correctness is verifiable without revealing the query and the construction passes adversarial review.
- Do not operate a public anonymity network until protocol, key management, relay authorization, exit policy, isolation, traffic-analysis, abuse and independent security gates pass.
- Keep the project license decision explicit; public repository visibility is not a license.
- No feature is production-ready solely because a roadmap, issue, ADR, test stub or prototype exists.

## 14. Coverage map and open items

| Idea area | Existing canonical record | Status / remaining action |
|---|---|---|
| Onion/telescoping relay architecture | `TELESCOPING_EXTENSION_DESIGN.md`, `THREAT_MODEL.md` | Research POC; production protocol and independent review open |
| PIR and verifiable answers | `AEGIS_V0.27_VERIFIABLE_PIR_DESIGN.md`, implementation status, Issues #2/#9/#13 | No production proof backend; remote PIR fail-closed |
| PIR snapshots, RPC and replay | `PIR_*.md`, Issues #18/#21/#23/#30 | Prototype controls; distributed/durable hardening remains |
| Privacy/performance alternatives | `architecture/PRIVACY-PERFORMANCE-ROADMAP.md`, Issues #14–#16 | Candidate research, not selected integrated stack |
| Ad blocking | ADR-0001, Issue #168, PR #158 | Narrow staged scope; implementation/review gates apply |
| Company monetization | ADR-0002, Issue #157 | Disabled until prerequisites pass |
| Pro and anonymous entitlement | ADR-0002, Issue #173, PR #175 | Policy proposal; no billing/token implementation |
| Free-tier non-coercion | ADR-0002, PR #175 | Product invariant documented in PR branch; not in main until merge |
| Anonymous payments | ADR-0002, PR #175 | Threat-model requirement; no payment rail/protocol implemented |
| Transport/edge experiments | Consolidated engineering roadmap, Issues #160–#170 | Sequenced research and implementation tasks |
| Four-server PIR / parity-proof line | Historical research context; exact artifact linkage still required | Preserve as experimental direction; do not treat as verified protocol |

## 15. Change control

This register is an index and preservation document, not a replacement for technical ADRs, threat models or test specifications. A candidate becomes an accepted decision only through a reviewed ADR. An implementation claim requires code, tests and reproducible evidence. A production claim additionally requires independent review and deployment evidence.

When a conflict appears, resolve it in the owning ADR and update this register; do not silently treat a later idea as implemented or retroactively approved.
