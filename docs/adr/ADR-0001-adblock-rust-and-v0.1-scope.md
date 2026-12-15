# ADR-0001: Use adblock-rust and keep the first blocker release narrow

- **Status:** Accepted — implementation pending
- **Decision date:** 2026-12-15
- **Scope:** AEGIS browser ad/tracker filtering
- **Related:** [Issue #157](https://github.com/LU9DI/AEGIS/issues/157); experimental prototype in PR #156

## Context

The experimental `src/anonlab/adblock.py` parser and synthetic corpus are useful as a first exploration only. They do not establish real-world blocking coverage and should not become a second, bespoke filtering engine.

AEGIS still has a more important project-level gate: the privacy/PIR core has not met the stated 95%-of-direct performance objective. Ad blocking must not delay that work or be coupled to PIR protocol changes.

Brave's `adblock-rust` crate already provides ABP/EasyList-style network filtering, cosmetic filtering, resource replacements, hosts syntax, uBlock Origin syntax extensions, and content-blocking conversion support. At this decision date, the latest published crate inspected is `adblock 0.13.7`. The crate declares **MPL-2.0**.

References:
- [adblock-rust repository](https://github.com/brave/adblock-rust)
- [adblock 0.13.7 documentation](https://docs.rs/adblock/0.13.7/adblock/)
- [EasyList repository and list policy](https://github.com/easylist/easylist)
- [uBlock Origin filter resources](https://github.com/uBlockOrigin/uAssets)
- [Chrome Declarative Net Request](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest/)
- [Apple Safari content blocking](https://developer.apple.com/documentation/safariservices/blocking-content-with-your-safari-web-extension)

## Decision

### Engine and rule formats

1. Use **Brave `adblock-rust`** as the filtering engine. Integrate it in-process with the browser host; do not spawn a subprocess for every request.
2. Use upstream **ABP/EasyList syntax** and compatible upstream uBlock Origin resources. Do not design a custom filter-rule language or reimplement a parser for v0.x.
3. Treat unsupported rules and syntax as explicit compatibility gaps. Count and report them; never silently reinterpret them as supported.
4. Pin the crate version and dependency graph for each reproducible build. The first integration candidate is `adblock = 0.13.7`; implementation must run its build, API, compatibility, license and performance checks before release.
5. Keep browser-specific request interception and DOM integration behind thin host adapters. The adapter translates browser events into engine inputs; it does not become a second rules engine.

### Filter lists and privacy

1. Start with selected upstream **EasyList / EasyPrivacy** lists and selected **uAssets** lists only where the required syntax is supported.
2. Download the complete selected public lists over HTTPS, cache them locally, and update them on a controlled schedule. Public filter lists are not private queries: **PIR is not justified for list distribution in the initial implementation**.
3. Do not send visited URLs, page hosts, DOM content, matched rules, or per-user browsing telemetry to list publishers or AEGIS servers.
4. For reproducibility, record each list's canonical source URL, upstream revision/date, SHA-256, license/terms, attribution and supported-rule count for test fixtures and release manifests.
5. Do not vendor or redistribute a list until its own license and attribution requirements have been checked. Filter-list licensing is separate from the `adblock-rust` MPL-2.0 license. The AEGIS project license is still undecided; compatibility review is required before distribution.

### Uniform baseline profile and compiled filter cache

1. v0.1 uses one canonical default ruleset/profile for every client in the same release cohort. Do not let the server assign per-user combinations of lists. This reduces configuration variation visible to sites, but **does not make clients un-fingerprintable**: sites can still infer blocking behavior and release version from requests that do or do not occur.
2. Per-site allowlists and user exceptions remain local-only. They are never uploaded, synchronized as user identity data, or included in per-user telemetry.
3. A precompiled binary cache may be generated from `adblock-rust`'s `Engine::serialize()` output to reduce startup work. Treat it as a versioned cache artifact, **not a stable cross-version interchange format**: the engine documents that later versions may not deserialize earlier minor-version data.
4. The signed artifact manifest must bind: exact crate version, enabled features, target/runtime compatibility, canonical source-list URLs and revisions, list SHA-256 digests, build/source revision, generation tool version, artifact byte length and SHA-256, artifact format/version, and signing key identifier.
5. Verify manifest signature and artifact digest **before** deserializing. Reject unknown format versions, mismatched engine versions, corrupt/truncated artifacts and untrusted signers; retain the last known-good artifact. Do not silently fall back to an unsigned or partially parsed ruleset.
6. Distribute the same canonical profile and artifact to all clients for a release target only after cross-platform compatibility is demonstrated. If the serialized cache is target-specific, publish deterministic per-target artifacts generated from the same pinned ruleset manifest; do not pretend their bytes are necessarily identical across architectures.

### Filter-update canary and transport separation

1. An upstream list update is a candidate, not an automatic production update. Run a staged canary against a pinned, permissioned browser corpus before signing/promoting it.
2. The canary must measure newly blocked and newly allowed requests, false positives, navigation and login flows, media playback, downloads, forms, layout/DOM regressions, console errors and added CPU/memory/latency. Compare against the previous known-good list snapshot.
3. Pre-register thresholds for severe breakage and false-positive regressions. A failing canary blocks promotion and preserves the last known-good lists and compiled artifact. Preserve raw results and the exact list revisions/hashes.
4. Do not use production users' browsing histories or unconsented live-site crawling as the canary corpus. Any live-site fixture must be permissioned or otherwise appropriately authorized.
5. **Do not describe blocked-ad flow-control capacity as reusable bandwidth credits.** A stream/connection flow-control window is scoped to that transport context; cancelling an ad request saves bytes and work but does not mint a transferable credit for another origin.
6. Speculative preconnect is not part of v0.1 and must not be triggered by ad-block decisions. Any later preconnect work needs a separate privacy/performance experiment, conservative same-origin policy, limits on sockets/DNS/TLS work, and proof that it does not disclose cross-origin page interests earlier than normal navigation.

### Release scope

| Stage | Included | Explicitly excluded |
|---|---|---|
| **v0.1 — network blocking** | In-browser request blocking using `adblock-rust`; selected EasyList/EasyPrivacy and compatible uAssets network rules; local cache; allow/block decision tests. | DOM cosmetics, semantic/ML classifier, DNS/VPN-wide filtering, video-specific logic, custom rule format, PIR list delivery. |
| **v0.2 — cosmetic filtering** | Upstream cosmetic rules supported by the engine; browser DOM application and mutation-observer handling; breakage/exception tests. | Bespoke selector language and arbitrary list-supplied JavaScript execution. |
| **v0.3 — limited site adapters** | One or two high-value sites selected from measured user value; versioned regression fixtures and adapter health checks. | Promise of universal or permanent compatibility. |
| **Later research only** | Semantic classification, Android `VpnService`, and video/YouTube-specific handling, each with its own evidence gate. | Audio/video fingerprint catalogue, distributed user-submitted rule learning, and any claim of guaranteed SSAI separation. |

The existing Python prototype and synthetic corpus may remain as a research/parser smoke test, but they are not the production engine, not an acceptance benchmark for real websites, and not evidence of YouTube or social-network coverage.

### Acceptance and release gates

Before describing a release as effective, run a versioned test suite that includes:

- A pinned, documented filter-list snapshot and a labeled corpus of real browser requests and page fixtures.
- True-positive / false-negative counts and false-positive rates, reported separately by list, rule type and tested site.
- Functional integrity checks: navigation, login, media playback, downloads, forms and other benign page behavior must remain usable.
- Added request-decision latency (p50/p95), page-load impact, memory and CPU overhead.
- A reproducible command, exact crate/list revisions and full results. Acceptance thresholds must be declared before the run; synthetic-only results must never be presented as real-world rates.

Unsupported syntax, site breakage and platform limitations must be visible in the report. Do not trade away normal site functionality to improve a headline block rate.

### Project priority boundary

- The PIR privacy/performance milestone remains the primary AEGIS release gate and stays on its own workstream.
- The ad-blocking implementation must be independently scoped, tested and reviewed; it must not change PIR semantics, security claims or benchmarks.
- No v0.1 work may depend on PIR being available. The browser blocker must function with ordinary local filter-list downloads.

## Alternatives considered

- **Custom AEGIS filter engine:** rejected for v0.x; duplicates mature parsing and compatibility work.
- **PIR for public filter lists:** rejected; downloading a small public list in full is simpler and does not disclose which individual rules are used.
- **Semantic/ML classification in v0.1:** deferred until a real, labeled corpus exists and false positives can be measured.
- **Audio/video fingerprinting:** deferred to research; high compute and maintenance costs, weak coverage for new/modified ads, and separate legal review.
- **Community-submitted live rules:** deferred because of poisoning, sabotage and site-breakage risks; upstream-maintained lists are the initial source of truth.
- **Universal YouTube/SSAI blocking claim:** rejected; ads stitched into the media stream may not be separable by a client.

## Consequences

AEGIS gets a mature, reusable filtering engine and a smaller delivery surface. The trade-off is dependence on upstream engine/list compatibility and browser integration APIs. Site-specific coverage will remain incomplete and will require ongoing tests and maintenance.

Revisit this ADR only if measured gaps show that `adblock-rust` cannot meet a documented requirement, or if a target platform requires a constrained rule translation layer.
