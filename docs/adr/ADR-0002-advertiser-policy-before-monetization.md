# ADR-0002: Advertiser-paid placements must never bypass user protection

- **Status:** Accepted as amended by Lucas's final model (2026-12-15, below; supersedes opt-in/opt-out) — monetization implementation blocked by prerequisites
- **Decision date:** 2026-12-15
- **Scope:** Any future AEGIS-owned advertising inventory and advertiser billing
- **Related:** [Issue #157](https://github.com/LU9DI/AEGIS/issues/157); [ADR-0001](ADR-0001-adblock-rust-and-v0.1-scope.md)

## Context

AEGIS may be funded by companies that want to advertise to users, while the user pays nothing for the browser or its default blocking. The commercial model under consideration is a fee per permitted impression or a monthly company subscription, with the fee anchored to a percentage of the relevant market CPM (country, format and category).

The central risk is a pay-to-unblock arrangement: an advertiser pays AEGIS and thereby gains permission to track users or bypass filters. That would undermine the product's privacy promise and create a conflict between revenue and user protection.

## Decision

## Final model (Lucas, 2026-12-15 — supersedes all opt-in/opt-out versions)

- **Free:** blocks ordinary/third-party ads and trackers, but **sees
  company-paid ads** in the AEGIS channel, **with no opt-out**.
  Free never pays money for the browser, privacy or blocking.
- **Pro (optional subscription, never forced):** blocks
  **everything, including company-paid ads**; 20 domains with
  priority for short domains; plus capacity/control benefits —
  larger custom rule/domain quotas, expanded encrypted sync, more
  devices/profiles, larger bounded PIR quotas, advanced local
  controls, and support. Free must not be degraded to push
  upgrades, and no network-priority/latency benefit is promised
  until implemented and measured (fairness/classification risk).
- **Companies pay:** a percentage of the ad's own value
  (segment/format/country CPM) per permitted display, or a monthly
  company subscription anchored the same way.

### Guardrails (non-negotiable)

- Paid ads: **no tracking** (no profiling, identifiers,
  fingerprinting, beacons, per-user reporting; local selection,
  aggregate-only reporting), **clearly identified** as ads, with
  **frequency/format caps** (no autoplay/in-stream interruption).
- **Payment never unlocks a tracker or a blocker exception** —
  paid placements live only in the separate AEGIS channel, never
  as an exception (`@@`) in filter rules.
- The channel starts in **AEGIS's own spaces**; **no ads over
  third-party content without that party's authorization**.
- **Monetization only after a public policy** (eligibility,
  categories, creative/format rules, allowlist, review/appeals,
  pricing formula) is published and reviewed; until then it stays
  disabled. No billing/ad-serving is implemented by this decision.

### Honest trust/adoption risk

Free-without-opt-out is the riskiest part of this model and may
simply be rejected: users chose an ad blocker to see no ads, and
"pay Pro to remove ads we insert" reads as pay-to-remove/extortion
optics, however clean the guardrails. Brave, the closest
comparison, made its ads **opt-in** (Rewards) — AEGIS Free would be
strictly more coercive than Brave on this axis, and reviewers/
communities will say so. Expect churn, forks/circumvention, and
consent/consumer-law scrutiny in some jurisdictions; revenue
projections must assume a smaller, self-selected Free base, not
the whole ad-fatigued mainstream. Mitigations are only the
guardrails above plus radical transparency (public policy,
allowlist, caps, aggregate reporting) — they reduce, not remove,
the risk. This risk is recorded, not solved, by this decision.


### Non-negotiable user-side rules

1. The user pays **zero** for the browser's core functionality and default ad/tracker blocking. Blocking does not require an account or subscription.
2. Ordinary/third-party advertising and trackers are **blocked** for every tier. **Free** users see company-paid ads in the separate, identified AEGIS channel **with no opt-out** (final model below).
3. **Pro** (optional subscription, never forced) blocks everything including company-paid ads, and adds capacity/control benefits (20 domains, short-domain priority, larger custom rule/domain quotas, expanded encrypted sync, more devices/profiles, larger bounded PIR quotas, advanced local controls, support). Free must not be degraded to push upgrades; no network-priority/latency promise until measured.
4. Ads shown through the AEGIS channel must be clearly labeled, frequency/format-capped and non-autoplay by default.
5. Contextual selection must occur locally using coarse context chosen or permitted by the user. No browsing-history profiling, cross-site identifiers, fingerprinting, hidden tracking scripts, or per-user impression beacons.
6. Advertiser reporting is aggregate-only. AEGIS must not sell, disclose or expose user-level browsing or impression histories.

### Separation from the general-purpose blocker

1. **Payment never creates an exception in the network, cosmetic, tracker or anti-fingerprinting blocklists.**
2. An advertiser cannot pay to have a tracker, analytics endpoint, fingerprinting script or invasive format unblocked.
3. Permitted commercial placements belong to a **separate AEGIS-controlled inventory** (for example, AEGIS search/discovery surfaces). They are not injected over third-party pages, inserted into third-party video streams, or used to bypass YouTube/social-network ad controls.
4. The blocker and the permitted-ad channel have separate code paths, policies, test suites and audit records. A failure or removal of the ad marketplace must not weaken the blocker.
5. The advertiser eligibility policy, permitted categories, creative requirements, rejection criteria, review process and appeals process must be public and applied equally regardless of payment amount.

### Company-paid pricing models

Two models may be tested after the trust prerequisites are implemented:

**Per permitted impression**

\[
\text{AEGIS fee} =
\frac{\text{verified aggregate impressions}}{1000}
\times \text{reference CPM}
\times X\%
\]

The reference CPM must be sourced and versioned by country, ad format and category. The percentage (X) is deliberately **not set by this ADR**; it requires market research and pilot evidence. It is a fraction of the reference advertising value, not the full CPM.

**Monthly company subscription**

A company pays a published monthly fee based on a stated permitted-volume tier or forecast, with a clear cap or true-up rule. The tier must not purchase more permissive privacy treatment or exceptions to the public ad policy.

No price, percentage, CPM table, subscription tier or billing integration is approved by this ADR.

### Draft technical standard for any future permitted creative

This is a **design-time constraint**, not authorization to launch an ad marketplace. No paid placement may be served until the prerequisites below are implemented and independently reviewed.

#### Payload profile

1. The initial permitted format is a static creative composed only of plain-text fields plus a raster image from a strict MIME allowlist (initially JPEG, PNG or WebP). Do not accept HTML documents, JavaScript, inline event handlers, CSS, SVG, WebAssembly, iframes, embedded media, fonts, workers, service workers or other executable/active content.
2. Creative rendering must not load remote subresources. No third-party scripts, stylesheets, fonts, video streams, embeds, tracking URLs or network callbacks may run when an ad is displayed.
3. No cookies, pixels, beacons, impression callbacks, unique per-user URLs, fingerprinting, referrer collection or per-view network request is allowed. The ad catalog is fetched/cached as a batch; selection and rendering happen locally. A catalog download must not identify which creative was selected or viewed.
4. A creative may link to one declared landing URL. Opening it requires an explicit user action and uses direct navigation, not an AEGIS click-tracking redirect. The general AEGIS blocker remains active on the destination.
5. **Draft maximum: 128 KiB per creative**, including text, raster media and creative metadata after decoding the catalog entry. This is a proposed initial hard cap, not a measured optimum; it must be tested against legibility, accessibility, compression-bomb handling and real device constraints before production. Any increase requires a public ADR change and a new performance review.
6. Reject malformed, oversized, unsupported-MIME, mismatched-digest, expired, unsigned or incorrectly signed creatives before rendering. Never execute a creative payload.

#### Public integrity and governance record

Each approved creative must have a public, versioned record containing at least:
- creative identifier and SHA-256 digest of the exact payload;
- advertiser identity/key and verified legal entity reference (public display identity may be privacy-preserving where lawful, but accountability must exist);
- AEGIS approval signature and policy version;
- content category and declared format/MIME;
- payload byte length;
- declared landing-domain and URL policy result;
- campaign validity window, expiry and revocation status;
- source catalog version and signing-key identifier.

The allowlist and revocation data must be publicly auditable and signed. A hash proves payload identity, not that the ad is truthful, safe, lawful or non-deceptive; substantive review and appeals remain required. Historical approvals/revocations should be retained in an append-only transparency record.

#### Aggregate reporting boundary

No per-user or per-device impression receipts may be exposed to advertisers. Any later aggregate accounting protocol must define minimum cohort thresholds, anti-fraud controls, replay/double-counting resistance, and the privacy leakage of rare categories before it can support billing. A cryptographic token or aggregate counter is not automatically anonymous.

### Prerequisites before accepting money

AEGIS must not charge an advertiser or publish paid placements until all of the following exist and have been reviewed:

- Public advertiser eligibility, content, format and prohibited-category rules.
- A public allowlist/approval process, reasons for rejection, review and appeal path.
- Public disclosure of the Free no-opt-out model and Pro suppression implemented and tested (tier state never exposed to advertisers).
- Technical isolation proving that ad approval cannot add exceptions to blocker/tracker rules.
- No tracking/fingerprinting path and no per-user reporting interface.
- Aggregate impression accounting with documented anti-fraud controls and independent auditability.
- Transparent CPM references, pricing formula, billing terms and refund/dispute handling.
- Legal, consumer-protection, advertising-disclosure, tax and privacy review for the operating jurisdictions.

Until these prerequisites are met, the permitted-ad channel and all billing remain design-only and disabled.

## Alternatives considered

- **Pay to whitelist an advertiser's normal web ads:** rejected; it creates a direct pay-to-play exception to the privacy layer.
- **Sell tracking-based targeting or user profiles:** rejected; incompatible with AEGIS's privacy objectives.
- **Forced subscription:** rejected; Pro is optional and Free never pays money. (Earlier opt-in/opt-out and "no user tier" variants are superseded by the final model.)
- **Auction for access to individual users:** rejected; no user-level targeting, bidding or impression data may be exposed.
- **Unlabeled sponsored content:** rejected; identification, caps and public policy are required. Free paid ads without opt-out are Lucas's final decision, with the trust/adoption risk recorded below.

## Consequences

The model is more defensible and consistent with AEGIS's privacy positioning, but it is narrower than a conventional ad network: advertisers can buy eligibility for a controlled AEGIS placement, not access to users or permission to track them. The commercial product may therefore have lower inventory and requires strong governance, aggregate measurement and legal review.

The percentage (X), CPM data sources, permitted categories, volume tiers, operator/jurisdiction and audit mechanism remain open decisions. None is to be inferred from this ADR.
