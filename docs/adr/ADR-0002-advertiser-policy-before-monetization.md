# ADR-0002: Advertiser-paid placements must never bypass user protection

- **Status:** Accepted — monetization implementation blocked by prerequisites
- **Decision date:** 2026-12-15
- **Scope:** Any future AEGIS-owned advertising inventory and advertiser billing
- **Related:** [Issue #157](https://github.com/LU9DI/AEGIS/issues/157); [ADR-0001](ADR-0001-adblock-rust-and-v0.1-scope.md)

## Context

AEGIS may be funded by companies that want to advertise to users, while the user pays nothing for the browser or its default blocking. The commercial model under consideration is a fee per permitted impression or a monthly company subscription, with the fee anchored to a percentage of the relevant market CPM (country, format and category).

The central risk is a pay-to-unblock arrangement: an advertiser pays AEGIS and thereby gains permission to track users or bypass filters. That would undermine the product's privacy promise and create a conflict between revenue and user protection.

## Decision

### Non-negotiable user-side rules

1. The user pays **zero** for the browser's core functionality and default ad/tracker blocking. Blocking does not require an account or subscription.
2. Advertising is **blocked by default**. A user may explicitly opt in to a separately identified AEGIS advertising surface; consent is granular where practical, revocable at any time, and never obtained through dark patterns.
3. Opting out returns the user to a zero-ad experience. No user-paid tier is required to remove ads.
4. Ads shown through the AEGIS channel must be clearly labeled, dismissible, frequency-capped and non-autoplay by default.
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

### Proposed premium user tier: AEGIS Pro

The product may offer a higher-priced, deliberately selective premium subscription for users who want a stronger commercial-independence guarantee.

1. **Absolute advertiser exclusion:** no advertiser, campaign, sponsor, agency, or commercial partner may purchase placement, targeting, recommendation priority, exception, or any other visibility inside an AEGIS Pro user's experience. This exclusion applies regardless of advertiser spend, subscription level, negotiated contract, or campaign status.
2. **No paid override:** the ad-selection system must enforce Pro exclusion as a hard policy boundary, not as a preference that an advertiser or sales operator can override. Pro status must not be disclosed to advertisers at user or device level.
3. **No degradation of protection:** Pro must not be required for tracker blocking, privacy protection, or core browser functionality. Those remain available without payment.
4. **Premium positioning and price:** Pro is intended to be priced materially above the free tier and positioned as a selective premium product. The price must be justified by additional premium value and the cost of maintaining the stronger commercial-independence guarantee; it must not be an arbitrary penalty or a charge for basic privacy.
5. **No price linked to advertiser bids:** Pro pricing must not be calculated as a share of advertiser spend, CPM, or the value of a user's attention. Advertiser revenue must never influence Pro eligibility or the strength of the exclusion.
6. **No launch or price approval:** this ADR does not set a Pro price, discount, billing period, subscriber cap, or premium feature bundle. These require separate market research, cost modelling, product definition, and a later decision.

**Important product consistency issue:** the existing rule above already gives every free user who opts out a zero-ad experience. Therefore, ad removal alone cannot honestly be marketed as the unique benefit of Pro while that rule remains unchanged. The free-tier opt-out must not be weakened merely to manufacture demand for Pro. Before pricing or launch, AEGIS must define additional premium benefits and explain precisely what the stronger Pro guarantee adds beyond the existing free opt-out. This is an open product decision, not permission to show ads to users who have opted out.

### Dual-sided funding and premium capability model

AEGIS may pursue two independent, optional revenue streams:

- **B2B advertiser revenue:** eligible companies pay for reviewed placements in the separate AEGIS-controlled inventory. This buys access to a permitted placement opportunity, never access to a person, a profile, a device identity, or an exception to protection.
- **B2C subscription revenue:** users may subscribe to AEGIS Pro for additional capacity and advanced capabilities. The subscription must not be required for baseline privacy, tracker blocking, or core browser functionality.

The free experience remains zero-ad when the user opts out. AEGIS must not weaken or remove that choice to manufacture demand for Pro. Accordingly, "zero ads" is a Pro guarantee against advertiser-funded placements even if the user has otherwise enabled the free advertising channel; it is not the sole justification for the subscription.

#### Candidate Pro capabilities (not yet approved for implementation)

Potential premium value may include:
- higher quotas for user-defined domain rules, custom allow/deny lists, and managed domain profiles;
- expanded encrypted synchronization, device slots, profiles, backup and restore;
- higher but explicitly bounded PIR request quotas, subject to capacity and privacy review;
- advanced local diagnostics, per-domain controls, and automation;
- additional storage or configuration capacity where the cost model supports it.

These are candidates only. Exact free/Pro limits, pricing, service levels, and feature bundles require product research, cost modelling, abuse analysis, and separate approval. Baseline protection must remain effective and useful on the free tier.

#### Infrastructure fairness and anonymity constraints

A Pro subscription must not automatically imply lower latency, preferential routing, dedicated TEE placement, or priority over free users. Such differentiation can create observable traffic classes, reduce effective anonymity sets, or degrade fairness. Any differentiated resource allocation requires a separate threat model and experiments covering network-visible timing, packet sizes, request cadence, queueing, enclave/operator selection, and cross-layer correlation. Until those results exist, describe Pro capacity as higher bounded quotas or management features—not as guaranteed faster or more anonymous transport.

### Billing unlinkability and anonymous entitlement

Payment processors and legally required billing records may know the payer's identity. The AEGIS data plane must not receive that identity or a stable account identifier that links billing to browsing activity.

A candidate architecture is an issuer/redemption split using blind-signed, short-lived, audience- and scope-bound entitlement tokens (for example, a Privacy Pass-style design), with token issuance separated from anonymous redemption. This is a design direction, not a claim that a particular protocol or implementation is already selected or secure.

The threat model and implementation must address at least:
- timing and network-metadata correlation between payment, token issuance, and redemption;
- IP address exposure, logging, telemetry, device identifiers, account recovery, and support workflows;
- token replay, double spending, theft, transferability, expiry, revocation, quota enforcement, and issuer compromise;
- batch issuance/redemption, minimum anonymity cohorts, and whether token uniqueness or redemption endpoints become linkable;
- separation of billing records, entitlement issuance, ad selection, PIR services, and transport operations, including staff access and retention.

Use relays, batching, delayed issuance/redemption, or other mitigations only after their own threat and operational analysis. Blind signatures reduce linkability under defined assumptions; they do not by themselves guarantee anonymity against timing, IP, collusion, or endpoint compromise.

### Free-tier quality and non-coercion guarantee

The Free tier is a complete, genuinely useful product tier—not a deliberately weakened trial designed to force subscription. Pro is an optional addition for users who want its additional capabilities.

The following are product invariants:
- Core privacy protections, tracker blocking, essential security controls, and normal browsing functionality must not be withheld from Free solely to create upgrade pressure.
- AEGIS must not deliberately degrade Free performance, reliability, privacy, usability, update access, or support for the purpose of inducing Pro subscriptions.
- Free users retain an effective, revocable choice to receive no AEGIS-sponsored placements. A Pro subscription is not required to opt out of advertising.
- Advertisers cannot purchase exceptions to blocking, tracking protections, or user privacy choices.
- Pro may add premium capabilities and guarantee suppression of AEGIS-sponsored inventory, including for users who otherwise opted into that optional inventory. It must not be the only route to basic privacy or an ad-free browsing experience.
- Any Free/Pro limits must be technically justified (for example, bounded infrastructure quotas), proportionate, disclosed in advance, and not designed as artificial friction. Changes require documented product and privacy review.

No experiment, pricing decision, growth target, or advertiser agreement may override these invariants without an explicit, publicly documented policy revision.

### Payment privacy as a first-class requirement

Payment privacy must be designed to approach the privacy guarantees of the AEGIS network. AEGIS should minimize the identity and transaction data it receives, retain no unnecessary payment-to-network linkage, and avoid creating a central subscriber identity that can be correlated with browsing activity.

The target is **unlinkability between payer identity, Pro entitlement redemption, and network activity**, subject to the limits of payment rails, applicable law, fraud prevention, and operational security. Do not market this as absolute or unconditional anonymity.

Requirements:
- Prefer payment methods and providers that minimize personal data disclosure to AEGIS. Where a regulated processor must identify the payer, that identity and required records remain with the processor or legally mandated billing system, isolated from the AEGIS data plane.
- Do not place names, email addresses, card details, PIX identifiers, billing customer IDs, invoices, or stable account IDs in network, ad-selection, PIR, transport, or entitlement-redemption logs.
- Use a separated issuer/redemption architecture with blind-signed or otherwise unlinkable, short-lived entitlement credentials where security analysis supports it. The issuer must not learn where or when a credential is redeemed; the redemption service must not learn the payer's identity.
- Evaluate timing correlation, IP addresses, device fingerprints, payment references, support and recovery flows, token reuse, double spending, revocation, refunds, chargebacks, and issuer/redemption collusion.
- Minimize and document retention, access controls, audit trails, and legal disclosure boundaries. Never promise that AEGIS can erase records that a payment provider or law requires it to retain.
- Provide a clear privacy notice describing what the payment provider sees, what AEGIS sees, what is retained, and what linkage protections are actually deployed.

Cash-like or privacy-preserving payment options may be evaluated, but no specific rail (including PIX, cards, cryptocurrency, or app-store billing) is presumed anonymous. Payment method selection requires legal, security, fraud, and usability review.

### Cross-tier network indistinguishability

Free and Pro clients should use the same public catalog/manifest update schedule, batch structure, and network-visible ad-catalog retrieval behavior, independent of whether a creative is rendered locally. Pro suppression should occur in the local rendering/selection layer; no per-user "Pro catalog" or ad-view callback may be sent to the network.

This requirement must be tested, not assumed. Compare packet sizes, timing distributions, connection patterns, cache behavior, retries, and update cadence across tiers under realistic network conditions. If identical behavior is not practical, document the residual classifier advantage and do not claim that plan status is hidden. Avoid sending Pro status, subscriber identifiers, or per-user entitlement tokens to advertiser systems.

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
- User opt-in and revocation implemented and tested.
- Technical isolation proving that ad approval cannot add exceptions to blocker/tracker rules.
- No tracking/fingerprinting path and no per-user reporting interface.
- Aggregate impression accounting with documented anti-fraud controls and independent auditability.
- Transparent CPM references, pricing formula, billing terms and refund/dispute handling.
- Legal, consumer-protection, advertising-disclosure, tax and privacy review for the operating jurisdictions.

Until these prerequisites are met, the permitted-ad channel and all billing remain design-only and disabled.

## Alternatives considered

- **Pay to whitelist an advertiser's normal web ads:** rejected; it creates a direct pay-to-play exception to the privacy layer.
- **Sell tracking-based targeting or user profiles:** rejected; incompatible with AEGIS's privacy objectives.
- **Subscription whose sole purpose is to remove ads:** rejected; Free users can already opt out and receive a zero-ad experience. This does not reject the separately proposed optional Pro tier for additional premium capabilities and absolute exclusion of AEGIS-sponsored inventory. Pro must never be required for basic privacy or the free ad opt-out.
- **Auction for access to individual users:** rejected; no user-level targeting, bidding or impression data may be exposed.
- **Unlabeled or automatically enabled sponsored content:** rejected; opt-in and disclosure are required.

## Consequences

The model is more defensible and consistent with AEGIS's privacy positioning, but it is narrower than a conventional ad network: advertisers can buy eligibility for a controlled AEGIS placement, not access to users or permission to track them. The commercial product may therefore have lower inventory and requires strong governance, aggregate measurement and legal review.

The percentage (X), CPM data sources, permitted categories, volume tiers, operator/jurisdiction and audit mechanism remain open decisions. None is to be inferred from this ADR.
