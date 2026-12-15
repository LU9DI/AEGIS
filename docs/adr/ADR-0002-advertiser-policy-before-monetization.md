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
- **User subscription to remove ads:** rejected; the user must not pay for the default protection.
- **Auction for access to individual users:** rejected; no user-level targeting, bidding or impression data may be exposed.
- **Unlabeled or automatically enabled sponsored content:** rejected; opt-in and disclosure are required.

## Consequences

The model is more defensible and consistent with AEGIS's privacy positioning, but it is narrower than a conventional ad network: advertisers can buy eligibility for a controlled AEGIS placement, not access to users or permission to track them. The commercial product may therefore have lower inventory and requires strong governance, aggregate measurement and legal review.

The percentage (X), CPM data sources, permitted categories, volume tiers, operator/jurisdiction and audit mechanism remain open decisions. None is to be inferred from this ADR.
