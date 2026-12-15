# ADR-0003: Optional Pro tier with absolute suppression of AEGIS-sponsored placements

- **Status:** Proposed — product differentiation and free-tier consent require explicit ratification
- **Decision date:** 2026-12-15
- **Scope:** Optional AEGIS user subscription and all AEGIS-controlled paid/sponsored inventory
- **Related:** [ADR-0002](ADR-0002-advertiser-policy-before-monetization.md), [Issue #173](https://github.com/LU9DI/AEGIS/issues/173)

## Context

AEGIS may receive revenue from companies for clearly labeled placements in a separate, controlled AEGIS inventory. A proposed user-side product tier would allow a subscriber to pay for a guaranteed experience with no AEGIS-sponsored placements, regardless of whether advertisers have paid for active campaigns.

This proposal must preserve the central AEGIS promise: core browser functionality, network/ad/tracker blocking and anti-fingerprinting protections are not paywalled. A subscription cannot become a fee for basic privacy or protection from third-party advertising.

## Proposed decision

Offer an optional **AEGIS Pro** entitlement whose defining advertising guarantee is:

> A Pro subscriber sees no AEGIS-owned paid or sponsored placement on any AEGIS-controlled surface, even when an advertiser has paid for that placement or campaign.

The suppression rule has higher priority than advertiser payment, bidding, campaign schedule, inventory eligibility, category, contextual relevance or any prior free-tier display preference.

The guarantee applies across current and future first-party surfaces, including search, discovery, recommendations and other AEGIS-owned inventory. It does not change or weaken the general-purpose blocker; third-party advertising and tracking remain subject to the same protection for Free and Pro users.

## Precedence and enforcement

For each AEGIS-owned inventory decision:

1. Legal/safety policy and the general-purpose blocker remain mandatory.
2. A valid Pro entitlement suppresses all paid/sponsored placements.
3. Only eligible Free-tier users with valid affirmative consent may enter the permitted-ad selection path, subject to the final free-tier policy.
4. Advertiser payment only makes an approved creative eligible within the permitted inventory; it never overrides user preferences or policy.

Suppression must be enforced at the inventory-policy boundary and client rendering boundary. It must not depend on the advertiser honoring a flag or filtering a subscriber after an impression request.

A Pro user must not trigger an impression, selection receipt, click receipt or advertiser-facing event for a sponsored placement.

## Privacy requirements

- Advertisers must never receive Pro status, subscriber identity, a Pro audience segment, suppression reason or an observable per-user no-ad signal.
- Do not add Pro status to advertiser-facing requests, contextual targeting inputs, catalog queries or analytics.
- Billing/account identifiers must remain separate from browsing history and ad-selection data.
- No per-impression billing or reporting event is generated for Pro users.
- Entitlement validation must not require a network request for each placement/impression.
- Use a minimal signed entitlement containing only necessary plan, validity, version and revocation information.
- Malformed, expired, revoked or unverifiable entitlements must not cause paid placements to appear while status is being resolved.

## Free-tier compatibility and unresolved product question

ADR-0002 currently states:
- ads are blocked by default;
- a Free user may explicitly opt into a separate AEGIS inventory;
- the user may revoke consent at any time and return to a zero-ad experience;
- a user subscription solely to remove ads was rejected.

This creates a product-differentiation issue: Free already permits a zero-ad experience by opting out. Under this proposal, Pro provides a stronger **guarantee** (no AEGIS-sponsored content even if the user previously opted in), but does not yet provide a distinct visible outcome for a Free user who opts out.

Before launch, the product owner must choose and document one of these paths:

1. **Keep Free opt-out unchanged:** Pro is an automatic/strong guarantee, and any further Pro value must be independently specified. Do not claim that ad removal is exclusive to Pro.
2. **Change the Free inventory consent/default:** requires a separate explicit decision, transparent disclosure, affirmative consent where required, immediate revocation, and legal/privacy review. Do not make sponsored content mandatory merely to create a paywall.
3. **Define a broader Pro bundle:** any additional feature must be described, priced and evaluated separately; core security/privacy protections must remain equal.

This ADR does not silently change the Free-tier defaults or remove the Free user's existing ability to opt out.

## Lifecycle and edge cases

The implementation specification must cover:
- Free opted out;
- Free opted in;
- active Pro;
- expired Pro;
- canceled subscription;
- refunded or charged-back subscription;
- revoked entitlement;
- offline client with a still-valid signed entitlement;
- stale, malformed or unverifiable entitlement;
- account recovery and device migration.

Expiration/cancellation must not silently enable sponsored placements. The client returns to the Free-tier consent state; if the Free inventory is opt-in, fresh affirmative consent is required. Grace periods and offline renewal behavior must be specified before implementation.

## Required tests

1. Pro suppresses paid/sponsored placement selection, on-demand fetch, rendering and impression accounting on every AEGIS-owned surface.
2. Pro status and suppression reason are absent from advertiser-facing payloads, reports and logs.
3. Free and Pro have identical core blocker, tracker and anti-fingerprinting rules.
4. Expiration, cancellation, malformed or revoked entitlement never silently enables Free-tier sponsored inventory.
5. Free opt-out continues to produce a zero-ad experience unless a separate approved ADR changes that behavior.
6. Entitlement checks do not introduce per-impression network callbacks or user-level advertiser receipts.

## Commercial safeguards

- No advertiser may pay to reach Pro users or reverse Pro suppression.
- No price, billing provider, subscription period, benefit bundle or launch date is set by this proposal.
- No paid user subscription or advertiser billing should launch before consumer-protection, tax, privacy, cancellation/refund and jurisdictional legal review.
- The existence of Pro must not influence blocklist decisions, security fixes, privacy defaults or protocol access.

## Alternatives

- **Advertiser override for Pro users:** rejected; violates the defining Pro guarantee.
- **Require Pro to block third-party ads/trackers:** rejected; core protection remains free.
- **Tell advertisers which users are Pro:** rejected; reveals a subscriber attribute and enables profiling.
- **Automatically show ads to Free users without consent merely to differentiate Pro:** not approved by this proposal; requires a separate decision and legal/privacy review.
- **Remove the Free opt-out:** rejected unless the product owner explicitly reopens the decision and approves a new ADR after review.

## Consequences

Pro could add a recurring user-revenue stream while reinforcing a clear contractual separation between advertiser spend and user preference. However, because ADR-0002 already gives Free users a zero-ad opt-out, Pro's economic differentiation is not yet established. This proposal therefore remains **Proposed**, not Accepted, until the Free-tier consent model and product value are explicitly resolved.

No implementation, subscription pricing, billing integration or launch is authorized by this ADR.
