# ADR-0003: Optional Pro tier with absolute suppression of AEGIS-sponsored placements

- **Status:** Proposed ADR implementing Lucas's final model (2026-12-15, below; supersedes opt-in/opt-out) — no billing/launch authorized
- **Decision date:** 2026-12-15
- **Scope:** Optional AEGIS user subscription and all AEGIS-controlled paid/sponsored inventory
- **Related:** [ADR-0002](ADR-0002-advertiser-policy-before-monetization.md), [Issue #173](https://github.com/LU9DI/AEGIS/issues/173)

## Context

AEGIS may receive revenue from companies for clearly labeled placements in a separate, controlled AEGIS inventory. A proposed user-side product tier would allow a subscriber to pay for a guaranteed experience with no AEGIS-sponsored placements, regardless of whether advertisers have paid for active campaigns.

This proposal must preserve the central AEGIS promise: core browser functionality, network/ad/tracker blocking and anti-fingerprinting protections are not paywalled. A subscription cannot become a fee for basic privacy or protection from third-party advertising.

## Proposed decision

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


Offer an optional **AEGIS Pro** entitlement whose defining advertising guarantee is:

> A Pro subscriber sees no AEGIS-owned paid or sponsored placement on any AEGIS-controlled surface, even when an advertiser has paid for that placement or campaign.

The suppression rule has higher priority than advertiser payment, bidding, campaign schedule, inventory eligibility, category, contextual relevance or any prior free-tier display preference.

The guarantee applies across current and future first-party surfaces, including search, discovery, recommendations and other AEGIS-owned inventory. It does not change or weaken the general-purpose blocker; third-party advertising and tracking remain subject to the same protection for Free and Pro users.

## Precedence and enforcement

For each AEGIS-owned inventory decision:

1. Legal/safety policy and the general-purpose blocker remain mandatory.
2. A valid Pro entitlement suppresses all paid/sponsored placements.
3. Free users enter the permitted-ad selection path (company-paid ads, no opt-out), subject to the guardrails below.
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

## Free-tier model (resolved by Lucas, 2026-12-15)

The earlier differentiation question is resolved by the final
model above: Free blocks ordinary ads/trackers, sees
company-paid AEGIS-channel ads with **no opt-out**, and never
pays money; optional Pro blocks everything including paid ads
and adds capacity/control benefits (20 domains, short-domain
priority, larger custom rule/domain quotas, expanded encrypted
sync, more devices/profiles, larger bounded PIR quotas, advanced
local controls, support). Pro is never forced, Free must not be
degraded to push upgrades, and no network-priority/latency
benefit is promised until measured. The honest trust/adoption
risk (rejection/churn vs Brave's opt-in Rewards) is recorded
above and in ADOPTION-RISKS R5; it is not solved by this ADR.

## Lifecycle and edge cases

The implementation specification must cover:
- Free (paid ads shown, no opt-out);
- active Pro;
- expired Pro;
- canceled subscription;
- refunded or charged-back subscription;
- revoked entitlement;
- offline client with a still-valid signed entitlement;
- stale, malformed or unverifiable entitlement;
- account recovery and device migration.

Expiration/cancellation returns the client to Free (paid ads shown); this transition, grace periods and offline renewal behavior must be disclosed in advance and specified before implementation — never a surprise mid-session switch.

## Required tests

1. Pro suppresses paid/sponsored placement selection, on-demand fetch, rendering and impression accounting on every AEGIS-owned surface.
2. Pro status and suppression reason are absent from advertiser-facing payloads, reports and logs.
3. Free and Pro have identical core blocker, tracker and anti-fingerprinting rules.
4. Expiration, cancellation, malformed or revoked entitlement never silently enables Free-tier sponsored inventory.
5. Free shows identified, capped, no-tracking paid ads (no opt-out); Pro shows none; tier state is never exposed to advertisers.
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
- **Earlier opt-in/opt-out variants:** superseded by Lucas's final model above (Free paid ads, no opt-out; Pro blocks all). Legal/privacy review of consent/consumer rules remains a launch prerequisite.

## Consequences

Pro adds a recurring user-revenue stream and clear separation between advertiser spend and Pro suppression; Free is funded by companies paying a percentage of ad value or a monthly company subscription. Differentiation is now explicit — and so is the risk: Free-no-opt-out may drive rejection/churn (Brave comparison above). This ADR remains **Proposed** until public policy, legal review and measurement gates pass.

No implementation, subscription pricing, billing integration or launch is authorized by this ADR.
