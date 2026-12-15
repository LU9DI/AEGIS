> **Reconciled 2026-12-15 (PR #158):** ADR-0001/ADR-0002 (merged, PR #159) govern. adblock-rust is the engine; the custom Python engine is legacy/smoke; monetization stays disabled until public policy. See docs/ADBLOCK-RECONCILIATION-2026-12-15.md. Where this document conflicts with the ADRs, the ADRs win.

# Adblock monetization — Lucas's idea, initial design (2026-12-15)

Status: recorded design only. **No billing, payment, ad serving or
allowlist enforcement is implemented.** Corrected by Lucas the same
day: **the user never pays — the company pays.** Decisions flagged
below are Lucas's. Companion: `docs/ADBLOCK-SPEC-2026-12-15.md`.

## Idea
Block **all** advertising by default (network, cosmetic, social
sponsored posts, in-video ads — arms-race honesty in the spec),
and monetize B2B on top of that default. The user pays nothing,
ever, for blocking or for the browser. A company that wants its
ads to appear to AEGIS users pays, in one of two ways:
1. **Pay per permitted display** — the fee is **a percentage of
   the ad's own value**, not the full value: fee = X% x (market
   CPM range for that ad's segment, format and country) x
   impressions / 1000. The percentage X is to be defined and
   tested (Lucas's decision; possibly tiered by segment/format);
   or
2. **Monthly company subscription** — a flat monthly fee for the
   company to run permitted ads, likewise derived as that same
   percentage of the expected monthly ad value at the
   segment/format/country CPM reference (published formula).
Payment buys eligibility for the *permitted, respectful* channel
below — never a bypass of the blocker for tracking ads, and never
user data.

## User side (free, no paid plan, no reward axis)
- Default state: block everything, zero ads, no account, no fee.
- Permitted ads appear only if the user explicitly opts in
  (revocable anytime); opting out returns to zero ads. There is
  no user subscription, no pay-to-remove-ads tier, and user
  rewards/revenue-share are not the model — the company's payment
  funds AEGIS, the user's benefit is the free private browser
  with total blocking by default.

## Permitted-ads rules (the trust core)
- **Opt-in only**, per user, revocable; never dark-patterned.
- **No tracking**: ads are delivered and matched **locally** — a
  signed ad catalog is fetched (via PIR, like filter lists) and
  selected on-device from coarse, local-only context (e.g.
  category the user chose). No browsing history, identifiers or
  per-person impression beacons leave the device; advertiser
  reporting is aggregate-only (privacy-preserving counts, e.g.
  blind-token redemption), never per-user.
- **Respectful format caps**: frequency cap, no autoplay video,
  no in-stream interruption of user video, clearly labeled "ad",
  dismissible, no fingerprinting scripts (scriptlet rules apply
  to permitted ads too).
- **Transparent allowlist**: the permitted-advertiser/catalog list
  is public, signed and versioned like filter lists; inclusion
  criteria are published; paying never removes a tracker from the
  blocklists — permitted ads are a separate local channel, not an
  exception (`@@`) in the filter rules.

## Pricing anchored to CPM (design, not a price list)
- Reference CPM ranges per segment x format x country from public
  market ranges, published with source and update cadence.
- Per-display fee = X% x aggregate-verified permitted
  impressions x segment/format/country CPM / 1000, where X is
  the percentage to define/test. Monthly company subscription =
  the same percentage anchor over expected monthly volume, with
  a published true-up or cap rule (open decision). Charging a
  percentage, not the full ad value, keeps the company's cost
  below what the impression is worth to it -- the economic
  reason to pay at all.
- No auction that sells user data or targeting profiles; if any
  auction exists it is over catalog slots/categories, on-device
  selection unchanged. (Open decision.)

## Fit with AEGIS goals
- Privacy: local filtering + local ad selection + PIR catalog
  fetch; post-quantum/metadata defenses apply to catalog/billing
  channels as to the rest. Company billing must be unlinkable
  from any user's browsing (aggregate counts only).
- Open code: monetization is a service/catalog layer; the blocker
  and browser stay open (license decision still pending, likely
  AGPL) and fully functional with zero ads and no account.
  Anyone can run their own catalog; AEGIS's is one signed source.
- This is the "profit without charging the end user" goal
  literally: revenue comes from companies, not users.

## Risks (honest)
- **Trust/pay-to-play optics**: "companies pay to unblock" reads
  as extortion if criteria, caps or the public allowlist slip;
  the separate-channel + transparency + opt-in rules above are
  load-bearing, and one opaque deal destroys the brand.
- **Advertiser pressure** to add tracking/targeting "just a
  little"; needs a written never-list and technical impossibility
  (no per-user reporting path to sell).
- **Platform reaction**: social/video platforms may block or
  degrade AEGIS, litigate, or move more ads server-side (SSAI);
  permitted ads do not fix that.
- **Regulation**: ad disclosure, consumer, tax/payment, and
  (in Brazil) financial/betting-ad rules constrain categories and
  billing; legal review before any charge.
- **Fraud**: fake impressions/clients inflating aggregate counts
  companies pay for; aggregate verification + blind tokens
  mitigate, not eliminate.
- **Market**: CPM ranges vary wildly by segment/format/country;
  anchoring is a transparency device, not a revenue guarantee,
  and companies may simply not pay.

## Open decisions for Lucas
The percentage X (and any tiering by segment/format) to
define/test; per-display vs subscription emphasis and true-up
rule; CPM
reference sources per segment/format/country; catalog governance
(who approves advertisers/categories, banned categories); whether
an auction exists at all; legal entity/jurisdiction for billing.
Nothing here is built until he decides; the blocker slice
proceeds independently.

## Non-negotiable rules (Lucas, 2026-12-15 — binding on any build)
1. **Paying never escapes the tracker blocker.** Tracker-class rules
   (`$tracker` in the engine) are non-exceptable: no `@@` exception,
   no paid/permitted status, no subscription unblocks a tracker.
   Enforced in code (`FilterEngine.should_block` checks tracker rules
   first; `permitted_ad_hosts` only relaxes non-tracker ad rules)
   and covered by tests.
2. **The user never pays.** Revenue is B2B only: the company pays a
   percentage of the ad's own value (segment/format/country CPM) per
   permitted display, or a monthly company subscription anchored the
   same way. No user tier, ever.
3. **The commercial channel starts in AEGIS's own spaces** (e.g. new
   tab / AEGIS surfaces). **No ads are inserted over third-party
   content without that party's authorization.** Replacing or
   overlaying a site's own ad slots is out of scope until/unless
   authorized.
4. **Marketplace/billing only after the blocking engine works in the
   browser.** Engine first, integration second, commerce last.
