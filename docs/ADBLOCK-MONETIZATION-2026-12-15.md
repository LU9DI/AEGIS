# Adblock monetization — Lucas's idea, initial design (2026-12-15)

Status: recorded design only. **No billing, payment, ad serving or
allowlist enforcement is implemented.** Decisions flagged below are
Lucas's. Companion: `docs/ADBLOCK-SPEC-2026-12-15.md`.

## Idea
Block **all** advertising by default (network, cosmetic, social
sponsored posts, in-video ads — arms-race honesty in the spec),
and monetize on top of that default instead of charging for the
browser itself:
1. **Companies pay for ads to appear** — but only as *permitted,
   respectful ads* under the rules below, never as paid bypass of
   the blocker for tracking ads; or
2. **Users subscribe** to a plan with no ads at all.
Prices are anchored to the value of the ads themselves (market
CPM — cost per thousand impressions), so both sides can see what
an impression/attention is worth instead of an arbitrary fee.

## Plans (initial sketch, no prices fixed)
- **Free, permitted ads**: total blocking of third-party/tracking
  ads; a capped number of permitted ads shown, paid for by
  advertisers. User opts in explicitly (default state before
  opt-in is block-everything, zero ads); can switch off anytime.
- **Subscription, zero ads**: monthly plan, no permitted ads,
  price anchored to the CPM value of the impressions the user
  would otherwise see (e.g. estimated monthly impressions x
  reference CPM / 1000, published formula, regional adjustment
  open).
- Possible later: revenue share / credits to free-plan users
  (below) redeemable against subscription or AEGIS services.

## Permitted-ads rules (the trust core)
- **Opt-in only**, per user, revocable; never dark-patterned.
- **No tracking**: ads are delivered and matched **locally** —
  a signed ad catalog is fetched (via PIR, like filter lists) and
  selected on-device from coarse, local-only context (e.g.
  category the user chose). No browsing history, identifiers or
  impression beacons tied to a person leave the device; advertiser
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
- **Revenue share**: a published share of permitted-ad revenue
  goes to the users who saw the ads (credits/tokens), the rest
  funds development — exact split is Lucas's decision. This is
  the "profit without necessarily charging the end user" goal
  applied to attention: the user owns the default-block, so the
  user shares the value of unblocking.

## Pricing anchored to CPM (design, not a price list)
- Reference CPM per category/region from public market ranges,
  published with source and update cadence; advertiser price =
  impressions delivered (aggregate-verified) x CPM / 1000.
- Subscription price derived from the same anchor (above), so
  "pay with attention vs pay with money" is arithmetically
  comparable and auditable.
- No auction that sells user data or targeting profiles; if any
  auction exists it is over catalog slots/categories, on-device
  selection unchanged. (Open decision.)

## Fit with AEGIS goals
- Privacy: local filtering + local ad selection + PIR catalog
  fetch; post-quantum/metadata defenses apply to catalog/billing
  channels as to the rest. Billing identity must be unlinkable
  from browsing (blind tokens/Privacy Pass direction already in
  the README for domains) — design required before any launch.
- Open code: monetization is a service/catalog layer; the blocker
  and browser stay open (license decision still pending, likely
  AGPL) and fully functional with zero ads and no account.
  Anyone can run their own catalog; AEGIS's is one signed source.
- Free unique domains / surface: subscription could bundle, never
  gate the free tier already promised.

## Risks (honest)
- **Trust/pay-to-play optics**: "pay us to unblock" reads as
  extortion if criteria, caps or the public allowlist slip; the
  separate-channel + transparency rules above are load-bearing,
  and one opaque deal destroys the brand.
- **Advertiser pressure** to add tracking/targeting "just a
  little"; needs a written never-list and technical impossibility
  (no per-user reporting path to sell).
- **Platform reaction**: social/video platforms may block or
  degrade AEGIS, litigate, or move more ads server-side (SSAI);
  permitted ads do not fix that.
- **Regulation**: ad disclosure, consumer, tax/payment, and
  (in Brazil) financial/betting-ad rules constrain categories and
  billing; legal review before any charge.
- **Fraud**: fake impressions/clients farming revenue share;
  aggregate verification + blind tokens mitigate, not eliminate.
- **Market**: reference CPMs vary wildly by region/category;
  anchoring is a transparency device, not a guarantee of revenue.

## Open decisions for Lucas
Revenue-share split; subscription formula/regional anchor;
catalog governance (who approves advertisers/categories, banned
categories); token/credit form; whether an auction exists at all;
legal entity/jurisdiction for billing. Nothing here is built
until he decides; the blocker slice proceeds independently.
