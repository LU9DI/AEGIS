# Adblock reconciliation — PR #158 vs ADR-0001/0002 (2026-12-15)

Conflict: this branch expanded a custom universal Python engine;
ADR-0001 (merged via PR #159) mandates Brave **adblock-rust**
(`adblock = 0.13.7`, MPL-2.0) and forbids growing a bespoke parser.
**Resolution: the ADR wins.** This branch is rebased on current
`main` (merge, history preserved) and adjusted as follows.

## What changed

- `src/anonlab/adblock.py` — marked **legacy/smoke**; not expanded,
  not deleted. Decisions from it are labelled `legacy-python-smoke`
  and are never coverage evidence.
- `src/anonlab/adblock_lists.py` — legacy/research; PIR distribution
  of public lists is not the v0.1 path (ADR-0001: download whole
  lists over HTTPS, cache locally). Signed-list verification may be
  reused.
- `src/anonlab/adblock_semantic.py` — later-research layer only
  (post-v0.3, needs real labelled corpus).
- `src/anonlab/adblock_bridge.py` — **v0.1 network bridge**: thin
  host adapter to an in-process `aegis_adblock_rust` binding;
  **fails closed** (`EngineUnavailable`) if absent; legacy fallback
  only on explicit opt-in, labelled, with warning. No silent
  fallback to a partially-parsed ruleset.
- `crates/aegis-adblock-bridge/` — PyO3 scaffold wrapping
  `FilterSet`/`Engine::from_filter_set`/`check_network_urls`, crate
  pinned `=0.13.7`. **Not compiled**: no Rust toolchain in the
  authoring VM. `cargo test` + maturin build are the next gate; no
  integration/coverage claim until they pass. No workflow change
  (workflow-push permission still pending).
- `docs/ADBLOCK-LIST-INVENTORY.json` — origin/revision/SHA-256/
  license/attribution per list. **No real upstream list vendored**;
  EasyList/EasyPrivacy/uAssets are candidates with license/attribution
  TO VERIFY at pin time. Only a small synthetic EasyList-syntax
  fixture (`tests/fixtures/`, own rules, example domains) ships,
  hash-pinned in the inventory.
- Scope stays ADR-0001: v0.1 network, v0.2 cosmetic, v0.3 limited
  adapters; semantic/Android/video later with evidence gates. No
  universal YouTube/social claim. Independent of the PIR track;
  no PIR semantics touched.

## Money / tiers (ADR-0002; proposals #174 ADR-0003, #175)

NOTE: `adblock_bridge.sponsored_placement_allowed` + tests still
encode the superseded opt-in/opt-out logic — code/test update is
a follow-up; monetization is disabled, so nothing serves ads.
Policy now is:

- **Monetization disabled** until public advertiser policy and all
  ADR-0002 prerequisites exist (`MONETIZATION_ENABLED = False`).
- Free never pays money; **Free sees company-paid ads with no
  opt-out** (Lucas final model, supersedes opt-in/opt-out);
  Free core privacy/blocking never degraded to push Pro.
- Companies pay: % of ad value (CPM by segment/format/country) per
  permitted impression, or monthly company subscription. Payment
  buys eligibility in the separate AEGIS inventory only — **never**
  a blocker/tracker exception, tracking, or targeting
  (`blocker_exception_for_payment` is always `False`).
- Optional **Pro (B2C, #174/#175)**: blocks everything including
  paid ads; plus capacity/controls (20 domains, short-domain
  priority, larger custom quotas, expanded encrypted sync, more
  devices/profiles, larger bounded PIR quotas, advanced local
  controls, support). Tracker/privacy protection identical
  Free vs Pro; no network-priority/latency promise untested. Billing unlinkability
  (blind-signed entitlements, issuer/redemption split) is a
  requirement before launch, per #175 — not implemented here.
- No price/%/tier approved by this reconciliation.

## Verification

`PYTHONPATH=src:tests python3 -m unittest test_adblock_bridge
test_adblock` — 17 tests OK locally (pytest absent in this VM; CI runs pytest). Rust compile and
real-list pinning remain open gates, stated plainly.

## Pro domain quota design (Lucas, 2026-12-15)

- **Pro = 20 domains** + priority for short domains + other
  capacity/control advantages. No forced subscription: Free keeps
  full privacy/blocking; Free sees paid ads, no opt-out.
- Original vision was "first 2 domains free, further domains paid".
  Reconciled with the dual policy (#174/#175): domain quota is a
  **capacity** differentiation (Free quota TBD by cost/abuse data,
  with the original 2-free as the starting hypothesis to validate,
  not a promise), Pro raises it to 20. Quota never gates blocking,
  tracker protection, or privacy; exceeding quota never degrades
  existing domains' protection.
- **Short-domain priority is not a guarantee of a name and not an
  opaque auction.** Anti-squatting/anti-abuse rules must be public:
  transparent allocation order (e.g. timestamped queue within tier),
  per-identity caps, reserved/trademark/confusable-name handling,
  use-it-or-lose-it/renewal rules, and an appeal path. Priority must
  not enable impersonation or resale speculation; allocation
  decisions auditable in aggregate without exposing subscriber
  identity (billing unlinkability, #175).
- Other Pro advantages stay capacity/control class: more profiles/
  devices, encrypted sync/backup quota, advanced local controls/
  diagnostics/automation, higher bounded quotas where costed.
  No faster/more-anonymous transport claim without threat-model
  evidence (cross-tier indistinguishability, #175).
- **No billing implementation** until public policy (advertiser +
  Pro terms, pricing, refunds, unlinkability design) is published
  and reviewed. Numbers above are product definition, not a launch.
