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

Encoded in `adblock_bridge.sponsored_placement_allowed` + tests:

- **Monetization disabled** until public advertiser policy and all
  ADR-0002 prerequisites exist (`MONETIZATION_ENABLED = False`).
- Free user never pays for blocking; **Free opt-out = zero ads**,
  never weakened to manufacture Pro demand.
- Companies pay: % of ad value (CPM by segment/format/country) per
  permitted impression, or monthly company subscription. Payment
  buys eligibility in the separate AEGIS inventory only — **never**
  a blocker/tracker exception, tracking, or targeting
  (`blocker_exception_for_payment` is always `False`).
- Optional **Pro (B2C, #174/#175)**: absolute suppression of
  AEGIS-sponsored placements even if opted-in/paid; differentiation
  is capacity/controls, not removal of ads Free already removes and
  not privacy (Free/Pro blocking identical). Billing unlinkability
  (blind-signed entitlements, issuer/redemption split) is a
  requirement before launch, per #175 — not implemented here.
- No price/%/tier approved by this reconciliation.

## Verification

`PYTHONPATH=src:tests python3 -m unittest test_adblock_bridge
test_adblock` — 17 tests OK locally (pytest absent in this VM; CI runs pytest). Rust compile and
real-list pinning remain open gates, stated plainly.
