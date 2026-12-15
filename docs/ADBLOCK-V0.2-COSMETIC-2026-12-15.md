# Adblock v0.2 cosmetic/DOM slice (2026-12-15, PR #158 branch)

ADR-0001 track, independent of PIR; monetization disabled;
Free/Pro policy unchanged (payment never creates an exception).

## What landed
- Rust bridge (`crates/aegis-adblock-bridge`): `cosmetic_resources(url)`
  -> (hide_selectors, exceptions, generichide, procedural_count)
  and `hidden_class_id_selectors(classes, ids, exceptions)`,
  wrapping adblock-rust 0.13.7 `url_cosmetic_resources` /
  `hidden_class_id_selectors`. Procedural actions and injected
  scriptlets are counted, never returned/executed (ADR-0001 v0.2
  excludes arbitrary list-supplied JS). cargo test: 5/5.
- Python `anonlab.adblock_cosmetic`: `CosmeticBlocker` (fail
  closed without native binding; no legacy fallback for
  cosmetics) + per-page `CosmeticSession`: specific selectors
  before first paint, mutation batches query only unseen
  class/id names and return only newly triggered selectors,
  `$generichide` skips generic queries, navigation = new
  session. `MUTATION_OBSERVER_JS` content-script half: rAF-
  coalesced MutationObserver, class/id names only (no page
  text, no eval/innerHTML), single style element,
  `display:none !important`, disconnect hook.
- Synthetic corpus `experiments/adblock_cosmetic_corpus.py`
  through the real bridge: 4 invented pages (social/video/
  news/generichide), 25 labeled elements in mutation batches.
  Result: TP12 FN1 FP0 TN12, recall 0.923, FPR 0.0 (bar
  recall>=0.90, FPR<=0.05 met); 5 native queries / 19 names
  for all batches. The FN is an ad-shaped class with no rule.
  **Synthetic only -- not a real YouTube/social rate.**

## Limitations / next blockers
- No real EasyList/EasyPrivacy/uAssets vendored or fetched yet
  (inventory/licensing + signed update pipeline still open);
  corpus rules are invented. Breakage testing on real pages
  not done; selector application is a JS template, not yet
  wired into a browser shell (none exists in-tree).
- Scriptlet rule in corpus produced procedural_count 0
  (engine drops it without resources); vetted-scriptlet
  decision still open, deliberately not executed.
- CI does not compile the Rust crate (workflow push blocked
  on Lucas granting Workflows permission); cargo test is
  local-only evidence. Python tests skip real-bridge cases
  when the binding is absent, fake-native contract tests run.
- v0.3 site adapters not started.
