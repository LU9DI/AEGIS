# Adblock v0.3 site adapters (2026-12-15, PR #158 branch)

ADR-0001 v0.3: one or two high-value sites, versioned regression
fixtures + adapter health checks, no universal/permanent promise.
Independent of PIR (95% surface goal unchanged, still FAILED;
down=8 standing). Monetization disabled; payment never creates
an exception (ADR-0002). No real EasyList/EasyPrivacy/uAssets
vendored or fetched (inventory/licensing still open); adapter
supplemental rules below are invented fixtures, not upstream lists.

## Sites (team decision, no measured user-value data yet)
1. YouTube (`youtube.com` + subdomains): cosmetic/network adapter
   only. Explicitly NOT in-stream/SSAI separation, NOT scriptlet
   execution, NOT a YouTube blocking-rate claim (ADR-0001 keeps
   video-specific handling as later research).
2. Instagram (`instagram.com` + subdomains): feed cosmetic adapter.

## Adapter contract (thin host adapter, not a second engine)
- Strict host match: exact host or true subdomain, http(s) only;
  lookalikes (`evil-youtube.com`, `youtube.com.evil.example`,
  userinfo tricks) never match.
- Route classification per site; SPA navigation to a new route
  key (incl. watch video id) starts a fresh cosmetic session --
  state never leaks across pages/videos.
- Breakage guard: selectors referencing protected player/feed
  container classes/ids are withheld and counted, never applied,
  even if a (buggy/hostile) list supplies them. This trades a
  possible missed ad for never hiding the player/content.
- Health check: versioned synthetic fixture per adapter run
  through the real adblock-rust bridge; drift = failing check.

## Pre-registered bar (fixed before measuring)
Synthetic corpus only -- NOT a real YouTube/Instagram rate.
Per platform: recall >= 0.90, false-positive rate <= 0.05,
protected elements hidden = 0, lookalike-host matches = 0,
SPA navigation resets session state. Corpus: invented class
names shaped like player/feed ad slots + benign look-alikes +
one buggy rule targeting a protected container.

## Result (same day, real adblock-rust 0.13.7 bridge)
`src/anonlab/adblock_adapters.py` + `experiments/adblock_adapter_corpus.py`:
both adapters TP10 FN1 (unruled ad element) FP0, recall 0.909,
FPR 0.0, protected_hidden 0 (injected buggy protected rule
withheld: `.feed-main` / `.ig-feed-main`), lookalike matches 0/4.
Bar met. **Synthetic fixture only -- not a real site rate**;
supplemental rules are invented, real lists still not vendored.
Also aligned `sponsored_placement_allowed` + tests to ADR-0002
Lucas final model (Free sees paid, no opt-out; Pro blocks all;
monetization still disabled) -- was encoding superseded opt-in.
Tests: 31 adblock tests OK (adapters+cosmetic+bridge+legacy,
incl. real-bridge health checks).

## Limitations / next blockers
- No browser shell in-tree: adapter not wired to a real page;
  no real-page breakage/login/playback testing done.
- Real EasyList/EasyPrivacy/uAssets: inventory/licensing +
  signed-update pipeline still open (Lucas/project decision);
  adapter rules must then come from inventoried lists, with
  health fixture re-pinned to real selectors.
- Scriptlets/procedural still counted, never executed; SSAI
  untouched. CI Rust job still blocked on Workflows permission.
