> **Reconciled 2026-12-15 (PR #158):** ADR-0001/ADR-0002 (merged, PR #159) govern. adblock-rust is the engine; the custom Python engine is legacy/smoke; monetization stays disabled until public policy. See docs/ADBLOCK-RECONCILIATION-2026-12-15.md. Where this document conflicts with the ADRs, the ADRs win.

# AEGIS universal ad filtering — architecture & backlog (2026-12-15)

Lucas's adopted direction: not a traditional blocker, a **layered
universal filtering system** whose goal is that ads — including ads
disguised as content — never reach the screen. Aim: as close as
possible to blocking everything without breaking the internet.
**100% is not promised where the structure does not allow it**
(server-side ad insertion stitched into content, first-party serving
indistinguishable from content, platform countermeasures). Claims
stay measured: recall / false positives / coverage / resistance /
latency / CPU-memory-battery / integrity, on named corpora.
Companions: `ADBLOCK-SPEC-2026-12-15.md`,
`ADBLOCK-MONETIZATION-2026-12-15.md`, issue #157.

## Non-negotiables (unchanged, binding)
Paying never escapes the tracker blocker; the user never pays
(companies pay a % of ad value or a monthly company subscription);
the commercial channel starts in AEGIS's own spaces, never inserted
over third-party content without authorization; marketplace only
after the engine works in the browser; filtering decisions are
local — no browsing history leaves the device.

## 8 ad categories to cover
1. Network ads (requests to ad servers/CDNs).
2. Trackers (analytics, fingerprinting, beacons) — non-exceptable.
3. Native/sponsored content (feed cards, promoted posts/listings).
4. In-video ads (pre/mid-roll, overlays in players, SSAI markers).
5. Overlays/popups/interstitials (incl. delayed/triggered).
6. Disguised ads (advertorial, affiliate/SEO spam, fake buttons,
   sponsored results styled as organic).
7. Redirects (ad redirects, pop-unders, forced navigation).
8. Notifications (push-notification ad prompts/abuse).

## Defense at 3 moments
1. **Before load** — network/DNS rules, request policy, redirect
   policy: the ad resource never arrives.
2. **During execution** — continuous DOM observation (mutation
   observer), scriptlets, semantic re-scoring of injected nodes:
   late/rotating ads are caught as they appear.
3. **Before display** — final render gate: elements/frames/video
   segments scoring above threshold are hidden/skipped at paint
   time, so nothing ad-like reaches the screen even if it loaded.

## Own engine, subsystems
- **Network** — EasyList-subset + DNS sinkhole (built, this PR).
- **DOM** — cosmetic selectors + procedural (`:has-text`) (built).
- **Semantic** — small local classifier: behavioral/structural
  scoring of elements (sponsored labels, advertiser links, tracking
  params, layout/overlay traits) with a calibrated block threshold
  and an ambiguous **review band** (hide-or-ask policy, never silent
  breakage). First slice: `src/anonlab/adblock_semantic.py`.
- **Video** — ad-interval markers from player state/manifests, local
  audiovisual fingerprinting of known ad segments, transition
  detection (scene/audio discontinuities), temporal control
  (skip/mute/fast-forward) **only within reliable bounds** — never
  guess-skip content.
- **Scriptlet** — vetted library only, parse-only until sandbox
  (built: allowlist + withholding unvetted).
- **Adaptive** — anti-circumvention: CNAME cloaking, first-party
  proxies, rotating DOM/class names, anti-adblock walls; rule
  updates from distributed learning **without browsing history**
  (aggregate, opt-in, on-device signals only).
- **Policy** — per-site/per-category user policy; paid channel
  per final model (Free sees paid ads, no opt-out; Pro blocks
  all), review-band handling; local-only state.
- **Internal rule format + per-platform compiler** — one canonical
  rule IR compiled to network/DOM/semantic/video targets per
  platform adapter, signed as lists (built: signed format + PIR
  distribution interface, local fake only).

## Platform adapters (versioned, separately tested)
YouTube, Instagram, Facebook, TikTok, X, Twitch, news sites,
streaming services. Each adapter: selectors, player-state hooks,
semantic features, corpus fixtures (synthetic first, then real
captured fixtures per platform), version pinned to observed DOM.

## Android
Local `VpnService` filtering (DNS + IP/SNI-level policy) with **no
TLS MITM and no custom CA** — encrypted content is never decrypted;
in-app ads beyond network reach are a stated limit, not a claim.

## Phases
- **A0** Network/DNS engine + signed lists (this PR).
- **A1** Cosmetic + semantic classifier + review band.
- **A2** Anti-circumvention / adaptive (CNAME, proxies, rotation).
- **A3** Video engine (markers, fingerprint, transitions, temporal).
- **A4** Android VpnService + platform adapters hardened.
- **A5** PIR distribution of signed lists/rules at network scale.

## Metrics (every phase, pinned corpus + rules version)
Recall, false-positive rate, category/platform coverage,
resistance (circumvention re-test), latency added, CPU/memory/
battery cost, integrity (signature/rollback failures = 0 tolerated).
Corpus: synthetic fixtures now; **real per-platform captured
fixtures** required before any real-world rate is stated.
