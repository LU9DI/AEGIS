# AEGIS product ideas — consolidated 2026-12-18

Status: design record, not a claim of implementation, privacy, speed, or
production readiness. Measured results live in their own evidence manifests;
this file records decisions and hypotheses to test.

## Domains without KYC

Asking for CPF or a selfie to stop abuse kills the privacy proposition.
Without KYC there is no magical way to guarantee "1 human = 2 domains", so
the goal is to make accumulating domains expensive and useless, with four
locks that collect no personal data:

1. **Short names only on Pro.** The biggest incentive to create many
   accounts is squatting short, valuable names. Free allows only longer
   names (or names with a random suffix); short names stay on Pro, which
   removes most of the abuse incentive at once.
2. **Expiry by inactivity (use it or return it).** A free domain with no
   real use, or without periodic manual confirmation (e.g. every 30 or
   60 days), returns to the pool. Nobody can hold dozens of idle domains
   for resale. (Earlier decision kept: first 2 free, then paid; a free
   domain abandoned for ~1 year with no sign of life is released.)
3. **Light proof-of-work only at creation.** A few seconds of CPU on the
   user's device when creating a free domain: nearly invisible for a
   person, real processing/energy cost for a script creating thousands.
4. **Economic cost on Pro + revocation for abuse.** On Pro domains the
   payment itself (unlinked via blind tokens, Privacy Pass style) brakes
   abuse at scale; confirmed abuse revokes.

Also kept from earlier decisions: unique verifiable domains in the address
bar (✓ available / ✗ taken, existing DNS names unavailable), click to
register, seed-phrase/key-file recovery with no central recovery, visual
homoglyph warning, opt-in community reputation lists with no central
censorship, premium short names under differentiated rules, anonymous
payment and mainly anonymous donations.

## Humanity, exit nodes, and internal domains without clearnet

- **Blind tokens (Privacy Pass) to prove human, not identity.** Rate-limit
  and anti-abuse checks use unlinkable blind-signed tokens: the issuer
  cannot link issuance to redemption, so proving "a human, within quota"
  never becomes proving *who*. Same mechanism unlinks Pro payment from
  the domains it pays for.
- **Clean, distributed exit nodes, anti-abuse by design.** Exits are
  spread across independent operators/jurisdictions, selected under a
  latency ceiling with anti-concentration randomization; abuse is fought
  with per-circuit lifetime/volume limits, revocation, and reputation
  lists (opt-in, no central censorship) — not by logging users or
  requiring identity at the exit.
- **Internal domains never touch clearnet, and never see a captcha.**
  AEGIS-internal names resolve and connect inside the network (signed
  local snapshot / PIR directory); there is no clearnet DNS lookup, no
  third-party captcha, and no "prove you are human" wall from an outside
  provider. Anti-abuse inside is proof-of-work, blind tokens, and
  inactivity expiry — all local, none collecting personal data.

## Workspace: integrated on screen, isolated inside

Apps may look like one workspace to the user, but underneath they stay
isolated — separate cookies, storage, memory, and process per app —
otherwise one app leaks session and tracks another. Cross-app reads fail
closed.

Lightness: avoid bundling a heavy full Chromium; prefer a thin native
shell (Rust) + system WebView, or aggressive hibernation. Inactive apps
suspend to zero background CPU and near-zero RAM, state sealed in their
own container, waking only explicitly.

Fluid integration without breaking isolation:

- **Drag with automatic cleanup:** dragging a link or text between apps
  passes through a local temporary area that strips URL trackers
  (`utm_*`, `fbclid`, `gclid`) and unnecessary metadata before delivery.
- **Links land in the right app:** video, PDF, or article links open in
  the matching block (or a quick preview dismissed with Esc) instead of
  piling up another tab. Tabs only if the user wants them; one continuous
  surface by default.
- **Single command bar (Ctrl+K):** jump between apps, send a selection to
  another app, and switch privacy profile (Fast / Shielded / Streaming)
  without hunting menus.
- **Spaces with real hibernation:** contexts (Work, Study, Personal)
  instead of 40 open tabs; the inactive space freezes state to disk
  (zero CPU, almost no RAM) keeping cookies/session separated.
- **Integration only by explicit action:** an app never reads or triggers
  another in the background; every bridge between apps is born from a
  user click or drag. Integrated in experience, closed to cross-tracking.
- **AI inside each site:** plug-and-play local/BYOAI overlay (Aurix
  integrated) with permission, no credential or content leak. The agent
  follows the user's instructions, never the site's.

## Three explicit privacy profiles (Das trilemma)

No published system beats the Anonymity Trilemma (Das et al., IEEE S&P
2018): strong anonymity, low latency, and low bandwidth overhead at the
same time. Instead of promising one impossible mode, AEGIS assumes three
explicit profiles, each declaring its sacrifice:

- **Fast (browsing):** 3 hops in a randomized corridor, native Rust/C
  dataplane, RACK-TLP recovery, light anti-website-fingerprinting. Real
  goal: beat Tor on speed and stability; 95% of surface speed is realistic
  on well-chosen same-region routes in a declared WAN profile, not in
  loopback. Sacrifices strong anonymity / correlation resistance.
- **Shielded / Asynchronous (messages):** Loopix-style, bandwidth
  overhead ~2–2.5×, delay in seconds, for strong temporal-correlation
  resistance. Sacrifices latency and bandwidth.
- **Streaming / Bulk (downloads):** fixed blocks, overhead ~1.15×,
  initial latency ~2.5 s; closest to surface bandwidth. Sacrifices
  initial latency and strong anonymity.

Internal directory: signed local snapshot, or PIR only for static reads
where hiding the query from the server actually applies.

Architecture choices that push the implementation frontier without
breaking invariants: geographic corridor routing (different
countries/jurisdictions inside the smallest corridor to the destination,
randomized within a broad set under a latency ceiling — never always the
single fastest path, which concentrates users and eases correlation),
persistent relay connections + QUIC/UDP, fast loss recovery and
high-BDP windows (TLP + RACK), native zero-copy dataplane, short-lived
reserve circuit pool, circuit lifetime/volume limits, adaptive traffic
shaping at the edge. Hypotheses H1–H5 (adaptive constant-rate shaping,
native dataplane <1.5 ms/node, RACK-TLP, randomized corridors with
selection entropy, edge anti-WF fail-closed) are measured honestly in
tc netem against surface, Tor, and mixnet references with
`evidence_manifest/v1`; while `license_spdx` is null the maximum status
is PASS_WITH_RESTRICTIONS or BLOCKED, never a final PASS.

Separation of trust: decentralization alone does not guarantee privacy.
No single actor may see origin, destination, and content at once
(multi-hop, PIR directory, independent operators/jurisdictions). The
essence is locked by fail-closed cryptographic invariants, reproducible
signed builds, no master key and no forced silent updates, protocol
versioning (weakening a guarantee = another protocol), and brand +
dual-license protection. Anyone may fork; nobody may quietly change the
rules while keeping the network's trust.

## Monetization and resilience (kept decisions)

Dual license (restrictive public + paid commercial); code visible is not
given away for free. External code contributions closed for now (error
reports and ideas only) to keep dual licensing clean. Revenue without
closing code or degrading the free tier: always-on hosting/pinning,
corporate, contextual-only search ads with no tracking, Pro privacy/AI,
gateway/premium domains, mainly anonymous donations. Open protocol
separate from the services company; distribution outside stores
(installers/Git/P2P, signed updates); traffic obfuscation; load on user
devices; seed nodes at network birth; desktop + Android first.
