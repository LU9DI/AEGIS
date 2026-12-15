# Adoption risks as launch requirements (2026-12-15)

Status: backlog/requirements only — no code, no launch decision, no
license change. Source: Lucas's adoption analysis (2026-12-15).
Companions: `ADBLOCK-SPEC-2026-12-15.md`,
`ADBLOCK-MONETIZATION-2026-12-15.md`, ADR-0001/0002 (PR #159),
Pro design (PRs #174/#175), issue #157. Where this conflicts with
the ADRs or Lucas's corrections below, those win.

## Non-negotiable course correction (Lucas, 2026-12-15)

- **Free keeps integral blocking**: full ad/tracker blocking
  (network, cosmetic, social, in-video per spec arms-race honesty)
  and the **zero-ads opt-out** are never paywalled, degraded, or
  used as upsell pressure. No forced subscription, ever.
- **Pro = capacity and controls only**: 20 domains, priority on
  short domains, extra capacity/controls (PRs #174/#175).
  Pro does **not** sell privacy: privacy, blocking and anonymity
  properties are identical free vs Pro.
- **No network-priority/latency promise** for Pro (or anyone) until
  fairness/classification are implemented and measured on a fresh
  slice (see `FAIRNESS_METRICS_V0.21.0.md`); marketing copy must
  not claim it before that gate passes.
- Objectives are not lowered: adoption work is a path, not a
  ceiling. Honest measurement ≠ reduced ambition.

## Adoption waves (sequencing, not exclusions)

1. **Enthusiasts/devs** — tolerate rough edges; need source,
   reproducible builds, honest limits. Gate: R3 below.
2. **Ad-fatigued mainstream** — switch only if day-one browsing
   just works: sites load, logins pass, migration is one click.
   Gates: R1 + R2 below.
3. **Pro professionals** — pay for capacity/controls (20 domains,
   short-domain priority), never for privacy. Gate: Pro policy
   (#174/#175) + fairness honesty above; no latency claims until
   measured.

## R1 — Exit-IP reputation: CAPTCHAs, blocks, breakage

Risk: shared/relay exit IPs get flagged; Cloudflare/Google/banks/
video services serve CAPTCHAs, blocks or degraded quality. This
kills wave 2 regardless of privacy quality.

Measurable launch requirements (fresh slice, published methodology):
- **ADOPT-01** Breakage matrix: top-N site corpus (search, video,
  banking, gov, social, commerce) tested via AEGIS exits vs direct;
  publish % full-load, % CAPTCHA, % hard-block per category.
  Launch gate (wave 2): hard-block ≤2% and CAPTCHA rate within
  2× direct baseline on the corpus — or ship with the measured
  numbers disclosed, no silent launch.
- **ADOPT-02** Exit reputation hygiene: per-exit abuse handling,
  rate limits, rapid rotation/quarantine of burned exits; metric:
  median time-to-quarantine and % exits flagged per week, logged.
- **ADOPT-03** User escape hatch without privacy betrayal:
  per-site routing choice (e.g. direct/relay) with clear,
  non-dark-pattern disclosure of what it reveals; metric: ≤2
  clicks from a blocked page, choice remembered per site.
- **ADOPT-04** No anonymity overclaim: network anonymity vs Tor
  is **not proven**; copy must state measured status only.

## R2 — One-click migration/import

Risk: switching cost (passwords, bookmarks, history, extensions)
stops wave 2 before first use.

- **ADOPT-05** Importers for Chrome/Edge/Firefox/Brave: bookmarks,
  history, passwords (via OS/browser-approved export paths only —
  never scrape credential stores), settings; metric: ≥95% items
  imported on a fixture profile per browser, failures itemized
  to the user, import fully local (zero network during import,
  verifiable).
- **ADOPT-06** Extension compatibility report: detect installed
  extensions, map to supported equivalents/APIs, list what will
  not work *before* switching; metric: coverage % on top-100
  extensions published.
- **ADOPT-07** Time-to-first-page: fresh install → imported →
  first page loaded ≤5 min median in usability test (n≥10,
  wave-2 profile); one-click means one primary action, defaults
  pre-selected.

## R3 — Technical skepticism: trust must be verifiable

Risk: "private browser" claims are cheap; devs/security reviewers
(wave 1) will check, and their verdict gates waves 2–3.

- **ADOPT-08** Open source before public launch claims; license
  decision stays Lucas's, at the end (AGPL probable, not applied
  yet — this doc changes nothing).
- **ADOPT-09** Reproducible builds: deterministic build pipeline,
  published hashes/signatures per release; metric: independent
  rebuild matches release hash, checked in CI per release.
- **ADOPT-10** Independent audit: at least one external security/
  privacy audit of network + PIR + adblock paths before wave-2
  push; findings and fixes published. PIR status honesty: canary
  detection 88%, **not ZK/verifiable**, 95% surface target failed
  so far (PR #156) — copy must not claim otherwise.
- **ADOPT-11** Zero telemetry by default, verifiable: no
  analytics/beacons; any future opt-in diagnostics is off by
  default, itemized, and network-verifiable (documented endpoint
  list = empty by default; test asserts no egress beyond user
  traffic + signed list/catalog fetches).

## R4 — Web-engine patch cost (Chromium treadmill)

Risk: tracking Chromium security patches is a permanent, expensive
obligation; falling behind = shipping known-vulnerable browser.

- **ADOPT-12** Patch SLA: critical Chromium CVEs merged and
  released ≤7 days from upstream stable fix (target ≤72h);
  metric: per-release lag published in changelog.
- **ADOPT-13** Rebase budget: AEGIS diff vs upstream kept minimal
  and inventoried (patch queue with owner + reason per patch);
  metric: patch count/LOC trend per milestone; growth beyond
  budget triggers architecture review, not silent accumulation.
- **ADOPT-14** Automated upstream tracking: CI job flags new
  Chromium stable/security releases within 24h; no release ships
  on an engine with a known critical CVE older than the SLA.
- **ADOPT-15** Cost honesty in planning: engine maintenance is a
  named, funded workstream (person-hours/milestone recorded),
  not assumed free; if unfunded, scope/launch wave shrinks —
  security SLA does not.

## Backlog order (suggested)

Wave 1 first: ADOPT-08/09/11 (+10 scheduled), ADOPT-12/14.
Wave 2 gate: ADOPT-01..07 measured on fresh slices.
Wave 3: Pro per #174/#175; fairness/classification measurement
before any priority/latency language anywhere.

Nothing here merges, deploys, licenses, or changes workflows.
Each ADOPT item needs its own issue/PR with the metric measured,
not asserted.
