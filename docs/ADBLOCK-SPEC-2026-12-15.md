> **Reconciled 2026-12-15 (PR #158):** ADR-0001/ADR-0002 (merged, PR #159) govern. adblock-rust is the engine; the custom Python engine is legacy/smoke; monetization stays disabled until public policy. See docs/ADBLOCK-RECONCILIATION-2026-12-15.md. Where this document conflicts with the ADRs, the ADRs win.

# AEGIS ad blocking — spec (2026-12-15, Lucas's requirement)

## Integral goal
Brave-style ad/tracker blocking built into the AEGIS browser,
including sponsored posts in social feeds and ads inside video
players (e.g. YouTube mid-roll). This is part of the integral
product goal, alongside the 95%-of-direct PIR surface goal; neither
replaces the other.

## Non-negotiable privacy shape
Filtering is **local on the client**. No browsing activity (URLs,
page hosts, DOM) is ever sent to a server to decide a block.
Filter lists are signed data distributed to the client — over the
AEGIS network, fetched via PIR so list servers do not learn which
lists/versions a client pulls, with list publishers ranked by the
reputation system. A list that fails signature verification is
rejected whole (fail closed), and the client keeps the last good
list. Per-site user allowlisting is local-only state.

## Layers (all local)
1. **Network/DNS**: EasyList-syntax network rules (`||host^`,
   paths, `$third-party`, `$domain=`, resource types, `@@`
   exceptions) applied before the request leaves; host rules also
   feed a local DNS sinkhole for non-browser traffic.
2. **Cosmetic (DOM)**: `host##selector` hiding for sponsored feed
   items, player ad modules/overlays and banners that are served
   first-party and cannot be network-blocked; `#@#` exceptions.
3. **Scriptlets**: `##+js(...)` rules from a vetted, signed
   scriptlet library only (never arbitrary list-supplied code),
   run in the page sandbox to neutralize ad APIs (e.g. player ad
   state) that cosmetic hiding alone cannot.
4. **Anti-circumvention**: CNAME-cloaking checks, first-party
   proxy detection and filter-list update cadence are required
   follow-ups, not claimed in the first slice.

## Monetization (recorded design, not implemented)
Block-all by default; the user never pays. Companies pay --
per permitted display or a monthly company subscription -- only
for respectful, locally-delivered ads shown to opted-in users,
charged as a percentage (to define/test) of the ad's
value at the CPM range of their segment/format/country.
Full design, trust rules and risks:
`docs/ADBLOCK-MONETIZATION-2026-12-15.md`.

## Honest boundary
Social/video blocking is an arms race: server-side ad insertion
(SSAI) stitches ads into the content stream where no client filter
can separate them cleanly, DOM class names rotate/are obfuscated,
and platforms serve ads first-party and detect blockers. **No
100% blocking is promised for YouTube or any social network.**
The claim is only ever: measured block/false-positive rates on a
named corpus, with the corpus and rules version pinned.

## First slice (this change) + pre-registered bar
`src/anonlab/adblock.py`: EasyList-subset engine (network +
cosmetic compound selectors + scriptlet parsing, unsupported rules
counted, never guessed). Corpus:
`experiments/adblock_corpus.py`, synthetic labeled cases (social
sponsored-feed elements, video-player ad network/cosmetic cases,
benign look-alikes). Bar fixed before running it: overall recall
>= 90% and false-positive rate <= 5% **on that synthetic corpus**
— a regression gate for the engine, not a real-world claim.
Real EasyList/uBlock lists are not vendored yet (licensing +
signed-update pipeline is Lucas's decision); no list is fetched
from the network by this slice.

## Non-negotiable rules (Lucas, 2026-12-15)
- Paying never escapes the tracker blocker (`$tracker` rules are
  non-exceptable in code, tested).
- The user never pays; companies pay a percentage of the ad's value
  or a monthly company subscription (see monetization doc).
- The commercial channel starts in AEGIS's own spaces; no ad
  insertion over third-party content without authorization.
- Marketplace only after the engine works in the browser.

## Second slice (this PR, split out of #156 for review)
Engine completed locally: network rules, DNS sinkhole decisions
(hosts-file + `||host^`, `dns_decision`), cosmetic DOM selectors
(compound, attribute ops, `:has-text(...)`, `#@#` exceptions),
scriptlets parse-only with a vetted-name allowlist (unvetted names
withheld and counted), `$tracker` non-exceptable class, and
paid-permitted relaxation limited to non-tracker rules.
Signed lists: `src/anonlab/adblock_lists.py` — versioned/expiring
list format, hash + signature verification fail-closed with rollback
rejection, and a PIR distribution interface (fixed-size padded
blocks, wait-all padded batches) with a local in-memory fake for
tests. **No live PIR network is claimed**; the HMAC reference signer
is test-only (production: asymmetric hybrid post-quantum signature,
client holds only a public key).
Corpus expanded to per-platform (video/social/news) and per-layer
(network/dns/cosmetic/scriptlet) synthetic fixtures faithful in
shape to YouTube-like player slots and social sponsored cards.
**Still synthetic — not real navigation, not a real blocking rate.**
