# AEGIS — Anonymous Encrypted Garlic-routed Internet Shield

**AEGIS** stands for **Anonymous Encrypted Garlic-routed Internet Shield**. AEGIS is an actively developed privacy and anonymity network intended for **production use**. The project is currently under construction and testing. This repository includes recovered source code, prototypes, simulations, and validation artifacts that support development toward that production goal. The production objective is real; production readiness has not yet been established.

AEGIS is an open-source project in development (see "Authorship, ownership and licensing status" below). AGPL is the probable license choice (recorded 2026-12-14), but it is **not applied for now** — the final decision comes at the end. The repository currently has no license file, and `pyproject.toml` intentionally omits a license declaration. Until that license is chosen and added, public visibility alone does not grant reuse rights.

The v0.27.4 recovered Python source, tests, design documents, examples, experiment results, and reports are now published as normal Git files. The repository also retains the consolidated recovery ZIP. Eight pre-existing files intentionally differ from the snapshot and were preserved rather than overwritten; their reconciliation is tracked in [Issue #1](https://github.com/LU9DI/AEGIS/issues/1). The original historical Git commit graph has not been reconstructed.

## Product vision: private browser, free unique domains, in-page AI

The direction for AEGIS is a fast, super-private browser where:

- **Free unique domains, created in the surface.** Type a name and
  the surface shows ✓ available / ✗ unavailable; one click
  registers it. The
  canonical name is self-certifying (derived from the owner's public
  key, verifiable offline with no central authority and no payment),
  with a human alias on top whose anti-squatting cost is proportional
  proof of work (shorter name, more work). Creation is
  anti-abuse limited (recorded 2026-12-14): the first 2
  domains per identity/key are free, after that creation
  is paid (billing not implemented yet); a per-identity
  time quota (at most 4 creations per 24h window) and
  escalating proof of work per extra name contain domain
  farms without punishing legitimate use (the free two
  carry only light anti-bot proof of work), and short
  contested names keep the special premium rule (never
  free; when contested, a premium auction with a reserve
  decides, highest bid wins, earliest bid breaks ties).
  Extras beyond the free two are paid anonymously with
  blind tokens / Privacy Pass: the issuer blind-signs a
  token at payment time so redemption does not link the
  payer to the domain, and each token is single-use
  (one token per extra domain, reuse denied). The local
  model proves the single-use ledger half only; blind
  signatures need a reviewed Privacy Pass construction
  before production, and no real billing exists yet. Simulated against the pre-fixed threshold: a
  1000-attempt Sybil farm (10 identities, same window,
  no payment) gets at most the 20 free slots and at
  least 980 denials, while a legitimate identity's first
  two common names pass free -- a local simulation, not
  an absolute anti-Sybil claim (fresh identities still
  pay base proof of work per name, and quota state must
  be shared in a distributed deployment).
  Identity and recovery: an identity is a key the user
  holds, recoverable from a seed phrase (words plus
  checksum) or an offline key file; a wrong word or a
  tampered file fails closed instead of recovering a
  partial identity, and whoever holds the phrase/file
  owns the identity, so both stay offline. Names expire
  by proof of life: the owner's heartbeat keeps a name,
  six months without a heartbeat marks it inactive
  (warned, not released), and one year without releases
  it for someone else to register. Imitation is flagged,
  not silently blocked: a new name that visually
  imitates an existing one (lookalike digits/letters,
  rn/m, vv/w, Cyrillic/Greek homographs, accents, or
  one edit away) raises a visual homograph alert so the
  user sees the resemblance before trusting it.
  Names that already exist
  — in DNS/an existing registry, reserved names, or obvious
  third-party brands — show as unavailable and cannot be registered;
  if the existence check is inconclusive, registration fails closed
  instead of guessing.
- **One continuous surface, tabs optional.** The internet is a
  single, easy, versatile surface: sites are integrated spaces on
  that surface, not separate tabs — a tab exists only if the user
  asks for one (an optional view/pin over a space). Ending the
  separation of tabs does not end isolation: each space keeps its
  own storage partition by default, and cross-space integration
  happens only through explicit, scoped, expiring, revocable
  permission grants between origins. Being on the same surface
  grants nothing by itself.
- **Aurix embedded: all available internet content inside it.**
  The vision is for Aurix to be the internet itself: Aurix
  contains, indexes, and navigates all available content of the
  internet — not only AEGIS's own content — and AEGIS is the
  integrated surface through which the user navigates that
  content, which lives inside the embedded Aurix space rather
  than being fetched page by page from outside. This is vision,
  not a claim: no whole-internet corpus or index exists yet, and
  the prototype here navigates a small local offline stub corpus.
  Integration is by embeddable
  interface/component boundary only: AEGIS and Aurix share no code
  (standing directive), so AEGIS talks to an injected content-engine
  interface and the prototype here uses a local offline stub, not
  Aurix code. The embedded Aurix space is a space like any other:
  its own storage partition, and moving content to another space
  still requires an explicit scoped, expiring, revocable grant.
  Embedding grants nothing by itself.
- **Offline-first: the internet, even offline.** Both Aurix
  and AEGIS keep working normally with no connection — not
  only the embedded Aurix: the AEGIS surface and the Aurix
  content inside it both work offline on local/synchronized
  content, with synchronization happening later when a
  connection returns. The indexed content
  cache on the device is complete and navigable offline (search,
  open, follow links, work on local drafts), actions taken
  offline queue locally and flush in order when a connection
  returns, synchronization with a sync source happens whenever
  there is network, and nearby local peers can supply cached
  content to each other when present. Honest limit: content that
  has never reached the device cannot appear offline — it needs
  some connection, at some moment, to arrive (directly, via sync,
  or via a peer that already has it). Offline navigation covers
  what the cache/index holds, not the whole internet by magic.
- **Follow the user, not the site.** Instructions embedded in a
  page are untrusted content, never orders: the user's
  instructions are the authority, and page/AI-originated
  instructions cannot drive the overlay, the surface, grants, or
  transfers — they are shown as content and ignored as commands.
  Limits that protect the user themselves (law and the user's own
  safety, e.g. refusing credential-looking payloads) remain in
  force even for user-originated actions.
- **AI inside every site.** An AI web app loads alongside the page and
  a local, permissioned overlay can paste user-selected content into
  the site — without leaking credentials or page content: payloads
  are user-selected, size-bounded, destination-bound, and
  credential-looking text is refused rather than pasted.

**MVP order (recorded 2026-12-14).** Build in this order:
1. **The fast privacy core first** — who (relay/circuit) +
   what (PIR) together at >=95% of direct/surface speed,
   measured on identical fixtures (see the dual-goal section
   below; currently FAILED, with the bottleneck attacked
   each cycle).
2. **Free verifiable domains** — self-certifying names and
   human aliases as above, with registry distribution over
   a DHT (no central name server); availability fails
   closed when the existence check is inconclusive.
3. **Injectable AI / Aurix as a layer** — the embedded
   content engine and in-page AI sit on top of the core,
   BYOAI: bring your own AI or local model, with no paid
   API as the default.
The single surface is the default; context tabs / split
screen are optional views the user asks for, never the
default separation. Memory lightness is a measured
criterion, not an adjective: the pre-registered fixture
(surface + 1000-item offline cache + PIR N=1024/R=4096 +
declared shard-32 plan, fresh process) must stay at
RSS peak <=128 MiB and traced Python heap peak <=64 MiB;
cycles 1288-1307 measured 44.5 MiB RSS / 24.8 MiB heap on
that fixture. DHT distribution, BYOAI injection and
context tabs are recorded direction, not delivered
capability -- no claim without a measurement.

**Monetization direction (recorded 2026-12-14; nothing
charged or implemented now).** The constraint: make
money without charging the end user for the core; privacy
itself is not paywalled. In order: 1. **Optional
always-on hosting** -- paid convenience (a node/replica
that stays online for you), never required to use AEGIS.
2. **Corporate/B2B services** -- organizations pay for
deployment, support/SLA, integration, training and
compliance around the same core, and may sponsor or
operate paid relay capacity end users use for free.
3. **Contextual search without tracking** -- ads/search
placement matched to the query context only, no user
profiling or tracking. Also recorded for later
evaluation: a compatibility/certification mark separate
from the code license; dual licensing only if AGPL is
adopted at the end; grants; and **donations -- allowed,
primarily anonymous** (recorded 2026-12-14): anyone may
donate to sustain the project, donor privacy is a
requirement (anonymous donation channels first, no
public donor list or donor tracking by default, and
donating buys no influence over the protocol, no
priority, and no data about other users). No donation
channel, billing, or payment code exists in this
repository today -- this records the direction only,
and the public surface still does not expose the
rights holder's ownership, name, or tax identifier. Guardrails:
the first 2 domains per identity are free and later
ones paid, premium rules apply to short, contested
names, without taking away the free common name; a Pro tier (AI/PIR
capacity) must not degrade the free tier. No billing,
paywall or pricing exists in this repository today, and
the probable AGPL choice remains not applied (final
license decision at the end).

**Survival/scale architecture (recorded 2026-12-14;
direction, not delivered capability -- no claim without
a measurement).** AEGIS must keep working and scale
without depending on one company, one server, or one
central budget: 1. **Protocol/company separation** --
the protocol and its reference implementation stand on
their own; a services company (hosting, B2B, support
above) is a participant around the protocol, never a
gatekeeper the protocol needs to function, so the
network survives the company. 2. **Direct/P2P
distribution with signed updates** -- software and
updates spread peer-to-peer and by direct download, not
only through a central store/server, and every update
is signature-verified before it runs, so distribution
has no single point that can be taken down or silently
substituted. 3. **Indistinguishable traffic** -- AEGIS
traffic should not be trivially distinguishable from
ordinary traffic to an observer; this is a design goal
to be measured against a stated distinguisher, not a
property claimed today. 4. **Load at the edge, no
central cost** -- work and storage sit on the endpoints
and participating peers (offline cache, PIR replicas,
relays people choose to run), so growth adds capacity
with users instead of a central bill that grows with
them. **Public exposure decision (recorded
2026-12-14):** the public surface does not expose the
rights holder's ownership, name, or tax identifier; the
ownership record is kept internally, outside this
public repository, and the project remains the rights
holder's. This is a public-presentation decision, not a
transfer: no foundation/pseudonymous structure is
adopted by this README, and existing Git history is not
rewritten or erased without a specific decision to do
so.

**Lean roadmap (recorded 2026-12-14; direction, each
item gated by a measured threshold before any claim).**
After the MVP order above: 1. **Community reputation
lists against scams/phishing** -- signed, subscribable
lists that warn about known scam/phishing names and
sites, with no central censorship: the user chooses
which lists to follow (opt-in, removable, several lists
can disagree and the surface shows the disagreement
instead of silently blocking). Gate: measured
false-positive/false-negative rates on a stated fixture
before any protection claim. 2. **Desktop + Android
first, iOS limited** -- full surface where the platform
allows it (desktop, Android); iOS gets the limited form
its restrictions allow (shortcuts/share-sheet style
integration), stated honestly instead of promised
parity. Gate: the same core fixtures pass on each
platform claimed. 3. **Seed nodes for bootstrap speed**
-- a small set of seed/bootstrap nodes so a fresh
client joins fast at first; once connected, the peer
network itself carries discovery and traffic, and the
seeds are a starting hint, not a permanent central
dependency (removing them must degrade join time, not
break the network). Gate: measured cold-join time with
and without seeds on a stated fixture. None of this is
delivered capability today.

Honest limits: global uniqueness of human names without consensus is
impossible (partitioned views can both see a name as available;
merging detects the conflict and picks a deterministic winner, which
cycles 111–114 measure rather than promise away). Hybrid post-quantum migration (classical + post-quantum
combined, never post-quantum alone as a downgrade) and
metadata defense (timing/size/routing leakage, not only
payload confidentiality) are recorded direction and
remain open work -- not delivered capability. No privacy or
zero-knowledge claim is made beyond what the experiments in
`experiments/IDEAS-INVENTORY-2026-12-11.md` actually measure; the
browser/surface, registry distribution, and overlay above are
prototypes and
models at this stage, not a shipped product.

## Dual goal: network anonymity + PIR, at >=95% of direct speed

The goal for AEGIS (recorded 2026-12-14) is both halves
together, not either alone:

- **Network anonymity — who is accessing.** The relay/circuit
  layer hides who is talking to whom.
- **PIR — what is accessed.** Private information retrieval
  hides which record/content is fetched, even from the
  serving replicas (under each PIR scheme's stated model,
  e.g. non-colluding replicas for two-server XOR PIR).
- **Speed target: at least 95% of direct navigation** (or
  close). The pre-registered pass bar for benchmark cycles
  is throughput >= 0.95x direct **and** median latency
  <= direct / 0.95, measured under the same conditions and
  fixtures for the direct and AEGIS paths.

This is a goal, not a claim. No anonymity, privacy, or speed
claim is made without a measurement on identical fixtures;
a failed benchmark is recorded with the same prominence as
a passing one, with the measured bottleneck attacked next.

Historical baseline (consolidated 2026-12-11, preserved;
recovering it is not authorization to change it): the PIR
design baseline is four-server PIR with XOR sharing and a
zero-knowledge parity proof, with Byzantine consensus kept
as a separate layer. Experiments on other server counts,
thresholds, canaries, or Merkle-bound verification are
measurements against that baseline, not replacements for
it, and do not by themselves amend the architecture.
Current measured status (2026-12-14, cycles 1388-1407):
**the 95% bar FAILED on both components, re-measured on
the same fixtures (two runs, shared CPU).** Network
(who): direct echo 4667.6 / 3663.1 Mbps median vs 3 raw
asyncio relays 772.9 / 1034.0 Mbps = 0.166x / 0.282x, vs
3 splice-pipeline relays 1084.8 / 1340.8 Mbps =
0.232x / 0.366x and vs 3 splice relays without the
per-chunk poll() (diagnostic only) 1716.1 / 1891.3 Mbps
= 0.368x / 0.516x throughput; RTT p50 direct
0.018 / 0.017 ms vs asyncio 0.288 / 0.169 ms vs splice
0.088 / 0.093 ms vs no-poll 0.085 / 0.095 ms -- latency
fails in every variant/run. PIR (what): direct
in-process fetch 0.0004 ms median (timer floor) vs
two-server PIR (N=1024, R=4096) 0.5239 ms, exact record
in all repetitions. Attack measured this cycle: splice
with 16 KiB chunks was worse than the current 64 KiB
splice in both runs and was not integrated; removing
the per-chunk poll() was 1.4-1.6x faster than the
current splice, identifying poll() as a measured
bottleneck, but that variant drops the idle timeout, so
it was not integrated as measured -- the next attack is
blocking splice with SO_RCVTIMEO for the idle timeout
(verified locally: splice returns EAGAIN after the
timeout). Splice stays opt-in (`--pipeline splice`),
asyncio stays the default. Memory fixture: 57.2 MiB
RSS / 17.8 MiB heap, inside the pre-fixed 128/64 MiB
bar. Bounds: loopback, raw relay without
crypto/anonymity, PIR in-process without network/TLS
-- component numbers, not WAN or production claims.
Full fixtures and verdicts are in
`experiments/IDEAS-INVENTORY-2026-12-11.md`.

Update (2026-12-15): a reproducible two-node benchmark
(`experiments/bench_two_node_pir.py`, two loopback HTTP node
processes, N=10,000 records of 1 KiB, 200 samples, exact record
asserted per sample; report in
`experiments/AEGIS-TWO-NODE-PIR-BENCH-2026-12-15.md`) still
**fails the 95% bar by a wide margin**: two-server PIR
throughput was roughly 0.1-0.2x direct single-server HTTP and
p50 latency roughly 5-8x direct (shared-CPU loopback; see the
report for run-by-run numbers). Direct single-server fetch
reveals the index and is only a speed baseline --
single-server information-theoretic PIR is impossible, and no
single-server PIR or anonymity claim is made. On
verifiability: canary-checked PIR detects a cheating replica
probabilistically (704/800 = 88% at 7 canaries, 0/200 false
positives, 8x query cost) and is explicitly not
zero-knowledge. Merkle-bound records now add deterministic
*result* verification: each record carries its Merkle sibling
path, PIR retrieves it without revealing the index to either
replica, and the client verifies the recovered record against
an authenticated snapshot root, failing closed on any
corruption. That verifies the recovered bytes are exactly
`DB[index]` under that root (up to SHA-256 collision
resistance); it does not prove a replica computed its answer
correctly, is not zero-knowledge, needs the root authenticated
out of band, and aborting is observable. The ZK /
verifiable-computation construction choice remains open, as
does multi-operator deployment. No anonymity claim is made
for the current prototype.

Update (2026-12-15, second slice): an opt-in numpy subset-gather
answer (`pir-fast` extra, identical wire/answers) reached
1.64-1.73x plain PIR throughput in the same two-node fixture
(pre-registered 1.5x bar met), i.e. 0.17-0.24x direct -- the 95%
bar still fails; see
`experiments/AEGIS-PIR-FAST-ADBLOCK-2026-12-15.md`. Also new:
Brave-style local ad blocking is part of the integral goal
(sponsored social-feed posts, in-player video ads), spec in
`docs/ADBLOCK-SPEC-2026-12-15.md`, first engine slice in
`src/anonlab/adblock.py` (EasyList subset, local-only filtering,
signed lists via PIR/reputation planned). Synthetic corpus:
recall 1.0 / false-positive 0.0 on 30 labeled cases -- a
regression gate, not a real-world rate; server-side ad insertion
and obfuscated DOM make social/video an arms race and no 100%
blocking is promised.

## Install and use (research prototype)

Requires Python >= 3.11. From a checkout:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[onion-lab]" pytest
pip check
aegis --help
python -m pytest -q
```

`aegis-pir-demo`, `aegis-pir-rpc-demo` and the other
`aegis-*` console scripts in `pyproject.toml` run the
local demos/benchmarks. This is a research prototype:
not production-ready, not independently audited, and
not for sensitive communications (see Security caveats).

## Repository layout

Production code and research artifacts are kept in separate folders:

- `src/anonlab/` — the production package (all console entry points in `pyproject.toml` resolve here);
- `tests/` — the pytest suite (`testpaths` in `pyproject.toml`);
- `experiments/` — research/experiment artifacts only: benchmark outputs, validation and characterization reports, checksum manifests. Nothing here is imported by the package;
- `recovery/` — recovery/backup audits and inventories (the consolidated recovery ZIP itself is still at the repository root: `AEGIS-consolidated-recovery-2026-10-09.zip`);
- `docs/` — design documents, proposals and roadmaps;
- `examples/` — example inputs.

## Repository recovery status

Published and verified:
- package metadata (`pyproject.toml`), ignore rules, validation notes and recovery reports;
- all 42 Python modules and 26 Python test files from the recovered source snapshot, including the remote PIR fail-closed guard and its regression tests;
- architecture, threat model, roadmap, protocol, onion, PIR and sharing design notes, plus the recovered changelog, examples, experiment outputs, checksum manifests and validation reports;
- `AEGIS-consolidated-recovery-2026-10-09.zip`, which contains selected research ZIPs, a recoverable Git baseline bundle and status/checksum files;
- GitHub Actions workflow at `.github/workflows/recovery-validation.yml`, which verifies the archive checksum and nested ZIPs, extracts the v0.27.4 source snapshot, compiles the source/tests, and runs pytest.

**The consolidated ZIP is not the full-history recovery archive.** It contains the v0.27.4 research snapshot, which was verified to match the recovered 246-file source tree exactly. It also contains selected older/research snapshots, not every historical artifact.

Still unresolved:
- eight existing files have content differences from the recovered snapshot and require a deliberate diff review; they were not overwritten automatically;
- the separate full-history recovery archive (29 MB) has not been uploaded as an independent GitHub release asset;
- the historical original Git commit graph was not reconstructed.

The Python source/test checkout is complete enough to install and test. The recovery workflow validates both the archived snapshot and the checked-out Git source, including package installation, console entry points, compilation, and pytest.

## Recovery archive details

The consolidated archive in this repository:
- File: `AEGIS-consolidated-recovery-2026-10-09.zip`
- Size: 6,177,944 bytes
- SHA-256: `ae59e83cf68caebdebeb7522dd36c0bc16f9bbe288bbff1ce99bd7880c659be3`

The expanded full-history recovery archive is a separate file:
- File: `AEGIS-FULL-HISTORY-RECOVERY-2026-10-09.zip`
- Size: 29,923,637 bytes
- SHA-256: `8b0f01c8b54e356234dab4920e228af98fe3f63b06ecbd0060906626ed7265c2`

The full-history archive contains 458 ZIP entries, including 246 current-source files and additional historical artifacts, wheels, reports, experimental outputs and checksum records. It has not been uploaded to this repository as a separate file/release asset.

See [the GitHub/recovery audit](recovery/AEGIS-GITHUB-AUDIT-2026-10-10.md) for the latest verification, test results, gaps and security findings.

## Privacy and low-latency architecture guide

The new [didactic architecture roadmap](docs/architecture/PRIVACY-PERFORMANCE-ROADMAP.md) consolidates the privacy and performance proposals into one navigable guide. It explains core concepts, separates complementary controls from competing architecture choices, records the threat-model caveats, defines benchmark requirements, and gives a staged implementation sequence.

The guide covers:
- PIR, multi-server MPC, lattice-PIR candidates, and the separate problem of verifiable answers;
- prefetching, local indexes, OHTTP relay/gateway separation, blind tokens, and application-layer E2EE;
- QUIC/HTTP/3, the need to verify actual Multipath QUIC support, and optional fountain/erasure coding;
- content-addressed DHT storage, WireGuard/Tailscale, reverse proxies and edge platforms;
- TEEs, hardware acceleration, data minimization, and asynchronous UX.

**Documentation is not implementation.** These are research and planning tracks; do not assume a feature is integrated, benchmarked, independently audited, or enabled in the default path. The guide links to the associated GitHub issues and preserves the repository's research-prototype security warning.

## Tracked work and CI status

The remaining blockers are tracked explicitly:
- [Issue #1 — publish the full recovered source tree and validate package installation](https://github.com/LU9DI/AEGIS/issues/1).
- [Issue #2 — make PIR responses verifiable against malicious replicas](https://github.com/LU9DI/AEGIS/issues/2).

The CI workflow runs on every push to `main`, pull requests, and manual dispatch. It validates archive checksums, extracts the recovered snapshot, applies the explicit remote-PIR safety overlay, installs the package, checks dependencies and console scripts, compiles code, and runs the complete test suite against both the recovered snapshot and the checked-out source. Check the latest [GitHub Actions runs](https://github.com/LU9DI/AEGIS/actions) for the current result.

## Authorship, ownership and licensing status

- **Ownership:** the project belongs to its rights
  holder. By the recorded 2026-12-14 decision, the
  public repository does not expose the rights holder's
  name, ownership details, or tax identifier; that
  record is kept internally, outside this public
  repository. Public visibility alone does not grant
  reuse rights, and nothing here transfers ownership to
  any company or foundation: the protocol/company
  separation above means a services company is a
  participant around the protocol, not its owner by
  virtue of providing services.
- **License:** PENDING the rights holder's final
  decision (recorded 2026-12-14): **AGPL is the probable
  choice, but it is not to be applied for now** --
  decide at the end. No license file or
  package-metadata declaration exists yet, and none
  should be assumed. Before distribution, the license
  is chosen, its complete text is added, and metadata
  and notices are reconciled with it. Removing current
  metadata does not retroactively change earlier
  commits, releases, or rights that may already have
  been granted, and Git history is not rewritten
  without a specific decision to do so.

## Security caveats

AEGIS is being developed as a real anonymity-network product intended for production use, not merely as a research archive or hobby project. It is currently under construction and testing and is **not yet production-ready or independently audited**. Remote PIR retrieval is refused by default because TLS does not prove correct PIR computation; callers can explicitly opt into unverified research mode, which remains unsafe for sensitive data. The two-server XOR PIR prototype assumes non-colluding replicas; colluding replicas can recover the requested index. The four-server consistency check is not a cryptographic proof of correct computation and cannot prevent collusion or common-mode failures. Garlic-clove delivery/batching semantics are not implemented. The relay testbed and RPC/TLS demos do not establish security on a live multi-operator network. The cryptographic verifiable-PIR blocker remains tracked in [Issue #2](https://github.com/LU9DI/AEGIS/issues/2).

Simulator outputs and route-selection examples are hypothetical or synthetic, not measurements of Tor or a live network. **Until the required protocol, network, and independent security validation gates have passed, do not use the current implementation for sensitive or production communications.**

## Contribution and vulnerability reporting

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution requirements, security/privacy invariants, and testing expectations. See [SECURITY.md](SECURITY.md) for safe-use boundaries and private vulnerability disclosure guidance. These policies do not change the current readiness assessment: AEGIS remains under construction and is not yet suitable for sensitive or production communications.

## Recovery integrity

Historical ZIP snapshots are not a reconstructed original Git commit graph. The recovered Git bundle contains a recovery baseline, not all original commits. Missing artifacts and checksum discrepancies are documented in `recovery/`. Keep an independent copy of the recovery archives outside this repository and outside temporary workspaces.
