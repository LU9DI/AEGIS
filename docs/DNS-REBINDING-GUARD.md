# DNS-rebinding guard (opt-in, experiment)

Status: experiment, default **off**, no wiring into
sender/RACK/TLP/framing/`pir_rpc`, no resolver call, no wire format.
Decision only: `experiments/native-dataplane/dns_rebinding_guard.py`.

## Gap

Main's WAN deploy profile checks literal IPs (SSRF) but has no DNS path.
For a hostname-based replica/directory endpoint that leaves the
resolve→connect TOCTOU: validate resolution #1 (public), re-resolve at
connect time (or honour a TTL-0 flip), and the socket lands on
loopback / RFC1918 / link-local metadata (`169.254.169.254`).

Distinct neighbours: Happy Eyeballs races an already-trusted set;
directory-cache TTL jitter does not validate answers; migration
validation authenticates a moving peer, not a name resolving inward.

## Rules (enabled mode)

Enabling requires `authenticated_control=True` (fail-closed; the
allowlist/pin policy must not be attacker-fed).

1. **Whole-answer classification.** Every address is classified
   (`ipaddress.is_global`; IPv4-mapped/6to4/Teredo re-classified on the
   embedded IPv4). A mixed public+non-public answer is rejected whole,
   no partial pin, previous pin untouched.
   Multicast/unspecified/reserved are never dialable.
2. **Pinning.** A validated answer is pinned per host for
   `clamp(ttl, min_pin_s=60, ttl_cap_s=300)` (floor: a TTL-0/1 answer cannot shrink protection to nothing). A different set inside the pin is denied
   as a rebind attempt and the old pin stands. Same-set refresh cannot
   extend past `max_pin_s=3600` from the first pin.
3. **Connect only inside a live pin.** No pin / expired / off-pin =
   deny. There is no re-resolve-at-connect path when enabled.
4. **Private targets only by exact-host allowlist** declared at
   construction under authenticated control (e.g. a LAN replica),
   never learned from DNS.
5. Literal-IP hosts may not wander: the answer must equal the literal.
   Pin table capped (`max_hosts`); a new host past the cap is denied
   fail-closed, live pins are never evicted to make room.
   Malformed input / clock regression → `ValueError`, state untouched.
   Not thread-safe: caller serializes.

Default off is exact legacy (labelled): every resolution/connect
honoured as presented, unvalidated, no state.

## Costs / non-claims

Legit public rotation inside the pin is denied until expiry; CDN
answers that rotate subsets look like rebinds; a private LAN replica
without an allowlist entry is denied outright. Parameters are invented
and declared; the paired model is a seeded emulation, **not WAN**, no
host measured. No WAN/95%/ZK/anonymity claim. Wiring (real resolver,
TLS identity binding to the pinned address, allowlist provisioning)
needs a separate decision; hosts/cost/ZK remain Lucas's gates.
