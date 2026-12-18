"""Opt-in DNS-rebinding / resolve-connect TOCTOU guard, decision only.

Clean-room experiment. No wiring into sender/RACK/TLP/framing/pir_rpc, no
wire format, no I/O, no resolver call. The caller resolves (however it
likes) and presents (host, addresses, ttl_s); this guard decides which
addresses may be pinned and later connected to.

Why: main already has a literal-IP SSRF check in the WAN deploy profile
(no DNS). That leaves the classic rebinding hole for any hostname-based
replica/directory endpoint: validate resolution #1 (public), then the
connect path re-resolves -- or a TTL-0 answer flips -- and the socket
lands on loopback / RFC1918 / link-local metadata (169.254.169.254).
Neighbours are distinct: Happy Eyeballs (night31) races addresses of an
already-trusted set; directory cache (night69) jitters TTL/negative
caching of answers, it does not validate them; migration validation
(night20) authenticates a peer moving, not a name resolving inward.
None binds "the addresses we validated" to "the address we dial".

Mechanism, fail-closed:
  1. Every address in an answer is classified, not just the first: a
     mixed public+non-public answer is rejected whole (no partial pin,
     previous pin untouched). Non-public = not ``ipaddress.is_global``,
     plus IPv4-mapped / 6to4 / Teredo embeddings re-classified on the
     embedded IPv4. Multicast/unspecified/reserved are never dialable.
  2. A validated answer is pinned per host until clamp(ttl, min_pin, ttl_cap)
     (floor so a TTL-0 answer cannot shrink protection to nothing);
     re-resolution inside the pin that returns a *different* set is
     denied as a rebind attempt and the old pin stands. Same-set
     refresh cannot extend the pin past ``max_pin_s`` from first pin.
  3. ``check_connect`` allows only an address inside a live pin. No
     pin, expired pin, or off-pin address = deny. There is no
     "resolve again at connect time" path in the enabled mode.
  4. Private/loopback/link-local targets are possible only for exact
     hostnames on an authenticated allowlist (e.g. a LAN replica the
     operator declared); the allowlist is construction-time config
     under authenticated control, never learned from DNS.

Default ``enabled=False`` is exact legacy behaviour (labelled): every
resolution and connect honoured as presented, inputs unvalidated, no
state. Enabling requires ``authenticated_control=True`` (fail-closed):
without an authenticated channel the allowlist/pin policy itself could
be fed by the attacker. Malformed input while enabled raises
``ValueError`` with state untouched; clock regression likewise. Pin
table is capped; a new host past the cap is denied fail-closed (never
evict a live pin to make room). Not thread-safe: caller serializes.
"""

from __future__ import annotations

import ipaddress
import random
import re
from dataclasses import dataclass

__all__ = ["Decision", "DnsRebindingGuard", "paired_model"]

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    r"(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


@dataclass(frozen=True)
class Decision:
    action: str                 # allow / deny / legacy_allow
    reason: str = ""
    pinned: tuple = ()          # addresses the caller may dial now
    expires_at_ms: int = 0      # pin expiry (enabled mode only)


def _embedded_ipv4(ip):
    for attr in ("ipv4_mapped", "sixtofour"):
        v = getattr(ip, attr, None)
        if v is not None:
            return v
    teredo = getattr(ip, "teredo", None)
    if teredo is not None:
        return teredo[1]        # client IPv4 inside Teredo
    return None


def _classify(ip):
    """Return 'public', 'private' (allowlistable) or 'never'."""
    if ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return "never"
    embedded = _embedded_ipv4(ip)
    if embedded is not None:
        # An embedding wrapper never upgrades the embedded address.
        inner = _classify(embedded)
        return inner if inner != "public" else "private"
    return "public" if ip.is_global else "private"


class DnsRebindingGuard:
    def __init__(self, enabled=False, authenticated_control=False,
                 allow_private_hosts=(), ttl_cap_s=300, min_pin_s=60,
                 max_pin_s=3600,
                 max_addresses=8, max_hosts=1024, max_cname_chain=4):
        self.enabled = bool(enabled)
        self._pins = {}         # host -> (frozenset[str], first_ms, exp_ms)
        self._last_ms = None
        self.counters = {k: 0 for k in (
            "pinned", "rebind_denied", "mixed_denied", "private_denied",
            "connect_allowed", "connect_denied", "cap_denied",
            "expired_pins")}
        if not self.enabled:
            return              # legacy: config not validated, no state
        if authenticated_control is not True:
            raise ValueError(
                "enabling requires authenticated_control=True")
        for name, v in (("ttl_cap_s", ttl_cap_s), ("min_pin_s", min_pin_s),
                        ("max_pin_s", max_pin_s),
                        ("max_addresses", max_addresses),
                        ("max_hosts", max_hosts),
                        ("max_cname_chain", max_cname_chain)):
            if isinstance(v, bool) or not isinstance(v, int) or v <= 0:
                raise ValueError(f"{name} must be a positive int")
        if max_pin_s < ttl_cap_s:
            raise ValueError("max_pin_s must be >= ttl_cap_s")
        if min_pin_s > ttl_cap_s:
            raise ValueError("min_pin_s must be <= ttl_cap_s")
        self.ttl_cap_s = ttl_cap_s
        self.min_pin_s = min_pin_s
        self.max_pin_s = max_pin_s
        self.max_addresses = max_addresses
        self.max_hosts = max_hosts
        self.max_cname_chain = max_cname_chain
        self.allow_private_hosts = frozenset(
            self._norm_host(h) for h in allow_private_hosts)

    # -- helpers ------------------------------------------------------
    @staticmethod
    def _norm_host(host):
        if not isinstance(host, str) or not host:
            raise ValueError("host must be a non-empty str")
        h = host.rstrip(".").lower()
        try:
            ipaddress.ip_address(h)
            return h            # literal IP host: classified as address
        except ValueError:
            pass
        if not _HOST_RE.match(h):
            raise ValueError(f"malformed host {host!r}")
        return h

    def _check_clock(self, now_ms):
        if isinstance(now_ms, bool) or not isinstance(now_ms, int) \
                or now_ms < 0:
            raise ValueError("now_ms must be a non-negative int")
        if self._last_ms is not None and now_ms < self._last_ms:
            raise ValueError("clock regression")
        self._last_ms = now_ms

    def _expire(self, now_ms):
        dead = [h for h, (_, _, exp) in self._pins.items()
                if now_ms >= exp]
        for h in dead:
            del self._pins[h]
            self.counters["expired_pins"] += 1

    # -- resolution ---------------------------------------------------
    def check_resolution(self, host, addresses, ttl_s, now_ms,
                         cname_chain=()):
        if not self.enabled:
            return Decision("legacy_allow", "legacy: unvalidated",
                            pinned=tuple(addresses or ()))
        # Validate everything before touching state.
        h = self._norm_host(host)
        if isinstance(ttl_s, bool) or not isinstance(ttl_s, (int, float)) \
                or ttl_s <= 0:
            raise ValueError("ttl_s must be > 0")
        if not isinstance(addresses, (list, tuple)) or not addresses:
            raise ValueError("addresses must be a non-empty list/tuple")
        if len(addresses) > self.max_addresses:
            raise ValueError("too many addresses in answer")
        if len(cname_chain) > self.max_cname_chain:
            raise ValueError("cname chain too long")
        for hop in cname_chain:
            self._norm_host(hop)
        parsed = []
        for a in addresses:
            if not isinstance(a, str):
                raise ValueError("address must be str")
            try:
                parsed.append(ipaddress.ip_address(a.strip()))
            except ValueError:
                raise ValueError(f"malformed address {a!r}") from None
        self._check_clock(now_ms)
        self._expire(now_ms)

        canon = frozenset(str(ip) for ip in parsed)
        # Literal-IP host: the answer may not wander off the literal.
        try:
            literal = str(ipaddress.ip_address(h))
        except ValueError:
            literal = None
        if literal is not None and canon != {literal}:
            self.counters["rebind_denied"] += 1
            return Decision("deny", "literal host, answer differs")
        # Pin floor: a TTL-0/1 answer must not shrink protection
        # to nothing; the validated set is trusted at least min_pin_s.
        eff_ttl_ms = int(min(max(ttl_s, self.min_pin_s),
                             self.ttl_cap_s) * 1000)
        existing = self._pins.get(h)
        if existing is not None:
            pinned, first_ms, exp_ms = existing
            if canon != pinned:
                self.counters["rebind_denied"] += 1
                return Decision("deny", "answer changed inside pin",
                                pinned=tuple(sorted(pinned)),
                                expires_at_ms=exp_ms)
            new_exp = min(now_ms + eff_ttl_ms,
                          first_ms + self.max_pin_s * 1000)
            self._pins[h] = (pinned, first_ms, new_exp)
            return Decision("allow", "pin refreshed (same set)",
                            pinned=tuple(sorted(pinned)),
                            expires_at_ms=new_exp)
        classes = {_classify(ip) for ip in parsed}
        if "never" in classes:
            self.counters["private_denied"] += 1
            return Decision("deny", "multicast/unspecified/reserved")
        if "private" in classes and h not in self.allow_private_hosts:
            key = "mixed_denied" if "public" in classes \
                else "private_denied"
            self.counters[key] += 1
            return Decision("deny", "non-public address in answer")

        if len(self._pins) >= self.max_hosts:
            self.counters["cap_denied"] += 1
            return Decision("deny", "pin table full (fail-closed)")
        exp_ms = now_ms + eff_ttl_ms
        self._pins[h] = (canon, now_ms, exp_ms)
        self.counters["pinned"] += 1
        return Decision("allow", "validated and pinned",
                        pinned=tuple(sorted(canon)), expires_at_ms=exp_ms)

    # -- connect --------------------------------------------------------
    def check_connect(self, host, address, now_ms):
        if not self.enabled:
            return Decision("legacy_allow", "legacy: unvalidated",
                            pinned=(address,))
        h = self._norm_host(host)
        if not isinstance(address, str):
            raise ValueError("address must be str")
        try:
            canon = str(ipaddress.ip_address(address.strip()))
        except ValueError:
            raise ValueError(f"malformed address {address!r}") from None
        self._check_clock(now_ms)
        self._expire(now_ms)
        existing = self._pins.get(h)
        if existing is None:
            self.counters["connect_denied"] += 1
            return Decision("deny", "no live pin for host")
        pinned, _, exp_ms = existing
        if canon not in pinned:
            self.counters["connect_denied"] += 1
            return Decision("deny", "address outside pin",
                            pinned=tuple(sorted(pinned)),
                            expires_at_ms=exp_ms)
        self.counters["connect_allowed"] += 1
        return Decision("allow", "inside live pin",
                        pinned=tuple(sorted(pinned)), expires_at_ms=exp_ms)


def paired_model(seed=20261218, trials=1000, rebind_p=0.9,
                 rotation_s=120, connect_gap_s=30, ttl_cap_s=300,
                 cdn_subset_p=0.5):
    """Seeded paired emulation, labelled not-WAN, no host measured.

    Same draws per arm. Arms:
      legacy_rebind  validate public, re-resolve at connect, TTL-0 flip
                     to metadata IP with prob. rebind_p -> inward dial
      guard_rebind   same flip: re-resolution denied, dial stays pinned
      legit_rotation public IP rotates every rotation_s; guard pin
                     (ttl_cap_s) denies the new set until expiry, so a
                     connect that needs the new address waits/fails
      legit_cdn      answer is a rotating subset of a public pool;
                     guard treats a different subset as a rebind
      legit_private  LAN replica, private answer, no allowlist entry
    """
    rng = random.Random(seed)
    sums = {a: {"inward_dial": 0.0, "connect_ok": 0.0,
                "extra_wait_s": 0.0}
            for a in ("legacy_rebind", "guard_rebind", "legit_rotation",
                      "legit_cdn", "legit_private")}
    pub = "93.184.216.34"
    pub2 = "93.184.216.35"
    meta = "169.254.169.254"
    for _ in range(trials):
        flip = rng.random() < rebind_p
        # Legacy: first answer public (passes literal check), connect
        # re-resolves and honours whatever comes back.
        sums["legacy_rebind"]["inward_dial"] += 1.0 if flip else 0.0
        sums["legacy_rebind"]["connect_ok"] += 1.0
        # Guard: pin public; flipped answer denied; dial the pin.
        g = DnsRebindingGuard(enabled=True, authenticated_control=True,
                              ttl_cap_s=ttl_cap_s)
        g.check_resolution("replica.example", [pub], 0 + 1, 0)
        if flip:
            g.check_resolution("replica.example", [meta], 1,
                               connect_gap_s * 1000)
        d = g.check_connect("replica.example",
                            meta if flip else pub, connect_gap_s * 1000)
        sums["guard_rebind"]["inward_dial"] += \
            1.0 if (flip and d.action == "allow") else 0.0
        d2 = g.check_connect("replica.example", pub,
                             connect_gap_s * 1000)
        sums["guard_rebind"]["connect_ok"] += \
            1.0 if d2.action == "allow" else 0.0
        # Legit rotation: old address retired at rotation_s, client
        # arrives at connect_gap_s after that and only the new public
        # address works; pin still holds the old set until ttl_cap_s.
        g = DnsRebindingGuard(enabled=True, authenticated_control=True,
                              ttl_cap_s=ttl_cap_s)
        g.check_resolution("replica.example", [pub], ttl_cap_s, 0)
        t = (rotation_s + connect_gap_s) * 1000
        d = g.check_resolution("replica.example", [pub2], ttl_cap_s, t)
        sums["legit_rotation"]["connect_ok"] += \
            1.0 if d.action == "allow" else 0.0
        if d.action != "allow":
            sums["legit_rotation"]["extra_wait_s"] += \
                ttl_cap_s - (rotation_s + connect_gap_s)
        # Legit CDN: second answer a different public subset.
        subset_changes = rng.random() < cdn_subset_p
        g = DnsRebindingGuard(enabled=True, authenticated_control=True)
        g.check_resolution("cdn.example", [pub], 60, 0)
        d = g.check_resolution("cdn.example",
                               [pub2] if subset_changes else [pub],
                               60, 10_000)
        sums["legit_cdn"]["connect_ok"] += \
            1.0 if d.action == "allow" else 0.0
        # Legit private LAN replica without allowlist entry.
        g = DnsRebindingGuard(enabled=True, authenticated_control=True)
        d = g.check_resolution("lan-replica.example", ["10.0.0.5"],
                               60, 0)
        sums["legit_private"]["connect_ok"] += \
            1.0 if d.action == "allow" else 0.0
    return {a: {k: round(v / trials, 3) for k, v in s.items()}
            for a, s in sums.items()}
