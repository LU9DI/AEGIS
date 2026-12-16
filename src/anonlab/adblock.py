"""Local ad/tracker filter engine (first slice, 2026-12-15).

Brave-style blocking as part of the AEGIS integral goal: filtering
happens entirely on the client. Filter lists are data the client
fetches (signed, e.g. via the PIR/reputation distribution in
docs/ADBLOCK-SPEC-2026-12-15.md); browsing activity is never sent
to a server to decide a block. This module is a deliberately small
EasyList/Adblock-Plus-syntax subset, not adblock-rust parity:

- network rules: ``||host^``, ``||host/path``, ``|prefix``,
  ``pattern*`` with ``^`` separators, ``@@`` exceptions, and the
  options ``third-party``/``~third-party``, ``domain=a|~b`` and
  resource types (script/image/stylesheet/xmlhttprequest/media/
  subdocument/font/other);
- cosmetic rules: ``host##selector``, ``##selector`` and
  ``host#@#selector`` exceptions, matched against a simple element
  descriptor (tag/id/classes/attrs) for compound selectors
  (``tag.cls#id[attr*=v]``); complex selectors are stored and
  returned for a real DOM engine but do not match descriptors;
- scriptlets: ``host##+js(name, args)`` are parsed and returned,
  never executed here -- execution needs a vetted, signed scriptlet
  library and a browser sandbox, neither of which exists yet.

Unsupported rules/options are counted in ``stats`` and ignored,
never silently treated as blocking. Honest boundary: social feeds
and video players are an arms race (server-side ad insertion,
obfuscated/rotating DOM, first-party ad serving); this engine makes
no 100%-blocking claim for YouTube or any social network. Measured
only on the synthetic corpus in experiments/adblock_corpus.py.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

MAX_RULES = 200_000
MAX_LINE_BYTES = 4096
_RESOURCE_TYPES = {"script", "image", "stylesheet", "xmlhttprequest",
                   "media", "subdocument", "font", "other", "document"}


@dataclass(frozen=True)
class Decision:
    blocked: bool
    rule: str | None = None
    kind: str = "none"  # block | exception | none


@dataclass
class _NetworkRule:
    raw: str
    regex: re.Pattern
    exception: bool
    third_party: bool | None = None
    domains: tuple[tuple[str, bool], ...] = ()
    types: frozenset = frozenset()
    neg_types: frozenset = frozenset()


@dataclass
class FilterEngine:
    _block: list = field(default_factory=list)
    _allow: list = field(default_factory=list)
    _cosmetic: dict = field(default_factory=dict)      # host|"" -> [sel]
    _cosmetic_allow: dict = field(default_factory=dict)
    _scriptlets: dict = field(default_factory=dict)    # host|"" -> [(name,args)]
    stats: dict = field(default_factory=lambda: {
        "network": 0, "exceptions": 0, "cosmetic": 0,
        "cosmetic_exceptions": 0, "scriptlets": 0, "unsupported": 0,
        "comments": 0})

    @classmethod
    def from_lines(cls, lines) -> "FilterEngine":
        engine = cls()
        count = 0
        for line in lines:
            count += 1
            if count > MAX_RULES:
                raise ValueError(f"filter list exceeds {MAX_RULES} rules")
            if len(line.encode()) > MAX_LINE_BYTES:
                engine.stats["unsupported"] += 1
                continue
            engine._add(line.strip())
        return engine

    # -- parsing -------------------------------------------------
    def _add(self, line: str) -> None:
        if not line or line.startswith(("!", "[")):
            self.stats["comments"] += 1
            return
        for marker, store, key in (
                ("#@#", self._cosmetic_allow, "cosmetic_exceptions"),
                ("##", self._cosmetic, "cosmetic")):
            if marker in line and not line.startswith("@@"):
                hosts, _, selector = line.partition(marker)
                if selector.startswith("+js(") and marker == "##":
                    self._add_scriptlet(hosts, selector)
                    return
                if not selector:
                    self.stats["unsupported"] += 1
                    return
                for host in hosts.split(",") if hosts else [""]:
                    store.setdefault(host.strip().lower(), []).append(selector)
                self.stats[key] += 1
                return
        rule = self._parse_network(line)
        if rule is None:
            self.stats["unsupported"] += 1
            return
        (self._allow if rule.exception else self._block).append(rule)
        self.stats["exceptions" if rule.exception else "network"] += 1

    def _add_scriptlet(self, hosts: str, selector: str) -> None:
        inner = selector[4:-1] if selector.endswith(")") else None
        if inner is None or not inner.split(",")[0].strip():
            self.stats["unsupported"] += 1
            return
        parts = [p.strip() for p in inner.split(",")]
        for host in hosts.split(",") if hosts else [""]:
            self._scriptlets.setdefault(host.strip().lower(), []).append(
                (parts[0], tuple(parts[1:])))
        self.stats["scriptlets"] += 1

    def _parse_network(self, line: str) -> _NetworkRule | None:
        exception = line.startswith("@@")
        body = line[2:] if exception else line
        pattern, _, options = body.partition("$")
        if not pattern or "#$" in body or "#%#" in body:
            return None
        rule = _NetworkRule(raw=line, regex=None, exception=exception)
        for opt in options.split(",") if options else []:
            neg = opt.startswith("~")
            name = opt[1:] if neg else opt
            if name == "third-party":
                rule.third_party = not neg
            elif name.startswith("domain=") and not neg:
                rule.domains = tuple(
                    (d[1:] if d.startswith("~") else d,
                     not d.startswith("~"))
                    for d in name[7:].split("|") if d)
            elif name in _RESOURCE_TYPES:
                rule.types = rule.types | {name} if not neg else rule.types
                rule.neg_types = rule.neg_types | {name} if neg else rule.neg_types
            else:
                return None  # unsupported option: counted, not guessed
        rule.regex = re.compile(_pattern_regex(pattern), re.IGNORECASE)
        return rule

    # -- network matching ----------------------------------------
    def should_block(self, url: str, *, page_host: str | None = None,
                     resource_type: str | None = None) -> Decision:
        host = (urlsplit(url).hostname or "").lower()
        for rule in self._allow:
            if self._matches(rule, url, host, page_host, resource_type):
                return Decision(False, rule.raw, "exception")
        for rule in self._block:
            if self._matches(rule, url, host, page_host, resource_type):
                return Decision(True, rule.raw, "block")
        return Decision(False)

    @staticmethod
    def _matches(rule, url, host, page_host, resource_type) -> bool:
        if rule.types and resource_type not in rule.types:
            return False
        if resource_type in rule.neg_types:
            return False
        if rule.third_party is not None:
            if page_host is None:
                return False
            third = not _host_matches(host, page_host.lower())
            if third != rule.third_party:
                return False
        if rule.domains:
            if page_host is None:
                return False
            page = page_host.lower()
            positive = [d for d, inc in rule.domains if inc]
            if any(_host_matches(page, d) for d, inc in rule.domains
                   if not inc):
                return False
            if positive and not any(_host_matches(page, d)
                                    for d in positive):
                return False
        return bool(rule.regex.search(url))

    # -- cosmetic / scriptlets -----------------------------------
    def cosmetic_selectors(self, host: str) -> list[str]:
        host = host.lower()
        allowed = set()
        for key, sels in self._cosmetic_allow.items():
            if not key or _host_matches(host, key):
                allowed.update(sels)
        out = []
        for key, sels in self._cosmetic.items():
            if not key or _host_matches(host, key):
                out.extend(s for s in sels if s not in allowed)
        return out

    def scriptlets(self, host: str) -> list[tuple[str, tuple]]:
        host = host.lower()
        return [item for key, items in self._scriptlets.items()
                if not key or _host_matches(host, key) for item in items]

    def element_hidden(self, host: str, element: dict) -> str | None:
        """Selector hiding this element descriptor, or None."""
        for selector in self.cosmetic_selectors(host):
            if _selector_matches(selector, element):
                return selector
        return None


def _host_matches(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def _pattern_regex(pattern: str) -> str:
    anchor_host = pattern.startswith("||")
    anchor_start = pattern.startswith("|") and not anchor_host
    anchor_end = pattern.endswith("|") and len(pattern) > 1
    body = pattern[2:] if anchor_host else pattern[1:] if anchor_start else pattern
    if anchor_end:
        body = body[:-1]
    out = []
    for char in body:
        if char == "*":
            out.append(".*")
        elif char == "^":
            out.append(r"(?:[^A-Za-z0-9_\-.%]|$)")
        else:
            out.append(re.escape(char))
    regex = "".join(out)
    if anchor_host:
        regex = r"^https?://(?:[^/?#]*\.)?" + regex
    elif anchor_start:
        regex = "^" + regex
    if anchor_end:
        regex += "$"
    return regex


_SELECTOR_TOKEN = re.compile(
    r"(?P<tag>^[A-Za-z][\w-]*)|\.(?P<cls>[\w-]+)|#(?P<id>[\w-]+)"
    r"|\[(?P<attr>[\w-]+)(?:(?P<op>\*?=)(?P<val>[^\]]+))?\]")


def _selector_matches(selector: str, element: dict) -> bool:
    """Compound-selector match; combinators/pseudo-classes unsupported
    (return False -- a real DOM engine owns those, see spec)."""
    if any(c in selector for c in " >+~:"):
        return False
    pos, matched_any = 0, False
    classes = set(element.get("classes", ()))
    attrs = element.get("attrs", {})
    for match in _SELECTOR_TOKEN.finditer(selector):
        if match.start() != pos:
            return False
        pos, matched_any = match.end(), True
        if match.group("tag"):
            if element.get("tag", "").lower() != match.group("tag").lower():
                return False
        elif match.group("cls"):
            if match.group("cls") not in classes:
                return False
        elif match.group("id"):
            if element.get("id") != match.group("id"):
                return False
        else:
            actual = attrs.get(match.group("attr"))
            if actual is None:
                return False
            if match.group("op"):
                want = match.group("val").strip("\"'")
                if match.group("op") == "=" and actual != want:
                    return False
                if match.group("op") == "*=" and want not in actual:
                    return False
    return matched_any and pos == len(selector)
