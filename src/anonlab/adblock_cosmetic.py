"""v0.2 cosmetic/DOM filtering via adblock-rust (ADR-0001).

Scope: hide selectors only. Procedural actions and injected
scriptlets from lists are counted by the bridge, never executed
(ADR-0001 v0.2 excludes arbitrary list-supplied JavaScript;
vetted scriptlets are a later, separate decision). Fails closed
without the native binding -- no legacy-parser fallback for
cosmetics, so a result labelled adblock-rust always is.

Flow per page (mirrors Brave's content-script model):
1. ``CosmeticSession.for_url(url)`` -> specific hide selectors +
   exceptions + generichide flag from ``url_cosmetic_resources``.
2. Initial DOM scan and every MutationObserver batch report the
   classes/ids present; ``observe(classes, ids)`` queries
   ``hidden_class_id_selectors`` only for names not seen yet on
   this page and returns only newly-triggered selectors, so a
   mutation-heavy page (social feed, video player) does not
   re-query or re-apply the whole rule set per mutation.
3. ``generichide`` pages skip step 2 entirely.
4. Navigation = new session; state never leaks across pages.

``MUTATION_OBSERVER_JS`` is the content-script half: it batches
mutations (requestAnimationFrame coalescing, capped batch),
reports only class/id names to the host, and applies returned
selectors as ``display:none !important`` via a single style
element. It never evals list content and never reads page text.
Independent of the PIR track; monetization stays disabled and
payment never creates a cosmetic exception (ADR-0002).
"""
from __future__ import annotations

import importlib
from dataclasses import dataclass, field
from typing import Iterable, Optional

from .adblock_bridge import CRATE_VERSION, NATIVE_MODULE, EngineUnavailable

# Bound per-page memory on hostile/infinite-scroll pages: beyond
# this many distinct class/id names, new names are still queried
# but no longer cached (correctness kept, dedup degraded).
MAX_SEEN_NAMES = 50_000


@dataclass(frozen=True)
class CosmeticResources:
    hide_selectors: tuple
    exceptions: tuple
    generichide: bool
    procedural_count: int  # counted, never executed (see module doc)


class CosmeticBlocker:
    """One adblock-rust engine; spawn a session per page."""

    def __init__(self, rules: Iterable[str], *, native_module=None):
        self._rules = [r for r in rules if r.strip()]
        module = native_module
        if module is None:
            try:
                module = importlib.import_module(NATIVE_MODULE)
            except ImportError:
                module = None
        if module is None:
            raise EngineUnavailable(
                f"{NATIVE_MODULE} (adblock-rust {CRATE_VERSION}) not "
                "available; build crates/aegis-adblock-bridge. "
                "Cosmetics have no legacy fallback (fail closed).")
        self._native = module.Engine(self._rules)

    @property
    def engine_name(self) -> str:
        return "adblock-rust"

    def session(self, url: str) -> "CosmeticSession":
        hide, exceptions, generichide, procedural = \
            self._native.cosmetic_resources(url)
        return CosmeticSession(
            blocker=self,
            resources=CosmeticResources(
                tuple(hide), tuple(exceptions), bool(generichide),
                int(procedural)))

    def _hidden(self, classes, ids, exceptions):
        return self._native.hidden_class_id_selectors(
            list(classes), list(ids), list(exceptions))


@dataclass
class CosmeticSession:
    blocker: CosmeticBlocker
    resources: CosmeticResources
    _seen_classes: set = field(default_factory=set)
    _seen_ids: set = field(default_factory=set)
    _applied: set = field(default_factory=set)
    queries: int = 0        # native hidden_class_id_selectors calls
    names_queried: int = 0  # distinct names sent to the engine

    def initial_selectors(self) -> tuple:
        """Specific selectors to apply before first paint."""
        new = [s for s in self.resources.hide_selectors
               if s not in self._applied]
        self._applied.update(new)
        return tuple(new)

    def observe(self, classes: Iterable[str] = (),
                ids: Iterable[str] = ()) -> tuple:
        """One DOM scan / mutation batch -> newly triggered
        generic hide selectors (empty when nothing new matches,
        and always empty under generichide)."""
        if self.resources.generichide:
            return ()
        new_classes = [c for c in dict.fromkeys(classes)
                       if c and c not in self._seen_classes]
        new_ids = [i for i in dict.fromkeys(ids)
                   if i and i not in self._seen_ids]
        if not new_classes and not new_ids:
            return ()
        if len(self._seen_classes) < MAX_SEEN_NAMES:
            self._seen_classes.update(new_classes)
        if len(self._seen_ids) < MAX_SEEN_NAMES:
            self._seen_ids.update(new_ids)
        self.queries += 1
        self.names_queried += len(new_classes) + len(new_ids)
        found = self.blocker._hidden(
            new_classes, new_ids, self.resources.exceptions)
        new = [s for s in found if s not in self._applied]
        self._applied.update(new)
        return tuple(new)

    @property
    def applied_selectors(self) -> tuple:
        return tuple(sorted(self._applied))


MUTATION_OBSERVER_JS = r"""
// AEGIS v0.2 content script (host provides aegisCosmeticBridge
// with report(classes, ids) -> Promise<string[]> of selectors).
(() => {
  const style = document.createElement('style');
  style.id = 'aegis-cosmetic';
  (document.head || document.documentElement).appendChild(style);
  const applied = new Set();
  window.aegisApplySelectors = (selectors) => {
    let css = '';
    for (const s of selectors) {
      if (!applied.has(s)) { applied.add(s);
        css += s + '{display:none !important}\n'; }
    }
    if (css) style.textContent += css;
  };
  let pendingClasses = new Set(), pendingIds = new Set();
  let scheduled = false;
  const collect = (root) => {
    if (root.nodeType !== 1) return;
    if (root.id) pendingIds.add(root.id);
    for (const c of root.classList || []) pendingClasses.add(c);
    for (const el of root.querySelectorAll('[class],[id]')) {
      if (el.id) pendingIds.add(el.id);
      for (const c of el.classList) pendingClasses.add(c);
      if (pendingClasses.size + pendingIds.size > 5000) break;
    }
  };
  const flush = () => {
    scheduled = false;
    if (!pendingClasses.size && !pendingIds.size) return;
    const classes = [...pendingClasses], ids = [...pendingIds];
    pendingClasses.clear(); pendingIds.clear();
    aegisCosmeticBridge.report(classes, ids)
      .then(window.aegisApplySelectors).catch(() => {});
  };
  const schedule = () => {
    if (!scheduled) { scheduled = true;
      requestAnimationFrame(flush); }
  };
  collect(document.documentElement); schedule();
  const observer = new MutationObserver((mutations) => {
    for (const m of mutations) {
      if (m.type === 'attributes') collect(m.target);
      for (const n of m.addedNodes) collect(n);
    }
    schedule();
  });
  observer.observe(document.documentElement,
    {childList: true, subtree: true,
     attributes: true, attributeFilter: ['class', 'id']});
  window.aegisCosmeticDisconnect = () => observer.disconnect();
})();
""".strip()
