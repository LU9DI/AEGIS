"""Unified workspace, isolated inside. Design model + fail-closed gates.

One surface for the user; per-app containers underneath. Each app gets its
own cookie jar, storage namespace, memory partition and process group, so
one app cannot read another's session or track it. Inactive apps hibernate:
memory is zeroed, CPU/RAM accounting drops to zero, only the app's own
persistent storage survives (sealed per container). Shell is a thin native
(Rust) shell over the system WebView — no bundled Chromium.

Cross-app integration happens ONLY on explicit user action: drag-and-drop
(sanitized: trackers/metadata stripped), link opening (routed to the right
block with preview, Esc cancels), Ctrl+K command/profile switch, context
spaces. Nothing moves between containers silently.

This is a design/validation model, not a browser. No privacy claim beyond
the invariants tested here.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

TRACKING_PARAMS = frozenset({
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid", "igshid",
    "ref", "ref_src", "s_cid", "_ga", "yclid", "twclid", "li_fat_id",
})
METADATA_KEYS = frozenset({
    "exif", "gps", "author", "device", "serial", "timestamp_original",
    "software", "hostname", "username", "path",
})


class IsolationError(PermissionError):
    """Cross-container access without explicit user action. Fail closed."""


def _seal(container_id: str, key: str, value: str) -> str:
    return hashlib.sha256(f"{container_id}\0{key}\0{value}".encode()).hexdigest()


@dataclass
class AppContainer:
    app_id: str
    origin: str
    space: str = "default"
    cookies: dict[str, str] = field(default_factory=dict)
    storage: dict[str, str] = field(default_factory=dict)      # persistent, sealed
    memory: dict[str, str] = field(default_factory=dict)       # volatile partition
    active: bool = True
    last_active_s: float = 0.0
    cpu_pct: float = 0.0
    ram_mb: float = 0.0

    @property
    def process_group(self) -> str:
        return f"aegis-app-{self.app_id}"

    def set_cookie(self, name: str, value: str) -> None:
        self._require_active()
        self.cookies[name] = value

    def put_storage(self, key: str, value: str) -> None:
        self._require_active()
        self.storage[key] = _seal(self.app_id, key, value)

    def put_memory(self, key: str, value: str) -> None:
        self._require_active()
        self.memory[key] = value

    def _require_active(self) -> None:
        if not self.active:
            raise IsolationError(f"{self.app_id} hibernated; wake explicitly first")

    def hibernate(self) -> None:
        """Suspend: zero memory, CPU and RAM. Storage/cookies stay sealed
        inside this container only."""
        self.memory.clear()
        self.cpu_pct = 0.0
        self.ram_mb = 0.0
        self.active = False

    def wake(self, now_s: float) -> None:
        self.active = True
        self.last_active_s = now_s
        # memory starts empty by construction; nothing leaks from before


@dataclass(frozen=True)
class DragPayload:
    kind: str            # "link" | "text" | "file"
    content: str
    metadata: dict[str, str] = field(default_factory=dict)


def sanitize_drag(payload: DragPayload) -> DragPayload:
    """Strip trackers from links and metadata from anything dragged.
    Applied before the payload may enter another container."""
    content = payload.content
    if payload.kind == "link":
        u = urlparse(content)
        q = [(k, v) for k, v in parse_qsl(u.query) if k.lower() not in TRACKING_PARAMS]
        content = urlunparse(u._replace(query=urlencode(q), fragment=""))
    meta = {k: v for k, v in payload.metadata.items() if k.lower() not in METADATA_KEYS}
    return DragPayload(payload.kind, content, meta)


@dataclass(frozen=True)
class LinkPreview:
    url: str
    target_app: str
    confirmed: bool      # False until user confirms; Esc -> cancelled


class Workspace:
    """Single surface, isolated containers, explicit-action integration."""

    def __init__(self, hibernate_after_s: float = 300.0) -> None:
        self.containers: dict[str, AppContainer] = {}
        self.hibernate_after_s = hibernate_after_s
        self.shell = "native-rust+system-webview"   # no bundled Chromium
        self._pending_link: LinkPreview | None = None

    def add_app(self, app_id: str, origin: str, space: str = "default") -> AppContainer:
        if app_id in self.containers:
            raise IsolationError(f"duplicate app {app_id}")
        c = AppContainer(app_id, origin, space)
        self.containers[app_id] = c
        return c

    # --- isolation -------------------------------------------------------
    def read_cookie(self, reader: str, owner: str, name: str) -> str:
        if reader != owner:
            raise IsolationError("cross-container cookie read denied")
        return self.containers[owner].cookies[name]

    def read_storage(self, reader: str, owner: str, key: str) -> str:
        if reader != owner:
            raise IsolationError("cross-container storage read denied")
        return self.containers[owner].storage[key]

    def read_memory(self, reader: str, owner: str, key: str) -> str:
        if reader != owner:
            raise IsolationError("cross-container memory read denied")
        return self.containers[owner].memory[key]

    # --- hibernation -----------------------------------------------------
    def tick(self, now_s: float, focused: str | None = None) -> list[str]:
        """Hibernate every inactive app past the threshold. Focused app
        never hibernates. Returns hibernated app ids."""
        out = []
        for c in self.containers.values():
            if c.active and c.app_id != focused and now_s - c.last_active_s >= self.hibernate_after_s:
                c.hibernate()
                out.append(c.app_id)
        return out

    def background_cost(self) -> tuple[float, float]:
        """(cpu_pct, ram_mb) summed over hibernated apps: must be zero."""
        h = [c for c in self.containers.values() if not c.active]
        return sum(c.cpu_pct for c in h), sum(c.ram_mb for c in h)

    # --- explicit user actions only --------------------------------------
    def drag(self, src: str, dst: str, payload: DragPayload,
             user_action: bool) -> DragPayload:
        if not user_action:
            raise IsolationError("drag without explicit user action denied")
        if src not in self.containers or dst not in self.containers:
            raise IsolationError("unknown container in drag")
        clean = sanitize_drag(payload)
        self.containers[dst]._require_active()
        self.containers[dst].memory["dropped"] = clean.content
        return clean

    def open_link(self, url: str) -> LinkPreview:
        """Route to the block owning the origin; preview first, nothing
        opens until confirm(). Esc cancels via cancel_link()."""
        host = urlparse(url).netloc
        target = next((c.app_id for c in self.containers.values()
                       if urlparse(c.origin).netloc == host), None)
        if target is None:
            raise IsolationError(f"no block owns {host}; ask user where to open")
        clean = sanitize_drag(DragPayload("link", url)).content
        self._pending_link = LinkPreview(clean, target, confirmed=False)
        return self._pending_link

    def confirm_link(self, now_s: float) -> LinkPreview:
        if self._pending_link is None:
            raise IsolationError("no pending link preview")
        p, self._pending_link = self._pending_link, None
        c = self.containers[p.target_app]
        if not c.active:
            c.wake(now_s)
        c.memory["opened"] = p.url
        return LinkPreview(p.url, p.target_app, confirmed=True)

    def cancel_link(self) -> None:   # Esc
        self._pending_link = None

    def ctrl_k(self, command: str) -> str:
        """Command palette: switch space/profile or focus app. Explicit
        user keystroke; returns the resulting focus/space."""
        m = re.fullmatch(r"(space|focus):([\w-]+)", command.strip())
        if not m:
            raise IsolationError(f"unknown Ctrl+K command: {command!r}")
        kind, arg = m.groups()
        if kind == "space":
            if arg not in {c.space for c in self.containers.values()}:
                raise IsolationError(f"unknown context space {arg}")
            return f"space:{arg}"
        if arg not in self.containers:
            raise IsolationError(f"unknown app {arg}")
        return f"focus:{arg}"

    def spaces(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for c in self.containers.values():
            out.setdefault(c.space, []).append(c.app_id)
        return out
