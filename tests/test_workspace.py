import pytest

from anonlab.workspace import DragPayload, IsolationError, Workspace, sanitize_drag


def ws():
    w = Workspace(hibernate_after_s=300)
    a = w.add_app("mail", "https://mail.example", space="work")
    b = w.add_app("social", "https://social.example", space="personal")
    a.set_cookie("session", "s3cret-a")
    a.put_storage("draft", "hello")
    a.put_memory("tab", "inbox")
    a.cpu_pct, a.ram_mb = 4.0, 180.0
    return w, a, b


def test_cross_container_reads_denied():
    w, a, b = ws()
    for fn in (w.read_cookie, w.read_storage, w.read_memory):
        with pytest.raises(IsolationError):
            fn("social", "mail", "session")
    assert w.read_cookie("mail", "mail", "session") == "s3cret-a"


def test_separate_process_groups_and_shell():
    w, a, b = ws()
    assert a.process_group != b.process_group
    assert "chromium" not in w.shell


def test_hibernation_zeroes_memory_cpu_ram_keeps_sealed_storage():
    w, a, b = ws()
    a.last_active_s = 0
    assert w.tick(now_s=301, focused="social") == ["mail"]
    assert a.memory == {} and w.background_cost() == (0.0, 0.0)
    assert a.storage and a.cookies  # sealed inside own container
    with pytest.raises(IsolationError):
        a.put_memory("x", "y")  # must wake explicitly
    a.wake(400)
    assert a.memory == {}  # nothing resurrected


def test_focused_app_never_hibernates():
    w, a, b = ws()
    assert w.tick(now_s=10_000, focused="mail") == ["social"]
    assert a.active


def test_drag_requires_user_action_and_strips_trackers_metadata():
    w, a, b = ws()
    p = DragPayload("link", "https://x.example/p?utm_source=ad&fbclid=zzz&id=7#frag",
                    {"exif": "gps", "title": "ok"})
    with pytest.raises(IsolationError):
        w.drag("mail", "social", p, user_action=False)
    clean = w.drag("mail", "social", p, user_action=True)
    assert clean.content == "https://x.example/p?id=7"
    assert clean.metadata == {"title": "ok"}


def test_link_preview_routes_esc_cancels_confirm_opens():
    w, a, b = ws()
    prev = w.open_link("https://social.example/post?utm_campaign=x")
    assert prev.target_app == "social" and not prev.confirmed
    w.cancel_link()  # Esc
    with pytest.raises(IsolationError):
        w.confirm_link(0)
    w.open_link("https://social.example/post")
    done = w.confirm_link(10)
    assert done.confirmed and b.memory["opened"].endswith("/post")
    with pytest.raises(IsolationError):
        w.open_link("https://unknown.example/")


def test_ctrl_k_space_and_focus():
    w, a, b = ws()
    assert w.ctrl_k("space:work") == "space:work"
    assert w.ctrl_k("focus:social") == "focus:social"
    with pytest.raises(IsolationError):
        w.ctrl_k("space:nope")
    assert w.spaces() == {"work": ["mail"], "personal": ["social"]}


def test_sanitize_text_metadata():
    p = sanitize_drag(DragPayload("file", "photo.jpg", {"gps": "1,2", "author": "x"}))
    assert p.metadata == {}
