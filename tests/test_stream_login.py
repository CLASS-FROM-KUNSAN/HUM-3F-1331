"""중계 로그인(gate) · 화면 중계(screen) · public 저장소에 올리기."""

from __future__ import annotations

import http.client
import sys
import threading
import time
from urllib.parse import urlencode

import pytest

from syncnote import cli
from syncnote import config as cfgmod
from syncnote.admin_server.checks import NotConfigured
from syncnote.stream import gate, hub, live, notify, pages, screen

SID, PW = "20231234", "school pw+&%"


def make_gate(**kw):
    clock = [1000.0]
    g = gate.Gate(check=lambda s, p: (s, p) == (SID, PW), now=lambda: clock[0], **kw)
    return g, clock


# -- 로그인 -----------------------------------------------------------------------
def test_only_the_stored_pair_gets_in_and_the_reason_is_vague():
    g, clock = make_gate()
    a, b = g.login("a", SID, "x"), g.login("b", "x", PW)
    assert a[0] == b[0] == "" and a[1] == b[1] and gate.WRONG in a[1]
    t, why = g.login("a", f" {SID}\n", PW + "\r\n")
    assert t and not why and g.ok(t) and not g.ok("") and not g.ok(t + "x")
    clock[0] += gate.SESSION_SEC + 1
    assert not g.ok(t)


def test_five_misses_block_that_address_only():
    g, clock = make_gate()
    for _ in range(gate.PER_ADDR):
        assert not g.login("bad", SID, "x")[0]
    assert "막혀" in g.login("bad", SID, PW)[1]                 # 맞아도 막힌 동안에는 안 됨
    mine = g.login("me", SID, PW)[0]
    assert mine
    clock[0] += gate.WAIT_SEC + 1
    assert g.login("bad", SID, PW)[0]


def test_misses_from_many_addresses_block_new_logins_but_not_current_listeners():
    g, clock = make_gate()
    mine = g.login("me", SID, PW)[0]
    for n in range(gate.TOTAL):
        g.login(f"bot{n}", SID, "x")
    assert "막혀" in g.login("fresh", SID, PW)[1] and g.ok(mine)
    clock[0] += gate.WAIT_SEC + 1
    assert not g.login("fresh", SID, PW)[0]
    clock[0] += gate.TOTAL_WAIT
    assert g.login("fresh", SID, PW)[0]


def test_parallel_guesses_cannot_slip_past_the_limit():
    tried = []

    def slow(s, p):
        tried.append(p)
        time.sleep(0.01)
        return False
    g = gate.Gate(check=slow)
    ts = [threading.Thread(target=g.login, args=("bad", SID, str(n))) for n in range(25)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(tried) == gate.PER_ADDR


def test_memory_stays_bounded_and_login_fails_closed():
    g, clock = make_gate()
    g._miss = {f"x{n}": (1, clock[0]) for n in range(gate.MAX_ADDRS)}
    g.login("one more", SID, "x")
    assert len(g._miss) <= gate.MAX_ADDRS + 1
    ts = [g.login("me", SID, PW)[0] for _ in range(gate.MAX_SESSIONS + 3)]
    assert len(g._sessions) == gate.MAX_SESSIONS and g.ok(ts[-1]) and not g.ok(ts[0])

    def missing(s, p):
        raise NotConfigured("없음")

    def broken(s, p):
        raise RuntimeError(p)
    assert gate.Gate(check=missing).login("a", SID, PW) == ("", gate.NOT_READY)
    t, why = gate.Gate(check=broken).login("a", SID, PW)
    assert not t and PW not in why


def test_the_password_is_never_logged(caplog):
    g, _ = make_gate()
    with caplog.at_level("DEBUG"):
        g.login("a", SID, "wrong-secret")
        t = g.login("a", SID, PW)[0]
    assert "로그인" in caplog.text and not any(x in caplog.text for x in ("wrong-secret", PW, SID, t))


# -- HTTP ------------------------------------------------------------------------
class Web:
    def __init__(self, *, scr=None, **kw):
        self.hub, (self.gate, self.clock) = hub.Hub(), make_gate()
        self.server = hub.make_server(self.hub, host="127.0.0.1", port=0, path="/live", codec="mp3", token="",
                                      gate=self.gate, screen=scr, **kw)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def req(self, method, path, body=None, **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {k.replace("_", "-"): v for k, v in headers.items()}
        if body is not None:
            h.setdefault("Content-Type", "application/x-www-form-urlencoded")
        c.request(method, path, urlencode(body) if isinstance(body, dict) else body, h)
        return c.getresponse()

    def enter(self):
        r = self.req("POST", "/login", {"sid": SID, "pw": PW})
        assert r.status == 303 and r.headers["Location"] == "/"
        return r.headers["Set-Cookie"].split(";")[0]

    def close(self):
        self.hub.close()
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def web():
    made = []

    def make(**kw):
        made.append(Web(**kw))
        return made[-1]
    yield make
    [w.close() for w in made]


def test_nothing_but_the_login_page_without_a_session(web):
    w = web(scr=screen.Screen(screen.ScreenSettings()))
    r = w.req("GET", "/")
    page = r.read().decode()
    assert r.status == 200 and 'name="pw"' in page and "<audio" not in page and r.headers["Cache-Control"] == "no-store"
    assert "default-src 'none'" in r.headers["Content-Security-Policy"] and r.headers["X-Frame-Options"] == "DENY"
    for path in ("/live", "/screen", "/status", "/live?t=", "/status?t=x"):
        assert w.req("GET", path).status == 401
        assert w.req("GET", path, Cookie=f"{hub.COOKIE}=guess").status == 401
    assert w.req("GET", "/etc").status == 404 and w.hub.total_listeners == 0


def test_login_opens_the_stream_and_logout_cuts_it(web):
    w = web()
    cookie = w.enter()
    page = w.req("GET", "/", Cookie=cookie).read().decode()
    assert 'src="/live"' in page and "<img" not in page and "?t=" not in page
    r = w.req("GET", "/live", Cookie=cookie)
    w.hub.publish(b"one")
    assert r.status == 200 and r.read(3) == b"one"
    assert w.req("POST", "/logout", "", Cookie=cookie).status == 303
    w.hub.publish(b"two")
    assert r.read() == b"" and w.req("GET", "/live", Cookie=cookie).status == 401


def test_wrong_login_says_so_without_echoing_input(web):
    w = web()
    r = w.req("POST", "/login", {"sid": "<script>x", "pw": "<b>secret"})
    page = r.read().decode()
    assert r.status == 401 and gate.WRONG in page and "<script>x" not in page and "secret" not in page
    assert not r.headers["Set-Cookie"]


def test_cookie_flags_follow_the_outside_scheme(web):
    plain = web().req("POST", "/login", {"sid": SID, "pw": PW}).headers["Set-Cookie"]
    safe = web(https=True).req("POST", "/login", {"sid": SID, "pw": PW}).headers["Set-Cookie"]
    assert "Secure" not in plain and "HttpOnly" in plain and "SameSite=Lax" in plain
    assert safe.startswith("__Host-") and "; Secure" in safe and "Path=/" in safe and "Domain" not in safe


def test_requests_from_other_sites_and_huge_bodies_are_refused(web):
    w = web()
    good = {"sid": SID, "pw": PW}
    assert w.req("POST", "/login", good, Sec_Fetch_Site="cross-site").status == 403
    assert w.req("POST", "/login", good, Origin="https://evil.example").status == 403
    assert w.req("POST", "/login", good, Origin=f"http://127.0.0.1:{w.port}").status == 303
    assert w.req("POST", "/login", "a" * (hub.MAX_BODY + 1)).status == 413
    assert w.req("POST", "/live", good).status == 404


def test_the_forwarded_address_counts_only_behind_tailscale(web):
    seen = []
    for kw, want in (({"proxied": True}, "203.0.113.9"), ({}, "127.0.0.1")):
        w = web(**kw)
        w.gate.login = lambda addr, s, p: (seen.append(addr), ("", "아님"))[1]
        w.req("POST", "/login", {"sid": "a", "pw": "b"}, X_Forwarded_For="1.1.1.1, 203.0.113.9")
        assert seen[-1] == want


def test_the_page_script_and_style_match_the_policy():
    import base64
    import hashlib
    page = pages.watch("<t>", "/live", screen=True).decode()
    for tag in ("script", "style"):
        text = page.split(f"<{tag}>")[1].split(f"</{tag}>")[0]
        assert base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() in pages.CSP
    assert "<t>" not in page and 'src="/screen"' in page and "http://" not in page and "https://" not in page


# -- 화면 -------------------------------------------------------------------------
def jpg(n: int) -> bytes:
    return screen.SOI + b"\xff\x00" + str(n).encode() * 50 + screen.EOI


def test_frames_are_split_wherever_the_chunks_break():
    data = b"junk" + jpg(1) + jpg(2) + jpg(3)
    for size in (1, 3, 7, 1000):
        it = iter([data[i:i + size] for i in range(0, len(data), size)] + [b""])
        assert list(screen.split_frames(lambda it=it: next(it))) == [jpg(1), jpg(2), jpg(3)]


FAKE = "import sys,time\nn=0\nwhile n<{most}:\n n+=1\n sys.stdout.buffer.write(b'\\xff\\xd8'+str(n).encode()*50+b'\\xff\\xd9')\n sys.stdout.flush()\n time.sleep(0.02)\n{end}"


def fake_screen(*, most=10**6, end="", **kw):
    runs = []

    def build(s):
        runs.append(1)
        return [sys.executable, "-c", FAKE.format(most=most, end=end)]
    kw = {"linger": 0.2, "retry": (0.05, 0.1), **kw}
    return screen.Screen(screen.ScreenSettings(enabled=True), build=build, **kw), runs


def wait(cond, sec=8.0):
    end = time.monotonic() + sec
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def test_the_screen_is_captured_only_while_someone_watches():
    s, runs = fake_screen()
    assert not s.running and not runs
    assert s.join() and s.join() and s.join() and not s.join()      # max_viewers = 3
    seq, frame = 0, b""
    assert wait(lambda: s.next(0)[1])
    a = s.next(0)
    b = s.next(a[0])
    assert b[0] > a[0] and b[1] != a[1] and len(runs) == 1          # 여럿이 봐도 ffmpeg 는 하나
    [s.leave() for _ in range(3)]
    assert wait(lambda: not s.running and s._thread is None) and s._frame == b""
    assert s.join() and wait(lambda: s.next(0)[1]) and len(runs) == 2
    s.close()
    assert not s.running and s.next(0) is None and not s.join()
    assert (seq, frame) == (0, b"")


def test_a_dying_or_stuck_capture_is_restarted():
    s, runs = fake_screen(most=3)
    s.join()
    assert wait(lambda: len(runs) >= 3) and wait(lambda: s.error)
    s.close()
    s, runs = fake_screen(most=2, end="time.sleep(60)", stall=0.3)
    s.join()
    assert wait(lambda: len(runs) >= 2)
    s.close()

    def boom(_):
        raise RuntimeError("ffmpeg 없음")
    s = screen.Screen(screen.ScreenSettings(), build=boom, retry=(0.02, 0.05))
    s.join()
    assert wait(lambda: "ffmpeg 없음" in s.error)
    s.close()


def test_the_screen_goes_out_as_multipart_and_stops_on_logout(web):
    s, _ = fake_screen()
    w = web(scr=s)
    cookie = w.enter()
    assert 'src="/screen"' in w.req("GET", "/", Cookie=cookie).read().decode()
    r = w.req("GET", "/screen", Cookie=cookie)
    assert r.headers["Content-Type"].startswith("multipart/x-mixed-replace")
    head = r.read(400)
    assert head.startswith(b"--frame\r\nContent-Type: image/jpeg\r\n") and screen.SOI in head
    w.req("POST", "/logout", "", Cookie=cookie)
    assert wait(lambda: s.viewers == 0)
    s.close()


def test_the_command_never_touches_the_recording():
    s = screen.ScreenSettings(fps=4, width=800, quality=9)
    cmd = screen.command(s, exe="ffmpeg", input_args=["-f", "gdigrab", "-i", "desktop"])
    assert cmd[-1] == "pipe:1" and cmd[cmd.index("-q:v") + 1] == "9" and "min(800\\,iw)" in cmd[cmd.index("-vf") + 1]
    assert not any(x.endswith((".mkv", ".mp4", ".lock")) for x in cmd)


# -- 세션 · 이슈 ---------------------------------------------------------------------
def _cfg(override):
    return cfgmod.Config(data=cfgmod._deep_merge(cfgmod.DEFAULTS, override))


def test_login_is_the_default_and_the_link_holds_no_secret():
    s = live.settings_from(_cfg({}))
    assert s.login and not s.screen.enabled
    sess = live.Session(settings=s, label="강의", machine="PC-7")
    sess.token = sess._make_token()
    node = live.tailnet.Node("Running", True, "pc.tail1.ts.net", "pc", "100.1.1.1", "", "me@example.com")
    link = sess._link_for(node)
    assert link == "https://pc.tail1.ts.net/" and sess.token == ""
    info = sess._info(node, link)
    for body in (notify.LOGIN_BODY, "{link} {tailnet} {machine} {player}"):
        text = notify.render(body, info, notify.IssueSettings(), "start")
        assert link in text and "me@example.com" not in text and "PC-7" not in text and "?t=" not in text


class GitHub:
    owner, repo = "o", "r"

    def __init__(self, private):
        self.private, self.posted = private, []

    def _request(self, method, url, **kw):
        if method == "GET" and url.endswith("/repos/o/r"):
            return {"private": self.private, "has_issues": True, "full_name": "o/r"}
        if method == "POST" and url.endswith("/issues"):
            self.posted.append(kw["json"])
            return {"number": 7, "state": "open"}
        return {}


@pytest.mark.parametrize("login,private,posted", [(True, False, 1), (False, False, 0), (False, True, 1)])
def test_only_a_link_without_a_secret_goes_to_a_public_repo(login, private, posted):
    gh = GitHub(private)
    n = notify.IssueNotifier(notify.IssueSettings(), client=gh, login=login)
    n.link_created(notify.LinkInfo(link="https://x.ts.net/", login=login, mode="funnel", tailnet="me@example.com"), reason="start")
    assert len(gh.posted) == posted
    if login:
        assert "학번·비밀번호로 로그인" in gh.posted[0]["body"] and "me@example.com" not in str(gh.posted)


def test_command_line_can_turn_the_screen_on_and_off():
    p = cli.build_parser()
    s = cli._stream_settings(_cfg({}), p.parse_args(["stream", "start", "--screen"]))
    assert s.screen.enabled
    s = cli._stream_settings(_cfg({"stream": {"screen": {"enabled": True}}}), p.parse_args(["stream", "start", "--no-screen"]))
    assert not s.screen.enabled
    with pytest.raises(live.StreamError, match="로그인"):
        live.check(cli._stream_settings(_cfg({}), p.parse_args(["stream", "start", "--screen", "--auth", "token"])))


def test_the_session_serves_login_and_screen_even_when_sound_fails(monkeypatch):
    """소리가 안 나와도 화면 주소는 열리고, 끝나면 화면도 닫힘."""
    monkeypatch.setattr(gate, "ready", lambda: False)                # 저장된 비밀번호가 없어도 송출은 시작
    monkeypatch.setattr(live.Session, "_try_start", lambda self: False)
    s = live.StreamSettings(ts_enabled=False, port=0, restart_backoff_sec=0.01, restart_backoff_max_sec=0.02)
    s.screen.enabled = True
    sess = live.Session(settings=s, tick=0.01)
    monkeypatch.setattr(live.Session, "_open_server", lambda self, host: opened.append((self._gate, self._screen)))
    opened = []
    t = threading.Thread(target=sess.run, daemon=True)
    t.start()
    assert wait(lambda: sess.link)
    assert opened[0][0] is not None and opened[0][1] is sess._screen
    sess.stop_event.set()
    t.join(5)
    assert not t.is_alive() and sess._screen.closed
