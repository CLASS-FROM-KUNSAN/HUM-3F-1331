"""중계 게이트(gate, 관리 서버와 같은 규칙·따로 둔 상태) · 화면 중계(screen) · public 저장소에 올리기."""

from __future__ import annotations

import http.client
import sys
import threading
import time
from urllib.parse import urlencode

import pytest

from syncnote import cli
from syncnote import config as cfgmod
from syncnote.admin_server import alarm as AL
from syncnote.admin_server import control, totp
from syncnote.admin_server.checks import DeviceResult, NotConfigured
from syncnote.stream import gate, hub, live, notify, pages, screen, tailnet

SID, PW = "20231234", "school pw+&%"
USER, WPW = "me", "win pw"
KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
PHONE, TABLET, OUTSIDE = "100.64.0.2", "100.64.0.3", "203.0.113.9"
T0 = 1_800_000_000.0


class Door:
    """시계·기기 목록·키링을 손에 쥔 게이트."""

    def __init__(self, state=None, *, key=KEY, **kw):
        self.t, self.key, self.names, self.down, self.rang = T0, key, {PHONE: "phone", TABLET: "tablet"}, False, []
        self.g = gate.Gate(state=state, device_check=self.device, now=lambda: self.t, on_alarm=self.rang.append,
                           student_check=lambda s, p: (s, p) == (SID, PW),
                           pc_check=lambda u, p: ((u, p) == (USER, WPW), u),
                           alarm=gate.StreamAlarm(state, secret=lambda: self.key, now=lambda: self.t), **kw)

    def device(self, ip):
        if self.down:
            return DeviceResult(False, ip, reason="tailscale_down")
        return DeviceResult(ip in self.names, ip, self.names.get(ip, ""), "" if ip in self.names else "not_tailnet")

    def code(self):
        return totp.code_at(KEY, int(self.t // totp.STEP))

    def enter(self, ip=PHONE):
        v = self.g.submit("student", self.g.look("", ip).ticket, ip, SID, PW)
        assert v.step == "pc", v
        t = self.last(v, ip)
        v = self.g.submit("pc", t, ip, USER, WPW)
        return v.ticket or t, v

    def last(self, v, ip):
        return v.ticket or next(k for k, s in self.g.keeper._sessions.items() if s.ip == ip)


# -- 게이트 순서 --------------------------------------------------------------------
def test_three_gates_in_order_and_a_new_cookie_at_the_end():
    d = Door()
    first = d.g.look("", PHONE)
    assert first.step == "student" and first.device == "phone"
    assert d.g.submit("pc", first.ticket, PHONE, USER, WPW).step == "student"      # 건너뛰지 못함
    v = d.g.submit("student", first.ticket, PHONE, f" {SID}\n", PW + "\r\n")
    assert v.step == "pc" and not d.g.ok(first.ticket, PHONE)
    v = d.g.submit("pc", first.ticket, PHONE, USER, WPW)
    assert v.step == "done" and v.ticket and v.ticket != first.ticket
    assert d.g.ok(v.ticket, PHONE) and not d.g.ok(first.ticket, PHONE)
    assert not d.g.ok(v.ticket, TABLET)                                            # 다른 기기로 옮겨 가지 못함


def test_a_device_outside_the_tailnet_never_sees_a_password_field():
    d = Door()
    v = d.g.look("", OUTSIDE)
    page = pages.gate("t", v).decode()
    assert v.step == "device" and "Tailscale 망 밖" in page and "password" not in page
    assert d.g.submit("student", v.ticket, OUTSIDE, SID, PW).step == "device"


def test_only_allowed_devices(monkeypatch):
    items = [tailnet.Device("phone", "phone", "phone.x.ts.net", (PHONE,), True)]
    g = gate.Gate(allowed=["laptop"], alarm=gate.StreamAlarm(secret=lambda: ""))
    monkeypatch.setattr(g._devices, "get", lambda fresh=False: items)
    assert g.look("", PHONE).step == "device"
    g = gate.Gate(allowed=["phone"], alarm=gate.StreamAlarm(secret=lambda: ""))
    monkeypatch.setattr(g._devices, "get", lambda fresh=False: items)
    assert g.look("", PHONE).step == "student"


def test_leaving_the_tailnet_ends_listening_but_a_hiccup_does_not():
    d = Door()
    t, _ = d.enter()
    d.down = True
    assert d.g.still(t, PHONE) and not d.g.ok(t, PHONE)                            # 듣던 것은 잇고, 새 요청은 막음
    d = Door()
    t, _ = d.enter()
    del d.names[PHONE]
    assert not d.g.still(t, PHONE)


def test_listening_keeps_the_session_but_an_open_tab_does_not():
    d = Door()
    a, _ = d.enter()
    b, _ = d.enter(TABLET)
    for _ in range(5):
        d.t += 20 * 60
        assert d.g.still(a, PHONE)
        d.g.ok(b, TABLET)
    assert not d.g.keeper.has(b) and d.g.ok(a, PHONE)
    d.t += 8 * 3600
    assert not d.g.still(a, PHONE)                                                 # 듣고 있어도 8시간이면 끝


# -- 틀림 · 경보 -------------------------------------------------------------------
def test_five_misses_block_that_device_and_the_reason_is_vague():
    d = Door()
    t = d.g.look("", PHONE).ticket
    a = d.g.submit("student", t, PHONE, SID, "x").error
    b = d.g.submit("student", t, PHONE, "x", PW).error
    assert gate.WRONG["student"] in a and gate.WRONG["student"] in b
    for _ in range(3):
        d.g.submit("student", t, PHONE, SID, "x")
    assert "막혀" in d.g.submit("student", t, PHONE, SID, PW).error                 # 맞아도 막힌 동안에는 안 됨
    assert d.enter(TABLET)[1].step == "done"
    d.t += 301
    assert d.g.submit("student", t, PHONE, SID, PW).step == "pc"


def test_parallel_guesses_cannot_slip_past_the_limit():
    tried = []

    def slow(s, p):
        tried.append(p)
        time.sleep(0.01)
        return False
    d = Door()
    d.g._student = slow
    t = d.g.look("", PHONE).ticket
    ts = [threading.Thread(target=d.g.submit, args=("student", t, PHONE, SID, str(n))) for n in range(25)]
    [x.start() for x in ts]
    [x.join() for x in ts]
    assert len(tried) == 5


def alarmed(state=None, **kw):
    """누군가 여러 기기에서 틀려 경보가 켜진 상태. 그전에 폰이 듣고 있었음."""
    d = Door(state, **kw)
    mine, _ = d.enter()
    for n in range(10):
        ip = f"100.64.1.{n}"
        d.names[ip] = f"x{n}"
        d.g.submit("student", d.g.look("", ip).ticket, ip, SID, "x")
    assert d.g.alarm.on
    return d, mine


def test_many_misses_ring_the_alarm_and_everyone_needs_the_app():
    d, mine = alarmed()
    assert wait(lambda: d.rang) and not d.g.still(mine, PHONE)
    v = d.g.look(mine, PHONE)
    assert v.step == "totp" and v.totp and "one-time-code" in pages.gate("t", v).decode()
    assert d.g.submit("totp", mine, PHONE, "", "000000").error
    code = d.code()
    v = d.g.submit("totp", mine, PHONE, "", f" {code[:3]} {code[3:]}")
    assert v.step == "done" and d.g.ok(v.ticket, PHONE)
    assert d.g.clear_alarm(v.ticket, PHONE, code) and d.g.alarm.on                 # 쓴 코드는 다시 안 됨
    d.t += 30
    assert d.g.clear_alarm("모르는 표", TABLET, d.code()) == "" and d.g.alarm.on
    assert d.g.clear_alarm(v.ticket, PHONE, d.code()) == "" and not d.g.alarm.on


def test_the_alarm_survives_a_restart_and_says_how_to_register(tmp_path):
    alarmed(tmp_path)
    d = Door(tmp_path, key="")
    v = d.enter()[1]
    page = pages.gate("t", v).decode()
    assert v.step == "totp" and not v.totp and "doctor.bat" in page and "<input" not in page


# -- 관리 서버와 따로 -----------------------------------------------------------------
def test_trouble_here_does_not_touch_the_admin_server_and_the_other_way(tmp_path):
    admin = AL.Alarm(AL.path_of(tmp_path), secret=lambda: KEY, now=lambda: T0)
    admin.ring("관리 서버 쪽 일")
    control.Control(tmp_path).engage("user_lock", "")
    before = {p: p.read_bytes() for p in (tmp_path / "admin_server").rglob("*") if p.is_file()}
    d = Door(tmp_path)
    assert d.enter()[1].step == "done" and not d.g.alarm.on                        # 저쪽 경보·잠금은 여기와 무관
    alarmed(tmp_path)
    after = {p: p.read_bytes() for p in (tmp_path / "admin_server").rglob("*") if p.is_file()}
    assert before == after
    names = {p.name for p in (tmp_path / "stream").iterdir()}
    assert {"alarm.json", "audit.jsonl"} <= names


def test_a_code_used_on_the_admin_server_does_not_open_this_one(tmp_path):
    admin = AL.Alarm(AL.path_of(tmp_path), secret=lambda: KEY, now=lambda: T0)
    d, mine = alarmed(tmp_path)
    code = d.code()
    assert admin.verify(code)
    assert d.g.submit("totp", mine, PHONE, "", code).error
    d.t += 30
    assert d.g.submit("totp", mine, PHONE, "", d.code()).step == "done"


def test_an_admin_cookie_means_nothing_here():
    from syncnote.admin_server.gate import Gatekeeper
    other = Gatekeeper(now=lambda: T0)
    s = other.session(None, PHONE)
    s.step = "done"
    d = Door()
    assert not d.g.ok(s.sid, PHONE) and d.g.look(s.sid, PHONE).step == "student"


def test_secrets_are_never_logged_or_recorded(tmp_path, caplog):
    d = Door(tmp_path)
    with caplog.at_level("DEBUG"):
        t = d.g.look("", PHONE).ticket
        d.g.submit("student", t, PHONE, "typed-id", "wrong-secret")
        ticket, _ = d.enter()

        def broken(s, p):
            raise RuntimeError(p)
        d.g._student = broken
        err = d.g.submit("student", d.g.look("", TABLET).ticket, TABLET, SID, PW).error
    said = caplog.text + (tmp_path / "stream" / "audit.jsonl").read_text(encoding="utf-8") + err
    assert "확인할 수 없습니다" in err and not any(x in said for x in ("typed-id", "wrong-secret", SID, PW, WPW, ticket))


def test_a_missing_stored_password_is_explained_not_counted():
    def missing(s, p):
        raise NotConfigured("없음")
    d = Door()
    d.g._student = missing
    t = d.g.look("", PHONE).ticket
    assert all(d.g.submit("student", t, PHONE, SID, PW).error == gate.NOT_READY for _ in range(8))


# -- HTTP ------------------------------------------------------------------------
class Web:
    def __init__(self, *, scr=None, **kw):
        self.hub, self.door = hub.Hub(), Door()
        self.door.names["127.0.0.1"] = "phone"
        self.gate = self.door.g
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
        jar = self.req("GET", "/").headers["Set-Cookie"].split(";")[0]
        for path, name, secret in (("/gate/student", SID, PW), ("/gate/pc", USER, WPW)):
            r = self.req("POST", path, {"name": name, "secret": secret}, Cookie=jar)
            assert r.status == 303 and r.headers["Location"] == "/"
            jar = (r.headers["Set-Cookie"] or jar).split(";")[0]
        return jar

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


def test_nothing_but_the_gate_without_a_session(web):
    w = web(scr=screen.Screen(screen.ScreenSettings()))
    r = w.req("GET", "/")
    page = r.read().decode()
    assert r.status == 200 and 'action="/gate/student"' in page and "<audio" not in page
    assert r.headers["Cache-Control"] == "no-store" and "default-src 'none'" in r.headers["Content-Security-Policy"]
    half = r.headers["Set-Cookie"].split(";")[0]                                   # 기기만 확인된 쿠키
    for path in ("/live", "/screen", "/status", "/live?t=", "/status?t=x"):
        for jar in ("", f"{hub.COOKIE}=guess", half):
            assert w.req("GET", path, Cookie=jar).status == 401
    assert w.req("GET", "/etc").status == 404 and w.hub.total_listeners == 0


def test_the_stream_opens_after_all_gates_and_logout_cuts_it(web):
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


def test_an_alarm_cuts_current_listeners_too(web, monkeypatch):
    monkeypatch.setattr(hub, "RECHECK", 0.0)
    w = web()
    cookie = w.enter()
    r = w.req("GET", "/live", Cookie=cookie)
    w.hub.publish(b"one")
    assert r.read(3) == b"one"
    w.gate.ring("시험")
    w.hub.publish(b"two")
    assert r.read() == b"" and "/gate/totp" in w.req("GET", "/", Cookie=cookie).read().decode()
    good = w.req("POST", "/gate/totp", {"secret": w.door.code()}, Cookie=cookie)
    cookie = good.headers["Set-Cookie"].split(";")[0]
    assert "경보 끄기" in w.req("GET", "/", Cookie=cookie).read().decode()
    assert w.req("POST", "/alarm", {"secret": "000000"}, Cookie=cookie).status == 401
    w.door.t += 30
    assert w.req("POST", "/alarm", {"secret": w.door.code()}, Cookie=cookie).status == 303 and not w.gate.alarm.on


def test_wrong_input_is_not_echoed(web):
    w = web()
    r = w.req("POST", "/gate/student", {"name": "<script>x", "secret": "<b>secret"})
    page = r.read().decode()
    assert r.status == 401 and gate.WRONG["student"] in page and "<script>x" not in page and "&lt;b&gt;secret" not in page


def test_cookie_flags_follow_the_outside_scheme(web):
    plain = web().req("GET", "/").headers["Set-Cookie"]
    safe = web(https=True).req("GET", "/").headers["Set-Cookie"]
    assert "Secure" not in plain and "HttpOnly" in plain and "SameSite=Lax" in plain
    assert safe.startswith("__Host-") and "; Secure" in safe and "Path=/" in safe and "Domain" not in safe


def test_requests_from_other_sites_and_huge_bodies_are_refused(web):
    w = web()
    good = {"name": SID, "secret": PW}
    assert w.req("POST", "/gate/student", good, Sec_Fetch_Site="cross-site").status == 403
    assert w.req("POST", "/gate/student", good, Origin="https://evil.example").status == 403
    assert w.req("POST", "/gate/student", good, Origin=f"http://127.0.0.1:{w.port}").status == 303
    assert w.req("POST", "/gate/student", "a" * (hub.MAX_BODY + 1)).status == 413
    assert w.req("POST", "/live", good).status == 404 and w.req("POST", "/gate/done", good).status == 404


def test_the_forwarded_address_counts_only_behind_tailscale(web):
    w = web(proxied=True)
    assert "Tailscale 망 밖" in w.req("GET", "/", X_Forwarded_For=f"{PHONE}, {OUTSIDE}").read().decode()
    assert "/gate/student" in w.req("GET", "/", X_Forwarded_For=f"{OUTSIDE}, {PHONE}").read().decode()
    w = web()
    assert "/gate/student" in w.req("GET", "/", X_Forwarded_For=OUTSIDE).read().decode()


def wait(cond, sec=8.0):
    end = time.monotonic() + sec
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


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
    n.link_created(notify.LinkInfo(link="https://x.ts.net/", login=login, mode="serve", tailnet="me@example.com"), reason="start")
    assert len(gh.posted) == posted
    if login:
        assert "기기 → 학번 → Windows 계정" in gh.posted[0]["body"] and "me@example.com" not in str(gh.posted)


def test_an_old_funnel_setting_is_narrowed_not_refused():
    """예전 설정 파일에 funnel 이 적혀 있어도 수업이 비지 않고, 인터넷에도 열리지 않음."""
    old = _cfg({"stream": {"tailscale": {"mode": "funnel"}}})
    p = cli.build_parser()
    assert cli._stream_settings(old, p.parse_args(["stream", "start"])).ts_mode == "serve"
    assert cli._stream_settings(old, p.parse_args(["stream", "start", "--auth", "token"])).ts_mode == "funnel"
    assert any("serve" in n and "funnel" in n for n in cfgmod.warnings_for(old))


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
