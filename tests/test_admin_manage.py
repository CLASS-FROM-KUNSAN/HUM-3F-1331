"""admin_unlock.bat 관리 화면: 두 서버의 접속·틀린 횟수·경보·활동 기록·허용 기기를 따로(진짜 콘솔 통로로)."""

from __future__ import annotations

import pytest

from syncnote import cli
from syncnote.admin_server import checks, console, limits, unlock
from syncnote.stream import live
from syncnote.stream.tailnet import Device
from test_admin_unlock_both import KEY, PW, SID, Both

PHONE, LAPTOP = "100.64.0.2", "100.64.0.3"
FOUND = [Device("pc", "PC", "pc.t.ts.net", ("100.64.0.1", "fd7a:115c:a1e0::1"), True, True),
         Device("phone", "localhost", "phone.t.ts.net", (PHONE,), True), Device("laptop", "LAP", "laptop.t.ts.net", (LAPTOP,), False)]
CONF = '# 머리말\n[admin_server]\nport = 8765  # 포트\nallowed_devices = []  # 관리\n\n[stream]\n# 설명\nallowed_devices = ["phone"]\nport = 1\n'
# 첫 화면 번호: 관리 서버 1~5, 중계 6~10
SESS, FAILS, ALARM, LOG, DEV = range(1, 6)
STREAM = 5


class Desk(Both):
    def __init__(self, path, **kw):
        super().__init__(path, **kw)
        self.conf, self.found = path / "config.toml", FOUND
        self.conf.write_text(CONF, encoding="utf-8")
        self.gate.allowed[:] = ["phone"]
        self.names = {PHONE: "phone", LAPTOP: "laptop"}
        self.gate._check_ip = lambda ip: checks.check_device(ip, checks.DeviceList(lambda: self.found), allowed=self.gate.allowed)

    def enter(self, server, ip=PHONE):
        """게이트를 모두 지난 접속."""
        gk = self.a_gk if server == "admin" else self.gate.keeper
        s = gk.session(None, ip)
        gk.set_device(s, True, self.names[ip])
        gk.advance(s, "student", who=SID)
        gk.advance(s, "pc", who="user")
        return s

    def go(self, *answers, code=None, pw=PW):
        """답을 차례로 넣고, 다 쓰면 Enter. "code" 는 지금 맞는 코드."""
        left = list(answers)

        def ask(q):
            self.asked.append(q)
            if "학번" in q:
                return SID
            if "6자리" in q:
                return self.code() if code is None else code
            return str(left.pop(0)) if left else ""
        self.says.clear()
        self.asked.clear()
        rc = unlock.Unlocker(self.dir, "", "", self.dir, ask=ask, hidden=lambda q: pw, say=self.says.append, config=self.conf,
                             secret=lambda: self.key, pepper=lambda: "", now=lambda: self.t, student=lambda i, p: False,
                             devices=lambda: self.found, notify=lambda k, t: None).run()
        assert not left, (left, self.text)
        return rc

    def log(self, server):
        p = self.dir / {"admin": "admin_server", "stream": "stream"}[server] / "audit.jsonl"
        return p.read_text(encoding="utf-8") if p.exists() else ""


@pytest.fixture
def desk(tmp_path):
    made = []

    def make(**kw):
        made.append(Desk(tmp_path, **kw))
        return made[-1]
    yield make
    [c.close() for m in made for c in m.cons]


def test_the_first_screen_shows_all_five_for_each_server(desk):
    d = desk().trouble(admin="f", stream="a")
    d.enter("stream")
    assert d.go() == 0
    for line in ("[관리 서버] 켜져 있음", "1. 접속: 0개", "2. 틀린 횟수: 2곳, 그중 1곳 막힘", "3. 경보: 꺼짐", "4. 활동 기록: 없음",
                 "5. 허용 기기: 모든 기기", "[중계] 켜져 있음", "6. 접속: 1개", "7. 틀린 횟수: 없음", "8. 경보: 울리는 중. 시험",
                 "9. 활동 기록: 없음", "10. 허용 기기: 1대만", "0. 막힌 것 한꺼번에"):
        assert line in d.text, line
    assert d.go(0, "0") == 0 and d.left() == ([], [])


@pytest.mark.parametrize(("server", "add"), [("admin", 0), ("stream", STREAM)])
class TestEach:
    """같은 일을 한 서버에 하면 다른 서버는 그대로."""

    def parts(self, d, server):
        a, b = (d.a_gk, d.a_alarm), (d.gate.keeper, d.gate.alarm)
        return (a, b) if server == "admin" else (b, a)

    def test_sessions(self, desk, server, add):
        d = desk()
        both = [d.enter(n, ip) for n in ("admin", "stream") for ip in (PHONE, LAPTOP)]
        (gk, _), (other, _) = self.parts(d, server)
        assert d.go(SESS + add, 1) == 0 and "1개를 끊었습니다" in d.text and not any("6자리" in q for q in d.asked)
        assert len(gk.listing()) == 1 and len(other.listing()) == 2 and "접속 끊기" in d.log(server)
        assert all(s.sid not in d.text for s in both)                                   # 쿠키 값은 보이지 않음
        assert d.go(SESS + add, "0") == 0 and gk.listing() == [] and len(other.listing()) == 2

    def test_counts(self, desk, server, add):
        d = desk().trouble(admin="fa", stream="fa")
        (gk, al), (other, oal) = self.parts(d, server)
        assert d.go(FAILS + add, "n") == 0 and gk.limits()
        assert d.go(FAILS + add, "y") == 0 and gk.limits() == [] and al.on and other.limits() and oal.on

    def test_alarm(self, desk, server, add):
        d = desk().trouble(admin="fa", stream="fa")
        (gk, al), (other, oal) = self.parts(d, server)
        assert d.go(ALARM + add, "y", code="000000") == 1 and al.on
        assert d.go(ALARM + add, "y") == 0 and not al.on and gk.limits() and oal.on
        assert d.go(ALARM + add, "y") == 0 and al.on and "직접 켬" in d.log(server)          # 켜는 데는 코드가 없음

    def test_log(self, desk, server, add):
        d = desk()
        audit = (d.gate if server == "stream" else None)
        d.trouble(admin="f", stream="f")
        assert d.go(FAILS + add, "y") == 0
        if audit is not None:
            audit.audit.add("학번", ok=False, device="ph\x1b[2Jone", detail="틀림")
        assert d.go(LOG + add, 1, 2, 3) == 0
        assert "제한 초기화" in d.text and "사슬이 이어져 있습니다" in d.text and "\x1b" not in d.text
        f = d.dir / ("admin_server" if server == "admin" else "stream") / "audit.jsonl"
        f.write_text(f.read_text(encoding="utf-8").replace("제한 초기화", "제한 초기회"), encoding="utf-8")
        assert d.go(LOG + add, 3, "n") == 1 and "바뀌었거나 빠졌습니다" in d.text
        d.t += 30
        if server == "stream":                                                         # 관리 서버는 GitHub 에 닿아야 새로 시작
            assert d.go(LOG + add, 3, "y") == 0 and "예전 기록을 옮겼습니다" in d.text
            assert list(f.parent.glob("audit-kept-*"))
            assert d.go(LOG + add, 3) == 0
        else:
            assert "제한 초기회" in f.read_text(encoding="utf-8")

    def test_allowed(self, desk, server, add):
        d = desk()
        sec, live_list = ("admin_server", lambda: console.ask(d.dir, {"op": "limits"})["allowed"]) if server == "admin" else (
            "stream", lambda: d.gate.allowed)
        other = "stream" if sec == "admin_server" else "admin_server"
        was = checks.allowed_in(d.conf, other)
        assert d.go(DEV + add, 1, "2,3", code="000000") == 1 and d.conf.read_text(encoding="utf-8") == CONF
        assert d.go(DEV + add, 1, "2,3") == 0, d.text
        assert checks.allowed_in(d.conf, sec) == live_list() == ["phone", "laptop"] and checks.allowed_in(d.conf, other) == was
        text = d.conf.read_text(encoding="utf-8")
        assert "# 머리말" in text and "port = 8765  # 포트" in text and "# 설명" in text and "허용 기기" in d.log(server)
        d.t += 30
        assert d.go(DEV + add, 2) == 0 and checks.allowed_in(d.conf, sec) == live_list() == []

    def test_block(self, desk, server, add):
        d = desk()
        [d.enter(n) for n in ("admin", "stream")]
        (gk, al), (other, oal) = self.parts(d, server)
        assert d.go(DEV + add, 3, 2) == 0, d.text
        assert al.blocked(PHONE, "") and gk.listing() == [] and not oal.blocked(PHONE, "phone") and len(other.listing()) == 1
        d.t += 30
        assert d.go(DEV + add, 4, 1) == 0 and al.public()["blocked"] == []


def test_the_relay_turns_away_a_blocked_or_unlisted_device_at_once(desk):
    d = desk()
    s = d.enter("stream")
    assert d.gate.ok(s.sid, PHONE) and d.gate.still(s.sid, PHONE)
    d.gate.alarm.block(PHONE, "phone")
    assert not d.gate.still(s.sid, PHONE) and "차단" in d.gate.look("", PHONE).error
    [d.gate.look("", PHONE) for _ in range(30)]
    assert not d.gate.alarm.on                                                          # 막힌 기기가 새로 고침으로 경보를 울리지 못함
    d.found = None
    s2 = d.enter("stream")
    assert not d.gate.still(s2.sid, PHONE)                                              # Tailscale 목록을 못 읽어도 막음
    d.gate.alarm.unblock(PHONE)
    d.found = FOUND
    assert d.gate.look("", LAPTOP).step == "device" and d.gate.look("", PHONE).step == "student"


def test_an_empty_list_is_never_sent_by_accident(desk):
    d = desk()
    talk = lambda **r: console.ask(d.dir, {"op": "devices", "code": d.code(), **r}, server="stream")  # noqa: E731
    for bad in ({"action": "allow", "names": []}, {"action": "allow", "names": ["a"], "all": True}, {"action": "allow", "names": "a"},
                {"action": "allow", "names": [" "]}, {"action": "allow", "all": True}, {"action": "block", "devices": []}, {"action": "rm"},
                {"action": "block", "devices": [{"ip": "8.8.8.8", "name": "x"}]}, {"action": "block", "devices": [{"ip": PHONE}]}):
        assert not talk(**bad)["ok"], bad
    assert d.gate.allowed == ["phone"]
    assert talk(action="allow", names=["laptop"])["ok"] and d.gate.allowed == ["laptop"]        # 거절은 코드를 쓰지 않음


def test_without_an_app_nothing_is_opened_and_the_alarm_cannot_be_rung(desk):
    d = desk(key="")
    d.enter("stream")
    assert d.go(DEV + STREAM, 2) == 1 and d.gate.allowed == ["phone"] and "인증 앱" in d.text
    assert d.go(ALARM + STREAM, "y") == 1 and not d.gate.alarm.on
    assert d.go(SESS + STREAM, 1) == 0 and d.gate.keeper.listing() == []


def test_with_the_relay_off_the_list_and_blocks_still_change(desk):
    d = desk(stream=False)
    assert d.go(DEV + STREAM, 1, 3) == 0 and checks.allowed_in(d.conf, "stream") == ["laptop"] and "[중계] 꺼져 있음" in d.text
    d.t += 30
    assert d.go(DEV + STREAM, 3, 2) == 0 and d.gate.alarm.blocked(PHONE, "phone")
    assert "허용 기기" in d.log("stream") and "기기 차단" in d.log("stream")
    assert d.go(SESS + STREAM) == 0 and "없습니다" in d.text


def test_a_broken_setting_is_not_read_as_everyone(desk):
    d = desk(stream=False)
    for bad in ('[stream]\nallowed_devices = "phone"\n', "[stream]\nallowed_devices = [1]\n", "[stream\n"):
        d.conf.write_text(bad, encoding="utf-8")
        assert checks.allowed_in(d.conf, "stream") is None
        assert d.go(DEV + STREAM) == 1 and "읽을 수 없" in d.text
    d.conf.write_text("[stream]\nport = 1\n", encoding="utf-8")
    assert checks.allowed_in(d.conf, "stream") == [] and d.go(DEV + STREAM, 1, 2) == 0
    assert checks.allowed_in(d.conf, "stream") == ["phone"]


def test_it_says_so_when_the_setting_could_not_be_written(desk, monkeypatch):
    d = desk()

    def no(*a):
        raise OSError("디스크")
    monkeypatch.setattr("syncnote.admin_server.manage.save_allowed", no)
    assert d.go(DEV + STREAM, 1, 3) == 1 and d.gate.allowed == ["laptop"] and "예전 목록으로 돌아갑니다" in d.text


def test_locked_down_only_the_log_and_the_relay(desk):
    d = desk().trouble(admin="fa", stream="fa")
    d.c.engage("user_lock")
    assert d.go("y", SESS, FAILS, DEV, LOG, "", 0, "0") == 0, d.text
    assert d.left() == (["fails", "alarm"], []) and d.c.active() is not None and "아직 잠겨 있습니다" in d.text
    for r in ({"op": "drop", "ids": ["a" * 8]}, {"op": "ring"}, {"op": "devices", "action": "allow", "names": [], "all": True, "code": d.code()}):
        assert not console.ask(d.dir, r)["ok"]


def test_an_older_server_is_not_guessed_at(desk, monkeypatch):
    d = desk()
    monkeypatch.setattr(console, "ask", lambda st, req, server="admin_server": {"ok": False, "message": "모르는 명령"})
    assert d.go(SESS, LOG) == 0 and "예전 판" in d.text


@pytest.mark.parametrize("pick", ["99", "x", "-3", "1.5"])
def test_bad_numbers(desk, pick):
    d = desk()
    assert d.go(pick) == 0 and "번호가 맞지 않습니다" in d.text


def test_scheduled_streams_read_the_list_again_before_each_class(tmp_path, monkeypatch):
    import types
    from datetime import datetime

    from syncnote.recorder import schedule
    conf = tmp_path / "config.toml"
    conf.write_text(CONF, encoding="utf-8")
    seen = []

    class Fake:
        def __init__(self, *, settings, **kw):
            seen.append(list(settings.allowed_devices))

        def run(self, notifier):
            return 0

    def wait(_t):
        conf.write_text(CONF.replace('["phone"]', '["laptop"]') if len(seen) < 1 else "[broken", encoding="utf-8")
        return len(seen) < 2
    slot = types.SimpleNamespace(name="x", start=datetime(2026, 1, 1, 9), end=datetime(2026, 1, 1, 10))
    cfg = types.SimpleNamespace(path=conf, machine_label="", get=lambda k, d=None: d)
    monkeypatch.setattr(cli, "_load", lambda a: (cfg, types.SimpleNamespace(state=tmp_path)))
    monkeypatch.setattr(cli, "_stream_settings", lambda c, a: live.StreamSettings(allowed_devices=["phone"]))
    monkeypatch.setattr(cli, "_stream_notifier", lambda *a, **k: None)
    monkeypatch.setattr(live, "timetable", lambda c, s: [slot])
    monkeypatch.setattr(live, "check", lambda s: None)
    monkeypatch.setattr(live, "Session", Fake)
    monkeypatch.setattr(schedule, "describe", lambda *a, **k: "")
    monkeypatch.setattr(schedule, "next_window", lambda *a, **k: slot)
    monkeypatch.setattr(schedule, "wait_until", wait)
    cli.cmd_stream_schedule(types.SimpleNamespace(show=False, once=False, dry_run=True))
    assert seen == [["laptop"], ["laptop"]]                                             # 설정이 깨졌으면 앞의 목록 그대로


def test_only_that_line_of_the_real_settings_changes(tmp_path):
    from pathlib import Path

    from syncnote.admin_server import manage
    src = (Path(__file__).resolve().parents[1] / "config.example.toml").read_bytes()
    f = tmp_path / "config.toml"
    f.write_bytes(src)
    for sec in ("admin_server", "stream"):
        manage.save_allowed(f, sec, ["phone"])
    a, b = src.splitlines(), f.read_bytes().splitlines()
    assert len(a) == len(b) and sum(x != y for x, y in zip(a, b, strict=True)) == 2
    assert checks.allowed_in(f, "admin_server") == checks.allowed_in(f, "stream") == ["phone"]


def test_the_two_servers_share_one_set_of_commands():
    assert set(limits.OPS) == {"limits", "maintain", "drop", "ring", "devices"} and KEY
