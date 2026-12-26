"""admin_unlock.bat 하나로 관리 서버와 중계의 틀린 횟수·경보를 함께, 또는 하나만 되돌리기(진짜 콘솔 통로로)."""

from __future__ import annotations

import threading
import time

import pytest

from syncnote.admin_server import alarm as AL
from syncnote.admin_server import checks, console, control, core, limits, totp, unlock
from syncnote.admin_server.audit import Audit
from syncnote.admin_server.gate import Gatekeeper
from syncnote.stream import gate, live

KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
SID, PW = "20231234", "school pw"
IP = "100.64.0.2"


class Both:
    def __init__(self, path, *, key=KEY, admin=True, stream=True):
        self.dir, self.key, self.t, self.says, self.asked = path, key, 1_800_000_000.0, [], []
        now, secret = (lambda: self.t), (lambda: self.key)
        student = lambda i, p: (i, p) == (SID, PW)  # noqa: E731
        self.c = control.Control(path)
        self.a_alarm = AL.Alarm(AL.path_of(path), secret=secret, now=now)
        self.a_gk = Gatekeeper(now=now)
        self.gate = gate.Gate(state=path, alarm=gate.StreamAlarm(path, secret=secret, now=now), now=now, student_check=student,
                              device_check=lambda ip: checks.DeviceResult(True, ip, name="phone"))
        self.cons = []
        if admin:
            c = core.Core(label="srv", gatekeeper=self.a_gk, alarm=self.a_alarm, control=self.c, student_check=student,
                          audit=Audit(path / "admin_server" / "audit.jsonl", now=now),
                          device_check=lambda ip, f: checks.DeviceResult(True, ip, name="phone"))
            self.cons.append(console.Console(c.console, path))
        if stream:
            self.cons.append(console.Console(self.gate.console, path, "stream"))
        [x.start() for x in self.cons]

    def trouble(self, *, admin="", stream=""):
        """f: 틀려서 막힘, a: 경보."""
        for word, gk, al in ((admin, self.a_gk, self.a_alarm), (stream, self.gate.keeper, self.gate.alarm)):
            if "f" in word:
                [gk.fail(IP, "student") for _ in range(5)]
            if "a" in word:
                al.ring("시험")
        return self

    def left(self):
        """(관리 서버에 남은 것, 중계에 남은 것)."""
        return tuple(limits.todo(limits.view(a, g)) for a, g in ((self.a_alarm, self.a_gk), (self.gate.alarm, self.gate.keeper)))

    def code(self):
        return totp.code_at(KEY, int(self.t // totp.STEP))

    def run(self, pick="0", code=None, pw=PW, yes="n"):
        def ask(q):
            self.asked.append(q)
            return (pick if "번호(" in q else SID if "학번" in q else yes if "(Y/N)" in q
                    else self.code() if code is None else code)
        self.says.clear()
        self.asked.clear()
        return unlock.Unlocker(self.dir, "o", "r", self.dir, ask=ask, hidden=lambda q: pw, say=self.says.append,
                               secret=lambda: self.key, pepper=lambda: "", now=lambda: self.t, student=lambda i, p: False,
                               notify=lambda k, t: None).run()

    @property
    def text(self):
        return "\n".join(self.says)


@pytest.fixture
def both(tmp_path):
    made = []

    def make(**kw):
        made.append(Both(tmp_path, **kw))
        return made[-1]
    yield make
    [c.close() for m in made for c in m.cons]


def test_everything_on_both_servers_with_one_code(both):
    b = both().trouble(admin="fa", stream="fa")
    assert b.left() == (["fails", "alarm"], ["fails", "alarm"])
    assert b.run("0") == 0, b.text
    assert b.left() == ([], []) and sum("인증 앱" in q for q in b.asked) == 1
    for line in ("1. [관리 서버] 틀린 횟수", "2. [관리 서버] 경보", "3. [중계] 틀린 횟수", "4. [중계] 경보", "0. 모두"):
        assert line in b.text
    for d in ("admin_server", "stream"):
        assert "제한 초기화" in (b.dir / d / "audit.jsonl").read_text(encoding="utf-8")
    assert b.run() == 0 and "되돌릴 것도 없습니다" in b.text


@pytest.mark.parametrize("pick,left", [
    ("1", (["alarm"], ["fails", "alarm"])), ("4", (["fails", "alarm"], ["fails"])),
    ("1,2", ([], ["fails", "alarm"])), ("3,4", (["fails", "alarm"], [])),                 # 서버 하나만
    ("1,3", (["alarm"], ["alarm"])), ("2,4", (["fails"], ["fails"])),                     # 한 가지만
])
def test_only_what_is_picked(both, pick, left):
    b = both().trouble(admin="fa", stream="fa")
    assert b.run(pick) == 0 and b.left() == left, b.text


@pytest.mark.parametrize("pick", ["", "5", "0,1", "1,x", "-1"])
def test_nothing_changes_on_a_bad_pick(both, pick):
    b = both().trouble(admin="fa", stream="fa")
    b.run(pick if pick != "-1" else "ㅁ")
    assert b.left() == (["fails", "alarm"], ["fails", "alarm"]) and not any("6자리" in q for q in b.asked)


def test_a_wrong_code_changes_neither(both):
    b = both().trouble(admin="fa", stream="fa")
    assert b.run("0", code="000000") == 1
    assert "alarm" in b.left()[0] and "alarm" in b.left()[1] and "실패" in b.text


def test_a_code_already_used_on_the_admin_screen_is_refused_before_anything_changes(both):
    b = both().trouble(admin="a", stream="a")
    code = b.code()
    assert b.a_alarm.verify(code)
    assert b.run("0", code=code) == 1 and b.left() == (["alarm"], ["alarm"])
    b.t += 30
    assert b.run("0") == 0 and b.left() == ([], [])


def test_without_an_app_only_the_counters_with_the_student_password(both):
    b = both(key="").trouble(admin="f", stream="fa")
    assert b.run("1,3") == 1 and b.left() == (["fails"], ["fails", "alarm"])
    assert b.run("1,2", pw="no") == 1 and b.left() == (["fails"], ["fails", "alarm"])
    assert b.run("1,2") == 0 and b.left() == ([], ["alarm"])


def test_a_stopped_server_still_shows_its_alarm(both):
    b = both(stream=False)
    b.gate.alarm.ring("시험")
    b.trouble(admin="a")
    assert b.run("0") == 0 and b.left() == ([], []) and "중계: 꺼져 있습니다" in b.text
    log = (b.dir / "stream" / "audit.jsonl").read_text(encoding="utf-8")
    assert "제한 초기화" in log


def test_a_locked_admin_server_does_not_keep_the_relay_stuck(both):
    b = both().trouble(stream="fa")
    b.c.engage("user_lock")
    assert b.run("0", yes="y") == 0 and b.left()[1] == [] and b.c.active() is not None    # 침해 잠금은 그대로
    assert "아직 잠겨 있습니다" in b.text
    b.run()
    assert not any("(Y/N)" in q for q in b.asked)                                         # 되돌릴 것이 없으면 묻지 않음


def test_each_door_has_its_own_key(both):
    b = both()
    import json
    a, s = (json.loads(console.path_of(b.dir, n).read_text(encoding="utf-8")) for n in ("admin_server", "stream"))
    assert a["key"] != s["key"] and a["port"] != s["port"]
    talk = lambda **r: console.ask(b.dir, r, server="stream")  # noqa: E731
    b.trouble(stream="f")
    assert not talk(op="maintain", what=["fails"])["ok"] and not talk(op="owner_token")["ok"] and b.left()[1] == ["fails"]


def test_the_relay_opens_and_closes_its_door_with_the_session(tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "ready", lambda: True)
    monkeypatch.setattr(live.Session, "_try_start", lambda self: False)
    monkeypatch.setattr(live.Session, "_open_server", lambda self, host: None)
    s = live.StreamSettings(ts_enabled=False, restart_backoff_sec=0.01, restart_backoff_max_sec=0.02)
    s.screen.enabled = True
    sess = live.Session(settings=s, tick=0.01, state=tmp_path)
    t = threading.Thread(target=sess.run, daemon=True)
    t.start()
    end = time.monotonic() + 5
    while not sess.link and time.monotonic() < end:
        time.sleep(0.01)
    assert console.ask(tmp_path, {"op": "limits"}, server="stream")["ok"]
    sess.stop_event.set()
    t.join(5)
    with pytest.raises(ConnectionError, match="중계"):
        console.ask(tmp_path, {"op": "limits"}, server="stream")
