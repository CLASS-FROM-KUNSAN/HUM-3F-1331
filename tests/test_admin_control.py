"""인증 앱(TOTP)의 통제권 · 경보 · 서버 PC 등록. 잠금 풀기는 test_admin_unlock.py."""

from __future__ import annotations

import json

import pytest

from syncnote.admin_server import alarm as AL
from syncnote.admin_server import checks, control, core, enroll, local, report, totp
from syncnote.admin_server.gate import Gatekeeper

RFC = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"           # RFC 6238 시험용(ASCII 12345678901234567890)
ME, OTHER = "100.64.0.2", "100.64.0.3"
NAMES = {ME: "phone", OTHER: "laptop"}


class World:
    def __init__(self, tmp_path=None, secret=RFC):
        self.t, self.secret, self.ran = 1_800_000_000.0, secret, []
        now = lambda: self.t  # noqa: E731
        self.alarm = AL.Alarm(tmp_path / "alarm.json" if tmp_path else None, secret=lambda: self.secret, now=now)
        self.gk = Gatekeeper(now=now)
        w = self

        class Alfred:
            def state(self, since=0):
                return {"running": "", "session": True, "verified": False, "failed": None}

            def validate(self, action, opts):
                pass

            def run(self, action, opts, **who):
                w.ran.append(action)

            def stop(self):
                w.ran.append("STOP")

        class Times:
            def read(self, count=4):
                return {"upcoming": [], "courses": []}

        class Codes(report.ReportCode):
            def send(self, key, **kw):
                w.sent = True
                return {"url": "u", "expires_in": 600}

            def waiting(self, key):
                return True

            def check(self, key, code):
                return code == "12345678"

        self.core = core.Core(label="srv", gatekeeper=self.gk, alarm=self.alarm, control=control.Control(tmp_path), alfred=Alfred(), timetable=Times(),
                              device_check=lambda ip, f: checks.DeviceResult(True, ip, name=NAMES.get(ip, "x")),
                              student_check=lambda i, p: p == "ok", pc_check=lambda u, p: (p == "ok", u),
                              approval=Codes("o", "r"))
        self.ck = {}

    def code(self):
        self.t += totp.STEP                          # 코드는 한 번만 쓸 수 있으니 매번 새 칸으로
        return totp.code_at(RFC, int(self.t // totp.STEP))

    def req(self, method, path, data=None, ip=ME):
        r = self.core.handle({"method": method, "target": path, "ip": ip, "cookie": self.ck.get(ip, ""),
                              "body": "" if data is None else json.dumps(data)})
        if r.cookie:
            self.ck[ip] = r.cookie
        return r.status, (json.loads(r.body) if r.type.startswith("application/json") else r.body)

    def enter(self, ip=ME):
        self.req("GET", "/api/gate", ip=ip)
        self.req("POST", "/api/gate/student", {"id": "1", "password": "ok"}, ip)
        return self.req("POST", "/api/gate/pc", {"user": "me", "password": "ok"}, ip)[1]["step"]

    def control(self, action, ip="", device="", code=None, who=ME):
        return self.req("POST", "/api/control", {"action": action, "ip": ip, "device": device,
                                                 "code": self.code() if code is None else code}, who)

    def attack(self, n=AL.FAIL_MAX):
        for k in range(n):
            ip = f"100.64.1.{k}"
            self.req("GET", "/api/gate", ip=ip)
            self.req("POST", "/api/gate/student", {"id": "1", "password": "no"}, ip)


# -- 코드 ---------------------------------------------------------------------
@pytest.mark.parametrize(("t", "want"), [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")])
def test_rfc6238_vectors(t, want):
    assert totp.code_at(RFC, t // 30) == want


def test_a_code_works_once_and_only_near_its_time():
    w = World()
    c = w.code()
    assert w.alarm.verify(c) and not w.alarm.verify(c)
    old = totp.code_at(RFC, int(w.t // 30) - 1)
    assert not w.alarm.verify(old)                               # 이미 쓴 것보다 앞 칸도 안 됨
    assert not w.alarm.verify(totp.code_at(RFC, int(w.t // 30) + 3))
    for bad in ("", "12345", "abcdef", "１２３４５６", "1234567"):
        assert not w.alarm.verify(bad)


# -- 다른 승인과 같은 것 / 다른 것 ------------------------------------------------
def test_every_method_approves_ordinary_risky_work():
    w = World()
    assert w.enter() == "done"
    st, b = w.req("POST", "/api/alfred/run", {"action": "login"})
    assert st == 403 and b == {**b, "error": "approve", "totp": True, "alarm": False}
    assert w.req("POST", "/api/approve", {"code": "12345678"})[0] == 200
    assert w.req("POST", "/api/alfred/run", {"action": "login"})[0] == 202
    assert w.req("POST", "/api/alfred/run", {"action": "login"})[0] == 403           # 승인은 작업 하나에 한 번
    assert w.req("POST", "/api/approve/totp", {"code": w.code()})[0] == 200
    assert w.req("POST", "/api/alfred/run", {"action": "login"})[0] == 202


def test_control_needs_a_fresh_app_code_even_with_another_approval():
    w = World()
    w.enter()
    w.enter(OTHER)
    w.req("POST", "/api/alfred/run", {"action": "login"})
    assert w.req("POST", "/api/approve", {"code": "12345678"})[0] == 200          # GitHub 코드로 승인된 상태
    assert w.control("block", OTHER, "laptop", code="12345678")[0] == 422
    assert w.control("block", OTHER, "laptop", code="")[0] == 422
    c = w.code()
    assert w.control("block", OTHER, "laptop", code=c)[0] == 200
    assert w.control("unblock", OTHER, code=c)[0] == 422          # 코드 하나에 작업 하나
    st, b = w.req("GET", "/api/gate", ip=OTHER)
    assert b["device"]["reason"] == "blocked" and w.req("GET", "/api/overview", ip=OTHER)[0] == 401
    assert w.control("unblock", OTHER)[0] == 200
    assert w.enter(OTHER) == "done"


def test_bad_control_requests_do_not_use_up_the_code():
    w = World()
    w.enter()
    c = w.code()
    assert w.control("format-disk", code=c)[0] == 400
    assert w.control("block", "nope", code=c)[0] == 400
    assert w.control("block", ME, "phone", code=c)[0] == 409       # 자기 기기
    assert w.control("block", OTHER, "laptop", code=c)[0] == 200


# -- 경보 ---------------------------------------------------------------------
def test_many_failures_from_different_devices_raise_an_alarm_that_only_the_app_passes():
    w = World()
    w.enter()
    w.req("POST", "/api/alfred/run", {"action": "login"})
    w.req("POST", "/api/approve", {"code": "12345678"})
    w.attack(AL.FAIL_MAX - 1)
    assert not w.alarm.on
    w.attack(1)
    assert w.alarm.on
    assert w.req("GET", "/api/overview")[0] == 401                 # 이미 들어와 있던 접속도 다시 확인
    st, b = w.req("GET", "/api/gate")
    assert b["step"] == "totp" and b["alarm"]["totp"] is True
    assert w.req("GET", "/alfred")[0] == 303
    st, b = w.req("POST", "/api/gate/totp", {"code": "000000"})
    assert st == 422 and b["left"] == 4
    assert w.req("POST", "/api/gate/totp", {"code": w.code()})[1]["step"] == "done"
    b = w.req("POST", "/api/alfred/run", {"action": "login"})[1]
    assert b["error"] == "approve" and b["totp"] and b["alarm"]
    for p, d in (("/api/approve/request", {}), ("/api/approve", {"code": "12345678"}), ("/api/approve/token", {"token": "x"})):
        assert w.req("POST", p, d)[1]["error"] == "totp_only"
    assert w.req("POST", "/api/approve/totp", {"code": w.code()})[0] == 200
    assert w.req("POST", "/api/alfred/run", {"action": "login"})[0] == 202
    assert w.control("clear")[0] == 200 and not w.alarm.on
    assert w.enter(OTHER) == "done"


def test_slow_failures_do_not_raise_an_alarm():
    w = World()
    for _ in range(3):
        w.attack(5)
        w.t += AL.FAIL_WINDOW
    assert not w.alarm.on


def test_alarm_without_an_app_points_to_the_server_pc():
    w = World(secret="")
    w.enter()
    w.attack()
    b = w.req("GET", "/api/gate")[1]
    assert b["step"] == "totp" and b["alarm"]["totp"] is False
    st, b = w.req("POST", "/api/gate/totp", {"code": "123456"})
    assert st == 409 and "setup.bat" in b["message"] and "doctor.bat" in b["message"]
    assert w.alarm.on


def test_app_codes_are_limited_across_all_devices():
    w = World()
    w.enter()
    w.enter(OTHER)
    for k in range(5):
        st, _b = w.control("clear", code="000000", who=(ME, OTHER)[k % 2])
    assert st == 423
    assert w.control("clear")[0] == 423                            # 맞는 코드도 잠긴 동안은 안 됨


# -- 확인되지 않는 접속 · 긴급 잠금 -----------------------------------------------------
def test_a_dropped_connection_is_refused_not_locked_but_many_raise_an_alarm():
    w = World()
    w.core.conn_check = lambda r, pid: "ip_not_connected" if r["ip"] == OTHER else None
    w.core.split = False
    for _ in range(AL.ODD_MAX - 1):
        assert w.req("GET", "/api/gate", ip=OTHER)[0] == 503
    assert w.core.control.active() is None and not w.alarm.on
    w.req("GET", "/api/gate", ip=OTHER)
    assert w.core.control.active() is None and w.alarm.on
    assert w.enter() == "totp"


def test_emergency_lock_needs_no_code_and_the_app_cannot_release_it_from_the_web(tmp_path):
    w = World(tmp_path)
    w.enter()
    assert w.req("POST", "/api/control/lock", {})[0] == 200
    assert World(tmp_path).req("GET", "/api/gate")[1]["error"] == "lockdown"
    for p in ("/api/gate/totp", "/api/control", "/api/approve/totp"):
        assert w.req("POST", p, {"code": w.code()})[0] == 503
    st, b = w.req("GET", "/api/gate")
    assert st == 503 and "admin_unlock.bat" in b["message"]


def test_a_damaged_or_missing_alarm_file_does_not_turn_it_off(tmp_path):
    w = World(tmp_path)
    w.alarm.ring("x")
    (tmp_path / "alarm.json").unlink()
    assert w.alarm.on and (tmp_path / "alarm.json").exists()
    (tmp_path / "alarm.json").write_text("{", encoding="utf-8")
    assert World(tmp_path).alarm.on


# -- 서버 PC 등록 -----------------------------------------------------------------
class Kept:
    """이미 보안 질문을 정해 둔 PC."""

    @staticmethod
    def apart():
        return True

    def state(self):
        return "ok"


def _tries(w, tmp_path):
    return local.Tries(tmp_path / "t.json", lambda: w.t)


def test_enrolment_saves_only_after_the_app_shows_the_right_code(tmp_path, monkeypatch):
    monkeypatch.setattr(enroll.recovery, "challenge", lambda *a, **k: True)
    w, saved, says = World(secret=""), [], []

    def answers(q):
        if "등록할까요" in q:
            return "y"
        key = next(s for s in says if "설정 키" in s).splitlines()[-1].replace(" ", "")
        answers.n += 1
        return "000000" if answers.n == 1 else totp.code_at(key, int(w.t // 30))
    answers.n = 0
    assert enroll.run(w.alarm, control.Control(None), Kept(), _tries(w, tmp_path), offer=True, ask=answers, say=says.append, save=saved.append, interactive=True) == 0
    assert len(saved) == 1 and len(saved[0]) == 32
    w2, saved2 = World(secret=""), []
    assert enroll.run(w2.alarm, control.Control(None), Kept(), _tries(w2, tmp_path), ask=lambda q: "000000", say=lambda s: None, save=saved2.append, interactive=True) == 1
    assert saved2 == []


def test_offer_never_waits_for_input_without_a_person(tmp_path):
    def ask(q):
        raise AssertionError(q)
    says = []
    assert enroll.run(World(secret="").alarm, control.Control(None), Kept(), None, offer=True, ask=ask, say=says.append, interactive=False) == 1
    assert "setup.bat" in says[0]


def test_the_key_never_reaches_the_web_or_github():
    from pathlib import Path
    d = Path(core.__file__).parent
    for name in ("web.py", "report.py", "channel.py", "link.py"):
        assert "admin_totp" not in (d / name).read_text(encoding="utf-8") and "stored_secret" not in (d / name).read_text(encoding="utf-8")
    w = World()
    w.enter()
    assert RFC not in json.dumps(w.req("GET", "/api/overview")[1]) + json.dumps(w.req("GET", "/api/gate")[1])


def test_the_app_cannot_be_replaced_while_locked(tmp_path):
    """잠긴 동안 새로 등록하면 인증 앱 확인을 건너뛰게 됨."""
    c, says = control.Control(tmp_path), []
    c.engage("x")
    for kw in ({"reset": True}, {"offer": True}, {}):
        for secret in (RFC, ""):
            assert enroll.run(World(secret=secret).alarm, c, Kept(), None, ask=lambda q: "y", say=says.append,
                              save=lambda s: pytest.fail("저장하면 안 됨"), interactive=True, **kw) == 1
    assert all("admin_unlock.bat" in x for x in says)


# -- 순서: 인증 앱(있으면 기본) → GitHub 승인 코드 → 소유자 토큰(마지막 수단) -------------------
class _Down(report.ReportCode):
    def send(self, key, **kw):
        raise report.ReportError("GitHub 닿지 않음")


def _down(w):
    w.core.approval = _Down("o", "r")
    assert w.enter() == "done"
    st, b = w.req("POST", "/api/alfred/run", {"action": "login"})
    assert st == 403
    return w.req("POST", "/api/approve/request", {})


def test_owner_token_is_not_offered_while_an_authenticator_exists():
    w = World()
    st, b = _down(w)
    assert st == 502 and b["totp"] is True and b["token"] is False and b["console"] is False
    assert w.req("POST", "/api/approve/token", {"token": "ghp_" + "a" * 36})[0] == 409
    assert w.req("POST", "/api/approve/totp", {"code": w.code()})[0] == 200           # 인증 앱으로 승인
    pend = w.core.console({"op": "pending"})
    r = w.core.console({"op": "owner_token", "id": "x" * 8, "token": "ghp_" + "a" * 36})
    assert r["ok"] is False and "마지막 수단" in r["message"] and pend["ok"]


def test_owner_token_only_when_there_is_no_authenticator_and_github_fails():
    w = World(secret="")
    st, b = _down(w)
    assert st == 502 and b["totp"] is False and b["token"] is True


def test_dialog_starts_with_the_authenticator_when_it_exists():
    from pathlib import Path
    js = (Path(core.__file__).with_name("static") / "common.js").read_text(encoding="utf-8")
    assert "if(by.totp)useApp();else ask();" in js
    assert js.index("r.data.totp") < js.index("r.data.token")                          # 토큰보다 인증 앱을 먼저
