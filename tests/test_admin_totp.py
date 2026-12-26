"""관리 서버의 최고 권한 TOTP — 알고리즘 · 등록 · 서버 PC 통제 명령 · 경계(비정상 접속) 중 동작 · 통제 기능."""

from __future__ import annotations

import base64
import json

import pytest

from syncnote.admin_server import checks, control, core, enroll, owner_token, totp
from syncnote.admin_server.gate import Gatekeeper
from syncnote.admin_server.report import TOTP_SUMMARY, ReportError


class Clock:
    def __init__(self, t: float = 1_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def store_with_secret(clock=None):
    st = totp.TotpStore(totp.MemoryKeyring(), now=clock or Clock())
    secret = st.begin()
    assert st.activate(totp.code_at(secret, int(st.now() // 30)))
    st.now = lambda c=st.now: c() + 60                     # 등록에 쓴 칸(과 그다음)은 지나감
    return st, secret


def now_code(st, secret, shift=0):
    return totp.code_at(secret, int(st.now() // 30) + shift)


# ---------------------------------------------------------------------------
# 알고리즘
# ---------------------------------------------------------------------------
def test_rfc6238_vectors():
    s = base64.b32encode(b"12345678901234567890").decode()
    assert [totp.code_at(s, t // 30) for t in (59, 1111111109, 1234567890, 2000000000)] == \
        ["287082", "081804", "005924", "279037"]


def test_verify_window_replay_and_shape():
    st, secret = store_with_secret()
    assert not st.verify("12345") and not st.verify("abcdef") and not st.verify(" " + now_code(st, secret))
    assert st.verify(now_code(st, secret, -1))                                        # 앞 칸(시계가 느림)
    assert not st.verify(now_code(st, secret, -1))                                    # 같은 칸 다시 → 안 됨
    assert st.verify(now_code(st, secret))
    assert not st.verify(now_code(st, secret, -1))                                    # 이미 지난 칸도 안 됨
    assert not st.verify(now_code(st, secret, 5))                                     # 너무 먼 칸


def test_activate_needs_the_new_secret_and_keeps_the_old_until_then():
    clock = Clock()
    st, old = store_with_secret(clock)
    new = st.begin()
    assert st.pending() and st.configured()
    assert not st.activate(now_code(st, old))                                         # 예전 앱 코드로는 등록 안 됨
    assert st.verify(now_code(st, old))                                               # 등록 전까지 예전 것이 기준
    clock.t += 60
    assert st.activate(now_code(st, new)) and not st.pending()
    clock.t += 30
    assert not st.verify(now_code(st, old)) and st.verify(now_code(st, new))
    st.reset()
    assert not st.configured()


def test_uri_and_grouping():
    u = totp.uri("ABCDEFGH", "classroom-pc")
    assert u.startswith("otpauth://totp/sync-note:classroom-pc?") and "secret=ABCDEFGH" in u and "period=30" in u
    assert totp.grouped("ABCDEFGHIJ") == "ABCD EFGH IJ"


# ---------------------------------------------------------------------------
# 등록(setup.bat · doctor.bat)
# ---------------------------------------------------------------------------
class FakeReport:
    def __init__(self, fail=False):
        self.fail, self.posts = fail, []

    def post(self, summary, text, *, prepend=False):
        if self.fail:
            raise ReportError("토큰 없음")
        self.posts.append((summary, text))
        return "https://github.com/o/r/security/advisories/GHSA-t"


def test_setup_sends_the_key_privately_and_wipes_it_after_confirming():
    clock = Clock()
    st = totp.TotpStore(totp.MemoryKeyring(), now=clock)
    rep, lines = FakeReport(), []

    def read(prompt):
        secret = st.kr.get_password(totp.SERVICE, totp.SLOT_PENDING)
        return totp.code_at(secret, int(clock() // 30))
    assert enroll.setup("o", "r", "pc1", store=st, report=rep, read=read, out=lines.append) == 0
    assert st.configured() and len(rep.posts) == 2 and all(s == TOTP_SUMMARY for s, _ in rep.posts)
    first, last = rep.posts[0][1], rep.posts[1][1]
    secret = st.kr.get_password(totp.SERVICE, totp.SLOT_ACTIVE)
    assert totp.grouped(secret) in first and "sync-note:pc1" in first
    assert secret not in last and totp.grouped(secret) not in last                      # 등록 뒤 키를 지움
    assert not any(secret in x or totp.grouped(secret) in x for x in lines)             # 화면에는 안 보임


def test_setup_shows_the_key_on_screen_only_with_consent_when_github_fails():
    st = totp.TotpStore(totp.MemoryKeyring(), now=Clock())
    lines = []
    assert enroll.setup("o", "r", "pc1", store=st, report=FakeReport(fail=True), read=lambda p: "n",
                        out=lines.append) == 1
    assert not st.configured() and not any("키(시간 기준)" in x for x in lines)
    answers = iter(["y", "000000", "000000", "000000"])
    enroll.setup("o", "r", "pc1", store=st, report=FakeReport(fail=True), read=lambda p: next(answers),
                 out=lines.append)
    assert any("키(시간 기준)" in x for x in lines) and not st.configured()              # 틀린 코드 3번 → 등록 안 함


def test_offer_is_quiet_when_set_and_never_blocks_the_script():
    st, _ = store_with_secret()
    lines = []
    assert enroll.offer("o", "r", "pc", store=st, out=lines.append) == 0 and lines == ["관리 서버 인증 앱(TOTP): 설정됨"]
    empty, lines = totp.TotpStore(totp.MemoryKeyring()), []
    assert enroll.offer("o", "r", "pc", store=empty, out=lines.append, interactive=False) == 0
    assert any("setup.bat" in x for x in lines)


# ---------------------------------------------------------------------------
# 서버 PC 통제 명령(TOTP 필수)
# ---------------------------------------------------------------------------
def test_control_cli_needs_totp(tmp_path):
    lines = []
    assert enroll.control_cli("clear-alert", tmp_path, store=totp.TotpStore(totp.MemoryKeyring()),
                              out=lines.append) == 1 and "setup.bat" in lines[-1]
    st, secret = store_with_secret()
    c = control.Control(tmp_path)
    c.raise_alert("test")
    assert enroll.control_cli("clear-alert", tmp_path, store=st, read=lambda p: "000000", out=lines.append) == 1
    assert c.alert() is not None
    assert enroll.control_cli("clear-alert", tmp_path, store=st, read=lambda p: now_code(st, secret),
                              out=lines.append) == 0
    assert c.alert() is None
    st.now = lambda n=st.now: n() + 30
    assert enroll.control_cli("lockdown", tmp_path, store=st, read=lambda p: now_code(st, secret), out=lines.append) == 0
    assert c.active()["by"] == "console" and c.alert() is not None                     # 잠그면 경계도
    st.now = lambda n=st.now: n() + 30
    assert enroll.control_cli("unlock", tmp_path, store=st, read=lambda p: now_code(st, secret), out=lines.append) == 0
    assert c.has("unlock.request")
    assert enroll.control_cli("nope", tmp_path, store=st, out=lines.append) == 2


# ---------------------------------------------------------------------------
# 본체: 경계 중에는 TOTP 로만 · 통제 기능은 언제나 TOTP 로만
# ---------------------------------------------------------------------------
class Runner:
    def validate(self, action, opts):
        if action not in ("login", "doctor"):
            raise core.apps.AppError(404, "unknown_action", "없음")

    def run(self, *a, **k):
        pass

    def state(self, since=0):
        return {"running": "", "session": False, "verified": False, "failed": None}

    def stop(self):
        pass


class CodeReport:
    """GitHub 승인 코드 흉내: 보낸 코드를 기억."""
    owner, repo = "o", "r"

    def __init__(self):
        self.code = {}

    def configured(self):
        return True

    def send(self, key, **kw):
        self.code[key] = "12345678"
        return {"url": "https://github.com/x", "expires_in": 600}

    def waiting(self, key):
        return key in self.code

    def check(self, key, given):
        return self.code.pop(key, None) == given


def make(store=None):
    st, secret = store or store_with_secret()
    c = core.Core(label="srv", gatekeeper=Gatekeeper(), alfred=Runner(), approval=CodeReport(), totp=st,
                  device_check=lambda ip, fresh: checks.DeviceResult(True, ip, name="phone"),
                  student_check=lambda i, p: p == "ok", pc_check=lambda u, p: (p == "ok", u),
                  token_check=lambda t, o, r: owner_token.Owner("owner", True), token_revoke=lambda t: "revoked")
    return c, st, secret


def call(c, method, target, cookie="", body=""):
    r = c.handle({"method": method, "target": target, "ip": "100.64.0.2", "cookie": cookie, "body": body})
    try:
        data = json.loads(r.body)
    except ValueError:
        data = {}
    return r.status, data, r.cookie or cookie


def login(c):
    _s, _d, sid = call(c, "GET", "/api/gate")
    call(c, "POST", "/api/gate/student", sid, '{"id":"1","password":"ok"}')
    st, d, sid = call(c, "POST", "/api/gate/pc", sid, '{"user":"u","password":"ok"}')
    return d, sid


RUN = '{"action":"login","opts":{}}'


def test_normal_approval_still_works_and_totp_also_works_for_it():
    c, st, secret = make()
    d, sid = login(c)
    assert d["step"] == "done" and d["alert"] is False and d["totp_ready"] is True
    s, d, _ = call(c, "POST", "/api/alfred/run", sid, RUN)
    assert s == 403 and d["tier"] == "code" and d["totp_ready"]
    assert call(c, "POST", "/api/approve/request", sid, "{}")[0] == 200
    assert call(c, "POST", "/api/approve", sid, '{"code":"12345678"}')[0] == 200
    assert call(c, "POST", "/api/alfred/run", sid, RUN)[0] == 202                    # 승인 코드로 민감한 작업
    call(c, "POST", "/api/alfred/run", sid, RUN)
    assert call(c, "POST", "/api/approve/totp", sid, json.dumps({"code": now_code(st, secret)}))[0] == 200
    assert call(c, "POST", "/api/alfred/run", sid, RUN)[0] == 202                    # TOTP 로도 됨


def test_control_actions_need_totp_even_without_alert():
    c, st, secret = make()
    _d, sid = login(c)
    c.control.raise_alert("x")
    c.control.clear_alert()
    s, d, _ = call(c, "POST", "/api/control", sid, '{"action":"rotate"}')
    assert s == 403 and d["tier"] == "totp"
    call(c, "POST", "/api/approve/request", sid, "{}")
    assert call(c, "POST", "/api/approve", sid, '{"code":"12345678"}')[0] == 200      # 승인 코드로 승인해도
    assert call(c, "POST", "/api/control", sid, '{"action":"rotate"}')[0] == 403      # 통제는 안 열림
    assert call(c, "POST", "/api/approve/totp", sid, json.dumps({"code": now_code(st, secret)}))[0] == 200
    s, d, _ = call(c, "POST", "/api/control", sid, '{"action":"rotate"}')
    assert s == 200 and c.control.has("rotate")
    assert call(c, "POST", "/api/control", sid, '{"action":"shell"}')[0] == 400


def test_abnormal_access_raises_the_alert_and_then_only_totp_works():
    c, st, secret = make()
    _d, sid = login(c)
    call(c, "POST", "/api/gate/logout", sid, '{"evil":1}')                             # 화면이 보내지 않는 키 → 경계
    assert c.control.alert()["reason"] == "schema"
    s, _d, _ = call(c, "GET", "/api/overview", sid)
    assert s == 401                                                                    # 들어와 있던 접속도 TOTP 부터
    s, d, sid = call(c, "GET", "/api/gate", sid)
    assert d["step"] == "totp" and d["alert"] is True
    assert call(c, "POST", "/api/gate/totp", sid, '{"code":"000000"}')[0] == 401
    s, d, sid = call(c, "POST", "/api/gate/totp", sid, json.dumps({"code": now_code(st, secret)}))
    assert s == 200 and d["step"] == "done"
    s, d, _ = call(c, "POST", "/api/alfred/run", sid, RUN)
    assert s == 403 and d["tier"] == "totp"
    assert call(c, "POST", "/api/approve/request", sid, "{}")[1]["error"] == "totp_required"
    assert call(c, "POST", "/api/approve/token", sid, '{"token":"ghp_x"}')[1]["error"] == "totp_required"
    st.now = lambda n=st.now: n() + 30
    assert call(c, "POST", "/api/approve/totp", sid, json.dumps({"code": now_code(st, secret)}))[0] == 200
    assert call(c, "POST", "/api/alfred/run", sid, RUN)[0] == 202
    o = call(c, "GET", "/api/overview", sid)[1]
    assert o["alert"]["reason"] == "schema" and o["totp_ready"]
    call(c, "POST", "/api/control", sid, '{"action":"clear_alert"}')
    st.now = lambda n=st.now: n() + 30
    call(c, "POST", "/api/approve/totp", sid, json.dumps({"code": now_code(st, secret)}))
    assert call(c, "POST", "/api/control", sid, '{"action":"clear_alert"}')[0] == 200
    assert c.control.alert() is None
    assert call(c, "POST", "/api/alfred/run", sid, RUN)[1]["tier"] == "code"           # 경계가 풀리면 다시 보통


def test_alert_without_totp_blocks_and_points_to_setup_scripts():
    empty = totp.TotpStore(totp.MemoryKeyring(), now=Clock())
    c, _st, _secret = make((empty, ""))
    c.control.raise_alert("test")
    d, sid = login(c)
    assert d["step"] == "totp_setup" and "setup.bat" in d["setup_hint"]
    assert call(c, "GET", "/api/overview", sid)[0] == 401
    assert call(c, "POST", "/api/gate/totp", sid, '{"code":"123456"}')[0] == 409


def test_wrong_passwords_until_lock_raise_the_alert():
    c, _st, _secret = make()
    _s, _d, sid = call(c, "GET", "/api/gate")
    for _ in range(5):
        call(c, "POST", "/api/gate/student", sid, '{"id":"1","password":"bad"}')
    assert c.control.alert()["reason"] == "student_locked"


def test_console_owner_token_is_refused_during_alert():
    c, _st, _secret = make()
    _d, sid = login(c)
    call(c, "POST", "/api/alfred/run", sid, RUN)
    pend = c.console({"op": "pending"})["pending"]
    c.control.raise_alert("x")
    r = c.console({"op": "owner_token", "id": pend[0]["id"], "token": "ghp_" + "a" * 36})
    assert r["ok"] is False and "TOTP" in r["message"]


def test_web_lockdown_via_totp():
    c, st, secret = make()
    _d, sid = login(c)
    call(c, "POST", "/api/control", sid, '{"action":"lockdown"}')
    call(c, "POST", "/api/approve/totp", sid, json.dumps({"code": now_code(st, secret)}))
    assert call(c, "POST", "/api/control", sid, '{"action":"lockdown"}')[0] == 200
    assert c.control.active()["reason"] == "manual_totp"
    assert call(c, "GET", "/api/gate")[0] == 503


@pytest.mark.parametrize("name", ["doctor", "setup"])
def test_setup_scripts_offer_totp(name):
    from pathlib import Path
    text = (Path(__file__).resolve().parents[1] / "scripts" / f"{name}.bat").read_bytes().decode("ascii")
    assert '"%PY%" -m syncnote admin-server --totp-offer' in text
