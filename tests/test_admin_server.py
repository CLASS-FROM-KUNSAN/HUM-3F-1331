"""상시 관리 서버(Tailscale 망) — 게이트 상태 기계 · 기기/학번/Windows 확인 · 서버 끝까지 · 링크 게시."""

from __future__ import annotations

import http.client
import json
import logging
import threading

import pytest

from syncnote.admin_server import apps, checks, gate, link, owner_token, report
from syncnote.admin_server.audit import Audit
from syncnote.admin_server.gate import Gatekeeper
from syncnote.admin_server.server import make_server
from syncnote.stream import tailnet


class Clock:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


# ---------------------------------------------------------------------------
# gate
# ---------------------------------------------------------------------------
def test_steps_go_in_order_and_device_change_restarts():
    g = Gatekeeper(now=Clock())
    s = g.session(None, "100.64.0.2")
    assert s.step == "device"
    assert not g.order_ok(s, "student")
    g.set_device(s, True, "phone")
    assert s.step == "student" and g.order_ok(s, "student") and not g.order_ok(s, "pc")
    g.advance(s, "student", who="20231234")
    assert s.step == "pc"
    g.advance(s, "pc", who="owner")
    assert s.step == "done"
    pub = s.public(server="srv", device={"ok": True})
    assert pub["student"] == "20231234" and pub["pc_user"] == "owner"
    g.set_device(s, True, "other-device")           # 기기가 바뀜 → 처음부터
    assert s.step == "student" and s.student == "" and s.pc_user == ""
    g.set_device(s, False, "")
    assert s.step == "device"


def test_session_is_bound_to_ip_and_expires():
    clock = Clock()
    g = Gatekeeper(idle_sec=60, now=clock)
    s = g.session(None, "100.64.0.2")
    assert g.session(s.sid, "100.64.0.2").sid == s.sid
    assert g.session(s.sid, "100.64.0.3").sid != s.sid          # 다른 IP 면 새 세션
    s2 = g.session(None, "100.64.0.2")
    clock.t += 61
    assert g.session(s2.sid, "100.64.0.2").sid != s2.sid         # 유휴 만료
    s3 = g.session(None, "100.64.0.2")
    for _ in range(int(gate.ABSOLUTE_SEC // 50) + 1):            # 계속 써도 절대 만료
        clock.t += 50
        cur = g.session(s3.sid, "100.64.0.2")
    assert cur.sid != s3.sid


def test_fail_limit_locks_and_doubles():
    clock = Clock()
    g = Gatekeeper(now=clock)
    for k in range(gate.MAX_FAILS - 1):
        assert g.fail("ip", "student") == (gate.MAX_FAILS - 1 - k, 0)
    assert g.fail("ip", "student") == (0, gate.LOCK_SEC)
    assert g.locked("ip", "student") == gate.LOCK_SEC
    assert g.locked("ip", "pc") == 0                              # 게이트별
    clock.t += gate.LOCK_SEC
    assert g.locked("ip", "student") == 0
    for _ in range(gate.MAX_FAILS):
        left, lock = g.fail("ip", "student")
    assert lock == gate.LOCK_SEC * 2
    g.passed("ip", "student")
    assert g.locked("ip", "student") == 0


# ---------------------------------------------------------------------------
# 기기(Tailscale 목록)
# ---------------------------------------------------------------------------
STATUS = {
    "BackendState": "Running",
    "Self": {"HostName": "SERVER-PC", "DNSName": "server-pc.tail0.ts.net.", "TailscaleIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"],
             "Online": True},
    "Peer": {
        "k1": {"HostName": "Phone", "DNSName": "my-phone.tail0.ts.net.", "TailscaleIPs": ["100.64.0.2"], "Online": True},
        "k2": {"HostName": "laptop", "DNSName": "", "TailscaleIPs": ["100.64.0.3"], "Online": False},
        "k3": {"HostName": "noip"},
    },
}


def test_parse_devices_reads_self_and_peers():
    ds = tailnet.parse_devices(STATUS)
    assert [d.name for d in ds] == ["server-pc", "my-phone", "laptop"]
    assert ds[0].is_self and ds[1].ips == ("100.64.0.2",)


def test_check_device_reasons():
    devs = checks.DeviceList(load=lambda: tailnet.parse_devices(STATUS))
    assert checks.check_device("192.168.0.5", devs).reason == "not_tailnet"
    ok = checks.check_device("100.64.0.2", devs)
    assert ok.ok and ok.name == "my-phone" and ok.public() == {"ok": True, "ip": "100.64.0.2", "name": "my-phone"}
    assert checks.check_device("fd7a:115c:a1e0::1", devs).name == "server-pc"
    assert checks.check_device("100.64.0.9", devs).reason == "unknown_device"
    assert checks.check_device("100.64.0.3", devs, allowed=["my-phone"]).reason == "unknown_device"
    assert checks.check_device("100.64.0.2", devs, allowed=["My-Phone"]).ok

    def boom():
        raise tailnet.TailscaleError("logged out")
    down = checks.DeviceList(load=boom)
    r = checks.check_device("100.64.0.2", down)
    assert not r.ok and r.reason == "tailscale_down" and "name" not in r.public()


def test_device_list_caches_unless_fresh():
    clock, calls = Clock(), []
    devs = checks.DeviceList(load=lambda: calls.append(1) or [], now=clock)
    devs.get()
    devs.get()
    assert len(calls) == 1
    devs.get(fresh=True)
    clock.t += checks.DeviceList.TTL + 1
    devs.get()
    assert len(calls) == 3


# ---------------------------------------------------------------------------
# 학번 · Windows 계정
# ---------------------------------------------------------------------------
def test_student_check():
    stored = lambda: ("20231234", "pw!")  # noqa: E731
    assert checks.check_student(" 20231234 ", "pw!", stored=stored)
    assert not checks.check_student("20231234", "pw", stored=stored)
    assert not checks.check_student("2023123", "pw!", stored=stored)

    def none():
        raise checks.NotConfigured("x")
    with pytest.raises(checks.NotConfigured):
        checks.check_student("a", "b", stored=none)


@pytest.mark.parametrize("given,want", [
    ("owner", "owner"), (".\\owner", "owner"), ("PC1\\owner", "owner"), ("pc1\\owner", "owner"),
    ("OTHER\\owner", None), ("owner@example.com", None), ("", None), ("a/b", None),
])
def test_local_user_names(given, want):
    assert checks.local_user(given, computer="PC1") == want


def test_check_pc_rules():
    def logon(result):
        return lambda u, p: result
    assert checks.check_pc("owner", "pw", logon=logon((True, 0)), computer="PC1") == (True, "owner")
    assert checks.check_pc("owner", "x", logon=logon((False, 1326)), computer="PC1") == (False, "owner")
    # 비밀번호 없는 계정: 정책이 1327 로 막음 → 빈 입력일 때만 통과
    assert checks.check_pc("guest", "", logon=logon((False, 1327)), computer="PC1") == (True, "guest")
    assert checks.check_pc("guest", "x", logon=logon((False, 1327)), computer="PC1")[0] is False
    assert checks.check_pc("off", "", logon=logon((False, 1331)), computer="PC1")[0] is False
    assert checks.check_pc("lock", "pw", logon=logon((False, 1909)), computer="PC1")[0] is False
    seen = []
    assert checks.check_pc("DOM\\owner", "pw", logon=lambda u, p: seen.append(u) or (True, 0),
                           computer="PC1") == (False, "")
    assert seen == []                                            # 다른 도메인은 묻지도 않음


# ---------------------------------------------------------------------------
# 서버 끝까지(127.0.0.1, 기기 판정만 주입)
# ---------------------------------------------------------------------------
@pytest.fixture()
def srv():
    device = {"r": checks.DeviceResult(True, "127.0.0.1", name="my-phone")}
    s = make_server("127.0.0.1", 0, label="server-pc (127.0.0.1:0)", gatekeeper=Gatekeeper(),
                    device_check=lambda ip, fresh: device["r"],
                    student_check=lambda i, p: (i.strip(), p) == ("20231234", "secret-pw-1"),
                    pc_check=lambda u, p: (u == "owner" and p == "", u))
    t = threading.Thread(target=s.serve_forever, daemon=True)
    t.start()
    s.device = device
    yield s
    s.shutdown()
    s.server_close()


class Client:
    def __init__(self, port: int) -> None:
        self.port, self.cookie = port, ""

    def req(self, method, path, body=None, *, origin=True, ctype="application/json"):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {}
        if self.cookie:
            h["Cookie"] = self.cookie
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = ctype
            if origin:
                h["Origin"] = origin if isinstance(origin, str) else f"http://127.0.0.1:{self.port}"
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        raw = r.read()
        sc = r.getheader("Set-Cookie")
        if sc:
            self.cookie = sc.split(";")[0]
        r.body = raw
        r.json = json.loads(raw) if r.getheader("Content-Type", "").startswith("application/json") else None
        return r


def test_full_gate_flow(srv, caplog):
    caplog.set_level(logging.DEBUG)
    c = Client(srv.server_address[1])
    r = c.req("GET", "/")
    assert r.status == 200 and b"/static/gate.js" in r.body
    assert "default-src 'self'" in r.getheader("Content-Security-Policy")
    assert r.getheader("X-Frame-Options") == "DENY" and r.getheader("Cache-Control") == "no-store"
    assert c.req("GET", "/static/tokens.css").status == 200
    assert c.req("GET", "/static/../server.py").status == 400                 # 웹이 정규화에서 먼저 거절

    r = c.req("GET", "/api/gate")
    assert r.json["step"] == "student" and r.json["device"]["name"] == "my-phone"
    assert "HttpOnly" in (r.getheader("Set-Cookie") or "") and "SameSite=Strict" in r.getheader("Set-Cookie")
    assert c.req("GET", "/alfred").status == 303                  # done 전에는 게이트로

    assert c.req("POST", "/api/gate/pc", {"user": "owner", "password": ""}).status == 409
    r = c.req("POST", "/api/gate/student", {"id": "20231234", "password": "wrong-pw-9"})
    assert r.status == 401 and r.json["error"] == "wrong" and r.json["left"] == gate.MAX_FAILS - 1
    r = c.req("POST", "/api/gate/student", {"id": "20231234", "password": "secret-pw-1"})
    assert r.status == 200 and r.json["step"] == "pc" and r.json["student"] == "20231234"
    r = c.req("POST", "/api/gate/pc", {"user": "owner", "password": ""})
    assert r.status == 200 and r.json["step"] == "done" and r.json["pc_user"] == "owner"
    r = c.req("GET", "/alfred")
    assert r.status == 200 and b"/static/alfred.js" in r.body

    r = c.req("POST", "/api/gate/logout", {})
    assert r.json["step"] == "student"
    assert c.req("GET", "/alfred").status == 303
    assert "secret-pw-1" not in caplog.text and "wrong-pw-9" not in caplog.text


def test_post_needs_json_and_same_origin(srv):
    c = Client(srv.server_address[1])
    c.req("GET", "/api/gate")
    body = {"id": "20231234", "password": "secret-pw-1"}
    assert c.req("POST", "/api/gate/student", body, origin=False).status == 400
    assert c.req("POST", "/api/gate/student", body, origin="http://evil.example").status == 400
    assert c.req("POST", "/api/gate/student", body, ctype="text/plain").status == 400


def test_lock_and_device_gate(srv):
    c = Client(srv.server_address[1])
    c.req("GET", "/api/gate")
    for _ in range(gate.MAX_FAILS - 1):
        assert c.req("POST", "/api/gate/student", {"id": "x", "password": "y"}).status == 401
    r = c.req("POST", "/api/gate/student", {"id": "x", "password": "y"})
    assert r.status == 423 and r.json["retry_after"] == gate.LOCK_SEC
    r = c.req("POST", "/api/gate/student", {"id": "20231234", "password": "secret-pw-1"})
    assert r.status == 423                                       # 잠긴 동안은 맞아도 안 됨

    srv.device["r"] = checks.DeviceResult(False, "127.0.0.1", reason="unknown_device")
    r = c.req("GET", "/api/gate")
    assert r.json["step"] == "device" and r.json["device"] == {"ok": False, "ip": "127.0.0.1",
                                                               "reason": "unknown_device"}
    assert c.req("POST", "/api/gate/student", {"id": "a", "password": "b"}).status == 403


# ---------------------------------------------------------------------------
# 링크 게시
# ---------------------------------------------------------------------------
def test_merge_description_keeps_other_text():
    url = "http://100.64.0.1:8765"
    assert link.merge_description("", url) == f"관리 서버: {url}"
    assert link.merge_description("강의 녹화", url) == f"강의 녹화 · 관리 서버: {url}"
    once = link.merge_description("강의 녹화", url)
    assert link.merge_description(once, "http://100.64.0.9:8765") == "강의 녹화 · 관리 서버: http://100.64.0.9:8765"
    long = link.merge_description("가" * 500, url)
    assert len(long) <= link.MAX_DESC and long.endswith(f"관리 서버: {url}")


class FakeTransport:
    def __init__(self, desc: str | None = "", fail: bool = False) -> None:
        self.desc, self.fail, self.patches = desc, fail, []

    def get_json(self, path):
        if self.fail:
            raise RuntimeError("network")
        assert path == "/repos/o/r"
        return {"description": self.desc}

    def patch(self, path, payload):
        self.patches.append(payload)


def test_publish_only_patches_when_changed():
    url = "http://100.64.0.1:8765"
    t = FakeTransport("녹화")
    assert link.publish(url, "o", "r", transport=t, dry_run=True)[0] and t.patches == []
    assert link.publish(url, "o", "r", transport=t) == (True, f"녹화 · 관리 서버: {url}")
    t2 = FakeTransport(f"녹화 · 관리 서버: {url}")
    assert link.publish(url, "o", "r", transport=t2) == (False, "이미 최신") and t2.patches == []
    assert link.publish(url, "o", "r", transport=FakeTransport(fail=True))[0] is False
    assert link.publish(url, "", "r")[0] is False
    assert link.server_url("100.64.0.1", 8765, https=True, dns_name="pc.tail0.ts.net") == "https://pc.tail0.ts.net:8765"


@pytest.mark.parametrize(("spec", "want"), [
    ("", ("me", "uploads")), ("  ", ("me", "uploads")), ("org/admin.repo-1", ("org", "admin.repo-1")),
    ("uploads", ("", "")), ("a/b/c", ("", "")), ("a/", ("", "")), ("a/..", ("", "")), ("a/b?x", ("", "")),
    ("https://github.com/a/b", ("", "")),
])
def test_admin_repo_is_its_own_setting_and_never_falls_back_on_a_typo(spec, want):
    from syncnote.admin_server.server import admin_repo
    d = {"github.owner": "me", "github.repo": "uploads", "admin_server.repo": spec}
    assert admin_repo(d) == want


def test_no_repository_name_is_written_in_the_admin_server_code():
    from pathlib import Path

    from syncnote.admin_server import server
    for f in Path(server.__file__).parent.rglob("*"):
        if f.suffix in (".py", ".js", ".html"):
            assert "seongbin45" not in f.read_text(encoding="utf-8").lower(), f.name


def test_disabled_server_exits_quietly():
    from syncnote.admin_server import server

    class Cfg:
        def get(self, k, d=None):
            return {"enabled": False} if k == "admin_server" else d
    assert server.run(Cfg()) == 0


# ---------------------------------------------------------------------------
# 관리 화면 — 요청마다 재확인 · 승인 코드 · 작업 · 시간표
# ---------------------------------------------------------------------------


class FakeGitHub:
    """보안 권고 API 흉내. admin=False 면 초안을 못 만들고 보고만 됨."""

    def __init__(self, *, admin=True, enabled=False):
        self.admin, self.enabled, self.items, self.calls, self.down = admin, enabled, [], [], False

    def _log(self, *a):
        if self.down:
            raise RuntimeError("offline")
        self.calls.append(a)

    def get_json(self, path):
        self._log("GET", path)
        if path.endswith("private-vulnerability-reporting"):
            return {"enabled": self.enabled}
        if "?state=" in path:
            state = path.split("?state=")[1].split("&")[0]
            return [a for a in self.items if a["state"] == state]
        return next((a for a in self.items if a["ghsa_id"] == path.rsplit("/", 1)[1]), None)

    def put(self, path, payload):
        self._log("PUT", path)
        self.enabled = True

    def post(self, path, payload):
        self._log("POST", path)
        if not path.endswith("/reports") and not self.admin:
            raise RuntimeError("403")
        n = len(self.items) + 1
        a = {**payload, "ghsa_id": f"GHSA-{n}", "state": "triage" if path.endswith("/reports") else "draft",
             "html_url": f"https://github.com/o/r/security/advisories/GHSA-{n}"}
        self.items.append(a)
        return dict(a)

    def patch(self, path, payload):
        self._log("PATCH", path)
        a = next(a for a in self.items if a["ghsa_id"] == path.rsplit("/", 1)[1])
        a.update(payload)
        return dict(a)

    @property
    def code(self):
        return self.items[-1]["description"].splitlines()[0].removeprefix("# ")


TOKEN, SERVER_TOKEN = "ghp_" + "a" * 36, "ghp_" + "s" * 36


class FakeApi:
    """GET /user · /repos/o/r 흉내."""

    def __init__(self):
        self.user = {"id": 7, "login": "owner"}
        self.repo = {"full_name": "o/r", "owner": {"id": 7, "type": "User"}, "permissions": {"admin": True, "push": True}}
        self.scopes, self.expires, self.status, self.calls = "repo, workflow", True, {}, []

    def __call__(self, path, token):
        self.calls.append(path)
        kind = "user" if path == "/user" else "repo"
        if self.status.get(kind) == "down":
            raise RuntimeError(f"offline {token}")
        head = {"x-oauth-scopes": self.scopes}
        if self.expires:
            head["github-authentication-token-expiration"] = "2026-12-27 00:00:00 UTC"
        return self.status.get(kind, 200), head, getattr(self, kind)


def approved(c, web, send):
    """send() 가 403(승인 필요) → 코드를 받아 넣고 → 같은 요청을 다시 보낸 결과(승인은 그 작업 한 번에만)."""
    r = send()
    assert r.status == 403 and r.json["error"] == "approve", (r.status, r.json)
    assert c.req("POST", "/api/approve/request", {}).status == 200
    assert c.req("POST", "/api/approve", {"code": web.x["gh"].code}).status == 200
    return send()


TOML = """[general]
machine_label = "keep-me"

[[recording.timetable]]
name = "수학"
day = "mon"
start = "09:00"
end = "10:30"
"""


@pytest.fixture()
def web(tmp_path):
    import sys

    cfg = tmp_path / "config.toml"
    cfg.write_text(TOML, encoding="utf-8")
    session = tmp_path / "alfred_session.json"
    device = {"r": checks.DeviceResult(True, "127.0.0.1", name="my-phone")}
    audit = Audit(tmp_path / "audit.jsonl")
    calls = []

    def popen(argv, **kw):                                      # 진짜 작업 대신 짧은 파이썬
        import subprocess
        calls.append(argv)
        code = "print('token=abc123 C:/Users/someone/x')"
        if "doctor" in argv:
            code = "import time;print('go',flush=True);time.sleep(30)"
        return subprocess.Popen([sys.executable, "-c", code], **kw)

    runner = apps.AlfredRunner(lambda: apps.AlfredContext(session, "o/r", True), popen=popen, audit=audit.add)
    gh, api, revoked, slow = FakeGitHub(), FakeApi(), [], []
    gk = Gatekeeper()
    s = make_server("127.0.0.1", 0, label="server-pc", gatekeeper=gk, device_check=lambda ip, fresh: device["r"],
                    student_check=lambda i, p: p == "pw", pc_check=lambda u, p: (p == "", u),
                    alfred=runner, timetable=apps.TimetableStore(lambda: cfg),
                    approval=report.ReportCode("o", "r", transport=lambda: gh), audit=audit,
                    token_check=lambda t, o, r: owner_token.verify(t, o, r, http=api, server_token=lambda: SERVER_TOKEN),
                    token_revoke=lambda t: [f() for f in slow] and None or revoked.append(t) or owner_token.REVOKED)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    s.x = {"device": device, "cfg": cfg, "session": session, "calls": calls, "gh": gh, "api": api, "revoked": revoked, "slow": slow, "gk": gk,
           "audit": audit, "runner": runner}
    yield s
    runner.stop()
    s.shutdown()
    s.server_close()


def enter(s) -> Client:
    c = Client(s.server_address[1])
    c.req("GET", "/api/gate")
    c.req("POST", "/api/gate/student", {"id": "1", "password": "pw"})
    before = c.cookie
    assert c.req("POST", "/api/gate/pc", {"user": "owner", "password": ""}).json["step"] == "done"
    assert c.cookie != before                                    # 통과하면 쿠키 값이 바뀜(세션 고정 방지)
    return c


def settle(c, n=100):
    import time
    for _ in range(n):
        r = c.req("GET", "/api/alfred?poll")
        if not r.json["running"]:
            return r.json
        time.sleep(0.05)
    raise AssertionError("작업이 끝나지 않음")


def run(c, action, **opts):
    return c.req("POST", "/api/alfred/run", {"action": action, "opts": opts})


def test_every_api_needs_the_gate_and_rechecks_device(web):
    from syncnote.admin_server import core
    c = Client(web.server_address[1])
    c.req("GET", "/api/gate")
    for p in core.API_GET:
        assert c.req("GET", p).status == 401
    for p in core.API_POST:
        assert c.req("POST", p, {}).status == 401
    assert web.x["calls"] == [] and web.x["cfg"].read_text(encoding="utf-8") == TOML
    c = enter(web)
    assert c.req("GET", "/api/overview").status == 200
    for p in core.API_POST:
        assert c.req("POST", p, {}, origin="http://evil.example").status == 400
    web.x["device"]["r"] = checks.DeviceResult(False, "127.0.0.1", reason="unknown_device")
    assert c.req("GET", "/api/overview").status == 401            # 기기가 목록에서 빠지면 바로 끊김
    web.x["device"]["r"] = checks.DeviceResult(True, "127.0.0.1", name="my-phone")
    assert c.req("GET", "/api/overview").status == 401            # 돌아와도 처음부터


def test_risky_actions_need_a_code_from_the_private_report(web):
    c, gh = enter(web), web.x["gh"]
    assert c.req("POST", "/api/approve/request", {}).status == 409           # 막힌 작업이 없으면 보내지 않음
    for action, opts in (("login", {}), ("secret", {}), ("cloud", {"dry_run": False}), ("cloud", {}),
                         ("cloud", {"dry_run": "true"}), ("upload", {})):
        assert run(c, action, **opts).status == 403, action
    assert run(c, "nope").status == 404                                       # 틀린 요청은 승인을 묻기 전에 거절
    assert web.x["calls"] == [] and gh.calls == []
    r = run(c, "secret")
    assert r.json["summary"] == "시크릿 업로드" and len(r.json["check"]) == 8
    assert c.req("POST", "/api/approve/request", {"what": "가짜 설명"}).status == 400   # 모르는 키는 거절
    r = c.req("POST", "/api/approve/request", {})
    code = gh.code
    assert r.status == 200 and r.json["url"].startswith("https://github.com/") and code not in json.dumps(r.json)
    assert gh.enabled and len(gh.items) == 1 and gh.items[0]["state"] == "draft"
    assert "시크릿 업로드" in gh.items[0]["description"] and "my-phone" in gh.items[0]["description"]
    assert "가짜" not in gh.items[0]["description"]
    wrong = f"{(int(code) + 1) % 10 ** 8:08d}"
    for bad in (wrong, "", f"{code[:4]}-{code[4:]}", "１" * 8):               # 다듬지 않고 그대로 비교
        if bad == wrong:
            assert c.req("POST", "/api/approve", {"code": bad}).json["left"] == gate.MAX_FAILS - 1
        else:
            assert c.req("POST", "/api/approve", {"code": bad}).status == 401
    other = enter(web)
    assert other.req("POST", "/api/approve", {"code": code}).status == 410    # 다른 세션 것으로는 안 됨
    assert c.req("POST", "/api/approve", {"code": code}).status == 200
    assert c.req("POST", "/api/approve", {"code": code}).status == 410        # 한 번뿐
    assert run(c, "cloud", dry_run=False, minutes=3).status == 403            # 승인은 그 작업(시크릿) 하나에만
    assert approved(c, web, lambda: run(c, "cloud", dry_run=False, minutes=3)).status == 202
    assert web.x["calls"][-1][-3:] == ["minutes=3", "-f", "dry_run=false"]
    settle(c)
    assert run(c, "cloud", dry_run=False, minutes=3).status == 403            # 같은 작업도 한 번 쓰면 다시 승인
    assert code not in web.x["audit"].path.read_text(encoding="utf-8")


def test_code_fails_closed_when_github_is_unreachable(web):
    c = enter(web)
    web.x["gh"].down = True
    run(c, "login")
    r = c.req("POST", "/api/approve/request", {})
    assert r.status == 502 and "offline" not in r.json["message"]
    assert c.req("POST", "/api/approve", {"code": "00000000"}).status == 410
    assert run(c, "login").status == 403 and web.x["calls"] == []


def test_owner_token_only_when_the_code_cannot_be_sent(web):
    c, gh, api = enter(web), web.x["gh"], web.x["api"]
    run(c, "login")
    assert c.req("POST", "/api/approve/token", {"token": TOKEN}).status == 409 and api.calls == []
    assert c.req("POST", "/api/approve/request", {}).status == 200
    assert c.req("POST", "/api/approve/token", {"token": TOKEN}).status == 409          # 코드가 올라갔으면 닫힘
    gh.down = True
    c2 = enter(web)
    run(c2, "secret")
    r = c2.req("POST", "/api/approve/request", {})
    assert r.status == 502 and r.json["token"] and (r.json["owner"], r.json["repo"]) == ("o", "r")
    assert c.req("POST", "/api/approve/token", {"token": TOKEN}).status == 409          # 세션마다 따로
    r = c2.req("POST", "/api/approve/token", {"token": f" {TOKEN}\n"})
    assert r.status == 200 and r.json == {"approved": r.json["approved"], "login": "owner", "expires": True,
                                          "revoked": "revoked"}
    assert api.calls == ["/user", "/repos/o/r"] and web.x["revoked"] == [TOKEN]           # 인증에 쓴 토큰은 자동 폐기
    assert c2.req("POST", "/api/approve/token", {"token": TOKEN}).status == 409          # 한 번뿐
    assert run(c2, "cloud", dry_run=False).status == 403                                 # 승인은 막혔던 작업(시크릿)에만
    assert run(c2, "secret").json["error"] == "no_session"                               # 승인 통과 → 작업 자체의 검사
    assert run(c2, "secret").status == 403                                               # 한 번 썼으면 다시 승인
    everything = web.x["audit"].path.read_text(encoding="utf-8") + str(web.x["gk"]._sessions) + str(vars(web.x["runner"]))
    assert TOKEN not in everything and "owner 확인" in everything


def test_wrong_owner_tokens_lock_but_network_errors_do_not(web):
    c, api = enter(web), web.x["api"]
    web.x["gh"].down = True
    run(c, "login")
    c.req("POST", "/api/approve/request", {})
    api.status["user"] = "down"
    for _ in range(gate.MAX_FAILS + 1):
        r = c.req("POST", "/api/approve/token", {"token": TOKEN})
        assert r.status == 422 and TOKEN not in r.json["message"]
    api.status["user"] = 401
    for _ in range(gate.MAX_FAILS - 1):
        assert c.req("POST", "/api/approve/token", {"token": TOKEN}).status == 422
    assert c.req("POST", "/api/approve/token", {"token": TOKEN}).status == 423
    assert run(c, "login").status == 403


@pytest.mark.parametrize("change", [
    {"scopes": "repo"}, {"scopes": "workflow"}, {"scopes": ""}, {"scopes": "public_repo, workflow"},
    {"user": {"id": 8, "login": "owner"}}, {"user": {}}, {"user": {"login": "owner"}},
    {"repo": {"full_name": "o/r", "owner": {"id": 7, "type": "User"}, "permissions": {"admin": False, "push": True}}},
    {"repo": {"full_name": "o/r", "owner": {"id": 7, "type": "User"}}},
    {"repo": {"full_name": "x/r", "owner": {"id": 7, "type": "User"}, "permissions": {"admin": True, "push": True}}},
    {"repo": {"full_name": "o/r", "owner": {"id": 9, "type": "Organization"}, "permissions": {"push": True}}},
    {"status": {"repo": 404}}, {"status": {"repo": 301}}, {"status": {"user": 403}}])
def test_owner_token_cross_checks(change):
    api = FakeApi()
    for k, v in change.items():
        setattr(api, k, v)
    with pytest.raises(owner_token.TokenError):
        owner_token.verify(TOKEN, "o", "r", http=api, server_token=lambda: "")


def test_failed_owner_token_is_not_revoked(web):
    c = enter(web)
    web.x["gh"].down = True
    run(c, "login")
    c.req("POST", "/api/approve/request", {})
    web.x["api"].user = {"id": 8, "login": "someone"}
    r = c.req("POST", "/api/approve/token", {"token": TOKEN})
    assert r.status == 422 and r.json["alive"] is True                                   # 직접 지우라고 안내
    assert web.x["revoked"] == []                                                        # 남의 토큰일 수 있음


def test_dead_or_server_tokens_are_not_called_alive():
    api = FakeApi()
    api.status["user"] = 401
    for tok, mine in ((TOKEN, ""), (TOKEN, TOKEN), ("nope", "")):
        with pytest.raises(owner_token.TokenError) as e:
            owner_token.verify(tok, "o", "r", http=api, server_token=lambda mine=mine: mine)
        assert e.value.alive is False


def test_waiting_for_revocation_does_not_shorten_the_approval(web):
    c, gk = enter(web), web.x["gk"]
    web.x["gh"].down = True
    run(c, "login")
    c.req("POST", "/api/approve/request", {})
    real, off = gk.now, [0]
    gk.now = lambda: real() + off[0]
    web.x["slow"].append(lambda: off.__setitem__(0, 90))
    r = c.req("POST", "/api/approve/token", {"token": TOKEN})
    assert r.status == 200 and r.json["approved"] >= gate.APPROVE_SEC - 5


def test_revoke_confirms_with_github_and_never_raises():
    posts, sleeps = [], []
    seq = iter([200, 200, 401])
    got = owner_token.revoke(TOKEN, post=lambda t: posts.append(t) or 202,
                             http=lambda p, t: (next(seq), {}, {}), sleep=sleeps.append)
    assert got == owner_token.REVOKED and posts == [TOKEN] and len(sleeps) == 2
    assert owner_token.revoke(TOKEN, post=lambda t: 202, http=lambda p, t: (200, {}, {}),
                              sleep=lambda s: None) == owner_token.REQUESTED
    assert owner_token.revoke(TOKEN, post=lambda t: 422, http=lambda p, t: (200, {}, {})) == owner_token.FAILED

    def boom(t):
        raise RuntimeError(f"offline {t}")
    assert owner_token.revoke(TOKEN, post=boom, http=lambda p, t: (200, {}, {}), sleep=lambda s: None) == owner_token.FAILED
    # 답을 못 받았어도 GitHub 가 이미 폐기했으면 폐기된 것
    assert owner_token.revoke(TOKEN, post=boom, http=lambda p, t: (401, {}, {}), sleep=lambda s: None) == owner_token.REVOKED
    for first in (0, 500):                                       # 끊김·GitHub 오류면 한 번 더, 거절(422)이면 그만
        n = []

        def flaky(t, first=first, n=n):
            n.append(t)
            if len(n) == 1 and not first:
                raise RuntimeError("reset")
            return first if len(n) == 1 else 202
        assert owner_token.revoke(TOKEN, post=flaky, http=lambda p, t: (401, {}, {}), sleep=lambda s: None) == "revoked"
        assert len(n) == 2
    n = []
    owner_token.revoke(TOKEN, post=lambda t: n.append(t) or 422, http=lambda p, t: (200, {}, {}))
    assert len(n) == 1

    def down(p, t):
        raise RuntimeError(f"offline {t}")
    assert owner_token.revoke(TOKEN, post=lambda t: 202, http=down, sleep=lambda s: None) == owner_token.REQUESTED


class MovedApi(FakeApi):
    """config 의 옛 이름 → 301 + /repositories/<번호>."""

    def __init__(self, url="https://api.github.com/repositories/42", new_id=42):
        super().__init__()
        self.url, self.repo = url, {**self.repo, "id": new_id, "full_name": "owner/New-Name"}

    def __call__(self, path, token):
        if path == "/repos/o/r":
            self.calls.append(path)
            return 301, {"x-oauth-scopes": self.scopes}, {"message": "Moved Permanently", "url": self.url}
        return super().__call__(path, token)


def test_owner_token_follows_a_moved_repository_once():
    api = MovedApi()
    assert owner_token.verify(TOKEN, "o", "r", http=api, server_token=lambda: "").login == "owner"
    assert api.calls == ["/user", "/repos/o/r", "/repositories/42"]
    for bad in (MovedApi(url="https://evil.example/repositories/42"), MovedApi(new_id=43)):
        with pytest.raises(owner_token.TokenError):
            owner_token.verify(TOKEN, "o", "r", http=bad, server_token=lambda: "")


def test_owner_token_accepts_org_admin_and_rejects_bad_kinds():
    api = FakeApi()
    api.repo = {"full_name": "O/r", "owner": {"id": 9, "type": "Organization"}, "permissions": {"admin": True, "push": True}}
    api.expires = False
    assert owner_token.verify(TOKEN, "o", "r", http=api, server_token=lambda: "") == owner_token.Owner("owner", False)
    api.calls.clear()
    for bad in ("", "github_pat_" + "a" * 60, "gho_" + "a" * 36, TOKEN + "\nX", SERVER_TOKEN):
        with pytest.raises(owner_token.TokenError):
            owner_token.verify(bad, "o", "r", http=api, server_token=lambda: SERVER_TOKEN)
    assert api.calls == []                                                              # 모양이 틀리면 보내지도 않음


def _send(rc, key="s"):
    return rc.send(key, what="시간표 저장", device="d", ip="1")


def test_report_reuses_one_private_advisory_and_never_a_public_one():
    clock, gh = Clock(), FakeGitHub(enabled=True)
    rc = report.ReportCode("o", "r", transport=lambda: gh, now=clock)
    _send(rc)
    first = gh.code
    _send(rc)
    assert gh.code == first                                        # 30초 안에는 같은 코드
    clock.t += report.RESEND_SEC
    _send(rc)
    assert gh.code != first and len(gh.items) == 1 and not any(c[0] == "PUT" for c in gh.calls)
    assert not rc.check("s", first)
    clock.t += report.TTL_SEC
    assert not rc.waiting("s") and not rc.check("s", gh.code)           # 10분 지나면 끝
    gh.items[0]["state"], before = "published", gh.items[0]["description"]
    _send(report.ReportCode("o", "r", transport=lambda: gh, now=clock))
    _send(rc)
    assert gh.items[0]["description"] == before and gh.items[1]["state"] == "draft" and len(gh.items) == 2


def test_report_drops_code_if_answer_is_not_private():
    gh = FakeGitHub()
    real = gh.post
    gh.post = lambda p, b: {**real(p, b), "state": "published"}
    rc = report.ReportCode("o", "r", transport=lambda: gh)
    with pytest.raises(report.ReportError):
        _send(rc)
    assert not rc.waiting("s") and not rc.check("s", gh.code)


def test_report_without_admin_uses_vulnerability_report_and_without_token_fails():
    gh = FakeGitHub(admin=False)
    _send(report.ReportCode("o", "r", transport=lambda: gh))
    assert gh.items[0]["state"] == "triage" and gh.calls[-1][1].endswith("/security-advisories/reports")
    for rc in (report.ReportCode("o", "r", transport=lambda: None), report.ReportCode("", "")):
        with pytest.raises(report.ReportError):
            _send(rc)


def test_code_dies_after_five_wrong_tries_and_is_cleared_after_use():
    import time
    gh = FakeGitHub()
    rc = report.ReportCode("o", "r", transport=lambda: gh)
    _send(rc)
    code = gh.code
    for _ in range(report.MAX_TRIES):
        assert not rc.check("s", "x")
    assert not rc.check("s", code)
    for _ in range(100):
        if gh.items[0]["description"] == report.SPENT:
            break
        time.sleep(0.02)
    assert gh.items[0]["description"] == report.SPENT


def test_approval_expires():
    clock = Clock()
    g = Gatekeeper(now=clock)
    s = g.session(None, "ip")
    g.approve(s)
    assert g.approved(s) == gate.APPROVE_SEC
    clock.t += gate.APPROVE_SEC
    assert g.approved(s) == 0


def test_polling_does_not_keep_session_alive():
    clock = Clock()
    g = Gatekeeper(idle_sec=60, now=clock)
    s = g.session(None, "ip")
    for _ in range(3):
        clock.t += 25
        cur = g.session(s.sid, "ip", touch=False)
    assert cur.sid != s.sid


def test_secret_needs_verified_and_unchanged_session(web):
    c = enter(web)
    assert run(c, "verify").json["error"] == "no_session"
    web.x["session"].write_text("{}", encoding="utf-8")
    assert approved(c, web, lambda: run(c, "secret")).json["error"] == "not_verified"
    assert run(c, "verify", expect_account="attacker").status == 202
    assert "--require" in web.x["calls"][-1] and "attacker" not in web.x["calls"][-1]
    st = settle(c)
    assert st["verified"] and st["next"] == 3 and st["done"] == [1, 2]
    text = "\n".join(c.req("GET", "/api/alfred").json["log"])
    assert "abc123" not in text and "someone" not in text         # 로그는 가려서 보냄
    web.x["session"].write_text('{"other": 1}', encoding="utf-8")                   # 다른 세션으로 바뀜 → 점검 무효
    assert not c.req("GET", "/api/alfred").json["verified"]
    assert approved(c, web, lambda: run(c, "secret")).json["error"] == "not_verified"


def test_run_validates_one_at_a_time_and_stops(web):
    c = enter(web)
    for bad in ("--state", "../../x", "a/b", "", 3, "x" * 60):          # 틀린 인자는 승인을 묻기 전에 400
        assert run(c, "login", profile=bad).status == 400, bad
    for bad in (0, 9999, "45", True):
        assert run(c, "login", wait=bad).status == 400, bad
    assert web.x["calls"] == []
    assert run(c, "doctor").status == 202
    assert run(c, "verify").json["error"] == "busy"
    c.req("POST", "/api/alfred/stop", {})
    assert settle(c)["failed"] is None


def test_timetable_save_conflict_and_validation(web):
    c = enter(web)
    d = c.req("GET", "/api/timetable").json
    assert [x["name"] for x in d["courses"]] == ["수학"]
    body = {"courses": d["courses"], "holidays": [{"day": "2026-12-28", "name": "쉼"}], "base": d["base"]}
    assert c.req("POST", "/api/timetable", body).status == 403
    evil = {**d["courses"][0], "name": 'x"\n[admin_server]\nenabled = false'}
    assert c.req("POST", "/api/timetable", {**body, "courses": [evil]}).status == 400
    for k, v in (("end", "08:00"), ("days", []), ("days", ["xyz"]), ("color", "red"), ("name", "")):
        assert c.req("POST", "/api/timetable", {**body, "courses": [{**d["courses"][0], k: v}]}).status == 400, k
    r = approved(c, web, lambda: c.req("POST", "/api/timetable", body))
    assert r.status == 200 and r.json["holidays"] == [{"day": "2026-12-28", "name": "쉼"}]
    assert 'machine_label = "keep-me"' in web.x["cfg"].read_text(encoding="utf-8")
    r = approved(c, web, lambda: c.req("POST", "/api/timetable", body))   # 옛 base 로 다시 → 덮어쓰지 않음
    assert r.status == 409 and r.json["error"] == "conflict"


def test_revoke_others_and_audit(web):
    a, b = enter(web), enter(web)
    o = a.req("GET", "/api/overview").json
    assert [s["me"] for s in o["sessions"]] == [True, False]
    assert a.req("POST", "/api/sessions/revoke", {}).json == {"revoked": 1}
    b_page = Client(web.server_address[1])
    b_page.cookie = b.cookie
    assert b_page.req("GET", "/alfred").headers["Location"] == "/?expired"      # 왜 처음부터인지 알려 줌
    assert Client(web.server_address[1]).req("GET", "/alfred").headers["Location"] == "/"
    assert b.req("GET", "/api/overview").status == 401 and a.req("GET", "/api/overview").status == 200
    ev = a.req("GET", "/api/overview").json["events"]
    assert ev[0]["event"] == "다른 접속 끊기" and Audit(web.x["audit"].path).recent(1)[0]["event"] == ev[0]["event"]


def test_static_files_exist_and_have_no_inline_script():
    import re

    from syncnote.admin_server import core
    for name in [*core.STATIC_FILES, *core.APPS.values(), "gate.html"]:
        text = (core.STATIC / name).read_text(encoding="utf-8")
        if name.endswith(".html"):                                # CSP default-src 'self'
            assert not re.search(r"<script(?![^>]*src=)|<style|\sstyle=|\son\w+=", text), name
