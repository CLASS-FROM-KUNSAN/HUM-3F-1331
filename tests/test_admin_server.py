"""상시 관리 서버(Tailscale 망) — 게이트 상태 기계 · 기기/학번/Windows 확인 · 서버 끝까지 · 링크 게시."""

from __future__ import annotations

import http.client
import json
import logging
import threading

import pytest

from syncnote.admin_server import checks, gate, link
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
    assert c.req("GET", "/static/gate.css").status == 200
    assert c.req("GET", "/static/../server.py").status == 404

    r = c.req("GET", "/api/gate")
    assert r.json["step"] == "student" and r.json["device"]["name"] == "my-phone"
    assert "HttpOnly" in (r.getheader("Set-Cookie") or "") and "SameSite=Strict" in r.getheader("Set-Cookie")
    assert c.req("GET", "/alfred").status == 303                  # done 전에는 게이트로

    assert c.req("POST", "/api/gate/pc", {"user": "owner", "password": ""}).status == 409
    r = c.req("POST", "/api/gate/student", {"id": "20231234", "password": "wrong-pw-9"})
    assert r.status == 401 and r.json == {"left": gate.MAX_FAILS - 1}
    r = c.req("POST", "/api/gate/student", {"id": "20231234", "password": "secret-pw-1"})
    assert r.status == 200 and r.json["step"] == "pc" and r.json["student"] == "20231234"
    r = c.req("POST", "/api/gate/pc", {"user": "owner", "password": ""})
    assert r.status == 200 and r.json["step"] == "done" and r.json["pc_user"] == "owner"
    r = c.req("GET", "/alfred")
    assert r.status == 200 and b"alfred_admin.bat" in r.body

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


def test_disabled_server_exits_quietly():
    from syncnote.admin_server import server

    class Cfg:
        def get(self, k, d=None):
            return {"enabled": False} if k == "admin_server" else d
    assert server.run(Cfg()) == 0
