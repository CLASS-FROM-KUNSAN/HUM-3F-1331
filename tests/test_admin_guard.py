"""웹 쪽이 뚫렸다고 가정한 보강(docs/ADMIN_COMPROMISE.md) — 정규화 · 접속 확인 · 전역 상한 · 작업 하나 승인 ·
분리 모드 토큰 · 잠금 · 소유자 명령 · 무결성 · remote-ops admin.* · admin_web_guard.ps1."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from syncnote import remote_ops as R
from syncnote.admin_server import (
    channel,
    checks,
    console,
    control,
    core,
    gate,
    guard,
    owner_token,
    unlock,
    web,
)
from syncnote.admin_server.gate import Gatekeeper

ROOT = Path(__file__).resolve().parents[1]
GUARD_PS1 = ROOT / "scripts" / "admin_web_guard.ps1"
COOKIE = "A" * 43


class Clock:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def make_core(**kw):
    args = {"label": "srv", "gatekeeper": Gatekeeper(),
            "device_check": lambda ip, fresh: checks.DeviceResult(True, ip, name="phone"),
            "student_check": lambda i, p: p == "ok", "pc_check": lambda u, p: (p == "ok", u)}
    return core.Core(**{**args, **kw})


def req(method="GET", target="/", *, cookie="", body="", ip="100.64.0.2", **extra):
    return {"method": method, "target": target, "ip": ip, "cookie": cookie, "body": body, **extra}


def login(c, ip="100.64.0.2", **extra) -> str:
    """세 게이트를 통과한 쿠키."""
    r = c.handle(req(ip=ip, target="/api/gate", **extra))
    sid = r.cookie
    c.handle(req("POST", "/api/gate/student", cookie=sid, ip=ip, body='{"id":"1","password":"ok"}', **extra))
    r = c.handle(req("POST", "/api/gate/pc", cookie=sid, ip=ip, body='{"user":"u","password":"ok"}', **extra))
    assert json.loads(r.body)["step"] == "done"
    return r.cookie


# ---------------------------------------------------------------------------
# 1. 정규화 — 웹과 본체가 같은 함수
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("target,want", [
    ("/", "/"), ("/api/alfred?since=3&poll", "/api/alfred?since=3&poll"), ("/%E2%82%AC", "/%E2%82%AC"),
    ("/static/../x", None), ("/a//b", None), ("/%2e%2e/x", None), ("/a%2fb", None), ("/x/", None),
    ("/a b", None), ("/%zz", None), ("x", None), ("/" + "a" * 3000, None)])
def test_normalize_target(target, want):
    assert web.normalize_target(target) == want


def test_normalize_cookie_and_depth():
    assert web.normalize_cookie(COOKIE) == COOKIE and web.normalize_cookie("short") == ""
    assert web.json_depth_ok('{"courses":[{"days":["mon"]}]}')                   # 시간표 모양(깊이 5)은 통과
    assert not web.json_depth_ok("[1]") and not web.json_depth_ok("{" + '"a":' * 0 + "}x")
    assert not web.json_depth_ok(json.dumps({"a": [[[[[[1]]]]]]}))


def test_real_web_never_forwards_what_the_core_would_lock_on():
    """정상 web.py 를 지나서는 확실한 침해 신호가 생기지 않음(아무 기기나 잠금을 일으키지 못하게)."""
    import http.client

    seen = []

    def forward(r):
        seen.append(r)
        return {"status": 200, "type": "text/plain", "body": b"ok"}
    srv = web.make_http("127.0.0.1", 0, forward)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    for path in ("/static/../x", "/a//b", "/%2e%2e/", "/x/"):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", path, headers={"Cookie": "sn_admin=evil"})
        assert conn.getresponse().status == 400
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", "/api/gate", headers={"Cookie": "sn_admin=evil"})
    assert conn.getresponse().status == 200
    srv.shutdown()
    assert len(seen) == 1 and core._normalize(seen[0], split=False) == ""      # 깨진 쿠키는 빈 값으로
    assert seen[0]["cookie"] == "" and isinstance(seen[0]["port"], int) and seen[0]["local"].endswith(f":{port}")


# ---------------------------------------------------------------------------
# 2. 접속 확인(Windows 연결표)
# ---------------------------------------------------------------------------
def test_conn_check_reasons():
    conns = {("100.64.0.1", 8765, "100.64.0.2", 5555): 42}
    owner = lambda h, p, ip, port: conns.get((h, p, ip, port))  # noqa: E731
    paths = {42: r"C:\Program Files\sync-note-web\.python\python\python.exe", 7: r"C:\evil.exe"}
    chk = core.make_conn_check("100.64.0.1", 8765, paths[42], owner=owner, path_of=lambda pid: paths.get(pid, ""))
    good = req(port=5555, local="100.64.0.1:8765")
    assert chk(good, 42) is None
    assert chk({**good, "local": "100.64.0.1:9999"}, 42) == "local_mismatch"
    assert chk(good, None) == "peer_unknown"
    assert chk({**good, "ip": "100.64.0.9"}, 42) == "ip_not_connected"                # 웹이 꾸민 IP
    assert chk(good, 43) == "conn_not_web"
    conns[("100.64.0.1", 8765, "100.64.0.2", 5555)] = 7
    assert chk(good, 7) == "peer_not_web"
    conns[("100.64.0.1", 8765, "100.64.0.2", 5555)] = 8
    assert chk(good, 8) is None                                                     # 경로를 못 읽으면 잠그지 않음


def test_split_core_locks_when_the_web_forges_an_ip():
    calls = []
    c = make_core(split=True, conn_check=lambda r, pid: {"100.64.0.2": None, "100.64.0.4": "ip_not_connected"}.get(
        r["ip"], "conn_not_web"),
                  on_lockdown=lambda r, d: calls.append(r))
    extra = {"port": 1, "local": "100.64.0.1:8765"}
    assert c.handle(req(**extra), peer_pid=1).status == 200
    assert c.handle(req(ip="100.64.0.4", **extra), peer_pid=1).status == 503          # 폰이 끊긴 것일 수 있음: 그 요청만 거절
    assert c.control.active() is None and c.handle(req(**extra), peer_pid=1).status == 200
    assert c.handle(req(ip="100.64.0.3", **extra), peer_pid=1).status == 503
    assert c.control.active()["reason"] == "conn_not_web"
    assert c.handle(req(**extra), peer_pid=1).status == 503                          # 잠긴 뒤에는 모두 거절
    assert c.handle(req(ip="192.168.0.5", **extra)).status == 503


def test_split_core_needs_port_and_tailnet_ip():
    for bad in (req(ip="192.168.0.5", port=1, local="a:1"), req()):
        c = make_core(split=True)
        assert c.handle(bad).status == 503 and c.control.active()


def test_tcptable_finds_this_process_on_windows():
    if os.name != "nt":
        pytest.skip("Windows 전용")
    import socket

    from syncnote.admin_server import tcptable
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    cli = socket.create_connection(srv.getsockname())
    a, _ = srv.accept()
    (lh, lp), (ch, cp) = srv.getsockname(), cli.getsockname()
    assert tcptable.owner(lh, lp, ch, cp) == os.getpid()
    assert tcptable.owner(lh, lp, "100.64.0.9", cp) is None
    assert Path(tcptable.process_path(os.getpid())).name.lower().startswith("python")
    for s in (a, cli, srv):
        s.close()


def test_channel_tells_the_core_who_connected():
    if os.name != "nt":
        pytest.skip("Windows 전용(연결표)")
    seen = []

    def handle(r, peer_pid=None):
        seen.append(peer_pid)
        return core.Reply(200, b"ok", "text/plain")
    ch = channel.Channel(handle)
    ch.start()
    web.ChannelClient(ch.port, ch.key)(req())
    old = ch.key
    ch.rotate()
    with pytest.raises(web.CoreDown):                                               # 예전 열쇠로는 못 붙음
        web.ChannelClient(ch.port, old)(req())
    ch.close()
    assert seen == [os.getpid()]


# ---------------------------------------------------------------------------
# 3. 전역 실패 상한
# ---------------------------------------------------------------------------
def test_global_cap_stops_ip_rotation():
    clock, hits = Clock(), []
    g = Gatekeeper(now=clock)
    g.on_global_lock = hits.append
    for k in range(gate.GLOBAL_CAP["student"]):
        g.fail(f"100.64.0.{k}", "student")
    assert g.locked("100.64.9.9", "student") > 0                                     # 처음 보는 IP 도 잠김
    assert g.locked("100.64.9.9", "pc") == 0
    clock.t += gate.GLOBAL_WINDOW
    assert g.locked("100.64.9.9", "student") == 0
    for _ in range(50):
        if hits:
            break
        threading.Event().wait(0.01)
    assert hits == ["student"]


# ---------------------------------------------------------------------------
# 4. 승인은 작업 하나
# ---------------------------------------------------------------------------
def test_digest_is_canonical_and_specific():
    a = core.digest_of("/api/timetable", {"b": [" x "], "a": "e\u0301"}, sid="s", device="d")
    b = core.digest_of("/api/timetable", {"a": "\u00e9", "b": ["x"]}, sid="s", device="d")
    assert a == b
    assert a != core.digest_of("/api/timetable", {"a": "\u00e9", "b": ["y"]}, sid="s", device="d")
    assert a != core.digest_of("/api/timetable", {"a": "\u00e9", "b": ["x"]}, sid="t", device="d")


def test_grant_is_one_shot_and_bound():
    clock = Clock()
    g = Gatekeeper(now=clock)
    s = g.session(None, "ip")
    s.wants_digest = "d1"
    g.approve(s)
    assert not g.consume(s, "d2") and g.consume(s, "d1") and not g.consume(s, "d1")
    s.wants_digest = "d3"
    g.approve(s)
    clock.t += gate.APPROVE_SEC
    assert not g.consume(s, "d3")


# ---------------------------------------------------------------------------
# 5. 분리 모드 — 소유자 토큰은 웹으로 받지 않음, 서버 PC 콘솔로
# ---------------------------------------------------------------------------
class DownReport:
    owner, repo = "o", "r"

    def configured(self):
        return True

    def send(self, *a, **k):
        from syncnote.admin_server.report import ReportError
        raise ReportError("GitHub 닿지 않음")

    def waiting(self, key):
        return False


def test_split_mode_closes_the_web_token_path_and_points_to_the_console(tmp_path):
    revoked = []
    c = make_core(split=True, conn_check=lambda r, p: None, approval=DownReport(),
                  token_check=lambda t, o, r: owner_token.Owner("owner", True),
                  token_revoke=lambda t: revoked.append(t) or owner_token.REVOKED,
                  alfred=_Runner())
    extra = {"port": 1, "local": "a:1"}
    sid = login(c, **extra)
    r = c.handle(req("POST", "/api/alfred/run", cookie=sid, body='{"action":"login","opts":{}}', **extra))
    assert r.status == 403 and json.loads(r.body)["check"]
    r = json.loads(c.handle(req("POST", "/api/approve/request", cookie=sid, body="{}", **extra)).body)
    assert r["console"] is True and r["token"] is False
    assert c.handle(req("POST", "/api/approve/token", cookie=sid, body='{"token":"ghp_x"}', **extra)).status == 404

    con = console.Console(c.console, tmp_path)
    con.start()
    lines = []
    tok = "ghp_" + "a" * 36
    assert console.owner_token_cli(tmp_path, read=lambda _p: "1", secret=lambda _p: tok, out=lines.append) == 0
    con.close()
    assert revoked == [tok] and any("자동으로 폐기" in x for x in lines)
    r = c.handle(req("POST", "/api/alfred/run", cookie=sid, body='{"action":"login","opts":{}}', **extra))
    assert r.status == 202                                                           # 콘솔 승인 → 그 작업 한 번
    r = c.handle(req("POST", "/api/alfred/run", cookie=sid, body='{"action":"login","opts":{}}', **extra))
    assert r.status == 403


def test_console_needs_its_own_key(tmp_path):
    c = make_core()
    con = console.Console(c.console, tmp_path)
    con.start()
    assert console.ask(tmp_path, {"op": "pending"}) == {"ok": True, "pending": []}
    f = console.path_of(tmp_path)
    d = json.loads(f.read_text(encoding="utf-8"))
    f.write_text(json.dumps({**d, "key": "00" * 32}), encoding="utf-8")
    with pytest.raises(ConnectionError):
        console.ask(tmp_path, {"op": "pending"})
    con.close()


class _Runner:
    """실행하지 않는 Alfred(승인 흐름만 봄)."""

    def validate(self, action, opts):
        if action not in {"login", "verify"}:
            raise core.apps.AppError(404, "unknown_action", "없음")

    def run(self, *a, **k):
        pass

    def state(self, since=0):
        return {"running": "", "session": False, "verified": False, "failed": None}

    def stop(self):
        pass


# ---------------------------------------------------------------------------
# 6. 잠금 · 소유자 명령 · 무결성
# ---------------------------------------------------------------------------
def test_lockdown_survives_a_restart(tmp_path):
    c = make_core(control=control.Control(tmp_path))
    c.handle(req(target="/a//b"))
    again = make_core(control=control.Control(tmp_path))
    assert again.handle(req()).status == 503
    r = again.handle(req(target="/api/gate"))
    assert json.loads(r.body)["error"] == "lockdown"


def test_apply_op_and_flags(tmp_path):
    c = control.Control(tmp_path)
    assert control.apply_op("admin.unlock", tmp_path) == "잠겨 있지 않습니다"
    assert control.apply_op("admin.lockdown", tmp_path, note="phone lost") == "잠갔습니다"
    assert c.active()["by"] == "remote-ops" and c.active()["detail"] == "phone lost"
    control.apply_op("admin.revoke_sessions", tmp_path)
    assert c.take("revoke_sessions") and not c.take("revoke_sessions")
    control.apply_op("admin.reinstall_web", tmp_path)
    assert c.take("reinstall") and c.has("reinstall")                               # 재설치 깃발은 남음
    with pytest.raises(ValueError):
        control.apply_op("admin.shell", tmp_path)


KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def _ask_unlock(c, now=None):
    """admin_unlock.bat 이 네 가지를 확인한 뒤 남기는 것."""
    c.raise_flag("unlock.request", **unlock.make_proof(KEY, c.active(), now if now is not None else time.time()))


def _watcher(tmp_path, *, installed: Path, repo: Path, **kw):
    log = {"rot": 0, "pub": 0, "alerts": [], "locks": []}
    gk = Gatekeeper()
    from syncnote.admin_server.audit import Audit
    kw.setdefault("secret", lambda: KEY)
    w = guard.Watcher(control=control.Control(tmp_path), gatekeeper=gk, audit=Audit(),
                      integrity=guard.Integrity(tmp_path, installed=installed, repo=repo),
                      lockdown=lambda r, d: log["locks"].append(r),
                      rotate=lambda: log.__setitem__("rot", log["rot"] + 1),
                      republish=lambda: log.__setitem__("pub", log["pub"] + 1),
                      alert=log["alerts"].append, stop_web=lambda: True, **kw)
    return w, gk, log


def test_watcher_handles_owner_commands(tmp_path):
    inst, repo = tmp_path / "inst.py", tmp_path / "repo.py"
    inst.write_text("v1", encoding="utf-8")
    repo.write_text("v1", encoding="utf-8")
    w, gk, log = _watcher(tmp_path, installed=inst, repo=repo)
    w.tick()                                                                         # 처음: 기준 해시 기록
    assert log["locks"] == []
    gk.session(None, "a")
    control.apply_op("admin.lockdown", tmp_path)
    w.tick()
    assert gk.revoke_all() == 0 and log["rot"] == 1 and log["alerts"]               # 바깥 잠금 → 끊기·열쇠·경보
    assert "admin_unlock.bat" in control.apply_op("admin.unlock", tmp_path)          # 원격으로는 못 풂
    w.tick()
    assert w.c.active() is not None and not w.c.has("unlock.request")
    _ask_unlock(w.c)
    inst.write_text("v2", encoding="utf-8")                                          # 설치본이 레포와 다름 → 거절
    w.tick()
    assert w.c.active() is not None and "거절" in log["alerts"][-1]
    inst.write_text("v1", encoding="utf-8")
    _ask_unlock(w.c)
    w.tick()
    assert w.c.active() is None and log["pub"] == 1


def test_watcher_refuses_unlock_while_reinstall_is_pending(tmp_path):
    inst = tmp_path / "web.py"
    inst.write_text("v1", encoding="utf-8")
    w, _gk, log = _watcher(tmp_path, installed=inst, repo=inst)
    control.apply_op("admin.reinstall_web", tmp_path)
    w.tick()
    _ask_unlock(w.c)
    w.tick()
    assert w.c.active() is not None and "재설치" in log["alerts"][-1]


def test_integrity_detects_tampering(tmp_path):
    inst, repo = tmp_path / "inst.py", tmp_path / "repo.py"
    inst.write_text("v1", encoding="utf-8")
    repo.write_text("v1", encoding="utf-8")
    clock = Clock()
    w, _gk, log = _watcher(tmp_path, installed=inst, repo=repo, now=clock)
    w.tick()
    inst.write_text("evil", encoding="utf-8")
    w.tick()
    assert log["locks"] == []                                                        # 15분마다
    clock.t += guard.INTEGRITY_SEC
    w.tick()
    assert log["locks"] == ["web_tampered"]
    rec = (tmp_path / "admin_server" / "web.sha256").read_text(encoding="utf-8")
    assert rec == hashlib.sha256(b"v1").hexdigest()


def test_a_normal_reinstall_after_an_update_does_not_lock(tmp_path):
    inst, repo = tmp_path / "inst.py", tmp_path / "repo.py"
    for f in (inst, repo):
        f.write_text("v1", encoding="utf-8")
    i = guard.Integrity(tmp_path, installed=inst, repo=repo)
    assert i.check() == ""
    for f in (repo, inst):                                                           # 업데이트 → 재설치
        f.write_text("v2", encoding="utf-8")
        assert i.check() == ""
    inst.write_text("v1", encoding="utf-8")
    assert i.check() == "web_tampered"


def test_integrity_is_quiet_without_split(tmp_path):
    assert guard.Integrity(tmp_path, installed=tmp_path / "none.py").check() == ""


# ---------------------------------------------------------------------------
# remote-ops admin.*
# ---------------------------------------------------------------------------
def _plan(steps, secret="s3cret"):
    plan = {"version": R.VERSION, "id": "p1", "seq": 1, "target": "all", "steps": steps, "reason": "phone lost",
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()}
    plan["sig"] = R.sign(plan, secret)
    return plan


def test_remote_ops_admin_ops_validate_and_run(tmp_path):
    plan = _plan([{"op": "admin.lockdown"}, {"op": "admin.revoke_sessions"}])
    R.validate(plan, machine="pc", secret="s3cret", state=R.State(tmp_path / "st.json"), repo=ROOT)
    res = R.execute(plan, ROOT, allow_destructive=False, recording=True, admin_state=tmp_path)
    assert res.ok and [s.status for s in res.steps] == ["ok", "ok"]                  # 녹화 중에도 됨
    c = control.Control(tmp_path)
    assert c.active()["detail"] == "phone lost" and c.has("revoke_sessions")
    assert not R.execute(plan, ROOT, allow_destructive=False, recording=False).ok    # 상태 폴더를 모르면 실패
    with pytest.raises(R.RemoteOpsError):
        R.validate(_plan([{"op": "admin.lockdown"}], secret="wrong"), machine="pc", secret="s3cret",
                   state=R.State(tmp_path / "st2.json"), repo=ROOT)


# ---------------------------------------------------------------------------
# admin_web_guard.ps1
# ---------------------------------------------------------------------------
def test_guard_script_shape():
    raw = GUARD_PS1.read_bytes()
    assert all(b < 128 for b in raw), "ASCII 만(Windows PowerShell 5.1 이 코드 페이지로 읽음)"
    t = raw.decode("ascii")
    for flag in ("$Check", "$Lockdown", "$Reinstall", "$Unlock"):
        assert flag in t
    assert "New-Object Text.UTF8Encoding $false" in t                                 # BOM 없는 JSON(파이썬이 읽음)
    assert "lockdown.json" in t and "Test-Install" in t
    body = t[t.rindex("if ($Unlock) {"):]
    assert body.index("Test-Install") < body.index("Enable-ScheduledTask")       # 검사를 통과해야 켬
    assert "unlock.request" not in t and "lockdown.json" not in body               # 잠금은 여기서 풀지 않음
    assert '@("Allow", "Block")' in t                                                 # -Lockdown 이 바꾼 규칙은 변조가 아님
    assert "100.64.0.0/10" in t and "SeChangeNotifyPrivilege" in t and "S-1-5-19" in t
    assert "-Verb RunAs" in t and "$Owner" in t                                     # UAC 전에 주인을 기억


def test_web_cannot_pose_as_the_server_pc_itself():
    """웹이 자기 수신 주소로 접속하면 연결표에는 있지만 '서버 PC 자신' — 거절(잠그지는 않음)."""
    chk = core.make_conn_check("100.64.0.1", 8765, "", owner=lambda *a: 42, path_of=lambda pid: "")
    assert chk(req(ip="100.64.0.1", port=5, local="100.64.0.1:8765"), 42) == "self_ip"
    assert "self_ip" in core.SOFT
