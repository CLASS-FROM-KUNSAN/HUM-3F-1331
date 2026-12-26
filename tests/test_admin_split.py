"""관리 서버의 권한 분리 — 웹 쪽은 비밀도 권한도 없고, 판단은 본체의 표 한 곳에서만."""

from __future__ import annotations

import ast
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from multiprocessing import AuthenticationError
from multiprocessing.connection import Client, Listener
from pathlib import Path

import pytest

from syncnote.admin_server import channel, checks, core, web
from syncnote.admin_server.gate import Gatekeeper

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "src" / "syncnote" / "admin_server"
PS1 = ROOT / "scripts" / "admin_web_task.ps1"


def make_core(**kw):
    args = {"label": "srv", "gatekeeper": Gatekeeper(),
            "device_check": lambda ip, fresh: checks.DeviceResult(True, ip, name="phone"),
            "student_check": lambda i, p: p == "ok", "pc_check": lambda u, p: (p == "ok", u)}
    return core.Core(**{**args, **kw})


def req(method="GET", target="/", *, cookie="", body="", ip="100.64.0.2"):
    return {"method": method, "target": target, "ip": ip, "cookie": cookie, "body": body}


# -- 코드 경계 ---------------------------------------------------------------
def _imports(path: Path) -> set[str]:
    out = set()
    for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(n, ast.Import):
            out |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            out |= {"." * n.level + (n.module or a.name) for a in n.names} if n.level else {n.module.split(".")[0]}
    return out


def test_web_uses_only_the_standard_library():
    assert _imports(PKG / "web.py") <= set(sys.stdlib_module_names)


def test_web_does_not_start_programs_or_touch_secrets():
    names = _imports(PKG / "web.py")
    assert not names & {"subprocess", "ctypes", "winreg", "keyring", "sqlite3", "pickle", "os"}
    assert ".recv()" not in (PKG / "channel.py").read_text(encoding="utf-8") + (PKG / "web.py").read_text(encoding="utf-8")


def test_core_does_not_open_the_network_or_read_secrets_itself():
    names = _imports(PKG / "core.py")
    assert not names & {"http", "socket", "ssl", "subprocess", "keyring", "..secrets", "..incidents"}


# -- 권한 표 -----------------------------------------------------------------
def test_unlisted_addresses_are_refused():
    c = make_core()
    for m, p in (("GET", "/api/new"), ("GET", "/static/nope.js"),
                 ("POST", "/api/overview"), ("GET", "/api/alfred/run"), ("POST", "/alfred")):
        assert c.handle(req(m, p, body="{}" if m == "POST" else "")).status == 404, (m, p)
    assert c.control.active() is None


def test_everything_past_the_gate_refuses_a_fresh_visitor():
    c = make_core()
    for (m, p), rule in core.RULES.items():
        if rule < core.DONE:
            continue
        r = c.handle(req(m, p, body="{}" if m == "POST" else ""))
        assert r.status == (303 if p in core.APPS else 401), (m, p)


def test_open_addresses_are_only_public_files():
    opened = {p for (_m, p), r in core.RULES.items() if r == core.OPEN}
    assert opened == {"/", "/healthz", "/favicon.ico"} | {f"/static/{n}" for n in core.STATIC_FILES}


@pytest.mark.parametrize("bad", [
    {}, {"method": "PUT"}, req(ip=None), req(cookie=["x"]), req("POST", "/api/gate/pc", body="[1]"),
    req("POST", "/api/gate/pc", body="{"), req("POST", "/api/gate/pc", body="[" * 4000), req(target="http://[")])
def test_core_locks_on_a_request_a_real_web_cannot_make(bad):
    c = make_core()
    assert c.handle(bad).status == 503 and c.control.active() is not None          # 정상 웹은 못 만드는 모양 → 잠금
    assert c.handle(req()).status == 503                                             # 잠긴 뒤에는 정상 요청도 거절


@pytest.mark.parametrize("bad", [
    req(target="/static/../core.py"), req(target="/a//b"), req(cookie="short"), req(ip="100.064.0.1"),
    req(body="{}"), {**req(), "extra": 1}, {**req(), "port": "80", "local": "1:2"}])
def test_core_locks_on_unnormalized_fields(bad):
    c = make_core()
    assert c.handle(bad).status == 503 and c.control.active()["reason"]


def test_core_checks_the_size_again():
    assert make_core().handle(req("POST", "/api/gate/pc", body=json.dumps({"x": "a" * 5000}))).status == 400


# -- 통로 --------------------------------------------------------------------
@pytest.fixture
def chan():
    c = channel.Channel(make_core().handle)
    c.start()
    yield c
    c.close()


def test_channel_passes_requests_and_refuses_a_wrong_key(chan):
    ask = web.ChannelClient(chan.port, chan.key)
    assert ask(req(target="/healthz"))["body"] == b"ok"
    assert ask(req(target="/static/ui.css"))["type"].startswith("text/css")
    with pytest.raises(web.CoreDown):
        web.ChannelClient(chan.port, b"x" * 32)(req())
    assert ask(req(target="/healthz"))["status"] == 200           # 틀린 열쇠 뒤에도 계속 동작


def test_web_gives_nothing_to_a_fake_core():
    """본체가 꺼진 사이 다른 프로그램이 포트를 차지해도 비밀번호가 가지 않음."""
    import threading
    got = []
    fake = Listener(("127.0.0.1", 0))

    def run():
        conn = fake.accept()
        try:
            from multiprocessing.connection import answer_challenge, deliver_challenge
            try:
                deliver_challenge(conn, b"wrong" * 8)
            except AuthenticationError:
                pass
            answer_challenge(conn, b"wrong" * 8)
            got.append(conn.recv_bytes())
        except (AuthenticationError, EOFError, OSError, AssertionError):
            pass
        finally:
            conn.close()
    t = threading.Thread(target=run)
    t.start()
    with pytest.raises(web.CoreDown):
        web.ChannelClient(fake.address[1], b"k" * 32)(req("POST", "/api/gate/pc", body='{"password":"secret"}'))
    t.join(5)
    fake.close()
    assert got == []


def test_old_web_is_told_to_reinstall(chan):
    with Client(("127.0.0.1", chan.port), authkey=chan.key) as conn:
        conn.send_bytes(json.dumps({**req(), "v": 0}).encode())
        assert json.loads(conn.recv_bytes())["status"] == 503
        assert "admin_web_task.ps1" in conn.recv_bytes().decode()


def test_a_bug_in_one_request_does_not_stop_the_channel():
    def handle(r, peer_pid=None):
        if r["target"] == "/boom":
            raise RuntimeError("bug")
        return core.Reply(200, b"ok", "text/plain")
    c = channel.Channel(handle)
    c.start()
    ask = web.ChannelClient(c.port, c.key)
    with pytest.raises(web.CoreDown):
        ask(req(target="/boom"))
    assert ask(req())["status"] == 200
    c.close()


def test_core_alive_needs_the_right_key(chan, tmp_path):
    assert not channel.core_alive(tmp_path)
    chan.publish(tmp_path, host="100.64.0.1", port=1, https=False)
    assert channel.core_alive(tmp_path)
    d = json.loads((tmp_path / "web.json").read_text(encoding="utf-8"))
    (tmp_path / "web.json").write_text(json.dumps({**d, "key": "00" * 32}), encoding="utf-8")
    assert not channel.core_alive(tmp_path)


# -- 두 프로세스 · 두 계정 ------------------------------------------------------
def _get(port, method="GET", path="/", body=None, cookie=""):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Cookie": cookie}
    if body is not None:
        h |= {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"}
    c.request(method, path, json.dumps(body) if body is not None else None, h)
    r = c.getresponse()
    out = r.status, r.read(), (r.getheader("Set-Cookie") or "").split(";")[0]
    c.close()
    return out


def _wait(port, status, path="/healthz"):
    for _ in range(100):
        try:
            if _get(port, path=path)[0] == status:
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise AssertionError(f"{status} 가 오지 않음")


@pytest.mark.skipif(os.name == "nt" or os.geteuid() != 0, reason="다른 계정으로 띄우려면 root 가 필요")
def test_web_runs_alone_as_another_account_and_cannot_read_secrets():
    """복사한 web.py 하나를 nobody 로 띄워 실제로 게이트를 지나고, 본체가 다시 떠도 따라가는지."""
    import pwd
    import socket
    who = pwd.getpwnam("nobody")
    d = Path(tempfile.mkdtemp(prefix="sn-split-"))
    proc = c1 = c2 = None
    try:
        d.chmod(0o755)
        link = d / "link"
        link.mkdir()
        os.chown(link, 0, who.pw_gid)
        link.chmod(0o750)
        shutil.copy(PKG / "web.py", d / "web.py")
        secret = d / "token"
        secret.write_text("ghp_x", encoding="utf-8")
        secret.chmod(0o600)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        run_as = {"user": who.pw_uid, "group": who.pw_gid, "extra_groups": [], "cwd": "/",
                  "env": {"PATH": os.environ["PATH"]}}
        assert subprocess.run(["cat", str(secret)], capture_output=True, **run_as).returncode != 0
        code = f"import sys; sys.path.insert(0, {str(d)!r}); import web, pathlib; web.main(pathlib.Path({str(link)!r}), wait=0.1)"
        proc = subprocess.Popen([sys.executable, "-I", "-B", "-c", code], **run_as)
        c1 = channel.Channel(make_core().handle)
        c1.start()
        c1.publish(link, host="127.0.0.1", port=port, https=False)
        _wait(port, 200)
        _s, _b, ck = _get(port, path="/api/gate")
        assert _get(port, "POST", "/api/gate/student", {"id": "1", "password": "no"}, ck)[0] == 401
        assert _get(port, "POST", "/api/gate/student", {"id": "1", "password": "ok"}, ck)[0] == 200
        st, _b, ck2 = _get(port, "POST", "/api/gate/pc", {"user": "me", "password": "ok"}, ck)
        assert st == 200 and ck2 and ck2 != ck
        assert _get(port, path="/alfred", cookie=ck2)[0] == 200
        c1.close()
        _wait(port, 503)                                          # 본체가 꺼지면 웹만으로는 아무것도 안 열림
        assert _get(port, path="/api/overview", cookie=ck2)[0] == 503
        c2 = channel.Channel(make_core().handle)
        c2.start()
        c2.publish(link, host="127.0.0.1", port=port, https=False)
        _wait(port, 200)
        assert _get(port, path="/api/overview", cookie=ck2)[0] == 401      # 새 본체는 옛 세션을 모름
    finally:
        if proc:
            proc.kill()
            proc.wait()
        for c in (c1, c2):
            if c:
                c.close()
        shutil.rmtree(d, ignore_errors=True)


# -- 설치 스크립트 -------------------------------------------------------------
def test_installer_is_ascii_and_runs_the_web_with_the_least_rights():
    raw = PS1.read_bytes()
    assert all(b < 128 for b in raw)
    t = raw.decode("ascii")
    assert "<UserId>S-1-5-19</UserId>" in t and "<ProcessTokenSidType>Unrestricted</ProcessTokenSidType>" in t
    assert re.findall(r"<Privilege>(\w+)</Privilege>", t) == ["SeChangeNotifyPrivilege"]
    assert "/inheritance:r" in t and "100.64.0.0/10" in t and "-Direction Outbound" in t
    assert t.index("RegisterTask(") < t.index("Copy-Item") < t.index(".Run($null)"), "web.py 는 마지막에"


def test_task_xml_is_well_formed():
    import xml.etree.ElementTree as ET
    t = PS1.read_text(encoding="ascii")
    x = t[t.index("<Task version"):t.index("</Task>") + 7]
    ET.fromstring(re.sub(r"\$\(\[Security.*?\)\)|\$arg", "x", x))
