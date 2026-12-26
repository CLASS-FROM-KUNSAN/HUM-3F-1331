"""오류의 한 목록(errors.py)과 그것이 화면까지 가는 길. 코드에만 있고 화면에 없는 오류가 다시 생기지 않게."""

from __future__ import annotations

import http.client
import json
import re
import socket
import threading
from pathlib import Path

import pytest

from syncnote.admin_server import apps, channel, checks, control, core, errors, web
from syncnote.admin_server.gate import Gatekeeper

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "syncnote" / "admin_server"
JS = {p.name: p.read_text(encoding="utf-8") for p in core.STATIC.glob("*.js")}


def _core(**kw):
    kw.setdefault("device_check", lambda ip, f: checks.DeviceResult(True, ip, name="phone"))
    return core.Core(label="srv", gatekeeper=Gatekeeper(), control=control.Control(None), **kw)


def _ask(c, target="/api/gate", method="GET", body="", cookie=""):
    return c.handle({"method": method, "target": target, "ip": "100.64.0.2", "cookie": cookie, "body": body})


# -- 목록 -----------------------------------------------------------------------
def _raised() -> set[str]:
    """코드가 실제로 내는 오류 코드."""
    out = set()
    for name in ("core.py", "channel.py", "web.py", "apps.py"):
        t = (SRC / name).read_text(encoding="utf-8")
        out |= set(re.findall(r'(?:_fail|self\._error|errors\.make)\(\s*"(\w+)"', t))
        out |= set(re.findall(r'AppError\("(\w+)"', t))
        out |= set(re.findall(r'\{501: "(\w+)", 414: "(\w+)"\}', t) and ["method", "too_long"])
    return out


def test_every_error_in_the_code_is_in_the_list_and_nothing_else():
    assert _raised() == set(errors.ERRORS)


def test_every_error_says_what_happened_and_what_to_do():
    for code, (status, title, todo, retry) in errors.ERRORS.items():
        assert 400 <= status < 600 and isinstance(retry, bool), code
        assert title and not title.endswith(".") and todo.endswith("."), code       # 화면이 '제목. 할 일' 로 이음
    assert len({t for _, t, _, _ in errors.ERRORS.values()}) == len(errors.ERRORS), "제목이 같으면 구분할 수 없음"


def test_app_errors_say_the_title_once_and_unknown_ones_are_hidden():
    e = apps.AppError("no_session")
    b = json.loads(core._app_error(e).body)
    assert e.code == 409 and e.message == f"{b['title']}. {b['message']}" and b["title"] not in b["message"]
    r = core._app_error(apps.AppError("없던 코드", "비밀이 섞였을 수 있는 글"))
    b = json.loads(r.body)
    assert r.status == 500 and b["error"] == "internal" and "비밀" not in b["message"]


def test_no_failure_is_built_by_hand():
    t = (SRC / "core.py").read_text(encoding="utf-8")
    assert not re.findall(r"_json\([45]\d\d", t) and not re.findall(r"Reply\([45]\d\d", t)


def test_the_screens_only_know_codes_that_exist():
    known = set(errors.ERRORS) | set(re.findall(r'^  (\w+):\["', JS["net.js"], re.M))
    for name, t in JS.items():
        used = set(re.findall(r'\.error===?"(\w+)"', t))
        assert used <= known, (name, used - known)


def test_only_one_file_talks_to_the_server():
    for name, t in JS.items():
        assert ("fetch(" in t) is (name == "net.js"), name
    for page in ("gate.html", *core.APPS.values()):
        t = (core.STATIC / page).read_text(encoding="utf-8")
        assert "<noscript>" in t and re.findall(r'src="/static/([\w.]+)"', t)[0] == "net.js"


def test_every_device_reason_has_words():
    given = set(re.findall(r'reason="(\w+)"', (SRC / "checks.py").read_text(encoding="utf-8")
                           + (SRC / "core.py").read_text(encoding="utf-8")))
    block = JS["gate.js"][JS["gate.js"].index("const REASON"):JS["gate.js"].index("function card")]
    assert given and given <= set(re.findall(r"^  (\w+):", block, re.M))


def test_the_document_lists_every_code():
    doc = (ROOT / "docs" / "ADMIN_ERRORS.md").read_text(encoding="utf-8")
    rows = {c: (int(s), t) for c, s, t in re.findall(r"^\| `(\w+)` \| (\d+) \| ([^|]+?) \|", doc, re.M)}
    assert rows == {c: (v[0], v[1]) for c, v in errors.ERRORS.items()}


# -- 오류 화면 --------------------------------------------------------------------
def test_people_get_a_page_and_scripts_get_json():
    c = _core()
    for target, code, status in (("/nope", "not_found", 404), ("/static/nope.js", "not_found", 404)):
        r = _ask(c, target)
        assert r.status == status and r.type.startswith("text/html") and errors.ERRORS[code][1] in r.body.decode()
    r = _ask(c, "/api/nope")
    assert r.status == 404 and json.loads(r.body)["error"] == "not_found"
    c.control.engage("x")
    page = _ask(c, "/").body.decode()
    assert "admin_unlock.bat" in page and "refresh" not in page and "<input" not in page
    assert json.loads(_ask(c).body)["error"] == "lockdown"


def test_a_bug_is_not_reported_as_the_server_being_off(caplog):
    def boom(ip, fresh):
        raise RuntimeError("비밀번호 abc")
    r = _ask(_core(device_check=boom))
    b = json.loads(r.body)
    assert r.status == 500 and b["error"] == "internal" and "abc" not in r.body.decode()
    assert "요청 처리 실패" in caplog.text
    assert _ask(_core(device_check=boom), "/").status == 200                          # 게이트 화면 자체는 뜸


def test_page_escapes_what_it_shows():
    t = web.error_page(400, {"title": "<b>", "message": '"><script>', "error": "&"}).decode()
    assert "<script" not in t and "&lt;b&gt;" in t and "&amp;" in t


def test_page_colors_match_the_tokens_and_the_policy_allows_only_this_style():
    tokens = (core.STATIC / "tokens.css").read_text(encoding="utf-8")
    assert set(re.findall(r"#[0-9a-f]{6}", web.ERROR_CSS)) <= set(re.findall(r"#[0-9a-f]{6}", tokens))
    assert f"<style>{web.ERROR_CSS}</style>" in web.error_page(500, {}).decode()
    assert "unsafe-inline" not in web.CSP and "'sha256-" in web.CSP and "script-src" not in web.CSP


@pytest.fixture
def http_srv():
    made = []

    def make(forward):
        s = web.make_http("127.0.0.1", 0, forward)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        made.append(s)
        return s.server_address[1]
    yield make
    for s in made:
        s.shutdown()
        s.server_close()


def _http(port, method, target, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request(method, target, body, headers or {})
    r = c.getresponse()
    return r.status, r.getheader("Content-Type"), r.getheader("Content-Security-Policy"), r.read().decode()


def test_the_web_half_shows_its_own_errors_without_the_core(http_srv):
    def down(req):
        raise web.CoreDown("x")
    port = http_srv(down)
    status, ctype, _, t = _http(port, "GET", "/")
    assert status == 503 and ctype.startswith("text/html") and "본체가 꺼져" in t and 'content="15"' in t
    status, ctype, _, t = _http(port, "GET", "/api/gate")
    assert ctype.startswith("application/json") and json.loads(t)["retry"] is True
    big = {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"}
    for method, target, body, h, code in (
            ("GET", "/a%2Fb/", None, {}, "bad_request"), ("GET", "/?" + "a" * 2100, None, {}, "too_long"),
            ("PUT", "/", None, {}, "method"), ("PUT", "/api/gate", None, {}, "method"),
            ("POST", "/api/gate/student", "x", {}, "bad_request"),
            ("POST", "/api/timetable", "{" + " " * web.MAX_BODY + "}", big, "too_big")):
        status, ctype, csp, t = _http(port, method, target, body, h)
        assert status == errors.ERRORS[code][0] and csp == web.CSP, code
        assert (json.loads(t)["error"] if target.startswith("/api/") else t).count(code), code


def test_a_broken_request_line_gets_the_same_page(http_srv):
    port = http_srv(lambda r: pytest.fail("본체로 가면 안 됨"))
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(b"GET / HTTP/9.x\r\n\r\n")
        t = s.makefile("rb").read().decode()
    assert "Content-Security-Policy" in t and "bad_request" in t and "Error response" not in t


def test_an_outdated_web_half_gets_a_readable_page_and_json():
    from multiprocessing.connection import Client
    ch = channel.Channel(lambda *a: pytest.fail("예전 판 요청은 처리하지 않음"))
    ch.start()
    try:
        for target, kind in (("/", "text/html"), ("/api/gate", "application/json"), (None, "text/html")):
            with Client(("127.0.0.1", ch.port), authkey=ch.key) as conn:
                conn.send_bytes(json.dumps({"v": 1, "target": target}).encode())
                head, body = json.loads(conn.recv_bytes()), conn.recv_bytes().decode()
            assert head["status"] == 503 and head["type"].startswith(kind) and "admin_web_task.ps1" in body
    finally:
        ch.close()
