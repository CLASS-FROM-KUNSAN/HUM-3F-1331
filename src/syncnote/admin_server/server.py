"""상시 관리 서버 — Tailscale 망 안에서 `http://<태일넷 IP>:<포트>`(설정으로 https).

게이트 3개(① 이 기기 자동 · ② 학번 · ③ Windows 계정)를 통과해야 관리 화면으로 갑니다. 화면은 static/gate.*
(사용자 시안), 단계 판단은 gate.Gatekeeper(서버 세션). 송출 허브(stream/hub.py)와 같은 stdlib http.server.

보안: 태일넷 IP 에만 바인딩(0.0.0.0 금지) · 세션 쿠키 HttpOnly·SameSite=Strict(https 면 Secure) · POST 는 JSON +
같은 출처만 · CSP default-src 'self' · 비밀번호는 로그·이슈에 남기지 않음(통과·실패만 기록) · 실패 제한(gate.py).
"""

from __future__ import annotations

import json
import socket
import ssl
import threading
import time
from collections.abc import Callable
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from ..logging_setup import get as get_logger
from . import apps, checks, link, owner_token
from .audit import Audit
from .gate import Gatekeeper
from .report import ReportCode, ReportError, forget_old_key

log = get_logger("admin_server")

STATIC = Path(__file__).with_name("static")
_CSS, _JS = "text/css; charset=utf-8", "text/javascript; charset=utf-8"
STATIC_FILES = {"tokens.css": _CSS, "ui.css": _CSS, "gate.js": _JS, "common.js": _JS, "home.js": _JS,
                "alfred.js": _JS, "timetable.js": _JS}
APPS = {"/alfred": "alfred.html", "/timetable": "timetable.html"}
API_GET = ("/api/overview", "/api/alfred", "/api/timetable")
API_POST = ("/api/approve/request", "/api/approve/token", "/api/approve", "/api/alfred/run", "/api/alfred/stop", "/api/timetable", "/api/sessions/revoke")
COOKIE = "sn_admin"
MAX_BODY = 4096
MAX_BODY_TIMETABLE = 128 * 1024
CSP = ("default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; "
       "object-src 'none'")


def make_server(host: str, port: int, *, label: str, gatekeeper: Gatekeeper,
                device_check: Callable[[str, bool], checks.DeviceResult],
                student_check: Callable[[str, str], bool] = checks.check_student,
                pc_check: Callable[[str, str], tuple[bool, str]] = checks.check_pc,
                alfred: apps.AlfredRunner | None = None, timetable: apps.TimetableStore | None = None,
                approval: ReportCode | None = None, token_check=owner_token.verify,
                token_revoke=owner_token.revoke, audit: Audit | None = None,
                ssl_ctx: ssl.SSLContext | None = None) -> ThreadingHTTPServer:
    """서버를 만듦(아직 serve_forever 전). 테스트는 device_check 를 바꿔 127.0.0.1 에 띄웁니다."""
    secure = ssl_ctx is not None
    audit = audit or Audit()
    alfred = alfred or apps.AlfredRunner(audit=audit.add)
    timetable = timetable or apps.TimetableStore()
    approval = approval or ReportCode("", "")

    class Handler(BaseHTTPRequestHandler):
        server_version = "sync-note-admin"
        sys_version = ""

        def log_message(self, fmt, *args):            # 기본 stderr 대신 로거(요청 줄에 비밀번호 없음 — POST 본문)
            log.debug("%s %s", self.client_address[0], fmt % args)

        # -- 공통 -------------------------------------------------------------
        @property
        def ip(self) -> str:
            return self.client_address[0]

        def _session(self, *, touch: bool = True):
            jar = SimpleCookie()
            try:
                jar.load(self.headers.get("Cookie", ""))
            except Exception:  # noqa: BLE001
                pass
            sid = jar[COOKIE].value if COOKIE in jar else None
            s = gatekeeper.session(sid, self.ip, touch=touch)
            return s, s.sid != sid

        def _send(self, code: int, body: bytes, ctype: str, *, session=None, new=False, extra=None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if session is not None and new:
                self.send_header("Set-Cookie", f"{COOKIE}={session.sid}; Path=/; HttpOnly; SameSite=Strict"
                                 + ("; Secure" if secure else ""))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, code: int, data: dict, **kw) -> None:
            self._send(code, json.dumps(data, ensure_ascii=False).encode("utf-8"),
                       "application/json; charset=utf-8", **kw)

        def _state(self, s, device: checks.DeviceResult, code: int = 200, *, new=False) -> None:
            self._json(code, s.public(server=label, device=device.public()), session=s, new=new)

        def _device(self, s, *, fresh: bool = False) -> checks.DeviceResult:
            d = device_check(self.ip, fresh)
            gatekeeper.set_device(s, d.ok, d.name)
            return d

        # -- 관리 API ---------------------------------------------------------
        def _enter(self, *, touch: bool = True):
            """요청마다 기기와 게이트를 다시 확인. 통과면 (세션, 기기), 아니면 답을 보내고 None."""
            s, new = self._session(touch=touch)
            d = self._device(s)
            if not d.ok or s.step != "done":
                self._json(401, {"error": "gate"}, session=s, new=new)
                return None
            return s, d

        def _app_error(self, exc: apps.AppError) -> None:
            self._json(exc.code, {"error": exc.error, "message": exc.message})

        def _approved(self, s, what: str) -> bool:
            """승인이 살아 있나. 아니면 답을 보내고 False."""
            if gatekeeper.approved(s):
                return True
            s.wants = what
            self._json(403, {"error": "approve"})
            return False

        def _get_api(self, path: str, query: dict):
            got = self._enter(touch="poll" not in query)
            if got is None:
                return None
            s, d = got
            base = {"server": label, "device": d.name, "user": s.pc_user, "approved": gatekeeper.approved(s)}
            try:
                if path == "/api/alfred":
                    since = query.get("since", "0")
                    return self._json(200, {**base, **alfred.state(int(since) if since.isdigit() else 0)})
                if path == "/api/timetable":
                    return self._json(200, {**base, **timetable.read()})
            except apps.AppError as exc:
                return self._app_error(exc)
            a = alfred.state(1 << 60)
            try:
                up, tt_error = timetable.read(count=1)["upcoming"], ""
            except apps.AppError as exc:
                up, tt_error = [], exc.message
            return self._json(200, {**base, "approval_ready": approval.configured(),
                                    "alfred": {k: a[k] for k in ("running", "session", "verified", "failed")},
                                    "upcoming": next((u for u in up if u["skipped"] is None), None),
                                    "timetable_error": tt_error,
                                    "sessions": gatekeeper.active(s), "events": audit.recent()})

        def _post_api(self, path: str, data: dict):
            got = self._enter()
            if got is None:
                return None
            s, d = got
            who = {"device": d.name, "ip": self.ip}
            if path in ("/api/approve", "/api/approve/request", "/api/approve/token"):
                wait = gatekeeper.locked(self.ip, "approve")
                if wait:
                    return self._json(423, {"retry_after": wait})
                key = s.sid
                if path == "/api/approve/request":       # 무엇을 하려는지는 서버가 막은 작업에서 가져옴
                    if not s.wants:
                        return self._json(409, {"error": "nothing", "message": "승인이 필요한 작업을 먼저 누르세요."})
                    try:
                        sent = approval.send(key, what=s.wants, **who)
                    except ReportError as exc:
                        audit.add("승인 코드", ok=False, detail="보내지 못함", **who)
                        s.token_open = approval.configured()             # 맞춰 볼 저장소가 있을 때만
                        return self._json(502, {"error": "report", "message": str(exc), "token": s.token_open,
                                                "owner": approval.owner, "repo": approval.repo})
                    s.token_open = False
                    audit.add("승인 코드", detail=f"보냄 · {s.wants}", **who)
                    return self._json(200, sent)
                if path == "/api/approve/token":
                    if not s.token_open or not s.wants:
                        return self._json(409, {"error": "closed", "message": "승인 코드를 먼저 요청하세요. 토큰은 코드를 "
                                                "올리지 못했을 때만 받습니다."})
                    tok = str(data.get("token", "")).strip()
                    try:
                        who_is = token_check(tok, approval.owner, approval.repo)
                    except owner_token.TokenError as exc:
                        tok = ""
                        audit.add("소유자 토큰", ok=False, detail="확인 실패", **who)
                        left, lock = gatekeeper.fail(self.ip, "approve") if exc.counts else (0, 0)
                        if lock:
                            return self._json(423, {"retry_after": lock, "alive": exc.alive})
                        return self._json(422, {"error": "token", "message": str(exc), "alive": exc.alive})
                    finally:
                        data.clear()                     # 토큰을 더 들고 있지 않음
                    gatekeeper.passed(self.ip, "approve")
                    s.wants, s.token_open = "", False
                    try:                                 # 인증에 쓴 토큰은 바로 자동 폐기
                        revoked = token_revoke(tok)
                    finally:
                        tok = ""
                    gatekeeper.approve(s)                # 폐기를 기다린 시간이 5분에서 빠지지 않게 마지막에
                    word = {owner_token.REVOKED: "자동 폐기됨", owner_token.REQUESTED: "폐기 요청됨"}.get(revoked, "폐기 실패")
                    audit.add("소유자 토큰", detail=f"{who_is.login} 확인 · 5분 승인 · {word}", **who)
                    return self._json(200, {"approved": gatekeeper.approved(s), "login": who_is.login,
                                            "expires": who_is.expires, "revoked": revoked})
                if not approval.waiting(key):
                    return self._json(410, {"error": "expired"})
                if not approval.check(key, str(data.get("code", ""))):
                    left, lock = gatekeeper.fail(self.ip, "approve")
                    audit.add("승인 코드", ok=False, detail="잠김" if lock else "틀림", **who)
                    return self._json(423, {"retry_after": lock}) if lock else self._json(401, {"left": left})
                gatekeeper.passed(self.ip, "approve")
                gatekeeper.approve(s)
                s.wants = ""
                audit.add("승인 코드", detail="5분 승인", **who)
                return self._json(200, {"approved": gatekeeper.approved(s)})
            if path == "/api/sessions/revoke":           # 막는 동작이라 승인 없이 바로
                n = gatekeeper.revoke_others(s)
                audit.add("다른 접속 끊기", detail=f"{n}개", **who)
                return self._json(200, {"revoked": n})
            try:
                if path == "/api/alfred/stop":
                    alfred.stop()
                    audit.add("작업 중지", **who)
                    return self._json(200, alfred.state(1 << 60))
                if path == "/api/alfred/run":
                    action, opts = str(data.get("action", "")), data.get("opts", {})
                    if not isinstance(opts, dict):
                        raise apps.AppError(400, "bad_value", "요청 형식이 올바르지 않습니다.")
                    if apps.needs_approval(action, opts) and not self._approved(
                            s, apps.TITLES.get(action, "알 수 없는 작업")):
                        return None
                    alfred.run(action, opts, **who)
                    return self._json(202, alfred.state(1 << 60))
                if not self._approved(s, "시간표 저장"):
                    return None
                saved = timetable.write(data)
                audit.add("시간표 저장", detail=f"수업 {len(saved['courses'])}개", **who)
                return self._json(200, saved)
            except apps.AppError as exc:
                return self._app_error(exc)

        # -- GET --------------------------------------------------------------
        def do_GET(self):  # noqa: N802
            url = urlsplit(self.path)
            path = url.path
            if path in API_GET:
                return self._get_api(path, dict(parse_qsl(url.query, keep_blank_values=True)))
            if path == "/healthz":
                return self._send(200, b"ok", "text/plain; charset=utf-8")
            if path == "/favicon.ico":
                return self._send(204, b"", "image/x-icon")
            if path == "/":
                return self._send(200, (STATIC / "gate.html").read_bytes(), "text/html; charset=utf-8")
            if path.startswith("/static/"):
                name = path[len("/static/"):]
                if name not in STATIC_FILES:
                    return self._send(404, b"not found", "text/plain; charset=utf-8")
                return self._send(200, (STATIC / name).read_bytes(), STATIC_FILES[name])
            s, new = self._session()
            if path == "/api/gate":
                prev = s.step
                d = self._device(s, fresh=(prev == "device"))     # 실패 뒤 '다시 확인' 은 목록을 새로 읽음
                return self._state(s, d, new=new)
            if path in APPS:
                d = self._device(s)
                if not d.ok or s.step != "done":
                    return self._send(303, b"", "text/plain; charset=utf-8", session=s, new=new,
                                      extra={"Location": "/?expired" if new and COOKIE in
                                             self.headers.get("Cookie", "") else "/"})
                return self._send(200, (STATIC / APPS[path]).read_bytes(), "text/html; charset=utf-8",
                                  session=s, new=new)
            return self._send(404, b"not found", "text/plain; charset=utf-8")

        def do_HEAD(self):  # noqa: N802
            return self.do_GET()

        # -- POST -------------------------------------------------------------
        def _body(self, limit: int = MAX_BODY) -> dict | None:
            """JSON + 같은 출처만(CSRF). 아니면 None."""
            ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
            origin = self.headers.get("Origin", "")
            host = self.headers.get("Host", "")
            if ctype != "application/json" or not origin or urlsplit(origin).netloc != host:
                return None
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if n <= 0 or n > limit:
                return None
            try:
                data = json.loads(self.rfile.read(n).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return None
            return data if isinstance(data, dict) else None

        def do_POST(self):  # noqa: N802
            path = urlsplit(self.path).path
            if path in API_POST:
                data = self._body(MAX_BODY_TIMETABLE if path == "/api/timetable" else MAX_BODY)
                return self._json(400, {"error": "bad_request"}) if data is None else self._post_api(path, data)
            if path not in ("/api/gate/student", "/api/gate/pc", "/api/gate/logout"):
                return self._send(404, b"not found", "text/plain; charset=utf-8")
            data = self._body()
            if data is None:
                return self._json(400, {"error": "bad_request"})
            s, new = self._session()
            if path == "/api/gate/logout":
                s = gatekeeper.logout(s)
                return self._state(s, self._device(s), new=True)
            d = self._device(s)
            if not d.ok:
                return self._json(403, {"error": "device"}, session=s, new=new)
            gate = "student" if path.endswith("/student") else "pc"
            if not gatekeeper.order_ok(s, gate):
                return self._json(409, {"error": "order", "step": s.step}, session=s, new=new)
            wait = gatekeeper.locked(self.ip, gate)
            if wait:
                return self._json(423, {"retry_after": wait}, session=s, new=new)
            if gate == "student":
                sid, pw = str(data.get("id", "")), str(data.get("password", ""))
                try:
                    ok, who = student_check(sid, pw), sid.strip()
                except checks.NotConfigured as exc:
                    return self._json(503, {"error": "not_configured", "message": str(exc)}, session=s, new=new)
            else:
                ok, who = pc_check(str(data.get("user", "")), str(data.get("password", "")))
            if not ok:
                left, lock = gatekeeper.fail(self.ip, gate)
                log.info("관리 서버 게이트 %s 실패: %s (%s)", gate, self.ip, d.name)
                audit.add("학번 확인" if gate == "student" else "PC 계정 확인", device=d.name, ip=self.ip, ok=False,
                          detail="잠김" if lock else "틀림")
                if lock:
                    log.warning("관리 서버 게이트 %s 잠김 %d초: %s (%s)", gate, lock, self.ip, d.name)
                    return self._json(423, {"retry_after": lock}, session=s, new=new)
                return self._json(401, {"left": left}, session=s, new=new)
            gatekeeper.passed(self.ip, gate)
            gatekeeper.advance(s, gate, who=who)
            if s.step == "done":
                s, new = gatekeeper.rotate(s), True
                audit.add("접속", device=d.name, ip=self.ip)
            log.info("관리 서버 게이트 %s 통과: %s (%s)", gate, self.ip, d.name)
            return self._state(s, d, new=new)

    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    if ssl_ctx is not None:
        srv.socket = ssl_ctx.wrap_socket(srv.socket, server_side=True)
    return srv


# ---------------------------------------------------------------------------
# 상시 실행
# ---------------------------------------------------------------------------
def port_busy(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        return s.connect_ex((host, port)) == 0


def _tls(dns_name: str, state_dir: Path) -> ssl.SSLContext | None:
    """tailscale cert 로 인증서를 받아 TLS. 실패하면 None(http 로 계속)."""
    from ..stream import tailnet

    d = Path(state_dir) / "admin_server"
    d.mkdir(parents=True, exist_ok=True)
    crt, key = d / "server.crt", d / "server.key"
    try:
        fresh = crt.exists() and time.time() - crt.stat().st_mtime < 60 * 24 * 3600   # 90일 인증서 — 60일마다
        if not fresh:
            tailnet._run(tailnet.find_exe(), "cert", "--cert-file", str(crt), "--key-file", str(key), dns_name,
                         timeout=120)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3    # 같은 tailnet 의 브라우저는 모두 1.3
        ctx.load_cert_chain(str(crt), str(key))
        return ctx
    except Exception as exc:  # noqa: BLE001
        log.warning("https 인증서(tailscale cert)를 쓰지 못해 http 로 엽니다: %s", exc)
        return None


def run(cfg, *, publish_only: bool = False, dry_run: bool = False) -> int:
    """설정대로 서버를 열고 계속 둠(작업 스케줄러가 띄움). 꺼져 있으면 0 으로 끝."""
    from ..paths import Layout
    from ..stream import tailnet

    ac = cfg.get("admin_server", {}) or {}
    if not bool(ac.get("enabled", True)):
        log.info("관리 서버가 꺼져 있습니다([admin_server] enabled = false)")
        return 0
    port = int(ac.get("port", 8765))
    want_https = bool(ac.get("https", False))
    owner, repo = str(cfg.get("github.owner", "") or ""), str(cfg.get("github.repo", "") or "")
    devices = checks.DeviceList()
    allowed = list(ac.get("allowed_devices", []) or [])
    warned = False
    while True:                                          # Tailscale 이 준비될 때까지(크래시 반복 대신 기다림)
        try:
            node = tailnet.status(tailnet.find_exe())
            if node.running and node.ipv4:
                break
            why = f"상태 {node.backend_state or '?'}"
        except Exception as exc:  # noqa: BLE001
            why = str(exc)
        if not warned:
            log.warning("Tailscale 이 준비되지 않아 관리 서버를 기다립니다(60초마다 다시): %s", why)
            warned = True
        if publish_only:
            return 1
        time.sleep(60)

    ctx = _tls(node.dns_name, Layout(cfg.data_dir).state) if (want_https and node.dns_name) else None
    url = link.server_url(node.ipv4, port, https=ctx is not None, dns_name=node.dns_name)
    if publish_only:
        changed, msg = link.publish(url, owner, repo, dry_run=dry_run)
        print(f"{url}\n{msg}")
        return 0
    if port_busy(node.ipv4, port):
        log.info("관리 서버가 이미 실행 중입니다(%s)", url)
        return 0
    label = f"{node.dns_name.split('.')[0] or node.host_name} ({node.ipv4}:{port})"
    audit = Audit(Layout(cfg.data_dir).state / "admin_server" / "audit.jsonl")
    forget_old_key()
    approval = ReportCode(owner, repo)
    if not approval.configured():
        log.warning("[github] owner/repo 가 비어 있어 승인 코드를 보낼 수 없습니다 — 위험한 작업은 막힙니다")
    srv = make_server(node.ipv4, port, label=label, audit=audit, approval=approval,
                      gatekeeper=Gatekeeper(idle_sec=float(ac.get("session_idle_minutes", 30)) * 60),
                      device_check=lambda ip, fresh: checks.check_device(ip, devices, allowed=allowed, fresh=fresh),
                      ssl_ctx=ctx)
    threading.Thread(target=srv.serve_forever, name="admin-server", daemon=True).start()
    log.info("관리 서버를 열었습니다: %s", url)
    published_at, published_url = 0.0, ""
    try:
        while True:
            if bool(ac.get("publish_link", True)) and (url != published_url or time.time() - published_at > 6 * 3600):
                changed, msg = link.publish(url, owner, repo)
                if changed or msg == "이미 최신":
                    published_url, published_at = url, time.time()
            time.sleep(600)
            try:                                         # 태일넷 IP 가 바뀌면 다시 열기(작업 스케줄러가 곧 다시 띄움)
                now_ip = tailnet.status(tailnet.find_exe()).ipv4
            except Exception:  # noqa: BLE001
                now_ip = node.ipv4
            if now_ip and now_ip != node.ipv4:
                log.warning("태일넷 IP 가 바뀌어(%s → %s) 관리 서버를 다시 엽니다", node.ipv4, now_ip)
                return 0
    finally:
        srv.shutdown()


def main(argv: list[str] | None = None) -> int:
    import argparse

    from ..config import load

    ap = argparse.ArgumentParser(prog="python -m syncnote admin-server",
                                 description="Tailscale 망 안의 상시 관리 서버(3중 게이트)")
    ap.add_argument("--publish-only", action="store_true", help="접속 링크만 저장소 설명란에 올림")
    ap.add_argument("--dry-run", action="store_true", help="--publish-only 와 함께: 바뀔 설명란만 보여 줌")
    args = ap.parse_args(argv)
    return run(load(lenient=True), publish_only=args.publish_only, dry_run=args.dry_run)
