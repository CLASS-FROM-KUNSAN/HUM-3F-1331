"""관리 서버의 웹 쪽 — 권한 없음. 브라우저 요청을 받아 본체(core.py)에 넘기고 답을 돌려줄 뿐입니다.

이 파일은 낮은 계정(LOCAL SERVICE)으로 **혼자** 돌도록 따로 복사됩니다(scripts/admin_web_task.ps1). 그래서
- 표준 라이브러리만 쓰고 syncnote 의 다른 파일을 import 하지 않습니다(tests/test_admin_split.py 가 막음).
- 비밀번호·토큰을 저장하거나 비교하지 않고, 로그인 여부도 모릅니다. 판단은 모두 본체가 합니다.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import posixpath
import re
import socket
import ssl
import sys
import threading
import time
from collections.abc import Callable
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from multiprocessing import AuthenticationError
from multiprocessing.connection import Client
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

PROTOCOL = 2                       # 본체와 주고받는 형식. 바꾸면 웹 쪽을 다시 설치해야 함
COOKIE = "sn_admin"
MAX_BODY = 128 * 1024
MAX_TARGET = 2048
MAX_REPLY = 8 * 1024 * 1024
REPLY_SEC = 180                    # GitHub 에 코드를 올리는 요청이 가장 오래 걸림
# 본체 없이도 보여야 하는 오류 화면의 모양(값은 static/tokens.css 와 같아야 함 — 시험이 확인). 이 글만 CSP 에서 허용
ERROR_CSS = ("*{box-sizing:border-box}body{margin:0;min-height:100vh;background:#0e1524;color:#e6ebf5;font:16px/1.5 "
             "\"Malgun Gothic\",\"Apple SD Gothic Neo\",\"Noto Sans CJK KR\",\"Noto Sans KR\",system-ui,sans-serif;word-break:keep-all}"
             "main{max-width:460px;margin:0 auto;padding:24px 16px 32px}h1{margin:0 0 24px;font-size:24px;line-height:1.3}"
             "section{padding:16px;border:1px solid #c2414b;border-radius:12px;background:#2a1620}"
             "h2{margin:0 0 8px;font-size:20px}p{margin:0 0 16px;overflow-wrap:anywhere}"
             "small{display:block;margin-top:16px;font-size:13px;color:#9fb0ca}"
             "a{display:flex;align-items:center;justify-content:center;height:44px;border-radius:8px;background:#2563eb;color:#ffffff;"
             "font-size:14px;font-weight:700;text-decoration:none}a:focus-visible{outline:2px solid #93c5fd;outline-offset:2px}")
CSP = ("default-src 'self'; style-src 'self' 'sha256-"
       + base64.b64encode(hashlib.sha256(ERROR_CSS.encode("utf-8")).digest()).decode("ascii")
       + "'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
AGAIN_SEC = 15                     # 기다리면 풀릴 수 있는 오류 화면이 스스로 다시 여는 간격
# 본체에 묻지 않고 웹 쪽이 혼자 내는 오류: 코드 → (상태 번호, 제목, 할 일, 기다리면 풀릴 수 있나). 본체 것은 errors.py
ERRORS = {
    "core_down": (503, "관리 서버 본체가 꺼져 있습니다", "서버 PC에 로그온돼 있는지 확인하세요. 켜지는 중이면 잠시 뒤 열립니다.", True),
    "bad_request": (400, "요청을 읽을 수 없습니다", "홈에서 다시 들어가세요. 계속 나오면 화면을 새로 고치세요.", False),
    "too_long": (414, "주소가 너무 깁니다", "홈에서 다시 들어가세요.", False),
    "too_big": (413, "보낸 내용이 너무 큽니다", "내용을 줄여 다시 보내세요.", False),
    "method": (405, "쓸 수 없는 요청입니다", "홈에서 다시 들어가세요.", False),
}
Forward = Callable[[dict], dict]   # 요청 → {status, type, body(bytes), cookie, location}


# ---------------------------------------------------------------------------
# 정규화 — 웹과 본체가 **같은 함수**를 씁니다(본체는 이 모듈을 import). 정상 웹은 여기서 걸린 요청을
# 본체에 보내지 않으므로, 본체가 같은 검사에서 걸리는 요청을 받으면 '웹이 바뀌었다' 는 확실한 신호입니다.
# ---------------------------------------------------------------------------
_COOKIE_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_SAFE_PATH = "/-._~!$&'()*+,;=:@"
FIELDS = frozenset({"v", "method", "target", "ip", "port", "local", "cookie", "body"})


def normalize_target(target: str) -> str | None:
    """요청 주소의 정규형. 디코딩 한 번 → normpath → 다시 인코딩한 값이 원래와 같아야 함. 아니면 None."""
    if not isinstance(target, str) or not target.startswith("/") or len(target) > MAX_TARGET:
        return None
    if any(c in target for c in "\x00\\#") or any(ord(c) < 0x21 or ord(c) > 0x7e for c in target):
        return None
    path, _, query = target.partition("?")
    try:
        raw = unquote(path, errors="strict")
    except UnicodeDecodeError:
        return None
    if "\x00" in raw or "\\" in raw or "//" in raw or ".." in raw.split("/"):
        return None
    norm = posixpath.normpath(raw)
    if raw.endswith("/") and norm != "/":
        return None
    if norm != raw or quote(norm, safe=_SAFE_PATH) != path:
        return None
    return path + ("?" + query if query else "")


def normalize_cookie(value: str) -> str:
    """세션 쿠키 정규형(token_urlsafe(32) = 43자). 모양이 다르면 빈 값."""
    return value if isinstance(value, str) and _COOKIE_RE.fullmatch(value) else ""


def json_depth_ok(body: str, limit: int = 6) -> bool:
    """JSON 본문이 객체 하나이고 깊이가 limit 이하인가."""
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return False

    def depth(x, d=1):
        if d > limit:
            return False
        if isinstance(x, dict):
            return all(isinstance(k, str) and depth(v, d + 1) for k, v in x.items())
        if isinstance(x, list):
            return all(depth(v, d + 1) for v in x)
        return True
    return isinstance(data, dict) and depth(data)


def is_api(target: object) -> bool:
    """화면이 부른 것(JSON 으로 답함). 나머지는 사람이 연 주소라 오류 화면으로 답함."""
    return isinstance(target, str) and target.startswith("/api/")


def error_page(status: int, body: dict) -> bytes:
    """오류 화면 한 장. 스크립트·다른 파일 없이 뜸(본체가 꺼져도 보여야 하므로)."""
    esc = lambda k: html.escape(str(body.get(k, "")))  # noqa: E731
    wait = bool(body.get("retry"))
    note = f"{AGAIN_SEC}초마다 스스로 다시 확인합니다. " if wait else ""
    again = "홈으로" if status in (400, 404, 405, 413, 414) else "다시 확인"
    return ('<!DOCTYPE html>\n<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" '
            'content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">'
            '<meta name="color-scheme" content="dark">'
            + (f'<meta http-equiv="refresh" content="{AGAIN_SEC}">' if wait else "")
            + f'<title>{esc("title")} · sync-note</title><style>{ERROR_CSS}</style></head><body><main>'
              f'<h1>sync-note 관리 서버</h1><section role="alert"><h2>{esc("title")}</h2><p>{esc("message")}</p>'
              f'<a href="/">{again}</a><small>{note}오류 {esc("error")} · {status}</small></section></main></body></html>'
            ).encode("utf-8")


class CoreDown(Exception):
    """본체에 닿지 않음(꺼짐·재시작 중·로그온 전)."""


class ChannelClient:
    """본체로 가는 통로. 양쪽이 서로 열쇠를 확인한 뒤에만 요청을 보냅니다(가짜 본체에 비밀번호를 주지 않게)."""

    def __init__(self, port: int, key: bytes) -> None:
        self.port, self.key = port, key

    def __call__(self, req: dict) -> dict:
        try:
            with Client(("127.0.0.1", self.port), authkey=self.key) as conn:
                conn.send_bytes(json.dumps({**req, "v": PROTOCOL}).encode("utf-8"))
                if not conn.poll(REPLY_SEC):
                    raise CoreDown("답이 없음")
                head = json.loads(conn.recv_bytes(64 * 1024))
                return {**head, "body": conn.recv_bytes(MAX_REPLY)}
        except (OSError, EOFError, ValueError, AuthenticationError) as exc:
            raise CoreDown(type(exc).__name__) from exc


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self) -> None:
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)     # Windows: 다른 프로그램이 같은 포트를 가로채지 못하게
        if exclusive is not None:
            self.allow_reuse_address = False
            self.socket.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        super().server_bind()


def make_http(host: str, port: int, forward: Forward, ssl_ctx: ssl.SSLContext | None = None) -> ThreadingHTTPServer:
    secure = ssl_ctx is not None

    class Handler(BaseHTTPRequestHandler):
        server_version = "sync-note-admin"
        sys_version = ""
        timeout = 30                                  # 요청을 보내다 멈춘 연결을 붙잡아 두지 않음

        def log_message(self, fmt, *args):            # 주소만 있는 요청 줄도 남기지 않음(기록은 본체의 활동 기록)
            pass

        def _send(self, status: int, body: bytes, ctype: str, *, cookie: str = "", location: str = "") -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if cookie:
                self.send_header("Set-Cookie", f"{COOKIE}={cookie}; Path=/; HttpOnly; SameSite=Strict"
                                 + ("; Secure" if secure else ""))
            if location:
                self.send_header("Location", location)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _error(self, code: str) -> None:
            status, title, message, retry = ERRORS[code]
            body = {"error": code, "title": title, "message": message, "retry": retry}
            if is_api(getattr(self, "path", "")):
                return self._send(status, json.dumps(body, ensure_ascii=False).encode("utf-8"),
                                  "application/json; charset=utf-8")
            return self._send(status, error_page(status, body), "text/html; charset=utf-8")

        def send_error(self, code, message=None, explain=None):
            """http.server 가 스스로 내는 오류(모르는 메서드, 깨진 요청 줄)도 같은 모양·같은 보안 머리글로."""
            self.close_connection = True
            # 요청 줄이 깨지면 http.server 는 request_version 을 HTTP/0.9 로 둡니다. 3.10~3.11 은 그때 머리글을 아예
            # 보내지 않아 보안 머리글이 빠짐 — 1.0 으로 답해 언제나 머리글이 가게 함
            if not str(getattr(self, "request_version", "")).startswith("HTTP/1"):
                self.request_version = "HTTP/1.0"
            self._error({501: "method", 414: "too_long"}.get(int(code), "bad_request"))

        def _cookie(self) -> str:
            jar = SimpleCookie()
            try:
                jar.load(self.headers.get("Cookie", ""))
            except CookieError:
                return ""
            return jar[COOKIE].value if COOKIE in jar else ""

        def _pass(self, method: str, body: str = "") -> None:
            if len(self.path) > MAX_TARGET:
                return self._error("too_long")
            target = normalize_target(self.path)
            if target is None or (body and not json_depth_ok(body)):
                return self._error("bad_request")
            local = self.connection.getsockname()
            try:
                r = forward({"method": method, "target": target, "ip": self.client_address[0],
                             "port": int(self.client_address[1]), "local": f"{local[0]}:{local[1]}",
                             "cookie": normalize_cookie(self._cookie()), "body": body})
            except CoreDown:
                return self._error("core_down")
            return self._send(r["status"], r["body"], r["type"], cookie=r.get("cookie", ""),
                              location=r.get("location", ""))

        def do_GET(self):  # noqa: N802
            return self._pass("GET")

        def do_HEAD(self):  # noqa: N802
            return self._pass("GET")

        def do_POST(self):  # noqa: N802
            """JSON + 같은 출처만(CSRF)."""
            ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
            origin = self.headers.get("Origin", "")
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if ctype != "application/json" or not origin or urlsplit(origin).netloc != self.headers.get("Host", ""):
                    n = 0
                if n > MAX_BODY:
                    self.close_connection = True      # 본문을 읽지 않고 답함
                    return self._error("too_big")
                body = self.rfile.read(n).decode("utf-8") if 0 < n <= MAX_BODY else ""
            except ValueError:                        # 숫자가 아닌 길이 · UTF-8 아님
                body = ""
            return self._pass("POST", body) if body else self._error("bad_request")

    srv = _Server((host, port), Handler)
    if ssl_ctx is not None:
        srv.socket = ssl_ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    return srv


def tls_context(crt: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3       # 같은 tailnet 의 브라우저는 모두 1.3
    ctx.load_cert_chain(crt, key)
    return ctx


# ---------------------------------------------------------------------------
# 따로 돌 때: 본체가 link 폴더에 적어 둔 web.json 을 따라 열고, 바뀌면 다시 엽니다
# ---------------------------------------------------------------------------
def main(link: Path, *, wait: float = 5.0) -> None:
    cfg_path, srv, seen = link / "web.json", None, None
    while True:
        try:
            raw = cfg_path.read_bytes()
            if raw != seen:
                cfg = json.loads(raw)
                ctx = tls_context(str(link / "server.crt"), str(link / "server.key")) if cfg["https"] else None
                if srv is not None:
                    srv.shutdown()
                    srv.server_close()
                    srv = None
                srv = make_http(cfg["host"], cfg["port"], ChannelClient(cfg["core_port"], bytes.fromhex(cfg["key"])), ctx)
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                seen = raw
        except (OSError, ValueError, KeyError):        # 본체가 아직 안 떴거나 태일넷 IP 가 아직 없음 — 다시
            pass
        time.sleep(wait)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
