"""내장 오디오 서버: 인코딩된 바이트를 여러 청취자에게 나눠 보냅니다.

Icecast 같은 별도 서버 없이 표준 라이브러리(http.server)만으로 돕니다.
mp3 / aac(ADTS) 는 프레임마다 동기 신호가 있어서, 청취자가 중간에
들어와도 다음 프레임부터 바로 재생됩니다. 그래서 헤더를 따로 들고
있을 필요가 없습니다(ogg/opus 는 그게 안 돼서 고르지 않았습니다).

느린 청취자 하나가 전체를 막으면 안 됩니다. 청취자마다 큐를 따로
두고, 큐가 가득 차면(=client_buffer_kb 만큼 밀리면) 그 청취자만
끊습니다. 송출은 계속됩니다.

로그인 방식(auth = "login", 기본): 게이트를 모두 지난 접속만(gate.py). 주소에는 아무 비밀도 없습니다.

  GET  /                 게이트 화면 또는 재생 페이지
  POST /gate/<단계>      student · pc · totp
  POST /alarm /logout    경보 끄기(인증 앱) · 나가기
  GET  /live             오디오 스트림
  GET  /screen           화면(screen.py, 켰을 때만)
  GET  /status           JSON 상태

토큰 방식(auth = "token"): /live · / · /status 에 ?t=<토큰>. 화면은 볼 수 없습니다.
"""

from __future__ import annotations

import hmac
import html
import json
import queue
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from ..logging_setup import get as get_logger
from . import pages
from .gate import SESSION_SEC, STEPS

log = get_logger("stream.hub")

CONTENT_TYPES = {"mp3": "audio/mpeg", "aac": "audio/aac"}
CHUNK = 4096
COOKIE = "syncnote_stream"
MAX_BODY = 4096
RECHECK = 5.0                     # 듣거나 보는 중에도 이 간격으로 접속을 다시 확인


@dataclass
class _Listener:
    addr: str
    q: queue.Queue
    since: float = field(default_factory=time.time)
    dropped: bool = False


class Hub:
    """인코더 출력 -> 청취자 큐들."""

    def __init__(self, *, max_listeners: int = 5, client_buffer_kb: int = 512) -> None:
        self.max_listeners = int(max_listeners)
        # 큐 한 칸 = CHUNK 바이트. 최소 4칸은 둡니다.
        self.slots = max(4, int(client_buffer_kb) * 1024 // CHUNK)
        self._lock = threading.Lock()
        self._listeners: list[_Listener] = []
        self.bytes_in = 0
        self.closed = False
        self.total_listeners = 0

    # -- 청취자 --------------------------------------------------------
    def join(self, addr: str) -> _Listener | None:
        with self._lock:
            if self.closed:
                return None
            if self.max_listeners > 0 and len(self._listeners) >= self.max_listeners:
                return None
            lst = _Listener(addr=addr, q=queue.Queue(maxsize=self.slots))
            self._listeners.append(lst)
            self.total_listeners += 1
        log.info("청취자 접속: %s (현재 %d명)", addr, self.count)
        return lst

    def leave(self, lst: _Listener) -> None:
        with self._lock:
            if lst in self._listeners:
                self._listeners.remove(lst)
        log.info("청취자 나감: %s (현재 %d명)%s", lst.addr, self.count,
                 " — 너무 느려서 끊었습니다" if lst.dropped else "")

    @property
    def count(self) -> int:
        with self._lock:
            return len(self._listeners)

    # -- 인코더 쪽 -----------------------------------------------------
    def publish(self, chunk: bytes) -> None:
        if not chunk:
            return
        self.bytes_in += len(chunk)
        with self._lock:
            listeners = list(self._listeners)
        for lst in listeners:
            if lst.dropped:
                continue
            try:
                lst.q.put_nowait(chunk)
            except queue.Full:
                lst.dropped = True
                try:
                    lst.q.put_nowait(None)  # 깨워서 끝내게
                except queue.Full:
                    pass

    def close(self) -> None:
        with self._lock:
            self.closed = True
            listeners = list(self._listeners)
        for lst in listeners:
            try:
                lst.q.put_nowait(None)
            except queue.Full:
                lst.dropped = True


def check_token(expected: str, given: str) -> bool:
    if not expected:
        return True
    return hmac.compare_digest(expected.encode(), (given or "").encode())


def player_html(title: str, stream_path: str, token: str) -> str:
    src = stream_path + (f"?t={html.escape(token, quote=True)}" if token else "")
    t = html.escape(title)
    return f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{t}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem}}
audio{{width:100%}}</style></head>
<body><h1>{t}</h1>
<audio controls autoplay preload="none" src="{src}"></audio>
<p>소리가 안 나면 재생 버튼을 누르세요. 끊기면 새로고침하세요.</p>
</body></html>"""


def make_server(hub: Hub, *, host: str, port: int, path: str, codec: str, token: str,
                player_page: bool = True, title: str = "실시간 송출", gate=None, screen=None,
                https: bool = False, proxied: bool = False) -> ThreadingHTTPServer:
    """gate 가 있으면 로그인 방식(token 은 안 봄). https = 접속하는 쪽이 HTTPS(serve/funnel).
    proxied = 앞에 tailscale 이 있어 X-Forwarded-For 를 믿어도 됨."""
    stream_path = "/" + path.lstrip("/")
    ctype = CONTENT_TYPES[codec]
    # __Host- : 같은 이름의 다른 주소가 이 쿠키를 심거나 바꾸지 못함(HTTPS 에서만 쓸 수 있는 이름)
    cookie = "__Host-" + COOKIE if https else COOKIE

    class Handler(BaseHTTPRequestHandler):
        server_version = "syncnote-stream"
        sys_version = ""
        timeout = 30                      # 보내다 만 요청·받지 않는 접속이 스레드를 계속 잡지 못하게

        def log_message(self, fmt, *args):  # noqa: A003 - http.server 의 이름
            log.debug("%s %s", self.address_string(), fmt % args)

        def _deny(self, code: int, msg: str) -> None:
            body = msg.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        # -- 로그인 방식 --------------------------------------------------
        def _who(self) -> str:
            """접속한 주소. tailscale serve/funnel 은 X-Forwarded-For 를 스스로 채움."""
            peer = self.client_address[0]
            if proxied and peer in ("127.0.0.1", "::1"):
                return (self.headers.get("X-Forwarded-For") or peer).split(",")[-1].strip()[:64]
            return peer

        def _ticket(self) -> str:
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == cookie:
                    return v
            return ""

        def _set_cookie(self, ticket: str, age: int = SESSION_SEC) -> None:
            self.send_header("Set-Cookie", f"{cookie}={ticket}; Path=/; HttpOnly; SameSite=Lax; Max-Age={age}"
                             + ("; Secure" if https else ""))

        def _html(self, body: bytes, code: int = 200, ticket: str = "") -> None:
            self.send_response(code)
            if ticket:
                self._set_cookie(ticket)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", pages.CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def _home(self, ticket: str = "", *, forget: bool = False) -> None:
            self.send_response(303)
            if ticket or forget:
                self._set_cookie(ticket, 0 if forget else SESSION_SEC)
            self.send_header("Location", "/")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _same_site(self) -> bool:
            """다른 사이트가 대신 보낸 요청인지."""
            site = self.headers.get("Sec-Fetch-Site")
            if site:
                return site in ("same-origin", "none")
            origin = self.headers.get("Origin")
            return not origin or urlsplit(origin).netloc in (self.headers.get("Host"), self.headers.get("X-Forwarded-Host"))

        def do_POST(self):  # noqa: N802 - http.server 의 이름
            size = self.headers.get("Content-Length") or ""
            if gate is None or self.path not in ("/alarm", "/logout", *(f"/gate/{x}" for x in STEPS)):
                self._deny(404, "없는 경로입니다.")
            elif not size.isdecimal() or int(size) > MAX_BODY:
                self._deny(413, "요청이 너무 큽니다.")
            elif not self._same_site():
                self._deny(403, "다른 사이트에서 보낸 요청입니다.")
            else:
                form = parse_qs(self.rfile.read(int(size)).decode("utf-8", "replace"), keep_blank_values=True)
                name, secret = form.get("name", [""])[0], form.get("secret", [""])[0]
                mine, who = self._ticket(), self._who()
                if self.path == "/logout":
                    gate.logout(mine, who)
                    self._home(forget=True)
                elif self.path == "/alarm":
                    why = gate.clear_alarm(mine, who, secret)
                    if why:
                        self._front(gate.look(mine, who), why, 401)
                    else:
                        self._home()
                else:
                    v = gate.submit(self.path.rpartition("/")[2], mine, who, name, secret)
                    if v.error:
                        self._front(v, code=401)
                    else:                          # 새로고침해도 다시 보내지 않게
                        self._home(v.ticket)

        def _front(self, v, error: str = "", code: int = 200) -> None:
            page = (pages.watch(title, stream_path, screen=screen is not None, alarm=v.alarm, error=error)
                    if v.step == "done" else pages.gate(title, v))
            self._html(page, code, v.ticket)

        def _gated(self, path: str) -> None:
            if path == "/":
                self._front(gate.look(self._ticket(), self._who()))
            elif path not in (stream_path, "/status", "/screen"):
                self._deny(404, "없는 경로입니다.")
            elif not gate.ok(self._ticket(), self._who()):
                self._deny(401, "로그인이 필요합니다. 이 주소의 첫 화면에서 들어가세요.")
            elif path == stream_path:
                self._stream()
            elif path == "/screen":
                self._screen()
            else:
                self._status()

        def _watching(self):
            """부르면 듣거나 보는 것을 이어도 되는지. 나가기는 바로, 기기·경보는 RECHECK 마다 확인."""
            ticket, who = self._ticket(), self._who()
            last = [time.monotonic()]

            def still() -> bool:
                if gate is None:
                    return True
                if not gate.keeper.has(ticket):
                    return False
                if time.monotonic() - last[0] < RECHECK:
                    return True
                last[0] = time.monotonic()
                return gate.still(ticket, who)
            return still

        def _status(self) -> None:
            info = {"listeners": hub.count, "bytes": hub.bytes_in, "codec": codec}
            if screen is not None:
                info |= {"viewers": screen.viewers, "screen_error": bool(screen.error)}
            body = json.dumps(info).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _screen(self) -> None:
            if screen is None:
                self._deny(404, "화면 중계가 꺼져 있습니다([stream.screen] enabled).")
                return
            if not screen.join():
                self._deny(503, "보는 사람이 가득 찼거나 송출이 끝났습니다.")
                return
            log.info("화면 보기 시작: %s (현재 %d명)", self._who(), screen.viewers)
            still, seen = self._watching(), 0
            try:
                self.send_response(200)
                self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
                self.send_header("Cache-Control", "no-cache, no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"--frame\r\n")
                while still() and (got := screen.next(seen)) is not None:
                    seen, frame = got
                    if frame:                      # 경계를 바로 뒤에 붙여야 크롬이 이 그림을 곧바로 그림
                        self.wfile.write(b"Content-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n" % len(frame)
                                         + frame + b"\r\n--frame\r\n")
            except OSError:                        # 끊김 · 30초 동안 받지 않음
                pass
            finally:
                screen.leave()
                log.info("화면 보기 끝: %s (현재 %d명)", self._who(), screen.viewers)

        def do_GET(self):  # noqa: N802 - http.server 의 이름
            url = urlsplit(self.path)
            if gate is not None:
                self._gated(url.path)
                return
            given = (parse_qs(url.query).get("t") or [""])[0]
            if not check_token(token, given):
                self._deny(403, "토큰이 맞지 않습니다.")
                return
            if url.path == stream_path:
                self._stream()
            elif url.path == "/status":
                self._status()
            elif url.path == "/" and player_page:
                body = player_html(title, stream_path, given).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self._deny(404, "없는 경로입니다.")

        def _stream(self) -> None:
            who = f"{self._who()} {self.headers.get('Tailscale-User-Login', '')}".strip()
            still = self._watching()
            lst = hub.join(who)
            if lst is None:
                self._deny(503, "청취자 수가 가득 찼거나 송출이 끝났습니다.")
                return
            try:
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Cache-Control", "no-cache, no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                while True:
                    chunk = lst.q.get()
                    if chunk is None or not still():
                        break                      # 송출 끝 · 나가기 · 기기가 빠짐 · 경보
                    self.wfile.write(chunk)
            except OSError:                        # 끊김 · 30초 동안 받지 않음
                pass
            finally:
                hub.leave(lst)

    class Server(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            """끊긴 접속의 긴 오류 자취를 화면에 쏟지 않게."""
            log.debug("요청 처리 중 끊김: %s", client_address, exc_info=True)

    server = Server((host, int(port)), Handler)
    server.daemon_threads = True
    return server
