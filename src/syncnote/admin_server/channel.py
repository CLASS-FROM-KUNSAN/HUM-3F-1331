"""본체 쪽 통로 — 웹 쪽(낮은 계정)과 127.0.0.1 로만 이야기합니다.

열쇠(32바이트)는 본체가 뜰 때마다 새로 만들어 link 폴더의 web.json 에 적습니다. 그 폴더는 이 사용자와 웹 작업만
읽을 수 있습니다(scripts/admin_web_task.ps1). 연결마다 양쪽이 HMAC 으로 서로 확인하고, pickle 은 쓰지 않습니다.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
from collections.abc import Callable
from multiprocessing import AuthenticationError
from multiprocessing.connection import Client, Listener, answer_challenge, deliver_challenge
from pathlib import Path

from ..logging_setup import get as get_logger
from . import errors, tcptable, web

log = get_logger("admin_server.channel")
MAX_REQ = web.MAX_BODY * 6 + 64 * 1024     # JSON 으로 감싸면 글자마다 늘어날 수 있음
MAX_CALLS = 32
OLD_WEB = "웹 쪽 프로그램이 오래됐습니다. 서버 PC에서 scripts\\admin_web_task.ps1 을 다시 실행하세요."


def root() -> Path:
    """웹 쪽이 설치되는 폴더(관리자만 쓸 수 있음)."""
    return Path(os.environ.get("PROGRAMFILES") or r"C:\Program Files") / "sync-note-web"


def installed() -> bool:
    return os.name == "nt" and (root() / "web.py").is_file()


def outdated() -> bool:
    """설치된 web.py 가 지금 레포의 것과 다른가."""
    try:
        return (root() / "web.py").read_bytes() != Path(web.__file__).read_bytes()
    except OSError:
        return True


class Channel:
    def __init__(self, handle: Callable) -> None:
        self._handle = handle
        self.key = secrets.token_bytes(32)
        self._listener = Listener(("127.0.0.1", 0), backlog=16)
        self.port: int = self._listener.address[1]
        self._slots = threading.BoundedSemaphore(MAX_CALLS)

    def start(self) -> None:
        threading.Thread(target=self._loop, name="admin-channel", daemon=True).start()

    def close(self) -> None:
        self._listener.close()

    def _loop(self) -> None:
        while True:
            try:
                conn = self._listener.accept()
            except OSError:
                return
            peer = self._listener.last_accepted
            if not self._slots.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=self._one, args=(conn, peer), daemon=True).start()

    def peer_pid(self, peer) -> int | None:
        """통로에 붙은 상대 프로세스(웹이 말한 값이 아니라 Windows 연결표로)."""
        try:
            return tcptable.owner(peer[0], int(peer[1]), "127.0.0.1", self.port)
        except (TypeError, ValueError, IndexError, OSError):
            return None

    def rotate(self, link: Path | None = None) -> None:
        """열쇠를 새로. 예전 열쇠를 가진 쪽(장악된 웹 포함)은 더 못 붙음. link 의 web.json 은 지움(다시 publish 할 때까지)."""
        self.key = secrets.token_bytes(32)
        if link is not None:
            (link / "web.json").unlink(missing_ok=True)

    def _one(self, conn, peer=None) -> None:
        try:
            with conn:
                deliver_challenge(conn, self.key)          # 상대가 열쇠를 아는지
                answer_challenge(conn, self.key)           # 나도 아는지
                req = json.loads(conn.recv_bytes(MAX_REQ))
                if not isinstance(req, dict):
                    return
                if req.get("v") != web.PROTOCOL:
                    status, e = errors.make("old_web")
                    api = web.is_api(req.get("target"))
                    head = {"status": status, "type": "application/json; charset=utf-8" if api else "text/html; charset=utf-8"}
                    body = json.dumps(e, ensure_ascii=False).encode("utf-8") if api else web.error_page(status, e)
                else:
                    r = self._handle(req, self.peer_pid(peer))
                    head = {"status": r.status, "type": r.type, "cookie": r.cookie, "location": r.location}
                    body = r.body
                conn.send_bytes(json.dumps(head).encode("utf-8"))
                conn.send_bytes(body)
        except AuthenticationError:
            log.warning("열쇠가 맞지 않는 프로그램이 관리 서버 통로에 연결했습니다")
        except (OSError, EOFError, ValueError):
            pass
        except Exception:  # noqa: BLE001 — 요청 하나의 버그로 통로가 멈추지 않게(본문은 적지 않음)
            log.exception("관리 서버 요청 처리 실패")
        finally:
            self._slots.release()

    def publish(self, link: Path, *, host: str, port: int, https: bool) -> None:
        """웹 쪽이 따라 열 주소와 열쇠. 같은 폴더에서 바꿔치기하므로 권한은 폴더 것을 물려받습니다."""
        tmp = link / "web.json.new"
        tmp.write_text(json.dumps({"host": host, "port": port, "https": https, "core_port": self.port,
                                   "key": self.key.hex()}), encoding="utf-8")
        tmp.replace(link / "web.json")


def core_alive(link: Path) -> bool:
    """다른 본체가 이미 떠 있나(작업 스케줄러와 손으로 켠 것이 겹치지 않게)."""
    try:
        c = json.loads((link / "web.json").read_text(encoding="utf-8"))
        with Client(("127.0.0.1", c["core_port"]), authkey=bytes.fromhex(c["key"])):
            return True
    except (OSError, EOFError, ValueError, KeyError, TypeError, AuthenticationError):
        return False
