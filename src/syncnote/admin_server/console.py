"""서버 PC 콘솔 통로 — 소유자 토큰을 웹을 거치지 않고 본체에 넘기는 길(docs/ADMIN_COMPROMISE.md 2.4).

분리 모드에서는 승인 코드를 GitHub 에 못 올려도 웹 화면은 토큰을 받지 않습니다(장악된 웹이 폐기 전에 먼저 쓸 수
있으므로). 대신 서버 PC 에서 `python -m syncnote admin-server --owner-token` 을 실행해 넣습니다.

열쇠는 웹 통로와 **다른** 것이고 <데이터>/state/admin_server/console.json 에만 적힙니다. 이 폴더는 사용자 계정 것이며
권한 분리 설치 때 웹 작업은 데이터 폴더 접근이 거부됩니다(admin_web_task.ps1 -Deny). 그래서 웹의 열쇠로는 못 붙습니다.
"""

from __future__ import annotations

import json
import secrets
import threading
from collections.abc import Callable
from multiprocessing import AuthenticationError
from multiprocessing.connection import Client, Listener, answer_challenge, deliver_challenge
from pathlib import Path

from ..logging_setup import get as get_logger

log = get_logger("admin_server.console")
MAX_REQ = 16 * 1024
MAX_RES = 512 * 1024          # 접속·기기 목록이 길 수 있음


def path_of(state_dir: Path, server: str = "admin_server") -> Path:
    """server: admin_server(관리 서버) · stream(중계). 통로와 열쇠가 서버마다 따로."""
    return Path(state_dir) / server / "console.json"


class Console:
    def __init__(self, handle: Callable[[dict], dict], state_dir: Path, server: str = "admin_server") -> None:
        self._handle = handle
        self.key = secrets.token_bytes(32)
        self._listener = Listener(("127.0.0.1", 0), backlog=4)
        self.port: int = self._listener.address[1]
        self._file = path_of(state_dir, server)

    def start(self) -> None:
        self._file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._file.with_suffix(".tmp")
        tmp.write_text(json.dumps({"port": self.port, "key": self.key.hex()}), encoding="utf-8")
        tmp.replace(self._file)
        threading.Thread(target=self._loop, name="admin-console", daemon=True).start()

    def close(self) -> None:
        self._listener.close()
        self._file.unlink(missing_ok=True)

    def _loop(self) -> None:
        while True:
            try:
                conn = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn) -> None:
        try:
            with conn:
                deliver_challenge(conn, self.key)
                answer_challenge(conn, self.key)
                req = json.loads(conn.recv_bytes(MAX_REQ))
                out = self._handle(req if isinstance(req, dict) else {})
                conn.send_bytes(json.dumps(out, ensure_ascii=False).encode("utf-8"))
        except AuthenticationError:
            log.warning("열쇠가 맞지 않는 프로그램이 관리 서버 콘솔 통로에 연결했습니다")
        except (OSError, EOFError, ValueError):
            pass
        except Exception:  # noqa: BLE001 — 토큰이 섞일 수 있어 예외 글은 남기지 않음
            log.error("관리 서버 콘솔 요청 처리 실패")


def ask(state_dir: Path, req: dict, *, timeout: float = 120, server: str = "admin_server") -> dict:
    """콘솔 통로로 명령 하나. 본체가 없으면 ConnectionError."""
    try:
        c = json.loads(path_of(state_dir, server).read_text(encoding="utf-8"))
        with Client(("127.0.0.1", int(c["port"])), authkey=bytes.fromhex(c["key"])) as conn:
            conn.send_bytes(json.dumps(req).encode("utf-8"))
            if not conn.poll(timeout):
                raise ConnectionError("본체가 답하지 않습니다")
            return json.loads(conn.recv_bytes(MAX_RES))
    except (OSError, ValueError, KeyError, EOFError, AuthenticationError) as exc:
        raise ConnectionError(("중계 송출" if server == "stream" else "관리 서버 본체") + "에 닿지 않습니다(실행 중인지 확인)") from exc


def owner_token_cli(state_dir: Path, *, read=input, secret=None, out=print) -> int:
    """`admin-server --owner-token`: 승인을 기다리는 접속을 고르고 소유자 토큰을 넣음(입력은 화면에 안 보임)."""
    import getpass

    secret = secret or getpass.getpass
    try:
        pend = ask(state_dir, {"op": "pending"}).get("pending") or []
    except ConnectionError as exc:
        out(str(exc))
        return 1
    if not pend:
        out("승인을 기다리는 접속이 없습니다. 관리 화면에서 위험한 작업을 먼저 누르세요.")
        return 1
    for i, p in enumerate(pend, 1):
        out(f"  {i}. {p['wants']}  · 확인값 {p['check']}  · {p['device']} ({p['ip']})  [{p['id']}]")
    pick = read("어느 접속을 승인할까요? 번호: ").strip()
    if not pick.isdecimal() or not 1 <= int(pick) <= len(pend):
        out("취소했습니다.")
        return 1
    chosen = pend[int(pick) - 1]
    out("확인값이 관리 화면·GitHub 경보에 보이는 것과 같은지 보고 넣으세요. 토큰은 확인한 뒤 바로 폐기됩니다.")
    tok = secret("GitHub classic 토큰(repo + workflow): ")
    try:
        r = ask(state_dir, {"op": "owner_token", "id": chosen["id"], "token": tok})
    except ConnectionError as exc:
        out(str(exc))
        return 1
    finally:
        tok = ""
    if not r.get("ok"):
        out(f"승인하지 않았습니다: {r.get('message', '')}")
        if r.get("alive"):
            out("방금 넣은 토큰은 폐기하지 않아 아직 쓸 수 있습니다. 새로 만든 것이면 https://github.com/settings/tokens 에서 지우세요.")
        return 1
    word = {"revoked": "자동으로 폐기했습니다", "requested": "폐기를 요청했습니다(몇 분 뒤 목록에서 확인)"}.get(
        r.get("revoked"), "자동 폐기에 실패했습니다 — https://github.com/settings/tokens 에서 직접 지우세요")
    out(f"{r.get('login')} 계정으로 확인했습니다. '{r.get('wants')}' 를 승인했습니다. 토큰: {word}.")
    out("관리 화면에서 같은 작업을 다시 누르면 실행됩니다.")
    return 0
