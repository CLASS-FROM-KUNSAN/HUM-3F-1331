"""경보와 인증 앱(TOTP) 통제권. 디스크에 남아 다시 켜도 풀리지 않습니다.

경보(여기)  비정상 접속 의심. 세 게이트를 지났어도 인증 앱 코드를 넣어야 들어오고, 승인도 인증 앱으로만.
            웹에서 코드로 풀 수 있음
잠금(control.py)  침해가 확실하거나 사용자가 긴급 잠금을 누름. 웹으로는 아무것도 안 되고 서버 PC 의
            scripts\\admin_unlock.bat 으로만 풂(unlock.py) — 뚫린 웹에 넣은 코드로 침입자가 풀 수 있으므로

서버 PC 의 스크립트도 같은 파일을 고치므로 읽을 때마다 바뀌었는지 봅니다.
"""

from __future__ import annotations

import json
import secrets as _rand
import threading
import time
from collections import deque
from collections.abc import Callable
from pathlib import Path

from ..logging_setup import get as get_logger
from . import totp

log = get_logger("admin_server.alarm")
FAIL_WINDOW, FAIL_MAX = 600, 10            # 10분 안에 모든 기기를 합쳐 10번 틀리면 경보
ODD_MAX = 20                               # 10분 안에 확인되지 않는 접속이 20번이면 경보
SETUP_HINT = "서버 PC에서 scripts\\setup.bat 또는 scripts\\doctor.bat 을 실행해 인증 앱을 등록하세요."


def stored_secret() -> str:
    from .. import secrets
    return secrets.get("admin_totp", required=False) or ""


def path_of(state_dir: Path) -> Path:
    return Path(state_dir) / "admin_server" / "alarm.json"


def _empty() -> dict:
    return {"on": False, "why": "", "at": 0, "id": "", "last_step": 0, "blocked": []}


class Alarm:
    def __init__(self, path: Path | None = None, *, secret: Callable[[], str] = stored_secret,
                 now: Callable[[], float] = time.time) -> None:
        self.path, self.secret, self.now = path, secret, now
        self._lock = threading.RLock()
        self._d, self._sig = _empty(), None
        self._seen = {"fail": deque(maxlen=FAIL_MAX), "odd": deque(maxlen=ODD_MAX)}

    # -- 디스크 ----------------------------------------------------------------
    def _load(self) -> dict:
        if self.path is None:
            return self._d
        try:
            st = self.path.stat()
        except FileNotFoundError:
            if self._sig is not None:              # 있던 파일이 사라짐: 풀린 것으로 보지 않고 메모리 값을 다시 적음
                self._save()
            return self._d
        except OSError:
            return self._d
        sig = (st.st_mtime_ns, st.st_size)
        if sig != self._sig:
            try:
                d = json.loads(self.path.read_text(encoding="utf-8"))
                if not (isinstance(d["on"], bool) and isinstance(d["blocked"], list) and isinstance(d["last_step"], int)):
                    raise ValueError
                self._d = {**_empty(), **d}
            except (OSError, ValueError, KeyError, TypeError):
                self._d = {**self._d, "on": True, "why": "경보 상태 파일을 읽을 수 없음", "at": int(self.now()),
                           "id": _rand.token_hex(8)}
            self._sig = sig
        return self._d

    def _save(self) -> None:
        if self.path is None:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".new")
            tmp.write_text(json.dumps(self._d, ensure_ascii=False), encoding="utf-8")
            tmp.replace(self.path)
            st = self.path.stat()
            self._sig = (st.st_mtime_ns, st.st_size)
        except OSError as exc:
            log.warning("경보 상태를 디스크에 적지 못했습니다(이번 실행 동안은 유지): %s", exc)

    # -- 경보 ------------------------------------------------------------------
    @property
    def on(self) -> bool:
        with self._lock:
            return self._load()["on"]

    @property
    def id(self) -> str:
        with self._lock:
            return self._load()["id"]

    def configured(self) -> bool:
        return bool(self.secret())

    def public(self) -> dict:
        with self._lock:
            d = self._load()
            return {"on": d["on"], "why": d["why"], "at": d["at"], "totp": self.configured(), "blocked": list(d["blocked"])}

    def ring(self, why: str) -> bool:
        """경보를 켬. 새로 켰으면 True."""
        with self._lock:
            if self._load()["on"]:
                return False
            self._d = {**self._d, "on": True, "why": why, "at": int(self.now()), "id": _rand.token_hex(8)}
            self._save()
            return True

    def clear(self) -> None:
        with self._lock:
            self._load()
            self._d = {**self._d, "on": False, "why": "", "at": 0, "id": ""}
            for q in self._seen.values():
                q.clear()
            self._save()

    def note(self, kind: str) -> bool:
        """이상한 일 하나(fail: 틀림 · odd: 확인되지 않는 접속). 짧은 시간에 너무 많으면 True(모든 기기를 합쳐서)."""
        with self._lock:
            q, t = self._seen[kind], self.now()
            q.append(t)
            return len(q) == q.maxlen and t - q[0] < FAIL_WINDOW

    def seen(self, kind: str) -> int:
        """경보까지 센 횟수(지금 창 안의 것만)."""
        with self._lock:
            return sum(self.now() - x < FAIL_WINDOW for x in self._seen[kind])

    def forget(self) -> None:
        with self._lock:
            for q in self._seen.values():
                q.clear()

    # -- 인증 앱 코드 -------------------------------------------------------------
    def verify(self, code: str) -> bool:
        """맞으면 그 코드를 써 버림(같은 코드 두 번 안 됨)."""
        secret = self.secret()
        if not secret:
            return False
        with self._lock:
            step = totp.match(secret, code, self.now(), self._load()["last_step"])
            if step is None:
                return False
            self.enrolled(step)
            return True

    def enrolled(self, step: int) -> None:
        with self._lock:
            self._load()
            self._d = {**self._d, "last_step": step}
            self._save()

    # -- 기기 차단 ----------------------------------------------------------------
    def blocked(self, ip: str, name: str) -> bool:
        with self._lock:
            return any(ip == b.get("ip") or (name and name == b.get("name")) for b in self._load()["blocked"])

    def block(self, ip: str, name: str) -> None:
        with self._lock:
            if not self.blocked(ip, name):
                self._d = {**self._d, "blocked": [*self._d["blocked"], {"ip": ip, "name": name}]}
                self._save()

    def unblock(self, ip: str) -> None:
        with self._lock:
            self._d = {**self._d, "blocked": [b for b in self._load()["blocked"] if b.get("ip") != ip]}
            self._save()
