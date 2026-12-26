"""관리 서버 3중 게이트의 상태 기계(순수 — 네트워크·Qt 없음).

단계: device(이 기기, 자동) → student(학번·비밀번호) → pc(Windows 계정) → done.
단계 판단은 서버 세션이 합니다 — 화면(gate.js)을 고쳐도 문은 열리지 않습니다.

- 세션은 접속 IP 에 묶입니다(다른 IP 에서 같은 쿠키를 쓰면 새 세션). 기기가 바뀌면 처음부터.
- 유휴 30분(설정)·절대 8시간이 지나면 끝.
- 실패 제한: IP·게이트별 5번 틀리면 5분 잠금, 다시 잠길 때마다 두 배(최대 1시간). 통과하면 그 게이트 기록을 지움.
"""

from __future__ import annotations

import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

STEPS = ("device", "student", "pc", "done")
MAX_FAILS = 5
LOCK_SEC = 300
LOCK_MAX_SEC = 3600
ABSOLUTE_SEC = 8 * 3600


@dataclass
class Session:
    sid: str
    ip: str
    created: float
    seen: float
    step: str = "device"
    device_name: str = ""
    student: str = ""
    pc_user: str = ""

    def public(self, *, server: str, device: dict) -> dict:
        """화면에 주는 상태(gate.js 계약). 비밀번호·쿠키 값은 넣지 않음."""
        return {"server": server, "step": self.step, "device": device,
                "student": self.student if self.step in ("pc", "done") else "",
                "pc_user": self.pc_user if self.step == "done" else ""}


@dataclass
class _Fails:
    count: int = 0
    locks: int = 0
    until: float = 0.0


@dataclass
class Gatekeeper:
    idle_sec: float = 30 * 60
    now: Callable[[], float] = time.time
    _sessions: dict[str, Session] = field(default_factory=dict)
    _fails: dict[tuple[str, str], _Fails] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    # -- 세션 ---------------------------------------------------------------
    def session(self, sid: str | None, ip: str) -> Session:
        """쿠키(sid)와 접속 IP 로 세션을 찾거나 새로 만듦. 만료·IP 불일치면 새 세션."""
        t = self.now()
        with self._lock:
            s = self._sessions.get(sid or "")
            if s is not None and (s.ip != ip or t - s.seen > self.idle_sec or t - s.created > ABSOLUTE_SEC):
                self._sessions.pop(s.sid, None)
                s = None
            if s is None:
                s = Session(sid=secrets.token_urlsafe(32), ip=ip, created=t, seen=t)
                self._sessions[s.sid] = s
            s.seen = t
            # 오래된 세션 청소(메모리만 씀)
            for k in [k for k, v in self._sessions.items() if t - v.seen > self.idle_sec]:
                self._sessions.pop(k, None)
            return s

    def logout(self, s: Session) -> Session:
        with self._lock:
            self._sessions.pop(s.sid, None)
        return self.session(None, s.ip)

    def set_device(self, s: Session, ok: bool, name: str) -> None:
        """기기 게이트 결과 반영. 기기가 바뀌었거나 실패면 처음부터."""
        with self._lock:
            if not ok:
                s.step, s.device_name, s.student, s.pc_user = "device", "", "", ""
                return
            if s.device_name and s.device_name != name:
                s.student, s.pc_user = "", ""
                s.step = "device"
            s.device_name = name
            if s.step == "device":
                s.step = "student"

    # -- 실패 제한 -----------------------------------------------------------
    def locked(self, ip: str, gate: str) -> int:
        """잠겨 있으면 남은 초, 아니면 0."""
        f = self._fails.get((ip, gate))
        if f is None:
            return 0
        return max(0, int(f.until - self.now() + 0.999))

    def fail(self, ip: str, gate: str) -> tuple[int, int]:
        """틀림 기록 → (남은 기회, 잠금 초). 잠기면 (0, 초)."""
        with self._lock:
            f = self._fails.setdefault((ip, gate), _Fails())
            f.count += 1
            if f.count >= MAX_FAILS:
                f.locks += 1
                sec = min(LOCK_MAX_SEC, LOCK_SEC * (2 ** (f.locks - 1)))
                f.until = self.now() + sec
                f.count = 0
                return 0, sec
            return MAX_FAILS - f.count, 0

    def passed(self, ip: str, gate: str) -> None:
        with self._lock:
            self._fails.pop((ip, gate), None)

    # -- 단계 진행 ------------------------------------------------------------
    def advance(self, s: Session, gate: str, *, who: str) -> None:
        """gate 통과. 호출 전에 s.step == gate 인지 확인할 것(order_ok)."""
        with self._lock:
            if gate == "student":
                s.student, s.step = who, "pc"
            elif gate == "pc":
                s.pc_user, s.step = who, "done"

    @staticmethod
    def order_ok(s: Session, gate: str) -> bool:
        return s.step == gate
