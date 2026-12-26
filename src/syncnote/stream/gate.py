"""중계를 듣고 보는 사람 확인: 학번 + 비밀번호.

비교 대상은 **이 PC 에 저장된 eClass 학번·비밀번호 하나**입니다(관리 서버의 학번 확인과 같은 값).
다른 사람의 학교 비밀번호는 받지도, 학교 서버에 보내 확인하지도 않습니다. 그래서 들을 수 있는 사람은
이 PC 의 주인뿐입니다.

주소가 공개돼 있다고 가정합니다(public 저장소 이슈 + funnel). 그래서
  - 한 주소에서 5번 틀리면 10분, 주소를 바꿔 가며 틀려도 모두 합쳐 30번이면 1시간 동안 새 로그인을 막음.
    이미 로그인한 접속은 그대로 둡니다 — 남이 일부러 틀려서 듣던 것을 끊지 못하게.
  - 학번과 비밀번호 중 무엇이 틀렸는지 알려 주지 않음. 입력값은 로그에 남기지 않음.
  - 접속 표(쿠키)는 메모리에 해시로만 두고, 송출이 끝나면 모두 사라짐.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from collections.abc import Callable

from ..logging_setup import get as get_logger

log = get_logger("stream.gate")

PER_ADDR, WAIT_SEC = 5, 600
TOTAL, TOTAL_WAIT = 30, 3600             # 주소를 아무리 바꿔도 하루 720번까지만 넣어 볼 수 있음
SESSION_SEC = 12 * 3600
MAX_SESSIONS, MAX_ADDRS = 20, 2000

WRONG = "학번 또는 비밀번호가 맞지 않습니다."
NOT_READY = "이 PC 에 학번·비밀번호가 저장돼 있지 않아 로그인할 수 없습니다. PC 에서 scripts\\set_password.bat 을 실행하세요."


def _check(sid: str, password: str) -> bool:
    from ..admin_server.checks import check_student
    return check_student(sid, password)


def ready() -> bool:
    """비교할 학번·비밀번호가 이 PC 에 있는가."""
    from ..admin_server.checks import NotConfigured, stored_student
    try:
        stored_student()
        return True
    except NotConfigured:
        return False


def _hash(ticket: str) -> str:
    return hashlib.sha256(ticket.encode("utf-8", "replace")).hexdigest()


class Gate:
    def __init__(self, *, check: Callable[[str, str], bool] = _check, now: Callable[[], float] = time.monotonic) -> None:
        self._check, self._now = check, now
        self._lock = threading.Lock()
        self._sessions: dict[str, float] = {}             # 표의 해시 → 끝나는 때
        self._miss: dict[str, tuple[int, float]] = {}     # 주소 → (틀린 횟수, 처음 틀린 때). "" = 전체

    # -- 틀린 횟수 ---------------------------------------------------------
    def _left(self, key: str, most: int) -> float:
        """막혀 있으면 남은 초, 아니면 0. 기한이 지난 기록은 지움."""
        n, at = self._miss.get(key, (0, 0.0))
        left = at + (WAIT_SEC if key else TOTAL_WAIT) - self._now()
        if n and left <= 0:
            self._miss.pop(key, None)
            return 0
        return left if n >= most else 0

    def _missed(self, addr: str) -> None:
        now = self._now()
        for key, most in ((addr, PER_ADDR), ("", TOTAL)):
            n, at = self._miss.get(key, (0, now))
            # 막히는 순간부터 기다리는 시간을 셈
            self._miss[key] = (n + 1, now if n + 1 >= most else at)
        if len(self._miss) > MAX_ADDRS:                   # 주소를 바꿔 가며 메모리를 채우지 못하게
            for key in [k for k, (_, at) in self._miss.items() if k and now - at > WAIT_SEC] or [
                    next(k for k in self._miss if k)]:
                self._miss.pop(key, None)

    # -- 로그인 ------------------------------------------------------------
    def login(self, addr: str, sid: str, password: str) -> tuple[str, str]:
        """(접속 표, 이유). 표가 비면 실패. 확인까지 잠금 안에서 해서 한꺼번에 여러 번 넣지 못하게."""
        from ..admin_server.checks import NotConfigured
        from ..admin_server.local import norm_id, norm_password

        with self._lock:
            left = max(self._left(addr, PER_ADDR), self._left("", TOTAL))
            if left > 0:
                return "", f"여러 번 틀려 막혀 있습니다. {int(left // 60) + 1}분 뒤에 다시 하세요."
            try:
                ok = self._check(norm_id(sid), norm_password(password))
            except NotConfigured:
                return "", NOT_READY
            except Exception as exc:  # noqa: BLE001 — 키링을 못 읽음 등. 확인할 수 없으면 들이지 않음
                log.error("로그인을 확인하지 못했습니다: %s", type(exc).__name__)
                return "", "지금은 확인할 수 없습니다. 잠시 뒤 다시 하세요."
            if not ok:
                self._missed(addr)
                n = self._miss[addr][0]
                log.warning("중계 로그인 실패: %s (%d번째)", addr, n)
                return "", WRONG + (f" {PER_ADDR - n}번 더 틀리면 막힙니다." if n < PER_ADDR else " 10분 동안 막힙니다.")
            self._miss.pop(addr, None)
            now = self._now()
            self._sessions = {k: t for k, t in self._sessions.items() if t > now}
            while len(self._sessions) >= MAX_SESSIONS:
                self._sessions.pop(next(iter(self._sessions)))
            ticket = secrets.token_urlsafe(32)
            self._sessions[_hash(ticket)] = now + SESSION_SEC
            log.info("중계 로그인: %s", addr)
            return ticket, ""

    def ok(self, ticket: str) -> bool:
        if not ticket:
            return False
        with self._lock:
            return self._sessions.get(_hash(ticket), 0.0) > self._now()

    def logout(self, ticket: str) -> None:
        with self._lock:
            self._sessions.pop(_hash(ticket), None)
