"""중계의 문 — 관리 서버와 **같은 규칙, 따로 둔 상태**.

① 이 기기(Tailscale 목록) → ② 학번·비밀번호 → ③ Windows 계정 → (경보 중이면) ④ 인증 앱 코드.

규칙과 비교 방법은 관리 서버의 것을 그대로 씁니다(admin_server.checks·gate·alarm). 고치면 둘 다 바뀝니다.
상태는 하나도 나누지 않습니다:

  - 접속·쿠키       한쪽에 들어가 있어도 다른 쪽은 처음부터 확인
  - 틀린 횟수       한쪽에서 막혀도 다른 쪽은 그대로
  - 경보·기록       <데이터>/state/stream/ 의 alarm.json · audit.jsonl (관리 서버는 state/admin_server/)
  - 켜짐·꺼짐·잠금  관리 서버가 꺼졌거나 잠겨 있어도 중계는 그대로, 그 반대도

나누는 것은 둘: 비교할 비밀번호 자체와 인증 앱의 비밀값. 그래서 관리 서버에서 이미 쓴 인증 앱 코드는
여기서도 받지 않습니다 — 뚫린 관리 서버 화면에 넣은 코드로 곧바로 여기에 들어오지 못하게.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..admin_server import alarm as AL
from ..admin_server import checks, limits, totp
from ..admin_server.audit import Audit
from ..admin_server.gate import Gatekeeper, Session
from ..admin_server.local import norm_code, norm_id, norm_password
from ..logging_setup import get as get_logger

log = get_logger("stream.gate")

SESSION_SEC = 8 * 3600                    # 쿠키 수명 = 게이트의 절대 기한
STEPS = ("student", "pc", "totp")
NOT_READY = "이 PC 에 학번·비밀번호가 저장돼 있지 않아 로그인할 수 없습니다. PC 에서 scripts\\set_password.bat 을 실행하세요."
REASON = {
    "not_tailnet": "Tailscale 망 밖에서 들어온 접속입니다. 이 기기에서 Tailscale 을 켜고 다시 여세요.",
    "unknown_device": "이 기기가 송출하는 PC 의 Tailscale 기기 목록에 없거나 허용되지 않았습니다.",
    "blocked": "송출하는 PC 에서 이 기기를 차단했습니다.",
    "tailscale_down": "송출하는 PC 의 Tailscale 이 꺼져 있어 기기를 확인할 수 없습니다.",
}
WRONG = {"student": "학번 또는 비밀번호가 맞지 않습니다.", "pc": "Windows 사용자명 또는 비밀번호가 맞지 않습니다.",
         "totp": "코드가 맞지 않거나 이미 쓴 코드입니다. 새 코드가 나오면 다시 넣으세요."}
LABEL = {"student": "학번", "pc": "Windows 계정", "totp": "인증 앱 코드"}


def ready() -> bool:
    """비교할 학번·비밀번호가 이 PC 에 있는가."""
    try:
        checks.stored_student()
        return True
    except checks.NotConfigured:
        return False


def folder(state: Path) -> Path:
    return Path(state) / "stream"


class StreamAlarm(AL.Alarm):
    """중계만의 경보. 인증 앱 코드는 관리 서버에서 이미 쓴 것도 거절(읽기만 하고 그쪽 파일은 고치지 않음)."""

    def __init__(self, state: Path | None = None, **kw) -> None:
        super().__init__(folder(state) / "alarm.json" if state is not None else None, **kw)
        self._admin = AL.path_of(state) if state is not None else None

    def _used_there(self) -> int:
        if self._admin is None or not self._admin.exists():
            return 0
        return AL.Alarm(self._admin, secret=self.secret, now=self.now)._load()["last_step"]

    def verify(self, code: str) -> bool:
        secret = self.secret()
        if not secret:
            return False
        with self._lock:
            step = totp.match(secret, code, self.now(), max(self._load()["last_step"], self._used_there()))
            if step is None:
                return False
            self.enrolled(step)
            return True


class _Keeper(Gatekeeper):
    def has(self, sid: str) -> bool:
        with self._lock:
            return sid in self._sessions


@dataclass(frozen=True)
class View:
    """화면에 보여 줄 상태."""

    step: str                             # device | student | pc | totp | done
    device: str = ""
    ip: str = ""
    student: str = ""
    error: str = ""
    alarm: str = ""                       # 경보 중이면 이유
    totp: bool = False                    # 인증 앱이 등록돼 있는지
    ticket: str = ""                      # 새로 보낼 쿠키 값(바뀌었을 때만)


class Gate:
    def __init__(self, *, state: Path | None = None, allowed: list[str] | tuple = (),
                 device_check: Callable[[str], checks.DeviceResult] | None = None,
                 student_check: Callable[[str, str], bool] = checks.check_student,
                 pc_check: Callable[[str, str], tuple[bool, str]] = checks.check_pc,
                 alarm: AL.Alarm | None = None, on_alarm: Callable[[str], None] | None = None,
                 now: Callable[[], float] = time.time) -> None:
        self.keeper = _Keeper(now=now)
        self.alarm = alarm or StreamAlarm(state, now=now)
        self.audit = Audit(folder(state) / "audit.jsonl" if state is not None else None, now=now)
        self._devices = checks.DeviceList()
        self.allowed = list(allowed)                          # 서버 PC 창에서 바꾸면 바로 적용
        self._check_ip = device_check or (lambda ip: checks.check_device(ip, self._devices, allowed=self.allowed))
        self._student, self._pc, self._on_alarm = student_check, pc_check, on_alarm
        self._busy = threading.Lock()

    # -- 상태 --------------------------------------------------------------------
    def _step(self, s: Session) -> str:
        return "totp" if s.step == "done" and self.alarm.on and s.cleared != self.alarm.id else s.step

    def _device(self, ip: str) -> checks.DeviceResult:
        """기기 목록 + 이 중계에서 차단한 기기(목록을 못 읽을 때도 IP 로는 막음)."""
        d = self._check_ip(ip)
        return checks.DeviceResult(False, ip, reason="blocked") if self.alarm.blocked(ip, d.name) else d

    def _enter(self, ticket: str, ip: str, *, touch: bool = True) -> tuple[Session, checks.DeviceResult]:
        """요청마다 기기부터 다시 확인."""
        s = self.keeper.session(ticket or None, ip, touch=touch)
        d = self._device(ip)
        self.keeper.set_device(s, d.ok, d.name)
        return s, d

    def _view(self, s: Session, d: checks.DeviceResult, ticket: str, error: str = "") -> View:
        a = self.alarm.public()
        return View(step=self._step(s), device=d.name, ip=d.ip, student=s.student, alarm=a["why"] if a["on"] else "",
                    totp=a["totp"], ticket=s.sid if s.sid != ticket else "",
                    error=error or ("" if d.ok else REASON.get(d.reason, "이 기기를 확인하지 못했습니다.")))

    def look(self, ticket: str, ip: str) -> View:
        s, d = self._enter(ticket, ip)
        if not d.ok and d.reason not in ("tailscale_down", "blocked") and self.alarm.note("odd"):
            self.ring(f"확인되지 않는 접속이 10분 안에 {AL.ODD_MAX}번")
        return self._view(s, d, ticket)

    def ok(self, ticket: str, ip: str) -> bool:
        """이미 들어와 있는 접속인지. 세션을 새로 만들지 않고, 유휴 시간도 되돌리지 않음."""
        if not ticket or not self.keeper.has(ticket):
            return False
        s, d = self._enter(ticket, ip, touch=False)
        return s.sid == ticket and d.ok and self._step(s) == "done"

    def still(self, ticket: str, ip: str) -> bool:
        """듣거나 보는 중인 접속을 이어도 되는지. 이용 중이므로 유휴로 세지 않음.
        기기 목록을 잠깐 못 읽은 것만으로는 끊지 않음(다음 요청은 다시 확인)."""
        if not self.keeper.has(ticket):
            return False
        d = self._device(ip)
        s = self.keeper.session(ticket, ip)
        return s.sid == ticket and (d.ok or d.reason == "tailscale_down") and self._step(s) == "done"

    # -- 경보 --------------------------------------------------------------------
    def ring(self, why: str) -> None:
        if self.alarm.ring(why):
            self.audit.add("경보", ok=False, detail=why)
            log.warning("중계 경보: %s — 듣던 접속도 인증 앱 코드를 다시 넣어야 합니다.", why)
            if self._on_alarm is not None:
                threading.Thread(target=self._on_alarm, args=(why,), name="stream-alarm", daemon=True).start()

    def _missed(self, key: str, step: str, who: dict) -> str:
        left, lock = self.keeper.fail(key, step)
        self.audit.add(LABEL[step], ok=False, detail="잠김" if lock else "틀림", **who)
        if self.alarm.note("fail"):
            self.ring(f"10분 안에 {AL.FAIL_MAX}번 이상 틀림")
        return self._wait(lock) if lock else f"{WRONG[step]} {left}번 더 틀리면 막힙니다."

    @staticmethod
    def _wait(sec: int) -> str:
        return f"여러 번 틀려 막혀 있습니다. {(sec + 59) // 60}분 뒤에 다시 하거나, 송출하는 PC 에서 scripts\\admin_unlock.bat 을 실행해 푸세요."

    # -- 단계 하나 ------------------------------------------------------------------
    def submit(self, step: str, ticket: str, ip: str, name: str, secret: str) -> View:
        """단계 하나를 확인. 한 번에 하나씩 처리해 한꺼번에 여러 번 넣어 제한을 넘지 못하게."""
        with self._busy:
            s, d = self._enter(ticket, ip)
            if not d.ok or self._step(s) != step:             # 순서를 건너뛰었거나 그사이 끝남 — 지금 단계를 보여 줌
                return self._view(s, d, ticket)
            # 인증 앱 코드는 경우의 수가 적어 모든 기기를 합쳐서 셈
            who, key = {"device": d.name, "ip": ip}, "*" if step == "totp" else ip
            wait = self.keeper.locked(key, step)
            if wait:
                return self._view(s, d, ticket, self._wait(wait))
            try:
                ok, user = self._check(step, name, secret)
            except checks.NotConfigured:
                return self._view(s, d, ticket, NOT_READY)
            except Exception as exc:  # noqa: BLE001 — 확인할 수 없으면 들이지 않음. 예외 내용에는 비밀이 섞일 수 있어 종류만
                log.warning("중계 접속을 확인하지 못했습니다(%s): %s", step, type(exc).__name__)
                return self._view(s, d, ticket, "지금은 확인할 수 없습니다. 잠시 뒤 다시 하세요.")
            if not ok:
                return self._view(s, d, ticket, self._missed(key, step, who))
            self.keeper.passed(key, step)
            if step == "totp":
                s.cleared = self.alarm.id
            else:
                self.keeper.advance(s, step, who=user)
            self.audit.add(LABEL[step], detail="통과", **who)
            if s.step == "done":
                self.keeper.rotate(s)                         # 들어오면 쿠키 값을 새로
            return self._view(s, d, ticket)

    def _check(self, step: str, name: str, secret: str) -> tuple[bool, str]:
        if step == "student":
            sid = norm_id(name)
            return self._student(sid, norm_password(secret)), sid
        if step == "pc":
            return self._pc(name, norm_password(secret))
        return self.alarm.verify(norm_code(secret)), ""

    def clear_alarm(self, ticket: str, ip: str, code: str) -> str:
        """경보 끄기: 들어와 있는 접속 + 새 인증 앱 코드. 못 하면 이유."""
        with self._busy:
            if not self.ok(ticket, ip) or not self.alarm.on:
                return ""
            wait = self.keeper.locked("*", "totp")
            if wait:
                return self._wait(wait)
            if not self.alarm.verify(norm_code(code)):
                return self._missed("*", "totp", {"ip": ip})
            self.keeper.passed("*", "totp")
            self.alarm.clear()
            self.audit.add("경보 해제", detail="인증 앱", ip=ip)
            return ""

    def console(self, req: dict) -> dict:
        """서버 PC 의 admin_unlock.bat 이 시키는 것. 확인은 여기서 스스로 함. 웹으로는 닿지 않음."""
        with self._busy:
            return limits.console(req, alarm=self.alarm, gk=self.keeper, audit=self.audit, student=self._student,
                                  allowed=self.allowed)

    def logout(self, ticket: str, ip: str) -> None:
        if self.keeper.has(ticket):
            self.keeper.logout(self.keeper.session(ticket, ip))
