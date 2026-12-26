"""본체 쪽 감시 — 무결성 검사, 잠금 때 할 일, 소유자 명령(control 깃발) 처리(docs/ADMIN_COMPROMISE.md 3·4장).

- 무결성: 설치된 웹 파일(Program Files\\sync-note-web\\web.py)의 해시를 처음 본 값과 비교. 바뀌었으면 잠금.
  레포의 web.py 와 다른 것(업데이트 뒤 재설치 전)은 변조가 아니라 '오래됨' 으로 보고 경고만.
- 잠금 때: 통로 열쇠 폐기, 웹 작업 정지 시도, GitHub 비공개 권고로 경보(비밀 없음).
- 깃발: revoke_sessions · rotate · unlock.request(네 가지 확인의 증명과 무결성을 통과해야 풂, reinstall 이
  남아 있으면 안 풂).
"""

from __future__ import annotations

import hashlib
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path

from ..logging_setup import get as get_logger
from . import alarm, channel, unlock, web
from .control import Control

log = get_logger("admin_server.guard")
WEB_TASK = r"\Sync Note\AdminWeb"
INTEGRITY_SEC = 15 * 60
TICK_SEC = 5.0
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _sha(p: Path) -> str:
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError:
        return ""


class Integrity:
    """설치된 web.py 를 처음 본 값과 비교."""

    def __init__(self, state_dir: Path | None, *, installed: Path | None = None, repo: Path | None = None) -> None:
        self.record = Path(state_dir) / "admin_server" / "web.sha256" if state_dir is not None else None
        self.installed = installed or channel.root() / "web.py"
        self.repo = repo or Path(web.__file__)

    def check(self) -> str:
        """문제가 있으면 사유(잠금), 없으면 빈 값."""
        if not self.installed.exists():
            return ""                                  # 분리 모드가 아님
        now = _sha(self.installed)
        if not now:
            return "web_unreadable"
        if self.record is None:
            return ""
        before = self.record.read_text(encoding="utf-8").strip() if self.record.exists() else ""
        if not before:
            self._save(now)
            if now != _sha(self.repo):
                log.warning("%s", channel.OLD_WEB)
            return ""
        if before != now and now == _sha(self.repo):    # 업데이트 뒤 admin_web_task.ps1 을 다시 실행한 정상 재설치
            self._save(now)
            return ""
        return "" if before == now else "web_tampered"

    def accept_reinstall(self) -> bool:
        """잠금 해제 조건: 설치된 web.py 가 레포의 것과 같음(정상 재설치). 맞으면 그 해시를 새 기준으로."""
        if not self.installed.exists():
            return True
        now = _sha(self.installed)
        if not now or now != _sha(self.repo):
            return False
        self._save(now)
        return True

    def _save(self, h: str) -> None:
        if self.record is not None:
            self.record.parent.mkdir(parents=True, exist_ok=True)
            self.record.write_text(h, encoding="utf-8")


def stop_web_task(run=subprocess.run) -> bool:
    """웹 작업을 멈춰 봄(작업 권한이 없으면 실패할 수 있음 — 그래도 통로 열쇠는 이미 바뀜)."""
    try:
        cp = run(["schtasks", "/End", "/TN", WEB_TASK], capture_output=True, text=True, encoding="utf-8",
                 errors="replace", timeout=30, creationflags=_NO_WINDOW)
        return cp.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class Watcher:
    """잠금·깃발·무결성을 주기적으로 처리. server.run 이 띄움."""

    def __init__(self, *, control: Control, gatekeeper, audit, integrity: Integrity,
                 lockdown: Callable[[str, str], None],
                 rotate: Callable[[], None] = lambda: None, republish: Callable[[], None] = lambda: None,
                 alert: Callable[[str], None] = lambda _t: None, anchor: Callable[[], None] = lambda: None, stop_web: Callable[[], bool] = stop_web_task,
                 now: Callable[[], float] = time.time,
                 secret: Callable[[], str] = alarm.stored_secret) -> None:
        self.c, self.gk, self.audit, self.integrity = control, gatekeeper, audit, integrity
        self.lockdown, self.rotate, self.republish, self.alert, self.stop_web = lockdown, rotate, republish, alert, stop_web
        self.now, self.secret, self.anchor = now, secret, anchor
        self._seen_lock = control.active() is not None
        self._checked = 0.0
        self._jobs: list[list] = []                      # [간격, 마지막, 할 일]

    def on_lockdown(self, reason: str, detail: str) -> None:
        """잠기면 할 일(core.lockdown · 원격 잠금 모두)."""
        self.anchor()
        self.rotate()
        stopped = self.stop_web()
        self.alert(f"관리 서버를 잠갔습니다.\n\n- 사유: `{reason}`\n- 웹 작업 정지: {'됨' if stopped else '못 함'}\n"
                   f"- 요청 요약: `{detail[:300]}`\n\n서버 PC 에서 scripts\\admin_unlock.bat 으로만 풀 수 있습니다. 되찾는 순서는 docs/ADMIN_COMPROMISE.md 4.3 을 보세요.")

    def every(self, sec: float, job: Callable[[], object]) -> None:
        self._jobs.append([sec, 0.0, job])

    def tick(self) -> None:
        for j in self._jobs:
            if self.now() - j[1] >= j[0]:
                j[1] = self.now()
                try:
                    j[2]()
                except Exception:  # noqa: BLE001 — 곁일이 잠금 감시를 막지 않게
                    log.exception("관리 서버 주기 점검 실패")
        c = self.c
        locked = c.active()
        if locked is not None and not self._seen_lock and locked.get("by") != "core":
            n = self.gk.revoke_all()                    # remote-ops 등 바깥에서 잠금
            self.audit.add("잠금", ok=False, detail=f"{locked.get('reason')} · 세션 {n}개 끊음")
            self.on_lockdown(str(locked.get("reason")), str(locked.get("detail", "")))
        self._seen_lock = locked is not None
        if c.take("revoke_sessions"):
            n = self.gk.revoke_all()
            self.audit.add("세션 모두 끊기(소유자 명령)", detail=f"{n}개")
        if c.take("rotate"):
            self.rotate()
            if locked is None:
                self.republish()
            self.audit.add("통로 열쇠 교체(소유자 명령)")
        req = c.pop("unlock.request") if locked is not None else None
        if req is not None:
            if not unlock.proof_ok(self.secret(), locked, req, self.now()):
                self.audit.add("잠금 해제", ok=False, detail="증명 없음 · 거절")
                self.alert("잠금 해제를 거절했습니다: 네 가지 확인의 증명이 없거나 다른 잠금의 것입니다. "
                           "서버 PC 에서 scripts\\admin_unlock.bat 을 실행하세요.")
            elif c.has("reinstall"):
                self.alert("잠금 해제를 거절했습니다: 웹 재설치가 예약돼 있습니다(서버 PC 에서 admin_web_guard.ps1 -Reinstall).")
            elif self.integrity.accept_reinstall():
                c.release()
                self.gk.reset_fails()                    # 네 가지를 맞춘 사람이 예전 횟수 때문에 막히지 않게
                self._seen_lock = False
                self.rotate()
                self.republish()
                self.audit.add("잠금 해제", detail="네 가지 증명 · 웹 무결성 확인")
                self.anchor()
                log.warning("관리 서버 잠금을 풀었습니다")
            else:
                self.alert("잠금 해제를 거절했습니다: 설치된 웹 파일이 레포의 것과 다릅니다. -Reinstall 뒤 다시 요청하세요.")
        if self.now() - self._checked >= INTEGRITY_SEC:
            self._checked = self.now()
            why = self.integrity.check()
            if why and locked is None:
                self.lockdown(why, str(self.integrity.installed))

    def start(self) -> None:
        def loop() -> None:
            while True:
                try:
                    self.tick()
                except Exception:  # noqa: BLE001 — 감시가 멈추지 않게
                    log.exception("관리 서버 감시 실패")
                time.sleep(TICK_SEC)
        threading.Thread(target=loop, name="admin-guard", daemon=True).start()
