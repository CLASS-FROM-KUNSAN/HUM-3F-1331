"""민감한 상황(경보·잠금·해제 실패 등)의 이중 안내.

1. 자세한 내용 → [admin_server] repo 의 **비공개 보안 권고**(저장소 관리자만 봄, report.ReportCode.alert).
2. 짧은 안내 → 같은 저장소의 GitHub 워크플로(.github/workflows/admin-alert.yml)를 repository_dispatch 로 깨워
   그 저장소 owner 의 이메일로 "무슨 종류의 일이 있었다 · 비공개 권고를 보라" 만 보냄.

공개 저장소의 워크플로 기록은 누구나 볼 수 있으므로, 워크플로로 넘기는 값(client_payload)에는 **종류 · 시각 ·
비공개 권고 주소만** 넣습니다(사유·IP·기기 이름·PC 이름 없음). 같은 종류는 10분에 한 번만 메일을 보냅니다.
민감하지 않은 일은 여기로 오지 않습니다(평소의 incident 이슈).
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable

from ..logging_setup import get as get_logger

log = get_logger("admin_server.notify")

EVENT = "sync-note-admin-alert"          # admin-alert.yml 의 repository_dispatch types 와 같아야 함
KINDS = {"alarm": "경보", "lockdown": "잠금", "unlock_blocked": "잠금 해제 시도 막힘", "security": "보안 알림"}
MIN_GAP_SEC = 10 * 60
_ADVISORY = re.compile(r"https://github\.com/[A-Za-z0-9-]+/[A-Za-z0-9._-]+/security/advisories/GHSA-[a-z0-9-]+")


class Notifier:
    def __init__(self, approval, owner: str, repo: str, *, transport: Callable[[], object | None] | None = None,
                 now: Callable[[], float] = time.time) -> None:
        self.approval, self.owner, self.repo, self.now = approval, owner, repo, now
        self._make = transport or self._default_transport
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def _default_transport(self):
        from ..incidents import make_transport
        return make_transport(self.owner, self.repo)

    def __call__(self, kind: str, text: str, *, sensitive: bool = True) -> dict:
        """kind 는 KINDS 중 하나. 결과 {advisory, mailed} — 실패해도 예외 없음(경보 자체를 막지 않게)."""
        kind = kind if kind in KINDS else "security"
        if not sensitive:
            log.info("관리 서버 알림(민감하지 않음): %s", text[:200])
            return {"advisory": "", "mailed": False}
        url = ""
        try:
            url = self.approval.alert(text)
        except Exception as exc:  # noqa: BLE001 — 권고를 못 올려도 메일은 보냄(권고 주소 없이)
            log.warning("관리 서버 경보를 비공개 권고에 올리지 못했습니다: %s", str(exc)[:200])
        return {"advisory": url, "mailed": self.mail(kind, url)}

    def mail(self, kind: str, advisory: str) -> bool:
        """워크플로를 깨워 owner 메일로 짧은 안내. 같은 종류는 MIN_GAP_SEC 에 한 번."""
        with self._lock:
            t = self.now()
            if t - self._last.get(kind, -1e18) < MIN_GAP_SEC:
                return False
            self._last[kind] = t
        if not (self.owner and self.repo):
            return False
        payload = {"kind": kind, "at": int(t), "advisory": advisory if _ADVISORY.fullmatch(advisory or "") else ""}
        try:
            tr = self._make()
            if tr is None:
                log.warning("GitHub 에 쓸 길이 없어 경보 메일 워크플로를 깨우지 못했습니다")
                return False
            tr.post(f"/repos/{self.owner}/{self.repo}/dispatches", {"event_type": EVENT, "client_payload": payload})
            log.info("경보 메일 워크플로를 깨웠습니다(%s)", kind)
            return True
        except Exception as exc:  # noqa: BLE001
            log.warning("경보 메일 워크플로를 깨우지 못했습니다(토큰에 저장소 쓰기 권한이 있는지): %s", str(exc)[:200])
            return False

    def later(self, kind: str, text: str) -> None:
        """요청 처리 길을 막지 않게 뒤에서."""
        threading.Thread(target=self, args=(kind, text), name="admin-notify", daemon=True).start()
