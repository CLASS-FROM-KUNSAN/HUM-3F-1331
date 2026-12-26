"""자격 증명 관리자에서 인증 앱·보안 질문 값이 지워졌는지 보고, 디스크에 남은 짝을 치움.

| 지워진 것 | 치우는 것 | 그다음 |
|---|---|---|
| 인증 앱 비밀값(또는 둘 다) | 보안 질문 파일과 그 키링 값, 틀린 횟수, 마지막으로 쓴 코드 번호, 풀기 증명 | 경보 + 모든 접속 끊기 |
| 보안 질문 값만 | 보안 질문 파일, 틀린 횟수 | 인증 앱은 그대로. doctor.bat 이 질문을 다시 정하게 함 |

- **지워짐과 못 읽음을 구분합니다.** 키링이 오류를 내면 아무것도 치우지 않습니다. 다른 Windows 계정으로 실행해
  안 보이는 것도 지워진 것으로 보지 않습니다(등록한 계정을 registered.json 에 적어 둠).
- 본체는 1분마다 보고 두 번 이어서 없을 때만 치웁니다(등록·초기화가 진행 중인 순간을 피함). 스크립트는 시작할 때 한 번.
- 활동 기록(audit)과 침해 잠금은 치우지 않습니다. 증거이고, 치우면 지우는 것이 곧 잠금을 푸는 길이 됩니다.
- 한계: 이 Windows 계정을 쓰는 사람은 값을 지워 보안 질문을 건너뛸 수 있습니다. 막지는 못하고, 기록·경보·알림으로 드러냅니다.
"""

from __future__ import annotations

import getpass
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from ..logging_setup import get as get_logger
from .alarm import Alarm
from .audit import Audit
from .control import Control
from .recovery import Recovery

log = get_logger("admin_server.leftover")
CHECK_SEC = 60
APP_GONE = "인증 앱 비밀값이 자격 증명 관리자에서 지워짐"
QUESTIONS_GONE = "보안 질문 값이 자격 증명 관리자에서 지워짐"


def _probe(slot: str) -> bool | None:
    from .. import secrets
    return secrets.probe(slot)


def mark_path(state: Path) -> Path:
    return Path(state) / "admin_server" / "registered.json"


def unmark(state: Path) -> None:
    """정해진 방법으로 지울 때: 지워진 것을 보고 놀라지 않게."""
    mark_path(state).unlink(missing_ok=True)


@dataclass
class Sweeper:
    state: Path
    alarm: Alarm
    rec: Recovery
    control: Control
    audit: Audit
    ring: Callable[[str], None]                       # 경보. 본체는 core.ring, 스크립트는 alarm.ring + 알림
    tell: Callable[[str], None] = lambda _t: None     # 경보까지는 아닌 알림
    probe: Callable[[str], bool | None] = _probe
    user: Callable[[], str] = getpass.getuser
    times: int = 1                                    # 이만큼 이어서 없어야 치움
    _gone: tuple[str, int] = field(default=("", 0), init=False)

    def _registered(self) -> str | None:
        """등록한 Windows 계정. 적힌 것이 없으면 None."""
        try:
            return str(json.loads(mark_path(self.state).read_text(encoding="utf-8"))["user"])
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _mark(self) -> None:
        p = mark_path(self.state)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(".new")
            tmp.write_text(json.dumps({"user": self.user()}, ensure_ascii=False), encoding="utf-8")
            tmp.replace(p)
        except OSError as exc:
            log.warning("인증 앱을 등록한 계정을 적지 못했습니다: %s", exc)

    def _look(self) -> str:
        """지워진 것: app · questions · 없으면 빈 값. 확실하지 않으면 빈 값."""
        app, pepper, who = self.probe("admin_totp"), self.probe("admin_recovery"), self._registered()
        if app is None or pepper is None or (who is not None and who != self.user()):
            return ""
        if app:
            if who is None:                            # 이 기능 전에 등록했거나 방금 등록함
                self._mark()
            return "questions" if not pepper and self.rec.path.exists() else ""
        # 적힌 것이 없는데 질문만 있음: 등록이 도중에 끊긴 것일 수 있어 본체(times>1)는 건드리지 않음
        return "app" if who is not None or (self.times == 1 and (pepper or self.rec.path.exists())) else ""

    def run(self) -> str:
        """치웠으면 사람이 읽을 한 줄, 아니면 빈 값."""
        what = self._look()
        self._gone = (what, self._gone[1] + 1 if what and what == self._gone[0] else 1 if what else 0)
        if not what or self._gone[1] < self.times:
            return ""
        self._gone = ("", 0)
        known = self._registered() is not None
        if what == "questions":
            self.audit.add("자격 증명 지워짐", ok=False, detail=f"{QUESTIONS_GONE} · 질문 파일을 치움")
            self.rec.clear()
            self.tell(f"{QUESTIONS_GONE}. 남은 질문 파일을 치웠습니다. 직접 한 일이 아니면 그 PC 를 확인하세요.")
            return QUESTIONS_GONE + ". 남은 질문 파일을 치웠습니다."
        self.audit.add("자격 증명 지워짐", ok=False, detail=f"{APP_GONE} · 보안 질문과 남은 상태를 치움")
        self.rec.clear()
        self.alarm.enrolled(0)
        self.control.pop("unlock.request")            # 지워진 비밀값으로 만든 증명
        unmark(self.state)
        if known:                                      # 쓰던 인증 앱이 사라짐: 조용히 보호가 빠지지 않게
            self.control.raise_flag("revoke_sessions", "admin_totp_gone")
            self.ring(APP_GONE)
        return APP_GONE + ". 남은 보안 질문과 상태를 치웠습니다."
