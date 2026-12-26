"""관리 서버 잠금과 소유자 명령 — 웹을 거치지 않는 통제 채널(docs/ADMIN_COMPROMISE.md 4장).

<데이터>/state/admin_server/control/ 아래 파일로만 주고받습니다. 이 폴더는 사용자 계정 것이고, 권한 분리를
설치할 때 웹 작업(LOCAL SERVICE)은 데이터 폴더에 접근이 거부됩니다(admin_web_task.ps1 -Deny).

- lockdown.json     있으면 잠김(재부팅해도 남음). 본체가 확실한 침해 신호를 보면 직접 만듦.
- revoke_sessions   본체가 보면 세션을 모두 끊고 지움
- rotate            본체가 보면 통로 열쇠를 새로 만들고 지움
- unlock.request    서버 PC 의 admin_unlock.bat 이 네 가지(학번·비밀번호·GitHub 토큰·인증 앱)를 확인하고 남긴 증명.
                    본체가 증명과 무결성을 보고 풂. 증명이 없거나 다른 잠금 것이면 거절 + 경보
- reinstall         웹 쪽을 다시 설치해야 함(잠금 유지, admin_web_guard.ps1 -Reinstall 이 지움)

쓰는 쪽: 본체(core·server), remote-ops 의 admin.* 작업, scripts/admin_web_guard.ps1.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

LOCKDOWN = "lockdown.json"
FLAGS = ("revoke_sessions", "rotate", "unlock.request", "reinstall")

# remote-ops 의 admin.* 작업 → 하는 일
OPS = {
    "admin.lockdown": "잠금(세션 끊기·통로 열쇠 폐기·웹 정지)",
    "admin.unlock": "하지 않음 — 서버 PC 의 scripts\\admin_unlock.bat 으로만",
    "admin.revoke_sessions": "세션 모두 끊기",
    "admin.rotate": "통로 열쇠 새로",
    "admin.reinstall_web": "웹 쪽 재설치 예약(잠금 유지, 서버 PC 에서 admin_web_guard.ps1 -Reinstall)",
}


class Control:
    """state_dir 가 없으면(시험·데이터 폴더 없음) 메모리에만 둡니다 — 그래도 잠금은 걸립니다."""

    def __init__(self, state_dir: Path | None) -> None:
        self.dir = Path(state_dir) / "admin_server" / "control" if state_dir is not None else None
        self._mem: dict[str, dict] = {}

    # -- 저장소(파일 또는 메모리) ---------------------------------------------
    def _read(self, name: str) -> dict | None:
        if self.dir is None:
            return self._mem.get(name)
        p = self.dir / name
        if not p.exists():
            return None
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            return d if isinstance(d, dict) else {"reason": "unknown"}
        except (OSError, ValueError):
            return {"reason": "unreadable"}                # 읽을 수 없어도 있는 것으로(닫힌 채 실패)

    def _write(self, name: str, data: dict) -> None:
        if self.dir is None:
            self._mem[name] = data
            return
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.dir / (name + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.dir / name)

    def _drop(self, name: str) -> None:
        if self.dir is None:
            self._mem.pop(name, None)
        else:
            (self.dir / name).unlink(missing_ok=True)

    # -- 잠금 ---------------------------------------------------------------
    def active(self) -> dict | None:
        return self._read(LOCKDOWN)

    def engage(self, reason: str, detail: str = "", *, by: str = "core") -> bool:
        """잠금. 이미 잠겨 있으면 False."""
        if self.active() is not None:
            return False
        self._write(LOCKDOWN, {"at": int(time.time()), "reason": reason, "detail": detail[:500], "by": by})
        return True

    def release(self) -> None:
        for name in (LOCKDOWN, "unlock.request"):
            self._drop(name)

    # -- 명령 깃발 ----------------------------------------------------------
    def raise_flag(self, name: str, note: str = "", **extra) -> None:
        if name not in FLAGS:
            raise ValueError(name)
        self._write(name, {"at": int(time.time()), "note": note[:300], **extra})

    def take(self, name: str) -> bool:
        """깃발이 있으면 지우고 True(재설치 깃발은 재설치 스크립트만 지움)."""
        if self._read(name) is None:
            return False
        if name != "reinstall":
            self._drop(name)
        return True

    def pop(self, name: str) -> dict | None:
        """깃발의 내용을 돌려주고 지움."""
        d = self._read(name)
        if d is not None:
            self._drop(name)
        return d

    def has(self, name: str) -> bool:
        return self._read(name) is not None


def apply_op(op: str, state_dir: Path, *, note: str = "") -> str:
    """remote-ops 의 admin.* 작업 하나. 돌려주는 글은 결과 보고(이슈 댓글)에 들어감."""
    c = Control(state_dir)
    if op == "admin.lockdown":
        return "잠갔습니다" if c.engage("remote_ops", note, by="remote-ops") else "이미 잠겨 있습니다"
    if op == "admin.unlock":
        if c.active() is None:
            return "잠겨 있지 않습니다"
        return "원격으로는 풀 수 없습니다. 서버 PC 에서 scripts\\admin_unlock.bat 을 실행하세요"
    if op == "admin.revoke_sessions":
        c.raise_flag("revoke_sessions", note)
        return "세션 끊기를 요청했습니다"
    if op == "admin.rotate":
        c.raise_flag("rotate", note)
        return "통로 열쇠 교체를 요청했습니다"
    if op == "admin.reinstall_web":
        c.raise_flag("reinstall", note)
        c.engage("reinstall_requested", note, by="remote-ops")
        return "웹 재설치를 예약하고 잠갔습니다(서버 PC 에서 scripts\\admin_web_guard.ps1 -Reinstall)"
    raise ValueError(f"허용하지 않는 관리 서버 작업: {op}")
