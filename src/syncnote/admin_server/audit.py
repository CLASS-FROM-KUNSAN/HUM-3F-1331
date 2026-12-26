"""관리 서버 활동 기록 — 뚫렸을 때 알아차리기 위한 것. 비밀번호·키·입력한 학번은 남기지 않습니다.

<데이터>/state/admin_server/audit.jsonl 에 사슬로 이어 봉인하고(seal.py), 최근 것은 홈 화면에 보여 줍니다.
기록이 안 돼도 서버는 멈추지 않습니다. 못 쓴 것은 메모리에 두었다가 다음 기록 때 순서대로 씁니다.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from pathlib import Path

from ..logging_setup import get as get_logger
from . import seal

log = get_logger("admin_server.audit")
KEEP = 200
MAX_WAITING = 1000


class Audit:
    def __init__(self, path: Path | None = None, now=time.time) -> None:
        self.path, self._now = path, now
        self.chain = seal.Chain(path, now=now) if path is not None else None
        self._items: deque[dict] = deque(maxlen=KEEP)
        self._waiting: list[dict] = []
        self._dropped = 0
        self._lock = threading.Lock()
        self._seal: dict = {"state": "unknown"}        # 마지막 점검 결과(anchor.Keeper 가 적음)
        if self.chain is not None:
            try:
                self._items.extend(seal.tail_items(self.chain, KEEP))
            except OSError as exc:
                log.warning("예전 활동 기록을 읽지 못했습니다: %s", exc)

    def add(self, event: str, *, device: str = "", ip: str = "", ok: bool = True, detail: str = "",
            ref: str = "") -> None:
        """ref: 승인된 작업의 시도와 결과를 잇는 값(시도 하나, 결과 하나)."""
        item = {"at": int(self._now()), "event": event, "device": device, "ip": ip, "ok": ok, "detail": detail}
        with self._lock:
            self._items.append(item)
            if self.chain is None:
                return
            self._waiting.append({**item, "ref": ref})
            if len(self._waiting) > MAX_WAITING:
                del self._waiting[0]
                self._dropped += 1
            lost = [{"at": item["at"], "event": "기록 잃음", "ok": False,
                     "detail": f"쓰지 못하는 동안 {self._dropped}개를 버림"}] if self._dropped else []
            try:
                self.chain.append([*lost, *self._waiting])
                self._waiting.clear()
                self._dropped = 0
            except (OSError, seal.Busy) as exc:
                log.warning("활동 기록을 쓰지 못했습니다(%d개 대기): %s", len(self._waiting), exc)

    def recent(self, n: int = 12) -> list[dict]:
        with self._lock:
            return list(self._items)[-n:][::-1]

    def sealed(self, **state) -> None:
        self._seal = state

    def public(self) -> dict:
        """화면용: 상태와 개수·시각만(지문과 파일 이름은 보내지 않음)."""
        return dict(self._seal)
