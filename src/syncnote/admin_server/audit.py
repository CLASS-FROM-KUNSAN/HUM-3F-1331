"""관리 서버 활동 기록 — 뚫렸을 때 알아차리기 위한 것. 비밀번호·키·입력한 학번은 남기지 않습니다.

<데이터>/state/admin_server/audit.jsonl 에 덧붙이고, 최근 것은 홈 화면에 보여 줍니다. 같은 PC 를 장악한
침입자는 이 파일도 지울 수 있습니다(변조 방지 장치가 아님).
"""

from __future__ import annotations

import json
import threading
import time
from collections import deque
from pathlib import Path

from ..logging_setup import get as get_logger

log = get_logger("admin_server.audit")
KEEP = 200
MAX_BYTES = 1_000_000


class Audit:
    def __init__(self, path: Path | None = None, now=time.time) -> None:
        self.path, self._now = path, now
        self._items: deque[dict] = deque(maxlen=KEEP)
        self._lock = threading.Lock()
        if path is not None and path.exists():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[-KEEP:]:
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict) and "event" in item:
                    self._items.append(item)

    def add(self, event: str, *, device: str = "", ip: str = "", ok: bool = True, detail: str = "") -> None:
        item = {"at": int(self._now()), "event": event, "device": device, "ip": ip, "ok": ok, "detail": detail}
        with self._lock:
            self._items.append(item)
            if self.path is None:
                return
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                if self.path.exists() and self.path.stat().st_size > MAX_BYTES:
                    self.path.replace(self.path.with_suffix(".old.jsonl"))
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(item, ensure_ascii=False) + "\n")
            except OSError as exc:
                log.warning("활동 기록을 쓰지 못했습니다: %s", exc)

    def recent(self, n: int = 12) -> list[dict]:
        with self._lock:
            return list(self._items)[-n:][::-1]
