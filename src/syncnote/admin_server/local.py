"""서버 PC 창에서 실행하는 스크립트(admin_unlock · admin_totp_reset · admin-totp)가 같이 쓰는 것: 입력 정규화와 틀린 횟수."""

from __future__ import annotations

import json
import sys
import unicodedata
from collections.abc import Callable
from pathlib import Path

MAX_TRIES, WAIT_SEC = 5, 10 * 60


def person_here() -> bool:
    return sys.stdin is not None and sys.stdin.isatty()


# -- 정규화 — 붙여 넣다 섞인 것만 걷어 냄. 뜻이 달라질 수 있는 것은 고치지 않음 --------------------
def bare(text: str) -> str:
    """전각 → 반각, 공백·줄바꿈·안 보이는 글자 제거."""
    return "".join(c for c in unicodedata.normalize("NFKC", text)
                   if not c.isspace() and unicodedata.category(c) not in ("Cf", "Cc"))


def norm_id(text: str) -> str:
    return bare(text)


def norm_password(text: str) -> str:
    """줄 끝만 뗌. 공백이나 전각 글자도 비밀번호의 일부일 수 있어 그대로 비교."""
    return text.rstrip("\r\n")


def norm_token(text: str) -> str:
    t = bare(text).strip("\"'`")
    for head in ("Authorization:", "Bearer", "token"):
        if t.lower().startswith(head.lower()):
            t = t[len(head):]
    return t


def norm_code(text: str) -> str:
    return bare(text).replace("-", "")


# -- 틀린 횟수(창을 닫았다 열어도 남음) ------------------------------------------------
class Tries:
    """grow=True 면 막힐 때마다 두 배로(최대 24시간)."""

    def __init__(self, path: Path, now: Callable[[], float], *, most: int = MAX_TRIES, wait: float = WAIT_SEC,
                 grow: bool = False) -> None:
        self.path, self.now, self.most, self.sec, self.grow = path, now, most, wait, grow

    def _read(self) -> dict:
        try:
            d = json.loads(self.path.read_text(encoding="utf-8"))
            return {"n": int(d["n"]), "until": float(d["until"]), "locks": int(d.get("locks", 0))}
        except (OSError, ValueError, KeyError, TypeError):
            return {"n": 0, "until": 0.0, "locks": 0}

    def _write(self, d: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(d), encoding="utf-8")

    def wait(self) -> int:
        return max(0, int(self._read()["until"] - self.now() + 0.999))

    def blocked(self) -> str:
        """막혀 있으면 사람이 읽을 말, 아니면 빈 값."""
        w = self.wait()
        return f"여러 번 틀려 막혀 있습니다. {w // 60 + 1}분 뒤에 다시 하세요." if w else ""

    def miss(self) -> int:
        """틀림 하나 → 남은 기회(0 이면 이제 기다려야 함)."""
        d = self._read()
        n, locks = d["n"] + 1, d["locks"]
        if n < self.most:
            self._write({"n": n, "until": 0.0, "locks": locks})
            return self.most - n
        sec = min(24 * 3600, self.sec * 2 ** min(locks, 20)) if self.grow else self.sec
        self._write({"n": 0, "until": self.now() + sec, "locks": locks + 1})
        return 0

    def missed(self, what: str) -> str:
        """miss() 하고 사람이 읽을 말."""
        left = self.miss()
        return f"{what} 확인에 실패했습니다. " + (f"{left}번 더 틀리면 막힙니다." if left else self.blocked())

    def reset(self) -> None:
        self.path.unlink(missing_ok=True)
