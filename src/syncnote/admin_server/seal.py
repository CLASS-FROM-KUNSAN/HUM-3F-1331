"""증거 봉인 — 활동 기록을 앞 줄의 지문에 이어 붙이는 사슬과 그 점검.

한 줄 = 정규형 하나. 지문(digest) = SHA-256(DOMAIN ‖ digest 를 뺀 정규형)이고 앞 줄의 지문(prev)과 번호(seq)를
품으므로, 가운데를 고치거나 빼거나 순서를 바꾸면 그 뒤가 모두 어긋납니다.

- 정규형은 하나뿐: 키 집합·형 고정, NFC, 제어 문자 없음, 키 정렬, 빈칸 없는 JSON. 점검은 줄을 읽어 다시 정규형으로
  만든 뒤 **바이트까지** 비교합니다. 봉인 밖의 필드, 겹친 키, 실수, 덧붙인 빈칸이 모두 걸립니다.
- 첫 줄은 seq 1 이어야 합니다(앞부분 삭제). 끝부분 삭제는 머리(audit.head.json)와 GitHub 앵커(anchor.py)가 잡습니다.
- 어긋난 것을 조용히 고치지 않습니다. 이어 쓰되 '사슬 어긋남' 을 봉인해 남기고, 새 사슬은 사람만 시작합니다(reset).
- 한계: 비밀 열쇠가 없으므로 이 폴더에 쓸 수 있는 사람은 사슬을 통째로 다시 만들 수 있습니다. 그것은 앵커로만 드러납니다.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
import unicodedata
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from ..backup.lock import exclusive

DOMAIN = b"sync-note/admin-audit/v1\0"
VERSION = 1
ZERO = "0" * 64
MAX_TEXT = 500
MAX_LINE = 16_384
MAX_BYTES = 1_000_000                      # 이보다 커지면 새 파일로(예전 파일은 지우지 않음)
LOCK_WAIT = 5.0
MAX_PROBLEMS = 50

START, BREAK, REPAIR = "사슬 시작", "사슬 어긋남", "기록 복구"
_TEXTS = ("event", "device", "ip", "detail", "ref")
_KEYS = frozenset(("v", "seq", "prev", "at", "ok", "digest", *_TEXTS))
_HEX = re.compile(r"[0-9a-f]{64}")
_LEGACY = re.compile(r"봉인 전 기록 (\d+)줄 · sha256 ([0-9a-f]{64})")

WORDS = {
    "malformed": "읽을 수 없는 줄", "not_canonical": "정규형이 아닌 줄(필드 추가·빈칸·키 순서)",
    "digest": "내용이 바뀐 줄", "prev": "앞 줄과 이어지지 않음", "gap": "번호가 건너뜀", "order": "번호가 겹치거나 되돌아감",
    "first": "앞부분이 없음", "break": "서버가 이어 쓰다 어긋난 것을 발견함", "torn": "마지막 줄이 쓰다 만 상태",
    "head_missing": "머리 파일이 없음", "head_bad": "머리 파일을 읽을 수 없음", "cut": "끝부분이 없어짐",
    "head": "머리와 다른 사슬", "legacy": "봉인 전 기록이 바뀜", "empty": "기록이 모두 없어짐",
    "anchor_gone": "GitHub 앵커가 없어짐", "anchor_back": "GitHub 앵커가 되돌려짐",
    "anchor_bad": "GitHub 앵커를 읽을 수 없음", "anchor_other": "앵커 때와 다른 사슬",
    "anchor_cut": "앵커한 기록이 없어짐", "anchor_digest": "앵커한 뒤 기록이 바뀜",
}


class Busy(RuntimeError):
    """다른 프로세스가 기록 중이라 잠금을 얻지 못함(어긋난 것이 아님)."""


class BadLine(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# -- 정규형 -------------------------------------------------------------------
def norm_text(value: object) -> str:
    """NFC, 제어 문자·짝 없는 서로게이트 → 빈칸, 앞뒤 빈칸 제거, 길이 제한. 두 번 해도 같음."""
    s = unicodedata.normalize("NFC", str(value))
    s = "".join(" " if unicodedata.category(c) in ("Cc", "Cs", "Zl", "Zp") else c for c in s)
    return s.strip()[:MAX_TEXT].strip()


def canonical(body: dict) -> bytes:
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest_of(entry: dict) -> str:
    return hashlib.sha256(DOMAIN + canonical({k: v for k, v in entry.items() if k != "digest"})).hexdigest()


def make(seq: int, prev: str, item: dict) -> dict:
    e = {"v": VERSION, "seq": seq, "prev": prev, "at": int(item["at"]), "ok": bool(item.get("ok", True)),
         **{k: norm_text(item.get(k, "")) for k in _TEXTS}}
    e["digest"] = digest_of(e)
    return e


def parse(raw: bytes) -> dict:
    """줄 하나를 읽고 정규형·지문까지 확인. 틀리면 BadLine."""
    if len(raw) > MAX_LINE:
        raise BadLine("malformed")
    try:
        e = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise BadLine("malformed") from None
    if not isinstance(e, dict) or not {"seq", "prev", "digest"} <= set(e):
        raise BadLine("malformed")
    whole = (type(e.get("v")) is int and e["v"] == VERSION and type(e["seq"]) is int and e["seq"] > 0
             and type(e.get("at")) is int and type(e.get("ok")) is bool and set(e) == _KEYS
             and all(isinstance(e[k], str) and norm_text(e[k]) == e[k] for k in _TEXTS)
             and all(isinstance(e[k], str) and _HEX.fullmatch(e[k]) for k in ("prev", "digest")))
    if not whole or canonical(e) != raw:
        raise BadLine("not_canonical")
    if digest_of(e) != e["digest"]:
        raise BadLine("digest")
    return e


# -- 점검 결과 ------------------------------------------------------------------
@dataclass
class Report:
    count: int = 0
    seq: int = 0
    digest: str = ""
    genesis: str = ""
    problems: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    open: list[dict] = field(default_factory=list)       # 시도만 있고 결과가 없는 승인 작업
    seen: dict[int, str] = field(default_factory=dict)   # 물어본 번호의 지문(앵커 비교)

    @property
    def ok(self) -> bool:
        return not self.problems

    def add(self, code: str, seq: int | None = None, where: str = "") -> None:
        if len(self.problems) < MAX_PROBLEMS:
            self.problems.append({"code": code, "seq": seq, "where": where})

    def lines(self) -> list[str]:
        return [WORDS.get(p["code"], p["code"]) + (f" · {p['seq']}번" if p["seq"] else "")
                + (f" · {p['where']}" if p["where"] else "") for p in self.problems]


# -- 사슬 파일 ------------------------------------------------------------------
class Chain:
    """<폴더>/audit.jsonl(지금) + audit.<첫 번호 8자리>.jsonl(지난 것) + audit.head.json."""

    def __init__(self, path: Path, *, now: Callable[[], float] = time.time) -> None:
        self.path, self.dir, self.now = path, path.parent, now
        self.head_path = self.dir / "audit.head.json"
        self.lock_path = self.dir / "audit.lock"

    @contextmanager
    def _held(self) -> Iterator[None]:
        with exclusive(self.lock_path, wait_sec=LOCK_WAIT, poll_sec=0.02) as got:
            if not got:
                raise Busy("기록 잠금을 얻지 못했습니다")
            yield

    def segments(self) -> list[Path]:
        old = sorted(p for p in self.dir.glob("audit.*.jsonl") if re.fullmatch(r"audit\.\d{8,}\.jsonl", p.name))
        return [*old, *([self.path] if self.path.exists() else [])]

    def unsealed(self) -> list[Path]:
        return sorted(self.dir.glob("audit.unsealed.*.jsonl"))

    def _head(self) -> dict | None:
        """{"seq","digest"}, 없으면 None, 못 읽으면 {}."""
        try:
            h = json.loads(self.head_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            return {}
        good = isinstance(h, dict) and type(h.get("seq")) is int and isinstance(h.get("digest"), str)
        return h if good else {}

    # -- 이어 쓰기 ---------------------------------------------------------------
    def append(self, items: Iterable[dict]) -> None:
        """잠금 안에서 끝 줄을 디스크에서 읽어 이어 붙임(본체와 admin-unlock 이 같이 씀). 실패는 OSError·Busy."""
        items = list(items)
        if not items:
            return
        with self._held():
            seq, prev, extra = self._tail()
            out = []
            for item in [*extra, *items]:
                e = make(seq + 1, prev, item)
                seq, prev = e["seq"], e["digest"]
                out.append(canonical(e) + b"\n")
            self._rotate()
            with self.path.open("ab") as f:
                f.write(b"".join(out))
                f.flush()
                os.fsync(f.fileno())                        # 정전 때 머리만 남고 줄이 없어지면 삭제처럼 보임
            self._write_head(seq, prev)

    def _tail(self) -> tuple[int, str, list[dict]]:
        """이어 쓸 자리(seq, prev)와 먼저 남길 것(시작·복구·어긋남)."""
        self._adopt()
        head, segs, extra = self._head(), self.segments(), []
        raw = self._last_line(segs[-1], extra) if segs else b""
        if not raw and len(segs) > 1:                       # 넘긴 직후 꺼짐: 지난 파일의 끝
            raw = self._last_line(segs[-2], extra)
        if not raw and head is None:
            return 0, ZERO, [*extra, self._genesis()]
        h_seq, h_dig = (head or {}).get("seq", 0), (head or {}).get("digest", "")
        if not raw:
            return h_seq, h_dig if _HEX.fullmatch(h_dig) else ZERO, [*extra, self._mark(BREAK, f"기록이 모두 없어짐 · 머리 {h_seq}번")]
        try:
            e = parse(raw)
        except BadLine as exc:
            why = f"끝 줄: {WORDS[exc.code]} · sha256 {hashlib.sha256(raw).hexdigest()}"
            return h_seq, h_dig if _HEX.fullmatch(h_dig) else ZERO, [*extra, self._mark(BREAK, why)]
        if head is None and e["seq"] > 2:
            extra.append(self._mark(BREAK, "머리 파일이 없음"))
        elif head == {}:
            extra.append(self._mark(BREAK, "머리 파일을 읽을 수 없음"))
        elif e["seq"] < h_seq or (e["seq"] == h_seq and e["digest"] != h_dig):
            extra.append(self._mark(BREAK, f"끝 {e['seq']}번 · 머리 {h_seq}번 {h_dig[:16]}"))
        return e["seq"], e["digest"], extra

    def _last_line(self, p: Path, extra: list[dict]) -> bytes:
        data = p.read_bytes() if p.stat().st_size <= 4 * MAX_LINE else self._end_of(p)
        if data and not data.endswith(b"\n"):               # 쓰다가 꺼짐: 잘린 조각을 떼고 그 지문을 남김
            cut = data.rfind(b"\n") + 1
            torn = data[cut:]
            if len(torn) > MAX_LINE:                        # 우리가 쓰다 만 것일 수 없음: 떼지 않고 한 줄로 닫음
                with p.open("ab") as f:
                    f.write(b"\n")
                return torn
            with p.open("r+b") as f:
                f.truncate(p.stat().st_size - len(torn))
            extra.append(self._mark(REPAIR, f"쓰다 만 줄 {len(torn)}바이트를 뗌 · sha256 {hashlib.sha256(torn).hexdigest()}"))
            data = data[:cut]
        return data[:-1].rsplit(b"\n", 1)[-1] if data else b""

    @staticmethod
    def _end_of(p: Path) -> bytes:
        with p.open("rb") as f:
            f.seek(-4 * MAX_LINE, 2)
            return f.read()

    def _mark(self, event: str, detail: str) -> dict:
        return {"at": self.now(), "event": event, "ok": event != BREAK, "detail": detail}

    def _genesis(self) -> dict:
        """첫 줄. 무작위 값이 들어가 GitHub 에 올린 지문으로 내용을 맞혀 볼 수 없음."""
        old, note = self.unsealed(), ""
        if old:
            data = b"".join(p.read_bytes() for p in old)
            note = f" · 봉인 전 기록 {len(data.splitlines())}줄 · sha256 {hashlib.sha256(data).hexdigest()}"
        return self._mark(START, secrets.token_hex(16) + note)

    def _adopt(self) -> None:
        """봉인하기 전 판의 audit.jsonl·audit.old.jsonl 을 옆으로 옮김. 내용은 그대로, 지문은 첫 줄에."""
        if not self._before_seal():
            return
        for name, to in (("audit.old.jsonl", "audit.unsealed.1.jsonl"), ("audit.jsonl", "audit.unsealed.2.jsonl")):
            if (self.dir / name).exists():
                (self.dir / name).replace(self.dir / to)

    def _before_seal(self) -> bool:
        """봉인하기 전 판이 쓴 파일만 있는지."""
        if self._head() is not None or any(p != self.path for p in self.segments()):
            return False
        if not self.path.exists():
            return (self.dir / "audit.old.jsonl").exists()
        with self.path.open("rb") as f:
            try:
                d = json.loads(f.readline(MAX_LINE))
            except ValueError:
                return False
        return isinstance(d, dict) and "event" in d and "digest" not in d

    def _rotate(self) -> None:
        if not self.path.exists() or self.path.stat().st_size <= MAX_BYTES:
            return
        with self.path.open("rb") as f:
            raw = f.readline(MAX_LINE).rstrip(b"\n")
        try:
            to = self.dir / f"audit.{parse(raw)['seq']:08d}.jsonl"
        except BadLine:
            return                                          # 첫 줄이 망가진 파일은 그대로 둠
        if not to.exists():
            self.path.replace(to)

    def _write_head(self, seq: int, digest: str) -> None:
        tmp = self.head_path.with_suffix(".new")
        tmp.write_bytes(canonical({"seq": seq, "digest": digest}))
        tmp.replace(self.head_path)

    # -- 점검 --------------------------------------------------------------------
    def verify(self, want: Iterable[int] = ()) -> Report:
        """처음부터 끝까지. 아무것도 고치지 않음. 기록 중이면 Busy."""
        r, want = Report(), set(want)
        if not self.dir.exists():
            return r
        with self._held():
            if self._before_seal():
                r.notes.append("아직 봉인 전 기록뿐(다음 기록 때 봉인 시작)")
                return r
            segs, head = self.segments(), self._head()
            seq, prev, legacy, started = 0, ZERO, None, {}
            for p in segs:
                with p.open("rb") as f:
                    for no, line in enumerate(f, 1):
                        where = f"{p.name} {no}째 줄"
                        if not line.endswith(b"\n"):
                            r.add("torn", None, where)
                            break
                        r.count += 1
                        try:
                            e = parse(line[:-1])
                        except BadLine as exc:
                            r.add(exc.code, None, where)
                            seq, prev = seq + 1, ""          # 이 줄이 있던 자리는 센 것으로 보고 다음 줄부터 다시 맞춤
                            continue
                        n = e["seq"]
                        if r.count == 1:
                            if n != 1 or e["prev"] != ZERO or e["event"] != START:
                                r.add("first", n, where)
                            r.genesis, legacy = e["digest"], _LEGACY.search(e["detail"])
                        elif n != seq + 1:
                            r.add("gap" if n > seq + 1 else "order", n, where)
                        elif prev and e["prev"] != prev:
                            r.add("prev", n, where)
                        if e["event"] == BREAK:
                            r.add("break", n, e["detail"][:120])
                        elif e["event"] == REPAIR:
                            r.notes.append(f"{n}번: {e['detail'][:60]}")
                        if e["ref"]:
                            started.pop(e["ref"], None) if e["ref"] in started else started.update({e["ref"]: e})
                        if n in want:
                            r.seen[n] = e["digest"]
                        seq, prev = n, e["digest"]
            r.seq, r.digest = seq, prev
            r.open = [{"seq": e["seq"], "at": e["at"], "detail": e["detail"]} for e in started.values()]
            self._check_head(r, head)
            if legacy:
                data = b"".join(p.read_bytes() for p in self.unsealed())
                if hashlib.sha256(data).hexdigest() != legacy[2]:
                    r.add("legacy", 1)
        return r

    @staticmethod
    def _check_head(r: Report, head: dict | None) -> None:
        if head is None:
            if r.seq > 2:
                r.add("head_missing")
        elif not head:
            r.add("head_bad")
        elif not r.count:
            r.add("empty", head["seq"])
        elif r.seq < head["seq"]:
            r.add("cut", head["seq"])
        elif r.seq == head["seq"] and r.digest and r.digest != head["digest"]:
            r.add("head", head["seq"])
        elif r.seq > head["seq"]:                           # 쓴 뒤 머리를 적기 전에 꺼짐
            r.notes.append(f"머리가 {r.seq - head['seq']}줄 늦음(다음 기록 때 맞춰짐)")

    # -- 새 사슬(사람만) -------------------------------------------------------------
    def reset(self, why: str) -> Path:
        """지금 것을 통째로 보관 폴더에 옮기고 새 사슬을 시작. 옮긴 것의 지문을 새 첫 줄 다음에 봉인."""
        with self._held():
            files = [*self.segments(), *self.unsealed(), *([self.head_path] if self.head_path.exists() else [])]
            h = hashlib.sha256()
            for p in files:
                h.update(p.name.encode() + b"\0" + hashlib.sha256(p.read_bytes()).digest())
            last = (self._head() or {}).get("seq", 0)
            to = self.dir / time.strftime("audit-kept-%Y%m%d-%H%M%S", time.localtime(self.now()))
            to.mkdir()
            for p in files:
                p.replace(to / p.name)
        self.append([{"at": self.now(), "event": "새 사슬", "ok": True,
                      "detail": f"{why} · 이전 {last}번까지 {to.name} 에 보관 · sha256 {h.hexdigest()}"}])
        return to


def tail_items(chain: Chain, n: int) -> list[dict]:
    """화면에 보일 최근 것(봉인 전 기록 포함). 망가진 줄은 건너뜀 — 판단은 verify 가 함."""
    out: list[dict] = []
    old = chain.dir / "audit.old.jsonl"
    for p in reversed([*([old] if old.exists() else []), *chain.unsealed(), *chain.segments()]):
        got = []
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines()[-n:]:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if isinstance(d, dict) and isinstance(d.get("event"), str) and isinstance(d.get("at"), (int, float)):
                got.append({k: d.get(k, "") for k in ("at", "event", "device", "ip", "ok", "detail")})
        out = got + out
        if len(out) >= n:
            break
    return out[-n:]
