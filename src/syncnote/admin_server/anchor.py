"""앵커 — 사슬의 머리(번호·지문)를 서버 PC 밖 GitHub 에 남기고, 나중에 그것과 맞는지 봄.

따로 돌릴 기기가 없으므로 [admin_server] repo 의 전용 브랜치(admin-audit/<PC>)를 밖의 기록으로 씁니다. 앵커 하나가
커밋 하나이고 부모가 앞 앵커입니다. 첫 커밋은 부모가 없어 코드 이력과 섞이지 않고, 워크플로 파일도 없어 CI 가 돌지 않습니다.

- 먼저 점검, 그다음 앵커. 사슬이 어긋났거나 앞 앵커와 맞지 않으면 **새로 쓰지 않습니다**(어긋난 것을 덮지 않음).
- 갈 때 force 를 쓰지 않으므로 그사이 다른 것이 올라가 있으면 GitHub 가 거절합니다.
- 올리는 것은 번호·지문·시각뿐. 첫 줄의 무작위 값 때문에 지문으로 내용을 맞혀 볼 수 없습니다.
- 한계: 이 PC 의 GitHub 토큰을 가진 사람은 브랜치도 지우거나 다시 만들 수 있습니다. 그때 남는 것은 GitHub 의 저장소
  활동 기록뿐입니다. 저장소 규칙(ruleset)에서 `admin-audit/**` 의 삭제와 force push 를 막아 두세요.
"""

from __future__ import annotations

import hashlib
import json
import re
import socket
import threading
import time
from collections.abc import Callable
from pathlib import Path

from ..logging_setup import get as get_logger
from . import seal

log = get_logger("admin_server.anchor")
SCHEMA = "sync-note/audit-anchor/v1"
CHECK_SEC = 15 * 60
ANCHOR_SEC = 6 * 3600
_KEYS = {"schema", "n", "genesis", "seq", "digest", "at"}
_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


class Unreachable(RuntimeError):
    """GitHub 에 닿지 않음·토큰 없음. 어긋난 것이 아님."""


def branch_of(host: str = "") -> str:
    name = (host or socket.gethostname()).strip().lower()
    return "admin-audit/" + hashlib.sha256(b"sync-note/admin-audit/host\0" + name.encode()).hexdigest()[:12]


def _good(a: object) -> bool:
    return (isinstance(a, dict) and set(a) == _KEYS and a["schema"] == SCHEMA
            and all(type(a[k]) is int and a[k] > 0 for k in ("n", "seq", "at"))
            and all(isinstance(a[k], str) and re.fullmatch(r"[0-9a-f]{64}", a[k]) for k in ("genesis", "digest")))


class Anchors:
    """GitHub 쪽. latest() 로 읽고 write() 로 이어 붙임."""

    def __init__(self, owner: str, repo: str, *, transport: Callable[[], object | None] | None = None,
                 branch: str = "") -> None:
        self.owner, self.repo = owner, repo
        self.branch = branch or branch_of()
        self._base = f"/repos/{owner}/{repo}"
        self._make = transport or self._default

    def _default(self):
        from ..incidents import make_transport
        return make_transport(self.owner, self.repo)

    def configured(self) -> bool:
        return bool(self.owner and self.repo)

    def _transport(self):
        t = self._make() if self.configured() else None
        if t is None:
            raise Unreachable("[admin_server] repo 나 GitHub 토큰이 없음")
        return t

    def latest(self) -> tuple[str, dict | None] | None:
        """(커밋, 앵커). 브랜치가 없으면 None, 앵커를 읽을 수 없으면 (커밋, None). 닿지 않으면 Unreachable."""
        try:
            t = self._transport()
            ref = t.get_json(f"{self._base}/git/ref/heads/{self.branch}")
            if not ref:
                if not (t.get_json(self._base) or {}).get("id"):     # 404 는 '권한 없음' 일 수도 있음
                    raise Unreachable("저장소를 읽을 수 없음(토큰 권한 확인)")
                return None
            sha = str(ref["object"]["sha"])
            commit = t.get_json(f"{self._base}/git/commits/{sha}")
            if not commit:
                raise Unreachable("앵커 커밋을 읽지 못함")
        except Unreachable:
            raise
        except Exception as exc:  # noqa: BLE001 — 네트워크·권한
            raise Unreachable(str(exc)[:200]) from exc
        msg = str(commit.get("message", "")).strip()
        try:
            a = json.loads(msg)
        except ValueError:
            return sha, None
        return sha, a if _good(a) and seal.canonical(a).decode() == msg else None

    def write(self, body: dict, parent: str = "") -> str:
        """앵커 하나를 잇고 커밋을 돌려줌."""
        text = seal.canonical(body).decode()
        try:
            t = self._transport()
            tree = t.post(f"{self._base}/git/trees", {"tree": [
                {"path": "anchor.json", "mode": "100644", "type": "blob", "content": text + "\n"}]})
            commit = t.post(f"{self._base}/git/commits",
                            {"message": text, "tree": tree["sha"], "parents": [parent] if parent else []})
            sha = str(commit["sha"])
            if not _SHA.fullmatch(sha):
                raise ValueError("커밋 번호가 이상함")
            if parent:
                t.patch(f"{self._base}/git/refs/heads/{self.branch}", {"sha": sha, "force": False})
            else:
                t.post(f"{self._base}/git/refs", {"ref": f"refs/heads/{self.branch}", "sha": sha})
        except Unreachable:
            raise
        except Exception as exc:  # noqa: BLE001
            raise Unreachable(str(exc)[:200]) from exc
        got = self.latest()                                  # 올라간 것을 다시 읽어 확인
        if got is None or got[0] != sha or got[1] != body:
            raise Unreachable("올린 앵커를 다시 읽어 확인하지 못함")
        return sha


def compare(r: seal.Report, got: tuple[str, dict | None] | None, mine: dict | None) -> None:
    """앞 앵커와 사슬이 맞는지. mine 은 이 PC 가 마지막으로 확인한 앵커({"n","commit"})."""
    if got is None:
        if mine:
            r.add("anchor_gone")
        return
    sha, a = got
    if a is None:
        r.add("anchor_bad")
        return
    if mine and (a["n"] < mine["n"] or (a["n"] == mine["n"] and sha != mine["commit"])):
        r.add("anchor_back")
    if a["genesis"] != r.genesis:
        r.add("anchor_other")
    elif a["seq"] > r.seq:
        r.add("anchor_cut", a["seq"])
    elif r.seen.get(a["seq"], a["digest"]) != a["digest"]:
        r.add("anchor_digest", a["seq"])


class Keeper:
    """점검과 앵커. 본체에서는 start() 로 따로 도는 실, CLI 에서는 check() 한 번."""

    def __init__(self, audit, anchors: Anchors, *, on_break: Callable[[str], None] = lambda _w: None,
                 now: Callable[[], float] = time.time) -> None:
        self.audit, self.anchors, self.on_break, self.now = audit, anchors, on_break, now
        self.mine_path: Path = audit.chain.dir / "audit.anchor.json"
        self._wake, self._stop = threading.Event(), threading.Event()
        self._told = self._said = ""
        self._last: dict | None = None                       # 마지막으로 GitHub 와 맞춰 본 앵커
        self._tried = 0.0
        self._off: list[dict] = []                           # GitHub 와 어긋난 것. 다시 맞춰 볼 때까지 유지

    def _mine(self) -> dict | None:
        try:
            m = json.loads(self.mine_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return m if isinstance(m, dict) and type(m.get("n")) is int and isinstance(m.get("commit"), str) else None

    def _keep(self, commit: str, body: dict) -> None:
        self._last = body
        tmp = self.mine_path.with_suffix(".new")
        try:
            tmp.write_bytes(seal.canonical({"n": body["n"], "commit": commit}))
            tmp.replace(self.mine_path)
        except OSError as exc:
            log.warning("앵커 위치를 적지 못했습니다: %s", exc)

    def check(self, *, remote: bool = True, write: bool = True, fresh: bool = False) -> tuple[seal.Report, str]:
        """(점검 결과, GitHub 쪽 한 줄). fresh: 어긋난 앞 앵커 위에 새 사슬을 이음(admin-audit --new-chain 만)."""
        got, note = None, ""
        if remote:
            try:
                got = self.anchors.latest()
            except Unreachable as exc:
                remote, note = False, f"GitHub 와 맞춰 보지 못함: {exc}"
        a = got[1] if got else None
        r = self.audit.chain.verify({a["seq"]} if a else ())
        if remote and not fresh:
            before = len(r.problems)
            compare(r, got, self._mine())
            self._off = r.problems[before:]
            if r.ok and got and a:
                self._keep(got[0], a)
                note = f"GitHub 앵커 {a['n']}번(기록 {a['seq']}번까지)과 맞음"
        elif fresh:
            self._off = []
        else:                                                # 이번에 못 물어봤다고 괜찮아진 것은 아님
            r.problems.extend(self._off)
        if remote and write and r.ok and r.count and (fresh or a is None or r.seq > a["seq"]):
            # 자기 앵커 이력은 남기고 잇는다. 읽을 수 없던 앞 앵커도 지우지 않고 부모로 둠
            n = max(a["n"] if a else 0, (self._mine() or {}).get("n", 0)) + 1
            body = {"schema": SCHEMA, "n": n, "genesis": r.genesis, "seq": r.seq, "digest": r.digest,
                    "at": int(self.now())}
            try:
                self._keep(self.anchors.write(body, got[0] if got else ""), body)
                note = f"GitHub 앵커 {n}번을 남김(기록 {r.seq}번까지)"
            except Unreachable as exc:
                note = f"GitHub 앵커를 남기지 못함: {exc}"
        self.audit.sealed(state="ok" if r.ok else "broken", count=r.count, checked=int(self.now()),
                          anchored=self._last["at"] if self._last else 0,
                          anchored_seq=self._last["seq"] if self._last else 0, why="" if r.ok else r.lines()[0])
        return r, note

    # -- 본체에서 계속 ------------------------------------------------------------
    def kick(self) -> None:
        """잠금·해제처럼 지워지면 곤란한 일 바로 뒤에 앵커를 앞당김."""
        self._wake.set()

    def round(self, *, now_please: bool = False) -> None:
        due = now_please or bool(self._off) or self.now() - self._tried >= ANCHOR_SEC
        try:
            r, note = self.check(remote=due, write=due)
        except seal.Busy:
            return                                           # 다음 차례에
        except OSError as exc:
            log.warning("활동 기록을 점검하지 못했습니다: %s", exc)
            return
        if due:
            failed = note.startswith("GitHub 와 맞춰") or note.startswith("GitHub 앵커를 남기지")
            self._tried = self.now() - (ANCHOR_SEC - CHECK_SEC if failed else 0)      # 못 했으면 15분 뒤 다시
            (log.warning if failed and note != self._said else log.info)("활동 기록 봉인: %s", note or "그대로")
            self._said = note                                # 닿지 않는 동안 15분마다 같은 경고를 쌓지 않음
        if r.ok:
            self._told = ""
            return
        what = r.lines()[0]
        if what != self._told:                               # 같은 어긋남으로 되풀이하지 않음
            self._told = what
            log.error("활동 기록 사슬이 어긋났습니다: %s", " / ".join(r.lines()[:5]))
            self.on_break(f"활동 기록 사슬이 어긋남: {what}")

    def start(self) -> None:
        def loop() -> None:
            first = True
            while not self._stop.is_set():
                asked = self._wake.is_set()
                self._wake.clear()
                try:
                    self.round(now_please=asked or first)
                except Exception:  # noqa: BLE001 — 점검이 멈추지 않게
                    log.exception("활동 기록 점검 실패")
                first = False
                self._wake.wait(CHECK_SEC)
        threading.Thread(target=loop, name="admin-seal", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
