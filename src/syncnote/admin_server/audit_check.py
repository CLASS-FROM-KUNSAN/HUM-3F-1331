"""서버 PC 에서 하는 활동 기록 점검과 새 사슬 시작(python -m syncnote admin-audit, scripts\\admin_audit.bat).

점검은 아무것도 고치지 않습니다. 새 사슬은 어긋났을 때만, 사람이 인증 앱 코드를 넣어야 시작하고, 어긋난 기록은 지우지
않고 보관 폴더로 옮깁니다. GitHub 앵커도 예전 것 위에 이어 붙여 바꾼 자리가 밖에 남습니다.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable
from pathlib import Path

from . import seal
from .alarm import SETUP_HINT, Alarm, path_of, stored_secret
from .anchor import Anchors, Keeper, Unreachable
from .audit import Audit
from .unlock import Tries, norm_code


def _when(t: float) -> str:
    return time.strftime("%m-%d %H:%M", time.localtime(t))


def run(state: Path, owner: str, repo: str, *, new_chain: bool = False, offline: bool = False,
        anchors: Anchors | None = None, ask: Callable[[str], str] = input, say: Callable[[str], None] = print,
        secret: Callable[[], str] = stored_secret, tty: Callable[[], bool] | None = None,
        now: Callable[[], float] = time.time, server: str = "admin_server") -> int:
    """server="stream" 이면 중계의 기록. 중계는 GitHub 앵커가 없어 이 PC 안의 사슬만 봄."""
    d, mine = Path(state) / server, server == "admin_server"
    audit = Audit(d / "audit.jsonl", now=now)
    anchors = anchors or (Anchors(owner, repo) if mine else Anchors("", ""))
    keeper = Keeper(audit, anchors, now=now)
    try:
        r, note = keeper.check(remote=mine and not offline, write=False)
    except (seal.Busy, OSError) as exc:
        say(f"점검하지 못했습니다: {exc}. 잠시 뒤 다시 하세요.")
        return 2
    if not r.count and r.ok:
        say(r.notes[0] if r.notes else "아직 활동 기록이 없습니다.")
        return 0
    say(f"기록 {r.count}개 · 마지막 {r.seq}번 · 지문 {r.digest[:16] or '-'}")
    if note:
        say(note)
    for n in r.notes:
        say(f"참고: {n}")
    for o in r.open[-10:]:
        say(f"결과가 없는 승인 작업: {o['seq']}번 {_when(o['at'])} {o['detail']}")
    if r.ok:
        say("사슬이 이어져 있습니다." + ("" if keeper._last else " GitHub 와 맞춰 보지 않아, 통째로 다시 만든 것인지는 알 수 없습니다."))
        if new_chain:
            say("어긋난 것이 없어 새 사슬을 시작하지 않았습니다.")
        return 0
    say("\n기록이 바뀌었거나 빠졌습니다.")
    for line in r.lines():
        say(f"  - {line}")
    if not new_chain:
        say("\n누가 이 PC 를 만졌는지 먼저 확인하세요(docs/ADMIN_COMPROMISE.md 4.4). 살펴본 뒤 새로 시작하려면: "
            + ("scripts\\admin_audit.bat --new-chain" if mine else "scripts\\admin_unlock.bat 의 중계 활동 기록"))
        return 1
    return _new_chain(state, keeper, r, anchors, offline, ask, say, secret, tty, now, mine)


def _new_chain(state, keeper: Keeper, r: seal.Report, anchors: Anchors, offline, ask, say, secret, tty, now, mine=True) -> int:
    if not (tty or (lambda: sys.stdin is not None and sys.stdin.isatty()))():
        say("사람이 서버 PC 의 창에서 직접 실행해야 합니다.")
        return 1
    from ..stream.gate import StreamAlarm

    alarm = Alarm(path_of(state), secret=secret, now=now) if mine else StreamAlarm(state, secret=secret, now=now)
    tries = Tries(Path(state) / "admin_server" / "unlock_tries.json", now)
    if not alarm.configured():
        say(f"새 사슬은 인증 앱 코드로만 시작할 수 있습니다. {SETUP_HINT}")
        return 1
    if tries.wait():
        say(f"여러 번 틀려 막혀 있습니다. {tries.wait() // 60 + 1}분 뒤에 다시 하세요.")
        return 1
    if offline or anchors.configured():                      # 밖에 남기지 못할 때는 시작하지 않음
        try:
            anchors.latest()
        except Unreachable as exc:
            say(f"GitHub 에 닿지 않아 시작하지 않았습니다(바꾼 자리를 밖에 남겨야 함): {exc}")
            return 1
    say("\n지금 기록을 보관 폴더로 옮기고 새 사슬을 시작합니다. 지우지는 않습니다.")
    if not alarm.verify(norm_code(ask("인증 앱 6자리 코드: "))):
        tries.miss()
        say("코드가 맞지 않습니다. 기록은 그대로입니다.")
        return 1
    tries.reset()
    try:
        to = keeper.audit.chain.reset(r.lines()[0])
        r2, note = keeper.check(remote=anchors.configured(), fresh=True)
    except (seal.Busy, OSError) as exc:
        say(f"끝내지 못했습니다: {exc}. 다시 점검하세요.")
        return 2
    say(f"예전 기록을 옮겼습니다: {to}")
    if note:
        say(note)
    if not r2.ok:
        say("새 사슬도 어긋나 있습니다. 다른 프로그램이 기록 파일을 고치고 있는지 확인하세요.")
        return 1
    say("새 사슬을 시작했습니다. 경보는 그대로입니다. " + (
        "관리 화면이나 python -m syncnote admin-totp 로 해제하세요." if mine else "재생 페이지나 admin_unlock.bat 에서 해제하세요."))
    return 0
