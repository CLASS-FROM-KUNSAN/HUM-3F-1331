"""서버 PC 에서 하는 일: 인증 앱 등록과 경보 해제(python -m syncnote admin-totp). 침해 잠금은 unlock.py.

setup.bat · doctor.bat 이 --offer 로 부릅니다. 이미 등록됐고 질문도 있고 경보가 없으면 한 줄만 말하고 끝냅니다.
등록하려면 보안 질문 5개 이상을 먼저 정해야 합니다(recovery.py). 폰을 잃어버렸을 때는 totp_reset.py.
"""

from __future__ import annotations

import getpass
import socket
from collections.abc import Callable

from . import recovery, totp
from .alarm import SETUP_HINT, Alarm
from .control import Control
from .local import Tries, norm_code, person_here

RESET_BAT = "scripts\\admin_totp_reset.bat"


def qr_text(text: str) -> str:
    """콘솔에 그릴 QR. 밝은 칸을 글자로 채움(검은 콘솔 기준). segno 가 없으면 빈 글."""
    try:
        import segno
    except ImportError:
        return ""
    rows = [[bool(c) for c in r] for r in segno.make(text, error="m", micro=False).matrix_iter(border=3)]
    if len(rows) % 2:
        rows.append([False] * len(rows[0]))
    ink = {(False, False): "█", (False, True): "▀", (True, False): "▄", (True, True): " "}
    return "\n".join("".join(ink[p] for p in zip(a, b, strict=True)) for a, b in zip(rows[::2], rows[1::2], strict=True))


def save_secret(secret: str) -> None:
    from .. import secrets
    secrets.put("admin_totp", secret)


def register(g: Alarm, rec: recovery.Recovery, *, ask: Callable[[str], str] = input,
             hidden: Callable[[str], str] = getpass.getpass, say: Callable[[str], None] = print,
             save: Callable[[str], None] = save_secret, known: tuple[str, ...] = ()) -> bool:
    """보안 질문 → 앱에 넣기 → 코드 확인 → 저장. 질문이 이미 있고 주제가 겹치지 않으면 그대로 씀. 끝까지 하지 않으면 아무것도 저장하지 않음."""
    pairs = None if rec.state() == "ok" and rec.apart() else recovery.choose(ask=ask, hidden=hidden, say=say, known=known, book=rec.book)
    secret, account = totp.new_secret(), socket.gethostname()
    say("\nGoogle Authenticator 같은 인증 앱에서 [+] → QR 코드 스캔을 누르고 아래를 찍으세요.\n")
    pic = qr_text(totp.uri(secret, account))
    say(pic if pic else "(QR 을 그릴 수 없어 아래 키를 직접 넣어야 합니다)")
    say(f"\n찍을 수 없으면 '설정 키 입력' 에 넣으세요. 계정: sync-note {account} · 시간 기준\n  "
        + " ".join(secret[i:i + 4] for i in range(0, len(secret), 4)))
    say("이 화면을 사진으로 남기거나 다른 사람에게 보내지 마세요. 이 키가 관리 서버의 가장 높은 권한입니다.\n")
    for left in (2, 1, 0):
        step = totp.match(secret, norm_code(ask("앱에 나온 6자리 코드: ")), g.now(), 0)
        if step is not None:                         # 앱에 제대로 들어간 것을 본 뒤에만 저장
            if pairs is not None:
                rec.save(pairs)
            save(secret)
            g.enrolled(step)
            say("인증 앱을 등록했습니다.")
            return True
        say("코드가 맞지 않습니다." + (f" {left}번 더 할 수 있습니다. 폰과 이 PC 의 시계가 맞는지도 보세요." if left else ""))
    say("등록하지 않았습니다. 앱에 추가된 sync-note 항목은 지우세요.")
    return False


def yes(ask, text: str) -> bool:
    return ask(text + " (Y/N) ").strip().lower() in ("y", "yes", "ㅛ")


def _code(g: Alarm, tries: Tries, text: str, *, ask, say) -> bool:
    """인증 앱 코드(3번까지, 틀린 횟수는 창을 닫아도 남음). Enter 면 그만둠."""
    for _ in range(3):
        stop = tries.blocked()
        if stop:
            say(stop)
            return False
        code = norm_code(ask(text))
        if not code:
            return False
        if g.verify(code):
            tries.reset()
            return True
        say(tries.missed("인증 앱 코드") + " 이미 쓴 코드도 안 됩니다. 새 코드가 나오면 넣으세요.")
    return False


def run(g: Alarm, control: Control, rec: recovery.Recovery, tries: Tries, *, offer: bool = False, reset: bool = False,
        ask=input, hidden=None, say=print, save=save_secret, interactive: bool | None = None,
        known: tuple[str, ...] = ()) -> int:
    if interactive is None:
        interactive = person_here()
    hidden = hidden or getpass.getpass
    have = g.configured()
    if control.active() is not None:                 # 잠긴 동안에는 등록도 바꾸지 못함(네 가지 확인을 피하는 길이 됨)
        say(f"관리 서버가 잠겨 있습니다(사유: {control.active().get('reason')}). 풀려면 scripts\\admin_unlock.bat 을 실행하세요.")
        return 1
    if not interactive:
        say("관리 서버 인증 앱: " + ("등록됨" if have else "등록 안 됨. " + SETUP_HINT)
            + (" · 보안 질문 없음" if have and rec.state() != "ok" else ""))
        return 0 if have and not g.on and rec.state() == "ok" else 1
    if reset and have:                               # Y/N 만으로 바꾸면 가장 높은 권한이 이 창 앞의 아무에게나 넘어감
        say("지금 등록된 인증 앱을 못 쓰게 하고 새로 등록합니다. 폰을 잃어버려 코드를 볼 수 없으면 Enter 를 누르고 "
            f"{RESET_BAT} 을 실행하세요.")
        if not _code(g, tries, "지금 인증 앱의 6자리 코드: ", ask=ask, say=say):
            return 1
        return 0 if register(g, rec, ask=ask, hidden=hidden, say=say, save=save, known=known) else 1
    if not have:
        say("관리 서버의 인증 앱이 등록돼 있지 않습니다.")
        say("비정상 접속이 의심될 때 이 코드가 있어야 다시 들어갈 수 있고, 잠금을 풀 때도 씁니다.")
        if offer and not yes(ask, "지금 등록할까요? (보안 질문 5개도 같이 정합니다)"):
            say("나중에 하려면 scripts\\doctor.bat 을 다시 실행하세요.")
            return 1 if g.on else 0
        if not register(g, rec, ask=ask, hidden=hidden, say=say, save=save, known=known):
            return 1
        if g.on and yes(ask, f"경보 중입니다({g.public()['why']}). 지금 해제할까요?"):
            g.clear()                                # 방금 이 PC 에서 등록했으니 코드를 또 묻지 않음
            say("경보를 해제했습니다.")
        return 0
    if rec.state() != "ok":                          # 질문이 생기기 전에 등록했거나 파일이 바뀜 — 앱을 가진 사람만 정함
        say("관리 서버 인증 앱: 등록됨. 그런데 보안 질문이 " + ("없습니다" if rec.state() == "none" else "바뀌었거나 일부가 없습니다")
            + ". 이대로 폰을 잃어버리면 등록을 지울 수 없습니다.")
        if not _code(g, tries, "질문을 정하려면 인증 앱의 6자리 코드(그만두려면 Enter): ", ask=ask, say=say):
            say("보안 질문을 정하지 않았습니다. doctor.bat 이 다음에도 묻습니다.")
            return 1
        rec.save(recovery.choose(ask=ask, hidden=hidden, say=say, known=known, book=rec.book))
        say("보안 질문을 저장했습니다.")
    elif not rec.apart():                            # 규칙이 생기기 전에 정함 — 바꾸지 않아도 그대로 쓸 수 있음
        say("보안 질문의 주제가 겹치거나, 지금 목록에 없는 질문이 있습니다. 한 사람이 여러 답을 알 수 있으니 주제마다 하나씩 다시 정하세요.")
        if _code(g, tries, "다시 정하려면 인증 앱의 6자리 코드(그대로 두려면 Enter): ", ask=ask, say=say):
            rec.save(recovery.choose(ask=ask, hidden=hidden, say=say, known=known, book=rec.book))
            say("보안 질문을 새로 저장했습니다. 예전 답은 더 쓰지 않습니다.")
        else:
            say("예전 질문을 그대로 씁니다.")
    if not g.on:
        say(f"관리 서버 인증 앱: 등록됨. 폰을 잃어버렸으면 {RESET_BAT}")
        return 0
    say(f"관리 서버 경보: {g.public()['why']}")
    if not _code(g, tries, "해제하려면 인증 앱의 6자리 코드(그만두려면 Enter): ", ask=ask, say=say):
        return 1
    g.clear()
    say("경보를 해제했습니다.")
    return 0
