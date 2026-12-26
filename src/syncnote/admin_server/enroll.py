"""서버 PC 에서 하는 일: 인증 앱 등록과 경보 해제(python -m syncnote admin-totp). 침해 잠금은 unlock.py.

setup.bat · doctor.bat 이 --offer 로 부릅니다. 이미 등록됐고 경보가 없으면 한 줄만 말하고 끝냅니다.
"""

from __future__ import annotations

import socket
import sys
from collections.abc import Callable

from . import totp
from .alarm import SETUP_HINT, Alarm
from .control import Control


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


def register(g: Alarm, *, ask: Callable[[str], str] = input, say: Callable[[str], None] = print,
             save: Callable[[str], None] = save_secret) -> bool:
    secret, account = totp.new_secret(), socket.gethostname()
    say("\nGoogle Authenticator 같은 인증 앱에서 [+] → QR 코드 스캔을 누르고 아래를 찍으세요.\n")
    pic = qr_text(totp.uri(secret, account))
    say(pic if pic else "(QR 을 그릴 수 없어 아래 키를 직접 넣어야 합니다)")
    say(f"\n찍을 수 없으면 '설정 키 입력' 에 넣으세요. 계정: sync-note {account} · 시간 기준\n  "
        + " ".join(secret[i:i + 4] for i in range(0, len(secret), 4)))
    say("이 화면을 사진으로 남기거나 다른 사람에게 보내지 마세요. 이 키가 관리 서버의 가장 높은 권한입니다.\n")
    for left in (2, 1, 0):
        step = totp.match(secret, ask("앱에 나온 6자리 코드: ").strip().replace(" ", ""), g.now(), 0)
        if step is not None:                         # 앱에 제대로 들어간 것을 본 뒤에만 저장
            save(secret)
            g.enrolled(step)
            say("인증 앱을 등록했습니다.")
            return True
        say("코드가 맞지 않습니다." + (f" {left}번 더 할 수 있습니다. 폰과 이 PC 의 시계가 맞는지도 보세요." if left else ""))
    say("등록하지 않았습니다. 앱에 추가된 sync-note 항목은 지우세요.")
    return False


def _yes(ask, text: str) -> bool:
    return ask(text + " (Y/N) ").strip().lower() in ("y", "yes", "ㅛ")


def run(g: Alarm, control: Control, *, offer: bool = False, reset: bool = False, ask=input, say=print,
        save=save_secret, interactive: bool | None = None) -> int:
    if interactive is None:
        interactive = sys.stdin is not None and sys.stdin.isatty()
    have = g.configured()
    if control.active() is not None:                 # 잠긴 동안에는 등록도 바꾸지 못함(네 가지 확인을 피하는 길이 됨)
        say(f"관리 서버가 잠겨 있습니다(사유: {control.active().get('reason')}). 풀려면 scripts\\admin_unlock.bat 을 실행하세요.")
        return 1
    if not interactive:
        say("관리 서버 인증 앱: " + ("등록됨" if have else "등록 안 됨. " + SETUP_HINT))
        return 0 if have and not g.on else 1
    if reset and have:
        if not _yes(ask, "지금 등록된 인증 앱을 못 쓰게 하고 새로 등록할까요?"):
            return 1
        have = False
    if not have:
        if not reset:
            say("관리 서버의 인증 앱이 등록돼 있지 않습니다.")
        say("비정상 접속이 의심될 때 이 코드가 있어야 다시 들어갈 수 있고, 잠금을 풀 때도 씁니다.")
        if offer and not _yes(ask, "지금 등록할까요?"):
            say("나중에 하려면 scripts\\doctor.bat 을 다시 실행하세요.")
            return 1 if g.on else 0
        if not register(g, ask=ask, say=say, save=save):
            return 1
        if g.on and _yes(ask, f"경보 중입니다({g.public()['why']}). 지금 해제할까요?"):
            g.clear()                                # 방금 이 PC 에서 등록했으니 코드를 또 묻지 않음
            say("경보를 해제했습니다.")
        return 0
    if not g.on:
        say("관리 서버 인증 앱: 등록됨. 폰을 잃어버렸으면 python -m syncnote admin-totp --reset")
        return 0
    say(f"관리 서버 경보: {g.public()['why']}")
    for _ in range(3):
        code = ask("해제하려면 인증 앱의 6자리 코드(그만두려면 Enter): ").strip().replace(" ", "")
        if not code:
            return 1
        if g.verify(code):
            g.clear()
            say("경보를 해제했습니다.")
            return 0
        say("맞지 않거나 이미 쓴 코드입니다. 새 코드가 나오면 다시 넣으세요.")
    return 1
