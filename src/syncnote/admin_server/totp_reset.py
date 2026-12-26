"""인증 앱 등록 지우기 — 폰을 잃어버렸을 때. 서버 PC 의 scripts\\admin_totp_reset.bat 으로만.

보안 질문에 모두 맞아야 비밀값과 질문을 지웁니다. 잠긴 동안에는 하지 않습니다(네 가지 확인을 피하는 길이 되므로
admin_unlock.bat --new-app 으로). 경보는 풀지 않고, 들어와 있던 접속은 모두 끊습니다.
"""

from __future__ import annotations

import secrets as _rand
from collections.abc import Callable
from dataclasses import dataclass

from . import enroll, leftover, recovery
from .alarm import SETUP_HINT, Alarm
from .audit import Audit
from .control import Control
from .local import person_here

NEW_APP = "scripts\\admin_unlock.bat --new-app"


def wipe_secret() -> bool:
    """키링에서 지우고, 정말 없어졌는지 봄(환경변수로 넣은 값은 지울 수 없음)."""
    from .. import secrets
    secrets.remove("admin_totp")
    return not secrets.get("admin_totp", required=False)


@dataclass
class Resetter:
    alarm: Alarm
    control: Control
    rec: recovery.Recovery
    audit: Audit
    alert: Callable[[str], None] = lambda _t: None
    ask: Callable[[str], str] = input
    hidden: Callable[[str], str] | None = None
    say: Callable[[str], None] = print
    wipe: Callable[[], bool] = wipe_secret
    save: Callable[[str], None] = enroll.save_secret
    tty: Callable[[], bool] = person_here
    known: tuple[str, ...] = ()

    def run(self) -> int:
        import getpass
        say, hidden = self.say, self.hidden or getpass.getpass
        if not self.tty():
            say("사람이 서버 PC 의 창에서 직접 실행해야 합니다: scripts\\admin_totp_reset.bat")
            return 1
        if self.control.active() is not None:
            say(f"관리 서버가 잠겨 있습니다. 잠긴 동안에는 {NEW_APP} 으로 하세요.")
            return 1
        if not self.alarm.configured():
            say("등록된 인증 앱이 없습니다. " + SETUP_HINT)
            return 0
        state = self.rec.state()
        if state != "ok":
            say("보안 질문이 " + ("정해져 있지 않아" if state == "none" else "바뀌었거나 일부가 없어") + " 이 스크립트로는 지울 수 없습니다.\n"
                "- 인증 앱을 아직 쓸 수 있으면: scripts\\doctor.bat 에서 질문을 정하세요.\n"
                f"- 폰을 이미 잃어버렸으면: 관리 화면에서 긴급 잠금을 누른 뒤 {NEW_APP}\n"
                "  (학번·비밀번호·GitHub 토큰이 맞으면 새로 등록합니다)")
            return 1
        stop = self.rec.tries.blocked()
        if stop:
            say(stop)
            return 1
        say("인증 앱 등록과 보안 질문을 지웁니다. 되돌릴 수 없고, 접속 중인 기기는 모두 끊깁니다.")
        if not enroll.yes(self.ask, "계속할까요?"):
            return 1
        if not recovery.challenge(self.rec, hidden=hidden, say=say):
            self.audit.add("인증 앱 초기화", ok=False, detail="보안 질문 틀림 · 서버 PC")
            if self.rec.tries.wait():
                self.alert("서버 PC 에서 인증 앱을 지우려다 보안 질문을 여러 번 틀렸습니다. 직접 한 일이 아니면 그 PC 를 확인하세요.")
            return 1
        ref = _rand.token_hex(8)
        self.audit.add("인증 앱 초기화", detail="시도 · 보안 질문 확인 · 서버 PC", ref=ref)   # 지우기 전에 봉인
        leftover.unmark(self.rec.path.parent.parent)                 # 떠 있는 본체가 '몰래 지워짐' 으로 보지 않게
        gone = self.wipe()
        leftover.unmark(self.rec.path.parent.parent)                 # 그사이 본체가 다시 적었을 수 있음
        self.audit.add("인증 앱 초기화", ok=gone, detail="지움" if gone else "지우지 못함", ref=ref)
        if not gone:
            say("지우지 못했습니다. 환경변수 SYNCNOTE_ADMIN_TOTP 가 있으면 없앤 뒤 다시 하세요. 보안 질문은 그대로입니다.")
            return 1
        self.rec.clear()
        self.control.raise_flag("revoke_sessions", "admin_totp_reset")
        self.alert("서버 PC 에서 보안 질문으로 인증 앱 등록을 지웠습니다. 직접 한 일이 아니면 지금 "
                   "학교·Windows 비밀번호를 바꾸고 원격으로 `admin.lockdown` 을 보내세요.")
        say("인증 앱 등록과 보안 질문을 지웠습니다. 잃어버린 폰의 코드는 이제 쓸 수 없습니다.")
        if self.alarm.on:
            say("경보는 그대로입니다. 인증 앱을 새로 등록해야 다시 들어갈 수 있습니다.")
        if not enroll.yes(self.ask, "새 폰에 지금 등록할까요?"):
            say("등록하기 전까지는 경보가 나면 접속할 수 없습니다. " + SETUP_HINT)
            return 0
        return 0 if enroll.register(self.alarm, self.rec, ask=self.ask, hidden=hidden, say=say, save=self.save,
                                    known=self.known) else 1
