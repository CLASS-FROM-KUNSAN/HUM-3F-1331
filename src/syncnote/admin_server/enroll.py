"""TOTP 등록·통제 명령 — 서버 PC 에서 사람이 실행(setup.bat · doctor.bat · `python -m syncnote admin-server ...`).

- `--totp-setup`  새 비밀값 → GitHub 비공개 권고로 등록 키 전달 → 인증 앱 코드로 확인 → 그때부터 그것이 기준.
                   권고에 못 올리면(토큰·저장소 문제) 주변에 사람이 없을 때 이 화면에 보여 줄지 묻습니다.
- `--totp-offer`  setup.bat · doctor.bat 이 부름. 설정돼 있으면 한 줄, 없으면 왜 필요한지 말하고 지금 설정할지 물음.
- `--control X`   통제 기능(unlock · clear-alert · lockdown · revoke · rotate). TOTP 코드를 넣어야 함.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

from .control import Control
from .report import TOTP_SUMMARY, ReportCode, ReportError
from .totp import TotpStore, grouped, uri

SETUP_HINT = ("서버 PC 에서 setup.bat 또는 doctor.bat 을 실행해 인증 앱(TOTP)을 설정하세요"
              "(또는 python -m syncnote admin-server --totp-setup).")
CONTROL_ACTIONS = {
    "unlock": "잠금 해제 요청(본체가 무결성을 확인한 뒤 풂)",
    "clear-alert": "경계 해제(그때부터 다시 승인 코드·소유자 토큰도 받음)",
    "lockdown": "지금 잠금(세션 끊기·통로 열쇠 폐기·웹 정지)",
    "revoke": "모든 접속 끊기",
    "rotate": "통로 열쇠 교체",
}


def _yes(read: Callable[[str], str], prompt: str) -> bool:
    try:
        return read(prompt).strip().lower() in ("y", "yes", "예", "ㅇ")
    except EOFError:
        return False


def enrollment_text(secret: str, account: str) -> str:
    nl = chr(10)
    return nl.join([
        "## 관리 서버 인증 앱(TOTP) 등록", "",
        "이 글은 저장소 관리자만 봅니다. 등록을 확인하면 서버가 이 글에서 등록 키를 지웁니다.", "",
        "1. 폰에서 Google Authenticator 같은 인증 앱을 엽니다.",
        "2. **설정 키 입력**(또는 '키 입력')을 고르고 아래를 넣습니다. 종류는 '시간 기준'입니다.",
        f"   - 계정 이름: `sync-note:{account}`",
        f"   - 키: `{grouped(secret)}`",
        f"   - 또는 이 주소를 지원하는 앱이면: `{uri(secret, account)}`",
        "3. 서버 PC 화면에 앱이 보여 주는 6자리 코드를 넣으면 등록이 끝납니다.", "",
        "이 키를 가진 사람은 관리 서버의 통제권(경계 해제·잠금·접속 끊기)을 가집니다. 다른 곳에 옮겨 두지 마세요."])


def setup(owner: str, repo: str, account: str, *, store: TotpStore | None = None, report: ReportCode | None = None,
          read: Callable[[str], str] = input, out: Callable[[str], None] = print) -> int:
    store = store or TotpStore()
    report = report or ReportCode(owner, repo)
    if store.configured() and not _yes(read, "인증 앱이 이미 등록돼 있습니다. 새로 만들까요? 예전 앱 등록은 무효가 됩니다 [y/N]: "):
        out("그대로 둡니다.")
        return 0
    secret = store.begin()
    try:
        url = report.post(TOTP_SUMMARY, enrollment_text(secret, account))
        out(f"등록 키를 {owner}/{repo} 의 비공개 보안 권고에 올렸습니다(저장소 관리자만 봄).")
        out(f"  폰에서 이 주소를 열어 인증 앱에 등록하세요: {url}")
    except ReportError as exc:
        out(f"GitHub 에 올리지 못했습니다: {exc}")
        if not _yes(read, "이 화면에 등록 키를 보여 줄까요? 주변에 다른 사람이 없을 때만 [y/N]: "):
            out("취소했습니다. 토큰·저장소를 고친 뒤 다시 실행하세요.")
            return 1
        out(f"  계정 이름: sync-note:{account}")
        out(f"  키(시간 기준): {grouped(secret)}")
    for left in (2, 1, 0):
        try:
            code = read("인증 앱이 보여 주는 6자리 코드: ").strip().replace(" ", "")
        except EOFError:
            code = ""
        if store.activate(code):
            out("등록을 마쳤습니다. 이제 통제 기능과 경계 중 접속에 이 코드가 쓰입니다.")
            try:
                report.post(TOTP_SUMMARY, "## 관리 서버 인증 앱(TOTP)" + chr(10) * 2 +
                            f"`sync-note:{account}` 등록을 마쳤습니다. 등록 키는 이 글에서 지웠습니다.")
            except ReportError:
                out("(GitHub 권고의 등록 키를 지우지 못했습니다 — 저장소 Security 탭에서 그 권고를 닫으세요.)")
            return 0
        if left:
            out(f"코드가 맞지 않습니다. {left}번 더 넣을 수 있습니다(폰 시계가 맞는지도 확인).")
    out("등록하지 않았습니다. 다시 실행하세요.")
    return 1


def status(store: TotpStore | None = None, out: Callable[[str], None] = print) -> int:
    store = store or TotpStore()
    if store.configured():
        out("관리 서버 인증 앱(TOTP): 설정됨")
        return 0
    out("관리 서버 인증 앱(TOTP): 설정 안 됨 — " + SETUP_HINT)
    return 1


def offer(owner: str, repo: str, account: str, *, store: TotpStore | None = None, report: ReportCode | None = None,
          read: Callable[[str], str] = input, out: Callable[[str], None] = print, interactive: bool | None = None) -> int:
    """setup.bat · doctor.bat 단계. 실패해도 그 스크립트를 멈추지 않게 항상 0."""
    store = store or TotpStore()
    if store.configured():
        out("관리 서버 인증 앱(TOTP): 설정됨")
        return 0
    out("관리 서버 인증 앱(TOTP)이 설정돼 있지 않습니다.")
    out("  비정상 접속·침해가 의심될 때 관리 서버는 이 코드 없이는 들어오기·승인·통제를 모두 막습니다.")
    if interactive is None:
        interactive = sys.stdin is not None and sys.stdin.isatty()
    if not interactive or not _yes(read, "지금 설정할까요? [y/N]: "):
        out("  나중에: " + SETUP_HINT)
        return 0
    setup(owner, repo, account, store=store, report=report, read=read, out=out)
    return 0


def control_cli(action: str, state_dir: Path, *, store: TotpStore | None = None,
                read: Callable[[str], str] = input, out: Callable[[str], None] = print) -> int:
    """서버 PC 콘솔의 통제 명령 — TOTP 필수."""
    store = store or TotpStore()
    if action not in CONTROL_ACTIONS:
        out(f"모르는 통제 명령: {action} (가능: {', '.join(CONTROL_ACTIONS)})")
        return 2
    if not store.configured():
        out("통제 기능은 인증 앱(TOTP)으로만 씁니다. " + SETUP_HINT)
        return 1
    out(f"{action}: {CONTROL_ACTIONS[action]}")
    try:
        code = read("인증 앱 6자리 코드: ").strip().replace(" ", "")
    except EOFError:
        code = ""
    if not store.verify(code):
        out("코드가 맞지 않거나 이미 쓴 코드입니다. 다음 코드로 다시 하세요.")
        return 1
    c = Control(state_dir)
    if action == "unlock":
        if c.active() is None:
            out("잠겨 있지 않습니다.")
            return 0
        c.raise_flag("unlock.request", "console totp")
        out("잠금 해제를 요청했습니다(본체가 무결성을 확인하면 몇 초 안에 풂). 경계는 남아 있습니다 — 필요하면 clear-alert.")
    elif action == "clear-alert":
        c.clear_alert()
        out("경계를 풀었습니다.")
    elif action == "lockdown":
        out("잠갔습니다." if c.engage("console_totp", "server pc console", by="console") else "이미 잠겨 있습니다.")
    elif action == "revoke":
        c.raise_flag("revoke_sessions", "console totp")
        out("모든 접속 끊기를 요청했습니다.")
    else:
        c.raise_flag("rotate", "console totp")
        out("통로 열쇠 교체를 요청했습니다.")
    return 0
