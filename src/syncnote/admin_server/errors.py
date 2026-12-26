"""오류의 한 목록 — 관리 서버가 돌려주는 실패는 모두 여기서 나옵니다.

모양은 하나: {"error": 코드, "title": 무슨 일, "message": 무엇을 하면 되는지, "retry": 기다리면 풀릴 수 있나, …덧붙는 값}.
상태 번호도 코드가 정합니다. 화면(net.js)은 코드별 문구를 따로 갖지 않고 title·message 를 그대로 보여 줍니다.
주소가 /api/ 가 아니면 같은 내용을 오류 화면(web.error_page)으로 줍니다. 본체 없이 웹 쪽이 혼자 내는 것은 web.ERRORS.
코드를 더하면 tests/test_admin_errors.py 가 목록·문서·화면과 맞는지 봅니다.
"""

from __future__ import annotations

from . import web

AGAIN = "잠시 뒤 다시 시도하세요."
# 코드: (상태 번호, 제목, 할 일, 기다리면 풀릴 수 있나). 할 일이 때마다 다르면 부르는 쪽이 message 로 바꿈
ERRORS: dict[str, tuple[int, str, str, bool]] = {
    **web.ERRORS,
    # 서버 전체
    "lockdown": (503, "관리 서버가 잠겨 있습니다", "여기에 비밀번호나 코드를 넣지 마세요. 서버 PC에서 "
                 "scripts\\admin_unlock.bat 을 실행해야 풀립니다.", False),
    "retry": (503, "접속을 확인하지 못했습니다", "연결이 도중에 바뀌었을 수 있습니다. " + AGAIN, True),
    "old_web": (503, "웹 쪽 프로그램이 오래됐습니다", "서버 PC에서 scripts\\admin_web_task.ps1 을 다시 실행하세요.", False),
    "internal": (500, "서버 안에서 오류가 났습니다", "한 번 더 해 보고, 또 나면 서버 PC의 로그를 확인하세요.", False),
    "not_found": (404, "없는 주소입니다", "홈에서 다시 들어가세요.", False),
    # 게이트
    "gate": (401, "접속이 끝났습니다", "처음부터 다시 확인하세요.", False),
    "device": (403, "이 기기를 확인하지 못했습니다", "이 기기의 Tailscale이 켜져 있는지 확인하고 다시 시도하세요.", False),
    "order": (409, "단계가 바뀌었습니다", "지금 단계를 다시 불러옵니다.", False),
    "wrong": (401, "맞지 않습니다", "다시 입력하세요.", False),
    "limited": (423, "여러 번 틀려 잠겼습니다", AGAIN, False),
    "not_configured": (503, "서버 PC에 비교할 값이 없습니다", "서버 PC에서 scripts\\set_password.bat 을 실행해 "
                       "eClass 비밀번호를 저장하세요.", False),
    # 승인 · 통제권
    "approve": (403, "승인이 필요한 작업입니다", "승인한 뒤 다시 보냅니다.", False),
    "nothing": (409, "승인할 작업이 없습니다", "승인이 필요한 작업을 먼저 누르세요.", False),
    "totp_only": (409, "인증 앱 코드만 됩니다", "경보 중에는 인증 앱 코드로만 승인할 수 있습니다.", False),
    "no_totp": (409, "인증 앱이 등록돼 있지 않습니다", "서버 PC에서 scripts\\doctor.bat 을 실행해 등록하세요.", False),
    "totp": (422, "코드가 맞지 않습니다", "이미 쓴 코드일 수도 있습니다. 새 코드가 나오면 다시 넣으세요.", False),
    "report": (502, "승인 코드를 올리지 못했습니다", "서버 PC의 GitHub 연결을 확인하세요.", False),
    "expired": (410, "승인 코드가 끝났습니다", "시간이 지났거나 다른 기기에서 새로 받았습니다. 코드를 다시 받으세요.", False),
    "closed": (409, "토큰을 받지 않습니다", "승인 코드를 먼저 요청하세요. 토큰은 코드를 올리지 못했을 때만 받습니다.", False),
    "token": (422, "토큰을 확인하지 못했습니다", "토큰의 계정과 권한을 확인하세요.", False),
    "self": (409, "지금 쓰는 기기는 차단할 수 없습니다", "다른 기기에서 하세요.", False),
    # Alfred · 시간표
    "unknown_action": (404, "없는 작업입니다", "화면을 새로 고친 뒤 다시 하세요.", False),
    "bad_value": (400, "입력한 값을 확인하세요", "값을 고친 뒤 다시 하세요.", False),
    "invalid": (400, "시간표를 저장할 수 없습니다", "표시된 수업을 고친 뒤 다시 저장하세요.", False),
    "no_repo": (409, "저장소가 정해지지 않았습니다", "서버 PC의 설정 편집기에서 채우세요.", False),
    "busy": (409, "다른 작업이 실행 중입니다", "끝난 뒤 다시 하세요.", True),
    "no_session": (409, "저장된 세션이 없습니다", "1단계부터 하세요.", False),
    "no_expect": (409, "기대 계정과 기기가 없습니다", "서버 PC의 설정 편집기에서 채우세요.", False),
    "not_verified": (409, "점검을 통과하지 않은 세션입니다", "2단계를 먼저 하세요.", False),
    "spawn": (500, "작업을 시작하지 못했습니다", "서버 PC의 로그를 확인하세요.", False),
    "broken": (409, "시간표를 읽을 수 없습니다", "서버 PC에서 config.toml 을 확인하세요.", False),
    "conflict": (409, "그사이 시간표가 바뀌었습니다", "저장하지 않았습니다. 최신 시간표를 불러오세요.", False),
    "save": (500, "저장하지 못했습니다", "서버 PC의 config.toml 이 열려 있는지 확인하세요.", False),
}


def make(code: str, message: str = "", **extra) -> tuple[int, dict]:
    """(상태 번호, 본문). 목록에 없는 코드는 internal 로(화면이 모르는 모양을 받지 않게)."""
    if code not in ERRORS:
        code, message = "internal", ""
    status, title, todo, retry = ERRORS[code]
    return status, {**extra, "error": code, "title": title, "message": message or todo, "retry": retry}
