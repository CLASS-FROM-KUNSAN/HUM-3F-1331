"""TOTP(RFC 6238) — 인증 앱의 6자리 코드. 관리 서버의 통제권(control)에 씁니다.

비밀값은 서버 PC 에서만 만들고(python -m syncnote admin-totp) 키링에만 둡니다. GitHub·웹으로는 보내지 않습니다 —
다른 승인 방법(GitHub 코드·소유자 토큰)이 뚫려도 이것은 남아 있어야 하기 때문입니다.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
from urllib.parse import quote

STEP = 30
DIGITS = 6
WINDOW = 1            # 앞뒤 30초까지(시계 오차)
_CODE = re.compile(r"[0-9]{6}")


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def uri(secret: str, account: str) -> str:
    """인증 앱이 QR 로 읽는 주소."""
    name = quote(f"sync-note:{account}", safe=":")
    return f"otpauth://totp/{name}?secret={secret}&issuer=sync-note"


def code_at(secret: str, step: int) -> str:
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    at = mac[-1] & 0x0F
    n = struct.unpack(">I", mac[at:at + 4])[0] & 0x7FFFFFFF
    return str(n % 10 ** DIGITS).zfill(DIGITS)


def match(secret: str, code: str, now: float, last_step: int) -> int | None:
    """맞으면 그 코드의 시간 칸 번호. last_step 이하(이미 쓴 코드)는 맞아도 거절."""
    if not _CODE.fullmatch(code):
        return None
    cur, hit = int(now // STEP), None
    for step in range(cur - WINDOW, cur + WINDOW + 1):
        if hmac.compare_digest(code_at(secret, step), code) and step > last_step:
            hit = step
    return hit
