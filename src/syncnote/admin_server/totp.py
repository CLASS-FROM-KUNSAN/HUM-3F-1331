"""관리 서버의 최고 권한 — TOTP(인증 앱 6자리, RFC 6238). 통제권은 이것으로만 엽니다.

다른 승인(GitHub 비공개 권고의 승인 코드, 소유자 토큰)으로도 설정 변경·민감한 작업은 됩니다. TOTP 는 그 위에:
- **통제 기능**(경계 해제 · 모든 접속 끊기 · 통로 열쇠 교체 · 수동 잠금 · 서버 PC 콘솔의 잠금 해제)은 TOTP 로만.
- **경계(비정상 접속·침해 신호)** 중에는 들어오기(4번째 게이트)와 모든 승인이 TOTP 로만.
- 설정이 안 돼 있으면 그 기능들은 막히고, 서버 PC 에서 setup.bat / doctor.bat(또는
  `python -m syncnote admin-server --totp-setup`)으로 설정하라고 안내합니다.

비밀값은 사용자 계정의 키링(자격 증명 관리자)에만 있습니다 — 권한 분리 뒤 웹 쪽(LOCAL SERVICE)은 읽지 못합니다.
등록용 비밀값은 처음 한 번 GitHub 비공개 권고로 전달하고, 등록을 확인하면 그 글에서 지웁니다.
같은 30초 칸의 코드는 두 번 받지 않습니다(재사용 방지, 마지막으로 쓴 칸을 키링에 남김).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets as _rand
import struct
import time
from collections.abc import Callable
from urllib.parse import quote, urlencode

SERVICE = "sync-note"
SLOT_ACTIVE = "admin_totp_secret"
SLOT_PENDING = "admin_totp_pending"
SLOT_LAST = "admin_totp_last"
STEP, DIGITS, WINDOW = 30, 6, 1
ISSUER = "sync-note"
_CODE = re.compile(rf"[0-9]{{{DIGITS}}}")


def new_secret() -> str:
    """160비트 비밀값(base32, 패딩 없음) — 인증 앱이 받는 형식."""
    return base64.b32encode(_rand.token_bytes(20)).decode("ascii").rstrip("=")


def _key(secret: str) -> bytes:
    s = re.sub(r"[\s-]", "", secret).upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def code_at(secret: str, counter: int) -> str:
    digest = hmac.new(_key(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    n = struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF
    return f"{n % 10 ** DIGITS:0{DIGITS}d}"


def uri(secret: str, account: str) -> str:
    """인증 앱 등록 주소(otpauth://)."""
    label = quote(f"{ISSUER}:{account}", safe=":@")
    q = urlencode({"secret": secret, "issuer": ISSUER, "algorithm": "SHA1", "digits": DIGITS, "period": STEP})
    return f"otpauth://totp/{label}?{q}"


def grouped(secret: str) -> str:
    """사람이 옮겨 적기 쉽게 4자씩."""
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


class _Keyring:
    """키링(사용자 계정). 테스트는 dict 를 가진 가짜를 넣습니다."""

    def get_password(self, service: str, name: str):
        from .. import secrets
        return secrets._keyring().get_password(service, name)

    def set_password(self, service: str, name: str, value: str) -> None:
        from .. import secrets
        secrets._keyring().set_password(service, name, value)

    def delete_password(self, service: str, name: str) -> None:
        from .. import secrets
        try:
            secrets._keyring().delete_password(service, name)
        except Exception:  # noqa: BLE001 — 없으면 그만
            pass


class MemoryKeyring:
    def __init__(self) -> None:
        self.d: dict[tuple[str, str], str] = {}

    def get_password(self, service, name):
        return self.d.get((service, name))

    def set_password(self, service, name, value):
        self.d[(service, name)] = value

    def delete_password(self, service, name):
        self.d.pop((service, name), None)


class TotpStore:
    def __init__(self, keyring=None, now: Callable[[], float] = time.time) -> None:
        self.kr = keyring or _Keyring()
        self.now = now

    def _get(self, slot: str) -> str:
        try:
            return self.kr.get_password(SERVICE, slot) or ""
        except Exception:  # noqa: BLE001 — 키링을 못 읽으면 '없음'(닫힌 채 실패)
            return ""

    def configured(self) -> bool:
        return bool(self._get(SLOT_ACTIVE))

    def pending(self) -> bool:
        return bool(self._get(SLOT_PENDING))

    def begin(self) -> str:
        """새 비밀값을 '등록 대기' 로. 확인(activate) 전까지 예전 것이 그대로 쓰임."""
        secret = new_secret()
        self.kr.set_password(SERVICE, SLOT_PENDING, secret)
        return secret

    def activate(self, code: str) -> bool:
        """등록 대기 비밀값으로 만든 코드가 맞으면 그것을 새 기준으로(예전 앱 등록은 무효)."""
        secret = self._get(SLOT_PENDING)
        counter = self._match(secret, code, last=-1)
        if counter is None:
            return False
        self.kr.set_password(SERVICE, SLOT_ACTIVE, secret)
        self.kr.set_password(SERVICE, SLOT_LAST, str(counter))
        self.kr.delete_password(SERVICE, SLOT_PENDING)
        return True

    def verify(self, code: str) -> bool:
        """맞으면 True. 같은 칸(30초)의 코드나 그보다 앞선 코드는 다시 받지 않음."""
        secret = self._get(SLOT_ACTIVE)
        try:
            last = int(self._get(SLOT_LAST) or "-1")
        except ValueError:
            last = -1
        counter = self._match(secret, code, last=last)
        if counter is None:
            return False
        self.kr.set_password(SERVICE, SLOT_LAST, str(counter))
        return True

    def reset(self) -> None:
        for slot in (SLOT_ACTIVE, SLOT_PENDING, SLOT_LAST):
            self.kr.delete_password(SERVICE, slot)

    def _match(self, secret: str, code: str, *, last: int) -> int | None:
        if not secret or not isinstance(code, str) or not _CODE.fullmatch(code):
            return None
        now = int(self.now() // STEP)
        hit = None
        for c in range(now - WINDOW, now + WINDOW + 1):         # 시계가 조금 어긋나도(앞뒤 한 칸)
            if hmac.compare_digest(code_at(secret, c), code) and c > last:
                hit = c
        return hit
