"""승인 키 — 게이트를 통과한 세션도 믿지 않고, 되돌리기 어려운 작업 앞에서 한 번 더 확인.

왜 필요한가: 비밀번호 없는 Windows 계정을 허용하므로 ③ 게이트는 사용자명만 알면 열립니다. 학교 비밀번호가
새면 남는 것은 '우리 tailnet 기기' 하나뿐입니다. 그래서 외부로 보내거나 설정을 바꾸는 작업은 서버 PC 에서만
만들 수 있는 별도 키를 요구합니다.

- 이 키는 게이트를 **건너뛰는** 데 쓰지 않습니다(그러면 네 번째 입구가 됩니다). 더하기만 합니다.
- 키 원문은 만들 때 서버 PC 콘솔에 한 번만 보입니다. 자격 증명 관리자(keyring)에는 scrypt 해시만 넣습니다.
- 키가 없으면 승인이 필요한 작업은 열리지 않습니다(닫힌 채 실패).
- 한계: 서버 PC 의 같은 Windows 사용자로 코드를 돌릴 수 있는 침입자는 이 키로 막지 못합니다.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets as _rand

SERVICE = "sync-note"
SLOT = "admin_approval_key_hash"
ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"      # 헷갈리는 0·O·1·I·L·U 제외
GROUPS, GROUP_LEN = 5, 4                          # 30^20 ≈ 98비트
_N, _R, _P = 2 ** 14, 8, 1


def new_key() -> str:
    return "-".join("".join(_rand.choice(ALPHABET) for _ in range(GROUP_LEN)) for _ in range(GROUPS))


def normalize(key: str) -> str:
    return "".join(ch for ch in str(key).upper() if ch in ALPHABET)


def hash_key(key: str, salt: bytes | None = None) -> str:
    salt = salt or _rand.token_bytes(16)
    dk = hashlib.scrypt(normalize(key).encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def matches(key: str, stored: str) -> bool:
    try:
        kind, salt, want = stored.split("$")
        if kind != "scrypt" or len(normalize(key)) != GROUPS * GROUP_LEN:
            return False
        got = hash_key(key, base64.b64decode(salt)).split("$")[2]
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, want)


class ApprovalKey:
    """keyring 의 해시와 대조. 테스트는 load 를 바꿔 넣습니다."""

    def __init__(self, load=None) -> None:
        self._load = load or _load_hash

    def configured(self) -> bool:
        return bool(self._load())

    def check(self, key: str) -> bool:
        stored = self._load()
        return bool(stored) and matches(key, stored)


def _load_hash() -> str:
    from .. import secrets

    try:
        return secrets._keyring().get_password(SERVICE, SLOT) or ""
    except Exception:  # noqa: BLE001 — keyring 을 못 읽으면 '없음'(닫힌 채 실패)
        return ""


def create_and_store() -> str:
    """새 키를 만들어 해시만 저장하고 원문을 돌려줌(이전 키는 바로 무효)."""
    from .. import secrets

    key = new_key()
    secrets._keyring().set_password(SERVICE, SLOT, hash_key(key))
    return key
