"""승인 키 — 위험한 작업(로그인·시크릿 업로드·실제 업로드·시간표 저장) 앞에서 한 번 더 묻는 키.

전달 방법(사용자 결정 2026-12-26): 키 원문은 콘솔에 띄우지 않고, config.toml 의 저장소(github.owner/repo)에
GitHub **비공개 취약점 보고**(Private vulnerability reporting)로 올립니다 — 저장소 관리자만 봅니다.
그 기능이 꺼져 있으면 토큰으로 직접 켭니다. 같은 사람이 자기 저장소에 보고하지 못하게 GitHub 가 막으면
비공개 초안 보안 권고(역시 관리자만 봄)로 올립니다.

- 키는 한 가지 정규형(canonical)만 씁니다: 만들 때·보고에 적을 때·입력을 확인할 때 모두 같은 함수.
- 보고 본문도 정해진 틀(report_body) 하나 — 서버·주소·만든 때·키.
- 이 PC 에는 scrypt 해시만(keyring). 보고가 올라간 뒤에만 저장합니다(아무도 모르는 키가 생기지 않게).
- 키가 없으면 승인이 필요한 작업은 열리지 않습니다(닫힌 채 실패). 게이트를 건너뛰는 데 쓰지 않습니다.
- 한계: 서버 PC 의 같은 Windows 사용자로 코드를 돌릴 수 있는 침입자는 이 키로 막지 못합니다.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets as _rand
import time

from ..logging_setup import get as get_logger

log = get_logger("admin_server.approval")

SERVICE = "sync-note"
SLOT = "admin_approval_key_hash"
KEY_BYTES = 12                    # 96비트 → 대문자 16진 24자, 4자씩 6묶음
_N, _R, _P = 2 ** 14, 8, 1


# ---------------------------------------------------------------------------
# 키(정규형 하나)
# ---------------------------------------------------------------------------
def canonical(key: str) -> str:
    """정규형: 16진 숫자만 남기고 대문자로, 4자씩 '-' 로 묶음. 입력의 공백·소문자·대시는 상관없음."""
    hexes = re.sub(r"[^0-9A-F]", "", str(key).upper())
    return "-".join(hexes[i:i + 4] for i in range(0, len(hexes), 4))


def new_key() -> str:
    return canonical(_rand.token_hex(KEY_BYTES))


def hash_key(key: str, salt: bytes | None = None) -> str:
    salt = salt or _rand.token_bytes(16)
    dk = hashlib.scrypt(canonical(key).encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def matches(key: str, stored: str) -> bool:
    try:
        kind, salt, want = stored.split("$")
        if kind != "scrypt" or len(canonical(key).replace("-", "")) != KEY_BYTES * 2:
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


def _store_hash(key: str) -> None:
    from .. import secrets

    secrets._keyring().set_password(SERVICE, SLOT, hash_key(key))


# ---------------------------------------------------------------------------
# 비공개 취약점 보고로 올리기
# ---------------------------------------------------------------------------
def report_summary(label: str, when: str) -> str:
    return f"sync-note 관리 서버 승인 키 — {label} ({when})"[:1000]


def report_body(key: str, *, label: str, url: str, when: str) -> str:
    """정해진 틀 하나. 키는 정규형."""
    return (
        "## sync-note 관리 서버 승인 키\n\n"
        f"- 서버: {label}\n"
        f"- 주소: {url}\n"
        f"- 만든 때: {when}\n"
        f"- 승인 키: `{canonical(key)}`\n\n"
        "이 보고는 저장소 관리자만 봅니다. 관리 화면에서 위험한 작업(로그인·시크릿 업로드·실제 업로드·"
        "시간표 저장)을 할 때 이 키를 넣으면 그 접속에서 5분 동안 다시 묻지 않습니다.\n"
        "서버 PC 에서 새 키를 만들면(`python -m syncnote admin-server --new-key`) 이 키는 바로 무효가 됩니다.\n"
    )


def ensure_reporting(transport, owner: str, repo: str) -> bool:
    """비공개 취약점 보고가 켜져 있게. 꺼져 있으면 토큰으로 켬. 켜졌으면 True."""
    path = f"/repos/{owner}/{repo}/private-vulnerability-reporting"
    state = transport.get_json(path) or {}
    if state.get("enabled") is True:
        return True
    transport.put(path, {})
    log.info("저장소 %s/%s 의 비공개 취약점 보고를 켰습니다", owner, repo)
    return bool((transport.get_json(path) or {}).get("enabled"))


def publish_key(key: str, owner: str, repo: str, *, label: str, url: str, transport=None,
                now=time.time) -> tuple[bool, str]:
    """(올렸는지, 보고 주소 또는 이유). 예외 없음. 키 원문은 로그에 남기지 않습니다."""
    if not owner or not repo:
        return False, "github.owner/repo 가 비어 있음"
    if transport is None:
        from ..incidents import make_transport
        transport = make_transport(owner, repo)
    if transport is None:
        return False, "GitHub 에 쓸 길이 없음(토큰·gh 로그인 없음)"
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(now()))
    summary, body = report_summary(label, when), report_body(key, label=label, url=url, when=when)
    try:
        if not ensure_reporting(transport, owner, repo):
            return False, "비공개 취약점 보고를 켜지 못함(토큰에 저장소 관리 권한이 있어야 함)"
        try:
            res = transport.post(f"/repos/{owner}/{repo}/security-advisories/reports",
                                 {"summary": summary, "description": body})
        except Exception as exc:  # noqa: BLE001 — 자기 저장소에 보고를 막는 경우 등
            log.info("취약점 보고가 거절돼 비공개 초안 권고로 올립니다: %s",
                     str(exc).replace(canonical(key), "***")[:200])
            res = transport.post(f"/repos/{owner}/{repo}/security-advisories",
                                 {"summary": summary, "description": body, "severity": "low",
                                  "vulnerabilities": [{"package": {"ecosystem": "other", "name": repo}}]})
        res = res or {}
        return True, str(res.get("html_url") or res.get("ghsa_id") or "올림")
    except Exception as exc:  # noqa: BLE001 — 게시 실패로 서버를 멈추지 않음
        msg = str(exc).replace(canonical(key), "***")[:300]
        log.warning("승인 키를 취약점 보고로 올리지 못했습니다(다음에 다시): %s", msg)
        return False, msg


def create_and_publish(owner: str, repo: str, *, label: str, url: str, transport=None,
                       store=_store_hash) -> tuple[bool, str]:
    """새 키 → 보고로 올림 → 올라갔을 때만 해시 저장(이전 키는 그때 무효)."""
    key = new_key()
    ok, where = publish_key(key, owner, repo, label=label, url=url, transport=transport)
    if not ok:
        return False, where
    try:
        store(key)
    except Exception as exc:  # noqa: BLE001
        return False, f"보고는 올렸지만 이 PC 에 저장하지 못함(그 키는 쓸 수 없음): {exc}"
    return True, where
