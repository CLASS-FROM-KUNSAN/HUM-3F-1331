"""소유자 토큰 확인 — 승인 코드를 GitHub 에 올리지 못했을 때만 쓰는 다른 길.

사용자가 방금 만든 GitHub 토큰(classic, repo + workflow)을 받아, 저장소 주인인지 GitHub 에 두 번 물어 맞춰 봅니다.
토큰은 저장·기록하지 않고 확인에만(GET) 쓴 뒤 바로 폐기합니다.

- /user : 토큰 주인이 누구인가, 토큰 권한(X-OAuth-Scopes)
- /repos/<owner>/<repo> : 그 저장소의 주인이 누구인가, 토큰 주인의 역할, 토큰 권한(다시)
이름은 바뀔 수 있어 숫자 ID 로 비교합니다. 조직 저장소는 '주인' 이 사람이 아니므로 저장소 관리자인지 봅니다.

자동 폐기(revoke): 확인이 끝나면 GitHub 의 자격 증명 폐기 API(POST /credentials/revoke, 인증 없음 · 시간당 60번)로
그 토큰을 바로 폐기하고, /user 가 401 을 주는지 몇 번 물어 폐기됐는지 확인합니다. 폐기는 되돌릴 수 없고
GitHub 가 토큰 주인에게 알림을 보냅니다. 확인에 실패한 토큰은 폐기하지 않습니다(다른 사람의 것이거나 다른 곳에서
쓰는 것일 수 있음). 대신 아직 살아 있다고(TokenError.alive) 알려 직접 지우게 합니다.
"""

from __future__ import annotations

import hmac
import re
import time
from collections.abc import Callable
from dataclasses import dataclass

API = "https://api.github.com"
NEED = {"repo", "workflow"}
_CLASSIC = re.compile(r"ghp_[A-Za-z0-9]{36,251}")


class TokenError(RuntimeError):
    """확인 실패. counts=False 면 틀린 횟수로 세지 않음(연결 문제 등). 글은 화면에 그대로 보임.
    alive=True 면 거절했지만 GitHub 에서는 계속 쓸 수 있는 토큰."""

    def __init__(self, message: str, *, counts: bool = True, alive: bool = False) -> None:
        super().__init__(message)
        self.counts, self.alive = counts, alive


@dataclass
class Owner:
    login: str
    expires: bool            # 만료일이 있는 토큰인가(없으면 폐기 안내를 더 세게)


def _http(path: str, token: str) -> tuple[int, dict, dict]:
    import requests  # type: ignore

    def auth(r):                                     # 함수로 넘겨 .netrc 가 끼어들지 않게
        r.headers["Authorization"] = f"Bearer {token}"
        return r

    r = requests.get(API + path, auth=auth, timeout=15, allow_redirects=False,
                     headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    try:
        body = r.json()
    except ValueError:
        body = {}
    return r.status_code, {k.lower(): v for k, v in r.headers.items()}, body if isinstance(body, dict) else {}


def _no_netrc(r):
    """인증 없이 보냄(.netrc 가 끼어들지 않게)."""
    return r


def _post_revoke(token: str) -> int:
    import requests  # type: ignore

    r = requests.post(API + "/credentials/revoke", json={"credentials": [token]}, auth=_no_netrc, timeout=15,
                      allow_redirects=False,
                      headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    return r.status_code


REVOKED, REQUESTED, FAILED = "revoked", "requested", "failed"


def revoke(token: str, *, post: Callable[[str], int] = _post_revoke,
           http: Callable[[str, str], tuple[int, dict, dict]] = _http,
           sleep: Callable[[float], None] = time.sleep, checks: int = 3, wait: float = 2.0) -> str:
    """방금 확인에 통과한 토큰을 폐기. revoked(GitHub 가 거부하는 것까지 확인) · requested(접수됨, 아직 확인 못 함) · failed.

    요청이 끊겨도 GitHub 는 이미 폐기했을 수 있으니, 접수 여부와 상관없이 /user 가 401 인지로 판단합니다.
    예외 글에 토큰이 섞일 수 있어 어떤 경우에도 밖으로 내보내지 않습니다."""
    accepted = False
    for k in range(2):                               # 연결이 끊기거나 GitHub 쪽 오류면 한 번 더(두 번 폐기해도 결과는 같음)
        try:
            code = post(token)
        except Exception:  # noqa: BLE001
            code = 0
        accepted = code in (200, 201, 202, 204)
        if accepted or 0 < code < 500:
            break
        if k == 0:
            sleep(wait)
    for k in range(checks if accepted else 1):       # 폐기는 조금 늦게 반영될 수 있어 기다리며 확인
        if k:
            sleep(wait)
        try:
            if http("/user", token)[0] == 401:
                return REVOKED
        except Exception:  # noqa: BLE001
            pass
    return REQUESTED if accepted else FAILED


def _server_token() -> str:
    from .. import secrets
    try:
        return secrets.get("github", required=False) or ""
    except Exception:  # noqa: BLE001
        return ""


def _scopes(headers: dict) -> set[str]:
    return {s.strip() for s in headers.get("x-oauth-scopes", "").split(",") if s.strip()}


def _moved_id(code: int, body: dict) -> int | None:
    """저장소가 옮겨졌다는 답(301/307/308 + api.github.com/repositories/<번호>)이면 그 번호. 다른 곳으로는 따라가지 않음."""
    if code not in (301, 307, 308):
        return None
    m = re.fullmatch(re.escape(API) + r"/repositories/(\d+)", str(body.get("url", "")))
    return int(m.group(1)) if m else None


def verify(token: str, owner: str, repo: str, *, http: Callable[[str, str], tuple[int, dict, dict]] = _http,
           server_token: Callable[[], str] = _server_token) -> Owner:
    if token.startswith("github_pat_"):
        raise TokenError("fine-grained 토큰은 권한을 확인할 수 없습니다. classic 토큰을 만들어 넣으세요.", counts=False,
                         alive=True)
    if not _CLASSIC.fullmatch(token):
        raise TokenError("GitHub classic 토큰 모양이 아닙니다. ghp_ 로 시작하는 값을 그대로 붙여 넣으세요.", counts=False)
    mine = server_token()
    if mine and hmac.compare_digest(token.encode(), mine.encode()):
        raise TokenError("서버 PC에 저장된 토큰으로는 확인할 수 없습니다. 새 토큰을 만들어 넣으세요.")
    try:
        code1, head1, user = http("/user", token)
        if code1 == 401:
            raise TokenError("GitHub이 토큰을 거부했습니다. 만료됐거나 이미 폐기된 토큰입니다.")
        code2, head2, info = http(f"/repos/{owner}/{repo}", token)
        moved = _moved_id(code2, info)
        if moved is not None:                        # 이름이 바뀌었거나 옮긴 저장소: GitHub 이 알려 준 번호로 한 번만 따라감
            code2, head2, info = http(f"/repositories/{moved}", token)
    except TokenError:
        raise
    except Exception:  # noqa: BLE001 — 예외 글에 요청 내용이 섞일 수 있어 이어 붙이지 않음
        raise TokenError("GitHub에 연결하지 못해 토큰을 확인하지 못했습니다. 잠시 뒤 다시 시도하세요.",
                         counts=False) from None
    if code1 != 200:
        raise TokenError(f"GitHub이 토큰 주인을 알려 주지 않았습니다({code1}). 잠시 뒤 다시 시도하세요.", counts=False)
    if code2 != 200:
        raise TokenError(f"이 토큰으로 {owner}/{repo} 저장소를 찾을 수 없습니다. config.toml 의 [github] owner 와 repo, "
                         "토큰을 만든 계정을 확인하세요.", alive=True)
    lacks = NEED - (_scopes(head1) & _scopes(head2))
    if lacks:
        raise TokenError(f"토큰 권한이 모자랍니다: {', '.join(sorted(lacks))}. repo 와 workflow 를 켜고 다시 만드세요.",
                         alive=True)
    host, can = info.get("owner") or {}, info.get("permissions") or {}
    uid, login = user.get("id"), str(user.get("login") or "")
    if moved is not None:
        same = info.get("id") == moved
    else:
        same = str(info.get("full_name", "")).lower() == f"{owner}/{repo}".lower()
    if not same or not isinstance(uid, int) or not login:
        raise TokenError("GitHub 의 두 답이 서로 맞지 않아 확인하지 않았습니다.", alive=True)
    if can.get("admin") is not True or can.get("push") is not True:
        raise TokenError(f"{login} 계정은 이 저장소의 관리자가 아닙니다. 소유자 계정으로 토큰을 만드세요.", alive=True)
    if host.get("type") != "Organization" and host.get("id") != uid:
        raise TokenError(f"{login} 계정은 이 저장소의 소유자가 아닙니다. {owner} 계정으로 토큰을 만드세요.", alive=True)
    return Owner(login, bool(head1.get("github-authentication-token-expiration")))
