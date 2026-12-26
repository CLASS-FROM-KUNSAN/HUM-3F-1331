"""관리 서버 접속 링크를 config.toml 의 저장소([admin_server] repo, 비우면 github.owner/repo) 설명란에 올리고, 바뀌면 갱신(사용자 결정).

설명란의 다른 글은 그대로 두고 `관리 서버: <URL>` 구간만 바꾸거나 덧붙입니다. 바뀐 때만 PATCH 합니다.
100.x(태일넷) 주소는 Tailscale 망 밖에서는 열리지 않습니다 — 그래도 공개 저장소면 기기·tailnet 이름은 보입니다.
"""

from __future__ import annotations

import re

from ..logging_setup import get as get_logger

log = get_logger("admin_server.link")

LABEL = "관리 서버:"
_SEG = re.compile(r"\s*(?:·\s*)?관리 서버:\s*\S+")
MAX_DESC = 350          # GitHub 설명란 한도(넉넉히 아래로)


def server_url(ipv4: str, port: int, *, https: bool = False, dns_name: str = "") -> str:
    if https and dns_name:
        return f"https://{dns_name}:{port}"
    return f"http://{ipv4}:{port}"


def merge_description(current: str | None, url: str) -> str:
    """설명란에 링크 구간을 넣거나 바꿈(다른 글 보존)."""
    base = _SEG.sub("", current or "").strip()
    seg = f"{LABEL} {url}"
    merged = f"{base} · {seg}" if base else seg
    if len(merged) > MAX_DESC:                         # 너무 길면 앞 글을 줄임(링크는 남김)
        keep = MAX_DESC - len(seg) - 4
        merged = f"{base[:max(0, keep)].rstrip()}… · {seg}"
    return merged


def publish(url: str, owner: str, repo: str, *, transport=None, dry_run: bool = False) -> tuple[bool, str]:
    """(바꿨는지, 설명). 실패해도 예외 없이 (False, 이유)."""
    if not owner or not repo:
        return False, "관리 서버의 저장소가 정해지지 않음([admin_server] repo)"
    if transport is None:
        from ..incidents import make_transport
        transport = make_transport(owner, repo)
    if transport is None:
        return False, "GitHub 에 쓸 길이 없음(토큰·gh 로그인 없음)"
    path = f"/repos/{owner}/{repo}"
    try:
        info = transport.get_json(path) or {}
        current = info.get("description") or ""
        new = merge_description(current, url)
        if new == current:
            return False, "이미 최신"
        if dry_run:
            return True, f"(미리보기) {current!r} → {new!r}"
        transport.patch(path, {"description": new})
        return True, new
    except Exception as exc:  # noqa: BLE001 — 게시 실패로 서버를 멈추지 않음
        log.warning("관리 서버 링크를 저장소 설명란에 올리지 못했습니다(다음에 다시): %s", exc)
        return False, str(exc)
