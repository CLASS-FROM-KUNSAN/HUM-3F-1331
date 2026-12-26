"""승인 코드 — 위험한 작업 앞에서 물을 8자리 일회용 코드를 GitHub '취약점 보고'(비공개 보안 권고)로 보냄.

config.toml 의 [admin_server] repo(비우면 [github] owner/repo)에 비공개 보안 권고 하나를 두고, 요청할 때마다 그 설명을 새 코드로 바꿉니다.
권고는 게시하기 전까지 저장소 관리자·보안 관리자와 그 권고에 초대된 사람만 볼 수 있습니다.

- 코드는 올리는 모양 그대로(숫자 8자리)이고, 입력도 그대로 비교합니다. 따로 다듬는 단계가 없습니다.
- 서버 PC 에는 남기지 않습니다(메모리에만, 그 세션 것만). 한 번 쓰거나 10분이 지나거나 5번 틀리면 무효.
- 비공개 상태를 확인하지 못하면 올리지 않습니다. GitHub 에 닿지 않으면 위험한 작업은 막힌 채 있습니다.
- '비공개 취약점 보고' 가 꺼져 있으면 토큰으로 켭니다. 관리자 토큰은 보안 권고 초안을 바로 만들고,
  그 권한이 없으면 취약점 보고로 올립니다.
- 한계: 서버 PC 의 GitHub 토큰을 훔친 침입자는 이 코드도 읽을 수 있습니다.
"""

from __future__ import annotations

import hmac
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from ..logging_setup import get as get_logger

log = get_logger("admin_server.report")

SUMMARY = "sync-note 관리 서버 승인 코드 (취약점 아님, 게시하지 마세요)"
ALERT_SUMMARY = "sync-note 관리 서버 경보 (취약점 아님, 게시하지 마세요)"
TOTP_SUMMARY = "sync-note 관리 서버 인증 앱 등록 (취약점 아님, 게시하지 마세요)"
PRIVATE = ("draft", "triage")          # 이 상태일 때만 코드를 씀
DIGITS = 8
TTL_SEC = 10 * 60
RESEND_SEC = 30                        # 이 안에 다시 누르면 같은 코드(권고를 또 고치지 않음)
MAX_TRIES = 5
_CODE = re.compile(rf"[0-9]{{{DIGITS}}}")


class ReportError(RuntimeError):
    """코드를 보내지 못함. 글은 화면에 그대로 보임."""


@dataclass
class _Pending:
    code: str
    issued: float
    url: str
    tries: int = 0


def _plain(text: str) -> str:
    """권고 본문(마크다운)에 넣을 한 줄."""
    return re.sub(r"[^\w가-힣 .:()·-]", "", str(text))[:60]


def describe(code: str, *, what: str, device: str, ip: str, at: float) -> str:
    t = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(at))
    return "\n".join([
        f"# {code}", "",
        "관리 서버 화면에 이 숫자를 넣으면 5분 동안 위험한 작업이 열립니다.", "",
        "| 항목 | 값 |", "|---|---|",
        f"| 하려는 작업 | {_plain(what)} |", f"| 요청한 기기 | {_plain(device)} ({_plain(ip)}) |",
        f"| 요청한 때 | {t} |", f"| 유효 | {TTL_SEC // 60}분, 한 번 |", "",
        "**직접 요청하지 않았다면 넣지 말고**, 관리 서버 홈에서 '다른 접속 끊기' 를 누르고 비밀번호를 바꾸세요."])


SPENT = "지금 유효한 승인 코드가 없습니다. 관리 서버가 코드가 필요할 때 이 글을 바꿉니다."


class ReportCode:
    def __init__(self, owner: str, repo: str, *, transport: Callable[[], object | None] | None = None,
                 now=time.time) -> None:
        self.owner, self.repo, self.now = owner, repo, now
        self._make = transport or self._default_transport
        self._base = f"/repos/{owner}/{repo}"
        self._lock = threading.Lock()              # 메모리(코드)
        self._net = threading.Lock()               # GitHub 요청은 한 번에 하나
        self._pending: dict[str, _Pending] = {}    # 세션 ID → 코드. 세션마다 따로
        self._ghsa = ""
        self._enabled = False

    def _default_transport(self):
        from ..incidents import make_transport
        return make_transport(self.owner, self.repo)

    def configured(self) -> bool:
        return bool(self.owner and self.repo)

    # -- GitHub ----------------------------------------------------------------
    def _enable(self, t) -> None:
        """'비공개 취약점 보고' 가 꺼져 있으면 켬. 실패해도 권고 초안은 만들 수 있어 계속함."""
        if self._enabled:
            return
        path = f"{self._base}/private-vulnerability-reporting"
        try:
            if not (t.get_json(path) or {}).get("enabled"):
                t.put(path, {})
                log.warning("%s/%s 의 비공개 취약점 보고를 켰습니다", self.owner, self.repo)
            self._enabled = True
        except Exception as exc:  # noqa: BLE001
            log.warning("비공개 취약점 보고를 켜지 못했습니다(관리자 권한이 있는 토큰인지, 공개 저장소인지 확인): %s", exc)

    def _find(self, t) -> dict | None:
        """아직 비공개인 우리 권고. 게시됐거나 닫혔으면 쓰지 않음."""
        if self._ghsa:
            a = t.get_json(f"{self._base}/security-advisories/{self._ghsa}") or {}
            if a.get("state") in PRIVATE:
                return a
            self._ghsa = ""
        for state in PRIVATE:
            for a in t.get_json(f"{self._base}/security-advisories?state={state}&per_page=100") or []:
                if a.get("summary") == SUMMARY and a.get("state") in PRIVATE:
                    return a
        return None

    def _create(self, t, text: str, summary: str = SUMMARY) -> dict:
        body = {"summary": summary, "description": text, "severity": "low",
                "vulnerabilities": [{"package": {"ecosystem": "other", "name": "sync-note-admin-server"}}]}
        try:
            made = t.post(f"{self._base}/security-advisories", body)
        except Exception as exc:  # noqa: BLE001 — 관리자가 아닌 토큰이면 보고로
            log.info("보안 권고 초안을 만들 권한이 없어 취약점 보고로 올립니다: %s", exc)
            made = None
        return made or t.post(f"{self._base}/security-advisories/reports", body) or {}

    def _upload(self, text: str) -> str:
        """비공개 권고의 설명을 text 로. 돌려주는 값은 권고 주소."""
        t = self._make()
        if t is None:
            raise ReportError("서버 PC에 GitHub 토큰이 없습니다. 그 PC에서 토큰을 저장하거나 gh auth login 을 하세요.")
        self._enable(t)
        found = self._find(t)
        a = (t.patch(f"{self._base}/security-advisories/{found['ghsa_id']}", {"description": text}) or {}) \
            if found else self._create(t, text)
        url = str(a.get("html_url") or "")
        if a.get("state") not in PRIVATE or not url.startswith("https://github.com/"):
            raise ReportError("보안 권고가 비공개인지 확인하지 못해 코드를 버렸습니다. 저장소의 Security 탭을 확인하세요.")
        self._ghsa = str(a.get("ghsa_id") or "")
        return url

    def alert(self, text: str) -> str:
        """경보를 따로 둔 비공개 권고(ALERT_SUMMARY) 맨 위에 덧붙임. 승인 코드 권고와 섞지 않음.
        실패하면 ReportError. 비밀(코드·토큰·비밀번호)을 넣지 말 것."""
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        return self.post(ALERT_SUMMARY, f"## {stamp}" + chr(10) * 2 + text.strip(), prepend=True)

    def post(self, summary: str, text: str, *, prepend: bool = False) -> str:
        """summary 로 찾은 비공개 권고의 설명을 text 로(prepend 면 맨 위에 덧붙임). 없으면 만듦. 권고 주소를 돌려줌."""
        if not self.configured():
            raise ReportError("config.toml 의 [admin_server] repo 가 비었거나 잘못됐습니다.")
        with self._net:
            t = self._make()
            if t is None:
                raise ReportError("서버 PC에 GitHub 토큰이 없습니다.")
            self._enable(t)
            found = None
            for state in PRIVATE:
                for a in t.get_json(f"{self._base}/security-advisories?state={state}&per_page=100") or []:
                    if a.get("summary") == summary and a.get("state") in PRIVATE:
                        found = a
                        break
                if found:
                    break
            if found:
                body = text
                if prepend:
                    sep = chr(10) * 2 + "---" + chr(10) * 2
                    body = (text + sep + str(found.get("description") or ""))[:60000]
                a = t.patch(f"{self._base}/security-advisories/{found['ghsa_id']}", {"description": body}) or {}
            else:
                a = self._create(t, text, summary)
            url = str(a.get("html_url") or "")
            if a.get("state") not in PRIVATE or not url.startswith("https://github.com/"):
                raise ReportError("권고가 비공개인지 확인하지 못했습니다. 저장소의 Security 탭을 확인하세요.")
            return url

    def _clear(self) -> None:
        """쓴 코드를 권고에서 지움(이미 무효라 실패해도 됨)."""
        def work() -> None:
            with self._net:
                with self._lock:
                    if self._pending:              # 그사이 다른 코드가 올라감
                        return
                try:
                    self._upload(SPENT)
                except Exception as exc:  # noqa: BLE001
                    log.info("쓴 승인 코드를 권고에서 지우지 못했습니다(이미 무효): %s", exc)
        threading.Thread(target=work, name="report-clear", daemon=True).start()

    # -- 서버가 쓰는 것 -----------------------------------------------------------
    def _live(self, key: str) -> _Pending | None:
        p = self._pending.get(key)
        if p and self.now() - p.issued >= TTL_SEC:
            self._pending.pop(key, None)
            return None
        return p

    def send(self, key: str, *, what: str, device: str, ip: str) -> dict:
        """새 코드를 올리고 {url, expires_in}. 실패하면 ReportError(코드는 생기지 않음)."""
        if not self.configured():
            raise ReportError("config.toml 의 [admin_server] repo 가 비었거나 잘못됐습니다. \"소유자/저장소\" 로 적으세요.")
        with self._net:
            with self._lock:
                p = self._live(key)
                if p and self.now() - p.issued < RESEND_SEC:
                    return {"url": p.url, "expires_in": int(TTL_SEC - (self.now() - p.issued))}
                self._pending.clear()              # 권고에는 하나만 보이므로 앞의 코드는 모두 무효
            code = f"{secrets.randbelow(10 ** DIGITS):0{DIGITS}d}"
            at = self.now()
            try:
                url = self._upload(describe(code, what=what, device=device, ip=ip, at=at))
            except ReportError:
                raise
            except Exception as exc:  # noqa: BLE001
                log.warning("승인 코드를 GitHub 에 올리지 못했습니다: %s", exc)
                raise ReportError("GitHub에 코드를 올리지 못했습니다. 토큰에 이 저장소의 관리자 권한(보안 권고 쓰기)이 "
                                  "있는지, 저장소가 공개인지 확인하세요.") from exc
            with self._lock:
                self._pending[key] = _Pending(code, at, url)
            return {"url": url, "expires_in": TTL_SEC}

    def check(self, key: str, given: str) -> bool:
        """맞으면 True 이고 그 코드는 끝. MAX_TRIES 번 틀려도 끝."""
        with self._lock:
            p = self._live(key)
            if p is None:
                return False
            ok = bool(_CODE.fullmatch(given)) and hmac.compare_digest(given, p.code)
            p.tries += 1
            spent = ok or p.tries >= MAX_TRIES
            if spent:
                self._pending.pop(key, None)
        if spent:
            self._clear()
        return ok

    def waiting(self, key: str) -> bool:
        with self._lock:
            return self._live(key) is not None


def forget_old_key() -> None:
    """예전 방식(keyring 의 승인 키 해시)이 남아 있으면 지움."""
    from .. import secrets as store
    try:
        kr = store._keyring()
        if kr.get_password("sync-note", "admin_approval_key_hash"):
            kr.delete_password("sync-note", "admin_approval_key_hash")
            log.info("예전 승인 키를 keyring 에서 지웠습니다")
    except Exception as exc:  # noqa: BLE001
        log.debug("예전 승인 키 확인 건너뜀: %s", exc)
