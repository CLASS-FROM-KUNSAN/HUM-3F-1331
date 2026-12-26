"""침해 잠금 풀기 — 서버 PC 에서 scripts\\admin_unlock.bat 으로만(python -m syncnote admin-unlock).

네 가지가 모두 맞아야 합니다: ① 학번 ② 비밀번호(이 PC 에 저장된 eClass 값) ③ GitHub 소유자 토큰(repo + workflow,
확인 뒤 폐기) ④ 인증 앱 코드. ①②는 이 Windows 계정의 키링과 비교하므로 다른 계정으로 실행하면 풀 수 없습니다.

확인이 끝나면 '풀어도 된다' 는 증명(unlock.request)을 남기고, 본체(guard.Watcher)가 증명과 웹 파일 무결성을 다시 본 뒤
풉니다. 증명은 인증 앱 비밀값으로 만든 HMAC 이고 **지금 걸린 그 잠금 하나**에만, 10분 동안만 맞습니다.
admin_web_guard.ps1 -Unlock 이나 remote-ops 가 남긴 증명 없는 요청으로는 풀리지 않습니다.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import subprocess
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import channel, checks, enroll, owner_token
from .alarm import Alarm, stored_secret
from .audit import Audit
from .control import Control

BAT = "scripts\\admin_unlock.bat"
PROOF_SEC = 10 * 60
MAX_TRIES, WAIT_SEC = 5, 10 * 60
TOKENS_URL = "https://github.com/settings/tokens"
NEW_TOKEN_URL = "https://github.com/settings/tokens/new?scopes=repo,workflow&description=sync-note-unlock-"


# ---------------------------------------------------------------------------
# 정규화 — 붙여 넣다 섞인 것만 걷어 냄. 뜻이 달라질 수 있는 것은 고치지 않음
# ---------------------------------------------------------------------------
def _bare(text: str) -> str:
    """전각 → 반각, 공백·줄바꿈·안 보이는 글자 제거."""
    return "".join(c for c in unicodedata.normalize("NFKC", text)
                   if not c.isspace() and unicodedata.category(c) not in ("Cf", "Cc"))


def norm_id(text: str) -> str:
    return _bare(text)


def norm_password(text: str) -> str:
    """줄 끝만 뗌. 공백이나 전각 글자도 비밀번호의 일부일 수 있어 그대로 비교."""
    return text.rstrip("\r\n")


def norm_token(text: str) -> str:
    t = _bare(text).strip("\"'`")
    for head in ("Authorization:", "Bearer", "token"):
        if t.lower().startswith(head.lower()):
            t = t[len(head):]
    return t


def norm_code(text: str) -> str:
    return _bare(text).replace("-", "")


# ---------------------------------------------------------------------------
# 증명
# ---------------------------------------------------------------------------
def _mac(secret: str, lock: dict, at: int) -> str:
    blob = json.dumps({"lock": lock, "at": at}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hmac.new(secret.encode("utf-8"), b"sync-note-unlock|" + blob.encode("utf-8"), hashlib.sha256).hexdigest()


def make_proof(secret: str, lock: dict, now: float) -> dict:
    return {"at": int(now), "proof": _mac(secret, lock, int(now))}


def proof_ok(secret: str, lock: dict, req: dict, now: float) -> bool:
    at, proof = req.get("at"), req.get("proof")
    if not secret or not isinstance(at, int) or isinstance(at, bool) or not isinstance(proof, str) or not proof.isascii():
        return False
    return -60 <= now - at <= PROOF_SEC and hmac.compare_digest(proof, _mac(secret, lock, at))


# ---------------------------------------------------------------------------
# 틀린 횟수(창을 닫았다 열어도 남음)
# ---------------------------------------------------------------------------
class Tries:
    def __init__(self, path: Path, now: Callable[[], float]) -> None:
        self.path, self.now = path, now

    def _read(self) -> dict:
        try:
            d = json.loads(self.path.read_text(encoding="utf-8"))
            return {"n": int(d["n"]), "until": float(d["until"])}
        except (OSError, ValueError, KeyError, TypeError):
            return {"n": 0, "until": 0.0}

    def _write(self, d: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(d), encoding="utf-8")

    def wait(self) -> int:
        return max(0, int(self._read()["until"] - self.now() + 0.999))

    def miss(self) -> int:
        """틀림 하나 → 남은 기회(0 이면 이제 기다려야 함)."""
        n = self._read()["n"] + 1
        self._write({"n": 0, "until": self.now() + WAIT_SEC} if n >= MAX_TRIES else {"n": n, "until": 0.0})
        return max(0, MAX_TRIES - n)

    def reset(self) -> None:
        self.path.unlink(missing_ok=True)


def web_guard(action: str, data_dir: Path) -> int:
    """권한 분리를 쓰는 PC: 설치된 웹 쪽 검사·다시 켜기(admin_web_guard.ps1). 잠금은 풀지 않음."""
    ps1 = Path(__file__).resolve().parents[3] / "scripts" / "admin_web_guard.ps1"
    exe = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return subprocess.run([str(exe), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1), action,
                           "-Data", str(data_dir)], check=False).returncode


@dataclass
class Unlocker:
    state: Path
    owner: str
    repo: str
    data_dir: Path
    ask: Callable[[str], str] = input
    hidden: Callable[[str], str] | None = None              # 화면에 안 보이는 입력
    say: Callable[[str], None] = print
    student: Callable[[str, str], bool] = checks.check_student
    token_check: Callable = owner_token.verify
    token_revoke: Callable[[str], str] = owner_token.revoke
    secret: Callable[[], str] = stored_secret
    save_secret: Callable[[str], None] = enroll.save_secret
    split: Callable[[], bool] = channel.installed
    guard: Callable[[str, Path], int] = web_guard
    now: Callable[[], float] = time.time
    sleep: Callable[[float], None] = time.sleep
    notify: Callable[[str, str], object] | None = None      # 민감한 상황의 이중 안내(비공개 권고 + 메일)
    control: Control = field(init=False)
    alarm: Alarm = field(init=False)
    audit: Audit = field(init=False)
    tries: Tries = field(init=False)

    def __post_init__(self) -> None:
        import getpass
        self.hidden = self.hidden or getpass.getpass
        d = self.state / "admin_server"
        from .alarm import path_of
        self.control = Control(self.state)
        self.alarm = Alarm(path_of(self.state), secret=self.secret, now=self.now)
        self.audit = Audit(d / "audit.jsonl", now=self.now)
        self.tries = Tries(d / "unlock_tries.json", self.now)

    def _notify(self, kind: str, text: str) -> None:
        if self.notify is None:
            from .notify import Notifier
            from .report import ReportCode
            self.notify = Notifier(ReportCode(self.owner, self.repo), self.owner, self.repo)
        try:
            self.notify(kind, text)
        except Exception:  # noqa: BLE001 — 알림 실패로 해제 흐름을 멈추지 않음
            pass

    def _miss(self, what: str) -> int:
        left = self.tries.miss()
        if not left:
            self._notify("unlock_blocked", f"서버 PC 의 잠금 해제(admin_unlock.bat)에서 {MAX_TRIES}번 틀려 "
                                           f"{WAIT_SEC // 60}분 동안 막았습니다. 마지막으로 틀린 것: {what}. 직접 한 것이 "
                                           "아니면 그 PC 에 누가 있는지 확인하세요.")
        self.audit.add("잠금 해제", ok=False, detail=f"{what} 확인 실패 · 서버 PC")
        self.say(f"{what} 확인에 실패했습니다. " + (f"{left}번 더 틀리면 {WAIT_SEC // 60}분 동안 막힙니다." if left else
                                          f"{WAIT_SEC // 60}분 뒤에 다시 하세요."))
        return 1

    def run(self, *, new_app: bool = False) -> int:
        say, lock = self.say, self.control.active()
        if lock is None:
            say("관리 서버는 잠겨 있지 않습니다.")
            return 0
        say(f"관리 서버가 잠겨 있습니다. 사유: {lock.get('reason')}")
        if lock.get("detail"):
            say(f"  {str(lock['detail'])[:300]}")
        wait = self.tries.wait()
        if wait:
            say(f"여러 번 틀려 막혀 있습니다. {wait // 60 + 1}분 뒤에 다시 하세요.")
            return 1
        if not (self.owner and self.repo):
            say("config.toml 의 [admin_server] repo 가 비었거나 잘못돼 GitHub 소유자를 확인할 수 없습니다.")
            return 1
        if self.control.has("reinstall"):
            say("웹 쪽을 다시 설치해야 합니다. 먼저 실행하세요: scripts\\admin_web_guard.ps1 -Reinstall")
            return 1
        split = self.split()
        if split and self.guard("-Check", self.data_dir) != 0:       # 비밀을 묻기 전에
            say("설치된 웹 쪽이 원래와 다릅니다. 먼저 실행하세요: scripts\\admin_web_guard.ps1 -Reinstall")
            return 1
        say("\n풀기 전에 확인하세요: 침해가 의심되면 학교·Windows 비밀번호를 먼저 바꾸고 set_password.bat 으로 다시 저장하세요."
            "\n네 가지가 모두 맞아야 풀립니다. 비밀번호와 토큰은 입력해도 화면에 보이지 않습니다.\n")
        tok = ""
        try:
            sid, pw = norm_id(self.ask("1/4 학번: ")), norm_password(self.hidden("2/4 비밀번호: "))
            try:
                ok = self.student(sid, pw)
            except checks.NotConfigured as exc:
                say(f"{exc} 이 관리 서버를 켜는 Windows 계정으로 실행했는지도 확인하세요.")
                return 1
            finally:
                pw = ""
            if not ok:
                return self._miss("학번·비밀번호")
            say(f"\nGitHub 토큰을 새로 만드세요({self.owner} 계정, 만료일은 가장 짧게). 확인한 뒤 바로 폐기합니다.\n  "
                f"{NEW_TOKEN_URL}{int(self.now())}")
            cand = norm_token(self.hidden("3/4 GitHub 토큰(ghp_…): "))
            try:
                who = self.token_check(cand, self.owner, self.repo)
            except owner_token.TokenError as exc:
                say(str(exc))
                if exc.alive:
                    say(f"방금 넣은 토큰은 폐기하지 않아 아직 쓸 수 있습니다. 새로 만든 것이면 지우세요: {TOKENS_URL}")
                return self._miss("GitHub 토큰") if exc.counts else 1
            tok = cand
            if new_app or not self.alarm.configured():
                say("\n4/4 인증 앱을 " + ("새로 등록합니다." if self.alarm.configured() else "먼저 등록합니다."))
                if not enroll.register(self.alarm, ask=self.ask, say=say, save=self.save_secret):
                    return self._miss("인증 앱 등록")
            elif not self.alarm.verify(norm_code(self.ask("4/4 인증 앱 6자리 코드: "))):
                return self._miss("인증 앱 코드")
            if self.control.active() != lock:                 # 확인하는 사이 다른 잠금으로 바뀜
                say("그사이 잠금이 새로 걸렸습니다. 사유를 보고 처음부터 다시 하세요.")
                return 1
            if split and self.guard("-Unlock", self.data_dir) != 0:
                say("웹 쪽을 다시 켜지 못해 풀지 않았습니다. 위에 나온 이유를 고친 뒤 다시 하세요.")
                return 1
            # 요청보다 먼저 봉인: 풀린 기록만 있고 누가 확인했는지가 빠지지 않게
            self.audit.add("잠금 해제", detail=f"학번 · 비밀번호 · GitHub {who.login} · 인증 앱 확인 · 서버 PC")
            self.control.raise_flag("unlock.request", "admin_unlock", **make_proof(self.secret(), lock, self.now()))
            self.tries.reset()
        finally:
            if tok:                                          # 토큰을 확인했으면 결과와 상관없이 폐기
                got = self.token_revoke(tok)
                tok = ""
                say({owner_token.REVOKED: "GitHub 토큰을 폐기했습니다.",
                     owner_token.REQUESTED: "GitHub 토큰 폐기를 요청했습니다. 몇 분 뒤 목록에서 사라졌는지 보세요."}.get(
                         got, f"GitHub 토큰을 폐기하지 못했습니다. 직접 지우세요: {TOKENS_URL}"))
        for _ in range(20):                                  # 본체가 증명과 웹 파일을 보고 풂(5초마다 확인)
            if self.control.active() is None:
                self.alarm.clear()
                say("잠금을 풀었습니다. 관리 화면에 다시 접속하세요.")
                return 0
            self.sleep(1)
        if not self.control.has("unlock.request"):
            say("본체가 해제를 거절했습니다. 관리 서버 로그를 확인하세요.")
            return 1
        say(f"네 가지를 모두 확인했습니다. 관리 서버가 꺼져 있어 아직 풀리지 않았습니다. {PROOF_SEC // 60}분 안에 켜면 풀립니다: "
            "scripts\\admin_server.bat")
        return 0
