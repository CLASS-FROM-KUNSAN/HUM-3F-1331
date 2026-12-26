"""침해 잠금 풀기 — 서버 PC 에서 scripts\\admin_unlock.bat 으로만(python -m syncnote admin-unlock).

잠겨 있지 않으면 틀린 횟수·경보·기기 차단을 되돌립니다(maintain, 항목은 limits.py). 아래는 잠겨 있을 때입니다.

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
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import channel, checks, console, enroll, limits, owner_token, recovery
from .alarm import SETUP_HINT, Alarm, stored_secret
from .audit import Audit
from .control import Control
from .local import (  # noqa: F401
    MAX_TRIES,
    WAIT_SEC,
    Tries,
    norm_code,
    norm_id,
    norm_password,
    norm_token,
)

BAT = "scripts\\admin_unlock.bat"
PROOF_SEC = 10 * 60
TOKENS_URL = "https://github.com/settings/tokens"
NEW_TOKEN_URL = "https://github.com/settings/tokens/new?scopes=repo,workflow&description=sync-note-unlock-"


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
    pepper: Callable[[], str] = recovery._pepper
    save_pepper: Callable[[str], None] = recovery._save_pepper
    talk: Callable[[dict], dict] | None = None                # 떠 있는 본체에 명령(console.ask)
    control: Control = field(init=False)
    alarm: Alarm = field(init=False)
    audit: Audit = field(init=False)
    tries: Tries = field(init=False)
    rec: recovery.Recovery = field(init=False)

    def __post_init__(self) -> None:
        import getpass
        self.hidden = self.hidden or getpass.getpass
        d = self.state / "admin_server"
        from .alarm import path_of
        self.control = Control(self.state)
        self.alarm = Alarm(path_of(self.state), secret=self.secret, now=self.now)
        self.audit = Audit(d / "audit.jsonl", now=self.now)
        self.tries = Tries(d / "unlock_tries.json", self.now)
        self.rec = recovery.Recovery(self.state, pepper=self.pepper, save_pepper=self.save_pepper, now=self.now)
        self.talk = self.talk or (lambda req: console.ask(self.state, req))

    def _notify(self, kind: str, text: str) -> None:
        if self.notify is None:
            from .notify import Notifier
            from .report import ReportCode
            self.notify = Notifier(ReportCode(self.owner, self.repo), self.owner, self.repo)
        try:
            self.notify(kind, text)
        except Exception:  # noqa: BLE001 — 알림 실패로 해제 흐름을 멈추지 않음
            pass

    def _miss(self, what: str, title: str = "잠금 해제") -> int:
        self.audit.add(title, ok=False, detail=f"{what} 확인 실패 · 서버 PC")
        self.say(self.tries.missed(what))
        if self.tries.wait():
            self._notify("unlock_blocked", f"서버 PC 의 admin_unlock.bat({title})에서 {MAX_TRIES}번 틀려 "
                                           f"{WAIT_SEC // 60}분 동안 막았습니다. 마지막으로 틀린 것: {what}. 직접 한 것이 "
                                           "아니면 그 PC 에 누가 있는지 확인하세요.")
        return 1

    # -- 잠겨 있지 않을 때 --------------------------------------------------------
    def maintain(self) -> int:
        """틀린 횟수 · 경보 · 기기 차단 되돌리기. 횟수는 본체 메모리에 있어 본체에 시키고, 본체가 코드를 직접 확인함."""
        say, title = self.say, "제한 초기화"
        try:
            got = self.talk({"op": "limits"})
            up = True
        except ConnectionError:
            got, up = {"ok": True, **limits.view(self.alarm, None)}, False
        if not got.get("ok") or "fails" not in got:
            say("떠 있는 관리 서버가 예전 판이라 할 수 없습니다. 관리 서버를 다시 켠 뒤 하세요.")
            return 1
        if not up:
            say("관리 서버가 꺼져 있습니다. 틀린 횟수는 켤 때 0 부터라 되돌릴 것이 없습니다.")
        can, text = limits.todo(got), limits.lines(got)
        if not can:
            say("관리 서버는 잠겨 있지 않고, 되돌릴 것도 없습니다.")
            return 0
        names = {"fails": "틀린 횟수와 막힘 지우기", "alarm": "경보 해제", "unblock": "차단한 기기 모두 풀기"}
        say("관리 서버는 잠겨 있지 않습니다. 되돌릴 수 있는 것:")
        for n, w in enumerate(can, 1):
            say(f"  {n}. {names[w]}")
            for line in text[w]:
                say(f"       {line}")
        raw = norm_code(self.ask("번호(여러 개는 1,2 처럼, 그만두려면 Enter): "))
        if not raw:
            return 0
        picks = raw.split(",")
        if not all(x.isascii() and x.isdecimal() and 1 <= int(x) <= len(can) for x in picks):
            say("번호가 맞지 않습니다. 아무것도 바꾸지 않았습니다.")
            return 1
        what = [w for n, w in enumerate(can, 1) if str(n) in {str(int(x)) for x in picks}]
        stop = self.tries.blocked()
        if stop:
            say(stop)
            return 1
        req: dict = {"op": "maintain", "what": what}
        if got["totp"]:
            proof = "인증 앱 코드"
            req["code"] = norm_code(self.ask("인증 앱 6자리 코드: "))
        elif limits.APP_ONLY & set(what):
            say("경보 해제와 기기 차단 풀기는 인증 앱 코드로만 할 수 있습니다. " + SETUP_HINT)
            return 1
        else:
            proof = "학번·비밀번호"
            req["id"], req["password"] = norm_id(self.ask("학번: ")), norm_password(self.hidden("비밀번호: "))
        if up:
            try:
                r = self.talk(req)
            except ConnectionError as exc:
                say(str(exc))
                return 1
            finally:
                req.clear()
        elif self.alarm.verify(req["code"]):                 # 본체가 꺼져 있으면 디스크의 경보·차단만
            limits.apply(what, self.alarm, None)
            self.audit.add(title, detail=f"{' · '.join(names[w] for w in what)} · {proof} · 서버 PC")
            r = {"ok": True}
        else:
            r = {"ok": False, "miss": True}
        if not r.get("ok"):
            if r.get("miss"):
                return self._miss(proof, title)
            say(str(r.get("message", "본체가 거절했습니다.")))
            return 1
        self.tries.reset()
        say("되돌렸습니다: " + ", ".join(names[w] for w in what))
        if "fails" in what and any(f["gate"] == "pc" for f in got["fails"]):
            say("Windows 가 계정을 따로 잠갔을 수 있습니다. 맞는 비밀번호도 안 되면 10분쯤 뒤에 다시 하세요.")
        return 0

    def run(self, *, new_app: bool = False) -> int:
        say, lock = self.say, self.control.active()
        if lock is None:
            if new_app:
                say("관리 서버가 잠겨 있지 않습니다. 폰을 잃어버렸으면 scripts\\admin_totp_reset.bat 을 실행하세요.")
                return 1
            return self.maintain()
        say(f"관리 서버가 잠겨 있습니다. 사유: {lock.get('reason')}")
        if lock.get("detail"):
            say(f"  {str(lock['detail'])[:300]}")
        stop = self.tries.blocked() or (self.rec.tries.blocked() if new_app else "")
        if stop:
            say(stop)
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
                if self.rec.state() == "ok":               # 질문을 정해 뒀으면 바꿀 때 질문까지
                    if not recovery.challenge(self.rec, hidden=self.hidden, say=say):
                        self.audit.add("잠금 해제", ok=False, detail="보안 질문 확인 실패 · 서버 PC")
                        return 1
                elif self.alarm.configured():
                    self.audit.add("잠금 해제", detail="보안 질문이 없거나 바뀌어 세 가지만으로 인증 앱을 바꿈 · 서버 PC")
                if not enroll.register(self.alarm, self.rec, ask=self.ask, hidden=self.hidden, say=say,
                                       save=self.save_secret, known=(sid,)):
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
