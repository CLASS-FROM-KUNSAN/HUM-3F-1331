"""침해 잠금 풀기 — 서버 PC 에서 scripts\\admin_unlock.bat 으로만(python -m syncnote admin-unlock).

잠겨 있지 않으면 관리 서버와 중계의 접속·틀린 횟수·경보·활동 기록·허용 기기를 관리합니다(manage.py). 아래는 잠겨 있을 때입니다.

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
from .gate import Gatekeeper
from .local import (  # noqa: F401
    MAX_TRIES,
    WAIT_SEC,
    Tries,
    bare,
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


NAMES = {"fails": "틀린 횟수와 막힘 지우기", "alarm": "경보 해제", "unblock": "차단한 기기 모두 풀기"}


@dataclass
class _Side:
    """되돌릴 서버 하나."""

    key: str
    name: str
    talk: Callable[[dict], dict]
    alarm: Alarm
    audit: Audit
    allowed: list[str] | None = None                        # 지금 쓰는 허용 기기(빈 목록은 모두, None 은 설정을 읽지 못함)
    student: Callable[[str, str], bool] = checks.check_student
    locked: bool = False                                    # 침해 잠금 중. 활동 기록만
    up: bool = True
    old: bool = False                                       # 떠 있지만 이 명령을 모르는 예전 판
    view: dict = field(default_factory=dict)

    @property
    def usable(self) -> bool:
        return not self.old and not self.locked

    def look(self) -> None:
        try:
            self.view = self.talk({"op": "limits"})
            self.old = not self.view.get("ok") or "sessions" not in self.view
            if not self.old:
                self.allowed = self.view["allowed"]
        except ConnectionError:
            self.view, self.up = {**limits.view(self.alarm, None), "sessions": []}, False

    def do(self, req: dict) -> dict:
        if self.up:
            try:
                return self.talk(req)
            except ConnectionError as exc:
                return {"ok": False, "message": str(exc)}
            finally:
                req.clear()
        return limits.console(req, alarm=self.alarm, gk=Gatekeeper(), audit=self.audit, student=self.student,
                              allowed=list(self.allowed or []))      # 꺼져 있으면 같은 확인을 여기서. 디스크에 남는 것만 바뀜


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
    talk_stream: Callable[[dict], dict] | None = None         # 떠 있는 중계에 명령
    config: Path | None = None                                # 허용 기기를 읽고 적을 config.toml
    devices: Callable[[], list | None] = lambda: checks.DeviceList().get()      # Tailscale 기기 목록. 못 읽으면 None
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
        self.talk_stream = self.talk_stream or (lambda req: console.ask(self.state, req, server="stream"))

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
    def _sides(self, only: str = "") -> list[_Side]:
        """관리 서버와 중계. 떠 있으면 그 서버에 묻고, 꺼져 있으면 디스크에 남은 경보·차단만."""
        from ..stream.gate import StreamAlarm, folder

        def names(section: str) -> list[str] | None:
            return checks.allowed_in(self.config, section) if self.config is not None else None
        out = [_Side("admin", "관리 서버", self.talk, self.alarm, self.audit, names("admin_server"), self.student,
                     locked=self.control.active() is not None),
               _Side("stream", "중계", self.talk_stream, StreamAlarm(self.state, secret=self.secret, now=self.now),
                     Audit(folder(self.state) / "audit.jsonl", now=self.now), names("stream"), self.student)]
        out = [s for s in out if not only or s.key == only]
        for s in out:
            s.look()
        return out

    def maintain(self, only: str = "") -> int:
        """틀린 횟수 · 경보 · 기기 차단 되돌리기. 두 서버의 것을 함께 보여 주고, 고른 것만 코드 하나로 되돌림."""
        say = self.say
        sides = self._sides(only)
        for s in sides:
            if s.old:
                say(f"떠 있는 {s.name}가 예전 판이라 할 수 없습니다. 다시 켠 뒤 하세요.")
            elif not s.up:
                say(f"{s.name}: 꺼져 있습니다. 틀린 횟수는 켤 때 0 부터라 되돌릴 것이 없습니다.")
        can = [(s, w) for s in sides if not s.old for w in limits.todo(s.view)]
        if not can:
            if any(s.old for s in sides):
                return 1
            say("되돌릴 것이 없습니다.")
            return 0
        say("되돌릴 수 있는 것:")
        for n, (s, w) in enumerate(can, 1):
            say(f"  {n}. [{s.name}] {NAMES[w]}")
            for line in limits.lines(s.view)[w]:
                say(f"       {line}")
        if len(can) > 1:
            say("  0. 모두")
        raw = bare(self.ask("번호(여러 개는 1,2 처럼" + (", 모두는 0" if len(can) > 1 else "") + ", 그만두려면 Enter): "))
        if not raw:
            return 0
        picks = {int(x) if x.isascii() and x.isdecimal() else -1 for x in raw.split(",")}
        if picks == {0} and len(can) > 1:
            picks = set(range(1, len(can) + 1))
        if not picks <= set(range(1, len(can) + 1)):
            say("번호가 맞지 않습니다. 아무것도 바꾸지 않았습니다.")
            return 1
        return self.reset([c for n, c in enumerate(can, 1) if n in picks])

    def proof(self, *, app_only: bool) -> tuple[dict, str] | None:
        """서버에 넘길 확인값과 그 이름. 막혀 있거나 넣을 수 없으면 이유를 말하고 None."""
        stop = self.tries.blocked()
        if stop:
            self.say(stop)
            return None
        if self.alarm.configured():
            code = norm_code(self.ask("인증 앱 6자리 코드(그만두려면 Enter): "))
            return ({"code": code}, "인증 앱 코드") if code else None
        if app_only:
            self.say("인증 앱 코드로만 할 수 있습니다. " + SETUP_HINT)
            return None
        return {"id": norm_id(self.ask("학번: ")), "password": norm_password(self.hidden("비밀번호: "))}, "학번·비밀번호"

    def reset(self, chosen: list[tuple[_Side, str]]) -> int:
        """고른 (서버, 항목)을 코드 하나로 되돌림."""
        say = self.say
        got = self.proof(app_only=bool(limits.APP_ONLY & {w for _, w in chosen}))
        if got is None:
            return 1
        req, proof = got
        # 코드 하나를 두 서버가 따로 확인함. 중계는 관리 서버에서 이미 쓴 코드를 받지 않으므로 중계부터
        done: list[str] = []
        try:
            for key in ("stream", "admin"):
                s = next((c for c, _ in chosen if c.key == key), None)
                if s is None:
                    continue
                what = [w for c, w in chosen if c is s]
                r = s.do({"op": "maintain", **req, "what": what})
                if not r.get("ok"):
                    if done:
                        say("여기까지는 되돌렸습니다: " + ", ".join(done) + f". {s.name}는 그대로입니다.")
                    if r.get("miss"):
                        return self._miss(proof, "제한 초기화")
                    say(f"{s.name}: {r.get('message', '서버가 거절했습니다.')}")
                    return 1
                done += [f"[{s.name}] {NAMES[w]}" for w in what]
        finally:
            req.clear()
        self.tries.reset()
        say("되돌렸습니다: " + ", ".join(done))
        if any(w == "fails" and any(f["gate"] == "pc" for f in s.view["fails"]) for s, w in chosen):
            say("Windows 가 계정을 따로 잠갔을 수 있습니다. 맞는 비밀번호도 안 되면 10분쯤 뒤에 다시 하세요.")
        return 0

    def save_allowed(self, section: str, names: list[str]) -> None:
        from .manage import save_allowed
        if self.config is None:
            raise ValueError("config.toml 위치를 모름")
        save_allowed(self.config, section, names)

    def menu(self) -> int:
        from .manage import Menu  # audit_check 가 이 파일을 불러와 여기서 늦게
        return Menu(self).run()

    def run(self, *, new_app: bool = False) -> int:
        say, lock = self.say, self.control.active()
        if lock is None:
            if new_app:
                say("관리 서버가 잠겨 있지 않습니다. 폰을 잃어버렸으면 scripts\\admin_totp_reset.bat 을 실행하세요.")
                return 1
            return self.menu()
        if not new_app and enroll.yes(self.ask, "관리 서버가 잠겨 있습니다. 풀기 전에 활동 기록이나 중계를 먼저 볼까요?"):
            rc = self.menu()
            say("관리 서버는 아직 잠겨 있습니다. 풀려면 이 스크립트를 다시 실행하세요.")
            return rc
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
