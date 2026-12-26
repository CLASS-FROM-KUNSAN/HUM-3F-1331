"""관리 화면의 동작 — Alfred 작업 실행과 시간표 읽기·저장.

웹에서 받은 값은 믿지 않습니다: 작업은 허용 목록에 있는 것만, 인자는 형식 검사 뒤 목록(list)으로만 넘깁니다(셸 없음).
신원 기대값(계정·기기)은 웹에서 바꿀 수 없습니다 — 바꿀 수 있으면 신원 게이트가 뜻이 없어집니다.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from ..alfred import admin_gui as ag
from ..incidents import redact
from ..logging_setup import get as get_logger

log = get_logger("admin_server.apps")
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_PROFILE = re.compile(r"[\w가-힣][\w가-힣 .-]{0,39}")
STEP_OF = {"login": 1, "verify": 2, "secret": 3, "cloud": 4}
TITLES = {"login": "로그인 · 세션 저장", "verify": "세션 점검", "secret": "시크릿 업로드",
          "cloud": "클라우드 녹화 실행", "doctor": "설정 점검", "upload": "조각 업로드"}


class AppError(Exception):
    def __init__(self, code: int, error: str, message: str) -> None:
        super().__init__(message)
        self.code, self.error, self.message = code, error, message


def needs_approval(action: str, opts: dict) -> bool:
    """승인 코드가 필요한 작업인가. 모호하면 필요하다고 봅니다."""
    if action in ("cloud", "upload"):
        return opts.get("dry_run") is not True
    return action not in ("verify", "doctor")


def _int(opts: dict, key: str, lo: int, hi: int, default: int) -> int:
    v = opts.get(key, default)
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise AppError(400, "bad_value", f"{key} 는 {lo}~{hi} 사이의 정수여야 합니다.")
    return v


@dataclass
class AlfredContext:
    session: Path
    repo: str
    expect_ready: bool          # 신원 기대값(계정·기기)이 둘 다 있나
    config: str | None = None


def load_context() -> AlfredContext:
    ac, session, repo, _disp, _data = ag._load_config(None)
    acc = os.environ.get("ALFRED_EXPECT_ACCOUNT") or ac.expect_account
    dev = os.environ.get("ALFRED_EXPECT_DEVICE") or ac.expect_device
    return AlfredContext(session, repo, bool(acc and dev))


def _no_audit(*_args, **_kw) -> None:
    """기록 안 함(테스트용 기본값)."""


class AlfredRunner:
    """한 번에 한 작업. 로그는 가린 뒤 메모리에만 둡니다."""

    def __init__(self, context: Callable[[], AlfredContext] = load_context, *, popen=subprocess.Popen,
                 audit: Callable[..., None] = _no_audit) -> None:
        self._context, self._popen, self._audit = context, popen, audit
        self._lock = threading.RLock()
        self._proc = None
        self._action = ""
        self._stopping = False
        self._started = 0.0
        self._done: set[int] = set()
        self._failed: int | None = None
        self._verified_sig: str | None = None        # 점검을 통과한 세션 파일의 지문
        self._lines: deque[tuple[int, str]] = deque(maxlen=600)
        self._seq = 0

    @staticmethod
    def _sig(p: Path) -> str | None:
        try:
            return hashlib.sha256(p.read_bytes()).hexdigest()
        except OSError:
            return None

    def _say(self, text: str) -> None:
        with self._lock:
            for line in _ANSI.sub("", text).splitlines():
                self._seq += 1
                self._lines.append((self._seq, redact(line)[:2000]))

    def state(self, since: int = 0) -> dict:
        ctx = self._context()
        sig = self._sig(ctx.session)
        with self._lock:
            running = self._proc is not None
            # 점검은 '그때 그 파일' 에만 유효 — 다른 곳에서 다시 로그인하면 자동으로 무효
            verified = sig is not None and sig == self._verified_sig
            done = {4} & self._done
            if sig:
                done.add(1)
            if verified:
                done |= {2} | ({3} & self._done)
            return {"running": TITLES.get(self._action, "") if running else "",
                    "running_step": STEP_OF.get(self._action) if running else None,
                    "elapsed": int(time.monotonic() - self._started) if running else 0,
                    "session": sig is not None, "verified": verified, "done": sorted(done),
                    "failed": self._failed, "next": ag.next_step(done), "repo": ctx.repo,
                    "expect_ready": ctx.expect_ready, "seq": self._seq,
                    "log": [t for n, t in self._lines if n > since]}

    def _argv(self, action: str, opts: dict, ctx: AlfredContext) -> list[str]:
        base = {"config": ctx.config, "state": str(ctx.session)}
        if action == "login":
            profile = opts.get("profile", "Default")
            if not isinstance(profile, str) or not _PROFILE.fullmatch(profile) or ".." in profile:
                raise AppError(400, "bad_value", "Chrome 프로필 이름을 확인하세요.")
            return ag.alfred_argv("login", copy_profile=opts.get("copy_profile") is not False,
                                  chrome_profile=profile, wait=_int(opts, "wait", 10, 600, 45), **base)
        if action == "verify":
            return ag.alfred_argv("verify-session", **base) + ["--require"]
        if action == "doctor":
            return ag.alfred_argv("doctor", **base)
        if action == "upload":
            return ag.alfred_argv("upload", dry_run=opts.get("dry_run") is True, **base)
        if not ctx.repo:
            raise AppError(409, "no_repo", "레포가 설정되지 않았습니다. 서버 PC의 설정 편집기에서 채우세요.")
        if action == "secret":
            return ag.alfred_argv("session-secret", repo=ctx.repo, **base)
        return ag.gh_workflow_argv(ctx.repo, _int(opts, "minutes", 1, 350, 2), opts.get("dry_run") is True)

    def validate(self, action: str, opts: dict) -> None:
        """실행하지 않고 작업·인자만 검사(승인을 묻기 전에 — 틀린 요청에 승인 코드를 쓰지 않게)."""
        if action not in TITLES:
            raise AppError(404, "unknown_action", "없는 작업입니다.")
        if not isinstance(opts, dict):
            raise AppError(400, "bad_value", "요청 형식이 올바르지 않습니다.")
        self._argv(action, opts, self._context())

    def run(self, action: str, opts: dict, *, device: str = "", ip: str = "", ref: str = "") -> None:
        if action not in TITLES:
            raise AppError(404, "unknown_action", "없는 작업입니다.")
        ctx = self._context()
        sig = self._sig(ctx.session)
        with self._lock:
            if self._proc is not None:
                raise AppError(409, "busy", f"{TITLES[self._action]} 작업이 실행 중입니다.")
            if action in ("verify", "secret") and sig is None:
                raise AppError(409, "no_session", "저장된 세션이 없습니다. 1단계부터 하세요.")
            if action == "verify" and not ctx.expect_ready:
                raise AppError(409, "no_expect", "기대 계정과 기기가 설정되지 않아 점검할 수 없습니다.")
            if action == "secret" and sig != self._verified_sig:
                raise AppError(409, "not_verified", "이 세션은 점검을 통과하지 않았습니다. 2단계를 먼저 하세요.")
            argv = self._argv(action, opts, ctx)
            step = STEP_OF.get(action)
            if step:
                self._failed = None
                self._done -= {n for n in ag.STEPS if n >= step}
                if step <= 2:
                    self._verified_sig = None
            self._say(f"── [{time.strftime('%H:%M:%S')}] {TITLES[action]}")
            try:
                proc = self._popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, env=ag.child_env(), encoding="utf-8",
                                   errors="replace", creationflags=_NO_WINDOW)
            except OSError as exc:
                self._failed = step
                self._say(f"  → 실행하지 못했습니다: {exc.strerror or exc}")
                self._audit(TITLES[action], device=device, ip=ip, ok=False, detail="실행 실패")
                raise AppError(500, "spawn", "서버 PC에서 작업을 시작하지 못했습니다. 로그를 확인하세요.") from exc
            self._proc, self._action, self._stopping = proc, action, False
            self._started = time.monotonic()
        self._audit(TITLES[action], device=device, ip=ip, detail="시작")
        threading.Thread(target=self._watch, args=(proc, action, step, sig, ctx, device, ip, ref),
                         daemon=True).start()

    def _watch(self, proc, action, step, sig, ctx, device, ip, ref) -> None:
        t0 = time.monotonic()
        try:
            for line in proc.stdout:
                self._say(line)
        except (OSError, ValueError):
            pass
        code = proc.wait()
        ok = code == 0
        with self._lock:
            if ok and action == "verify":
                ok = self._sig(ctx.session) == sig           # 점검하는 동안 파일이 바뀌면 무효
                self._verified_sig = sig if ok else None
                if not ok:
                    self._say("  → 점검하는 동안 세션 파일이 바뀌었습니다. 다시 점검하세요.")
            if step:
                if ok:
                    self._done.add(step)
                elif not self._stopping:
                    self._failed = step
            word = "중지됨" if self._stopping else "완료" if ok else "실패"
            self._say(f"  → {word} (코드 {code}, {time.monotonic() - t0:.1f}초)")
            self._proc, self._action = None, ""
        self._audit(TITLES[action], device=device, ip=ip, ok=ok, detail=word, ref=ref)

    def stop(self) -> None:
        with self._lock:
            proc = self._proc
            if proc is None:
                return
            self._stopping = True
            self._say("  → 중지 요청…")
        if os.name == "nt":                              # 자식(브라우저·ffmpeg)까지
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True,
                           creationflags=_NO_WINDOW, check=False)
        else:
            proc.kill()


# ---------------------------------------------------------------------------
# 시간표
# ---------------------------------------------------------------------------
MAX_COURSES, MAX_HOLIDAYS, MAX_TEXT = 100, 200, 100
_TEXT_FIELDS = ("name", "start", "end", "professor", "room", "color", "language", "course_id")


def _text(v, what: str) -> str:
    if not isinstance(v, str) or len(v) > MAX_TEXT or any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise AppError(400, "bad_value", f"{what} 값을 확인하세요({MAX_TEXT}자까지, 줄바꿈 없이).")
    return v.strip()


def parse_timetable(data: dict):
    """웹에서 받은 값 → Timetable(형식 검사). 잘못되면 AppError 400."""
    from ..timetable import model as M

    rows, hols = data.get("courses"), data.get("holidays")
    if not isinstance(rows, list) or not isinstance(hols, list) or len(rows) > MAX_COURSES or len(hols) > MAX_HOLIDAYS:
        raise AppError(400, "bad_value", "시간표 형식이 올바르지 않습니다.")
    courses = []
    for r in rows:
        if not isinstance(r, dict) or not isinstance(r.get("days"), list) or len(r["days"]) > 7:
            raise AppError(400, "bad_value", "수업 형식이 올바르지 않습니다.")
        f = {k: _text(r.get(k, ""), k) for k in _TEXT_FIELDS}
        f["color"] = f["color"] or M.DEFAULT_COLOR
        courses.append(M.Course(days=[_text(d, "요일") for d in r["days"]], **f))
    holidays = []
    for h in hols:
        try:
            holidays.append(M.Holiday(date.fromisoformat(h["day"]), _text(h.get("name", ""), "휴일 이름")))
        except (TypeError, KeyError, ValueError, AttributeError) as exc:
            raise AppError(400, "bad_value", "휴일 날짜를 확인하세요.") from exc
    tt = M.Timetable(courses, holidays)
    bad = tt.problems()
    if bad:
        raise AppError(400, "invalid", " / ".join(bad[:3]))
    return tt


class TimetableStore:
    def __init__(self, path: Callable[[], Path] | None = None) -> None:
        self._path = path or _config_path
        self._lock = threading.Lock()

    @staticmethod
    def _base(rows, hrows) -> str:
        from ..timetable import model as M
        return hashlib.sha256(json.dumps(M.canonical(rows, hrows), ensure_ascii=False).encode()).hexdigest()

    def _rows(self):
        from ..timetable import model as M
        try:
            return M.saved_rows(self._path())
        except (ValueError, OSError) as exc:             # 깨진 TOML(누가 고치는 중일 수 있음)
            raise AppError(409, "broken", "config.toml 을 읽을 수 없습니다. 서버 PC에서 파일을 확인하세요.") from exc

    def read(self, *, count: int = 4) -> dict:
        from ..timetable import model as M

        rows, hrows = self._rows()
        try:
            tt = M.Timetable.from_rows(rows, hrows)
            up = M.upcoming(rows, hrows, count=count)
        except (ValueError, KeyError, TypeError) as exc:
            raise AppError(409, "broken", "시간표에 읽을 수 없는 행이 있습니다. 서버 PC의 편집기에서 고치세요.") from exc
        d = M.as_dict(tt)
        d.update(base=self._base(rows, hrows), palette=list(M.PALETTE),
                 upcoming=[{"start": u.start.isoformat(timespec="minutes"), "end": u.end.isoformat(timespec="minutes"),
                            "name": u.name, "skipped": u.skipped_for} for u in up])
        return d

    def write(self, data: dict) -> dict:
        """base(읽었을 때의 시간표)가 지금과 다르면 409 — 서버 PC 편집기에서 고친 것을 덮어쓰지 않게."""
        from ..timetable import model as M

        tt = parse_timetable(data)
        with self._lock:
            if data.get("base") != self._base(*self._rows()):
                raise AppError(409, "conflict", "그사이 다른 곳에서 시간표가 바뀌었습니다.")
            try:
                M.save(self._path(), tt)
            except (OSError, ValueError) as exc:
                raise AppError(500, "save", "저장하지 못했습니다. 서버 PC의 config.toml 이 열려 있는지 확인하세요.") from exc
        return self.read()


def _config_path() -> Path:
    from ..config import default_config_path
    return default_config_path()
