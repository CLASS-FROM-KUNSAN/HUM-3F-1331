"""관리 서버의 본체 — 권한 판단. 게이트·세션·승인이 여기 있고, 비밀을 쓰는 일은 여기서 허락한 뒤에만 합니다.

네트워크에 직접 열리지 않습니다. 웹 쪽(web.py)이 넘긴 요청을 믿지 않고 형식부터 다시 봅니다.
**모든 주소는 RULES 에 있어야 열립니다.** 새 주소를 만들고 적지 않으면 404 입니다(기본 거부).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from ..logging_setup import get as get_logger
from . import apps, checks, owner_token
from .audit import Audit
from .gate import Gatekeeper
from .report import ReportCode, ReportError
from .web import MAX_BODY as MAX_BODY_TIMETABLE

log = get_logger("admin_server")

STATIC = Path(__file__).with_name("static")
_CSS, _JS = "text/css; charset=utf-8", "text/javascript; charset=utf-8"
_HTML, _TEXT, _JSON = "text/html; charset=utf-8", "text/plain; charset=utf-8", "application/json; charset=utf-8"
STATIC_FILES = {"tokens.css": _CSS, "ui.css": _CSS, "gate.js": _JS, "common.js": _JS, "home.js": _JS,
                "alfred.js": _JS, "timetable.js": _JS}
APPS = {"/alfred": "alfred.html", "/timetable": "timetable.html"}
MAX_BODY = 4096

# ---------------------------------------------------------------------------
# 권한 표 — 여기 한 곳에서만 정합니다
# ---------------------------------------------------------------------------
OPEN = 0          # 누구나(비밀 없음)
GATE = 1          # 게이트를 지나는 중(기기 확인은 그 안에서)
DONE = 2          # 세 게이트를 모두 통과한 세션
APPROVED = 3      # DONE + 5분 안의 승인
BY_ACTION = 4     # DONE, 그리고 작업에 따라 APPROVED(apps.needs_approval)

RULES: dict[tuple[str, str], int] = {
    ("GET", "/"): OPEN, ("GET", "/healthz"): OPEN, ("GET", "/favicon.ico"): OPEN,
    **{("GET", f"/static/{n}"): OPEN for n in STATIC_FILES},
    ("GET", "/api/gate"): GATE, ("POST", "/api/gate/student"): GATE, ("POST", "/api/gate/pc"): GATE,
    ("POST", "/api/gate/logout"): GATE,
    **{("GET", p): DONE for p in APPS},
    ("GET", "/api/overview"): DONE, ("GET", "/api/alfred"): DONE, ("GET", "/api/timetable"): DONE,
    ("POST", "/api/approve/request"): DONE, ("POST", "/api/approve/token"): DONE, ("POST", "/api/approve"): DONE,
    ("POST", "/api/alfred/stop"): DONE, ("POST", "/api/sessions/revoke"): DONE,   # 막는 동작이라 승인 없이 바로
    ("POST", "/api/alfred/run"): BY_ACTION,
    ("POST", "/api/timetable"): APPROVED,
}
API_GET = tuple(p for (m, p), r in RULES.items() if m == "GET" and p.startswith("/api/") and r >= DONE)
API_POST = tuple(p for (m, p), r in RULES.items() if m == "POST" and r >= DONE)


@dataclass(frozen=True)
class Reply:
    status: int
    body: bytes
    type: str
    cookie: str = ""
    location: str = ""


class Core:
    def __init__(self, *, label: str, gatekeeper: Gatekeeper,
                 device_check: Callable[[str, bool], checks.DeviceResult],
                 student_check: Callable[[str, str], bool] = checks.check_student,
                 pc_check: Callable[[str, str], tuple[bool, str]] = checks.check_pc,
                 alfred: apps.AlfredRunner | None = None, timetable: apps.TimetableStore | None = None,
                 approval: ReportCode | None = None, token_check=owner_token.verify,
                 token_revoke=owner_token.revoke,
                 audit: Audit | None = None) -> None:
        self.label, self.gatekeeper, self.device_check = label, gatekeeper, device_check
        self.student_check, self.pc_check = student_check, pc_check
        self.token_check, self.token_revoke = token_check, token_revoke
        self.audit = audit or Audit()
        self.alfred = alfred or apps.AlfredRunner(audit=self.audit.add)
        self.timetable = timetable or apps.TimetableStore()
        self.approval = approval or ReportCode("", "")

    def handle(self, req: dict) -> Reply:
        """웹 쪽이 넘긴 요청 하나. 형식이 틀리면 400."""
        method, target, ip, cookie, body = (req.get(k) for k in ("method", "target", "ip", "cookie", "body"))
        if method not in ("GET", "POST") or not all(isinstance(v, str) for v in (target, ip, cookie, body)):
            return _json(400, {"error": "bad_request"})
        try:
            url = urlsplit(target)
        except ValueError:
            return _json(400, {"error": "bad_request"})
        rule = RULES.get((method, url.path))
        if rule is None:
            return Reply(404, b"not found", _TEXT)
        if rule == OPEN:
            return _open(url.path)
        call = _Call(self, ip, cookie)
        if method == "GET":
            if url.path in APPS:
                return call.page(url.path)
            if rule == GATE:
                return call.gate_state()
            return call.get(url.path, dict(parse_qsl(url.query, keep_blank_values=True)))
        data = _parse(body, MAX_BODY_TIMETABLE if url.path == "/api/timetable" else MAX_BODY)
        if data is None:
            return _json(400, {"error": "bad_request"})
        return call.gate(url.path, data) if rule == GATE else call.post(url.path, data, rule)


def _json(status: int, data: dict, *, cookie: str = "") -> Reply:
    return Reply(status, json.dumps(data, ensure_ascii=False).encode("utf-8"), _JSON, cookie=cookie)


def _parse(body: str, limit: int) -> dict | None:
    if not body or len(body.encode("utf-8", "replace")) > limit:
        return None
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _open(path: str) -> Reply:
    if path == "/healthz":
        return Reply(200, b"ok", _TEXT)
    if path == "/favicon.ico":
        return Reply(204, b"", "image/x-icon")
    if path == "/":
        return Reply(200, (STATIC / "gate.html").read_bytes(), _HTML)
    name = path[len("/static/"):]
    return Reply(200, (STATIC / name).read_bytes(), STATIC_FILES[name])


class _Call:
    """요청 하나의 처리. 세션을 찾고 권한을 본 뒤에만 일을 시킵니다."""

    def __init__(self, core: Core, ip: str, cookie: str) -> None:
        self.core, self.gk, self.ip, self.cookie = core, core.gatekeeper, ip, cookie

    # -- 세션 · 기기 -----------------------------------------------------------
    def _session(self, *, touch: bool = True):
        return self.gk.session(self.cookie or None, self.ip, touch=touch)

    def _new(self, s) -> str:
        """세션이 새로 생겼으면 보낼 쿠키 값."""
        return s.sid if s.sid != self.cookie else ""

    def _device(self, s, *, fresh: bool = False) -> checks.DeviceResult:
        d = self.core.device_check(self.ip, fresh)
        self.gk.set_device(s, d.ok, d.name)
        return d

    def _state(self, s, device: checks.DeviceResult) -> Reply:
        return _json(200, s.public(server=self.core.label, device=device.public()), cookie=self._new(s))

    def _enter(self, *, touch: bool = True):
        """요청마다 기기와 게이트를 다시 확인 → (세션, 기기, None) 또는 (_, _, 거절 답)."""
        s = self._session(touch=touch)
        d = self._device(s)
        ok = d.ok and s.step == "done"
        return s, d, None if ok else _json(401, {"error": "gate"}, cookie=self._new(s))

    # -- 화면 -----------------------------------------------------------------
    def page(self, path: str) -> Reply:
        s = self._session()
        d = self._device(s)
        new = self._new(s)
        if not d.ok or s.step != "done":
            return Reply(303, b"", _TEXT, cookie=new, location="/?expired" if new and self.cookie else "/")
        return Reply(200, (STATIC / APPS[path]).read_bytes(), _HTML, cookie=new)

    def get(self, path: str, query: dict) -> Reply:
        s, d, no = self._enter(touch="poll" not in query)
        if no:
            return no
        c = self.core
        base = {"server": c.label, "device": d.name, "user": s.pc_user, "approved": self.gk.approved(s)}
        try:
            if path == "/api/alfred":
                since = query.get("since", "0")
                return _json(200, {**base, **c.alfred.state(int(since) if since.isdecimal() else 0)})
            if path == "/api/timetable":
                return _json(200, {**base, **c.timetable.read()})
        except apps.AppError as exc:
            return _app_error(exc)
        a = c.alfred.state(1 << 60)
        try:
            up, tt_error = c.timetable.read(count=1)["upcoming"], ""
        except apps.AppError as exc:
            up, tt_error = [], exc.message
        return _json(200, {**base, "approval_ready": c.approval.configured(),
                           "alfred": {k: a[k] for k in ("running", "session", "verified", "failed")},
                           "upcoming": next((u for u in up if u["skipped"] is None), None),
                           "timetable_error": tt_error,
                           "sessions": self.gk.active(s), "events": c.audit.recent()})

    # -- 동작 -----------------------------------------------------------------
    def post(self, path: str, data: dict, rule: int) -> Reply:
        s, d, no = self._enter()
        if no:
            return no
        c, who = self.core, {"device": d.name, "ip": self.ip}
        try:
            if rule in (APPROVED, BY_ACTION):
                no = self._need_approval(s, data, rule)
                if no:
                    return no
            if path.startswith("/api/approve"):
                return self._approve(path, s, data, who)
            if path == "/api/sessions/revoke":
                n = self.gk.revoke_others(s)
                c.audit.add("다른 접속 끊기", detail=f"{n}개", **who)
                return _json(200, {"revoked": n})
            if path == "/api/alfred/stop":
                c.alfred.stop()
                c.audit.add("작업 중지", **who)
                return _json(200, c.alfred.state(1 << 60))
            if path == "/api/alfred/run":
                c.alfred.run(str(data.get("action", "")), data.get("opts", {}), **who)
                return _json(202, c.alfred.state(1 << 60))
            saved = c.timetable.write(data)
            c.audit.add("시간표 저장", detail=f"수업 {len(saved['courses'])}개", **who)
            return _json(200, saved)
        except apps.AppError as exc:
            return _app_error(exc)

    def _need_approval(self, s, data: dict, rule: int) -> Reply | None:
        """승인이 필요한데 없으면 거절 답. 무엇을 하려는지는 서버가 기억해 코드 요청에 적습니다."""
        what = "시간표 저장"
        if rule == BY_ACTION:
            action, opts = str(data.get("action", "")), data.get("opts", {})
            if not isinstance(opts, dict):
                raise apps.AppError(400, "bad_value", "요청 형식이 올바르지 않습니다.")
            if not apps.needs_approval(action, opts):
                return None
            what = apps.TITLES.get(action, "알 수 없는 작업")
        if self.gk.approved(s):
            return None
        s.wants = what
        return _json(403, {"error": "approve"})

    def _approve(self, path: str, s, data: dict, who: dict) -> Reply:
        gk, approval, audit = self.gk, self.core.approval, self.core.audit
        wait = gk.locked(self.ip, "approve")
        if wait:
            return _json(423, {"retry_after": wait})
        if path == "/api/approve/request":               # 무엇을 하려는지는 서버가 막은 작업에서 가져옴
            if not s.wants:
                return _json(409, {"error": "nothing", "message": "승인이 필요한 작업을 먼저 누르세요."})
            try:
                sent = approval.send(s.sid, what=s.wants, **who)
            except ReportError as exc:
                audit.add("승인 코드", ok=False, detail="보내지 못함", **who)
                s.token_open = approval.configured()     # 맞춰 볼 저장소가 있을 때만
                return _json(502, {"error": "report", "message": str(exc), "token": s.token_open,
                                   "owner": approval.owner, "repo": approval.repo})
            s.token_open = False
            audit.add("승인 코드", detail=f"보냄 · {s.wants}", **who)
            return _json(200, sent)
        if path == "/api/approve/token":
            if not s.token_open or not s.wants:
                return _json(409, {"error": "closed", "message": "승인 코드를 먼저 요청하세요. 토큰은 코드를 "
                                   "올리지 못했을 때만 받습니다."})
            tok = str(data.get("token", "")).strip()
            try:
                who_is = self.core.token_check(tok, approval.owner, approval.repo)
            except owner_token.TokenError as exc:
                audit.add("소유자 토큰", ok=False, detail="확인 실패", **who)
                _left, lock = gk.fail(self.ip, "approve") if exc.counts else (0, 0)
                tok = ""
                if lock:
                    return _json(423, {"retry_after": lock, "alive": exc.alive})
                return _json(422, {"error": "token", "message": str(exc), "alive": exc.alive})
            finally:
                data.clear()                             # 토큰을 더 들고 있지 않음
            gk.passed(self.ip, "approve")
            s.wants, s.token_open = "", False
            try:                                         # 인증에 쓴 토큰은 바로 자동 폐기
                revoked = self.core.token_revoke(tok)
            finally:
                tok = ""
            gk.approve(s)                                # 폐기를 기다린 시간이 5분에서 빠지지 않게 마지막에
            word = {owner_token.REVOKED: "자동 폐기됨", owner_token.REQUESTED: "폐기 요청됨"}.get(revoked, "폐기 실패")
            audit.add("소유자 토큰", detail=f"{who_is.login} 확인 · 5분 승인 · {word}", **who)
            return _json(200, {"approved": gk.approved(s), "login": who_is.login, "expires": who_is.expires,
                               "revoked": revoked})
        if not approval.waiting(s.sid):
            return _json(410, {"error": "expired"})
        if not approval.check(s.sid, str(data.get("code", ""))):
            left, lock = gk.fail(self.ip, "approve")
            audit.add("승인 코드", ok=False, detail="잠김" if lock else "틀림", **who)
            return _json(423, {"retry_after": lock}) if lock else _json(401, {"left": left})
        gk.passed(self.ip, "approve")
        gk.approve(s)
        s.wants = ""
        audit.add("승인 코드", detail="5분 승인", **who)
        return _json(200, {"approved": gk.approved(s)})

    # -- 게이트 ---------------------------------------------------------------
    def gate_state(self) -> Reply:
        s = self._session()
        d = self._device(s, fresh=(s.step == "device"))  # 실패 뒤 '다시 확인' 은 목록을 새로 읽음
        return self._state(s, d)

    def gate(self, path: str, data: dict) -> Reply:
        gk, audit = self.gk, self.core.audit
        s = self._session()
        if path == "/api/gate/logout":
            s = gk.logout(s)
            return self._state(s, self._device(s))
        new = self._new(s)
        d = self._device(s)
        if not d.ok:
            return _json(403, {"error": "device"}, cookie=new)
        gate = "student" if path.endswith("/student") else "pc"
        if not gk.order_ok(s, gate):
            return _json(409, {"error": "order", "step": s.step}, cookie=new)
        wait = gk.locked(self.ip, gate)
        if wait:
            return _json(423, {"retry_after": wait}, cookie=new)
        if gate == "student":
            sid, pw = str(data.get("id", "")), str(data.get("password", ""))
            try:
                ok, who = self.core.student_check(sid, pw), sid.strip()
            except checks.NotConfigured as exc:
                return _json(503, {"error": "not_configured", "message": str(exc)}, cookie=new)
        else:
            ok, who = self.core.pc_check(str(data.get("user", "")), str(data.get("password", "")))
        if not ok:
            left, lock = gk.fail(self.ip, gate)
            log.info("관리 서버 게이트 %s 실패: %s (%s)", gate, self.ip, d.name)
            audit.add("학번 확인" if gate == "student" else "PC 계정 확인", device=d.name, ip=self.ip, ok=False,
                      detail="잠김" if lock else "틀림")
            if lock:
                log.warning("관리 서버 게이트 %s 잠김 %d초: %s (%s)", gate, lock, self.ip, d.name)
                return _json(423, {"retry_after": lock}, cookie=new)
            return _json(401, {"left": left}, cookie=new)
        gk.passed(self.ip, gate)
        gk.advance(s, gate, who=who)
        if s.step == "done":
            s = gk.rotate(s)
            audit.add("접속", device=d.name, ip=self.ip)
        log.info("관리 서버 게이트 %s 통과: %s (%s)", gate, self.ip, d.name)
        return self._state(s, d)


def _app_error(exc: apps.AppError) -> Reply:
    return _json(exc.code, {"error": exc.error, "message": exc.message})
