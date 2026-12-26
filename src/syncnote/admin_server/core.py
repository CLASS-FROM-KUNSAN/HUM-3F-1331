"""관리 서버의 본체 — 권한 판단. 게이트·세션·승인이 여기 있고, 비밀을 쓰는 일은 여기서 허락한 뒤에만 합니다.

네트워크에 직접 열리지 않습니다. **웹 쪽(web.py)의 말은 증거로만 받습니다**(docs/ADMIN_COMPROMISE.md):

1. 정규화 — 웹과 같은 함수(web.normalize_*)로 다시 봄. 정상 웹이 만들 수 없는 모양이면 확실한 침해 신호 → 잠금.
2. 접속 확인 — 분리 모드에서는 '이 요청은 100.x:p 에서 왔다' 를 Windows 연결표로 확인(conn_check).
3. 승인은 작업 하나 — 승인 코드는 그 작업 내용(digest)에만 묶이고 한 번 쓰면 끝.
4. 잠금 — control 의 lockdown 이 있으면 아무 일도 하지 않음(재부팅해도 남음). 풀기는 서버 PC 의 admin_unlock.bat 으로만.
5. 경보 — 비정상 접속이 의심되면 인증 앱(TOTP) 코드를 다시 요구(alarm.py).

**모든 주소는 RULES 에 있어야 열립니다.** 새 주소를 만들고 적지 않으면 404 입니다(기본 거부).
"""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from ..logging_setup import get as get_logger
from . import alarm as AL
from . import apps, checks, limits, owner_token, tcptable, web
from .audit import Audit
from .control import Control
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
APPROVED = 3      # DONE + 이 작업에 대한 승인
BY_ACTION = 4     # DONE, 그리고 작업에 따라 APPROVED(apps.needs_approval)
CONTROL = 5       # DONE + 이 요청에만 쓰는 인증 앱 코드. 다른 승인 방법으로는 안 됨

RULES: dict[tuple[str, str], int] = {
    ("GET", "/"): OPEN, ("GET", "/healthz"): OPEN, ("GET", "/favicon.ico"): OPEN,
    **{("GET", f"/static/{n}"): OPEN for n in STATIC_FILES},
    ("GET", "/api/gate"): GATE, ("POST", "/api/gate/student"): GATE, ("POST", "/api/gate/pc"): GATE,
    ("POST", "/api/gate/logout"): GATE, ("POST", "/api/gate/totp"): GATE,
    **{("GET", p): DONE for p in APPS},
    ("GET", "/api/overview"): DONE, ("GET", "/api/alfred"): DONE, ("GET", "/api/timetable"): DONE,
    ("POST", "/api/approve/request"): DONE, ("POST", "/api/approve/token"): DONE, ("POST", "/api/approve"): DONE,
    ("POST", "/api/approve/totp"): DONE,
    ("POST", "/api/control/lock"): DONE,          # 잠그기는 쉽게, 풀기는 어렵게
    ("POST", "/api/control"): CONTROL,
    ("POST", "/api/alfred/stop"): DONE, ("POST", "/api/sessions/revoke"): DONE,   # 막는 동작이라 승인 없이 바로
    ("POST", "/api/alfred/run"): BY_ACTION,
    ("POST", "/api/timetable"): APPROVED,
}
# 분리 모드에서는 소유자 토큰을 웹으로 받지 않음(서버 PC 콘솔에서만) — 장악한 웹이 폐기 전에 먼저 쓰지 못하게
SPLIT_CLOSED = {("POST", "/api/approve/token")}
API_GET = tuple(p for (m, p), r in RULES.items() if m == "GET" and p.startswith("/api/") and r >= DONE)
API_POST = tuple(p for (m, p), r in RULES.items() if m == "POST" and r >= DONE)

# 주소별 본문 키(이것 말고는 거부 — 낮은 확신: 화면 버그일 수도 있어 잠그지는 않음)
SCHEMA: dict[str, frozenset[str]] = {
    "/api/gate/student": frozenset({"id", "password"}), "/api/gate/pc": frozenset({"user", "password"}),
    "/api/gate/logout": frozenset(), "/api/approve/request": frozenset(), "/api/approve": frozenset({"code"}),
    "/api/approve/token": frozenset({"token"}), "/api/alfred/run": frozenset({"action", "opts"}),
    "/api/alfred/stop": frozenset(), "/api/sessions/revoke": frozenset(),
    "/api/timetable": frozenset({"courses", "holidays", "base"}),
    "/api/gate/totp": frozenset({"code"}), "/api/approve/totp": frozenset({"code"}),
    "/api/control/lock": frozenset(), "/api/control": frozenset({"action", "ip", "device", "code"}),
}
# 평소에도 생길 수 있는 어긋남(폰이 요청 중에 끊김, 연결표를 못 읽음). 잠그지 않고 그 요청만 거절하고, 잦으면 경보
SOFT = frozenset({"ip_not_connected", "peer_unknown", "self_ip"})
_REQUIRED = ("method", "target", "ip", "cookie", "body")


@dataclass(frozen=True)
class Reply:
    status: int
    body: bytes
    type: str
    cookie: str = ""
    location: str = ""


ConnCheck = Callable[[dict, "int | None"], "str | None"]


class Core:
    def __init__(self, *, label: str, gatekeeper: Gatekeeper,
                 device_check: Callable[[str, bool], checks.DeviceResult],
                 student_check: Callable[[str, str], bool] = checks.check_student,
                 pc_check: Callable[[str, str], tuple[bool, str]] = checks.check_pc,
                 alfred: apps.AlfredRunner | None = None, timetable: apps.TimetableStore | None = None,
                 approval: ReportCode | None = None, token_check=owner_token.verify,
                 token_revoke=owner_token.revoke,
                 audit: Audit | None = None, control: Control | None = None, split: bool = False,
                 conn_check: ConnCheck | None = None, alarm: AL.Alarm | None = None,
                 on_lockdown: Callable[[str, str], None] | None = None,
                 on_alarm: Callable[[str], None] | None = None) -> None:
        self.label, self.gatekeeper, self.device_check = label, gatekeeper, device_check
        self.student_check, self.pc_check = student_check, pc_check
        self.token_check, self.token_revoke = token_check, token_revoke
        self.audit = audit or Audit()
        self.alfred = alfred or apps.AlfredRunner(audit=self.audit.add)
        self.timetable = timetable or apps.TimetableStore()
        self.approval = approval or ReportCode("", "")
        self.control = control or Control(None)
        self.alarm = alarm or AL.Alarm()
        self.split, self.conn_check, self.on_lockdown = split, conn_check, on_lockdown
        self.on_alarm = on_alarm

    # -- 경보 ---------------------------------------------------------------
    def ring(self, why: str) -> None:
        """비정상 접속 의심. 남은 승인을 거두고, 모두 인증 앱 코드를 다시 넣게 함."""
        if self.alarm.ring(why):
            self.gatekeeper.end_grants()
            self.audit.add("경보", ok=False, detail=why)
            log.error("관리 서버 경보: %s", why)
            if self.on_alarm is not None:                # 비공개 권고 + 메일(뒤에서 — 요청을 막지 않게)
                threading.Thread(target=self.on_alarm, args=(why,), name="admin-alarm", daemon=True).start()

    # -- 잠금 ---------------------------------------------------------------
    def lockdown(self, reason: str, detail: str = "") -> None:
        """확실한 침해 신호. 모든 세션을 끊고 잠금을 남기고(재부팅해도 유지) 경보는 따로(on_lockdown)."""
        if not self.control.engage(reason, detail):
            return
        n = self.gatekeeper.revoke_all()
        log.error("관리 서버를 잠갔습니다: %s %s (세션 %d개 끊음)", reason, detail[:200], n)
        self.audit.add("잠금", ok=False, detail=reason)
        if self.on_lockdown is not None:
            threading.Thread(target=self.on_lockdown, args=(reason, detail), name="admin-lockdown",
                             daemon=True).start()

    # -- 요청 하나 ------------------------------------------------------------
    def handle(self, req: dict, peer_pid: int | None = None) -> Reply:
        """웹 쪽이 넘긴 요청 하나. peer_pid 는 통로가 Windows 연결표로 알아낸 웹 프로세스(웹이 말한 값 아님)."""
        if self.control.active() is not None:
            return _locked(req.get("target") if isinstance(req, dict) else "")
        why = _normalize(req, split=self.split)
        if why:
            self.lockdown(why, _brief(req))
            return _locked("")
        if self.conn_check is not None:
            why = self.conn_check(req, peer_pid)
            if why in SOFT:
                log.info("접속을 확인하지 못해 요청을 거절했습니다: %s", why)
                if self.alarm.note("odd"):
                    self.ring(f"확인되지 않는 접속이 10분 안에 {AL.ODD_MAX}번")
                return _json(503, {"error": "retry", "message": "접속을 확인하지 못했습니다. 다시 시도하세요."})
            if why:
                self.lockdown(why, _brief(req))
                return _locked("")
        method, target, ip, cookie, body = (req[k] for k in _REQUIRED)
        url = urlsplit(target)
        if self.split and (method, url.path) in SPLIT_CLOSED:
            return Reply(404, b"not found", _TEXT)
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
        if data is None or not set(data) <= SCHEMA.get(url.path, frozenset()):
            return _json(400, {"error": "bad_request"})
        return call.gate(url.path, data) if rule == GATE else call.post(url.path, data, rule)

    # -- 서버 PC 콘솔(소유자 토큰) — 웹을 거치지 않음 ---------------------------
    def console(self, req: dict) -> dict:
        """console.py 가 넘긴 명령. pending: 승인을 기다리는 세션 · owner_token: 그 세션의 작업을 토큰으로 승인."""
        gk, audit, approval = self.gatekeeper, self.audit, self.approval
        op = req.get("op") if isinstance(req, dict) else None
        if op == "pending":
            return {"ok": True, "pending": [{"id": s.sid[:8], "device": s.device_name, "ip": s.ip,
                                            "wants": s.wants, "check": s.wants_digest[:8]} for s in gk.pending()]}
        if op == "limits":
            return {"ok": True, **limits.view(self.alarm, gk)}
        if op == "maintain":
            return self._maintain(req)
        if op != "owner_token":
            return {"ok": False, "message": "모르는 명령"}
        if self.alarm.configured():                      # 마지막 수단: 인증 앱이 있으면 받지 않음
            req.pop("token", None)
            return {"ok": False, "message": "소유자 토큰은 마지막 수단입니다 — 인증 앱이 등록돼 있으면 인증 앱 코드(또는 GitHub 승인 코드)로 승인하세요."}
        s = gk.find(str(req.get("id", "")))
        if s is None or not s.wants_digest:
            return {"ok": False, "message": "그 세션이 없거나 승인을 기다리지 않습니다."}
        if self.alarm.on:
            return {"ok": False, "message": "경보 중에는 인증 앱 코드로만 승인할 수 있습니다."}
        tok = str(req.pop("token", "")).strip()
        who = {"device": s.device_name, "ip": s.ip}
        try:
            who_is = self.token_check(tok, approval.owner, approval.repo)
        except owner_token.TokenError as exc:
            audit.add("소유자 토큰(콘솔)", ok=False, detail="확인 실패", **who)
            return {"ok": False, "message": str(exc), "alive": exc.alive}
        try:
            revoked = self.token_revoke(tok)
        finally:
            tok = ""
        gk.approve(s)
        word = {owner_token.REVOKED: "자동 폐기됨", owner_token.REQUESTED: "폐기 요청됨"}.get(revoked, "폐기 실패")
        audit.add("소유자 토큰(콘솔)", detail=f"{who_is.login} 확인 · {s.wants} 승인 · {word}", **who)
        return {"ok": True, "login": who_is.login, "revoked": revoked, "wants": s.wants}


    def _maintain(self, req: dict) -> dict:
        """틀린 횟수·경보·기기 차단 되돌리기(admin_unlock.bat). 창이 한 말을 믿지 않고 여기서 다시 확인함."""
        a, gk, audit, what = self.alarm, self.gatekeeper, self.audit, req.get("what")
        if not isinstance(what, list) or not what or not all(w in limits.WHAT for w in what):
            return {"ok": False, "message": "모르는 항목"}
        if self.control.active() is not None:
            return {"ok": False, "message": "그사이 관리 서버가 잠겼습니다. 다시 실행해 잠금부터 푸세요."}
        wait = gk.locked(*limits.CONSOLE)
        if wait:
            return {"ok": False, "message": f"여러 번 틀려 막혀 있습니다. {wait // 60 + 1}분 뒤에 다시 하세요."}
        if a.configured():
            how, ok = "인증 앱", a.verify(str(req.pop("code", "")))
        elif limits.APP_ONLY & set(what):
            return {"ok": False, "message": "인증 앱 코드로만 할 수 있습니다. " + AL.SETUP_HINT}
        else:
            try:
                how, ok = "학번·비밀번호", self.student_check(str(req.pop("id", "")), str(req.pop("password", "")))
            except checks.NotConfigured as exc:
                return {"ok": False, "message": str(exc)}
        words = " · ".join({"fails": "틀린 횟수", "alarm": "경보", "unblock": "기기 차단"}[w] for w in limits.WHAT if w in what)
        if not ok:
            gk.fail(*limits.CONSOLE)
            return {"ok": False, "miss": True}
        gk.passed(*limits.CONSOLE)
        limits.apply(what, a, gk)
        audit.add("제한 초기화", detail=f"{words} · {how} · 서버 PC")
        return {"ok": True}


# ---------------------------------------------------------------------------
# 정규화 — 정상 웹은 만들 수 없는 것만 '확실' 로 봄(그 밖은 400)
# ---------------------------------------------------------------------------
def _normalize(req, *, split: bool) -> str:
    """문제가 있으면 사유(확실한 침해 신호), 없으면 빈 값."""
    if not isinstance(req, dict) or not set(req) <= web.FIELDS or any(k not in req for k in _REQUIRED):
        return "fields"
    method, target, ip, cookie, body = (req[k] for k in _REQUIRED)
    if method not in ("GET", "POST") or not all(isinstance(v, str) for v in (target, ip, cookie, body)):
        return "types"
    if web.normalize_target(target) != target:
        return "target"
    if web.normalize_cookie(cookie) != cookie:
        return "cookie"
    try:
        if tcptable._canon(ip) != ip:
            return "ip_form"
    except ValueError:
        return "ip_form"
    if split and not checks.in_tailnet(ip):
        return "ip_range"
    if method == "GET" and body:
        return "body_on_get"
    if body and not web.json_depth_ok(body):
        return "body"
    if split or "port" in req or "local" in req:
        port, local = req.get("port"), req.get("local")
        if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
            return "port"
        if not isinstance(local, str) or local.count(":") < 1:
            return "local"
    return ""


def _brief(req) -> str:
    """잠금 기록에 남길 요청 요약(본문·쿠키 없음)."""
    if not isinstance(req, dict):
        return type(req).__name__
    t = req.get("target")
    return json.dumps({"method": req.get("method"), "target": t[:200] if isinstance(t, str) else repr(t)[:80],
                       "ip": req.get("ip"), "port": req.get("port"), "keys": sorted(map(str, req))[:12]},
                      ensure_ascii=False)


def _locked(target) -> Reply:
    msg = ("관리 서버가 잠겨 있습니다. 여기에 비밀번호나 코드를 넣지 마세요. "
           "서버 PC에서 scripts\\admin_unlock.bat 을 실행해야 풀립니다.")
    if isinstance(target, str) and target.startswith("/api/"):
        return _json(503, {"error": "lockdown", "message": msg})
    return Reply(503, msg.encode("utf-8"), _TEXT)


def canonical(x):
    """승인 digest 용 정규형: 문자열은 NFC + 앞뒤 공백 제거, 사전은 키 정렬."""
    if isinstance(x, str):
        return unicodedata.normalize("NFC", x).strip()
    if isinstance(x, dict):
        return {str(k): canonical(x[k]) for k in sorted(x, key=str)}
    if isinstance(x, list):
        return [canonical(v) for v in x]
    return x


def digest_of(path: str, data: dict, *, sid: str, device: str) -> str:
    blob = json.dumps({"path": path, "args": canonical(data), "sid": sid, "device": device},
                      sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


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
        self.ref = ""                                   # 승인을 쓴 요청이면 시도와 결과를 잇는 값

    # -- 세션 · 기기 -----------------------------------------------------------
    def _session(self, *, touch: bool = True):
        return self.gk.session(self.cookie or None, self.ip, touch=touch)

    def _new(self, s) -> str:
        """세션이 새로 생겼으면 보낼 쿠키 값."""
        return s.sid if s.sid != self.cookie else ""

    def _device(self, s, *, fresh: bool = False) -> checks.DeviceResult:
        d = self.core.device_check(self.ip, fresh)
        if d.ok and self.core.alarm.blocked(self.ip, d.name):
            d = checks.DeviceResult(False, self.ip, reason="blocked")
        self.gk.set_device(s, d.ok, d.name)
        return d

    def _step(self, s) -> str:
        """세션의 단계. 경보 중이면 세 게이트를 지났어도 인증 앱 코드를 넣어야 done."""
        a = self.core.alarm
        return "totp" if s.step == "done" and a.on and s.cleared != a.id else s.step

    def _state(self, s, device: checks.DeviceResult) -> Reply:
        out = s.public(server=self.core.label, device=device.public())
        out["step"] = self._step(s)
        if out["step"] == "totp":
            p = self.core.alarm.public()
            out["alarm"] = {"why": p["why"], "at": p["at"], "totp": p["totp"]}
        return _json(200, out, cookie=self._new(s))

    def _missed(self, gate: str, *, key: str = "") -> tuple[int, int]:
        """틀림 기록 → (남은 기회, 잠금 초). 짧은 시간에 여러 곳에서 많이 틀리면 경보."""
        got = self.gk.fail(key or self.ip, gate)
        if self.core.alarm.note("fail"):
            self.core.ring(f"10분 안에 {AL.FAIL_MAX}번 이상 틀림")
        return got

    def _totp(self, code, what: str, who: dict) -> Reply | None:
        """인증 앱 코드 확인. 맞으면 None, 아니면 거절 답. 실패는 모든 기기를 합쳐서 셉니다."""
        a, audit = self.core.alarm, self.core.audit
        if not a.configured():
            return _json(409, {"error": "no_totp", "message": "인증 앱이 등록돼 있지 않습니다. " + AL.SETUP_HINT})
        wait = self.gk.locked("*", "totp")
        if wait:
            return _json(423, {"retry_after": wait})
        if a.verify(str(code).strip().replace(" ", "")):
            self.gk.passed("*", "totp")
            return None
        left, lock = self._missed("totp", key="*")
        audit.add("인증 앱 코드", ok=False, detail=f"{'잠김' if lock else '틀림'} · {what}", **who)
        return _json(423, {"retry_after": lock}) if lock else _json(
            422, {"error": "totp", "left": left, "message": f"코드가 맞지 않거나 이미 쓴 코드입니다. 새 코드가 나오면 다시 "
                                                             f"넣으세요. {left}번 더 틀리면 잠깁니다."})

    def _enter(self, *, touch: bool = True):
        """요청마다 기기와 게이트를 다시 확인 → (세션, 기기, None) 또는 (_, _, 거절 답)."""
        s = self._session(touch=touch)
        d = self._device(s)
        ok = d.ok and self._step(s) == "done"
        return s, d, None if ok else _json(401, {"error": "gate"}, cookie=self._new(s))

    # -- 화면 -----------------------------------------------------------------
    def page(self, path: str) -> Reply:
        s = self._session()
        d = self._device(s)
        new = self._new(s)
        if not d.ok or self._step(s) != "done":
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
                           "timetable_error": tt_error, "alarm": c.alarm.public(),
                           "sessions": self.gk.active(s), "events": c.audit.recent(), "seal": c.audit.public()})

    # -- 동작 -----------------------------------------------------------------
    def post(self, path: str, data: dict, rule: int) -> Reply:
        s, d, no = self._enter()
        if no:
            return no
        c, who = self.core, {"device": d.name, "ip": self.ip}
        try:
            if rule in (APPROVED, BY_ACTION):
                no = self._need_approval(s, d, path, data, rule)
                if no:
                    return no
            if path == "/api/control/lock":
                c.lockdown("user_lock", f"{d.name} ({self.ip})")
                return _json(200, {"locked": True})
            if rule == CONTROL:
                return self._control(s, data, who)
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
                c.alfred.run(str(data.get("action", "")), data.get("opts", {}), **who, ref=self.ref)
                return _json(202, c.alfred.state(1 << 60))
            saved = c.timetable.write(data)
            c.audit.add("시간표 저장", detail=f"수업 {len(saved['courses'])}개", **who, ref=self.ref)
            return _json(200, saved)
        except apps.AppError as exc:
            if self.ref:
                c.audit.add("승인된 작업", ok=False, detail=f"하지 못함 · {exc.message}", **who, ref=self.ref)
            return _app_error(exc)

    def _describe(self, path: str, data: dict, rule: int) -> str | None:
        """승인이 필요하면 사람이 읽을 요약, 아니면 None. 틀린 요청은 여기서 AppError(승인을 묻기 전에)."""
        if rule == BY_ACTION:
            action, opts = str(data.get("action", "")), data.get("opts", {})
            self.core.alfred.validate(action, opts)
            if not apps.needs_approval(action, opts):
                return None
            extra = [f"{k}={opts[k]}" for k in ("minutes", "dry_run") if k in opts]
            return apps.TITLES[action] + (f" ({', '.join(extra)})" if extra else "")
        tt = apps.parse_timetable(data)
        return f"시간표 저장 — 수업 {len(tt.courses)}개 · 휴일 {len(tt.holidays)}개"

    def _need_approval(self, s, d, path: str, data: dict, rule: int) -> Reply | None:
        """승인이 필요한데 이 작업에 대한 승인이 없으면 거절 답. 승인은 이 작업 내용(digest) 한 번에만 쓰입니다."""
        summary = self._describe(path, data, rule)
        if summary is None:
            return None
        digest = digest_of(path, data, sid=s.sid, device=d.name)
        if self.gk.consume(s, digest):                  # 하기 전에 시도를 봉인. 결과(같은 ref)가 없으면 점검에서 드러남
            self.ref = secrets.token_hex(8)
            self.core.audit.add("승인된 작업", device=d.name, ip=self.ip, detail=f"시도 · {summary}", ref=self.ref)
            return None
        s.wants, s.wants_digest = summary, digest       # 이미 받은 승인(다른 작업 것)은 그대로 — 그 작업에만 쓰임
        return _json(403, {"error": "approve", "summary": summary, "check": digest[:8],
                           "totp": self.core.alarm.configured(), "alarm": self.core.alarm.on})

    def _control(self, s, data: dict, who: dict) -> Reply:
        """통제권: 요청마다 새 코드 하나. 무엇을 할지 먼저 확인하고 코드를 씁니다(형식 오류로 코드를 날리지 않게)."""
        c, a, action = self.core, self.core.alarm, data.get("action")
        ip, name = data.get("ip", ""), data.get("device", "")
        if action not in ("clear", "block", "unblock") or not isinstance(ip, str) or not isinstance(name, str) \
                or (action != "clear" and not checks.in_tailnet(ip)) or len(name) > 100:
            return _json(400, {"error": "bad_request", "message": "요청 형식이 올바르지 않습니다."})
        if action == "block" and (ip == self.ip or name == s.device_name):
            return _json(409, {"error": "self", "message": "지금 쓰는 기기는 차단할 수 없습니다."})
        title = {"clear": "경보 해제", "block": "기기 차단", "unblock": "기기 차단 해제"}[action]
        no = self._totp(data.get("code", ""), title, who)
        if no:
            return no
        if action == "clear":
            a.clear()
        elif action == "block":
            a.block(ip, name)
            self.gk.drop_device(ip, name)
        else:
            a.unblock(ip)
        c.audit.add(title, detail=("인증 앱" if action == "clear" else f"{name or ip} · 인증 앱"), **who)
        return _json(200, {"alarm": a.public()})

    def _approve(self, path: str, s, data: dict, who: dict) -> Reply:
        gk, approval, audit, split = self.gk, self.core.approval, self.core.audit, self.core.split
        if path == "/api/approve/totp":
            if not s.wants_digest:
                return _json(409, {"error": "nothing", "message": "승인이 필요한 작업을 먼저 누르세요."})
            no = self._totp(data.get("code", ""), "승인", who)
            if no:
                return no
            gk.approve(s)
            s.token_open = False
            audit.add("인증 앱 코드", detail=f"{s.wants} 승인", **who)
            return _json(200, {"approved": gk.approved(s)})
        if self.core.alarm.on:                           # 경보 중에는 다른 승인 방법을 믿지 않음
            return _json(409, {"error": "totp_only", "message": "경보 중에는 인증 앱 코드로만 승인할 수 있습니다."})
        wait = gk.locked(self.ip, "approve")
        if wait:
            return _json(423, {"retry_after": wait})
        if path == "/api/approve/request":               # 무엇을 하려는지는 서버가 막은 작업에서 가져옴
            if not s.wants_digest:
                return _json(409, {"error": "nothing", "message": "승인이 필요한 작업을 먼저 누르세요."})
            what = f"{s.wants} · 확인값 {s.wants_digest[:8]}"
            try:
                sent = approval.send(s.sid, what=what, **who)
            except ReportError as exc:
                audit.add("승인 코드", ok=False, detail="보내지 못함", **who)
                # 소유자 토큰은 마지막 수단: 인증 앱이 없고 GitHub 코드도 못 보냈을 때만(분리 모드는 서버 PC 콘솔에서)
                last = approval.configured() and not self.core.alarm.configured()
                s.token_open = last and not split
                return _json(502, {"error": "report", "message": str(exc), "token": s.token_open,
                                   "console": split and last, "totp": self.core.alarm.configured(),
                                   "owner": approval.owner, "repo": approval.repo, "check": s.wants_digest[:8]})
            s.token_open = False
            audit.add("승인 코드", detail=f"보냄 · {s.wants}", **who)
            return _json(200, {**sent, "check": s.wants_digest[:8]})
        if path == "/api/approve/token":
            if not s.token_open or not s.wants_digest or self.core.alarm.configured():
                return _json(409, {"error": "closed", "message": "승인 코드를 먼저 요청하세요. 토큰은 코드를 "
                                   "올리지 못했을 때만 받습니다."})
            tok = str(data.get("token", "")).strip()
            try:
                who_is = self.core.token_check(tok, approval.owner, approval.repo)
            except owner_token.TokenError as exc:
                audit.add("소유자 토큰", ok=False, detail="확인 실패", **who)
                _left, lock = self._missed("approve") if exc.counts else (0, 0)
                tok = ""
                if lock:
                    return _json(423, {"retry_after": lock, "alive": exc.alive})
                return _json(422, {"error": "token", "message": str(exc), "alive": exc.alive})
            finally:
                data.clear()                             # 토큰을 더 들고 있지 않음
            gk.passed(self.ip, "approve")
            s.token_open = False
            try:                                         # 인증에 쓴 토큰은 바로 자동 폐기
                revoked = self.core.token_revoke(tok)
            finally:
                tok = ""
            gk.approve(s)                                # 폐기를 기다린 시간이 승인 시간에서 빠지지 않게 마지막에
            word = {owner_token.REVOKED: "자동 폐기됨", owner_token.REQUESTED: "폐기 요청됨"}.get(revoked, "폐기 실패")
            audit.add("소유자 토큰", detail=f"{who_is.login} 확인 · {s.wants} 승인 · {word}", **who)
            return _json(200, {"approved": gk.approved(s), "login": who_is.login, "expires": who_is.expires,
                               "revoked": revoked})
        if not approval.waiting(s.sid):
            return _json(410, {"error": "expired"})
        if not approval.check(s.sid, str(data.get("code", ""))):
            left, lock = self._missed("approve")
            audit.add("승인 코드", ok=False, detail="잠김" if lock else "틀림", **who)
            return _json(423, {"retry_after": lock}) if lock else _json(401, {"left": left})
        gk.passed(self.ip, "approve")
        gk.approve(s)
        audit.add("승인 코드", detail=f"{s.wants} 승인", **who)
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
        if path == "/api/gate/totp":
            if self._step(s) != "totp":
                return _json(409, {"error": "order", "step": self._step(s)}, cookie=new)
            no = self._totp(data.get("code", ""), "경보 중 접속", {"device": d.name, "ip": self.ip})
            if no:
                return no
            s.cleared = self.core.alarm.id
            s = gk.rotate(s)
            audit.add("접속", device=d.name, ip=self.ip, detail="경보 중 · 인증 앱")
            return self._state(s, d)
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
            left, lock = self._missed(gate)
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


def make_conn_check(host: str, port: int, expected_exe: str, *,
                    owner: Callable[..., int | None] = tcptable.owner,
                    path_of: Callable[[int], str] = tcptable.process_path) -> ConnCheck:
    """분리 모드: 웹이 말한 (접속 IP:포트 → 웹 수신 주소)가 Windows 연결표에 있고, 그 연결의 주인이 통로로
    붙은 웹 프로세스이며, 그 프로세스가 설치한 python.exe 인지. 문제가 있으면 사유."""
    want_local = f"{host}:{port}"
    warned = {"path": False}

    def check(req: dict, peer_pid: int | None) -> str | None:
        if req.get("local") != want_local:
            return "local_mismatch"
        if req.get("ip") == host:                      # 웹이 자기 서버에 붙어 '서버 PC' 인 척하는 길을 막음(거절만)
            return "self_ip"
        if peer_pid is None:
            return "peer_unknown"
        pid = owner(host, port, req["ip"], req["port"])
        if pid is None:
            return "ip_not_connected"
        if pid != peer_pid:
            return "conn_not_web"
        path = path_of(peer_pid)
        if not path:                                   # 읽지 못하면 잠그지 않음(오탐으로 잠그는 방해를 막음)
            if not warned["path"]:
                log.warning("웹 프로세스(PID %s)의 실행 파일을 읽지 못했습니다 — 경로 확인은 건너뜀", peer_pid)
                warned["path"] = True
            return None
        if expected_exe and Path(path).resolve() != Path(expected_exe).resolve():
            return "peer_not_web"
        return None
    return check
