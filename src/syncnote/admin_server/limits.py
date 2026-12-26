"""서버 PC 의 admin_unlock.bat 이 시키는 일의 서버 쪽: 막힌 것 되돌리기(아래 표) · 접속 끊기 · 경보 켜기 · 기기 허용과 차단.

관리 서버와 중계(stream/gate.py)가 같이 씁니다. 상태는 서버마다 따로이고, 확인도 서버마다 스스로 합니다.

| 무엇(what) | 되돌리는 것 | 확인 |
|---|---|---|
| fails | 기기별·전체 틀린 횟수와 막힘(학번·PC 계정·승인·인증 앱), 경보까지 센 횟수 | 인증 앱. 없으면 학번·비밀번호 |
| alarm | 경보 | 인증 앱만 |
| unblock | 차단한 기기 | 인증 앱만 |

되돌리지 않는 것: 이 창에서 틀린 횟수와 보안 질문을 틀린 횟수(되돌리면 대입을 막는 뜻이 없어짐), 침해 잠금, Windows 가 스스로
건 계정 잠금, 녹화·업로드의 재시도 간격(비밀번호와 상관없음).
"""

from __future__ import annotations

from collections.abc import Callable

from . import checks
from .alarm import FAIL_MAX, SETUP_HINT, Alarm
from .audit import Audit
from .gate import Gatekeeper

WHAT = ("fails", "alarm", "unblock")
APP_ONLY = frozenset(("alarm", "unblock"))
GATES = {"student": "학번", "pc": "PC 계정", "approve": "승인 코드", "totp": "인증 앱 코드"}
CONSOLE = ("@console", "console")          # 이 창에서 틀린 횟수(본체 쪽). 되돌리지 않음


def view(alarm: Alarm, gk: Gatekeeper | None) -> dict:
    rows = gk.limits(skip=CONSOLE) if gk is not None else []
    p = alarm.public()
    return {"fails": rows, "seen": alarm.seen("fail"), "alarm": {k: p[k] for k in ("on", "why", "at")},
            "blocked": p["blocked"], "totp": p["totp"]}


def todo(v: dict) -> list[str]:
    """되돌릴 것이 있는 항목만."""
    return [w for w, has in (("fails", v["fails"] or v["seen"]), ("alarm", v["alarm"]["on"]), ("unblock", v["blocked"])) if has]


def lines(v: dict) -> dict[str, list[str]]:
    """사람이 읽을 말."""
    def row(r: dict) -> str:
        who = "모든 기기 합계" if r["ip"] == "*" else r["ip"]
        return f"{GATES.get(r['gate'], r['gate'])} · {who} · {r['count']}번 틀림" + (
            f" · {r['wait'] // 60 + 1}분 막힘" if r["wait"] else "")
    fails = [row(r) for r in v["fails"]]
    if v["seen"]:
        fails.append(f"경보까지 센 횟수 {v['seen']}/{FAIL_MAX}")
    return {"fails": fails, "alarm": [v["alarm"]["why"]] if v["alarm"]["on"] else [],
            "unblock": [f"{b.get('name') or '-'} ({b.get('ip')})" for b in v["blocked"]]}


def apply(what: list[str], alarm: Alarm, gk: Gatekeeper | None) -> None:
    if "fails" in what:
        if gk is not None:
            gk.reset_fails(keep=CONSOLE)
        alarm.forget()
    if "alarm" in what:
        alarm.clear()
    if "unblock" in what:
        for b in alarm.public()["blocked"]:
            alarm.unblock(b.get("ip", ""))


def prove(req: dict, alarm: Alarm, gk: Gatekeeper, student: Callable[[str, str], bool], *, app_only: bool) -> tuple[str, dict | None]:
    """창(admin_unlock.bat)이 넘긴 코드나 비밀번호를 서버가 스스로 확인 → (확인한 방법, 거절 답)."""
    wait = gk.locked(*CONSOLE)
    if wait:
        return "", {"ok": False, "message": f"여러 번 틀려 막혀 있습니다. {wait // 60 + 1}분 뒤에 다시 하세요."}
    if alarm.configured():
        how, ok = "인증 앱", alarm.verify(str(req.pop("code", "")))
    elif app_only:
        return "", {"ok": False, "message": "인증 앱 코드로만 할 수 있습니다. " + SETUP_HINT}
    else:
        try:
            how, ok = "학번·비밀번호", student(str(req.pop("id", "")), str(req.pop("password", "")))
        except checks.NotConfigured as exc:
            return "", {"ok": False, "message": str(exc)}
    if not ok:
        gk.fail(*CONSOLE)
        return "", {"ok": False, "miss": True}
    gk.passed(*CONSOLE)
    return how, None


def maintain(req: dict, alarm: Alarm, gk: Gatekeeper, audit: Audit, student: Callable[[str, str], bool]) -> dict:
    """막힌 것 되돌리기."""
    what = req.get("what")
    if not isinstance(what, list) or not what or not all(w in WHAT for w in what):
        return {"ok": False, "message": "모르는 항목"}
    how, no = prove(req, alarm, gk, student, app_only=bool(APP_ONLY & set(what)))
    if no:
        return no
    words = " · ".join({"fails": "틀린 횟수", "alarm": "경보", "unblock": "기기 차단"}[w] for w in WHAT if w in what)
    apply(what, alarm, gk)
    audit.add("제한 초기화", detail=f"{words} · {how} · 서버 PC")
    return {"ok": True}


def _names(x) -> list[str] | None:
    """기기 이름 목록. 모양이 틀리면 None."""
    if not isinstance(x, list) or len(x) > 200 or not all(isinstance(n, str) and n.strip() and len(n) <= 100 for n in x):
        return None
    return list(dict.fromkeys(n.strip() for n in x))


def _devices(req: dict, alarm: Alarm, gk: Gatekeeper, audit: Audit, student, allowed: list[str]) -> dict:
    """허용 기기와 차단. 문을 넓히거나 다른 기기를 막는 일이라 인증 앱 코드로만."""
    action, bad = req.get("action"), {"ok": False, "message": "기기를 잘못 골랐습니다."}
    names, picked = _names(req.get("names")), req.get("devices")
    if action == "allow":                                    # 빈 목록은 '모든 기기' 라는 뜻이라 따로 말해야만 받음
        if names is None or bool(names) == (req.get("all") is True):
            return bad
    elif action in ("block", "unblock"):
        if (not isinstance(picked, list) or not 0 < len(picked) <= 200
                or not all(isinstance(d, dict) and isinstance(d.get("ip"), str) and isinstance(d.get("name"), str)
                           and len(d["name"]) <= 100 for d in picked)
                or (action == "block" and not all(checks.in_tailnet(d["ip"]) for d in picked))):
            return bad
    else:
        return {"ok": False, "message": "모르는 항목"}
    how, no = prove(req, alarm, gk, student, app_only=True)
    if no:
        return no
    if action == "allow":
        allowed[:] = names                                   # 다음 요청부터(듣던 접속은 5초 안에) 이 목록으로 확인
        audit.add("허용 기기", detail=f"{', '.join(names) or '모든 기기'} · {how} · 서버 PC")
        return {"ok": True}
    for d in picked:
        if action == "block":
            alarm.block(d["ip"], d["name"])
            gk.drop_device(d["ip"], d["name"])
        else:
            alarm.unblock(d["ip"])
        audit.add("기기 차단" if action == "block" else "기기 차단 해제", detail=f"{d['name'] or d['ip']} · {how} · 서버 PC")
    return {"ok": True}


OPS = ("limits", "maintain", "drop", "ring", "devices")


def console(req: dict, *, alarm: Alarm, gk: Gatekeeper, audit: Audit, student: Callable[[str, str], bool],
            allowed: list[str]) -> dict:
    """서버 PC 창이 시키는 것(op 는 OPS). 두 서버가 같이 쓰고, 상태는 넘겨받은 그 서버 것만 고침.

    접속 끊기와 경보 켜기는 막는 쪽이라 코드를 묻지 않습니다(관리 화면의 '다른 접속 끊기' 와 같은 규칙)."""
    op = req.get("op")
    if op == "limits":
        return {"ok": True, **view(alarm, gk), "sessions": gk.listing()[:200], "allowed": list(allowed)}
    if op == "maintain":
        return maintain(req, alarm, gk, audit, student)
    if op == "devices":
        return _devices(req, alarm, gk, audit, student, allowed)
    if op == "drop":
        ids = req.get("ids")
        if not isinstance(ids, list) or not all(isinstance(i, str) and len(i) == 8 for i in ids):
            return {"ok": False, "message": "접속을 잘못 골랐습니다."}
        gone = gk.drop(ids)
        for s in gone:
            audit.add("접속 끊기", device=s.device_name, ip=s.ip, detail="서버 PC")
        return {"ok": True, "dropped": len(gone)}
    if op == "ring":
        if not alarm.configured():                           # 켜면 아무도 못 들어오고 끄지도 못함
            return {"ok": False, "message": "인증 앱이 없으면 경보를 켤 수 없습니다(끌 방법이 없음). " + SETUP_HINT}
        if alarm.ring("서버 PC 에서 직접 켬"):
            gk.end_grants()
            audit.add("경보", ok=False, detail="서버 PC 에서 직접 켬")
        return {"ok": True}
    return {"ok": False, "message": "모르는 명령"}
