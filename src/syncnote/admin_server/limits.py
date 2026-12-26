"""틀린 횟수 때문에 막힌 것을 한 모양으로 보고 되돌리기(서버 PC 의 admin_unlock.bat, 잠겨 있지 않을 때).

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


def maintain(req: dict, alarm: Alarm, gk: Gatekeeper, audit: Audit, student: Callable[[str, str], bool]) -> dict:
    """떠 있는 서버가 할 일. 창(admin_unlock.bat)이 한 말을 믿지 않고 여기서 다시 확인함."""
    what = req.get("what")
    if not isinstance(what, list) or not what or not all(w in WHAT for w in what):
        return {"ok": False, "message": "모르는 항목"}
    wait = gk.locked(*CONSOLE)
    if wait:
        return {"ok": False, "message": f"여러 번 틀려 막혀 있습니다. {wait // 60 + 1}분 뒤에 다시 하세요."}
    if alarm.configured():
        how, ok = "인증 앱", alarm.verify(str(req.pop("code", "")))
    elif APP_ONLY & set(what):
        return {"ok": False, "message": "인증 앱 코드로만 할 수 있습니다. " + SETUP_HINT}
    else:
        try:
            how, ok = "학번·비밀번호", student(str(req.pop("id", "")), str(req.pop("password", "")))
        except checks.NotConfigured as exc:
            return {"ok": False, "message": str(exc)}
    if not ok:
        gk.fail(*CONSOLE)
        return {"ok": False, "miss": True}
    gk.passed(*CONSOLE)
    words = " · ".join({"fails": "틀린 횟수", "alarm": "경보", "unblock": "기기 차단"}[w] for w in WHAT if w in what)
    apply(what, alarm, gk)
    audit.add("제한 초기화", detail=f"{words} · {how} · 서버 PC")
    return {"ok": True}
