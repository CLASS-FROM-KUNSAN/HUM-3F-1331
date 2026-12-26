"""admin_unlock.bat 의 관리 화면: 관리 서버와 중계의 접속 · 틀린 횟수 · 경보 · 활동 기록 · 허용 기기를 서버마다 따로.

여기서는 보여 주고 물어보기만 합니다. 확인과 실행은 떠 있는 서버가 스스로 합니다(limits.console).

| 하는 일 | 확인 |
|---|---|
| 보기, 접속 끊기, 경보 켜기, 기록 점검 | 없음(이 Windows 계정으로 이 창을 연 사람) |
| 틀린 횟수 지우기 | 인증 앱. 없으면 학번·비밀번호 |
| 경보 해제, 허용 기기 바꾸기, 차단·해제, 새 사슬 | 인증 앱만 |

활동 기록을 지우는 길은 없습니다. 지울 수 있으면 침입자가 자기 흔적을 지울 수 있습니다.
"""

from __future__ import annotations

import time
from pathlib import Path

from . import audit_check, enroll, limits, seal
from .local import bare

ITEMS = ("접속", "틀린 횟수", "경보", "활동 기록", "허용 기기")
SECTION = {"admin": "admin_server", "stream": "stream"}
FOLDER = {"admin": "admin_server", "stream": "stream"}
SHOW, SHOW_MORE = 15, 100


def save_allowed(path: Path, section: str, names: list[str]) -> None:
    """config.toml 의 그 줄만 고침(주석·다른 값은 그대로, 원본은 config.toml.bak)."""
    from .. import settings_schema
    from ..timetable.model import write_text

    raw = Path(path).read_bytes()
    key = f"{section}.allowed_devices"
    write_text(path, settings_schema.apply(settings_schema.decode(raw)[0], {key: names}, known={key}), original=raw)


def when(t) -> str:
    return time.strftime("%m-%d %H:%M", time.localtime(t))


def _who(name: str, ip: str) -> str:
    return seal.norm_text(f"{name} ({ip})" if name and ip else name or ip)     # 기기 이름에 섞인 제어 문자가 창을 바꾸지 않게


def _line(e: dict) -> str:
    who = _who(str(e["device"]), str(e["ip"]))
    return seal.norm_text(" · ".join(x for x in (f"{when(e['at'])}  {'' if e['ok'] else '[실패] '}{e['event']}", who, str(e["detail"])) if x))


class Menu:
    def __init__(self, u) -> None:                           # u: unlock.Unlocker
        self.u, self.say, self.ask = u, u.say, u.ask

    # -- 고르기 -----------------------------------------------------------------
    def _numbers(self, text: str, n: int) -> list[int] | None:
        """1..n 에서 여러 개(0 은 모두). Enter 나 틀린 번호면 None."""
        raw = bare(self.ask(f"{text} (여러 개는 1,2 처럼, 모두는 0, 돌아가려면 Enter): "))
        if not raw:
            return None
        got = {int(x) if x.isascii() and x.isdecimal() else -1 for x in raw.split(",")}
        if got == {0}:
            return list(range(n))
        if not got <= set(range(1, n + 1)):
            self.say("번호가 맞지 않습니다. 아무것도 바꾸지 않았습니다.")
            return None
        return sorted(x - 1 for x in got)

    def _send(self, s, req: dict, title: str) -> bool:
        """인증 앱 코드를 받아 그 서버에 시킴."""
        got = self.u.proof(app_only=True)
        if got is None:
            return False
        r = s.do({**got[0], **req})
        if r.get("ok"):
            self.u.tries.reset()
            return True
        if r.get("miss"):
            self.u._miss(got[1], title)
        else:
            self.say(f"{s.name}: {r.get('message', '서버가 거절했습니다.')}")
        return False

    def _call(self, s, req: dict) -> dict | None:
        """코드가 필요 없는 명령."""
        r = s.do(req)
        if r.get("ok"):
            return r
        self.say(f"{s.name}: {r.get('message', '서버가 거절했습니다.')}")
        return None

    # -- 첫 화면 ----------------------------------------------------------------
    def _state(self, s) -> str:
        if s.locked:
            return "침해 잠금 중(활동 기록만 볼 수 있음)"
        if s.old:
            return "예전 판이 떠 있음. 다시 켠 뒤 하세요(활동 기록만 볼 수 있음)"
        if not s.up:
            return "꺼져 있음" + (" 또는 토큰 방식(auth = \"token\")" if s.key == "stream" else "")
        return "켜져 있음"

    def _summary(self, s) -> list[str]:
        v, last = s.view, self._entries(s, 1)
        log = f"마지막 {_line(last[0])}" if last else "없음"
        if s.locked or s.old:
            return ["-", "-", "-", log, "-"]
        waits, n, blocked = sum(bool(r["wait"]) for r in v["fails"]), s.allowed, len(v["blocked"])
        return [f"{len(v['sessions'])}개" if s.up else "없음",
                (f"{len(v['fails'])}곳" + (f", 그중 {waits}곳 막힘" if waits else "") if v["fails"]
                 else f"경보까지 {v['seen']}/{limits.FAIL_MAX}" if v["seen"] else "없음"),
                f"울리는 중. {v['alarm']['why']}" if v["alarm"]["on"] else "꺼짐", log,
                ("설정을 읽을 수 없음" if n is None else f"{len(n)}대만" if n else "모든 기기") + (f" · 차단 {blocked}대" if blocked else "")]

    def run(self) -> int:
        rc = 0
        while True:
            sides = self.u._sides()
            can = any(limits.todo(s.view) for s in sides if s.usable)
            for k, s in enumerate(sides):
                self.say(f"\n[{s.name}] {self._state(s)}")
                for n, (item, text) in enumerate(zip(ITEMS, self._summary(s), strict=True), 1 + k * len(ITEMS)):
                    self.say(f"  {n:>2}. {item}: {text}")
            if can:
                self.say("\n   0. 막힌 것 한꺼번에 되돌리기(두 서버의 틀린 횟수·경보·차단에서 고름)")
            pick = bare(self.ask("\n볼 항목 번호(끝내려면 Enter): "))
            if not pick:
                return rc
            n = int(pick) if pick.isascii() and pick.isdecimal() else -1
            if n == 0 and can:
                rc = self.u.maintain("" if all(s.usable for s in sides) else next(s.key for s in sides if s.usable))
                continue
            if not 1 <= n <= len(sides) * len(ITEMS):
                self.say("번호가 맞지 않습니다.")
                continue
            k, i = divmod(n - 1, len(ITEMS))
            s = sides[k]
            self.say(f"\n[{s.name}] {ITEMS[i]}")
            if not s.usable and ITEMS[i] != "활동 기록":
                self.say(self._state(s))
                continue
            rc = (self.sessions, self.fails, self.alarm, self.log, self.devices)[i](s)

    # -- 접속 -------------------------------------------------------------------
    def sessions(self, s) -> int:
        rows = s.view.get("sessions") or []
        if not rows:
            self.say("들어와 있는 접속이 없습니다.")
            return 0
        for n, r in enumerate(rows, 1):
            self.say(f"  {n}. {_who(r['device'], r['ip'])} · Windows 계정 {seal.norm_text(r['user'])} · {when(r['since'])} 부터")
        got = self._numbers("끊을 번호", len(rows))
        if not got:
            return 0
        r = self._call(s, {"op": "drop", "ids": [rows[i]["id"] for i in got]})
        if r is None:
            return 1
        self.say(f"접속 {r['dropped']}개를 끊었습니다. 비밀번호를 알면 다시 들어올 수 있습니다. 막으려면 '허용 기기' 에서 차단하세요.")
        return 0

    # -- 틀린 횟수 · 경보 -----------------------------------------------------------
    def fails(self, s) -> int:
        rows = limits.lines(s.view)["fails"]
        if not rows:
            self.say("틀린 기록이 없습니다." if s.up else "꺼져 있어 없습니다. 켤 때 0 부터 셉니다.")
            return 0
        for r in rows:
            self.say(f"  {r}")
        return self.u.reset([(s, "fails")]) if enroll.yes(self.ask, "모두 지울까요?") else 0

    def alarm(self, s) -> int:
        a = s.view["alarm"]
        if a["on"]:
            self.say(f"  {when(a['at'])} 부터 울리는 중입니다. 이유: {a['why']}")
            self.say("  해제하기 전에 '접속' 과 '활동 기록' 에서 모르는 기기가 없는지 보세요.")
            return self.u.reset([(s, "alarm")]) if enroll.yes(self.ask, "해제할까요?") else 0
        self.say("  꺼져 있습니다. 켜면 들어와 있는 접속도 모두 인증 앱 코드를 다시 넣어야 합니다.")
        if not s.up or not enroll.yes(self.ask, "지금 켤까요?"):
            return 0
        if self._call(s, {"op": "ring"}) is None:
            return 1
        self.say("경보를 켰습니다.")
        return 0

    # -- 활동 기록 ----------------------------------------------------------------
    def _entries(self, s, n: int) -> list[dict]:
        try:
            return seal.tail_items(s.audit.chain, n)
        except OSError:
            return []

    def _show(self, rows: list[dict]) -> None:
        for e in rows or []:
            self.say(f"  {_line(e)}")
        if not rows:
            self.say("  없습니다.")

    def log(self, s) -> int:
        u = self.u
        self._show(self._entries(s, SHOW))
        while True:
            pick = bare(self.ask(f"1 최근 {SHOW_MORE}개 · 2 실패와 경보만 · 3 바뀌거나 빠진 것이 없는지 점검 (돌아가려면 Enter): "))
            if pick == "1":
                self._show(self._entries(s, SHOW_MORE))
            elif pick == "2":
                self._show([e for e in self._entries(s, 1000) if not e["ok"]][-SHOW_MORE:])
            elif pick == "3":
                return self._check(s, u)
            else:
                return 0

    def _check(self, s, u) -> int:
        def go(**kw) -> int:
            return audit_check.run(u.state, u.owner, u.repo, server=FOLDER[s.key], ask=self.ask, say=self.say,
                                   secret=u.secret, now=u.now, **kw)
        rc = go()
        if rc == 1 and not s.locked and enroll.yes(self.ask, "살펴봤으면 예전 기록을 보관하고 새로 시작할까요?"):
            return go(new_chain=True, tty=lambda: True)       # 창에서 직접 실행했는지는 admin-unlock 이 이미 봄
        return rc

    # -- 허용 기기 ----------------------------------------------------------------
    def devices(self, s) -> int:
        found, blocked, allowed = self.u.devices(), s.view["blocked"], s.allowed
        if allowed is None:
            self.say("  config.toml 의 allowed_devices 를 읽을 수 없습니다. 설정부터 고치세요.")
            return 1
        low = {a.strip().lower().rstrip(".") for a in allowed}

        def is_blocked(d) -> bool:
            return any(b.get("ip") in d.ips or (b.get("name") and b["name"] == d.name) for b in blocked)

        def is_allowed(d) -> bool:
            return not low or bool(low & {d.name.lower(), d.host_name.lower(), d.dns_name.lower()})
        self.say("  지금: " + (f"적어 둔 {len(allowed)}대만 들어올 수 있음" if allowed else "같은 Tailscale 망의 모든 기기가 들어올 수 있음")
                 + (". 차단은 허용보다 먼저입니다." if blocked else ""))
        if found is None:
            self.say("  Tailscale 이 꺼져 있어 기기 목록을 읽지 못했습니다. 모든 기기 허용과 차단 풀기만 할 수 있습니다.")
        for n, d in enumerate(found or [], 1):
            word = "차단" if is_blocked(d) else "허용" if is_allowed(d) else "허용 안 됨"
            self.say(f"  {n}. {_who(d.name, d.ips[0])} · {word}" + (" · 이 PC" if d.is_self else "" if d.online else " · 꺼져 있음"))
        here = {n for d in found or [] for n in (d.name.lower(), d.host_name.lower(), d.dns_name.lower())}
        gone = [a for a in allowed if a.strip().lower().rstrip(".") not in here]
        if gone and found is not None:
            self.say(f"  적혀 있지만 지금 망에 없는 이름: {seal.norm_text(', '.join(gone))}")
        pick = bare(self.ask("1 허용할 기기 고르기 · 2 모든 기기 허용 · 3 차단 · 4 차단 풀기 (돌아가려면 Enter): "))
        if pick == "1" and found:
            got = self._numbers("허용할 번호. 고르지 않은 기기는 못 들어옴", len(found))
            return self._allow(s, list(dict.fromkeys(found[i].name for i in got))) if got else 0
        if pick == "2":
            if not allowed:
                self.say("이미 모든 기기를 허용하고 있습니다.")
                return 0
            return self._allow(s, [])
        if pick == "3" and found:
            free = [d for d in found if not is_blocked(d)]
            return self._mark(s, "block", [{"ip": d.ips[0], "name": d.name} for d in free])
        if pick == "4":
            return self._mark(s, "unblock", [{"ip": str(b.get("ip") or ""), "name": str(b.get("name") or "")} for b in blocked])
        return 0

    def _allow(self, s, names: list[str]) -> int:
        if not self._send(s, {"op": "devices", "action": "allow", "names": names, "all": not names}, "허용 기기"):
            return 1
        try:
            self.u.save_allowed(SECTION[s.key], names)
        except (OSError, ValueError) as exc:
            self.say((f"떠 있는 {s.name}에는 적용했지만 " if s.up else "") + f"config.toml 에 적지 못했습니다({seal.norm_text(exc)}). "
                     f"[{SECTION[s.key]}] allowed_devices 를 직접 고치지 않으면 다음에 켤 때 예전 목록으로 돌아갑니다.")
            return 1
        self.say(f"{s.name}: " + (f"{', '.join(names)} 만 들어올 수 있습니다." if names else "모든 기기가 들어올 수 있습니다."))
        return 0

    def _mark(self, s, action: str, rows: list[dict]) -> int:
        word = "차단" if action == "block" else "차단 풀기"
        if not rows:
            self.say("차단할 기기가 없습니다." if action == "block" else "차단한 기기가 없습니다.")
            return 0
        for n, d in enumerate(rows, 1):
            self.say(f"  {n}. {_who(d['name'], d['ip'])}")
        got = self._numbers(f"{word} 번호", len(rows))
        if not got:
            return 0
        chosen = [rows[i] for i in got]
        if not self._send(s, {"op": "devices", "action": action, "devices": chosen}, "기기 " + word):
            return 1
        self.say(f"{s.name}: {', '.join(_who(d['name'], d['ip']) for d in chosen)} — {'차단했습니다.' if action == 'block' else '차단을 풀었습니다.'}")
        return 0
