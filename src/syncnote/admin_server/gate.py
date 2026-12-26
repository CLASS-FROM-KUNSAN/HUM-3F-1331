"""관리 서버 3중 게이트의 상태 기계(순수 — 네트워크·Qt 없음).

단계: device(이 기기, 자동) → student(학번·비밀번호) → pc(Windows 계정) → done.
단계 판단은 서버 세션이 합니다 — 화면(gate.js)을 고쳐도 문은 열리지 않습니다.

- 세션은 접속 IP 에 묶입니다(다른 IP 에서 같은 쿠키를 쓰면 새 세션). 기기가 바뀌면 처음부터.
- 유휴 30분(설정)·절대 8시간이 지나면 끝.
- 실패 제한: IP·게이트별 5번 틀리면 5분 잠금, 다시 잠길 때마다 두 배(최대 1시간). 통과하면 그 게이트 기록을 지움.
"""

from __future__ import annotations

import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

STEPS = ("device", "student", "pc", "done")
MAX_FAILS = 5
LOCK_SEC = 300
LOCK_MAX_SEC = 3600
ABSOLUTE_SEC = 8 * 3600
APPROVE_SEC = 10 * 60         # 승인한 작업 하나를 다시 보낼 수 있는 시간(그 작업 한 번만, 다른 작업은 다시 승인)
# 전역 실패 상한 — 웹이 말하는 IP 를 바꿔 가며 대입해도 이 수를 넘지 못함(어느 IP 든 합쳐서, 10분 창)
GLOBAL_WINDOW = 10 * 60
GLOBAL_CAP = {"student": 20, "pc": 20, "approve": 10}


@dataclass
class Session:
    sid: str
    ip: str
    created: float
    seen: float
    step: str = "device"
    device_name: str = ""
    student: str = ""
    pc_user: str = ""
    approved_until: float = 0.0     # grant 가 유효한 때까지
    cleared: str = ""               # 인증 앱 코드로 통과한 경보의 번호
    grant: str = ""                 # 승인된 작업의 digest(한 번 쓰면 지움)
    token_open: bool = False        # 코드를 못 올려 소유자 토큰 확인이 열렸나
    wants: str = ""                 # 승인 때문에 막힌 마지막 작업의 요약(코드 요청에 적음)
    wants_digest: str = ""          # 그 작업의 digest

    def public(self, *, server: str, device: dict) -> dict:
        """화면에 주는 상태(gate.js 계약). 비밀번호·쿠키 값은 넣지 않음."""
        return {"server": server, "step": self.step, "device": device,
                "student": self.student if self.step in ("pc", "done") else "",
                "pc_user": self.pc_user if self.step == "done" else ""}


@dataclass
class _Fails:
    count: int = 0
    locks: int = 0
    until: float = 0.0


@dataclass
class Gatekeeper:
    idle_sec: float = 30 * 60
    now: Callable[[], float] = time.time
    _sessions: dict[str, Session] = field(default_factory=dict)
    _fails: dict[tuple[str, str], _Fails] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _global: dict[str, list[float]] = field(default_factory=dict)
    on_global_lock: Callable[[str], None] | None = None     # 전역 상한에 처음 닿을 때(경보)

    # -- 세션 ---------------------------------------------------------------
    def session(self, sid: str | None, ip: str, *, touch: bool = True) -> Session:
        """쿠키(sid)와 접속 IP 로 세션을 찾거나 새로 만듦. 만료·IP 불일치면 새 세션.

        touch=False: 화면이 스스로 하는 새로고침 — 유휴 시간을 되돌리지 않음(켜 둔 탭이 세션을 살려 두지 않게)."""
        t = self.now()
        with self._lock:
            s = self._sessions.get(sid or "")
            if s is not None and (s.ip != ip or t - s.seen > self.idle_sec or t - s.created > ABSOLUTE_SEC):
                self._sessions.pop(s.sid, None)
                s = None
            if s is None:
                s = Session(sid=secrets.token_urlsafe(32), ip=ip, created=t, seen=t)
                self._sessions[s.sid] = s
            if touch:
                s.seen = t
            # 오래된 세션 청소(메모리만 씀)
            for k in [k for k, v in self._sessions.items() if t - v.seen > self.idle_sec]:
                self._sessions.pop(k, None)
            return s

    def logout(self, s: Session) -> Session:
        with self._lock:
            self._sessions.pop(s.sid, None)
        return self.session(None, s.ip)

    def set_device(self, s: Session, ok: bool, name: str) -> None:
        """기기 게이트 결과 반영. 기기가 바뀌었거나 실패면 처음부터."""
        with self._lock:
            if not ok:
                s.step, s.device_name, s.student, s.pc_user = "device", "", "", ""
                s.approved_until, s.grant, s.token_open, s.wants, s.wants_digest = 0.0, "", False, "", ""
                s.cleared = ""
                return
            if s.device_name and s.device_name != name:
                s.student, s.pc_user, s.approved_until, s.grant = "", "", 0.0, ""
                s.token_open, s.wants, s.wants_digest, s.cleared = False, "", "", ""
                s.step = "device"
            s.device_name = name
            if s.step == "device":
                s.step = "student"

    def rotate(self, s: Session) -> Session:
        """게이트를 다 통과하면 쿠키 값을 새로(세션 고정 공격 방지)."""
        with self._lock:
            self._sessions.pop(s.sid, None)
            s.sid = secrets.token_urlsafe(32)
            self._sessions[s.sid] = s
        return s

    # -- 승인(위험한 작업 앞의 재확인) ------------------------------------------
    def approve(self, s: Session, digest: str = "") -> None:
        """작업 하나(digest)를 승인. 그 작업을 한 번 보내면 끝나고, APPROVE_SEC 이 지나도 끝."""
        s.grant, s.approved_until = digest or s.wants_digest, self.now() + APPROVE_SEC

    def approved(self, s: Session) -> int:
        """승인이 남은 초(없으면 0)."""
        return max(0, int(s.approved_until - self.now())) if s.grant or not s.wants_digest else 0

    def consume(self, s: Session, digest: str) -> bool:
        """이 작업이 승인된 바로 그 작업이면 승인을 쓰고 True(한 번만)."""
        with self._lock:
            if s.grant and s.grant == digest and self.now() < s.approved_until:
                s.grant, s.approved_until = "", 0.0
                return True
            return False

    def pending(self) -> list[Session]:
        """승인을 기다리는 세션(서버 PC 콘솔의 소유자 토큰 확인이 고를 수 있는 것)."""
        with self._lock:
            return [s for s in self._sessions.values() if s.step == "done" and s.wants_digest and not s.grant]

    def find(self, prefix: str) -> Session | None:
        """세션 ID 앞부분(8자 이상)으로 하나만 맞으면 그 세션."""
        if len(prefix) < 8:
            return None
        with self._lock:
            hits = [s for k, s in self._sessions.items() if k.startswith(prefix)]
        return hits[0] if len(hits) == 1 else None

    def revoke_all(self) -> int:
        """모든 세션 끊기(잠금·원격 명령)."""
        with self._lock:
            n = len(self._sessions)
            self._sessions.clear()
            return n

    def end_grants(self) -> None:
        """남은 승인을 모두 거둠(경보)."""
        with self._lock:
            for s in self._sessions.values():
                s.grant, s.approved_until, s.token_open = "", 0.0, False

    def drop_device(self, ip: str, name: str) -> int:
        with self._lock:
            gone = [k for k, s in self._sessions.items() if s.ip == ip or (name and s.device_name == name)]
            for k in gone:
                self._sessions.pop(k, None)
            return len(gone)

    # -- 접속 중인 기기 ---------------------------------------------------------
    def _entered(self) -> list[Session]:
        """게이트를 모두 지난, 아직 끝나지 않은 접속(잠금을 쥔 채로 부름)."""
        t = self.now()
        return [s for s in self._sessions.values()
                if s.step == "done" and t - s.seen <= self.idle_sec and t - s.created <= ABSOLUTE_SEC]

    def active(self, me: Session) -> list[dict]:
        with self._lock:
            return [{"device": s.device_name, "ip": s.ip, "user": s.pc_user, "since": int(s.created),
                     "me": s is me} for s in sorted(self._entered(), key=lambda s: (s is not me, -s.created))]

    def listing(self) -> list[dict]:
        """서버 PC 창에 보여 줄 접속. 쿠키 값은 고르는 데 쓸 앞 8자만."""
        with self._lock:
            return [{"id": s.sid[:8], "device": s.device_name, "ip": s.ip, "user": s.pc_user, "since": int(s.created)}
                    for s in sorted(self._entered(), key=lambda s: -s.created)]

    def drop(self, ids: list[str]) -> list[Session]:
        """앞 8자로 고른 접속을 끊음."""
        with self._lock:
            gone = [s for s in self._entered() if s.sid[:8] in ids]
            for s in gone:
                self._sessions.pop(s.sid, None)
            return gone

    def revoke_others(self, me: Session) -> int:
        with self._lock:
            gone = [k for k, s in self._sessions.items() if s is not me and s.step != "device"]
            n = sum(self._sessions[k].step == "done" for k in gone)
            for k in gone:
                self._sessions.pop(k, None)
            return n

    # -- 실패 제한 -----------------------------------------------------------
    def locked(self, ip: str, gate: str) -> int:
        """잠겨 있으면 남은 초, 아니면 0. IP 별 잠금과 전역 상한 중 긴 쪽."""
        f = self._fails.get((ip, gate))
        own = max(0, int(f.until - self.now() + 0.999)) if f is not None else 0
        return max(own, self.global_locked(gate))

    def global_locked(self, gate: str) -> int:
        cap = GLOBAL_CAP.get(gate)
        if not cap:
            return 0
        t = self.now()
        with self._lock:
            hits = [x for x in self._global.get(gate, []) if t - x < GLOBAL_WINDOW]
            self._global[gate] = hits
            if len(hits) < cap:
                return 0
            return max(1, int(hits[-cap] + GLOBAL_WINDOW - t + 0.999))

    def fail(self, ip: str, gate: str) -> tuple[int, int]:
        """틀림 기록 → (남은 기회, 잠금 초). 잠기면 (0, 초)."""
        with self._lock:
            hits = self._global.setdefault(gate, [])
            hits.append(self.now())
            first_cap = len([x for x in hits if self.now() - x < GLOBAL_WINDOW]) == GLOBAL_CAP.get(gate, -1)
            f = self._fails.setdefault((ip, gate), _Fails())
            f.count += 1
            if first_cap and self.on_global_lock is not None:
                threading.Thread(target=self.on_global_lock, args=(gate,), daemon=True).start()
            if f.count >= MAX_FAILS:
                f.locks += 1
                sec = min(LOCK_MAX_SEC, LOCK_SEC * (2 ** (f.locks - 1)))
                f.until = self.now() + sec
                f.count = 0
                return 0, sec
            return MAX_FAILS - f.count, 0

    def passed(self, ip: str, gate: str) -> None:
        with self._lock:
            self._fails.pop((ip, gate), None)

    def limits(self, *, skip: tuple[str, str] | None = None) -> list[dict]:
        """남아 있는 틀린 횟수·막힘(서버 PC 창에 보여 줄 것). 합계는 ip 가 '*'."""
        t = self.now()
        with self._lock:
            out = [{"gate": g, "ip": ip, "count": f.count or (MAX_FAILS if f.until > t else 0),
                    "wait": max(0, int(f.until - t + 0.999))} for (ip, g), f in self._fails.items()
                   if (ip, g) != skip and (f.count or f.until > t or f.locks)]
        for g in GLOBAL_CAP:
            wait = self.global_locked(g)
            n = len(self._global.get(g, []))
            if n:
                out.append({"gate": g, "ip": "*", "count": n, "wait": wait})
        return out

    def reset_fails(self, *, keep: tuple[str, str] | None = None) -> None:
        with self._lock:
            self._fails = {k: v for k, v in self._fails.items() if k == keep}
            self._global.clear()

    # -- 단계 진행 ------------------------------------------------------------
    def advance(self, s: Session, gate: str, *, who: str) -> None:
        """gate 통과. 호출 전에 s.step == gate 인지 확인할 것(order_ok)."""
        with self._lock:
            if gate == "student":
                s.student, s.step = who, "pc"
            elif gate == "pc":
                s.pc_user, s.step = who, "done"

    @staticmethod
    def order_ok(s: Session, gate: str) -> bool:
        return s.step == gate
