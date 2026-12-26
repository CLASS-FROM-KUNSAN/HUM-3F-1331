"""관리 서버 게이트의 세 가지 확인 — 기기(Tailscale), 학번(저장된 eClass 값), Windows 계정.

비밀번호는 여기서 비교만 하고 어디에도 남기지 않습니다(로그·예외 메시지 포함).
"""

from __future__ import annotations

import hmac
import ipaddress
import os
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..logging_setup import get as get_logger

log = get_logger("admin_server.checks")

TAILNET_V4 = ipaddress.ip_network("100.64.0.0/10")
TAILNET_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")


# ---------------------------------------------------------------------------
# ① 이 기기 — 접속 IP 를 서버 PC 의 Tailscale 기기 목록과 맞춤(입력 없음)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class DeviceResult:
    ok: bool
    ip: str
    name: str = ""
    reason: str = ""          # not_tailnet | unknown_device | tailscale_down | blocked

    def public(self) -> dict:
        d = {"ok": self.ok, "ip": self.ip}
        if self.ok:
            d["name"] = self.name
        else:
            d["reason"] = self.reason
        return d


def in_tailnet(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    return a in (TAILNET_V4 if a.version == 4 else TAILNET_V6)


class DeviceList:
    """tailscale status 의 Self + Peer 를 30초 캐시."""

    TTL = 30.0

    def __init__(self, load: Callable[[], list] | None = None, now: Callable[[], float] = time.time) -> None:
        self._load = load or _load_devices
        self._now = now
        self._at = -1e9
        self._items: list | None = None
        self._err = ""
        self._lock = threading.Lock()

    def get(self, *, fresh: bool = False):
        with self._lock:
            if fresh or self._now() - self._at > self.TTL:
                try:
                    self._items, self._err = self._load(), ""
                except Exception as exc:  # noqa: BLE001 — 꺼짐·로그아웃·없음
                    self._items, self._err = None, str(exc)
                self._at = self._now()
            return self._items


def _load_devices() -> list:
    from ..stream import tailnet

    exe = tailnet.find_exe()
    data = tailnet.status_json(exe)
    if str(data.get("BackendState", "")) != "Running":
        raise tailnet.TailscaleError(f"Tailscale 상태: {data.get('BackendState')}")
    return tailnet.parse_devices(data)


def allowed_in(path, section: str) -> list[str] | None:
    """config.toml 의 [section] allowed_devices. 읽을 수 없거나 모양이 틀리면 None — 빈 목록은 '모든 기기' 라는 뜻이므로
    틀린 값을 기본값(빈 목록)으로 바꿔 읽으면 문이 넓어짐."""
    from .. import settings_schema

    try:
        got = settings_schema.current_values(settings_schema.decode(Path(path).read_bytes())[0]).get(f"{section}.allowed_devices", [])
    except (OSError, ValueError):
        return None
    return list(got) if isinstance(got, list) and all(isinstance(x, str) for x in got) else None


def check_device(ip: str, devices: DeviceList, *, allowed: list[str] | tuple = (),
                 fresh: bool = False) -> DeviceResult:
    if not in_tailnet(ip):
        return DeviceResult(False, ip, reason="not_tailnet")
    items = devices.get(fresh=fresh)
    if items is None:
        return DeviceResult(False, ip, reason="tailscale_down")
    norm = ip.split("%")[0]
    for d in items:
        if norm in d.ips:
            names = {d.name.lower(), d.host_name.lower(), d.dns_name.lower()}
            if allowed and not names & {a.strip().lower().rstrip(".") for a in allowed}:
                return DeviceResult(False, ip, reason="unknown_device")
            return DeviceResult(True, ip, name=d.name)
    return DeviceResult(False, ip, reason="unknown_device")


# ---------------------------------------------------------------------------
# ② 학번 — 서버 PC 에 저장된 eClass 학번·비밀번호와 일치(사용자 결정)
# ---------------------------------------------------------------------------
class NotConfigured(Exception):
    """서버 PC 에 비교할 값이 저장돼 있지 않음."""


def stored_student() -> tuple[str, str]:
    from .. import secrets
    from ..config import load

    sid = str(load(lenient=True).get("eclass.username", "") or "").strip()
    pw = secrets.get("eclass", required=False) or ""
    if not sid or not pw:
        raise NotConfigured("서버 PC 에 eClass 학번·비밀번호가 저장돼 있지 않습니다(set_password.bat).")
    return sid, pw


def check_student(sid: str, password: str, stored: Callable[[], tuple[str, str]] = stored_student) -> bool:
    want_id, want_pw = stored()
    # 길이가 달라도 시간이 새지 않게 둘 다 비교한 뒤 합침
    a = hmac.compare_digest(sid.strip().encode("utf-8"), want_id.encode("utf-8"))
    b = hmac.compare_digest(password.encode("utf-8"), want_pw.encode("utf-8"))
    return a and b


# ---------------------------------------------------------------------------
# ③ Windows 계정 — 이 PC 의 로컬 사용자(비밀번호 없는 계정 포함)
# ---------------------------------------------------------------------------
LOGON32_LOGON_NETWORK = 3
LOGON32_PROVIDER_DEFAULT = 0
ERROR_LOGON_FAILURE = 1326
ERROR_ACCOUNT_RESTRICTION = 1327     # 빈 비밀번호 계정의 네트워크 로그온을 정책(LimitBlankPasswordUse)이 막음
ERROR_ACCOUNT_DISABLED = 1331
ERROR_ACCOUNT_LOCKED_OUT = 1909


def local_user(name: str, computer: str | None = None) -> str | None:
    """'user'·'.\\user'·'<이 PC>\\user' → 'user'. 다른 도메인·UPN 은 None(로컬 계정만)."""
    name = name.strip()
    if not name or "@" in name or "/" in name:
        return None
    if "\\" in name:
        dom, _, user = name.partition("\\")
        me = (computer or os.environ.get("COMPUTERNAME") or socket.gethostname()).lower()
        if dom not in (".",) and dom.lower() != me:
            return None
        name = user
    return name or None


def _logon_user(user: str, password: str) -> tuple[bool, int]:
    """(성공, 오류 코드). Windows 가 아니면 (False, -1)."""
    if os.name != "nt":
        return False, -1
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    fn = advapi.LogonUserW
    fn.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                   wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    fn.restype = wintypes.BOOL
    token = wintypes.HANDLE()
    ok = fn(user, ".", password, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, ctypes.byref(token))
    err = 0 if ok else ctypes.get_last_error()
    if ok:
        kernel.CloseHandle(token)
    return bool(ok), err


def check_pc(user: str, password: str, *, logon: Callable[[str, str], tuple[bool, int]] = _logon_user,
             computer: str | None = None) -> tuple[bool, str]:
    """(통과, 정규화한 사용자명)."""
    name = local_user(user, computer)
    if name is None:
        return False, ""
    ok, err = logon(name, password)
    if ok:
        return True, name
    # 비밀번호가 빈 계정: 정책 때문에 1327 — '비밀번호가 비어 있는 게 맞다' 는 뜻. 빈 입력일 때만 통과.
    if err == ERROR_ACCOUNT_RESTRICTION and password == "":
        return True, name
    if err not in (ERROR_LOGON_FAILURE, ERROR_ACCOUNT_RESTRICTION, ERROR_ACCOUNT_DISABLED, ERROR_ACCOUNT_LOCKED_OUT):
        log.info("Windows 계정 확인 실패(코드 %s)", err)
    return False, name
