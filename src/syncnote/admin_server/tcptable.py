"""Windows TCP 연결표 — 본체가 웹 쪽의 말("이 요청은 100.x.y.z:p 에서 왔다")을 믿지 않고 확인하는 데 씁니다.

GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL) 로 지금 있는 연결과 그 연결을 가진 프로세스(PID)를 읽습니다.
관리자 권한 없이 읽을 수 있습니다. Windows 가 아니면 빈 목록입니다(그때는 분리 모드가 아님).
"""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
from dataclasses import dataclass

ESTABLISHED = 5
_TABLE_OWNER_PID_ALL = 5
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


@dataclass(frozen=True)
class Conn:
    local: str
    lport: int
    remote: str
    rport: int
    state: int
    pid: int


def _canon(ip: str) -> str:
    a = ipaddress.ip_address(ip.split("%")[0])
    if a.version == 6 and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    return str(a)


def connections() -> list[Conn]:
    if os.name != "nt":
        return []
    import ctypes
    from ctypes import wintypes

    iphlp = ctypes.WinDLL("iphlpapi")
    fn = iphlp.GetExtendedTcpTable
    fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL, wintypes.ULONG,
                   ctypes.c_int, wintypes.ULONG]
    fn.restype = wintypes.DWORD
    out: list[Conn] = []
    for af, row_size in ((socket.AF_INET, 24), (socket.AF_INET6, 56)):
        size = wintypes.DWORD(0)
        fn(None, ctypes.byref(size), False, af, _TABLE_OWNER_PID_ALL, 0)
        for _ in range(3):                                # 그사이 표가 커지면 다시
            buf = ctypes.create_string_buffer(size.value + 4096)
            size = wintypes.DWORD(len(buf))
            if fn(buf, ctypes.byref(size), False, af, _TABLE_OWNER_PID_ALL, 0) == 0:
                break
        else:
            continue
        raw = buf.raw
        (n,) = struct.unpack_from("<I", raw, 0)
        for i in range(n):
            off = 4 + i * row_size
            if af == socket.AF_INET:
                state, la, lp, ra, rp, pid = struct.unpack_from("<6I", raw, off)
                local, remote = socket.inet_ntoa(struct.pack("<I", la)), socket.inet_ntoa(struct.pack("<I", ra))
            else:
                la6 = raw[off:off + 16]
                (lp,) = struct.unpack_from("<I", raw, off + 20)
                ra6 = raw[off + 24:off + 40]
                rp, state, pid = struct.unpack_from("<3I", raw, off + 44)
                local, remote = socket.inet_ntop(socket.AF_INET6, la6), socket.inet_ntop(socket.AF_INET6, ra6)
            out.append(Conn(_canon(local), socket.ntohs(lp & 0xFFFF), _canon(remote), socket.ntohs(rp & 0xFFFF),
                            state, pid))
    return out


def owner(local: str, lport: int, remote: str, rport: int, conns: list[Conn] | None = None) -> int | None:
    """그 연결(ESTABLISHED)을 가진 PID. 없으면 None."""
    try:
        local, remote = _canon(local), _canon(remote)
    except ValueError:
        return None
    for c in conns if conns is not None else connections():
        if (c.state == ESTABLISHED and c.local == local and c.lport == lport and c.remote == remote
                and c.rport == rport):
            return c.pid
    return None


def process_path(pid: int) -> str:
    """PID 의 실행 파일 전체 경로(못 읽으면 빈 값)."""
    if os.name != "nt":
        return ""
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = wintypes.HANDLE
    h = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(1024)
        n = wintypes.DWORD(len(buf))
        if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
            return buf.value
        return ""
    finally:
        k32.CloseHandle(h)
