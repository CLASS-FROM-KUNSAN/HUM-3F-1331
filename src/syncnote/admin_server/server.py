"""상시 관리 서버 — Tailscale 망 안에서 `http://<태일넷 IP>:<포트>`(설정으로 https). 여기서는 조립만 합니다.

권한별로 나뉜 부분(docs/ADMIN_SERVER.md "권한 분리"):
- web.py      권한 없음 — 브라우저를 상대. 낮은 Windows 계정(LOCAL SERVICE)으로 따로 돎
- channel.py  둘 사이의 통로(127.0.0.1, 서로 열쇠 확인)
- core.py     권한 판단 — 게이트·세션·승인. 이 사용자 계정
- checks·report·owner_token·apps·link  비밀을 쓰는 일. core 가 허락한 뒤에만

웹 쪽을 아직 설치하지 않았으면(scripts/admin_web_task.ps1) 예전처럼 한 프로세스로 엽니다.
"""

from __future__ import annotations

import re
import socket
import ssl
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

from ..logging_setup import get as get_logger
from . import channel, checks, console, link, web
from .audit import Audit
from .control import Control
from .core import Core, make_conn_check
from .gate import Gatekeeper
from .guard import Integrity, Watcher
from .report import ReportCode, ReportError, forget_old_key
from .totp import TotpStore

log = get_logger("admin_server")


def make_server(host: str, port: int, *, ssl_ctx: ssl.SSLContext | None = None, **core_args) -> ThreadingHTTPServer:
    """한 프로세스로 여는 서버(웹 쪽 설치 전 · 테스트)."""
    core = Core(**core_args)
    return web.make_http(host, port, lambda req: vars(core.handle(req)), ssl_ctx)


# ---------------------------------------------------------------------------
# 상시 실행
# ---------------------------------------------------------------------------
def port_busy(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        return s.connect_ex((host, port)) == 0


def _cert(dns_name: str, d: Path) -> bool:
    """tailscale cert 로 d 에 server.crt/key 를 둠. 실패하면 False(http 로 계속)."""
    from ..stream import tailnet

    crt, key = d / "server.crt", d / "server.key"
    try:
        d.mkdir(parents=True, exist_ok=True)
        if not (crt.exists() and time.time() - crt.stat().st_mtime < 60 * 24 * 3600):   # 90일 인증서 — 60일마다
            tailnet._run(tailnet.find_exe(), "cert", "--cert-file", str(crt), "--key-file", str(key), dns_name,
                         timeout=120)
        web.tls_context(str(crt), str(key))
        return True
    except Exception as exc:  # noqa: BLE001
        log.warning("https 인증서(tailscale cert)를 쓰지 못해 http 로 엽니다: %s", exc)
        return False


_REPO = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?/(?!\.{1,2}$)[A-Za-z0-9._-]+")


def admin_repo(cfg) -> tuple[str, str]:
    """승인 코드·소유자 확인·접속 링크에 쓰는 저장소. [admin_server] repo, 비우면 [github] owner/repo.

    적었는데 모양이 틀리면 [github] 로 넘어가지 않고 ("", "") — 이 저장소의 관리자가 승인하는 사람이라,
    오타 때문에 다른 저장소의 관리자가 승인하게 되면 안 됩니다."""
    spec = str(cfg.get("admin_server.repo", "") or "").strip()
    if not spec:
        return str(cfg.get("github.owner", "") or "").strip(), str(cfg.get("github.repo", "") or "").strip()
    if not _REPO.fullmatch(spec):
        log.error("config.toml 의 [admin_server] repo 는 \"소유자/저장소\" 모양이어야 합니다 — 고칠 때까지 위험한 작업은 막힙니다")
        return "", ""
    owner, repo = spec.split("/")
    return owner, repo


def run(cfg, *, publish_only: bool = False, dry_run: bool = False) -> int:
    """설정대로 서버를 열고 계속 둠(작업 스케줄러가 띄움). 꺼져 있으면 0 으로 끝."""
    from ..paths import Layout
    from ..stream import tailnet

    ac = cfg.get("admin_server", {}) or {}
    if not bool(ac.get("enabled", True)):
        log.info("관리 서버가 꺼져 있습니다([admin_server] enabled = false)")
        return 0
    port = int(ac.get("port", 8765))
    want_https = bool(ac.get("https", False))
    owner, repo = admin_repo(cfg)
    devices = checks.DeviceList()
    allowed = list(ac.get("allowed_devices", []) or [])
    warned = False
    while True:                                          # Tailscale 이 준비될 때까지(크래시 반복 대신 기다림)
        try:
            node = tailnet.status(tailnet.find_exe())
            if node.running and node.ipv4:
                break
            why = f"상태 {node.backend_state or '?'}"
        except Exception as exc:  # noqa: BLE001
            why = str(exc)
        if not warned:
            log.warning("Tailscale 이 준비되지 않아 관리 서버를 기다립니다(60초마다 다시): %s", why)
            warned = True
        if publish_only:
            return 1
        time.sleep(60)

    split = channel.installed()
    link_dir = channel.root() / "link"
    if split and not publish_only and channel.core_alive(link_dir):
        log.info("관리 서버 본체가 이미 실행 중입니다")
        return 0
    cert_dir = link_dir if split else Layout(cfg.data_dir).state / "admin_server"
    https = bool(want_https and node.dns_name and _cert(node.dns_name, cert_dir))
    url = link.server_url(node.ipv4, port, https=https, dns_name=node.dns_name)
    if publish_only:
        changed, msg = link.publish(url, owner, repo, dry_run=dry_run)
        print(f"{url}\n{msg}")
        return 0
    if not split and port_busy(node.ipv4, port):
        log.info("관리 서버가 이미 실행 중입니다(%s)", url)
        return 0
    label = f"{node.dns_name.split('.')[0] or node.host_name} ({node.ipv4}:{port})"
    audit = Audit(Layout(cfg.data_dir).state / "admin_server" / "audit.jsonl")
    forget_old_key()
    approval = ReportCode(owner, repo)
    if not approval.configured():
        log.warning("[admin_server] repo 와 [github] owner/repo 로 정한 저장소가 없어 승인 코드를 보낼 수 없습니다 — 위험한 작업은 막힙니다")
    state = Layout(cfg.data_dir).state
    control = Control(state)
    gk = Gatekeeper(idle_sec=float(ac.get("session_idle_minutes", 30)) * 60)
    holder: dict = {}

    def alert(text: str) -> None:
        try:
            approval.alert(text)
        except ReportError as exc:
            log.warning("관리 서버 경보를 GitHub 에 올리지 못했습니다: %s", exc)

    gk.on_global_lock = lambda gate: holder["core"].raise_alert("global_cap", gate)   # 여러 IP 대입 → 경계(TOTP)
    totp = TotpStore()
    if not totp.configured():
        log.warning("인증 앱(TOTP)이 설정돼 있지 않습니다 — 경계 중에는 들어오기·승인·통제가 모두 막힙니다. "
                    "서버 PC 에서 setup.bat 또는 doctor.bat 으로 설정하세요")
    core_args = {
        "label": label, "audit": audit, "approval": approval, "gatekeeper": gk, "control": control,
        "split": split, "on_lockdown": lambda r, d: holder["watcher"].on_lockdown(r, d), "totp": totp,
        "on_alert": lambda r, d: alert(f"경계를 올렸습니다 — 사유 `{r}`.\n\n- 요약: `{d[:300]}`\n"
                                       "- 이제 들어오기·승인·통제는 인증 앱(TOTP)으로만 됩니다. 확인한 뒤 관리 화면의 "
                                       "'경계 해제' 또는 서버 PC 에서 `admin-server --control clear-alert`."),
        "device_check": lambda ip, fresh: checks.check_device(ip, devices, allowed=allowed, fresh=fresh)}
    if control.active() is not None:
        log.error("관리 서버가 잠겨 있습니다(%s). 풀려면 admin_web_guard.ps1 -Unlock 또는 remote-ops admin.unlock",
                  control.active().get("reason"))
    if split:                                            # 이 프로세스는 망에 열리지 않음 — 웹 쪽이 염
        if channel.outdated():
            log.warning("%s", channel.OLD_WEB)
        exe = channel.root() / ".python" / "python" / "python.exe"
        core = Core(**core_args, conn_check=make_conn_check(node.ipv4, port, str(exe)))
        chan = channel.Channel(core.handle)
        chan.start()

        def republish() -> None:
            if control.active() is None:
                chan.publish(link_dir, host=node.ipv4, port=port, https=https)
        republish()
        rotate = lambda: chan.rotate(link_dir)  # noqa: E731
        stop = chan.close
    else:
        log.warning("관리 서버의 웹과 본체가 같은 계정에서 돕니다. 나누려면 scripts\\admin_web_task.ps1 을 한 번 실행하세요")
        ctx = web.tls_context(str(cert_dir / "server.crt"), str(cert_dir / "server.key")) if https else None
        core = Core(**core_args)
        srv = web.make_http(node.ipv4, port, lambda req: vars(core.handle(req)), ctx)
        threading.Thread(target=srv.serve_forever, name="admin-server", daemon=True).start()
        stop = srv.shutdown
        republish = rotate = lambda: None  # noqa: E731
    holder["core"] = core
    watcher = Watcher(control=control, gatekeeper=gk, audit=audit, integrity=Integrity(state),
                      lockdown=core.lockdown, rotate=rotate, republish=republish, alert=alert)
    holder["watcher"] = watcher
    watcher.start()
    con = console.Console(core.console, state)
    con.start()
    log.info("관리 서버를 열었습니다: %s", url)
    published_at, published_url = 0.0, ""
    try:
        while True:
            if bool(ac.get("publish_link", True)) and (url != published_url or time.time() - published_at > 6 * 3600):
                changed, msg = link.publish(url, owner, repo)
                if changed or msg == "이미 최신":
                    published_url, published_at = url, time.time()
            time.sleep(600)
            try:                                         # 태일넷 IP 가 바뀌면 다시 열기(작업 스케줄러가 곧 다시 띄움)
                now_ip = tailnet.status(tailnet.find_exe()).ipv4
            except Exception:  # noqa: BLE001
                now_ip = node.ipv4
            if now_ip and now_ip != node.ipv4:
                log.warning("태일넷 IP 가 바뀌어(%s → %s) 관리 서버를 다시 엽니다", node.ipv4, now_ip)
                return 0
    finally:
        con.close()
        stop()


def add_tool_args(ap) -> None:
    """admin-server 의 손으로 쓰는 명령(서버 PC 콘솔). cli.py 와 python -m syncnote.admin_server 가 같이 씀."""
    from .enroll import CONTROL_ACTIONS
    ap.add_argument("--owner-token", action="store_true",
                    help="승인을 기다리는 접속을 서버 PC 에서 소유자 토큰으로 승인(웹을 거치지 않음)")
    ap.add_argument("--totp-setup", action="store_true", help="인증 앱(TOTP) 등록 — 관리 서버의 최고 권한")
    ap.add_argument("--totp-offer", action="store_true", help="(setup.bat·doctor.bat) TOTP 가 없으면 설정을 권함")
    ap.add_argument("--totp-status", action="store_true", help="TOTP 가 설정돼 있는지")
    ap.add_argument("--control", choices=sorted(CONTROL_ACTIONS), help="통제 기능(TOTP 필수): " +
                    " · ".join(f"{k}={v}" for k, v in CONTROL_ACTIONS.items()))


def run_tool(args, cfg, state: Path) -> int | None:
    """손으로 쓰는 명령이면 실행하고 종료 코드, 아니면 None(서버를 엶)."""
    from . import enroll
    if getattr(args, "owner_token", False):
        return console.owner_token_cli(state)
    if getattr(args, "control", None):
        return enroll.control_cli(args.control, state)
    if getattr(args, "totp_status", False):
        return enroll.status()
    if getattr(args, "totp_setup", False) or getattr(args, "totp_offer", False):
        owner, repo = admin_repo(cfg)
        fn = enroll.setup if args.totp_setup else enroll.offer
        return fn(owner, repo, cfg.machine_label)
    return None


def main(argv: list[str] | None = None) -> int:
    import argparse

    from ..config import load
    from ..paths import Layout

    ap = argparse.ArgumentParser(prog="python -m syncnote admin-server",
                                 description="Tailscale 망 안의 상시 관리 서버(3중 게이트)")
    ap.add_argument("--publish-only", action="store_true", help="접속 링크만 저장소 설명란에 올림")
    ap.add_argument("--dry-run", action="store_true", help="--publish-only 와 함께: 바뀔 설명란만 보여 줌")
    add_tool_args(ap)
    args = ap.parse_args(argv)
    cfg = load(lenient=True)
    rc = run_tool(args, cfg, Layout(cfg.data_dir).state)
    if rc is not None:
        return rc
    return run(cfg, publish_only=args.publish_only, dry_run=args.dry_run)
