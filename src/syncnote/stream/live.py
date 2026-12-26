"""송출 세션 하나: 소리 -> 인코더 -> 서버 -> Tailscale -> 링크 -> 이슈.

원칙 세 가지.

  1. **시간표가 최우선입니다.** config.toml 의 [[recording.timetable]] 수업
     시간 안이면 세션은 그 수업이 끝나는 시각에 끝나고, 그 전에는 다른
     어떤 조건(청취자 없음, 최대 송출 시간)으로도 멈추지 않습니다. 수업
     밖에서 손으로 켠 송출이 수업 시간에 들어가면 그 수업을 넘겨받습니다.
  2. **멈추지 말고 되돌립니다(롤백).** 인코더가 죽거나, 장치가 사라지거나,
     tailscale serve 설정이 없어지거나, 최대 송출 시간에 닿으면 세션을
     끝내지 않고 '마지막으로 잘 돌던 상태' 로 되돌려 다시 띄웁니다.
     토큰·링크·이슈는 그대로라 청취자는 다시 연결만 하면 됩니다.
     실패하면 간격을 늘려 가며(backoff) 계속 시도합니다. 횟수 제한은
     기본으로 없습니다(restart_on_failure = 0).
  3. **소리가 실제로 나온 뒤에만 링크를 올립니다.** 장치가 틀려 바로 죽는
     송출의 링크가 이슈로 올라가면 받은 사람은 '안 들림' 만 겪습니다.
"""

from __future__ import annotations

import secrets as pysecrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from ..admin_server import checks, console
from ..logging_setup import get as get_logger
from ..recorder import schedule as sched
from . import capture, gate, hub, notify, screen, tailnet

log = get_logger("stream.live")

ON_MAX_DURATION = ("rollback", "stop")
AUTH = ("login", "token")


@dataclass
class StreamSettings:
    server: str = "builtin"
    # 교실 수업에서 들어야 하는 것은 말소리입니다. "system"(스피커 루프백)은 PC 가 재생하는
    # 소리만 보내므로 교실에서 하는 말이 한 마디도 들어가지 않습니다(둘은 배타적).
    source: str = "mic"
    # source = "mic" 일 때 자동 증폭(recorder/autogain.py) — 수업 중 마이크가 -58 dBFS 로 들리지 않았음
    mic_auto_gain: bool = True
    mic_auto_gain_max_db: float = 40.0
    # device 를 비웠을 때 OS 기본 마이크를 그대로 믿지 않고 시험해 고릅니다.
    mic_auto_select: bool = True
    capture: str = "auto"
    device: str = ""
    codec: str = "mp3"
    bitrate_kbps: int = 96
    samplerate: int = 48000
    channels: int = 2
    port: int = 8765
    bind: str = ""
    path: str = "/live"
    player_page: bool = True
    title: str = "실시간 송출"
    max_listeners: int = 0
    client_buffer_kb: int = 2048
    # "login": 기기 → 학번 → Windows 계정 게이트(gate.py). "token": 링크의 토큰.
    auth: str = "login"
    allowed_devices: list[str] = field(default_factory=list)
    require_token: bool = True
    token: str = ""
    token_bytes: int = 16
    # 멈춤·복구
    max_duration_minutes: float = 0
    on_max_duration: str = "rollback"
    idle_stop_minutes: float = 0
    min_uptime_sec: float = 5
    restart_on_failure: int = 0          # 0 = 무제한
    restart_backoff_sec: float = 5
    restart_backoff_max_sec: float = 120
    fallback_default_device: bool = True
    # min_uptime_sec 내내 이 값을 한 번도 넘지 못한 마이크는 '무음 장치' 로 적어 두고 다음
    # 후보를 봅니다. 거부가 아니라 **순위 강등** 입니다 — 끝내 더 나은 장치가 없으면 이
    # 장치로 송출을 시작합니다(아래 _try_start 의 마지막 단계).
    silent_peak: float = 1e-4
    # 시간표
    follow_timetable: bool = True
    timetable_slots: list[str] = field(default_factory=list)
    pre_roll_minutes: float = 0
    post_roll_minutes: float = 0
    # tailscale
    ts_enabled: bool = True
    ts_mode: str = "serve"
    ts_https_port: int = 443
    ts_use_magicdns: bool = True
    ts_exe: str = ""
    ts_link_check_sec: float = 60
    ts_require_online: bool = True
    ts_override_existing: bool = True
    ts_teardown: bool = True
    # icecast
    ic_host: str = "127.0.0.1"
    ic_port: int = 8000
    ic_mount: str = "/live"
    ic_user: str = "source"
    issue: notify.IssueSettings = field(default_factory=notify.IssueSettings)
    # 화면 중계(screen.py)
    screen: screen.ScreenSettings = field(default_factory=screen.ScreenSettings)

    @property
    def login(self) -> bool:
        """로그인 방식인지. Icecast 는 자기 인증을 써서 해당하지 않습니다."""
        return self.auth == "login" and self.server == "builtin"


class StreamError(Exception):
    pass


_STR = ("server", "source", "capture", "device", "codec", "bind", "path", "title", "token",
        "on_max_duration", "auth")
_INT = ("bitrate_kbps", "samplerate", "channels", "port", "max_listeners", "client_buffer_kb",
        "token_bytes", "restart_on_failure")
_FLOAT = ("max_duration_minutes", "idle_stop_minutes", "min_uptime_sec", "restart_backoff_sec",
          "restart_backoff_max_sec", "pre_roll_minutes", "post_roll_minutes", "mic_auto_gain_max_db",
          "silent_peak")
_BOOL = ("player_page", "require_token", "fallback_default_device", "follow_timetable",
         "mic_auto_gain", "mic_auto_select")


def settings_from(cfg) -> StreamSettings:
    s = cfg.section("stream")
    ts = cfg.section("stream.tailscale")
    ic = cfg.section("stream.icecast")
    iss = cfg.section("stream.issue")
    out = StreamSettings()
    for keys, kind in ((_STR, str), (_INT, int), (_FLOAT, float), (_BOOL, bool)):
        for key in keys:
            if key in s:
                setattr(out, key, kind(s[key]))
    if "timetable_slots" in s:
        out.timetable_slots = [str(x) for x in s["timetable_slots"] or []]
    if "allowed_devices" in s:
        out.allowed_devices = [str(x) for x in s["allowed_devices"] or []]
    mapping = {"enabled": "ts_enabled", "mode": "ts_mode", "https_port": "ts_https_port",
               "use_magicdns": "ts_use_magicdns", "exe": "ts_exe",
               "link_check_sec": "ts_link_check_sec", "require_online": "ts_require_online",
               "override_existing": "ts_override_existing", "teardown": "ts_teardown"}
    for key, attr in mapping.items():
        if key in ts:
            setattr(out, attr, type(getattr(out, attr))(ts[key]))
    for key, attr in {"host": "ic_host", "port": "ic_port", "mount": "ic_mount", "user": "ic_user"}.items():
        if key in ic:
            setattr(out, attr, type(getattr(out, attr))(ic[key]))
    issue = notify.IssueSettings()
    for key in issue.__dataclass_fields__:
        if key in iss:
            value = iss[key]
            setattr(issue, key, list(value) if isinstance(value, list) else value)
    issue.owner = str(issue.owner or cfg.get("github.owner", ""))
    issue.repo = str(issue.repo or cfg.get("github.repo", ""))
    out.issue = issue
    sc = cfg.section("stream.screen")
    for key, now in vars(out.screen).items():
        if key in sc:
            setattr(out.screen, key, type(now)(sc[key]))
    return out


def narrow(s: StreamSettings) -> None:
    """게이트 방식이면 funnel 을 serve 로. 기기 확인은 Tailscale 안에서만 되므로, 인터넷에 열어도 아무도 못 들어오고
    화면만 드러납니다. 예전 설정 파일에 적힌 funnel 때문에 수업이 비지 않게, 거절하지 않고 좁힙니다."""
    if s.login and s.ts_enabled and s.ts_mode == "funnel":
        log.warning('기기까지 확인하려면 Tailscale 안에서만 열어야 합니다. funnel 대신 serve 로 엽니다 '
                    '([stream.tailscale] mode = "serve" 로 바꾸면 이 안내가 사라집니다).')
        s.ts_mode = "serve"


def check(s: StreamSettings) -> None:
    """설정만으로 알 수 있는 거부 사유. 아무것도 띄우기 전에 봅니다."""
    if s.auth not in AUTH:
        raise StreamError(f"auth 는 {AUTH} 중 하나여야 합니다.")
    if s.screen.enabled and not s.login:
        # 화면에는 메일·이름·비밀번호가 뜰 수 있어, 링크만으로 보게 두지 않습니다.
        raise StreamError('화면 중계는 로그인해야만 볼 수 있습니다. auth = "login", server = "builtin" 으로 두세요.')
    if s.ts_enabled and s.ts_mode == "funnel":
        # funnel 은 Tailscale 이 없는 사람도 닿는 주소라, 로그인이나 링크의 토큰이 꼭 있어야 합니다.
        if s.server == "icecast":
            raise StreamError(
                "funnel 은 로그인이나 접속 토큰으로 막아야 합니다. Icecast 는 둘 다 지원하지 않아\n"
                "  함께 쓸 수 없습니다. server = \"builtin\" 으로 쓰거나 mode = \"serve\" 로 바꾸세요."
            )
        if not s.login and not s.require_token:
            raise StreamError(
                "funnel 은 막는 것이 있어야 합니다. auth = \"login\" 이나 require_token = true 로 두세요."
            )
    if s.on_max_duration not in ON_MAX_DURATION:
        raise StreamError(f"on_max_duration 은 {ON_MAX_DURATION} 중 하나여야 합니다.")
    if s.server == "icecast" and s.require_token:
        log.warning("Icecast 는 접속 토큰을 지원하지 않습니다. 링크에 토큰 없이 송출합니다 "
                    "(Icecast 쪽 인증을 쓰세요).")


# ---------------------------------------------------------------------------
# 시간표
# ---------------------------------------------------------------------------
def timetable(cfg, s: StreamSettings) -> list[sched.Slot]:
    """송출이 따를 수업들. timetable_slots 가 있으면 그 이름만."""
    slots = sched.parse(cfg.get("recording.timetable", []))
    if s.timetable_slots:
        wanted = {n.strip() for n in s.timetable_slots}
        slots = [x for x in slots if x.name in wanted]
    return slots


def active_slot(slots: list[sched.Slot], s: StreamSettings,
                now: datetime | None = None) -> sched.Occurrence | None:
    """지금 진행 중인 수업(앞뒤 여유 포함). 없으면 None."""
    now = now or datetime.now()
    occ = sched.next_occurrence(slots, now=now, pre_roll_min=s.pre_roll_minutes,
                                post_roll_min=s.post_roll_minutes)
    if occ is not None and occ.start <= now < occ.end:
        return occ
    return None


def backoff(attempt: int, base: float, cap: float) -> float:
    """5, 10, 20, 40 ... cap. attempt 는 0 부터."""
    return min(float(cap), float(base) * (2 ** max(0, attempt)))


@dataclass
class Session:
    settings: StreamSettings
    label: str = ""
    machine: str = ""
    dry_run: bool = False
    # 시간표가 정한 끝 시각. 이 시각 전에는 어떤 조건으로도 멈추지 않습니다.
    until: datetime | None = None
    slots: list[sched.Slot] = field(default_factory=list)
    stop_event: threading.Event = field(default_factory=threading.Event)
    state: Path | None = None            # 게이트의 경보·기록을 둘 곳. 없으면 메모리에만
    on_alarm: Callable[[str], None] | None = None
    tick: float = 1.0                    # 감시 주기(초). 테스트에서 줄입니다.

    # 실행 중 상태
    token: str = ""
    link: str = ""
    started: float = 0.0
    rollbacks: int = 0
    _server: object | None = None
    _server_thread: threading.Thread | None = None
    _hub: hub.Hub | None = None
    _encoder: capture.Encoder | None = None
    _exposed: bool = False
    _ts_exe: str = ""
    _bound: str = ""
    _good_device: str | None = None     # 마지막으로 소리가 실제로 나온 장치
    _segment_started: float = 0.0
    _notifier: notify.IssueNotifier | None = None
    _gate: gate.Gate | None = None
    _console: console.Console | None = None
    _screen: screen.Screen | None = None

    # -- 부품 ---------------------------------------------------------
    def _make_token(self) -> str:
        s = self.settings
        if s.login or not s.require_token or s.server == "icecast":
            return ""
        return s.token or pysecrets.token_urlsafe(max(8, s.token_bytes))

    def _make_gate(self) -> gate.Gate:
        s = self.settings
        # Tailscale 없이 이 PC 에서만 열었을 때(--no-tailscale)는 이 PC 자신만 기기로 인정
        here = None if s.ts_enabled else (
            lambda ip: checks.DeviceResult(ip in ("127.0.0.1", "::1"), ip, "이 PC", "not_tailnet"))
        g = gate.Gate(state=self.state, allowed=s.allowed_devices, device_check=here, on_alarm=self.on_alarm)
        if self.state is not None:
            try:                                 # admin_unlock.bat 이 접속·경보·허용 기기 등을 관리하는 길. 못 열어도 송출은 계속
                self._console = console.Console(g.console, self.state, "stream")
                self._console.start()
            except OSError as exc:
                log.warning("서버 PC 콘솔 통로를 열지 못했습니다(admin_unlock.bat 으로 이 송출을 관리할 수 없음): %s", exc)
        return g

    def _local_port(self) -> int:
        return self.settings.ic_port if self.settings.server == "icecast" else self.settings.port

    def _bind_host(self, node: tailnet.Node | None) -> str:
        s = self.settings
        if s.bind:
            return s.bind
        if s.ts_enabled and s.ts_mode == "direct":
            if node is None or not node.ipv4:
                raise StreamError("direct 모드인데 이 기기의 Tailscale IPv4 를 모릅니다.")
            # 0.0.0.0 이 아니라 Tailscale IP 에만 엽니다. 카페 와이파이의
            # 옆 사람이 같은 포트로 들어오지 못하게 합니다.
            return node.ipv4
        return "127.0.0.1"

    def _encoder_cmd(self, device: str) -> tuple[list[str], object | None]:
        from ..recorder.ffmpeg_util import find_ffmpeg

        s = self.settings
        spec = capture.EncodeSpec(codec=s.codec, bitrate_kbps=s.bitrate_kbps,
                                  samplerate=s.samplerate, channels=s.channels,
                                  audio_filter=self._audio_filter())
        mode = capture.resolve_capture(s.capture)
        pcm = None
        if mode == "soundcard":
            from ..recorder import devices

            if s.source == "system":
                pcm = devices.resolve_system_source(device)
            else:
                try:
                    pcm = devices.resolve_mic_source(device)
                except devices.NoMicrophone:
                    # 마이크 입력이 없고 '스테레오 믹스' 만 있음: 송출을 못 하는 것보다 그 장치로
                    # 내보냅니다(메인보드 단자 마이크가 이 이름으로 보이는 PC). 사람이 드라이버를
                    # 고쳐야 하므로 안내합니다. 예전에는 재시도만 끝없이 반복했습니다.
                    pcm = devices.find_mix_source("")
                    if pcm is None:
                        raise
                    guide = devices.check_mix_only()
                    for line in (guide or "").splitlines():
                        log.error("%s", line)
                    log.warning("마이크 입력이 없어 '%s' 로 송출합니다.", getattr(pcm, "name", pcm))
            inp = None
        else:
            inp = capture.ffmpeg_input_args(source=s.source, device=device)
        if s.server == "icecast":
            from .. import secrets

            password = secrets.get("icecast", required=False) or ""
            if not password:
                raise StreamError("Icecast 소스 비밀번호가 없습니다.  python -m syncnote secrets set icecast")
            out = capture.icecast_url(host=s.ic_host, port=s.ic_port, mount=s.ic_mount,
                                      user=s.ic_user, password=password)
            ctype = hub.CONTENT_TYPES[s.codec]
        else:
            out, ctype = "pipe:1", ""
        return capture.build_ffmpeg(spec, exe=find_ffmpeg(), input_args=inp,
                                    output=out, content_type=ctype), pcm

    def _audio_filter(self) -> str:
        s = self.settings
        if getattr(s, "source", "") != "mic" or not getattr(s, "mic_auto_gain", True):
            return ""
        from ..recorder.autogain import DEFAULT_MAX_DB, mic_filter

        return mic_filter(getattr(s, "mic_auto_gain_max_db", DEFAULT_MAX_DB))

    def _start_encoder(self, device: str) -> None:
        s = self.settings
        cmd, pcm = self._encoder_cmd(device)
        on_chunk = self._hub.publish if self._hub is not None else None
        self._encoder = capture.Encoder(
            cmd, pcm_source=pcm, on_chunk=on_chunk,
            spec=capture.EncodeSpec(codec=s.codec, bitrate_kbps=s.bitrate_kbps,
                                    samplerate=s.samplerate, channels=s.channels,
                                    audio_filter=self._audio_filter()))
        self._encoder.start()

    def _open_server(self, host: str) -> None:
        s = self.settings
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
        self._server = hub.make_server(self._hub, host=host, port=s.port, path=s.path,
                                       codec=s.codec, token=self.token,
                                       player_page=s.player_page, title=s.title,
                                       gate=self._gate, screen=self._screen,
                                       https=s.ts_enabled and s.ts_mode != "direct",
                                       proxied=s.ts_enabled and s.ts_mode != "direct")
        self._bound = host
        self._server_thread = threading.Thread(target=self._server.serve_forever,
                                               name="stream-http", daemon=True)
        self._server_thread.start()
        log.info("내장 오디오 서버: http://%s:%d%s", host, s.port, s.path)

    def _node(self) -> tailnet.Node | None:
        if not self.settings.ts_enabled:
            return None
        return tailnet.status(self._ts_exe)

    def _link_for(self, node: tailnet.Node | None) -> str:
        s = self.settings
        path = s.ic_mount if s.server == "icecast" else "/" if s.login else s.path
        if node is None:
            return f"http://127.0.0.1:{self._local_port()}{'/' + path.lstrip('/')}" + (
                f"?t={self.token}" if self.token else "")
        return tailnet.build_link(node, mode=s.ts_mode, port=self._local_port(),
                                  https_port=s.ts_https_port, path=path,
                                  use_magicdns=s.ts_use_magicdns, token=self.token)

    def _info(self, node: tailnet.Node | None, link: str) -> notify.LinkInfo:
        s = self.settings
        player = ""
        if s.server == "builtin" and s.player_page and not s.login:
            base = link.split("?", 1)[0]
            root = base[: base.rfind("/")] + "/"
            player = root + (f"?t={self.token}" if self.token else "")
        return notify.LinkInfo(
            link=link, player=player, host=node.dns_name if node else "127.0.0.1",
            tailnet=node.tailnet if node else "", mode=s.ts_mode if node else "local",
            label=self.label, machine=self.machine, login=s.login,
            source=s.source + (" + 화면" if s.screen.enabled else ""), codec=s.codec,
            bitrate=s.bitrate_kbps, started=datetime.fromtimestamp(self.started).strftime("%Y-%m-%d %H:%M"),
            token=self.token, until=self.until.strftime("%H:%M") if self.until else "",
        )

    # -- 시간표 --------------------------------------------------------
    def _past_until(self) -> bool:
        return self.until is not None and datetime.now() >= self.until

    def _adopt_slot(self) -> None:
        """수업 밖에서 켠 송출이 수업 시간에 들어가면 그 수업의 끝을 따릅니다."""
        s = self.settings
        if self.until is not None or not s.follow_timetable or not self.slots:
            return
        occ = active_slot(self.slots, s)
        if occ is not None:
            self.until = occ.end
            log.info("시간표의 '%s' 수업 시간에 들어왔습니다. %s 에 송출을 마칩니다.",
                     occ.slot.name, occ.end.strftime("%H:%M"))
            self._note(f"시간표의 **{occ.slot.name}** 시간에 들어와 {occ.end:%H:%M} 에 마칩니다.")

    # -- 복구 ---------------------------------------------------------
    def _note(self, text: str) -> None:
        if self._notifier is not None:
            self._notifier.note(text)

    def _wait_running(self, seconds: float) -> bool:
        """seconds 동안 인코더가 살아 있고 실제로 바이트가 나왔는가(소리 크기는 보지 않음)."""
        start_bytes = self._hub.bytes_in if self._hub is not None else 0
        deadline = time.time() + max(0.0, seconds)
        while time.time() < deadline:
            if not self._encoder.alive or self.stop_event.is_set():
                return False
            time.sleep(0.25)
        if not self._encoder.alive:
            return False
        if self._hub is not None and seconds > 0 and self._hub.bytes_in == start_bytes:
            self._encoder.error = "인코더에서 소리가 한 바이트도 나오지 않음"
            return False
        return True

    def _wait_healthy(self, seconds: float) -> bool:
        """_wait_running 에 더해, 마이크 레벨이 쓸 만한가(소리가 나오는 장치를 먼저 고르려고).

        예전에는 **정확히 0** 만 걸렀습니다. 그러면 '죽었지만 0 은 아닌' 장치 — 아무것도 꽂히지
        않은 단자의 전기 잡음(실측 4.1e-5) — 를 통과시켜 그 장치로 수업 내내 사실상 무음을
        송출했습니다. 이제 silent_peak(기본 1e-4, -80 dBFS)을 seconds 동안 한 번도 넘지
        못하면 걸러냅니다.

        여기서 거르는 것은 **거부가 아니라 순위 강등** 입니다. 걸린 장치는 '무음 장치' 로
        적어 두고, 소리 나는 장치를 끝내 못 찾으면 그 장치로라도 송출을 시작합니다
        (_try_start 의 마지막 단계) — 무음 감지로 수업을 통째로 비우지 않기 위해서입니다.
        """
        if not self._wait_running(seconds):
            return False
        thr = float(getattr(self.settings, "silent_peak", 1e-4) or 0.0)
        peak = getattr(self._encoder, "peak", 1.0)
        if (self.settings.source == "mic" and getattr(self._encoder, "pcm_source", None) is not None
                and peak < thr and seconds > 0):
            self._encoder.error = (f"[mic] 레벨이 너무 낮습니다 (최대 {peak:.6f} < {thr:.6f}"
                                   + (" — 정확히 0, 신호 경로 없음)" if peak == 0.0 else ")"))
            silent = getattr(self, "_silent_devs", None)
            dev = getattr(self, "_encoder_device", None)
            if silent is not None and dev is not None and dev not in silent:
                silent.append(dev)
            return False
        return True

    def _find_alternate_mic(self, exclude: list[str]) -> str | None:
        """실패한 마이크를 제외하고 살아있는 대체 마이크를 탐색합니다."""
        from ..recorder import devices

        try:
            chosen, _probes = devices.select_working_mic(exclude=exclude)
            if chosen is not None:
                name = getattr(chosen, "name", "")
                if name:
                    return name
        except Exception as exc:
            # debug 로 두면 기본 로그 수준에서 **조용히 묻힙니다**. 마이크 선택이 통째로
            # 실패했는데 아무 자취가 없으면, 왜 엉뚱한 장치로 송출됐는지 나중에 알 수 없습니다.
            log.warning("대체 마이크 탐색 실패(기본 장치로 진행): %s", exc)
        return None

    def _try_start(self) -> bool:
        """마지막으로 잘 돌던 장치 -> (자동 선택한 마이크) -> 설정한 장치 -> 기본 장치 순."""
        s = self.settings
        # source="mic" 이고 장치를 안 적었으면, OS 기본 마이크를 그대로 믿지 않고 먼저
        # 시험해 고릅니다. 실기 PC 의 기본 마이크가 신호 0 인 가상 장치('Audio Share')라,
        # 이게 없으면 매번 죽은 장치로 시작해 min_uptime_sec 를 버린 뒤에야 대체를 찾습니다.
        auto: str | None = None
        if (s.source == "mic" and not s.device and getattr(s, "mic_auto_select", True)
                and self._good_device is None):
            auto = self._find_alternate_mic(exclude=[])
            if auto:
                log.info("자동 선택한 마이크로 시작합니다: '%s'", auto)
        order: list[str] = []
        for dev in (self._good_device, auto, s.device,
                    "" if s.fallback_default_device else None):
            if dev is not None and dev not in order:
                order.append(dev)

        # 사용자가 특정 장치를 강제 고정한 경우(s.device 명시 + fallback_default_device=False)
        # 에는 대체 장치 자동 전환을 차단합니다.
        can_switch_mic = (s.source == "mic" and (not s.device or s.fallback_default_device))

        failed_devices: list[str] = []
        self._silent_devs: list[str] = []          # 돌기는 하는데 레벨이 0 인 장치
        for dev in order:
            if self._encoder is not None:
                self._encoder.stop()
            try:
                self._encoder_device = dev
                self._start_encoder(dev)
            except (capture.CaptureError, StreamError):
                raise  # 설정 문제: 다시 해도 같습니다
            except Exception as exc:
                log.warning("장치 '%s' 를 열지 못했습니다: %s", dev or "(기본)", exc)
                failed_devices.append(dev)
                continue
            if self._wait_healthy(s.min_uptime_sec):
                if self._good_device is not None and dev != self._good_device:
                    log.warning("장치를 '%s' 로 바꿔 복구했습니다.", dev or "(기본)")
                self._good_device = dev
                self._segment_started = time.time()
                return True
            failed_devices.append(dev)
            log.warning("장치 '%s' 로는 소리가 나오지 않습니다: %s",
                        dev or "(기본)", self._encoder.error or "ffmpeg 종료")

        # 기존 복구 체인에서 실패했고, 마이크 자동 전환이 허용된 경우 대체 마이크 탐색
        if can_switch_mic:
            alt_dev = self._find_alternate_mic(exclude=failed_devices)
            if alt_dev is not None and alt_dev not in failed_devices:
                log.info("대체 마이크 탐색: '%s' 시도", alt_dev)
                if self._encoder is not None:
                    self._encoder.stop()
                try:
                    self._encoder_device = alt_dev
                    self._start_encoder(alt_dev)
                    if self._wait_healthy(s.min_uptime_sec):
                        log.warning("대체 마이크 '%s' 로 전환하여 복구했습니다.", alt_dev)
                        self._good_device = alt_dev
                        self._segment_started = time.time()
                        return True
                    failed_devices.append(alt_dev)
                    log.warning("대체 마이크 '%s' 로도 소리가 나오지 않습니다: %s",
                                alt_dev, self._encoder.error or "ffmpeg 종료")
                except Exception as exc:
                    failed_devices.append(alt_dev)
                    log.warning("대체 마이크 '%s' 열기 실패: %s", alt_dev, exc)

        # 소리 나는 장치를 못 찾았어도 무음으로 돌기는 하는 장치가 있으면 그것으로 송출을 시작합니다.
        # 무음 감지로 송출을 아예 시작하지 않으면 그 수업은 통째로 빕니다(조용한 시간·마이크 늦게
        # 꽂음·음소거). 소리가 생기면 그대로 들립니다.
        for dev in list(self._silent_devs):
            if self._encoder is not None:
                self._encoder.stop()
            try:
                self._encoder_device = dev
                self._start_encoder(dev)
            except Exception as exc:
                log.warning("무음 장치 '%s' 도 다시 열지 못했습니다: %s", dev or "(기본)", exc)
                continue
            if self._wait_running(s.min_uptime_sec):
                log.warning("소리가 나오는 장치를 찾지 못해, 지금은 무음인 '%s' 로 송출을 시작합니다"
                            "(무음이어도 송출은 막지 않음). 마이크·음소거를 확인하세요.",
                            dev or "(기본)")
                self._good_device = dev
                self._segment_started = time.time()
                return True
        return False

    def _recover(self, why: str) -> bool:
        """롤백: 인코더를 마지막으로 잘 돌던 상태로 되돌려 다시 띄웁니다.

        성공할 때까지 간격을 늘려 가며 시도합니다. 멈추는 것은 사용자가
        멈췄을 때, 시간표가 끝났을 때, restart_on_failure(0 = 무제한)를
        넘었을 때뿐입니다.
        """
        s = self.settings
        attempt = 0
        log.warning("롤백: %s", why)
        while not self.stop_event.is_set() and not self._past_until():
            if s.restart_on_failure > 0 and attempt >= s.restart_on_failure:
                return False
            if self._try_start():
                self.rollbacks += 1
                log.info("롤백 완료 (%d번째): %s", self.rollbacks, why)
                if self.settings.issue.comment_on_rollback:
                    self._note(f"롤백으로 복구했습니다 — {why}. 같은 링크로 다시 연결하세요.")
                return True
            wait = backoff(attempt, s.restart_backoff_sec, s.restart_backoff_max_sec)
            attempt += 1
            log.warning("복구 실패 (%d번째). %.0f초 뒤 다시 시도합니다.", attempt, wait)
            self.stop_event.wait(wait)
        return False

    def _wait_online(self) -> tailnet.Node | None:
        """Tailscale 이 붙을 때까지 기다립니다(require_online). 그 사이 송출은 이미 돕니다."""
        logged = False
        while not self.stop_event.is_set() and not self._past_until():
            try:
                node = self._node()
            except tailnet.TailscaleError as exc:
                node = None
                if not logged:
                    log.warning("Tailscale 상태를 읽지 못했습니다: %s", exc)
            if node is not None and node.running and node.online:
                return node
            if not logged:
                log.warning("Tailscale 이 연결되지 않았습니다(%s). 연결되면 링크를 올립니다.",
                            getattr(node, "backend_state", "?"))
                logged = True
            self.stop_event.wait(10)
        return None

    # -- 실행 ---------------------------------------------------------
    def run(self, notifier: notify.IssueNotifier | None = None) -> int:
        s = self.settings
        narrow(s)
        check(s)
        self._notifier = notifier
        if s.ts_enabled:
            self._ts_exe = tailnet.find_exe(s.ts_exe)
        if s.follow_timetable and self.until is None:
            occ = active_slot(self.slots, s)
            if occ is not None:
                self.until = occ.end
                self.label = self.label or occ.slot.name
                log.info("시간표의 '%s' 수업 중입니다. %s 에 마칩니다.", occ.slot.name,
                         occ.end.strftime("%H:%M"))
        self.label = self.label or f"송출_{datetime.now():%H%M}"

        self.token = self._make_token()
        self.started = time.time()
        reason = "사용자가 멈춤"
        try:
            node = None
            if s.ts_enabled:
                node = self._node()
            if s.server == "builtin":
                self._hub = hub.Hub(max_listeners=s.max_listeners, client_buffer_kb=s.client_buffer_kb)
                if s.login:
                    self._gate = self._make_gate()       # 서버를 다시 열어도 로그인은 그대로
                    if not gate.ready():                 # 수업을 비우지 않게 송출은 시작함. 저장하면 바로 들어갈 수 있음
                        log.error("%s", gate.NOT_READY)
                if s.screen.enabled:
                    self._screen = screen.Screen(s.screen)
                try:
                    host = self._bind_host(node)
                except StreamError:
                    # direct 인데 아직 Tailscale IP 가 없음. 붙으면 그 IP 로 다시 엽니다.
                    host = "127.0.0.1"
                self._open_server(host)

            # 화면도 중계하면 소리가 안 나와도 주소부터 엽니다. 소리는 _loop 가 계속 되살립니다.
            if (not self._try_start() and self._screen is None
                    and not self._recover("시작 직후 소리가 나오지 않음")):
                reason = "시작하지 못함"
                log.error("송출을 시작하지 못했습니다. 장치 설정을 확인하세요 (python -m syncnote devices).")
                return 1

            if s.ts_enabled and s.ts_require_online and not (node and node.running and node.online):
                node = self._wait_online()
                if node is None:
                    reason = "Tailscale 에 연결되지 못함"
                    return 1
                if self._hub is not None and s.ts_mode == "direct" and not s.bind:
                    self._open_server(self._bind_host(node))

            if node is not None:
                self._exposed = tailnet.expose(self._ts_exe, s.ts_mode, s.ts_https_port,
                                               self._local_port(),
                                               override_existing=s.ts_override_existing)
            self.link = self._link_for(node)
            info = self._info(node, self.link)
            print(f"\n듣기: {self.link}")
            if info.player:
                print(f"재생 페이지: {info.player}")
            if self.until:
                print(f"시간표에 따라 {self.until:%H:%M} 에 마칩니다.")
            print("멈추려면 Ctrl+C\n")
            log.info("송출 링크: %s", tailnet.redact(self.link))
            if notifier is not None and node is not None:
                notifier.link_created(info, reason="start")

            reason = self._loop(notifier, node)
            return 0
        except KeyboardInterrupt:
            reason = "사용자가 멈춤"
            return 0
        finally:
            self._teardown()
            if notifier is not None:
                notifier.stopped(reason=reason, minutes=(time.time() - self.started) / 60,
                                 listeners=self._hub.total_listeners if self._hub else 0,
                                 rollbacks=self.rollbacks)

    def _loop(self, notifier, node) -> str:  # noqa: C901 - 감시 항목이 많습니다
        s = self.settings
        next_check = time.time() + s.ts_link_check_sec
        idle_since = time.time()
        offline_logged = False
        while not self.stop_event.wait(self.tick):
            now = time.time()

            # 1) 시간표가 최우선: 수업이 끝나면 끝, 끝나기 전에는 아래 어떤 조건도 멈추지 않음
            if self._past_until():
                return f"시간표 종료 ({self.until:%H:%M})"
            self._adopt_slot()

            # 2) 최대 송출 시간: 기본은 멈추지 않고 롤백(새 인코더로 순환)
            if s.max_duration_minutes > 0 and now - self._segment_started >= s.max_duration_minutes * 60:
                if s.on_max_duration == "stop" and self.until is None:
                    return f"최대 송출 시간 {s.max_duration_minutes:g}분 도달"
                if not self._recover(f"최대 송출 시간 {s.max_duration_minutes:g}분 순환"):
                    return "롤백 실패"

            # 3) 청취자 없음: 시간표 밖에서만, 설정했을 때만
            if self._hub is not None:
                if self._hub.count > 0 or (self._screen is not None and self._screen.viewers > 0):
                    idle_since = now
                elif (self.until is None and s.idle_stop_minutes > 0
                      and now - idle_since >= s.idle_stop_minutes * 60):
                    return f"청취자 없이 {s.idle_stop_minutes:g}분 지남"

            # 4) 인코더·서버 상태
            if ((self._encoder is None or not self._encoder.alive)
                    and not self._recover(f"인코더가 멈춤 ({getattr(self._encoder, 'error', '') or 'ffmpeg 종료'})")):
                return "롤백 실패" if not self._past_until() else f"시간표 종료 ({self.until:%H:%M})"
            if self._server_thread is not None and not self._server_thread.is_alive():
                log.warning("오디오 서버가 멈췄습니다. 다시 엽니다.")
                self._open_server(self._bound)

            # 5) Tailscale: 링크 변화, serve 설정 사라짐
            if node is None or s.ts_link_check_sec <= 0 or now < next_check:
                continue
            next_check = now + s.ts_link_check_sec
            try:
                fresh = self._node()
            except Exception as exc:
                log.warning("Tailscale 상태를 읽지 못했습니다: %s", exc)
                continue
            if not (fresh and fresh.running and fresh.online):
                if not offline_logged:
                    log.warning("Tailscale 연결이 끊겼습니다. 송출은 계속하고, 돌아오면 링크를 다시 확인합니다.")
                    offline_logged = True
                continue
            offline_logged = False
            if self._exposed and not tailnet.port_in_use(tailnet.serve_status(self._ts_exe),
                                                         s.ts_https_port):
                log.warning("tailscale %s 설정이 사라져 다시 켭니다(롤백).", s.ts_mode)
                try:
                    tailnet.expose(self._ts_exe, s.ts_mode, s.ts_https_port, self._local_port(),
                                   override_existing=True)
                    self.rollbacks += 1
                except tailnet.TailscaleError as exc:
                    log.error("tailscale %s 를 다시 켜지 못했습니다: %s", s.ts_mode, exc)
            # direct 모드는 서버가 Tailscale IP 에 묶여 있습니다. IP 가 바뀌면
            # 링크만 고쳐서는 안 열립니다 — 새 IP 로 다시 엽니다.
            if (self._hub is not None and s.ts_mode == "direct" and not s.bind
                    and fresh.ipv4 and fresh.ipv4 != self._bound):
                log.info("Tailscale IP 가 바뀌어 서버를 %s 로 다시 엽니다.", fresh.ipv4)
                self._open_server(fresh.ipv4)
            link = self._link_for(fresh)
            if link != self.link:
                log.info("송출 링크가 바뀌었습니다: %s -> %s",
                         tailnet.redact(self.link), tailnet.redact(link))
                self.link = link
                print(f"\n새 링크: {link}")
                if notifier is not None:
                    notifier.link_created(self._info(fresh, link), reason="change")
        return "중지 요청"

    def _teardown(self) -> None:
        s = self.settings
        if self._encoder is not None:
            self._encoder.stop()
        if self._hub is not None:
            self._hub.close()
        if self._screen is not None:
            self._screen.close()
        if self._console is not None:
            self._console.close()
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
        if self._exposed and s.ts_teardown:
            tailnet.unexpose(self._ts_exe, s.ts_mode, s.ts_https_port)
