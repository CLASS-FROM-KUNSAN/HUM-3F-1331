"""화면 실시간 중계. 녹화와 따로 돕니다.

녹화기(recorder/video.py)와 ffmpeg 도, 파일도, 잠금도 나눠 쓰지 않습니다. 그래서 녹화가 없어도, 녹화 중에도
같이 돌고, 여기서 난 오류가 녹화나 소리 중계를 멈추지 않습니다. 화면을 고르는 규칙만 녹화기 것을 빌립니다.

  - **보는 사람이 있을 때만** ffmpeg 를 띄우고, 마지막 사람이 나가면 LINGER 초 뒤에 끕니다.
  - Windows 에서는 우선순위를 낮춰 띄웁니다 — CPU 가 모자라면 중계가 끊기지, 녹화가 끊기지 않게.
  - 형식은 MJPEG(그림의 연속). 아이폰 Safari 를 포함해 브라우저가 플러그인 없이 바로 그립니다.
  - 느린 사람은 건너뛴 그림을 받지 않고 늘 가장 새 그림을 받습니다. 화면이 그대로면 보내지 않습니다.
"""

from __future__ import annotations

import os
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from ..logging_setup import get as get_logger

log = get_logger("stream.screen")

LINGER = 10.0                # 마지막 사람이 나간 뒤 이만큼 더 돌림(새로고침마다 다시 띄우지 않게)
KEEPALIVE = 2.0              # 화면이 그대로여도 이 간격으로는 다시 보냄(끊긴 접속을 알아채게)
STALL = 15.0                 # 첫 그림이든 다음 그림이든 이만큼 안 나오면 멈춘 것으로 보고 다시 띄움
MAX_FRAME = 16 * 1024 * 1024
SOI, EOI = b"\xff\xd8", b"\xff\xd9"


@dataclass
class ScreenSettings:
    enabled: bool = False
    fps: int = 5
    width: int = 1280
    quality: int = 6
    monitor: int = 0
    window_title: str = ""
    draw_mouse: bool = True
    max_viewers: int = 3


def command(s: ScreenSettings, *, exe: str | None = None, input_args: list[str] | None = None) -> list[str]:
    if input_args is None:
        from pathlib import Path

        from ..recorder.video import VideoRecorder

        # 늘 gdigrab: 녹화가 ddagrab 을 쓰고 있어도 겹치지 않고, 모니터를 좌표로 정확히 고름
        input_args = VideoRecorder(out_dir=Path(), backend="gdigrab", fps=s.fps, window_title=s.window_title,
                                   monitor=s.monitor, draw_mouse=s.draw_mouse)._input_args()
    if exe is None:
        from ..recorder.ffmpeg_util import find_ffmpeg
        exe = find_ffmpeg()
    # 원본보다 크게 늘리지 않음. 쉼표는 필터 문법과 겹쳐 \, 로 적음
    scale = [f"scale=min({int(s.width)}\\,iw):-2:flags=bilinear"] if s.width > 0 else []
    return [exe, "-hide_banner", "-loglevel", "error", "-nostdin", *input_args,
            "-an", "-vf", ",".join([*scale, "format=yuvj420p"]), "-r", str(s.fps),
            "-c:v", "mjpeg", "-q:v", str(s.quality), "-threads", "2", "-f", "image2pipe", "pipe:1"]


def split_frames(read: Callable[[], bytes]) -> Iterator[bytes]:
    """이어진 JPEG 들을 한 장씩. (JPEG 본문의 FF 는 FF00 으로 적히므로 FFD9 는 끝에만 나옵니다.)"""
    buf = b""
    while data := read():
        buf += data
        while True:
            start = buf.find(SOI)
            if start < 0:
                buf = buf[-1:]                       # 표시가 두 덩어리에 걸쳤을 수 있음
                break
            end = buf.find(EOI, start + 2)
            if end < 0:
                buf = buf[start:]
                if len(buf) > MAX_FRAME:
                    raise ValueError("그림 한 장이 너무 큽니다")
                break
            yield buf[start:end + 2]
            buf = buf[end + 2:]


@dataclass
class Screen:
    """보는 사람이 있는 동안만 화면을 잡아 가장 새 그림 한 장을 들고 있음."""

    settings: ScreenSettings
    build: Callable[[ScreenSettings], list[str]] = command
    linger: float = LINGER
    stall: float = STALL
    retry: tuple[float, float] = (2.0, 30.0)
    viewers: int = 0
    total_viewers: int = 0
    closed: bool = False
    error: str = ""
    _seq: int = 0
    _frame: bytes = b""
    _proc: subprocess.Popen | None = None
    _thread: threading.Thread | None = None
    _left_at: float = 0.0
    _cond: threading.Condition = field(default_factory=threading.Condition)

    # -- 보는 사람 ----------------------------------------------------------
    def join(self) -> bool:
        with self._cond:
            if self.closed or (self.settings.max_viewers > 0 and self.viewers >= self.settings.max_viewers):
                return False
            self.viewers += 1
            self.total_viewers += 1
            if self._thread is None:
                self._thread = threading.Thread(target=self._run, name="stream-screen", daemon=True)
                self._thread.start()
        return True

    def leave(self) -> None:
        with self._cond:
            self.viewers -= 1
            self._left_at = time.monotonic()

    def next(self, seen: int, timeout: float = KEEPALIVE) -> tuple[int, bytes] | None:
        """seen 다음의 가장 새 그림. timeout 동안 새것이 없으면 지금 것을 다시, 끝났으면 None."""
        with self._cond:
            self._cond.wait_for(lambda: self.closed or self._seq != seen, timeout)
            return None if self.closed else (self._seq, self._frame)

    # -- 잡기 ---------------------------------------------------------------
    def _wanted(self) -> bool:
        return not self.closed and (self.viewers > 0 or time.monotonic() - self._left_at < self.linger)

    def _run(self) -> None:
        wait = self.retry[0]
        while True:
            with self._cond:
                if not self._wanted():
                    self._thread, self._frame = None, b""    # 나간 뒤의 화면을 다음 사람에게 보이지 않게
                    self._seq += 1
                    return
            began = time.monotonic()
            why = self._capture()
            if time.monotonic() - began > 60:
                wait = self.retry[0]
            with self._cond:
                if not self._wanted():
                    continue
                if why != self.error:
                    log.warning("화면 중계가 끊겨 다시 시도합니다(녹화·소리에는 영향 없음): %s", why)
                self.error = why
                self._cond.wait_for(lambda: not self._wanted(), wait)
            wait = min(wait * 2, self.retry[1])

    def _capture(self) -> str:
        """ffmpeg 한 번. 끝난 이유."""
        try:
            flags = (getattr(subprocess, "CREATE_NO_WINDOW", 0)
                     | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0)) if os.name == "nt" else 0
            proc = subprocess.Popen(self.build(self.settings), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, creationflags=flags)
        except Exception as exc:  # noqa: BLE001 — ffmpeg 없음, 모니터 번호 틀림 등
            return f"{type(exc).__name__}: {exc}"
        self._proc = proc
        alive = [time.monotonic()]
        done = threading.Event()

        def watch() -> None:
            """읽기가 막혀 있어도 아무도 안 보거나 멈췄으면 끔."""
            while not done.wait(0.5):
                if not self._wanted() or time.monotonic() - alive[0] > self.stall:
                    proc.kill()
                    return

        threading.Thread(target=watch, name="stream-screen-watch", daemon=True).start()
        why = "ffmpeg 종료"
        try:
            for frame in split_frames(lambda: proc.stdout.read1(65536)):
                alive[0] = time.monotonic()
                if frame == self._frame:
                    continue
                with self._cond:
                    self._frame, self.error = frame, ""
                    self._seq += 1
                    self._cond.notify_all()
            if time.monotonic() - alive[0] > self.stall:
                why = "그림이 나오지 않음"
        except (OSError, ValueError) as exc:
            why = str(exc)
        finally:
            done.set()
            proc.kill()
            proc.wait()
            proc.stdout.close()
            self._proc = None
        return why

    @property
    def running(self) -> bool:
        return self._proc is not None

    def close(self) -> None:
        with self._cond:
            self.closed = True
            self._cond.notify_all()
            t = self._thread
        if t is not None:
            t.join(timeout=5)
