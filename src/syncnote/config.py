"""config.toml 로드, 검증, 기본값 병합."""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    try:
        import tomli as tomllib  # type: ignore
    except ImportError as exc:  # pragma: no cover
        raise SystemExit(
            "Python 3.11 미만에서는 'tomli' 가 필요합니다: pip install tomli"
        ) from exc


class ConfigError(Exception):
    """설정이 잘못됐을 때."""


# ---------------------------------------------------------------------------
# 기본값. config.toml 에 없는 키는 여기서 채웁니다.
# ---------------------------------------------------------------------------
# 성적·출석·진도율은 본인 개인정보입니다. 수집은 선택이고, 켜더라도
# 기본적으로 릴리스에는 올리지 않습니다. 업로드 제외 목록의 기본값과
# 경고 문구가 같은 목록을 보도록 한곳에 둡니다 — 따로 적어 두면
# 둘 중 하나만 고쳐져서 조용히 어긋납니다.
SENSITIVE_MENUS: tuple[str, ...] = ("grade", "attendance", "progress")

DEFAULTS: dict[str, Any] = {
    "general": {
        "data_dir": "",
        "log_level": "INFO",
        "log_retention_days": 30,
        "machine_label": "",
    },
    "github": {
        "enabled": True,
        "owner": "",
        "repo": "",
        # 릴리스는 전부 일 단위(<접두사>-년-월-일). 언제 것인지 이름만 보고 알 수 있게.
        "tag_prefix_eclass": "eclass",
        "tag_prefix_recording": "recordings",
        "tag_prefix_lecture": "lecture-recordings",
        "draft": False,
        "prerelease": False,
        "split_size_mb": 1900,
        "retry_count": 4,
        "retry_backoff": 2.0,
        "delete_local_after_upload": False,
        # 레포는 학기마다 새로 만듭니다. 없는 레포를 코드가 직접 만들지는
        # 기본적으로 않습니다 — 레포 생성은 토큰에 더 센 권한을 요구하고
        # 조직 정책으로 막혀 있는 경우가 흔합니다. 켜면 CloneUp 과 같은
        # 방식으로 만들되 auto_init 은 켭니다(릴리스 태그에 기본 브랜치 필요).
        "create_missing_repos": False,
        "repo_private": True,
    },
    "eclass": {
        "enabled": True,
        "base_url": "",
        "login_url": "",
        "username": "",
        "headless": True,
        "timeout_ms": 30000,
        "request_delay_sec": 1.0,
        "courses": [],
        "exclude_courses": [],
        "menus": {
            "curriculum": True,
            "lecture_list": True,
            "syllabus": True,
            "course_info": True,
            "notice": True,
            "qna": True,
            "materials": True,
            "assignment": True,
            "attendance": False,
            "team": False,
            "progress": False,
            "grade": False,
            "message": True,
            "account": True,   # 계정 레벨 메뉴(학습시간표·도우미 공지/FAQ 등), 개인정보 마스킹
        },
        "message_boxes": ["RECEIVE"],
        # 텍스트(.md) 옆에 같은 이름의 화면 스크린샷(.png)을 남깁니다.
        "screenshots": True,
        # 텍스트(.md) 옆에 '한 파일짜리' 전체 HTML(.html)도 남깁니다.
        # 렌더된 DOM + 이미지/CSS/폰트 인라인(SingleFile 방식), 개인정보 마스킹.
        # 과제/첨부 파일 다운로드는 이와 별개로 그대로 동작합니다.
        "capture_html": True,
        # 과목 = 레포지터리. 비우면 예전처럼 github.owner/repo 한 곳으로
        # 전부 올립니다. 적기 시작하면 그 목록이 이 PC 의 담당 전부입니다.
        # (수집 대상을 고르는 eclass.courses 와는 다른 것입니다 —
        #  저쪽은 '무엇을 받을지', 이쪽은 '어디로 올릴지'.)
        "course_repos": [],
        "risky": {
            "i_understand_the_risk": False,
            "exam": False,
            "survey": False,
            "discussion": False,
        },
        "upload": {
            "enabled": True,
            # 대상 저장소가 public 이면 올리지 않는 안전장치(동급생 이름·화면·파일명 등
            # 개인정보가 섞일 수 있음). **사용자 요청으로 기본은 끔(false)** — public 레포에도
            # 올립니다. 개인정보가 걱정되면 레포를 private 로 두거나 이 값을 true 로 켜세요.
            "block_public": False,
            "exclude_menus": list(SENSITIVE_MENUS),
            "allow_extensions": [],
            "max_file_mb": 0,
        },
        "menu_ids": {},
    },
    "recording": {
        "enabled": True,
        "container": "mkv",
        "segment_minutes": 30,
        "max_duration_minutes": 240,
        "pre_roll_minutes": 2,
        "post_roll_minutes": 3,
        "video": {
            "enabled": True,
            "backend": "gdigrab",
            "fps": 10,
            "scale_width": 1280,
            "scale_height": 0,
            "preset": "veryfast",
            "crf": 30,
            "window_title": "",
            "monitor": 0,
            # 모니터가 여러 개일 때 각각 독립 파일로 녹화합니다.
            # 예: [1, 2]  -> <stem>_mon1.mkv, <stem>_mon2.mkv
            # 비우면([]) monitor 단수 설정을 그대로 씁니다.
            "monitors": [],
            "draw_mouse": True,
        },
        "audio": {
            "enabled": True,
            "backend": "soundcard",
            "samplerate": 48000,
            "channels": 2,
            "system_enabled": True,
            "system_device": "",
            "system_gain_db": 0.0,
            "mic_enabled": True,
            "mic_device": "",
            "mic_gain_db": 0.0,
            "stereo_mix_enabled": True,
            "stereo_mix_device": "",
            # 마이크 소리 처리(recorder/micdsp.py): "program" = 장치 처리 끄고(RAW) 프로그램이 똑같이
            "mic_processing": "program",
            "mic_dsp_highpass_hz": 90,
            "mic_dsp_aec": True,
            "mic_dsp_ns_db": 20,
            "mic_auto_gain": True,
            "mic_auto_gain_max_db": 40.0,
            "track_layout": "separate",
            "silence_warn_sec": 60,
            # 모든 트랙이 동시에 이만큼 무음이면 멈춥니다(예약·감지 녹화만).
            # 수동 녹화는 경고만 합니다 — 사용자가 직접 시작한 것을
            # 코드가 멈추면 안 됩니다.
            "silence_stop_sec": 900,
            "silence_abort_sec": 3600,
            # '완전 무음' 기준. 기본 1e-4 는 너무 관대해서 아주 작은
            # 잡음에도 '소리가 있다' 가 됩니다.
            "silence_peak": 1e-5,
            "mic_auto_select": True,
            "mic_probe_sec": 1.5,
            # 자동 선택에서 '쓸 만한 신호' 하한(최대 진폭, 0~1). mic_probe_sec 동안
            # 한 번도 이 값을 넘지 못한 마이크는 살아 있다고 보지 않습니다.
            # 1e-4 = -80 dBFS. 실측: 빈 단자 4.3e-5, 정상 마이크 3.9e-4.
            # 거부가 아니라 순위 강등이라, 전부 미달이면 그중 가장 센 것을 씁니다.
            "mic_silent_peak": 1e-4,
            "use_vad": False,
            "vad_model_path": "",
        },
        "triggers": {
            "manual": True,
            # 진짜 스위치(기본 true). 예전 schedule_enabled·watch_enabled 는 어디서도
            # 읽지 않았고 기존 config.toml 들에 false 로 남아 있어, 그 이름을 살리면
            # 업데이트하는 순간 자동 녹화가 멈춥니다. 그래서 새 이름으로 바꿨습니다.
            "schedule": True,
            "watch": True,
            # 예시 파일(config.example.toml)과 같은 값이어야 합니다.
            # 다르면 사용자가 이 줄을 지웠을 때 감시가 조용히 아무것도
            # 하지 않게 됩니다. tests/test_config.py 가 둘을 대조합니다.
            "watch_processes": ["Zoom.exe", "Webex.exe", "Teams.exe"],
            "watch_window_titles": [],
            "watch_interval_sec": 15,
            "watch_stop_grace_sec": 60,
        },
        "upload": {
            # 녹화를 public 저장소에 올리지 않는 안전장치. 기본은 끔(올림) —
            # 강의실 PC 의 녹화 저장소가 public 으로 운영되기 때문입니다.
            "block_public": False,
        },
        # record guard: 녹화 중이 아닐 때 늘 '정상 파일 → 업로드 → 원격 확인' 으로 모음
        "guard": {
            "enabled": True,
            "interval_minutes": 5,
            "quiet_before_class_minutes": 10,
            "max_attempts": 6,
            "verify_remote": True,
        },
        # C: 가 모자랄 때(storage.py). 사용자 결정: 비상 5GB · 10GB 아래면 다른 드라이브 · USB 포함.
        "storage": {
            "reserve_gb": 5,
            "overflow_below_gb": 10,
            "overflow_removable": True,
            "overflow_dir_name": "sync-note-overflow",
        },
        "timetable": [],
        # 시간이 겹치는 수업: merge(하나로 이어서, 기본) / first(앞 수업 우선) / last(뒤 수업 우선)
        "overlap": "merge",
        # 쉬는 날. 이 날짜의 수업은 녹화·송출 일정에서 건너뜁니다.
        # [[recording.holidays]] date = "YYYY-MM-DD", name = "..."
        "holidays": [],
        # 터미널 녹음기(FFmpeg / SoX / arecord). 소리만 받습니다.
        # `python -m syncnote audio record` 와 cron·작업 스케줄러용입니다.
        "terminal": {
            "backend": "auto",
            "source": "mic",
            "device": "",
            "seconds": 3600,
            "format": "wav",
            "filename": "record_%Y%m%d_%H%M%S",
            "out_dir": "",
            "samplerate": 44100,
            "channels": 2,
            "vad": False,
            "vad_threshold": "3%",
            "vad_start_sec": 0.1,
            "vad_stop_sec": 3.0,
            # 작업 스케줄러가 매일 이 시각(HH:MM)에 터미널 녹음을 돌리게 — 비우면 TerminalAudio
            # 작업을 등록하지 않음(자동 치유 대상도 아님). 채우면 등록·치유 대상이 됨.
            "schedule_at": "",
        },
    },
    # 실시간 오디오 송출 (Tailscale 망 안에서만). `python -m syncnote stream start`
    # 각 항목의 뜻은 config.example.toml 과 docs/STREAMING.md 에 있습니다.
    "incidents": {
        "enabled": True,
        "repo": "",
        "labels": ["incident"],
        "min_comment_minutes": 10,
        "context_lines": 40,
        "max_writes_per_flush": 15,
    },
    "remote_ops": {
        "enabled": True,
        "repo": "",
        "owner_login": "",
        "require_admin": True,
        "allow_destructive": True,
        "poll_interval_minutes": 30,
    },
    "update": {
        "enabled": True,
        "remote": "origin",
        "branch": "main",
        "install_requirements": True,
        "restart_tasks": True,
        # 녹화 중에도 git pull 까지는 할지. 기본 켬 — 고친 코드가 수업이 끝날 때까지 못
        # 들어오면 하루 종일 고장 난 채로 도는 PC 가 생긴다.
        #
        # 켜도 녹화를 깨뜨리는 두 가지는 녹화가 끝난 뒤로 미룬다(1분마다 도니 곧 이어서 함):
        #   - pip install : 녹화가 쓰는 numpy·soundcard 교체 -> 파일 잠금 실패(WinError 5/32)
        #                   또는 녹화가 그 자리에서 죽음
        #   - 작업 재시작  : 돌고 있는 녹화를 그냥 끝냄
        # 받은 코드와 돌고 있는 프로세스가 잠시 섞이는 것이 싫으면 false.
        "while_recording": True,
    },
    "stream": {
        "server": "builtin",
        # true 면 작업 스케줄러가 로그온 시 StreamSchedule 을 등록해 시간표대로 송출(등록·치유 대상).
        #
        # 기본 켬. 수업마다 사람이 송출을 시작하는 것을 잊으면 그 수업은 통째로 중계되지
        # 않고, 끝나고서야 안다. 시간표가 비어 있으면 송출할 시간대가 없어 아무 일도
        # 일어나지 않으므로, 켜 두는 쪽이 안전하다.
        #
        # ※ 노출: 기본은 mode = "serve"(tailnet 안에서만) + auth = "login"(게이트 셋). [stream.issue] enabled 가
        #   기본 true 라 주소와 수업 시각은 GitHub 이슈로 게시되지만, 주소만으로는 열리지 않는다.
        "schedule_enabled": True,
        # 교실 수업에서 들어야 하는 것은 말소리입니다. "system"(스피커 루프백)은 PC 가
        # 재생하는 소리만 보내므로 교실에서 하는 말이 한 마디도 들어가지 않습니다.
        "source": "mic",
        "mic_auto_gain": True,
        "mic_auto_gain_max_db": 40.0,
        "capture": "auto",
        "device": "",
        # device 를 비웠을 때 OS 기본 마이크를 그대로 믿지 않고 시험해 고릅니다.
        # 실기 PC 의 기본 마이크가 신호 0 인 가상 장치('Audio Share')였습니다.
        "mic_auto_select": True,
        "codec": "mp3",
        "bitrate_kbps": 96,
        "samplerate": 48000,
        "channels": 2,
        "port": 8765,
        "bind": "",
        "path": "/live",
        "player_page": True,
        "title": "실시간 송출",
        "max_listeners": 0,
        "client_buffer_kb": 2048,
        # "login" = 기기 → 학번 → Windows 계정(관리 서버와 같은 게이트, 접속은 따로), "token" = 링크의 토큰
        "auth": "login",
        "allowed_devices": [],
        "require_token": True,
        "token": "",
        "token_bytes": 16,
        # 멈춤 조건은 기본으로 전부 '없음'. 최대 송출 시간은 멈추지 않고 롤백(순환)합니다.
        "max_duration_minutes": 0,
        "on_max_duration": "rollback",
        "idle_stop_minutes": 0,
        "min_uptime_sec": 5,
        # source="mic" 일 때 min_uptime_sec 동안 이 최대 진폭을 한 번도 못 넘으면 '무음 장치'
        # 로 적어 두고 다음 후보를 봅니다(거부가 아니라 순위 강등 — 끝내 없으면 그걸로 송출).
        # 1e-4 = -80 dBFS. '정확히 0' 만 거르면 빈 단자(실측 4.1e-5)를 통과시킵니다.
        "silent_peak": 1e-4,
        "restart_on_failure": 0,
        "restart_backoff_sec": 5,
        "restart_backoff_max_sec": 120,
        "fallback_default_device": True,
        # 시간표(recording.timetable)가 최우선
        "follow_timetable": True,
        "timetable_slots": [],
        "pre_roll_minutes": 0,
        "post_roll_minutes": 0,
        "tailscale": {
            "enabled": True,
            "mode": "serve",
            "https_port": 443,
            "use_magicdns": True,
            "exe": "",
            "link_check_sec": 60,
            "require_online": True,
            "override_existing": True,
            "teardown": True,
        },
        "icecast": {
            "host": "127.0.0.1",
            "port": 8000,
            "mount": "/live",
            "user": "source",
        },
        "issue": {
            "enabled": True,
            "owner": "",
            "repo": "",
            "title": "[실시간 송출] {label} — {started}",
            "body": "",
            "labels": ["live-stream"],
            "label_color": "d93f0b",
            "assignees": [],
            "mentions": [],
            "include_token": True,
            "on_change": "new",
            "close_previous": True,
            "comment_on_stop": True,
            "close_on_stop": True,
            "dedupe": True,
            "require_private_repo": True,
            "comment_on_rollback": False,
        },
        # 화면 중계. 녹화와 따로 돌고, 로그인한 사람이 보고 있을 때만 화면을 잡는다.
        # 시간표 송출이 자동으로 뜨는 PC 가 있어 기본은 끔 — 화면은 켠 사람이 알고 있어야 한다.
        "screen": {
            "enabled": False,
            "fps": 5,
            "width": 1280,
            "quality": 6,
            "monitor": 0,
            "window_title": "",
            "draw_mouse": True,
            "max_viewers": 3,
        },
    },
    "transcribe": {
        "enabled": True,
        "engine": "faster-whisper",
        "language": "ko",
        "formats": ["txt", "srt"],
        "source_track": "system",
        "batch": {
            "enabled": True,
            "model": "small",
            "device": "auto",
            "compute_type": "int8",
            "cpu_threads": 0,
            "mode": "queue",
            "vad_filter": True,
        },
        "realtime": {
            "enabled": False,
            "model": "tiny",
            "device": "cpu",
            "compute_type": "int8",
            "cpu_threads": 2,
            "chunk_sec": 8,
            "overlap_sec": 1.5,
            "print_to_console": True,
        },
        # 디코딩 설정. 조사 자료(docs/research/03-whisper-korean.md)의 환각 억제 권고를
        # 기본값으로 둔다. 코드에 상수로 박아 두지 않는 이유: 자료가 "한 설정을 모든
        # 환경의 정답으로 고정할 수 없다, 같은 녹음으로 비교하라" 고 반복해서 경계한다.
        "decode": {
            # 비음성 오디오 실험에서 beam 1 의 환각률이 가장 낮았고, 키우면 늘었다.
            "beam_size": 1,
            # 온도 사다리. 첫 값 0 으로 결정적으로 시작하고, 반복 루프에 빠지면 한 칸씩
            # 올려 탈출한다(Whisper 의 기본 폴백).
            #
            # 2026-12-11 실측: 단일 값 0.0 으로 고정했더니 폴백이 꺼져서, VAD 를 끈
            # 61초 오디오에서 "1. 2. 2. 3. 3. 4. 5. 5. 5…" 로 무너졌다(핵심어 적중
            # 9/11 -> 5/11). 자료는 temperature 0 을 '비교의 출발점' 으로 말했을 뿐
            # 영구 설정으로 권하지 않았다. 사다리를 지운 것이 잘못이었다.
            "temperature": [0.0, 0.2, 0.4, 0.6, 0.8, 1.0],
            # 무음 뒤에 이전 문장을 문맥으로 넘기면 반복·환각이 누적된다.
            # cleanup.py 가 그 반복을 사후에 걸러 왔는데, 그 원인이 이 설정이다.
            "condition_on_previous_text": False,
            # faster-whisper 내부 '무음 건너뛰기' 기준. 1.0 = 끔(기본).
            # 건너뛴 구간은 cleanup·review.json 을 거치지 않고 흔적 없이 사라진다.
            # 실제 42분 강의에서 0.6(faster-whisper 기본)이 강의 30초 창 5개를 지웠다.
            "no_speech_threshold": 1.0,
            # 강의 용어 힌트. 긴 문장이 아니라 용어·표기 규칙만 짧게.
            "initial_prompt": "",
            # 한 줄에 한 용어. 적어 두면 initial_prompt 를 자동으로 만든다.
            "term_file": "",
        },
        # faster-whisper 내부 Silero VAD 파라미터. vad_filter 가 켜졌을 때만 쓴다.
        # 예전에는 min_silence_duration_ms 만 코드에 박혀 있었다.
        "vad": {
            "min_silence_ms": 800,
            # 말의 첫소리·끝소리가 잘리지 않게 앞뒤로 남기는 여유.
            "speech_pad_ms": 300,
            # 이보다 짧은 '음성' 은 클릭음·키보드 소리로 보고 버린다.
            "min_speech_ms": 500,
            # Silero 음성 판정 임계값.
            "threshold": 0.5,
            # VAD 상태를 이 간격(초)마다 새로 시작. 0=끔. 끄면 수업 전 소음에서
            # 상태가 '말소리 없음' 에 고정돼 강의 대부분을 버린다(실측, vadreset.py).
            "reset_s": 30,
        },
        "cleanup": {
            "enabled": True,
            "drop_hallucinations": True,
            "no_speech_threshold": 0.85,
            "max_repeats": 3,
            "extra_phrases": [],
            "use_logprob_rule": True,
            # 괄호·기호만 있는 표기형 환각([음악], ♪♪♪) 제거.
            "drop_placeholders": True,
            # 2단어 이하 짧은 구간에 적용하는 낮은 무음 기준.
            "short_segment_no_speech": 0.5,
            # 버린 구간을 <파일>.review.json 에 몇 개까지 남길지. 0 = 안 씀.
            "review_max": 200,
        },
        "openai": {
            "model": "whisper-1",
            "chunk_minutes": 10,
        },
    },
    # 강의실 PC 의 홈 디렉터리 백업. 기본은 꺼져 있습니다 — Actions 러너가
    # 예시 설정으로 돌 때 러너의 홈을 올리면 안 됩니다.
    "backup": {
        "home": {
            "enabled": False,
            "root": "",              # 비우면 %USERPROFILE%
            "tag_prefix": "home",    # 릴리스 home-2026-11-13
            "bundle_mb": 1800,
            "exclude_names": [
                "ntuser.*",
                "usrclass.dat*",
                "PaceKeyChain",
                ".env",
                ".env.*",
                "*.pem",
                "*.key",
                "*.pfx",
                "*.p12",
                "id_rsa*",
                "id_ecdsa*",
                "id_ed25519*",
                "id_dsa*",
                "*.kdbx",
                "config.toml",
            ],
            "prune": {
                "enabled": False,
                "min_age_hours": 24,
            },
        },
    },
    # 활동 기록 — PDF 폼 **필드 값**(키 입력 아님)을 봉인 저장. 전용 기기 전용.
    # 기본 전부 꺼짐. 자세한 내용은 docs/ACTIVITY.md.
    "activity": {
        "enabled": False,
        "machine_is_private": False,     # 전용 기기 아니면 내용 캡처 0
        "follow_timetable": True,
        "timetable_slots": [],
        "keys_level": "field_commit",    # field_commit | document_save | field_debounce
        "debounce_ms": 800,
        # 캡처 지점(어댑터). 안 쓰는 경로는 기능이 아니라 공격면이라 기본 꺼짐.
        "adapters": {
            "pdfjs": False,
            "acrobat_web": False,
            "acrobat_js": False,
            "acrobat_uia": False,
        },
        # 웹 어댑터 허용 오리진. Adobe 기본 포함, PDF.js 데모는 제외.
        "origins": ["https://acrobat.adobe.com", "https://documentcloud.adobe.com"],
        "process_allowlist": ["Acrobat.exe"],  # 데스크톱 어댑터 프로세스 스코프
        # 정책 엔진 — 자격증명/민감 필드 제외 + 저장 전 레드액션
        "policy": {
            "drop_password": True,       # /Ff bit13 · type=password · IsPassword. 고정
            "exclude_signature": True,   # /FT /Sig
            "exclude_richtext": False,
            "name_blacklist": ["*ssn*", "*card*", "*cvv*", "*주민*", "*계좌*",
                               "*password*", "*secret*"],
            "redact_patterns": True,     # 저장 전 카드·주민번호 가림(완벽 아님)
        },
        # 하드웨어/OS 게이트 — 하나라도 실패하면 저장 거부(fail-closed)
        "gate": {
            "require_tpm2": True,
            "require_secure_boot": True,
            "require_vbs_hvci": True,
            "require_not_elevated": True,
            "require_no_debugger": True,
            "require_attestation": False,  # EK/quote. 켜면 미구현이라 fail-closed
            "read_enforces_gate": True,    # 대칭 차단. False 면 읽기는 경고 후 허용
        },
        # 저장·봉인
        "store": {
            "db_path": "",               # 비우면 <데이터>/activity/activity.db
            "dek_path": "",              # 비우면 <데이터>/activity/dek.bin (DPAPI 봉인)
            "public_key": "",
            "key_storage": "tpm",        # 추출 불가. TPM 없으면 저장 안 됨
            "require_hello": True,
            "recovery_key": False,       # 복구 불가 수용
            "retention_days": 0,
        },
        # C(데스크톱 Acrobat) 사이드카 워처. acrobat_js 어댑터가 떨군 필드 값을 읽음.
        "watch_acrobat": {
            "staging_dir": "",           # 비우면 <데이터>/activity/.staging
            "poll_sec": 1.0,
            "sweep_minutes": 5,          # 기동 시 이보다 묵은 사이드카는 삭제(평문 잔존 방지)
        },
        "upload": "sealed_only",         # off | sealed_only
        "pause_hotkey": "Ctrl+Alt+P",
    },
    # 상시 관리 서버(Tailscale 망 안, 3중 게이트). python -m syncnote admin-server — docs/ADMIN_SERVER.md
    "admin_server": {
        "enabled": True,
        "port": 8765,
        "https": False,                  # true 면 tailscale cert 로 https://<기기>.<tailnet>.ts.net:<포트>
        "allowed_devices": [],           # 비우면 같은 tailnet 의 모든 기기. 적으면 그 기기 이름만
        "session_idle_minutes": 30,
        "repo": "",                      # "owner/repo". 승인 코드·소유자 확인·접속 링크. 비우면 github.owner/repo
        "publish_link": True,            # 접속 링크를 위 저장소 설명란에 올림
    },
    # Alfred 카메라 독립 채널(강의 녹화와 분리). python -m syncnote.alfred
    "alfred": {
        "enabled": False,
        "audio_device": "",              # dshow 오디오 = VB-CABLE Output 이름
        "window_title": "",              # Alfred 뷰어 창 제목(없으면 region/전체화면)
        "region": "",                    # "x,y,w,h"
        "fps": 15,
        "video_crf": 28,
        "audio_bitrate_kbps": 128,
        "segment_minutes": 10,
        "tag_prefix": "alfred",          # 업로드 릴리스: alfred-YYYY-MM-DD
        "owner": "",                     # 비우면 github.owner
        "repo": "",                      # 비우면 github.repo(전용 레포 권장)
        "relay_enabled": True,
        "relay_mount": "/alfred",        # icecast mount — 강의 /live 와 분리
        "relay_bitrate_kbps": 96,
        "relay_codec": "mp3",            # mp3 | aac
        # 클라우드 녹화(docs/ALFRED_CLOUD.md): PC 없이 GitHub Actions 에서 웹뷰어 캡처
        "backend": "windows",            # windows=PC gdigrab+dshow / linux=클라우드 x11grab+pulse
        "display": ":0",                 # linux 백엔드의 X 디스플레이(클라우드는 :99)
        "viewer_url": "",                # 비우면 alfred.camera/webapp/viewer/ 기본
        # 신원 게이트(엉뚱한 카메라 수집 방지, 정확 일치) — enabled=true 면 필수.
        "expect_account": "",            # 로그인 email 또는 appUserId (env ALFRED_EXPECT_ACCOUNT)
        "expect_device": "",             # ac.viewer.device.resource (env ALFRED_EXPECT_DEVICE)
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    """base 를 복사해 override 값을 재귀적으로 덮어씁니다."""
    out = dict(base)
    for key, value in override.items():
        if key in out and isinstance(out[key], dict) and isinstance(value, dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


@dataclass
class Config:
    """설정 전체. 점 표기 경로로 읽습니다: cfg.get('recording.video.fps')"""

    data: dict[str, Any] = field(default_factory=dict)
    path: Path | None = None
    # 너그럽게 읽었을 때(load(lenient=True)) 무엇을 빼거나 기본값으로 대신했는지. 로그로 남깁니다.
    load_notes: list[str] = field(default_factory=list)

    # -- 조회 ---------------------------------------------------------
    def get(self, dotted: str, default: Any = None) -> Any:
        node: Any = self.data
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def section(self, dotted: str) -> dict[str, Any]:
        value = self.get(dotted, {})
        return value if isinstance(value, dict) else {}

    def __getitem__(self, dotted: str) -> Any:
        sentinel = object()
        value = self.get(dotted, sentinel)
        if value is sentinel:
            raise ConfigError(f"설정 키를 찾을 수 없습니다: {dotted}")
        return value

    # -- 경로 ---------------------------------------------------------
    @property
    def data_dir(self) -> Path:
        raw = str(self.get("general.data_dir", "")).strip()
        if raw:
            return Path(os.path.expandvars(raw)).expanduser().resolve()
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_DATA_HOME")
        if base:
            return Path(base).expanduser().resolve() / "sync-note"
        return Path.home() / ".sync-note"

    @property
    def machine_label(self) -> str:
        raw = str(self.get("general.machine_label", "")).strip()
        if raw:
            return raw
        import platform

        return platform.node() or "unknown-pc"


def default_config_path() -> Path:
    """config.toml 을 찾는 순서."""
    env = os.environ.get("SYNCNOTE_CONFIG")
    if env:
        return Path(env).expanduser().resolve()
    # 레포 루트 (src/syncnote/config.py -> ../../..)
    return (Path(__file__).resolve().parents[2] / "config.toml").resolve()


def load(path: str | Path | None = None, *, lenient: bool = False) -> Config:
    """설정을 읽어 기본값과 병합하고 검증합니다.

    lenient=True(녹화·송출 명령): 설정이 조금 틀렸다고 녹화를 시작하지 않으면 그날 수업이
    통째로 빕니다. 그래서 멈추지 않고 고칠 수 있는 만큼 고쳐 씁니다(cfg.load_notes 에 기록).
      - TOML 문법이 깨진 줄은 그 줄만 빼고 읽음(파일은 바꾸지 않음, settings_schema.salvage).
      - 검사에 걸린 키는 기본값으로 대신(예: container = "mkvv" → "mkv").
      - 그래도 남는 문제(여러 키가 얽힌 것)는 기록만 하고 계속.
    설정 파일이 아예 없거나 읽을 수 없을 때만 멈춥니다.
    """
    cfg_path = Path(path).expanduser().resolve() if path else default_config_path()
    notes: list[str] = []

    if not cfg_path.exists():
        example = cfg_path.with_name("config.example.toml")
        hint = f"\n  {example} 를 {cfg_path.name} 으로 복사한 뒤 수정하세요." if example.exists() else ""
        raise ConfigError(f"설정 파일이 없습니다: {cfg_path}{hint}")

    try:
        with cfg_path.open("rb") as fh:
            raw = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        if lenient:
            raw = _salvage_toml(cfg_path, notes)
            if raw is not None:
                return _lenient_finish(_deep_merge(DEFAULTS, raw), cfg_path, notes)
        raise ConfigError(
            f"{cfg_path} 의 TOML 문법이 잘못됐습니다.\n"
            f"  {exc}\n"
            "흔한 원인:\n"
            "  - 같은 키를 두 번 썼습니다\n"
            "  - 문자열에 따옴표를 빠뜨렸습니다\n"
            '  - 경로의 역슬래시를 하나만 썼습니다 (C:\\\\폴더 처럼 두 번 쓰거나 / 를 쓰세요)\n'
            "  - [섹션] 이름을 두 번 선언했습니다"
        ) from exc
    except OSError as exc:
        raise ConfigError(f"설정 파일을 읽을 수 없습니다: {cfg_path}\n  {exc}") from exc

    merged = _deep_merge(DEFAULTS, raw)
    if lenient:
        return _lenient_finish(merged, cfg_path, notes)
    cfg = Config(data=merged, path=cfg_path)
    validate(cfg)
    return cfg


def _salvage_toml(cfg_path: Path, notes: list[str]) -> dict | None:
    """깨진 줄만 빼고 읽은 TOML(파일은 그대로). 못 하면 None."""
    from . import settings_schema

    try:
        text, _enc = settings_schema.decode(cfg_path.read_bytes())
        fixed, broken = settings_schema.salvage(text)
        raw = tomllib.loads(fixed)
    except Exception:
        return None
    for b in broken:
        notes.append(f"설정 파일의 {b.describe()} — 이 줄은 빼고 읽었습니다(파일은 그대로)")
    return raw


_DOTTED = re.compile(r"(?<![\w.])([a-z_]+(?:\.[a-z0-9_]+)+)")


def _lenient_finish(merged: dict, cfg_path: Path, notes: list[str]) -> Config:
    """검사에 걸린 키를 기본값으로 대신하고, 남는 문제는 기록만 합니다."""
    cfg = Config(data=merged, path=cfg_path, load_notes=notes)
    errors = problems(cfg)
    if not errors:
        return cfg
    for msg in errors:
        for dotted in _DOTTED.findall(msg):
            default = _dig(DEFAULTS, dotted)
            if default is _MISSING:
                continue
            was = cfg.get(dotted, _MISSING)
            if was is _MISSING or was == default:
                continue
            _put(cfg.data, dotted, _copy(default))
            notes.append(f"설정 오류라 기본값으로 대신합니다: {dotted} = {was!r} → {default!r} ({msg})")
    for msg in problems(cfg):
        notes.append(f"설정 오류가 남아 있지만 녹화·송출은 계속합니다: {msg}")
    return cfg


_MISSING: Any = object()


def _dig(data: dict, dotted: str) -> Any:
    node: Any = data
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return _MISSING
        node = node[part]
    return node


def _put(data: dict, dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    node = data
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = value


def _copy(value: Any) -> Any:
    import copy

    return copy.deepcopy(value)


# ---------------------------------------------------------------------------
# 검증
# ---------------------------------------------------------------------------
# 예전 설정 키. 지금은 릴리스가 항상 일 단위라 값과 상관없이 무시합니다(경고만).
_RETIRED_TAG_KEYS = ("github.tag_strategy", "github.tag_strategy_eclass", "github.fixed_tag")
_VALID_TRACK_LAYOUTS = {"separate", "mixed", "both"}
_VALID_VIDEO_BACKENDS = {"gdigrab", "ddagrab"}
_VALID_AUDIO_BACKENDS = {"soundcard", "dshow"}
_VALID_TERMINAL_BACKENDS = {"auto", "ffmpeg", "sox", "arecord"}
_VALID_TERMINAL_SOURCES = {"mic", "system"}
_VALID_TERMINAL_FORMATS = {"wav", "mp3", "flac"}
_VALID_ENGINES = {"faster-whisper", "openai"}
_VALID_BATCH_MODES = {"immediate", "queue"}
_VALID_SOURCE_TRACKS = {"system", "mic", "both"}
_VALID_FORMATS = {"txt", "srt", "vtt", "json"}
_DAYS = {"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
_VALID_OVERLAP = {"first", "last", "merge"}


def _choice(cfg: Config, key: str, allowed: set[str], errors: list[str]) -> None:
    value = cfg.get(key)
    if value is not None and value not in allowed:
        errors.append(f"{key} = {value!r} 은(는) 허용되지 않습니다. 가능: {sorted(allowed)}")


def _positive(cfg: Config, key: str, errors: list[str], allow_zero: bool = False) -> None:
    value = cfg.get(key)
    if not isinstance(value, (int, float)):
        errors.append(f"{key} 는 숫자여야 합니다 (현재: {value!r})")
        return
    if value < 0 or (value == 0 and not allow_zero):
        errors.append(f"{key} 는 {'0 이상' if allow_zero else '0보다 큰 값'}이어야 합니다 (현재: {value})")


# 이름 몇 개를 넣어 보고 전부 맞으면 '모든 파일' 패턴입니다. 글자 목록으로
# 막으면 '?*' / '[!~]*' 같은 것이 빠져나갑니다(재검토). 스캔과 같은 규칙
# (소문자, fnmatchcase)으로 봅니다.
# '확장자 있는 이름 전부' 도 사실상 전부입니다('*.*' — 4차 검토).
_EXCLUDE_PROBES = ("a", "x.txt", "documents", "b c.pdf", "과제.hwp", "1")
_EXCLUDE_PROBES_EXT = ("x.txt", "b c.pdf", "과제.hwp", "report.final.docx", "a.b")


def _matches_everything(pattern: str) -> bool:
    import fnmatch

    pat = str(pattern).strip().lower()
    if not pat:
        return False
    return any(all(fnmatch.fnmatchcase(n, pat) for n in probes)
               for probes in (_EXCLUDE_PROBES, _EXCLUDE_PROBES_EXT))


def _validate_stream(cfg: Config, errors: list[str]) -> None:
    _choice(cfg, "stream.server", {"builtin", "icecast"}, errors)
    _choice(cfg, "stream.auth", {"login", "token"}, errors)
    login = cfg.get("stream.auth") == "login" and cfg.get("stream.server") == "builtin"
    _choice(cfg, "stream.source", {"system", "mic"}, errors)
    _choice(cfg, "stream.capture", {"auto", "soundcard", "ffmpeg"}, errors)
    _choice(cfg, "stream.codec", {"mp3", "aac"}, errors)
    _choice(cfg, "stream.tailscale.mode", {"direct", "serve", "funnel"}, errors)
    _choice(cfg, "stream.issue.on_change", {"new", "comment", "none"}, errors)
    _choice(cfg, "stream.on_max_duration", {"rollback", "stop"}, errors)
    for key in ("bitrate_kbps", "samplerate", "channels", "client_buffer_kb", "token_bytes",
                "restart_backoff_sec", "restart_backoff_max_sec"):
        _positive(cfg, f"stream.{key}", errors)
    for key in ("max_listeners", "max_duration_minutes", "idle_stop_minutes",
                "min_uptime_sec", "restart_on_failure", "pre_roll_minutes", "post_roll_minutes"):
        _positive(cfg, f"stream.{key}", errors, allow_zero=True)
    names = cfg.get("stream.allowed_devices", [])
    if not isinstance(names, list) or not all(isinstance(v, str) for v in names):
        errors.append('stream.allowed_devices 는 기기 이름 목록이어야 합니다 (예: ["my-phone"])')
    slots = cfg.get("stream.timetable_slots", [])
    if not isinstance(slots, list) or not all(isinstance(v, str) for v in slots):
        errors.append('stream.timetable_slots 는 수업 이름 목록이어야 합니다 (예: ["자료구조"])')
    elif slots:
        known = {str(e.get("name", "")) for e in cfg.get("recording.timetable", []) or []
                 if isinstance(e, dict)}
        missing = [n for n in slots if n not in known]
        if missing:
            errors.append(f"stream.timetable_slots 의 {missing} 가 [[recording.timetable]] 에 없습니다")
    _positive(cfg, "stream.tailscale.link_check_sec", errors, allow_zero=True)
    for key in ("stream.port", "stream.tailscale.https_port", "stream.icecast.port"):
        port = cfg.get(key)
        if not isinstance(port, int) or not 1 <= port <= 65535:
            errors.append(f"{key} 는 1~65535 사이 정수여야 합니다 (현재: {port!r})")
    for key in ("stream.path", "stream.icecast.mount"):
        if not str(cfg.get(key, "")).startswith("/"):
            errors.append(f"{key} 는 '/' 로 시작해야 합니다 (현재: {cfg.get(key)!r})")
    if str(cfg.get("stream.path", "")) in {"/", "/status", "/screen", "/alarm", "/logout"}:
        errors.append("stream.path 는 '/', '/status', '/screen', '/alarm', '/logout' 이 될 수 없습니다(중계 페이지가 씁니다)")
    token = str(cfg.get("stream.token", ""))
    if token and len(token) < 12:
        errors.append("stream.token 이 12자보다 짧습니다. 비우면 송출마다 무작위로 만듭니다.")
    if not re.fullmatch(r"#?[0-9a-fA-F]{6}", str(cfg.get("stream.issue.label_color", ""))):
        errors.append("stream.issue.label_color 는 6자리 16진수 색이어야 합니다 (예: 'd93f0b')")
    for key in ("labels", "assignees", "mentions"):
        value = cfg.get(f"stream.issue.{key}", [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            errors.append(f"stream.issue.{key} 는 문자열 목록이어야 합니다")
    if (cfg.get("stream.tailscale.enabled") and cfg.get("stream.tailscale.mode") == "funnel"):
        # funnel 은 Tailscale 이 없는 사람도 닿는 주소라 로그인이나 토큰이 꼭 있어야 합니다.
        if not login and not cfg.get("stream.require_token"):
            errors.append('stream.tailscale.mode = "funnel" 은 로그인이나 접속 토큰이 필수입니다 '
                          '(stream.auth = "login" 또는 stream.require_token = true)')
        if cfg.get("stream.server") == "icecast":
            errors.append('stream.tailscale.mode = "funnel" 은 server = "builtin" 만 됩니다 '
                          "(Icecast 는 로그인과 접속 토큰을 지원하지 않음)")
    if (cfg.get("stream.tailscale.mode") == "funnel"
            and cfg.get("stream.tailscale.https_port") not in {443, 8443, 10000}):
        errors.append("funnel 의 https_port 는 443, 8443, 10000 중 하나여야 합니다 (Tailscale 제한)")
    for key, low, high in (("fps", 1, 30), ("quality", 2, 31), ("width", 0, 7680), ("monitor", 0, 16), ("max_viewers", 0, 100)):
        v = cfg.get(f"stream.screen.{key}")
        if isinstance(v, bool) or not isinstance(v, int) or not low <= v <= high:
            errors.append(f"stream.screen.{key} 는 {low}~{high} 사이 정수여야 합니다 (현재: {v!r})")
    if cfg.get("stream.screen.enabled") and not login:
        errors.append('stream.screen.enabled 는 stream.auth = "login", stream.server = "builtin" 일 때만 됩니다 '
                      "(화면은 로그인한 사람만 볼 수 있음)")


def _validate_activity(cfg: Config, errors: list[str]) -> None:
    _choice(cfg, "activity.keys_level",
            {"field_commit", "document_save", "field_debounce"}, errors)
    _choice(cfg, "activity.upload", {"off", "sealed_only"}, errors)
    _choice(cfg, "activity.store.key_storage", {"tpm"}, errors)
    _positive(cfg, "activity.debounce_ms", errors)
    _positive(cfg, "activity.store.retention_days", errors, allow_zero=True)
    _positive(cfg, "activity.watch_acrobat.poll_sec", errors)
    _positive(cfg, "activity.watch_acrobat.sweep_minutes", errors, allow_zero=True)

    for key in ("activity.origins", "activity.timetable_slots",
                "activity.process_allowlist", "activity.policy.name_blacklist"):
        value = cfg.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            errors.append(f"{key} 는 문자열 목록이어야 합니다")

    # 비밀번호 제외는 끌 수 없습니다 — 최소 수집 원칙의 핵심.
    if not cfg.get("activity.policy.drop_password", True):
        errors.append(
            "activity.policy.drop_password 는 끌 수 없습니다(True 고정). "
            "비밀번호 필드는 담지 않는 것이 이 기능의 전제입니다."
        )
    # 전용 기기 전제가 깨진 상태에서 복구키까지 없으면 데이터는 영구 복구 불가.
    # (수용한 선택이지만, 켜진 채 recovery_key=false 는 경고로 남깁니다 → warnings_for)


def validate(cfg: Config) -> None:
    """잘못된 설정을 한 번에 모아서 알려줍니다."""
    errors = problems(cfg)
    if errors:
        bullet = "\n  - ".join(errors)
        raise ConfigError(f"설정 오류 {len(errors)}건:\n  - {bullet}")


def problems(cfg: Config) -> list[str]:
    """설정 오류 목록(예외 없이). 화면에서 실시간으로 보여 줄 때 씁니다."""
    errors: list[str] = []
    _validate_stream(cfg, errors)
    _validate_activity(cfg, errors)

    _choice(cfg, "recording.overlap", _VALID_OVERLAP, errors)
    _choice(cfg, "recording.audio.track_layout", _VALID_TRACK_LAYOUTS, errors)
    _choice(cfg, "recording.video.backend", _VALID_VIDEO_BACKENDS, errors)
    _choice(cfg, "recording.audio.backend", _VALID_AUDIO_BACKENDS, errors)
    _choice(cfg, "recording.terminal.backend", _VALID_TERMINAL_BACKENDS, errors)
    _choice(cfg, "recording.terminal.source", _VALID_TERMINAL_SOURCES, errors)
    _choice(cfg, "recording.terminal.format", _VALID_TERMINAL_FORMATS, errors)
    _choice(cfg, "transcribe.engine", _VALID_ENGINES, errors)
    _choice(cfg, "transcribe.batch.mode", _VALID_BATCH_MODES, errors)
    _choice(cfg, "transcribe.source_track", _VALID_SOURCE_TRACKS, errors)

    if cfg.get("recording.container") not in {"mkv", "mp4"}:
        errors.append("recording.container 는 'mkv' 또는 'mp4' 여야 합니다")

    bad_formats = set(cfg.get("transcribe.formats", [])) - _VALID_FORMATS
    if bad_formats:
        errors.append(f"transcribe.formats 에 알 수 없는 값: {sorted(bad_formats)}")

    _positive(cfg, "github.split_size_mb", errors)
    _positive(cfg, "recording.video.fps", errors)
    _positive(cfg, "recording.max_duration_minutes", errors)
    _positive(cfg, "recording.guard.interval_minutes", errors)
    _positive(cfg, "recording.segment_minutes", errors, allow_zero=True)
    _positive(cfg, "eclass.request_delay_sec", errors, allow_zero=True)
    _positive(cfg, "transcribe.realtime.chunk_sec", errors)
    _positive(cfg, "transcribe.decode.beam_size", errors)
    _positive(cfg, "transcribe.cleanup.review_max", errors, allow_zero=True)
    for key in ("reserve_gb", "overflow_below_gb"):
        _positive(cfg, f"recording.storage.{key}", errors, allow_zero=True)
    for key in ("min_silence_ms", "speech_pad_ms", "min_speech_ms", "reset_s"):
        _positive(cfg, f"transcribe.vad.{key}", errors, allow_zero=True)
    # 0~1 비율 — 벗어나면 VAD 가 전부 음성 또는 전부 무음으로 판정해 조용히 망가집니다.
    for key in ("transcribe.vad.threshold", "transcribe.cleanup.short_segment_no_speech",
                "transcribe.decode.no_speech_threshold"):
        ratio = cfg.get(key)
        if isinstance(ratio, (int, float)) and not 0.0 <= float(ratio) <= 1.0:
            errors.append(f"{key} 는 0 과 1 사이여야 합니다 (현재: {ratio!r})")
    # 온도는 숫자 하나 또는 사다리(목록) 둘 다 받습니다. 목록이면 Whisper 가 반복 루프에
    # 빠질 때 다음 값으로 올려 탈출합니다 — 하나로 고정하면 그 탈출구가 없어집니다.
    temps = cfg.get("transcribe.decode.temperature")
    seq = temps if isinstance(temps, list) else [temps]
    if not seq or not all(isinstance(t, (int, float)) and 0.0 <= float(t) <= 1.0 for t in seq):
        errors.append(
            "transcribe.decode.temperature 는 0~1 사이의 숫자 하나 또는 그런 숫자의 "
            f"목록이어야 합니다 (현재: {temps!r})"
        )
    _positive(cfg, "backup.home.bundle_mb", errors)
    _positive(cfg, "backup.home.prune.min_age_hours", errors, allow_zero=True)
    bundle_mb = cfg.get("backup.home.bundle_mb", 1800)
    if isinstance(bundle_mb, (int, float)) and bundle_mb > 1900:
        errors.append("backup.home.bundle_mb 는 1900 이하로 두세요 (릴리스 에셋 상한 2GiB).")
    if not str(cfg.get("backup.home.tag_prefix", "home")).strip():
        errors.append("backup.home.tag_prefix 가 비어 있습니다")
    # 문자열 하나로 적으면 list("*.pem") = ['*', '.', 'p', 'e', 'm'] 이 되고,
    # '*' 가 모든 이름에 맞아서 아무것도 안 올리고 성공으로 끝납니다.
    excl = cfg.get("backup.home.exclude_names", [])
    if not isinstance(excl, list) or not all(isinstance(p, str) for p in excl):
        errors.append('backup.home.exclude_names 는 문자열 목록이어야 합니다 '
                      '(예: ["*.pem", "node_modules"])')
    elif any(_matches_everything(p) for p in excl):
        errors.append("backup.home.exclude_names 에 모든 파일에 맞는 패턴('*')이 있습니다. "
                      "그러면 아무것도 백업되지 않습니다.")
    _positive(cfg, "recording.terminal.seconds", errors)
    _positive(cfg, "recording.terminal.vad_start_sec", errors, allow_zero=True)
    _positive(cfg, "recording.terminal.vad_stop_sec", errors)

    # SoX 의 silence 문턱값: 3% 처럼 백분율이거나 -40d 처럼 dB 입니다.
    threshold = str(cfg.get("recording.terminal.vad_threshold", "3%"))
    if not re.fullmatch(r"\d+(\.\d+)?%|-?\d+(\.\d+)?d", threshold):
        errors.append(
            f"recording.terminal.vad_threshold = {threshold!r} 는 '3%' 나 '-40d' 형식이어야 합니다"
        )

    split_mb = cfg.get("github.split_size_mb", 1900)
    if isinstance(split_mb, (int, float)) and split_mb > 2000:
        errors.append(
            "github.split_size_mb 가 2000 을 넘습니다. "
            "GitHub 릴리스 에셋 상한은 2GiB 이므로 1900 이하로 두세요."
        )

    delay = cfg.get("eclass.request_delay_sec", 1.0)
    if isinstance(delay, (int, float)) and 0 < delay < 0.5:
        errors.append("eclass.request_delay_sec 가 0.5 미만입니다. 서버 부담을 줄이기 위해 0.5 이상으로 두세요.")

    if cfg.get("github.enabled"):
        if not str(cfg.get("github.owner", "")).strip():
            errors.append("github.owner 가 비어 있습니다")
        if not str(cfg.get("github.repo", "")).strip():
            errors.append("github.repo 가 비어 있습니다")

    if cfg.get("eclass.enabled"):
        if not str(cfg.get("eclass.login_url", "")).strip():
            errors.append("eclass.login_url 이 비어 있습니다")
        if not str(cfg.get("eclass.username", "")).strip():
            errors.append("eclass.username 이 비어 있습니다")

    # 시간표
    for idx, entry in enumerate(cfg.get("recording.timetable", []) or []):
        where = f"recording.timetable[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{where} 형식이 잘못됐습니다")
            continue
        day = str(entry.get("day", "")).lower()
        if day not in _DAYS:
            errors.append(f"{where}.day = {entry.get('day')!r} (가능: {sorted(_DAYS)})")
        lang = entry.get("language")
        if lang is not None and not isinstance(lang, (str, list)):
            errors.append(f"{where}.language 는 문자열이거나 목록이어야 합니다")
        for field_name in ("start", "end"):
            value = str(entry.get(field_name, ""))
            parts = value.split(":")
            ok = len(parts) == 2 and all(p.isdigit() for p in parts)
            if ok:
                hour, minute = int(parts[0]), int(parts[1])
                ok = 0 <= hour <= 23 and 0 <= minute <= 59
            if not ok:
                errors.append(f"{where}.{field_name} = {value!r} 는 HH:MM 형식이어야 합니다")

    for idx, entry in enumerate(cfg.get("recording.holidays", []) or []):
        where = f"recording.holidays[{idx}]"
        raw = entry.get("date") if isinstance(entry, dict) else None
        if isinstance(raw, date):
            continue
        try:
            date.fromisoformat(str(raw or "").strip())
        except ValueError:
            errors.append(f"{where}.date = {raw!r} 는 YYYY-MM-DD 형식이어야 합니다")

    # 저사양 경고가 아니라 실제 오류인 것만 여기서 막습니다.
    if cfg.get("transcribe.realtime.enabled") and not cfg.get("recording.audio.enabled"):
        errors.append("transcribe.realtime.enabled = true 인데 recording.audio.enabled = false 입니다")

    if cfg.get("recording.enabled"):
        audio = cfg.section("recording.audio")
        video = cfg.section("recording.video")
        if not audio.get("enabled") and not video.get("enabled"):
            errors.append("recording 이 켜져 있는데 video/audio 가 모두 꺼져 있습니다")
        if audio.get("enabled") and not (audio.get("system_enabled") or audio.get("mic_enabled")):
            errors.append("recording.audio 가 켜져 있는데 system/mic 가 모두 꺼져 있습니다")

        # monitors 목록 검증: 정수 목록이어야 하고, 같은 번호가 중복되면 안 됩니다.
        monitors_val = cfg.get("recording.video.monitors", [])
        if not isinstance(monitors_val, list):
            errors.append("recording.video.monitors 는 정수 목록이어야 합니다 (예: [1, 2])")
        else:
            for i, v in enumerate(monitors_val):
                if not isinstance(v, int) or v <= 0:
                    errors.append(
                        f"recording.video.monitors[{i}] = {v!r} 는 1 이상의 정수여야 합니다"
                    )
            if len(monitors_val) != len(set(monitors_val)):
                errors.append("recording.video.monitors 에 같은 번호가 중복됩니다")

    return errors


def warnings_for(cfg: Config) -> list[str]:
    """막지는 않지만 알려줘야 할 것들."""
    notes: list[str] = []

    gone = [k for k in ("recording.triggers.schedule_enabled", "recording.triggers.watch_enabled")
            if cfg.get(k) is not None]
    if gone:
        notes.append(
            f"{', '.join(gone)} 는 더 이상 쓰지 않습니다(예전에도 동작에 영향이 없었음). "
            "이제 [recording.triggers] schedule · watch 가 자동 녹화를 켜고 끕니다(기본 true). "
            "config.toml 에서 지워도 됩니다."
        )

    old = [k for k in _RETIRED_TAG_KEYS if cfg.get(k) not in (None, "daily")]
    if old:
        notes.append(
            f"{', '.join(old)} 는 더 이상 쓰지 않습니다. 릴리스는 항상 일 단위"
            "(예: recordings-2026-11-21)로 올립니다. config.toml 에서 지워도 됩니다."
        )

    if cfg.get("transcribe.realtime.enabled"):
        notes.append(
            "실시간 전사가 켜져 있습니다. 저사양 PC에서는 녹화 프레임이 떨어질 수 있습니다. "
            "recording.video.fps 를 5 이하로 낮추는 것을 권합니다."
        )
        if cfg.get("transcribe.realtime.model") not in {"tiny", "base"}:
            notes.append(
                f"실시간 전사 모델이 '{cfg.get('transcribe.realtime.model')}' 입니다. "
                "실시간에는 tiny 또는 base 를 쓰세요."
            )

    if cfg.get("recording.container") == "mp4":
        notes.append(
            "container = 'mp4' 입니다. 녹화 도중 전원이 꺼지면 파일 전체가 재생 불가가 됩니다. mkv 를 권합니다."
        )

    if cfg.get("activity.enabled"):
        if not cfg.get("activity.machine_is_private"):
            notes.append(
                "activity.enabled = true 인데 machine_is_private = false 입니다. "
                "전용 기기가 아니면 필드 값 내용 캡처는 돌지 않습니다(어댑터는 비활성)."
            )
        adapters = cfg.section("activity.adapters")
        desktop_on = adapters.get("acrobat_js") or adapters.get("acrobat_uia")
        if desktop_on and not cfg.get("activity.machine_is_private"):
            notes.append(
                "데스크톱 Acrobat 어댑터(acrobat_js/uia)는 전용 기기(machine_is_private=true)에서만 켜집니다. "
                "공용 기기에서는 다른 사람이 채운 폼 값까지 담길 수 있어 꺼 둡니다."
            )
        if not str(cfg.get("activity.store.public_key", "")).strip():
            notes.append("activity.store.public_key 가 비어 있습니다. 봉인할 공개키를 넣기 전엔 저장되지 않습니다.")
        if not cfg.get("activity.store.recovery_key"):
            notes.append(
                "activity.store.recovery_key = false 입니다. 기기가 죽으면 활동 로그는 영구 복구 불가입니다(수용한 선택)."
            )
        if not cfg.get("activity.gate.read_enforces_gate", True):
            notes.append(
                "activity.gate.read_enforces_gate = false 입니다. 게이트 실패(Secure Boot 꺼짐 등) 상태에서도 "
                "복호가 경고만 하고 허용됩니다 — 오염 가능한 OS 에 평문이 노출될 수 있습니다."
            )

    if cfg.get("recording.segment_minutes", 0) == 0:
        notes.append(
            "segment_minutes = 0 이라 녹화가 한 파일로 저장됩니다. "
            "2GiB 를 넘으면 릴리스 업로드 시 분할되고, 중간에 뻗으면 전부 잃습니다."
        )

    if cfg.get("backup.home.enabled") and cfg.get("backup.home.exclude_names") == []:
        notes.append(
            "backup.home.exclude_names 가 비어 있습니다. 레지스트리(NTUSER.DAT), "
            "개인 키(*.pem, id_rsa) 등도 올라갑니다."
        )

    if cfg.get("backup.home.prune.enabled"):
        hours = cfg.get("backup.home.prune.min_age_hours", 24)
        notes.append(
            "홈 정리가 켜져 있습니다. GitHub 사슬로 확인된 파일은 로컬에서 지워집니다 "
            f"(올린 뒤 {hours}시간 이후)."
        )

    if (cfg.get("stream.issue.enabled") and cfg.get("stream.issue.include_token")
            and not cfg.get("stream.issue.require_private_repo")
            and cfg.get("stream.auth") != "login"):
        notes.append(
            "stream.issue.require_private_repo = false 이고 include_token = true 입니다. "
            "public 저장소면 송출 링크와 토큰이 그대로 공개됩니다."
        )
    if (cfg.get("stream.auth") == "login" and cfg.get("stream.server") == "builtin"
            and cfg.get("stream.tailscale.enabled") and cfg.get("stream.tailscale.mode") == "funnel"):
        notes.append(
            'stream.tailscale.mode = "funnel" 이지만 auth = "login" 이라 "serve"(tailnet 안에서만)로 엽니다. '
            "기기 확인은 Tailscale 안에서만 됩니다."
        )
    if cfg.get("github.delete_local_after_upload"):
        notes.append("업로드 후 로컬 원본을 삭제하도록 설정돼 있습니다. 업로드 실패 시 복구할 수 없습니다.")

    if cfg.get("eclass.risky.i_understand_the_risk"):
        on = [k for k in ("exam", "survey", "discussion") if cfg.get(f"eclass.risky.{k}")]
        if on:
            notes.append(
                f"위험 메뉴가 켜져 있습니다: {', '.join(on)}. "
                "목록 제목만 읽고 상세 페이지에는 진입하지 않지만, 접근 기록 자체가 남을 수 있습니다."
            )

    if cfg.get("eclass.upload.enabled"):
        excluded = set(cfg.get("eclass.upload.exclude_menus", []))
        for sensitive in SENSITIVE_MENUS:
            if cfg.get(f"eclass.menus.{sensitive}") and sensitive not in excluded:
                notes.append(
                    f"'{sensitive}' 수집 결과가 릴리스에 업로드됩니다. "
                    f"민감정보라면 eclass.upload.exclude_menus 에 '{sensitive}' 를 추가하세요."
                )

    return notes
