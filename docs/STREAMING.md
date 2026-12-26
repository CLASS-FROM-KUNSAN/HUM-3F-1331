# 실시간 소리·화면 송출 — Tailscale + GitHub 이슈

PC 에서 나는 소리(또는 마이크)와, 켜 두면 화면을 실시간으로 내보냅니다. **기기 → 학번 → Windows 계정**
게이트를 모두 지난 접속만 듣고 볼 수 있습니다. 관리 서버와 같은 게이트이고, 상태는 따로입니다.
주소는 같은 Tailscale 망 안에서만 열리고, 새로 생길 때마다 저장소 이슈로 올라갑니다.

```
소리 ─▶ ffmpeg (mp3/aac) ─▶ 내장 서버 (127.0.0.1:8765, 게이트 확인)
화면 ─▶ ffmpeg (MJPEG, 보는 사람이 있을 때만) ─┘
                               │
                   tailscale serve (HTTPS, tailnet 안에서만)
                               │
     https://<기기>.<tailnet>.ts.net/  ──▶  GitHub 이슈
```

```sh
python -m syncnote stream link       # 먼저: Tailscale 상태와 만들어질 링크 점검
python -m syncnote stream start      # 송출 시작 (Ctrl+C 로 멈춤)
python -m syncnote stream schedule   # 시간표대로 수업마다 송출
python -m syncnote stream start --screen    # 화면도 같이
python -m syncnote stream start --dry-run   # 이슈는 만들지 않고 내용만 출력
python -m syncnote stream cleanup    # 강제 종료로 남은 tailscale serve/funnel 끄기
```

Windows 는 `scripts\stream_now.bat`, macOS·Linux 는 `scripts/stream_now.sh`.

---

## 준비

1. **Tailscale** — 송출 PC 에만 필요합니다. pip 패키지가 아니라서
   `requirements.txt` 가 아니라 `scripts\setup.bat` 이 `winget` 으로 설치하고,
   설치·점검 창(setupcheck)이 빠졌는지 확인합니다. 설치 후 한 번 로그인
   (`tailscale up`). 듣는 기기에도 Tailscale 앱이 있고 같은 tailnet 에 들어와 있어야 합니다.
2. 관리 콘솔(DNS 탭)에서 **MagicDNS** 와 **HTTPS Certificates** 켜기.
   처음 `tailscale funnel` 을 쓰면 Funnel 허용 링크가 한 번 나옵니다 —
   열어서 허용하세요(tailnet 정책의 `funnel` 속성).
3. **GitHub 토큰** (`python -m syncnote secrets set github`). 이슈 쓰기 권한이
   있어야 합니다(classic: `repo`, fine-grained: Issues read/write).
4. `python -m syncnote stream link` 로 점검.

5. **학번·비밀번호** — `scripts\set_password.bat` 으로 이 PC 에 저장돼 있어야 들어갈 수 있습니다.
6. **인증 앱** — 경보가 켜지면 필요합니다. `scripts\doctor.bat` 이 등록합니다(관리 서버와 같은 앱).

---

## 게이트 — `[stream] auth`

| 값 | 듣는 방법 | public 저장소 이슈 |
|---|---|---|
| `login` (기본) | 주소를 열고 아래 게이트를 모두 지남 | 올림. 주소에 비밀이 없음 |
| `token` | 링크(`?t=…`)를 받은 사람은 누구나. VLC 로 들을 때 | 올리지 않음(`require_private_repo`) |

| 순서 | 게이트 | 확인 방법 |
|---|---|---|
| ① | 이 기기 | 입력 없음. 접속 IP 를 이 PC 의 Tailscale 기기 목록과 맞춤. `allowed_devices` 를 적으면 그 기기만 |
| ② | 학번·비밀번호 | 이 PC 에 저장된 eClass 값과 비교. 다른 사람의 학교 비밀번호는 받지도, 학교에 보내지도 않음 |
| ③ | Windows 계정 | 이 PC 의 로컬 사용자. 비밀번호 없는 계정은 비워 두면 통과 |
| ④ | 인증 앱 | **경보 중에만.** 듣고 있던 접속도 다시 확인 |

확인 방법과 제한은 [관리 서버](ADMIN_SERVER.md)와 같은 코드입니다. 5번 틀리면 5분(다시 막힐 때마다 두 배, 최대 1시간),
10분 안에 모두 합쳐 10번 틀리면 경보, 30분 쓰지 않거나 8시간이 지나면 처음부터. 듣고 있는 동안은 쓰는 것으로 봅니다.

**관리 서버와 따로인 것**

| | 중계 | 관리 서버 |
|---|---|---|
| 접속·쿠키 | 따로. 한쪽에 들어가 있어도 다른 쪽은 처음부터 | 따로 |
| 틀린 횟수 | 따로. `admin_unlock.bat` 으로 되돌림. 송출을 다시 켜도 지워짐 | 따로. `admin_unlock.bat` 으로 되돌림 |
| 경보·활동 기록 | `state/stream/` | `state/admin_server/` |
| 끄기·침해 잠금 | 서로 영향 없음 | 서로 영향 없음 |
| 허용 기기 | `[stream] allowed_devices` | `[admin_server] allowed_devices` |
| 차단한 기기 | `state/stream/alarm.json` | `state/admin_server/alarm.json` |

모두 이 PC 의 `scripts\admin_unlock.bat` 한 창에서 서버마다 따로 관리합니다([관리 서버](ADMIN_SERVER.md)).

- 경보 끄기: 게이트를 다 지난 재생 페이지에서 **새** 인증 앱 코드, 또는 이 PC 에서 `scripts\admin_unlock.bat`(관리 서버 것과
  함께, 또는 중계만). 송출을 다시 켜도 경보는 남습니다.
- 인증 앱은 둘이 같이 씁니다. 관리 서버에서 이미 쓴 코드는 중계에서 받지 않습니다.
- 듣는 중에도 5초마다 기기와 경보를 다시 봅니다. **나가기**를 누르면 그 접속의 소리와 화면이 바로 끊깁니다.
- 비밀번호·코드·입력한 학번은 로그, 활동 기록, 이슈 어디에도 남지 않습니다. public 이슈에는 tailnet 이름(대개 이메일)과
  PC 이름도 적지 않습니다. 수업 이름과 시작·끝 시각, `…ts.net` 주소는 적힙니다.

**중계에 없는 것·남는 위험**

- 관리 서버의 긴급 잠금과 활동 기록의 GitHub 고정은 없습니다. 그래서 기록을 통째로 다시 만든 것은 알아낼 수 없습니다.
  급하면 송출 창을 끄고, 특정 기기는 `admin_unlock.bat` 의 중계 허용 기기에서 차단하세요.
- **관리 서버를 끄거나 잠가도 중계는 계속됩니다.** 둘 다 멈추려면 둘 다 끄세요.
- 이 PC 에서 도는 다른 프로그램은 서버(127.0.0.1)에 직접 붙어 ① 의 IP 를 속일 수 있습니다. ②③ 은 그대로 막습니다.
- 비밀번호 없는 Windows 계정이면 ③ 은 사용자명만 알면 열립니다.

## 화면 — `[stream.screen]`

기본은 꺼짐. `enabled = true` 로 두거나 `--screen` 을 붙이면 같은 페이지에서 소리와 화면을 같이 봅니다.

- **녹화와 따로 돕니다.** ffmpeg 도 파일도 잠금도 나눠 쓰지 않아, 녹화가 없어도 되고 녹화 중에도 됩니다.
  화면 중계가 실패해도 녹화와 소리는 계속되고, 소리가 안 나와도 화면은 볼 수 있습니다.
- 게이트를 지난 사람이 **보고 있을 때만** 화면을 잡습니다. 마지막 사람이 나가면 10초 뒤에 멈춥니다.
- Windows 에서는 우선순위를 낮춰 띄웁니다. CPU 가 모자라면 녹화보다 중계가 먼저 느려집니다.
- 화면이 그대로면 보내지 않고, 느린 사람은 중간 그림을 건너뛰고 가장 새 그림을 봅니다.
- 소리는 몇 초 모았다가 재생하므로 **화면보다 늦습니다.** 입 모양까지 맞아야 하는 용도에는 맞지 않습니다.
- 화면에 뜬 메일·이름·메신저가 그대로 나갑니다. `monitor` 나 `window_title` 로 좁히세요.
- `schedule_enabled` 로 자동 송출하는 PC 에서 켜면 수업마다 화면도 나갑니다.

---

## 오디오 서버 고르기 — `[stream] server`

| 값 | 무엇 | 설치 | 로그인·토큰 |
|---|---|---|---|
| `builtin` (기본) | 파이썬 표준 라이브러리 HTTP 서버. 청취자마다 큐를 따로 두고 느린 청취자만 끊음 | 없음 | 됨 |
| `icecast` | [Icecast](https://icecast.org/) — 오픈소스 스트리밍 서버. ffmpeg 가 `icecast://` 로 밀어 넣음 | Icecast 를 따로 띄움 + `secrets set icecast` | Icecast 쪽 인증 사용 |

청취자가 많거나 Icecast 의 기능(통계, 중계, 대체 마운트)을 쓰고 싶으면
`icecast`, 아니면 `builtin` 으로 충분합니다.

`builtin` 의 주소:

| 경로 | 내용 |
|---|---|
| `/` | 게이트 화면, 모두 지난 뒤에는 재생 페이지 |
| `/live` | 오디오 스트림 (`path` 로 바꿀 수 있음) |
| `/screen` | 화면 (`[stream.screen] enabled`) |
| `/status` | 청취자 수 JSON |

`/` 말고는 게이트를 모두 지나지 않으면 401 입니다. `auth = "token"` 이면 `/live`, `/`(`player_page = false` 로 끔),
`/status` 에 `?t=토큰` 을 붙이고, 화면은 볼 수 없습니다.

코덱은 `mp3`(기본)와 `aac`(ADTS) 입니다. 둘 다 중간에 들어온 청취자도
바로 재생됩니다. 말소리는 `bitrate_kbps = 64` 로도 충분합니다.

## 소리 받기 — `source`, `capture`

| `source` | 무엇이 들어가나 | 언제 |
|---|---|---|
| `mic` | 교실에서 말하는 소리 | **기본**. 수업을 중계할 때 |
| `system` | PC 가 재생하는 소리(스피커 루프백) | 온라인 강의·영상을 PC 로 틀어 줄 때 |

둘은 **배타적**입니다(합치지 못합니다). 기본이 `mic` 인 이유: `system` 은 PC 가 재생하는
소리만 보내므로 교실에서 하는 말이 **한 마디도** 들어가지 않습니다.

| `capture` | 어떻게 | 언제 |
|---|---|---|
| `soundcard` | 녹화기와 같은 장치 선택. **WASAPI 루프백** 포함 | Windows 에서 스피커 소리(`source = "system"`)를 보낼 때는 이것만 됩니다 |
| `ffmpeg` | ffmpeg 가 장치를 직접 엶 (dshow / avfoundation / pulse) | soundcard 가 없는 맥·리눅스 |
| `auto` | soundcard 가 있으면 soundcard | 기본 |

`device` 는 비우면 기본 장치입니다. 이름은 `python -m syncnote devices` 로 확인.

### 마이크 송출이 조용히 비지 않도록

`source = "mic"` 이고 `device` 를 비웠을 때, OS 기본 마이크를 **그대로 믿지 않습니다**.
`mic_auto_select = true`(기본)면 송출 시작 전에 마이크를 시험해 신호가 없는 장치를 건너뜁니다.

> 2026-12-10 실기 PC 의 OS 기본 마이크는 `마이크 배열 (Audio Share)` 라는 가상 장치로
> 신호가 **비트 단위 0** 이었습니다. 자동 선택이 없으면 매번 그 죽은 장치로 시작해
> `min_uptime_sec` 만큼 버린 뒤에야 대체 마이크를 찾습니다.

레벨 판정은 `silent_peak`(기본 `1e-4`, -80 dBFS)로 합니다. **거부가 아니라 순위 강등**이라,
끝내 더 나은 장치가 없으면 약한 장치로라도 송출을 시작합니다 — 무음 감지로 수업을 통째로
비우지 않기 위해서입니다.

마이크는 대개 작습니다(실측: 강의실 PC -58~-79 dBFS, 노트북 내장 -74.7 dBFS).
그래서 `mic_auto_gain = true`(기본)가 `dynaudnorm` 으로 키웁니다 — 실측 **peak +28.5 dB**
(-74.7 → -46.2 dBFS). `mic_auto_gain_max_db = 40` 이 필터가 낼 수 있는 최대치입니다.

---

## Tailscale 노출 방식 — `[stream.tailscale] mode`

| mode | 링크 | 듣는 사람에게 필요한 것 | 비고 |
|---|---|---|---|
| `serve` (기본) | `https://기기.tailnet.ts.net/` | 같은 tailnet + Tailscale 앱 + 게이트 | 서버는 127.0.0.1 에만 열림. HTTPS 인증서 자동 |
| `funnel` | `https://기기.tailnet.ts.net/live?t=토큰` | 토큰이 든 링크만 | `auth = "token"` 일 때만(토큰 필수, `server = "builtin"`). 인터넷 전체에 열림. `https_port` 는 443/8443/10000 |
| `direct` | `http://기기.tailnet.ts.net:8765/` | 같은 tailnet + Tailscale 앱 + 게이트 | 서버를 Tailscale IP 에 직접 엶. 평문 HTTP, 방화벽 허용이 필요할 수 있음. IP 가 바뀌면 서버도 새 IP 로 다시 엶 |

기기 확인은 Tailscale 안에서만 되므로, `auth = "login"` 인데 `mode = "funnel"` 이면 거절하지 않고 **`serve` 로 바꿔 엽니다**
(예전 설정 파일 때문에 수업이 비지 않게). `funnel` 은 토큰을 끄거나 Icecast 와 함께 쓰면 시작하지 않습니다.

**같은 포트의 serve/funnel 은 덮어씁니다(`override_existing = true`, 기본).**
강제 종료로 남은 지난 송출의 serve 가 새 송출을 막지 않고, 한 포트에는 송출 하나만
남습니다. 같은 포트를 다른 프로그램이 쓰고 있었다면 그것도 덮어쓰고 끝날 때 끕니다
(`teardown = true`, 기본). 다른 프로그램의 serve 를 지켜야 하면 `override_existing = false`
로 두거나 `https_port = 10000` 처럼 다른 포트를 쓰세요. 끝날 때는 자기가 켠 포트만 끕니다.

`link_check_sec` 마다 tailnet 상태를 다시 읽어, 기기 이름·IP 가 바뀌어
**링크가 바뀌면** 새 링크를 다시 올립니다. Tailscale 이 잠깐 끊기면
경고만 남기고 돌아오면 다시 확인합니다.

---

## 링크 → GitHub 이슈 — `[stream.issue]`

| 언제 | 무엇을 | 설정 |
|---|---|---|
| 송출이 시작돼 `min_uptime_sec` 동안 소리가 실제로 나옴 | 새 이슈 | `title`, `body`, `labels`, `assignees`, `mentions` |
| 링크가 바뀜 | 새 이슈 + 옛 이슈 닫기 / 같은 이슈에 댓글 / 아무것도 안 함 | `on_change = "new" \| "comment" \| "none"`, `close_previous` |
| 같은 링크로 열린 이슈가 이미 있음 (토큰 고정 시) | 새로 만들지 않음 | `dedupe` |
| 송출 끝 | 길이·청취 수 댓글, 닫기 | `comment_on_stop`, `close_on_stop` |

안전장치:

- 게이트 방식(기본)의 주소에는 비밀이 없어 public 저장소에도 올립니다.
- `require_private_repo = true`(기본) — **토큰이 든 링크**는 public 저장소에 올리지 않습니다.
- `include_token = false` 면 링크의 토큰을 `***` 로 가리고 올립니다.
- 장치가 틀려 바로 죽는 송출은 링크를 올리지 않습니다(`min_uptime_sec`).
- 이슈 올리기가 실패해도 송출은 멈추지 않습니다(로그에 남음).
- 라벨이 없으면 `label_color` 로 만듭니다.

제목·본문 템플릿에 쓸 수 있는 자리:

```
{link} {player} {host} {tailnet} {mode} {label} {machine}
{source} {codec} {bitrate} {started} {until} {reason} {access_note} {token_note}
```

모르는 `{이름}` 은 그대로 남깁니다(오타 하나로 송출이 멈추지 않게).

```toml
[stream.issue]
title    = "[LIVE] {label} ({started})"
body     = """
지금 송출 중입니다: {link}
기기 {host} · {codec} {bitrate}kbps
"""
labels    = ["live-stream", "lecture"]
assignees = ["seongbin45"]
on_change = "comment"
```

---

## 시간표가 최우선

`config.toml` 의 `[[recording.timetable]]` 이 송출의 시작과 끝을 정합니다.

```sh
python -m syncnote stream schedule          # 시간표대로 기다렸다가 수업마다 송출
python -m syncnote stream schedule --show   # 송출할 수업만 보기
```

- 수업 시간 안이면 송출은 **그 수업이 끝나는 시각에 끝납니다.** 그 전에는
  최대 송출 시간, 청취자 없음, 장애 어느 것으로도 멈추지 않습니다.
- `stream start` 를 수업 중에 켜면 그 수업 끝에 맞춰 끝나고, 이름도 수업
  이름이 됩니다. 수업 밖에서 켠 송출이 수업 시간에 들어가면 그 수업을
  넘겨받습니다(이슈에 댓글).
- 수업마다 새 이슈입니다. 게이트도 수업마다 다시 지납니다(`auth = "token"` 이면 수업마다 새 토큰).
- `timetable_slots = ["자료구조"]` 로 송출할 수업만 고르고,
  `pre_roll_minutes` / `post_roll_minutes` 로 앞뒤 여유를 줍니다.
- 작업 스케줄러: `register_tasks.ps1 -Stream` 이면 로그온 시
  `stream_schedule.bat` 이 창 없이 떠서 기다립니다.

### 상시 송출은 기본으로 켜져 있습니다

`[stream] schedule_enabled = true`(기본)면 로그온 때 `StreamSchedule` 작업이 **자동 등록**되고,
지워지거나 꺼져도 다시 등록됩니다. 수업마다 사람이 송출을 시작하는 것을 잊으면 그 수업은
통째로 중계되지 않고 끝나고서야 알기 때문입니다.

`[[recording.timetable]]` 이 비어 있으면 송출할 시간대가 없어 **아무 일도 일어나지 않습니다.**
즉 시간표를 채우는 순간부터 수업마다 자동으로 나갑니다.

> **노출 주의.** 기본은 Tailscale 안에서만 열리고 게이트를 지나야 들립니다. 하지만 `[stream.issue] enabled`
> 가 기본 `true` 라 주소와 수업 시각은 GitHub 이슈로 자동 게시되고, 교실 소리(와 화면)가 PC 밖으로 나가는
> 것은 같으니 교실에 알리고 쓰세요.
>
> | 하고 싶은 것 | 설정 |
> |---|---|
> | 링크 자동 게시 끄기 | `[stream.issue] enabled = false` |
> | 상시 송출 자체를 끄기 | `[stream] schedule_enabled = false` |

## 멈춤 조건 — 기본은 전부 없음

| 설정 | 기본 | 뜻 |
|---|---|---|
| `max_duration_minutes` | `0` (없음) | 닿으면 `on_max_duration` 대로 |
| `on_max_duration` | `"rollback"` | 멈추지 않고 인코더를 새로 띄워 이어 감(아래 롤백). `"stop"` 이면 멈춤 |
| `idle_stop_minutes` (`--idle-stop`) | `0` (없음) | 청취자가 이만큼 없으면 멈춤 |
| `restart_on_failure` | `0` (무제한) | 연속 복구 실패 허용 횟수 |
| `max_listeners` | `0` (무제한) | 동시 청취자 상한 |
| `client_buffer_kb` | `2048` | 이만큼 밀린 청취자 **한 명만** 끊음(송출은 계속) |
| `-m` (명령줄) | — | 직접 준 길이는 '그만큼만' 이라는 뜻이라 멈춤 |

시간표 수업 중에는 `"stop"` 이든 `idle_stop_minutes` 든 무시하고 수업 끝까지 갑니다.

## 롤백 — 멈추지 않고 되돌리기

다음이 생기면 세션을 끝내지 않고 **마지막으로 잘 돌던 상태로 되돌려** 다시 띄웁니다.
접속·링크·이슈는 그대로라 듣는 사람은 같은 링크로 다시 연결하면 됩니다.

| 무엇이 | 어떻게 되돌리나 |
|---|---|
| 인코더(ffmpeg)가 죽음, 소리가 안 나옴 | 마지막으로 소리가 나온 장치 → 설정한 `device` → 기본 장치(`fallback_default_device`) 순으로 다시 띄움 |
| 최대 송출 시간 도달 (`on_max_duration = "rollback"`) | 새 인코더로 순환. 장시간 송출의 누적 문제를 끊음 |
| `tailscale serve` 설정이 사라짐 | 다시 켬 |
| 오디오 서버 스레드가 멈춤 | 같은 주소로 다시 엶 |
| Tailscale IP 변경 (direct) | 새 IP 로 서버를 다시 엶 + 새 링크 이슈 |
| Tailscale 연결 끊김 | 송출은 계속, 돌아오면 링크 재확인 |
| 시작할 때 Tailscale 미연결 | 송출을 먼저 띄우고, 연결되면 링크를 올림 |

복구가 실패하면 `restart_backoff_sec`(5초)부터 두 배씩
`restart_backoff_max_sec`(120초)까지 늘려 가며 계속 시도합니다.
장치 이름이 틀렸거나 장치가 빠진 경우는 기본 장치로 내려가 이어 갑니다(로그에 경고).
'Windows 에서 ffmpeg 로 스피커 소리' 처럼 **조합 자체가 안 되는 설정**만은 다시
해도 같으니 바로 알려 주고 멈춥니다.

`comment_on_rollback = true` 면 복구할 때마다 이슈에 댓글을 답니다.
끝날 때 댓글에는 복구 횟수가 항상 들어갑니다.

### 실기 확인 (2026-11-16, Windows 11, Tailscale 1.104)

`https_port = 10000`, 시간표 18:38–18:43, `max_duration_minutes = 0.75` 로 실제 이슈를 올렸습니다.

- 18:40:11 이슈 생성, tailnet 주소로 재생 확인
- ffmpeg 를 강제로 죽임 → 5초 뒤 롤백 완료, **같은 링크로 다시 재생**
- 0.75분마다 순환 롤백 2회 (멈추지 않음)
- 18:43:00 시간표 끝에 정확히 종료, serve 10000 끔, 이슈에
  "시간표 종료 · 3분 · 청취 2회 · 롤백 3회" 댓글 후 닫힘

## 접속 토큰

`auth = "token"` 일 때만 씁니다. `require_token = true`(기본)면 링크 끝에 `?t=<토큰>` 이 붙고, 토큰이 틀리면
403 입니다. `funnel` 에서는 끌 수 없습니다. `token` 을 비우면 송출마다 새로 만듭니다(권장) — 지난 이슈의
링크로는 다음 송출을 들을 수 없습니다. 고정하려면 12자 이상을 적으세요.

## 듣는 쪽

- 브라우저: Tailscale 을 켠 기기에서 이슈의 주소를 열고 게이트를 지남
- VLC: 게이트 화면을 못 씁니다. `auth = "token"` 으로 두고 미디어 > 네트워크 스트림 열기 > **듣기** 링크
- 휴대폰: Tailscale 앱으로 tailnet 에 먼저 접속한 뒤 브라우저에서 주소

## 안 될 때

| 증상 | 원인 / 해결 |
|---|---|
| `HTTPS 443 포트를 이미 다른 것이 쓰고 있습니다` | 기존 serve/funnel. `https_port = 10000` 처럼 바꾸기 |
| `serve/funnel 은 MagicDNS 이름이 필요합니다` | 관리 콘솔 DNS 탭에서 MagicDNS·HTTPS 켜기 |
| `tailscale funnel 실패` · Funnel 이 허용되지 않음 | 출력에 나온 링크를 열어 이 기기에 Funnel 허용(tailnet 정책 `funnel` 속성) |
| `tailscale 명령을 찾지 못했습니다` | `scripts\setup.bat` 다시 실행(winget 으로 설치) |
| direct 모드인데 다른 기기에서 안 열림 | Windows 방화벽에서 Python 의 개인/공용 네트워크 허용 |
| 주소가 안 열리거나 "망 밖에서 들어온 접속" | 듣는 기기의 Tailscale 이 꺼졌거나 다른 계정 |
| 게이트 화면에 "저장돼 있지 않아" | `scripts\set_password.bat` 으로 학번·비밀번호 저장. 송출을 다시 켤 필요 없음 |
| "막혀 있습니다" | 화면에 나온 시간 뒤에 다시, 또는 이 PC 에서 `scripts\admin_unlock.bat` |
| "인증 앱 코드가 필요한데 등록되지 않았습니다" | 경보 중. `scripts\doctor.bat` 으로 등록하면 바로 쓸 수 있음 |
| 화면만 안 나옴 | 로그의 "화면 중계가 끊겨". 화면 잠금 중이거나 `monitor` 번호·`window_title` 이 틀림 |
| 링크는 열리는데 무음 | `source`/`device` 확인 (`python -m syncnote devices`) |
| 강제 종료 뒤 serve 가 남음 | `python -m syncnote stream cleanup` |
| 이슈가 안 올라옴 | 로그 확인: public 저장소(`auth = "token"` 일 때), GitHub 토큰 권한, 이슈 기능 꺼짐 |
