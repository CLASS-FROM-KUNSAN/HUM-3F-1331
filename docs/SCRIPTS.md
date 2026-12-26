# scripts 폴더 안내

Windows 용 `.bat` · PowerShell `.ps1` · macOS/Linux 용 `.sh` 를 모아 둔 곳입니다. 각 파일이
무엇을 하는지와, 스크립트를 고칠 때 지켜야 하는 규칙을 적습니다.

## 규칙 1 — `.bat` 은 ASCII 만 (한글은 `scripts\msg\*.txt`)

**모든 `.bat` 파일에는 ASCII 글자만 씁니다.** 주석은 영어로, 사용자에게 보여 줄 한글 안내는
`scripts\msg\<이름>.txt`(UTF-8, BOM 없음)에 두고 이렇게 보여 줍니다.

```bat
call "%~dp0_say.bat" setup_1
```

`_say.bat` 은 그 파일을 `type` 으로 그대로 화면에 보냅니다.

**왜:** cmd 는 배치 파일에 한글(여러 바이트 글자)이 있으면 줄 위치를 잘못 계산해, 주석 조각을
명령으로 실행합니다. 2026-11-23 실기(관리자 권한이 아닌 cmd)에서:

```
'━硫?臾듭?'은(는) 내부 또는 외부 명령, 실행할 수 있는 프로그램, 또는 배치 파일이 아닙니다.
```

재현해 보니 한글 주석이 있는 `_common.bat` 이 `_find_python.bat` 을 `call` 하고 돌아올 때,
cp949 창과 UTF-8 창 **모두에서** 이전 줄의 한글 조각이 명령으로 실행됐습니다
(`'바이트코드가' is not recognized ...` — 예전에 강의실 PC 에서 본 것과 같은 오류).
같은 파일에서 한글 주석만 빼면 사라졌고, `call` 을 한글보다 앞에 두어도 사라졌습니다.
어떤 조합에서 터지는지는 cmd 내부 동작이라 미리 다 알 수 없으므로, **한글을 `.bat` 에서
아예 빼는 것**으로 막습니다. `type` 은 파일 내용을 배치 줄로 해석하지 않고 화면에 그대로
보내므로 이 버그와 상관없습니다.

- 메시지 끝에 줄바꿈이 없으면 다음 `echo` 가 같은 줄에 이어집니다. 경로·변수처럼 ASCII 인
  부분은 이렇게 `echo` 로 붙입니다.

  ```bat
  call "%~dp0_say.bat" setup_python
  echo %PYBASE%  [%PYFROM%]
  ```
- `_say.bat` 은 `_common.bat` 뒤에 부릅니다. `_common.bat` 이 맨 끝에서 콘솔을 UTF-8
  (`chcp 65001`)로 바꿔야 한글이 제대로 보입니다.
- `tests/test_scripts.py` 가 지킵니다: `.bat` 에 ASCII 가 아닌 글자가 있으면, `_say` 로 부른
  메시지 파일이 없으면, 메시지 파일에 BOM 이 있으면 실패합니다.

## 규칙 2 — 파이썬은 `_find_python` 에서만

자세한 내용은 [설치 상세의 '파이썬 실행 규칙'](SETUP.md#파이썬-실행-규칙-모든-스크립트가-지킵니다).
`python` / `py` / `python3` 를 직접 부르지 않고 `%PY%` / `$PY` 만 씁니다.

## 규칙 3 — 실행 정책 확인은 정규 과정 (`exec_policy.ps1`)

모든 스크립트는 먼저 PowerShell 실행 정책을 확인합니다. `.bat` 은 `_common.bat` 의 마지막 단계에서,
`.ps1` 은 맨 앞에서, 작업 스케줄러 자동 등록(`src/syncnote/tasks.py`)은 등록 전에 거칩니다.

1. `Get-ExecutionPolicy -List` 로 영구 정책을 봅니다. 이 확인은 `-ExecutionPolicy Bypass` 로 실행되므로
   Process 범위는 빼고 봅니다. 그대로 `Get-ExecutionPolicy` 를 부르면 늘 Bypass 로 나옵니다.
2. `.ps1` 을 실행할 수 없는 정책(Restricted·AllSigned·Undefined)이면
   `Set-ExecutionPolicy RemoteSigned -Scope CurrentUser` 로 **영구** 설정합니다.
   - 레지스트리에 저장되어 재부팅해도 유지되고, 관리자 권한이 필요 없습니다.
   - 관리자 권한으로 실행 중이면 LocalMachine 도 켭니다.
   - Unrestricted 가 아니라 RemoteSigned 입니다. 인터넷에서 받은 스크립트는 서명이 있어야 실행됩니다.
3. 인터넷에서 받은 표시(MOTW)가 붙은 `scripts\*.ps1` 은 차단을 풉니다.
4. 그룹 정책(MachinePolicy·UserPolicy)으로 막혀 있으면 바꿀 수 없습니다. 알리기만 하고, 우리 작업은
   `-ExecutionPolicy Bypass` 로 부르므로 그대로 돕니다.
5. 무슨 일이 있어도 종료 코드는 0입니다. 정책 문제로 스크립트나 녹화를 멈추지 않습니다.

- 정상이면 아무것도 출력하지 않습니다. `setup.bat` 과 `doctor.bat` 은 현재 정책을 한 줄 보여 줍니다
  (`SN_POLICY_SHOW=1`). `doctor` 에는 점검 항목으로도 나옵니다.
- `activity_host.bat` 은 표준입출력이 브라우저와의 통신용이라, 입력을 닫고 출력 없이 실행합니다.
- 이 단계를 부를 때만 `PSModulePath` 를 비웁니다. PowerShell 7 창에서 `.bat` 을 실행하면 이 값이
  PowerShell 7 의 모듈을 가리켜, Windows PowerShell 5.1 이 `Get-ExecutionPolicy` 를 불러오지 못했습니다.
  비우면 5.1 이 자기 기본값을 다시 만듭니다.

## 공통 파일

| 파일 | 하는 일 |
|---|---|
| `_common.bat` | 모든 `.bat` 이 맨 처음 `call` 합니다. 파이썬 관련 환경 변수(UTF-8, .pyc 안 남김), `REPO`·`PYTHONPATH`, 파이썬 고르기(`_find_python.bat`), 동봉 ffmpeg 를 PATH 에, `SYNCNOTE_CONFIG` 위치, 마지막으로 콘솔을 UTF-8 로. |
| `_find_python.bat` | 파이썬을 '실제로 실행되고 3.10 이상인지' 로 고름. `SYNCNOTE_PYTHON` → `python` → `py -3` → `python3` → `py`. 아무것도 출력하지 않음. |
| `_find_python.sh` | macOS·Linux 판. `SYNCNOTE_PYTHON` → `python3` → `python` → `py`. |
| `_no_python.bat` | 파이썬을 어디서도 못 찾았을 때 `%PY%` 가 가리키는 안내. |
| `_say.bat` | `msg\<이름>.txt` 를 화면에 보여 줌(규칙 1). |
| `_vault_step.bat` | **VeraCrypt 설치 단계.** 사람이 실행하는 모든 `.bat` 이 `_common.bat` 바로 뒤에 `call` 합니다(`setup.bat` 은 가상환경을 만든 뒤, `doctor.bat --json` 은 제외). 이미 설치돼 있으면 즉시 끝. 없으면 `python -m syncnote.vault --install` → 실제 설치 마법사 창을 띄워 `vault_wizard_install.ps1` 이 UI Automation 으로 진행(`/qn` 안 씀, UAC 승인 1회). 실패해도 부른 스크립트는 계속. 한 콘솔에서 한 번만(`SN_VAULT_TRIED`), `SN_VAULT_SKIP=1` 이면 끔. 작업 스케줄러 스크립트에는 넣지 않습니다(UAC 에 답할 사람이 없음) — `tests/test_scripts.py` 가 지킴. |
| `vault_wizard_install.ps1` | VeraCrypt 실제 설치 마법사를 띄워 자동으로 진행(`/qn` 안 씀). 버튼은 **WM_COMMAND**(창이 뒤에 있어도 됨 — 실측: BM_CLICK 은 창이 비활성이면 안 먹어 Finish 화면이 남았음) → 창을 앞으로 + BM_CLICK → UIA 순서로 누르고 **눌렸는지 확인**(그 단추 창이 사라짐/msiexec 종료). Finish 는 msiexec 가 끝나야 완료, 안 되면 설치가 확인됐을 때만 WM_CLOSE·종료(종료 코드 4). 팝업(UIA 에서 마법사 안에 중첩된 창으로 보임 — 실측)은 따로 처리: 재시작·취소 확인은 **No**, 오류는 Retry 3번 뒤 OK, 모르는 창은 내용을 기록하고 둠. 시간 제한은 화면 변화가 없을 때부터(느린 PC 대비) + 45분 상한. |
| `vault_wizard_selftest.ps1` | 위 드라이버 자체 시험(설치·삭제 없음, VeraCrypt 가 이미 설치된 PC 에서). 다른 창이 앞에 있는 상태로 유지보수 화면 → 취소 확인 팝업 → Finish 화면까지 드라이버의 함수로 눌러 보고 확인. `-Msi <msi>` |
| (멈춤·보이지 않는 데스크톱) | 설치 창이 멈추면(화면 변화 없음 `-TimeoutSec`, 누를 게 없는 창이 `-UnknownStuckSec`(60초) 넘게, 45분 상한) **설치 창만** `PrintWindow` 로 찍어(화면의 다른 부분은 안 찍음) 창 글자와 함께 남기고 우리가 띄운 설치를 끝냄(Windows Installer 가 롤백) → 종료 코드 5 → 파이썬이 PNG 를 GitHub 릴리스 `diagnostics` 에 올리고 이슈 `SYS.DISK.VAULT_INSTALL_STUCK`(사용자 결정 2026-12-15). `-HiddenDesktop` / `SYNCNOTE_WIZARD_HIDDEN_DESKTOP=1` 이면 `CreateDesktop` 으로 만든 보이지 않는 데스크톱에서 실제 설치 창을 띄워 진행 — 사용자 화면에는 아무것도 안 뜸(실측), UAC 는 그대로 보임. 그 데스크톱의 출력은 `<로그>.child.txt`, 끝나면 거기 남은 설치는 끝냄. |
| `vault_reaper_task.ps1` | VeraCrypt 가 `/silent` 여도 오류 대화상자를 띄우고 멈추는데, 부모가 죽으면 VeraCrypt 메모리 보호 때문에 같은 사용자도 못 죽임(실측 Access is denied). 그래서 **SYSTEM** 작업 `\Sync Note\VaultReaper` 를 등록(관리자, VeraCrypt 설치 직후 또는 `_vault_step.bat`). 실행 내용은 파일이 아닌 작업 안 내장 명령(사용자가 레포를 고쳐 SYSTEM 으로 실행 못 하게), 일반 사용자는 **실행만**(지킴이가 필요할 때 깨움), 10분마다·부팅 때도. `/silent` 로 우리가 띄웠고 부모가 죽었거나 20분 넘은 `VeraCrypt*.exe` 만 죽임. 기록 `%ProgramData%\sync-noteault_reaper.log`(명령줄=암호는 안 남김). |
| `admin_web_task.ps1` | 관리 서버의 웹 쪽을 **LOCAL SERVICE** 작업 `\Sync Note\AdminWeb` 으로 분리(관리자, 손으로 한 번). 비밀을 쓰는 본체(`AdminServer`)는 이 사용자에 남음. `-Deny "폴더"` 로 데이터 폴더를 막고 `-Remove` 로 되돌림. 자세히: [ADMIN_SERVER.md](ADMIN_SERVER.md) "권한 분리". |
| `admin_web_guard.ps1` | 분리한 웹 쪽 확인·잠금·복구. `-Check`(관리자 필요 없음: 설치 파일 해시·폴더 권한·작업 설정·방화벽·거부 ACE) · `-Lockdown` · `-Reinstall` · `-Unlock`(검사를 통과하면 웹 쪽만 다시 켬. 잠금은 `admin_unlock.bat`). 자세히: [ADMIN_COMPROMISE.md](ADMIN_COMPROMISE.md). |
| `hidden.vbs` | 작업 스케줄러가 `.bat` 을 창 없이 띄울 때 씀. |

## 사람이 실행하는 것

| 파일 | 하는 일 |
|---|---|
| `setup.bat` | 최초 1회 설치(더블클릭). 가상환경 → 패키지 → Playwright 브라우저(학교망 인증서 검사면 Windows 인증서로 다시) → ffmpeg·SoX → Tailscale → config.toml → 마이크 권한. 실행되지 않는 `.venv` 는 지우지 않고 `.venv.broken-<번호>` 로 옮김. 맨 처음 Windows 판 안내(`_os_check.bat`) — **절대 멈추지 않음**, 오래된 빌드는 호환 경로로 설치. |
| `timetable_edit.bat` | 시간표 편집기(GUI). PySide6 가 없으면 그 자리에서 설치를 물음. |
| `admin_unlock.bat` | 잠겼으면 침해 잠금 풀기(학번·비밀번호·GitHub 토큰·인증 앱 모두, 토큰은 확인 뒤 폐기). 잠겨 있지 않으면 관리 서버와 중계의 접속·틀린 횟수·경보·활동 기록·허용 기기를 서버마다 따로 관리(여는 쪽은 인증 앱 코드). 잠긴 채 폰도 잃어버렸으면 `--new-app`. [ADMIN_SERVER.md](ADMIN_SERVER.md) |
| `admin_totp_reset.bat` | 폰을 잃어버렸을 때 인증 앱 등록 지우기. 등록할 때 정한 보안 질문에 모두 맞아야 함. 서버 PC 에서만. [ADMIN_SERVER.md](ADMIN_SERVER.md) |
| `admin_audit.bat` | 관리 서버 활동 기록의 봉인 사슬을 점검하고 GitHub 앵커와 맞춰 봄(읽기만). `--offline` GitHub 없이 · `--new-chain` 어긋난 기록을 보관하고 새로 시작(인증 앱 코드). [ADMIN_SERVER.md](ADMIN_SERVER.md) |
| `set_password.bat` | 비밀번호·토큰을 Windows 자격 증명 관리자에 저장(화면·파일에 안 남음). `set_password.bat 1` 처럼 번호를 주면 메뉴 없이 그 항목. |
| `doctor.bat` | 환경 점검. 맨 처음 Windows 판 안내(`_os_check.bat`) — **절대 멈추지 않음**, 오래된 빌드는 호환 경로로 설치. doctor 는 Windows 판·빌드를 보고하고, 이슈에 붙일 인벤토리가 없거나 하루 지났으면 뒤에서 모음. |
| `devices.bat` | 오디오 장치 목록(이름을 config.toml 에 적음). |
| `record_now.bat` | 지금 바로 녹화. 창을 닫거나 Ctrl+C 면 안전하게 마무리. |
| `stream_now.bat` | 실시간 소리 송출(Tailscale, 기기·학번·Windows 계정 게이트). `--screen` 이면 화면도. Ctrl+C 면 멈추고 serve 를 끄고 이슈를 닫음. Tailscale 이 없으면 먼저 복구 설치(`_ts_step.bat`). |
| `install_tailscale.bat` | Tailscale 복구 설치(없을 때만). PC 에 둔 파일 → 공식 배포(이 기기 종류 MSI·작은 exe, 해시·서명 확인; 리눅스는 배포 페이지의 배포판별 저장소 레시피 → install.sh → 정적) → winget → 저장소 내장 설치기. **모든 스크립트**가 같은 단계(`_ts_step.bat`)를 부름 — 사람이 실행하는 것은 UAC 가능, 예약 실행은 `--unattended`(관리자일 때만, 작업이 끝난 뒤, 종료 코드 보존). 녹화·중계 중이면 미룸. `update`·`activity_host` 는 제외. `python -m syncnote.stream.ts_install --catalog` 로 운영체제별 설치법 보기. |
| `transcribe_queue.bat` | 밀린 전사를 한 번에(충전기에 꽂고). |
| `eclass_probe.bat` | eClass 화면 구조가 바뀌어 수집이 안 될 때. 결과는 데이터 폴더 `state\probe`. |
| `open_data_folder.bat` | 녹화·자료가 저장된 폴더 열기. |
| `install_ffmpeg.bat` | ffmpeg 설치(setup 이 부름). 찾기 → 가져온 zip → pip → winget → 릴리스 목록(롤백) → 다운로드 폴더 zip, 파이썬이 없으면 winget → PowerShell zip. |
| `audio_check.bat` | 소리 입출력 단계별 점검: 무음 → 마이크에 말하기 → 증폭해서 들어 보기 → 톤 → 잡음 → 요약. 마이크 소리가 실제로 들어오는 장치를 찾습니다(docs/TROUBLESHOOTING.md). |
| `release.bat` | `vX.Y.Z` 태그를 만들어 푸시(GitHub Actions 가 릴리스). 이미 있는 태그·형식이 틀린 태그는 거부. |
| `vault_rescue.bat` | 격리된 암호 컨테이너 살리기. 지킴이는 열 수 없는 컨테이너를 지우지 않고 `.v\.quarantine` 으로 옮기고 이슈를 냄 — 이것이 아는 암호(암호 파일·키링, 지문이 같은 다른 항목, 직접 입력)를 주 헤더 → **백업 헤더** 순으로 시도해 안의 파일 수·크기를 보여 주고, Y 면 되돌려 지킴이가 보통 흐름(올림 → GitHub 교차확인 → 삭제)으로 처리. 지우는 일 없음. `python -m syncnote.vault --rescue [--yes]`. |
| `vault_test_make.bat` | **테스트 전용.** 남을 수 있는 암호 컨테이너(잠금 저장소) 상황을 일부러 만듦: 정상·주인 없는 마운트·암호 없는 컨테이너·컨테이너 없는 암호, `--dialog D:` 면 오류 대화상자에 멈춘 고아 VeraCrypt(그 드라이브가 2GB 덜 비었을 때). 운영과 분리(`<드라이브>\sync-note-vtest`, `<state>ault_test`). |
| `vault_test_clean.bat` | **테스트 전용.** 먼저 운영과 같은 정리 함수(고아 VeraCrypt → SYSTEM 작업, 주인 없는 마운트 해제, 짝 잃은 컨테이너·암호)를 돌려 보고(이것이 테스트), 남은 테스트 흔적 목록을 보여 준 뒤 Y 면 지움. 운영 컨테이너(`sync-note-overflow`)·운영 암호는 건드리지 않음. |

## 작업 스케줄러가 실행하는 것 (`register_tasks.ps1` 이 등록)

등록은 자동입니다. 사람이 실행한 `setup.bat`·`doctor.bat`·시간표 편집기 저장·`register_tasks.ps1` 은
새로 등록하거나 바꿀 것이 있을 때 **'등록할까요? (Y/N)'** 를 먼저 묻습니다. 필요하면 UAC 도 띄웁니다.
그리고 모든
`syncnote` 명령의 시작(뒤에서, 몇 시간에 한 번)에서 빠진 작업·옛 폴더를 가리키는 작업·꺼진
작업을 찾아 묻지 않고 `register_tasks.ps1 -Yes` 를 실행합니다(`src/syncnote/tasks.py`). 물어볼 사람이 없어서입니다. `doctor.bat --json`
(편집기가 읽음)에서는 출력을 섞지 않으려고 등록하지 않습니다.

| 파일 | 하는 일 |
|---|---|
| `record_schedule.bat` | 로그온 시 시작, 시간표대로 녹화. |
| `record_watch.bat` | 로그온 시 시작, Zoom 등 지정 프로그램이 뜨면 녹화. |
| `record_guard.bat` | 녹화 지킴이: 녹화 중이 아닐 때 녹화 파일을 확인하고 못 올린 것을 올림. |
| `eclass_sync.bat` | 주기적으로 eClass 수집·업로드. |
| `transcribe_run.bat` | 야간 무인 전사. |
| `remote_ops.bat` | 원격 git 작업(`RemoteOps` 작업). 소유자가 GitHub(Gist→이슈)로 올린 **서명된** 계획을 받아, 정규화한 git 작업만(허용 목록) 실행하고 결과를 이슈 댓글로 남김. 서명 비밀(`secrets set remote_ops`)이 없으면 아무것도 안 함. 설정은 `[remote_ops]`. docs/REMOTE_OPS.md. |
| `update.bat` | 레포 자동 업데이트(`AutoUpdate` 작업, 로그온 10분 뒤부터 **1분마다**). `git pull --no-rebase --no-edit origin main` — **녹화 중에도 받음**, 충돌이면 되돌림. requirements.txt 가 바뀌면 설치, 코드가 바뀌면 녹화 프로그램을 새 코드로 다시 시작 — 이 둘만 녹화가 끝난 뒤로 미룸. 설정은 `[update]`. |
| `home_backup.bat` / `home_prune.bat` | 홈 백업 / 백업이 확인된 파일 정리(설정에서 켜야 동작). |
| `record_audio.bat` | (선택, `-AudioAt`) 매일 정해진 시각에 소리만 녹음. 파일 이름에 날짜·시각. |
| `stream_schedule.bat` | (선택, `-Stream`) 시간표대로 수업마다 송출. |

## 그 밖

- `register_tasks.ps1`, `register_host.ps1` — 작업·브라우저 확장 호스트 등록. 한글이 있으므로
  UTF-8 BOM 을 둡니다(Windows PowerShell 5.1 이 BOM 없으면 cp949 로 읽음).
- `activity_host.bat` — 브라우저 확장이 띄우는 네이티브 메시징 호스트. 표준출력은 통신용이라
  아무것도 출력하지 않습니다(`_common.bat` 을 부르지 않음).
- `record_audio.sh`, `stream_now.sh` — macOS·Linux 용.

## 이슈 첨부 — 실기기 인벤토리 (필수)
자동 이슈(`incidents.py`)는 새 이슈마다 이 PC 의 **시스템 정보 · 드라이버 · 전체 장치 · 전체 프로그램(스토어 앱 포함) ·
전체 저장공간 · 폴더 크기**(사용자 홈 · 녹화 데이터 · 프로그램 폴더 · C:\ 에서 아래 명령 그대로)를 댓글로 나눠 붙입니다
(사용자 결정 2026-12-26, 공개 저장소에 그대로 — 비밀값(토큰·비밀번호 꼴)만 가림).
```
Get-ChildItem | ForEach-Object { $size = if ($_.PSIsContainer) { (Get-ChildItem $_.FullName -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum } else { $_.Length }; [PSCustomObject]@{ Name = $_.Name; Type = if ($_.PSIsContainer) { "Folder" } else { "File" }; "Size(MB)" = [math]::Round($size / 1MB, 2) } } | Sort-Object "Size(MB)" -Descending
```
모으기는 `python -m syncnote.inventory --collect`(분리된 프로세스, 녹화·중계 중이면 안 함) — 수집본이 없으면 그 이슈는
'첨부 대기'로 두었다가 다 모이면 다음 전송 때 붙입니다. `--print` 마지막 수집본, `--os` Windows 판·지원 여부.

## 오래된 Windows 10 (1607 LTSB · 빌드 14393 등) — 반드시 지원
막지 않고 설치합니다(사용자 결정 2026-12-26). 1809(17763) 전 빌드에는 `tar.exe`·`curl.exe`(1803~)가 없고
LTSB 에는 winget·스토어가 없어서, 그 자리마다 호환 경로를 둡니다.

| 하는 일 | 새 빌드 | 오래된 빌드(호환 경로) |
|---|---|---|
| Python(`bootstrap_python.ps1`) | `tar.exe` 로 풂 | `_expand_targz.ps1` — PowerShell 5.1 + .NET GZipStream 으로 직접 풂(실측: CPython 3.12.16 3,461개 17.7초) |
| git | 시스템 git | `syncnote.git_fetch` — 공식 MinGit zip(관리자 불필요, 해시 확인) → winget |
| GitHub CLI | 시스템 gh | `syncnote.gh_fetch` — 공식 릴리스 zip(기기 종류별, checksums 확인) → winget |
| ffmpeg · Tailscale | winget 등 | 직접 내려받기(이미 있음) |
| 오류 창 | — | 프로그램 시작 시 Windows 시스템 오류 대화상자(DLL 진입점 없음 등)를 끔 — 누를 사람 없는 창에 멈추지 않고 Python 오류로 받아 폴백 |

| VC++ 런타임 | (보통 다른 프로그램이 깔아 둠) | `syncnote.vcredist` — 전사(ctranslate2·onnxruntime)가 쓰는 MSVCP140*.dll 이 Windows 10 기본에는 없음. setup·doctor 가 공식 Microsoft 재배포 패키지를 서명 확인 후 조용히 설치(녹화 중이면 미룸) |
| 시간표 편집 | Qt 6 화면 | **1703(15063) 전 빌드는 Qt 6 화면이 못 뜸** → 글자 편집기(`timetable/text_editor.py`): 표 보기 → 백업 → 메모장 → 같은 검증. Alfred 관리 창은 명령 안내 |
| VeraCrypt | 1.26.31(저장소 조각) | 1809(17763) 전 빌드는 **1.26.15**(이 빌드를 지원하는 마지막 판, 해시·IDRIX 서명 고정) |
| HTTPS 내려받기 | — | `syncnote.netssl`: Windows 인증서 체계(truststore — 빠진 루트 자동 갱신·학교 프록시 인증서) → 실패 시 certifi |

**정정(2026-12-26)**: 앞서 "Qt 6 가 쓰는 Windows 기능은 1607 부터라 14393 이 경계선"이라고 적었으나 틀렸습니다.
PySide6 의 `qwindows.dll` 이 `SetProcessDpiAwarenessContext`(1703+)를 **정적으로** 가져다 써서 1607 에서는
Qt 화면이 뜨지 않습니다(다중 에이전트 검토에서 pefile 로 확인). 그래서 위 글자 편집기를 둡니다.
Tailscale 은 "Windows 10 이상"(새 화면만 1903+, 우리는 명령줄 사용). 강의실 14393 실기 검증 전.

