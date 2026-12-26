# 상시 관리 서버 (Tailscale 망 안)

각 PC 가 로그온하면 작업 스케줄러 **AdminServer**(`scripts/admin_server.bat`)가
`python -m syncnote admin-server` 를 띄웁니다. 주소는 `http://<이 PC 의 태일넷 IP>:8765`
(설정으로 https) 이고, **같은 tailnet 에 로그인한 기기에서만** 열립니다.

## 게이트 3개 (화면: `src/syncnote/admin_server/static/`, 모양 규칙은 [DESIGN.md](DESIGN.md))

| 순서 | 게이트 | 확인 방법 |
|---|---|---|
| ① | 이 기기 | 입력 없음. 접속 IP 를 서버 PC 의 `tailscale status --json`(Self + Peer)과 대조해 기기 이름을 보여 줌. tailnet 밖 IP·목록에 없는 기기·Tailscale 꺼짐이면 멈춤. `allowed_devices` 를 적으면 그 기기만 |
| ② | 학번·비밀번호 | 이 PC 에 저장된 eClass 값(`eclass.username` + 키링 비밀번호)과 상수 시간 비교. 저장값이 없으면 503 + `set_password.bat` 안내 |
| ③ | Windows 계정 | 이 PC 의 로컬 사용자명·비밀번호를 `LogonUserW`(네트워크 로그온)로 확인. **비밀번호 없는 계정**은 Windows 정책이 1327 로 막으므로 *입력을 비웠을 때만* 통과. `user`·`.\user`·`<PC이름>\user` 만 받음 |

단계 판단은 서버 세션이 합니다(화면을 고쳐도 문은 안 열림). 세션은 접속 IP 에 묶이고
유휴 30분·절대 8시간에 끝납니다. IP·게이트마다 5번 틀리면 5분 잠금, 다시 잠길 때마다 두 배(최대 1시간).

## API (gate.js 계약)

`GET /api/gate` → `{server, step: device|student|pc|done, device:{ok,ip,name|reason}, student, pc_user}`
· `POST /api/gate/student {id,password}` · `POST /api/gate/pc {user,password}` · `POST /api/gate/logout`.
실패 401 `{left}`, 잠김 423 `{retry_after}`, 순서 409, 기기 403, JSON 아님·다른 출처 400.

## 보안

- 태일넷 IPv4 에만 바인딩(0.0.0.0 아님). 포트가 이미 쓰이면 "실행 중" 으로 보고 끝냄.
- 쿠키 HttpOnly·SameSite=Strict(https 면 Secure). POST 는 `application/json` + 같은 Origin 만.
- CSP `default-src 'self'`(인라인 스크립트 없음), X-Frame-Options DENY, no-store, no-referrer.
- 비밀번호는 비교만 하고 로그·이슈에 남기지 않음(통과·실패·잠김만 IP·기기 이름과 함께 기록).
- https = true 면 `tailscale cert` 로 받은 인증서(TLS 1.3).

## 접속 링크 게시

관리 서버가 쓰는 저장소는 `[admin_server] repo = "owner/repo"` 하나입니다(비우면 `[github] owner/repo`).
승인 코드·소유자 확인·접속 링크가 모두 이 저장소를 쓰고, 바꾸면 **승인할 수 있는 사람도 바뀝니다**. 서버를 다시 켜야 적용됩니다.

`publish_link = true`(기본)면 그 저장소 **설명란**에 `관리 서버: <URL>` 구간을 넣고,
IP·포트가 바뀌면 그 구간만 고칩니다(다른 글은 그대로, 바뀐 때만 PATCH). 100.x 주소는 망 밖에서
열리지 않지만 **공개 저장소면 기기 이름·주소는 보입니다**.
미리 보기: `python -m syncnote admin-server --publish-only --dry-run`.

## 관리 화면 (게이트 통과 뒤)

| 화면 | 하는 일 | 웹에서 안 하는 일 |
|---|---|---|
| `/` 홈 | Alfred·시간표 상태, 접속 중인 기기, 최근 활동, **다른 접속 끊기** | |
| `/alfred` | 1~4 단계 실행·중지, 가린 로그 | 라이브뷰·설정 편집기(서버 PC 창), **신원 기대값 변경** |
| `/timetable` | 수업·휴일 추가·수정·삭제, 겹침 경고, 다음 녹화 | 시간표 밖의 설정 |

로그인(1단계)은 **서버 PC 화면에** Chrome 을 엽니다. 그 PC 앞에 있을 때만 쓸 수 있습니다.

## 침투 가정 · 제로 트러스트

게이트를 통과한 세션도 믿지 않습니다. 비밀번호 없는 계정을 허용하므로 ③ 은 사용자명만 알면 열리는 문입니다.

- **요청마다** 기기(Tailscale 목록)와 단계를 다시 확인. 기기가 목록에서 빠지면 처음부터.
- **승인 코드**: 로그인·시크릿 업로드·실제 업로드·시간표 저장 앞에서 8자리 일회용 코드를 물음. 승인은 **그 작업(내용까지) 한 번**에만 쓰이고 10분 안에 다시 보내야 함 — 다른 작업은 다시 승인.
  - 요청할 때마다 새로 만들어 `[admin_server] repo`(비우면 `[github] owner/repo`) 의 **비공개 보안 권고**(취약점 보고)에 올림. 저장소 관리자·보안
    관리자·그 권고에 초대된 사람만 볼 수 있음. 하려는 작업·기기·시각도 같이 적힘.
  - 10분, 한 번. 5번 틀리면 무효. 서버 PC 에는 저장하지 않음. 쓰고 나면 권고에서 지움.
  - '비공개 취약점 보고' 가 꺼져 있으면 토큰으로 켬. 켜면 **누구나** 그 저장소에 비공개 보고를 보낼 수 있게 됨.
  - 토큰에 무엇을 켜야 하는지는 [GITHUB_TOKENS.md](GITHUB_TOKENS.md)(서버 토큰 = `repo`, 소유자 일회용 토큰 = `repo` + `workflow`).
  - 필요한 것: 공개 저장소, 관리자 계정의 토큰(classic `repo`, 또는 fine-grained 의 Repository security advisories
    쓰기 + Administration 쓰기). GitHub 에 닿지 않으면 위 작업들은 **막힌 채** 있음.
  - **코드를 못 올리면**(취약점 보고를 켤 수 없음·토큰 권한 부족 등) 저장소 소유자의 GitHub classic 토큰(`repo` +
    `workflow`)을 물음. `/user` 와 `/repos/<owner>/<repo>` 두 답을 숫자 ID·역할·권한으로 맞춰 보고, 맞으면 그 작업 하나를 승인. 권한 분리를 설치했으면 웹으로는 받지 않고 서버 PC 의 `admin-server --owner-token` 으로만.
    조직 저장소는 저장소 관리자인지 봄. 토큰은 저장·기록하지 않음. 서버 PC 에 저장된 토큰과 fine-grained 토큰은 받지 않음.
  - **자동 폐기**: 확인이 끝나면 그 토큰을 GitHub 자격 증명 폐기 API(`POST /credentials/revoke`, 인증 없음 · 시간당 60번)로
    바로 폐기하고, `/user` 가 401 을 주는지 몇 번 물어 확인함(폐기는 되돌릴 수 없고 GitHub 가 주인에게 알림을 보냄).
    확인까지 되면 "자동으로 폐기했습니다", 접수만 됐으면 "폐기를 요청했습니다", 실패하면 직접 지우라는 안내를 보여 줌.
    요청이 끊기면 한 번 더 보내고, 결과는 접수 답이 아니라 401 로 판단함. 되돌릴 수 없다는 것은 **넣기 전에** 알림.
    다른 프로그램(CloneUp 등)이 쓰는 토큰을 넣으면 그 프로그램의 연결도 끊김 — 새로 만들어 넣을 것.
    확인에 실패한 토큰은 폐기하지 않고(다른 사람의 것이거나 다른 곳에서 쓰는 것일 수 있음) 아직 살아 있다고 알려 줌. 만들기 링크의 토큰 이름은 매번 다름(`sync-note-once-<시각>`).
  - 그 권고는 게시(Publish)하지 마세요. 게시되거나 닫혀 있으면 서버가 쓰지 않고 새로 만듭니다.
- **신원 게이트**: 점검을 통과한 세션 파일의 지문을 기억해, 파일이 바뀌면 시크릿 업로드를 다시 잠금.
- 작업은 허용 목록만, 인자는 검사 뒤 목록으로 전달(셸 없음). 로그는 토큰·메일·경로·IP 를 가려서 보냄.
- 통과하면 쿠키 값을 새로 바꿈. 화면의 자동 새로고침은 유휴 시간을 되돌리지 않음.
- 활동 기록: `<데이터>/state/admin_server/audit.jsonl`(비밀번호·승인 코드·입력한 학번 없음). 사슬로 봉인함(아래).

## 인증 앱(TOTP) · 경보 · 잠금

위험한 작업의 승인은 GitHub 코드·소유자 토큰·인증 앱 어느 것으로 해도 같습니다(작업 하나에 한 번). **아래는 인증 앱으로만** 됩니다.

| 상태 | 언제 | 들어오기 · 승인 | 풀기 |
|---|---|---|---|
| 평소 | | 세 게이트 · 세 방법 모두 | |
| 경보 | 10분 안에 모든 기기를 합쳐 10번 틀림, 확인되지 않는 접속이 20번 | 세 게이트 + 인증 앱(들어와 있던 접속도 다시) · 인증 앱만 | 웹에서 인증 앱 코드 |
| 잠금 | 정상 웹이 만들 수 없는 요청, 웹 파일 변조, 긴급 잠금, remote-ops `admin.lockdown` | 안 됨 | **서버 PC 의 `scripts\admin_unlock.bat` 만** |

- 인증 앱 전용: 경보 해제, 기기 차단·차단 해제. 작업마다 새 코드 하나, 한 번 쓴 코드는 다시 못 씀. 5번 틀리면(모두 합쳐) 5분 잠김.
- 긴급 잠금은 코드 없이 누를 수 있음(잠그기는 쉽게, 풀기는 어렵게).
- 등록(서버 PC): `scripts\setup.bat`·`scripts\doctor.bat` 이 물어봄. **보안 질문 5개 이상을 먼저 정해야** 등록됨. 예전에 질문 없이
  등록했으면 doctor.bat 이 인증 앱 코드를 확인하고 질문을 정하게 함. 폰을 바꿀 때는 `python -m syncnote admin-totp --reset`(지금 코드 필요).
  비밀값은 이 PC 의 키링에만 두고 GitHub 로 보내지 않음. 잠긴 동안에는 등록을 바꿀 수 없음.
- `secrets set`·`secrets delete` 로는 인증 앱·보안 질문 값을 바꾸거나 지울 수 없음.

### 폰을 잃어버렸을 때: `scripts\admin_totp_reset.bat`

| 상황 | 할 일 |
|---|---|
| 잠겨 있지 않음 | `admin_totp_reset.bat` — 보안 질문에 **모두** 맞으면 인증 앱과 질문을 지움. 이어서 새 폰에 등록 가능 |
| 잠겨 있음 | `admin_unlock.bat --new-app` — 학번·비밀번호·GitHub 토큰 + 보안 질문 |
| 질문을 정한 적이 없거나 질문 파일이 망가짐 | 관리 화면에서 긴급 잠금 → `admin_unlock.bat --new-app`(세 가지만) |

- 질문은 창에서 고름: 예시 600개(`questions.py`, 일상 300 · 잃어버린 물건 100 · 헤어진 사람과 인간관계 100 · 학업 100)가 펼침 목록에 섞여 나오고, 처음 5칸은 무작위로 뽑혀 있음. 주제로 좁히거나 글자를 쳐서 찾음.
  '목록에 추가'나 칸에 바로 쓴 내 질문은 이 PC 의 `state/admin_server/my_questions.json` 에 남아 다음에도 고를 수 있음(100개까지, 답은 없음).
  창을 열 수 없으면 검은 창에서 10개씩 보여 줌(0 을 넣으면 다시 뽑음).
- 답은 쓰는 동안만 보이고 다른 칸으로 가면 가려짐(Qt 의 비밀번호 칸은 한글 입력이 안 됨). 넣을 때 옆 사람을 조심할 것.
- 답은 저장하지 않음. 키링의 무작위 값으로 HMAC 한 뒤 질문마다 다른 salt 로 scrypt. 질문 글은 `recovery.json` 에 그대로 있음.
- 띄어쓰기·문장부호·대소문자·전각은 무시. 한글 2자(영문 4자)보다 짧은 답, 겹치는 답, 질문에 들어 있는 답, 학번·PC 이름은 거절.
- 3번 틀리면 1시간, 다음부터 두 배(최대 24시간). 어느 답이 틀렸는지는 알려 주지 않음. 이 횟수는 다른 스크립트로 되돌릴 수 없음.
- 지우면 접속을 모두 끊고 GitHub 비공개 알림을 보냄. 경보는 그대로.
- **약한 곳**: 보안 질문은 가까운 사람이 알 수 있어 인증 앱보다 약하고, 인증 앱의 실제 세기는 이 질문만큼으로 내려감.
  그래서 웹에는 이 길이 없고 서버 PC 에서만 됨.
- 폰도 잃고 답도 잊었으면: Windows '자격 증명 관리자' 에서 `sync-note` 의 `admin_totp_secret` 을 지우고 `doctor.bat` 실행. 나머지는 아래처럼 치워짐.

### 자격 증명 관리자에서 지워졌을 때(자동 정리, `leftover.py`)

| 지워진 것 | 자동으로 치우는 것 | 그다음 |
|---|---|---|
| `admin_totp_secret`(또는 둘 다) | `recovery.json`, `admin_recovery_pepper`, 보안 질문 틀린 횟수, 마지막 코드 번호, 풀기 증명 | 경보 + 모든 접속 끊기 + 알림. 새로 등록해야 들어갈 수 있음 |
| `admin_recovery_pepper` 만 | `recovery.json`, 보안 질문 틀린 횟수 | 인증 앱은 그대로. 알림. `doctor.bat` 이 질문을 다시 물음 |

- 떠 있는 서버는 1분마다 보고 두 번 이어서 없으면, `doctor.bat`·`setup.bat`·`admin_unlock.bat`·`admin_totp_reset.bat` 은 시작할 때 바로.
- 자격 증명 관리자를 **읽지 못한 것**과 등록한 것과 **다른 Windows 계정**으로 실행한 것은 지워진 것으로 보지 않음.
- 치우지 않는 것: 활동 기록, 침해 잠금, `admin_unlock.bat` 에서 틀린 횟수, eClass 비밀번호·GitHub 토큰.
- **대가**: 이 Windows 계정으로 로그인한 사람은 값을 지워 보안 질문을 건너뛰고 새 인증 앱을 등록할 수 있음. 막지 못하고 기록·경보·알림으로 드러냄.
  자리를 비울 때는 Windows 를 잠글 것(Win+L).

### 평소의 `scripts\admin_unlock.bat`: 막힌 것 되돌리기

잠겨 있지 않으면 지금 막힌 것을 보여 주고 고른 것만 되돌립니다(`limits.py`).

| 되돌리는 것 | 확인 |
|---|---|
| 기기별·전체 틀린 횟수와 막힘(학번·PC 계정·승인 코드·인증 앱 코드), 경보까지 센 횟수 | 인증 앱 코드. 등록 전이면 학번·비밀번호 |
| 경보 | 인증 앱 코드만 |
| 차단한 기기 모두 | 인증 앱 코드만 |

- 횟수는 본체 메모리에 있어 본체에 시키고, 본체가 코드를 직접 다시 확인함. 서버를 다시 켜면 횟수는 원래 0 부터.
- 되돌리지 않는 것: 이 창에서 틀린 횟수(5번이면 10분), 보안 질문을 틀린 횟수, Windows 가 스스로 건 계정 잠금, 녹화·업로드 재시도 간격.

### 잠금 풀기: `scripts\admin_unlock.bat`

관리 서버를 켜는 Windows 계정으로, 서버 PC 의 창에서 실행합니다. **네 가지가 모두** 맞아야 합니다.

| | 확인 | 정규화 |
|---|---|---|
| ① 학번 | `eclass.username` | 전각→반각, 공백·안 보이는 글자 제거 |
| ② 비밀번호 | 키링의 eClass 비밀번호(상수 시간 비교) | 줄 끝만 뗌. 나머지는 글자 그대로(공백도 비밀번호일 수 있음) |
| ③ GitHub 토큰 | `[admin_server] repo` 소유자의 새 classic 토큰(`repo`+`workflow`) | 공백·따옴표·`Bearer` 제거 |
| ④ 인증 앱 | 지금 코드, 한 번만 | 전각→반각, 공백·`-` 제거 |

- 확인된 토큰은 뒤에서 틀리더라도 바로 폐기. 모두 합쳐 5번 틀리면 10분 막힘(창을 다시 열어도).
- 맞으면 **지금 그 잠금 하나**에만 10분 동안 맞는 증명(HMAC)을 남기고, 본체가 증명과 웹 파일 무결성을 다시 보고 풂.
  증명 없는 요청(`admin_web_guard.ps1 -Unlock`, remote-ops `admin.unlock`)으로는 풀리지 않음.
- 인증 앱이 없거나 폰을 잃어버렸으면(`admin_unlock.bat --new-app`) ①~③ 이 맞은 뒤에만 새로 등록. 보안 질문을 정해 뒀으면 그것도 맞아야 함.
- 권한 분리를 쓰면 비밀을 묻기 전에 `-Check`, 다 맞은 뒤에 `-Unlock`(웹 쪽 다시 켜기, UAC)을 스스로 부름.
- GitHub 에 닿지 않으면 풀 수 없음.

**막지 못하는 것**: 같은 Windows 계정으로 코드를 돌릴 수 있는 사람은 잠금 파일을 직접 지우거나 키링을 읽을 수 있음. 이 확인은
서버 PC 앞에 앉은 다른 사람과 실수를 막는 것이지, 그 계정이 뚫린 경우를 막지 못함.

## 승인 방법의 순서

1. **인증 앱(TOTP)** — 등록돼 있으면 승인 창이 이것으로 시작합니다(기본). 경보 중에는 이것만 됩니다.
2. **GitHub 승인 코드** — 승인 창의 'GitHub 코드로 받기'. 비공개 보안 권고에 8자리 코드를 올립니다.
3. **소유자 토큰** — **마지막 수단.** 인증 앱이 등록돼 있지 않고 GitHub 코드도 올리지 못했을 때만 열립니다
   (권한 분리 PC 는 서버 PC 의 `admin-server --owner-token`). 인증 앱이 있으면 웹·콘솔 모두 토큰을 받지 않습니다.

## 민감한 상황의 이중 안내

경보·잠금·잠금 해제 거절·서버 PC 의 해제 시도 막힘(5번 틀림)·전역 실패 상한은 민감한 일로 봅니다.
1. **자세한 내용** → `[admin_server] repo` 의 비공개 보안 권고 `sync-note 관리 서버 경보`(저장소 관리자만 봄).
2. **짧은 안내 메일** → 같은 저장소의 `.github/workflows/admin-alert.yml` 을 repository_dispatch 로 깨워 owner 에게.
   공개 저장소의 워크플로 기록은 누구나 보므로 넘기는 값은 종류·시각·비공개 권고 주소뿐이고, 메일에도 사유·IP·기기
   이름을 넣지 않습니다. 같은 종류는 10분에 한 번.
   - 저장소 Secrets: `ALERT_SMTP_HOST` · `ALERT_SMTP_PORT`(465 또는 587) · `ALERT_SMTP_USER` · `ALERT_SMTP_PASSWORD`
     (메일 계정의 앱 비밀번호), 선택 `ALERT_MAIL_TO`(비우면 owner 의 GitHub 공개 이메일).
   - 메일을 못 보내면 그 실행이 일부러 실패합니다 → GitHub 이 실행을 시킨 계정(서버 PC 토큰의 주인)에게
     '워크플로 실패' 메일을 보내므로 그것이 마지막 안내가 됩니다(GitHub 알림 설정에서 Actions 메일이 켜져 있어야 함).
   - 서버 PC 토큰이 repository_dispatch 를 보낼 수 있어야 합니다(classic `repo`, fine-grained 는 Contents 쓰기).

## 활동 기록 봉인

기록 한 줄마다 앞 줄의 지문을 품게 해서 고치거나 지운 자리가 드러납니다(`seal.py`, `anchor.py`).

| 겹 | 하는 일 | 잡는 것 |
|---|---|---|
| 정규형 | 키·형 고정, NFC, 키 정렬, 빈칸 없는 JSON. 점검 때 바이트까지 비교 | 필드 추가, 겹친 키, 모양만 바꾼 줄 |
| 사슬 | `digest = SHA-256(도메인 ‖ 번호·앞 지문·내용)` | 고침, 가운데·앞 삭제, 순서 바꿈, 번호 건너뜀 |
| 머리 | `audit.head.json` 에 마지막 번호·지문 | 끝 삭제 |
| 앵커 | 마지막 번호·지문을 GitHub 브랜치 `admin-audit/<PC>` 에 커밋 | 폴더 전체 삭제, 사슬을 통째로 다시 만든 것 |

- 15분마다 점검. 앵커는 켤 때, 6시간마다, 잠금·해제 직후(새 기록이 있을 때만). 앞 앵커와 맞는지 본 **뒤에만** 새로 씀.
- 어긋나면 경보(인증 앱 필요)와 GitHub 비공개 알림. 자동으로 잠그지는 않음(디스크 고장일 수도 있음). 어긋난 앵커를 덮지 않음.
- GitHub 에 닿지 않는 것은 어긋난 것으로 보지 않음. 15분마다 다시 해 봄.
- 승인된 작업은 하기 전에 '시도', 끝나면 '결과'를 남김. 결과가 없으면 점검 화면에 나옴.
- 정전으로 쓰다 만 줄은 떼고 '기록 복구'로 남김. 파일이 1MB 를 넘으면 새 파일로 넘기고 예전 것은 지우지 않음.
- 봉인하기 전의 기록은 `audit.unsealed.*.jsonl` 로 옮기고 그 지문을 첫 줄에 넣음. **그 전에 바뀐 것은 알 수 없음.**
- 직접 점검: `scripts\admin_audit.bat`(읽기만). 새 사슬: `scripts\admin_audit.bat --new-chain`(어긋났을 때만, 인증 앱 코드, GitHub 연결 필요).
- 저장소가 공개면 앵커도 공개: 번호·지문·시각만 보임(기록이 몇 개 늘었는지는 알 수 있음).

**막지 못하는 것** — 따로 돌리는 기기가 없어서 생기는 한계:

- 서버 PC 의 같은 Windows 계정을 장악한 사람은 GitHub 토큰도 가지므로 기록과 브랜치를 **둘 다** 바꿀 수 있음. 저장소
  Settings → Rules → Rulesets 에서 `admin-audit/**` 의 삭제와 force push 를 막아 두면 규칙부터 풀어야 하고 그 일이 남음.
- 마지막 앵커 뒤의 기록(최대 6시간)은 통째로 다시 써도 모름. 앵커하기 전에 넣은 거짓 기록도 가려내지 못함.
- 장악된 서버가 처음부터 적지 않은 일은 드러나지 않음.

## 권한 분리

망에 열리는 코드와 비밀을 쓰는 코드가 **다른 Windows 계정**에서 돕니다. 화면·주소·API 는 같습니다.

```
브라우저 → web.py ──127.0.0.1, 서로 열쇠 확인──→ core.py → checks · report · owner_token · apps · link
          LOCAL SERVICE (비밀 없음)              이 사용자 (keyring · config · Alfred)
```

| 파일 | 권한 | 하는 일 |
|---|---|---|
| `web.py` | 없음 | HTTP·TLS, 크기·출처 검사, 요청을 본체에 전달. 표준 라이브러리만 |
| `channel.py` | 통로 | 뜰 때마다 새 열쇠(32바이트), 연결마다 상호 HMAC, JSON 만(pickle 없음) |
| `core.py` | 판단 | 게이트·세션·승인. 주소별 권한은 `RULES` 표 한 곳. **표에 없으면 404** |
| 나머지 | 비밀 | `core.py` 가 허락한 뒤에만 불림 |

**켜기** (서버 PC, 관리하는 계정에서 한 번. UAC 를 묻고, 끝나면 로그아웃했다가 다시 로그인):

```
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\admin_web_task.ps1 -Deny "<데이터 폴더>"
```

- 작업 `\Sync Note\AdminWeb`: LOCAL SERVICE + 이 작업만의 SID, 특권은 하나(`SeChangeNotifyPrivilege`)만 남김.
- `%ProgramFiles%\sync-note-web`: `web.py` 사본과 전용 Python. `link` 폴더는 이 사용자(쓰기)와 이 작업(읽기)만.
- 방화벽: 들어오는 것은 100.64.0.0/10 만, 나가는 것은 막음.
- 레포 폴더와 `-Deny` 폴더(여러 개면 `|` 로 구분)는 이 작업이 읽지 못하게 막음.
- 켜기 전에는 예전처럼 한 프로세스로 열고 경고를 남김. 켠 뒤에는 한 프로세스로 **되돌아가지 않음**. 끄기: `-Remove`(같은 `-Deny`).
- `web.py` 가 바뀌면 자동 업데이트로는 따라가지 않음(관리자 폴더). 로그에 안내가 나오면 다시 실행.

**웹 쪽이 뚫리면**: keyring·config·데이터 폴더는 못 읽고 작업도 직접 못 돌림. 하지만 그동안 지나가는 비밀번호·쿠키·
승인 코드·토큰은 볼 수 있고, 접속 IP 를 속이거나 **이미 통과한 세션으로** 요청할 수 있음 — 접속 IP 는 이제 본체가 Windows 연결표로 확인하고, 승인은 작업 하나에만 묶여 끼워 넣기가 막힘(ADMIN_COMPROMISE.md).
의심되면 서버를 끄고 eClass·Windows 비밀번호와 토큰을 바꾸세요.

**막지 못하는 것**: 서버 PC 에서 같은 Windows 사용자로 코드를 돌릴 수 있는 침입자. keyring 의 eClass 비밀번호·GitHub
토큰을 직접 읽을 수 있고, 그 토큰으로 승인 코드도 읽습니다. `core.py` 와 비밀을 쓰는 파일들은 같은 계정이라, 그 사이의
구분은 코드 구조일 뿐 Windows 가 막아 주는 벽이 아닙니다.

## API (관리 화면)

모두 게이트 통과가 필요합니다(아니면 401 `gate`). 승인이 필요하면 403 `approve`.
`POST /api/gate/totp {code}`(경보 중) · `POST /api/approve/totp {code}` · `POST /api/control/lock` · `POST /api/control {action: clear|block|unblock, ip, device, code}`
· `GET /api/overview` · `GET /api/alfred?since=N` · `POST /api/alfred/run {action,opts}` · `POST /api/alfred/stop`
· `GET·POST /api/timetable`(저장은 읽을 때 받은 `base` 를 같이 보냄, 그사이 바뀌었으면 409 `conflict`)
· `POST /api/approve/request`(코드를 올림) · `POST /api/approve {code}` · `POST /api/approve/token {token}`(코드를 못 올렸을 때만) · `POST /api/sessions/revoke`. 자동 새로고침은 `&poll` 을 붙입니다.

웹 쪽이 뚫렸다고 가정한 보강(정규화·연결표 확인·전역 상한·작업 하나 승인·잠금·`admin_web_guard.ps1`·remote-ops `admin.*`): [ADMIN_COMPROMISE.md](ADMIN_COMPROMISE.md)
