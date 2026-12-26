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

`publish_link = true`(기본)면 `[github]` 저장소 **설명란**에 `관리 서버: <URL>` 구간을 넣고,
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
- **승인 코드**: 로그인·시크릿 업로드·실제 업로드·시간표 저장 앞에서 8자리 일회용 코드를 물음. 승인은 그 세션에서 5분.
  - 요청할 때마다 새로 만들어 `[github] owner/repo` 의 **비공개 보안 권고**(취약점 보고)에 올림. 저장소 관리자·보안
    관리자·그 권고에 초대된 사람만 볼 수 있음. 하려는 작업·기기·시각도 같이 적힘.
  - 10분, 한 번. 5번 틀리면 무효. 서버 PC 에는 저장하지 않음. 쓰고 나면 권고에서 지움.
  - '비공개 취약점 보고' 가 꺼져 있으면 토큰으로 켬. 켜면 **누구나** 그 저장소에 비공개 보고를 보낼 수 있게 됨.
  - 토큰에 무엇을 켜야 하는지는 [GITHUB_TOKENS.md](GITHUB_TOKENS.md)(서버 토큰 = `repo`, 소유자 일회용 토큰 = `repo` + `workflow`).
  - 필요한 것: 공개 저장소, 관리자 계정의 토큰(classic `repo`, 또는 fine-grained 의 Repository security advisories
    쓰기 + Administration 쓰기). GitHub 에 닿지 않으면 위 작업들은 **막힌 채** 있음.
  - **코드를 못 올리면**(취약점 보고를 켤 수 없음·토큰 권한 부족 등) 저장소 소유자의 GitHub classic 토큰(`repo` +
    `workflow`)을 물음. `/user` 와 `/repos/<owner>/<repo>` 두 답을 숫자 ID·역할·권한으로 맞춰 보고, 맞으면 같은 5분 승인.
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
- 활동 기록: `<데이터>/state/admin_server/audit.jsonl`(비밀번호·승인 코드·입력한 학번 없음).

**막지 못하는 것**: 서버 PC 에서 같은 Windows 사용자로 코드를 돌릴 수 있는 침입자. keyring 의 eClass 비밀번호·GitHub
토큰을 직접 읽을 수 있고, 그 토큰으로 승인 코드도 읽습니다. 이 경우를 줄이려면 서버를 권한 낮은 별도 계정으로 돌려야 합니다(아직 안 함).

## API (관리 화면)

모두 게이트 통과가 필요합니다(아니면 401 `gate`). 승인이 필요하면 403 `approve`.
`GET /api/overview` · `GET /api/alfred?since=N` · `POST /api/alfred/run {action,opts}` · `POST /api/alfred/stop`
· `GET·POST /api/timetable`(저장은 읽을 때 받은 `base` 를 같이 보냄, 그사이 바뀌었으면 409 `conflict`)
· `POST /api/approve/request`(코드를 올림) · `POST /api/approve {code}` · `POST /api/approve/token {token}`(코드를 못 올렸을 때만) · `POST /api/sessions/revoke`. 자동 새로고침은 `&poll` 을 붙입니다.
