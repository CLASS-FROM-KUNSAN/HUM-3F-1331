# 상시 관리 서버 (Tailscale 망 안)

각 PC 가 로그온하면 작업 스케줄러 **AdminServer**(`scripts/admin_server.bat`)가
`python -m syncnote admin-server` 를 띄웁니다. 주소는 `http://<이 PC 의 태일넷 IP>:8765`
(설정으로 https) 이고, **같은 tailnet 에 로그인한 기기에서만** 열립니다.

## 게이트 3개 (화면: `src/syncnote/admin_server/static/gate.*`)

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

## 아직 아닌 것

홈의 "Alfred 관리"·"시간표 편집" 웹 화면은 다음 단계 — 지금은 게이트 뒤 "준비 중" 페이지가
데스크톱 스크립트(`alfred_admin.bat`, `timetable_edit.bat`)를 안내합니다.
