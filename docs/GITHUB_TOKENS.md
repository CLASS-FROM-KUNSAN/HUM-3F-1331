# GitHub 토큰 권한 설명서

이 프로그램이 쓰는 GitHub 토큰은 **두 가지**이고, 켜야 할 권한이 다릅니다. 헷갈리면 이 표부터 보세요.

| | ① 서버 PC 에 두는 토큰 | ② 소유자 일회용 토큰 |
|---|---|---|
| 언제 | 설치할 때 한 번(계속 씀) | 관리 화면이 승인 코드를 GitHub 에 **올리지 못했을 때만** |
| 어디에 넣나 | 서버 PC: `set_password.bat`(키링의 `github`) 또는 `gh auth login` | 관리 화면의 승인 창(폰·PC 브라우저) |
| 종류 | classic 또는 fine-grained(권장) | **classic 만**(fine-grained 는 거부) |
| classic 권한 | **`repo` 하나** | **`repo` + `workflow`** |
| 만료 | 길게(만료되면 업로드·승인 코드가 멈춤) | **가장 짧게**(7일) |
| 뒤처리 | 그대로 둠 | 확인이 끝나면 서버가 **자동 폐기** |

어느 쪽이든 토큰을 만드는 계정이 config.toml `[admin_server] repo`(비우면 `[github] owner/repo`) 저장소의 **관리자(소유자)** 여야 합니다.
권한을 다 켜도 관리자가 아니면 비공개 취약점 보고를 켜거나 보안 권고 초안을 만들 수 없습니다.

---

## ① 서버 PC 에 두는 토큰

쓰는 곳(코드 기준):

- 녹화 파일 릴리스 업로드 — `release.py`
- 실패·오류 이슈 올리기 — `incidents.py`
- 저장소 설명란의 관리 서버 링크 갱신 — `admin_server/link.py`
- 활동 기록 앵커: 전용 브랜치 `admin-audit/…` 에 커밋(fine-grained 면 Contents 쓰기) — `admin_server/anchor.py`
- 승인 코드: 비공개 취약점 보고 켜기, 보안 권고 초안 만들기·고치기, 취약점 보고 올리기 — `admin_server/report.py`
- `gh` 명령(gh auth login 의 토큰): Alfred 세션 시크릿 올리기(`gh secret set`), 클라우드 녹화 워크플로 실행(`gh workflow run`)

### classic 토큰으로 만들 때

[토큰 만들기](https://github.com/settings/tokens/new?scopes=repo&description=sync-note-server) 화면에서
**맨 위의 `repo`(Full control of private repositories) 하나만 체크**합니다.

- `repo` 를 체크하면 아래 다섯 개가 자동으로 같이 켜집니다. 따로 누를 필요 없습니다.
  `repo:status` · `repo_deployment` · `public_repo` · `repo:invite` · `security_events`
- 하위 항목만 골라 켜지 마세요. `public_repo` 나 `security_events` 만으로는 취약점 보고 켜기 같은 관리 작업이
  되는지 확실하지 않습니다.
- `workflow` 는 이 토큰에 필요 없습니다. 워크플로를 **실행**하는 것은 `repo` 로 되고, `workflow` 는
  `.github/workflows` 파일을 **고쳐 올릴 때**만 필요합니다(이 프로그램은 그러지 않습니다).
  `gh auth login` 은 기본으로 `workflow` 를 같이 받아 오는데, 그대로 둬도 됩니다.

### fine-grained 토큰으로 만들 때(더 안전, 권장)

classic `repo` 는 그 계정의 **모든 저장소**에 쓸 수 있습니다. 서버 PC 에 계속 두는 토큰이니
[fine-grained 토큰](https://github.com/settings/personal-access-tokens/new)으로 **이 저장소 하나만** 고르는 편이 낫습니다.

| Repository permissions | 수준 | 쓰는 곳 |
|---|---|---|
| Administration | 읽기·쓰기 | 비공개 취약점 보고 켜기, 저장소 설명란 링크 |
| Repository security advisories | 읽기·쓰기 | 승인 코드(보안 권고 초안·취약점 보고) |
| Contents | 읽기·쓰기 | 녹화 파일 릴리스 업로드, 경보 메일 워크플로 깨우기(repository_dispatch) |
| Issues | 읽기·쓰기 | 실패·오류 이슈 |
| Secrets | 읽기·쓰기 | Alfred 세션 시크릿(`gh secret set`) — Alfred 를 쓸 때만 |
| Actions | 읽기·쓰기 | 클라우드 녹화 워크플로 실행 — Alfred 를 쓸 때만 |
| Metadata | 읽기 | 자동으로 켜짐 |

Account permissions 는 하나도 켜지 않습니다.

---

## ② 소유자 일회용 토큰(승인 코드를 못 올렸을 때만)

> **권한 분리를 설치한 PC**(`admin_web_task.ps1`)에서는 이 토큰을 관리 화면(웹)으로 받지 않습니다 — 웹 쪽이
> 뚫렸다면 서버가 폐기하기 전에 먼저 쓸 수 있기 때문입니다. 승인 창이 안내하는 대로 서버 PC 에서
> `python -m syncnote admin-server --owner-token` 을 실행해 승인을 기다리는 작업(확인값)을 고르고 토큰을 넣습니다
> (입력은 화면에 보이지 않음). 권한·교차검증·자동 폐기는 아래와 같습니다.

관리 화면에서 위험한 작업(로그인·시크릿 업로드·실제 업로드·시간표 저장)을 하려는데 서버가 승인 코드를
GitHub 에 올리지 못하면(취약점 보고가 꺼져 있고 켤 수도 없음, ① 토큰 권한 부족 등), 승인 창이 이 토큰을 묻습니다.

1. 승인 창의 **[소유자 토큰 만들기]** 를 누르면 `repo` 와 `workflow` 가 미리 체크된 화면이 열립니다
   (토큰 이름은 매번 다름: `sync-note-once-<시각>`).
2. **Expiration 은 가장 짧게(7 days)** 고르고 Generate token → 나온 `ghp_…` 값을 승인 창에 붙여 넣습니다.
3. 서버가 GitHub 에 두 번 물어 교차검증합니다: 토큰 주인과 저장소 소유자가 같은 계정인지(숫자 ID), `repo` 와
   `workflow` 권한이 둘 다 있는지, 관리자 역할인지. 조직 저장소는 저장소 관리자인지 봅니다.
4. 통과하면 5분 동안 승인되고, 서버가 **그 토큰을 바로 자동 폐기**합니다(`POST /credentials/revoke`).
   승인 창에 "자동으로 폐기했습니다 / 폐기를 요청했습니다 / 실패 — 직접 지우세요" 중 하나가 나옵니다.
   실패나 요청만 됐다고 나오면 [토큰 목록](https://github.com/settings/tokens)에서 `sync-note-once-…` 옆의 Delete 를 누르세요.

규칙:

- **classic 만** 받습니다. fine-grained(`github_pat_…`)는 권한을 확인할 수 없어 거부합니다.
- `repo` 와 `workflow` **둘 다** 있어야 통과합니다(서버가 실제로 검사합니다). 하나라도 빠지면 다시 만드세요.
- 서버 PC 에 저장된 ① 토큰은 받지 않습니다. 새로 만드세요.
- 서버는 이 토큰을 저장·기록하지 않습니다. 교차검증에 실패한 토큰은 폐기하지 않습니다(다른 사람 것일 수 있음).

---

## 나머지 체크 칸은 모두 끄기

목록의 다른 칸은 이 프로그램과 관계없습니다. 특히 자주 헷갈리는 것:

| 칸 | 끄는 이유 |
|---|---|
| `write:discussion` · `read:discussion` | 조직(Organization)의 **팀 토론**용. 보안 권고·취약점 보고와 관계없고, 저장소 Discussions 탭도 아님 |
| `admin:org` · `write:org` · `read:org` | 조직·팀 관리. 쓰지 않음 |
| `admin:repo_hook` · `write:repo_hook` · `read:repo_hook` | 웹훅. 쓰지 않음 |
| `delete_repo` | 저장소 삭제. 절대 켜지 마세요 |
| `user` · `read:user` · `user:email` | 계정 정보. 교차검증은 `/user` 의 기본 정보만 쓰므로 필요 없음 |
| `write:packages` · `read:packages` · `delete:packages` | 패키지 레지스트리. 쓰지 않음 |
| `gist` · `notifications` · `project` · `codespace` · `copilot` | 쓰지 않음 |
| `admin:public_key` · `admin:gpg_key` · `admin:ssh_signing_key` 류 | 키 관리. 쓰지 않음 |
| `admin:enterprise` · `audit_log` · `manage_billing:*` · `scim:enterprise` 류 | 엔터프라이즈 전용. 쓰지 않음 |

정리하면: ① 은 `repo` 하나, ② 는 `repo` + `workflow`. 그 밖은 전부 끕니다.

---

## 확인하지 못한 것

- GitHub 문서는 fine-grained 기준으로 "비공개 취약점 보고 켜기 = Administration 쓰기", "보안 권고 = Repository
  security advisories 쓰기" 라고 적고 있습니다. classic 토큰으로 취약점 보고를 켜는 데 필요한 범위는 문서에
  따로 적혀 있지 않아, 관리자 계정의 `repo` 로 된다고 보고 있습니다. 서버 로그에 "비공개 취약점 보고를 켜지
  못했습니다" 가 나오면 fine-grained 토큰(위 표)으로 바꾸세요.
- 실제 GitHub 에서 처음부터 끝까지(코드 올리기 → 입력 → 토큰 확인 → 자동 폐기) 돌려 본 적은 아직 없습니다.

참고: [Permissions required for fine-grained personal access tokens](https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens)
· [Repository security advisories](https://docs.github.com/en/rest/security-advisories/repository-advisories)
· [Credential revocation](https://docs.github.com/en/rest/credentials/revoke)
· [Managing your personal access tokens](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens)
