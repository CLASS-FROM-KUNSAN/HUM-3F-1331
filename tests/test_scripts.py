"""Windows 스크립트 정적 검사.

여기 있는 .bat / .vbs / .ps1 은 리눅스 CI 에서 실행할 수 없습니다.
그래서 '돌려 보고 아는' 대신 '글자로 확인할 수 있는 함정' 만 막습니다.
전부 실제로 깨졌던 것들입니다.
"""

from __future__ import annotations

import codecs
import re
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
BATS = sorted(SCRIPTS.glob("*.bat"))


def read(name: str) -> str:
    return (SCRIPTS / name).read_text(encoding="utf-8-sig")


# ---------------------------------------------------------------------------
# 1) `r%VAR%` — raw 문자열 접두사 뒤에 따옴표가 없어 SyntaxError 가 납니다.
#    r%REPO%\src 는 파이썬에게 rC:\repo\src 로 전달됩니다.
# ---------------------------------------------------------------------------
def code_lines(text: str) -> str:
    """REM / :: 주석을 뺀 줄만. 함정을 설명하는 주석까지 걸리면 곤란합니다."""
    keep = [ln for ln in text.splitlines()
            if not re.match(r"\s*(REM\b|::)", ln, re.I)]
    return "\n".join(keep)


@pytest.mark.parametrize("path", BATS, ids=lambda p: p.name)
def test_no_raw_prefix_before_a_bat_variable(path: Path):
    text = code_lines(path.read_text(encoding="utf-8"))
    bad = re.findall(r"(?<![A-Za-z0-9_])r%[A-Za-z_][A-Za-z0-9_]*%", text)
    assert not bad, f"{path.name}: r%VAR% 는 파이썬 SyntaxError 입니다 -> {bad}"


def test_the_python_snippet_in_open_data_folder_actually_compiles():
    """실제로 파이썬에 넘어가는 문자열을 뽑아 컴파일해 봅니다."""
    m = re.search(r'"%PY%" -c "([^"]+)"', read("open_data_folder.bat"))
    assert m, "python -c 호출을 찾지 못했습니다"
    compile(m.group(1), "<open_data_folder.bat>", "exec")


# ---------------------------------------------------------------------------
# 2) powershell -Command 안의 %VAR% 는 따옴표로 감싸야 합니다.
#    C:\Users\John Doe\... 가 두 인자로 쪼개집니다.
# ---------------------------------------------------------------------------
PS_PATH_OPTS = ("-OutFile", "-Path", "-DestinationPath", "-LiteralPath", "-FilePath")


@pytest.mark.parametrize("path", BATS, ids=lambda p: p.name)
def test_powershell_path_arguments_are_quoted(path: Path):
    text = code_lines(path.read_text(encoding="utf-8"))
    if "powershell" not in text.lower():
        pytest.skip("powershell 을 쓰지 않습니다")
    bad = []
    for opt in PS_PATH_OPTS:
        # -OutFile %ZIP%  (따옴표 없음) 을 잡습니다.
        bad += re.findall(rf"{opt}\s+(?![\"'])%[A-Za-z_][A-Za-z0-9_]*%\S*", text)
    assert not bad, (
        f"{path.name}: 경로에 공백이 있으면 PowerShell 이 쪼갭니다. "
        f"작은따옴표로 감싸세요 -> {bad}"
    )


# ---------------------------------------------------------------------------
# 3) hidden.vbs 가 기다리지 않으면 작업 스케줄러의 재시작·시간 제한이
#    전부 무용지물이 됩니다.
# ---------------------------------------------------------------------------
def test_hidden_vbs_waits_for_the_child():
    text = (SCRIPTS / "hidden.vbs").read_text(encoding="utf-8")
    runs = re.findall(r"shell\.Run\s*\(?\s*cmd\s*,\s*0\s*,\s*(True|False)", text)
    assert runs, "shell.Run 호출을 찾지 못했습니다"
    assert all(r == "True" for r in runs), (
        "기다리지 않으면 스케줄러가 곧바로 '성공' 으로 끝내고, "
        "-RestartCount / -ExecutionTimeLimit 가 죽은 설정이 됩니다."
    )


def test_hidden_vbs_runs_the_child_exactly_once():
    text = (SCRIPTS / "hidden.vbs").read_text(encoding="utf-8")
    assert text.count("shell.Run") == 1, "두 번 실행하면 작업이 두 벌 돕니다"


def test_hidden_vbs_returns_the_child_exit_code():
    text = (SCRIPTS / "hidden.vbs").read_text(encoding="utf-8")
    assert re.search(r"WScript\.Quit\s+rc", text), (
        "종료 코드를 돌려주지 않으면 스케줄러가 실패를 알아보지 못합니다"
    )


# ---------------------------------------------------------------------------
# 4) 폴더 업로드는 root 를 넘겨야 동명 파일이 안 빠집니다.
# ---------------------------------------------------------------------------
def test_manual_upload_passes_a_root_so_same_names_survive():
    src = (Path(__file__).resolve().parents[1]
           / "src/syncnote/cli.py").read_text(encoding="utf-8")
    body = src[src.index("def cmd_upload"):src.index("def cmd_config_check")]
    assert "root=" in body, (
        "root 가 없으면 에셋 이름이 파일 이름만으로 정해져 "
        "courseA/자료.md 와 courseB/자료.md 가 충돌합니다"
    )


# ---------------------------------------------------------------------------
# 5) 공통: 모든 .bat 이 _common.bat 을 부르는지(PYTHONPATH/인코딩)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("path", BATS, ids=lambda p: p.name)
def test_every_bat_sets_up_the_common_environment(path: Path):
    if path.name == "_common.bat":
        pytest.skip("공통 파일 자신")
    if path.name == "_os_check.bat":
        pytest.skip("일부러 _common.bat 보다 먼저 — 오래된 Windows 에서 Python 설치를 시도하기 전에 멈춤")
    text = path.read_text(encoding="utf-8")
    assert "_common.bat" in text, f"{path.name}: _common.bat 을 부르지 않습니다"


# --- 문서 링크 -----------------------------------------------------
# 마크다운 링크는 어떤 테스트도 안 잡는 부류입니다. 파일 이름을 바꾸거나
# 문서를 옮기면 README 의 링크가 조용히 죽습니다.
def test_every_markdown_link_to_a_repo_file_resolves():
    import re

    root = Path(__file__).resolve().parents[1]
    bad = []
    for md in sorted(root.glob("*.md")) + sorted((root / "docs").glob("*.md")):
        text = md.read_text(encoding="utf-8")
        for target in re.findall(r"\]\((?!https?:|#)([^)#\s]+)", text):
            if (md.parent / target).resolve().exists():
                continue
            if (root / target).exists():
                continue
            bad.append(f"{md.relative_to(root)} -> {target}")
    assert not bad, "깨진 문서 링크:\n  " + "\n  ".join(bad)


# ---------------------------------------------------------------------------
# 한글이 든 .ps1 은 UTF-8 BOM 이 있어야 합니다.
#   Windows PowerShell 5.1(강의실 PC 의 'powershell -File') 은 BOM 없는 파일을
#   cp949 로 읽습니다. register_tasks.ps1 이 162줄에서 '문자열 끝이 없습니다'
#   로 멈춰 예약 작업을 아예 못 만들었습니다(재검토에서 재현). CI 의 pwsh(7)
#   는 UTF-8 로 읽어서 통과했습니다.
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("path", sorted(SCRIPTS.glob("*.ps1")), ids=lambda p: p.name)
def test_non_ascii_powershell_scripts_have_a_utf8_bom(path: Path):
    data = path.read_bytes()
    if all(b < 128 for b in data):
        return
    assert data.startswith(codecs.BOM_UTF8), f"{path.name}: 한글이 있는데 UTF-8 BOM 이 없습니다"


# ---------------------------------------------------------------------------
# 6) 줄바꿈이 LF 뿐인 .bat — cmd 가 한글(UTF-8) 줄 근처에서 줄을 잘못 잘라
#    'M' 은(는) 내부 또는 외부 명령... 처럼 엉뚱한 조각을 실행합니다.
#    .gitattributes 는 체크아웃 때만 CRLF 로 바꿔 주므로, 새로 만든 파일은
#    작업 폴더에서 LF 인 채로 실행될 수 있습니다(timetable_edit.bat 에서 실제로 남).
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("path", BATS, ids=lambda p: p.name)
def test_bat_uses_crlf_only(path: Path):
    raw = path.read_bytes()
    lone_lf = raw.replace(b"\r\n", b"").count(b"\n")
    assert lone_lf == 0, f"{path.name}: CRLF 가 아닌 줄 {lone_lf}개 — cmd 가 줄을 잘못 읽습니다"


# ---------------------------------------------------------------------------
# 7) 괄호 블록 안 echo 의 맨 ')' — 블록을 거기서 닫아 버려 cmd 가
#    '... was unexpected at this time.' 으로 멈춥니다. install_ffmpeg.bat 의
#    내려받기 실패 안내('1) ... 2) ...')가 이래서 한 번도 보이지 않았습니다(이슈 #59).
#    들여쓴 echo 는 블록 안이라고 보고 ^) 로 쓰게 합니다.
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("path", BATS, ids=lambda p: p.name)
def test_no_unescaped_close_paren_in_block_echo(path: Path):
    bad = [f"{n}: {ln.strip()}" for n, ln in enumerate(code_lines(read(path.name)).splitlines(), 1)
           if re.match(r"\s+echo\b", ln, re.I) and re.search(r"(?<!\^)\)", ln)]
    assert not bad, f"{path.name}: 블록 안 echo 의 ')' 는 ^) 로 —\n" + "\n".join(bad)


# ---------------------------------------------------------------------------
# 8) ffmpeg 는 winget 으로 먼저 설치하고, 동의 질문에서 멈추지 않아야 합니다(이슈 #59).
# ---------------------------------------------------------------------------
def test_install_ffmpeg_uses_winget_without_prompts_then_falls_back_to_zip():
    text = code_lines(read("install_ffmpeg.bat"))
    line = next(ln for ln in text.splitlines() if "winget install" in ln)
    assert line.strip().lower().startswith("call ")        # .bat 별칭이어도 돌아오게
    for opt in ("--id Gyan.FFmpeg", "-e", "--source winget", "--accept-source-agreements",
                "--accept-package-agreements", "--disable-interactivity", "--force"):
        assert opt in line, opt
    # 결과는 PATH(이 창엔 반영 안 됨)가 아니라 winget 이 만든 파일로 확인
    assert r"WinGet\Links\ffmpeg.exe" in text and "Gyan.FFmpeg*" in text
    # 찾기 -> pip -> winget -> 릴리스 목록(롤백), 파이썬조차 없을 때만 PowerShell zip
    # 파이썬이 있으면 --auto 가 전부(찾기·zip·pip·winget·릴리스) 맡고, 없을 때만 bat 의 길
    assert text.index("ffmpeg_fetch --auto") < text.index(":nopython") < text.index(
        "winget install")
    assert (text.index("winget install") < text.index("syncnote.ffmpeg_fetch --dest")
            < text.index("Invoke-WebRequest"))
    assert "errorlevel 9009" in text
    # setup.bat 은 ffmpeg 가 없으면 이 스크립트를 부릅니다(그래서 winget 도 같이 탐)
    assert "install_ffmpeg.bat" in read("setup.bat")


# ---------------------------------------------------------------------------
# 9) chcp 뒤의 한글 — 예전 cmd(강의실 PC)는 배치 파일을 읽는 도중 코드 페이지가 바뀌면
#    그 뒤 줄의 UTF-8 을 엉뚱한 곳에서 잘라, 주석 조각을 명령으로 실행했습니다:
#      '바이트코드가' is not recognized as an internal or external command
#    (_common.bat 9·33번째 줄, 둘 다 chcp 65001 뒤의 한글 REM). 최신 Windows 11 의 cmd
#    에서는 재현되지 않아 글자로 막습니다: chcp 줄 뒤에는 ASCII 만.
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("path", BATS, ids=lambda p: p.name)
def test_nothing_but_ascii_after_chcp(path: Path):
    lines = path.read_bytes().split(b"\r\n")
    at = next((i for i, ln in enumerate(lines)
               if re.match(rb"\s*@?chcp\b", ln, re.I)), None)
    if at is None:
        return
    bad = [i + 1 for i, ln in enumerate(lines[at + 1:], start=at + 1) if any(b > 127 for b in ln)]
    assert not bad, f"{path.name}: chcp(줄 {at + 1}) 뒤에 한글이 있는 줄 {bad} — chcp 를 맨 끝으로"


# ---------------------------------------------------------------------------
# 파이썬 실행 규칙(docs/SETUP.md '파이썬 실행 규칙'): 파이썬은 _find_python 한 곳에서만 고릅니다.
#   강의실 PC: setup.bat 이 `where python` 으로 확인하고 `python -m venv` 를 불렀는데,
#   잡힌 것은 Microsoft Store 의 가짜 python.exe 라 'Python' 만 찍고 실패했습니다.
#   기기마다 python / py / python3 가 다르므로 직접 부르지 말고 %PY% / $PY 만 씁니다.
# ---------------------------------------------------------------------------
# 명령 자리(줄 처음·( & | 뒤) · where/command -v · 'PY=python' 처럼 이름을 넣는 것까지
_DIRECT_PY = re.compile(r"(?:^|[(&|]\s*|\bwhere\s+|command\s+-v\s+|=\s*)(python3?|py)(?:\.exe)?"
                        r"(?=\s|$|\)|\")",
                        re.I | re.M)
FINDERS = {"_find_python.bat", "_find_python.sh"}


@pytest.mark.parametrize("path", sorted(SCRIPTS.glob("*.bat")) + sorted(SCRIPTS.glob("*.sh"))
                         + sorted(SCRIPTS.glob("*.ps1")), ids=lambda p: p.name)
def test_scripts_do_not_launch_python_directly(path: Path):
    if path.name in FINDERS:
        return
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix == ".bat":
        text = code_lines(text)
    else:
        text = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    bad = [m.group(0).strip() for m in _DIRECT_PY.finditer(text)]
    assert not bad, (f"{path.name}: 파이썬을 직접 부릅니다 {bad} — %PY%/$PY 를 쓰세요"
                     "(파이썬은 _find_python 에서만 고름. docs/SETUP.md '파이썬 실행 규칙')")


def test_find_python_tries_every_way_and_is_ascii():
    raw = (SCRIPTS / "_find_python.bat").read_bytes()
    assert all(b < 128 for b in raw), "_find_python.bat 은 ASCII 만(chcp 앞뒤 어디서 읽혀도 안전)"
    text = raw.decode("ascii")
    order = [text.index(f"call :try {c}") for c in
             ('"SYNCNOTE_PYTHON"', '"python" python', '"py -3" py -3', '"python3" python3',
              '"py" py')]
    assert order == sorted(order), "후보 순서: SYNCNOTE_PYTHON -> python -> py -3 -> python3 -> py"
    assert "sys.executable" in text and "(3,10)" in text      # '실제로 실행되고 3.10 이상'
    sh = (SCRIPTS / "_find_python.sh").read_text(encoding="utf-8")
    assert '"${SYNCNOTE_PYTHON:-}" python3 python py' in sh


def test_every_launcher_uses_the_finder():
    assert 'call "%~dp0_find_python.bat"' in read("_common.bat")
    assert 'call "%~dp0_find_python.bat"' in read("activity_host.bat")
    for sh in SCRIPTS.glob("*.sh"):
        if sh.name in FINDERS:
            continue
        t = sh.read_text(encoding="utf-8")
        if "$PY" in t:
            assert "_find_python.sh" in t, f"{sh.name}: $PY 를 쓰면 _find_python.sh 로 고르세요"
    setup = read("setup.bat")
    assert "where python" not in setup and '"%PYBASE%" -m venv' in setup


def test_python_code_launches_its_own_interpreter():
    """파이썬 코드가 다른 파이썬을 띄울 때는 sys.executable — "python" 이라는 이름이 아니라."""
    src = Path(__file__).resolve().parents[1] / "src" / "syncnote"
    pat = re.compile(r"""\[\s*["'](python3?|py)(?:\.exe)?["']\s*,""")
    bad = [f"{p.relative_to(src)}:{i}" for p in src.rglob("*.py")
           for i, ln in enumerate(p.read_text(encoding="utf-8").splitlines(), 1) if pat.search(ln)]
    assert not bad, f"이름으로 파이썬을 띄움: {bad} — sys.executable 을 쓰세요"


# ---------------------------------------------------------------------------
# .bat 은 ASCII 만(docs/SCRIPTS.md '규칙 1'). cmd 는 배치 파일의 한글(여러 바이트 글자) 때문에
# 줄 위치를 잘못 계산해 주석 조각을 명령으로 실행합니다 — 2026-11-23 실기에서
# '━硫?臾듭?'은(는) 내부 또는 외부 명령... 으로 setup 이 깨졌고, 한글 주석이 있는 _common.bat 이
# _find_python.bat 을 call 하고 돌아올 때 cp949·UTF-8 창 모두에서 재현됐습니다.
# 한글 안내는 scripts/msg/*.txt 에 두고 _say.bat(type)으로 보여 줍니다.
# ---------------------------------------------------------------------------
MSG = SCRIPTS / "msg"


@pytest.mark.parametrize("path", BATS, ids=lambda p: p.name)
def test_bat_files_are_ascii_only(path: Path):
    raw = path.read_bytes()
    bad = [i for i, ln in enumerate(raw.split(b"\r\n"), 1) if any(b > 127 for b in ln)]
    assert not bad, (f"{path.name}: ASCII 가 아닌 줄 {bad[:10]} — 주석은 영어로, 한글 안내는 "
                     "scripts/msg/<이름>.txt 에 두고 call \"%~dp0_say.bat\" <이름> 으로")


def test_every_message_the_scripts_say_exists():
    used = {(m, p.name) for p in BATS
            for m in re.findall(r'_say\.bat"\s+([A-Za-z0-9_]+)', p.read_text(encoding="ascii"))}
    missing = sorted(f"{p}: {m}" for m, p in used if not (MSG / f"{m}.txt").exists())
    assert used and not missing, f"없는 메시지 파일: {missing}"


@pytest.mark.parametrize("path", sorted(MSG.glob("*.txt")), ids=lambda p: p.name)
def test_message_files_are_utf8_without_bom(path: Path):
    raw = path.read_bytes()
    assert not raw.startswith(codecs.BOM_UTF8), f"{path.name}: BOM 이 있으면 화면에 깨진 글자가 찍힘"
    raw.decode("utf-8")                                   # UTF-8 이 아니면 여기서 실패


def test_hidden_vbs_is_ascii_with_clean_line_ends():
    """wscript 는 BOM 없는 .vbs 를 ANSI(cp949)로 읽습니다 — 한글은 깨진 글자가 됩니다.
    줄 중간의 CR 하나는 주석을 두 줄로 쪼개 '종결되지 않은 문자열' 오류로 작업 전체를
    멈춥니다(바꾸는 중 실제로 났음: 'scripts\record_schedule' 의 \r)."""
    raw = (SCRIPTS / "hidden.vbs").read_bytes()
    assert all(b < 128 for b in raw), "hidden.vbs 는 ASCII 만"
    assert raw.replace(b"\r\n", b"").count(b"\r") == 0, "줄 중간에 CR 이 있음"


# ---------------------------------------------------------------------------
# Python 이 깔려 있지 않은 PC 도 동작: bootstrap_python.ps1 이 설치 없이 쓰는 전용
# 런타임(.python)을 핀된 주소에서 받고(SHA-256 검증), _find_python.bat 이 그것을
# '마지막 후보' 로 고릅니다. setup.bat 은 시스템 Python 이 없으면 포기하기 전에 먼저
# 부트스트랩합니다. (ENG 처럼 Python 조차 없는 교실 PC 대응)
# ---------------------------------------------------------------------------
def test_find_python_falls_back_to_bundled_runtime():
    raw = (SCRIPTS / "_find_python.bat").read_bytes()
    assert all(b < 128 for b in raw), "_find_python.bat 은 ASCII 만"
    text = raw.decode("ascii")
    assert r".python\python\python.exe" in text, "번들 런타임(.python)을 후보로 넣어야 합니다"
    # 번들은 '마지막 수단' — 시스템 py 후보 뒤라야 기존(파이썬 있는) PC 동작이 안 바뀝니다
    assert text.index('call :try "py" py') < text.index('call :try "bundled"')


def test_bootstrap_python_script_is_pinned_and_verified():
    p = SCRIPTS / "bootstrap_python.ps1"
    assert p.exists(), "bootstrap_python.ps1 이 없습니다"
    raw = p.read_bytes()
    assert all(b < 128 for b in raw), "bootstrap_python.ps1 은 ASCII (비ASCII 면 BOM 필요)"
    t = raw.decode("ascii")
    assert re.search(r"https://github\.com/\S+\.tar\.gz", t), "핀된 https 다운로드 URL 이 있어야"
    assert re.search(r"\b[0-9a-f]{64}\b", t), "SHA-256 핀 값이 있어야"
    assert "Get-FileHash" in t and "-ne $Sha256" in t, "받은 파일 SHA-256 검증(불일치면 설치 안 함)"
    assert "$Size" in t and "-ne $Size" in t, "SHA 전에 크기도 확인(잘린/HTML 조기 차단 — git_fetch parity)"
    assert "AllowHosts" in t, "호스트 허용목록(방어심층)"
    assert "tar -xf" in t, "윈도우 기본 tar.exe 로 추출"


def test_setup_bootstraps_python_when_none_found():
    s = read("setup.bat")
    assert "bootstrap_python.ps1" in s, "setup.bat 이 Python 없을 때 부트스트랩을 불러야"
    # 부트스트랩 -> 재탐지 -> 그래도 없으면 비로소 안내 후 종료(종전 동작 보존)
    assert s.index("bootstrap_python.ps1") < s.index('call "%~dp0_find_python.bat"')
    assert s.index('call "%~dp0_find_python.bat"') < s.rindex("_no_python.bat")


# ---------------------------------------------------------------------------
# 정규화 복구(Python 삭제 대비): .venv 는 어떤 파이썬에서 '만들어' 집니다. 그 파이썬이
# 시스템 Python 이고 누가 지우면 .venv 가 못 떠서 _find_python 이 번들 .python 으로
# 떨어지는데 거긴 의존성이 없어 'python -m syncnote' 가 실패합니다. repair_env.ps1 이
# 깨진 venv 를 감지해 '번들 .python 에서' 다시 만들고 requirements 를 재설치합니다.
# ---------------------------------------------------------------------------
def test_repair_env_rebuilds_venv_from_bundled_runtime():
    p = SCRIPTS / "repair_env.ps1"
    assert p.exists(), "repair_env.ps1 이 없습니다"
    raw = p.read_bytes()
    assert all(b < 128 for b in raw), "repair_env.ps1 은 ASCII (비ASCII 면 BOM 필요)"
    t = raw.decode("ascii")
    assert "-m venv" in t and r".python\python\python.exe" in t, \
        "번들 .python 으로 venv 를 다시 만들어야(시스템 Python 의존 제거)"
    assert "pip install -r" in t, "requirements 를 재설치해야"
    assert "bootstrap_python.ps1" in t, "번들이 없으면 먼저 provision 해야"
    assert "Mutex" in t, "동시 호출(로그온 작업들)을 직렬화해야"
    # 핵심(user-writable 전환): 복구는 USER 위치(LOCALAPPDATA\sync-note\runtime)에 venv 를
    # 만들어 Program Files 쓰기·UAC 가 필요 없어야 한다. 그래서 자가 승격(RunAs)도 없어야.
    assert r"sync-note\runtime" in t and "LOCALAPPDATA" in t, \
        "복구 venv 는 user-writable 위치(LOCALAPPDATA\\sync-note\\runtime)에 — 무UAC"
    assert "RunAs" not in t, "더는 UAC 자가승격을 쓰지 않는다(user-writable 라 불필요)"
    # 건강하면 아무것도 안 함(복구는 깨졌을 때만)
    assert "import " in t and "LASTEXITCODE" in t, "venv 건강검사(healthy 면 no-op)"


def test_find_python_and_common_look_in_the_user_recovery_location():
    f = (SCRIPTS / "_find_python.bat").read_bytes().decode("ascii")
    assert r"%LOCALAPPDATA%\sync-note\runtime\.venv\Scripts\python.exe" in f, \
        "_find_python 이 user-writable 복구 venv 를 후보로 봐야(repo .venv 깨지면 폴백)"
    assert r"%LOCALAPPDATA%\sync-note\runtime\.python\python\python.exe" in f
    c = read("_common.bat")
    # 복구 발화 조건: PY 가 repo .venv 도 user .venv 도 아닐 때(둘 다 못 쓸 때)
    assert r'not "%PY%"=="%LOCALAPPDATA%\sync-note\runtime\.venv\Scripts\python.exe"' in c
    # bootstrap 은 -Dest 로 설치 위치를 받을 수 있어야(repair 가 user 위치로 provision)
    b = (SCRIPTS / "bootstrap_python.ps1").read_bytes().decode("ascii")
    assert "$Dest" in b, "bootstrap_python.ps1 이 -Dest(설치 위치)를 받아야"


def test_common_bat_self_heals_a_broken_venv():
    c = read("_common.bat")
    assert 'repair_env.ps1" -Repo' in c, "_common.bat 이 깨진 venv 를 복구해야"
    # 핵심: 복구 발화가 '.venv 존재'에 걸려야 한다. 시스템 Python 으로 커미셔닝된 PC 는
    # 번들(.python)이 없으므로, 트리거를 .python 선존에만 걸면 Python 삭제 때 복구가
    # 아예 안 돈다(= 실제 발견된 버그). .venv 가 있는데 PY 가 venv 가 아니면(=깨짐) 발화.
    assert r'if exist "%REPO%\.venv\Scripts\python.exe" set "SN_HEAL=1"' in c, \
        "커미셔닝된 PC(.venv 있음)의 깨진 venv 에서 복구가 발화해야(번들 선존에만 걸면 안 됨)"
    assert r'not "%PY%"=="%REPO%\.venv\Scripts\python.exe"' in c   # venv 가 아닐 때만
    # 복구 호출이 재탐지보다 먼저(주석 아닌 실제 호출 기준)
    assert c.index('repair_env.ps1" -Repo') < c.rindex('call "%~dp0_find_python.bat"')


def test_repair_env_does_not_pile_up_broken_venvs():
    t = (SCRIPTS / "repair_env.ps1").read_text(encoding="utf-8-sig")
    assert ".venv.broken-*" in t and "Remove-Item" in t, \
        "반복 복구 때 .venv.broken-* 가 쌓이지 않게 이전 것을 지워야(멱등 정규화)"


# ---------------------------------------------------------------------------
#  GUI 런처는 관리자 권한으로 실행을 원칙(best-effort): 승격 시도 후 안 되면 그대로 실행.
#  회귀 방지: 승격 패턴(-Verb RunAs)과, 승격해도 공통 환경(_common.bat)을 부르는지 확인.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
#  ensure_user_backup_task.ps1 — doctor 가 조용히 부르는 등록기.
#  리눅스 CI 에서 돌릴 수 없으니 계약만 글자로 핀한다.
# ---------------------------------------------------------------------------
def test_ensure_user_backup_task_is_ascii_only():
    # 비 ASCII 한 글자라도 섞이면 PS 5.1 이 CP949 로 잘못 읽어 깨질 수 있다.
    # (스크립트가 스스로 ASCII-only 를 약속하므로 그 약속을 핀한다.)
    b = (SCRIPTS / "ensure_user_backup_task.ps1").read_bytes()
    bad = [i for i, c in enumerate(b) if c > 127]
    assert not bad, f"ensure_user_backup_task.ps1 에 비 ASCII 바이트: offsets {bad[:5]}"


def test_ensure_user_backup_task_contract():
    t = (SCRIPTS / "ensure_user_backup_task.ps1").read_bytes().decode("ascii")
    # 이미 등록돼 있으면 조용히 종료(멱등).
    assert "Get-ScheduledTask" in t and "exit 0" in t
    # 쌍 탐색 -> 없으면 템플릿 배포 -> 관리자면 등록, 아니면 조용히 보고.
    assert "Find-Pair" in t and "Deploy-Templates" in t and "Is-Admin" in t
    # 깨진 스크립트 치유: 원본은 .broken-<ts> 로 보존하고 템플릿으로 교체.
    assert "Heal-Broken" in t and "Parse-Clean" in t and ".broken-" in t
    # 비관리자에서 UAC 를 띄우지 않는다(조용 원칙): Start-Process -Verb RunAs 금지.
    assert "RunAs" not in t, "비관리자에서 UAC 승격을 띄우면 '조용히' 원칙 위반"
    # 멀티디스크 PC 안내 노트.
    assert "Count-FixedDisks" in t and "REVIEW_REQUIRED.txt" in t


def test_auto_update_runs_every_minute():
    """고친 코드가 교실 PC 에 빨리 닿아야 한다. 60분이면 최대 한 시간을 고장 난 채로 돈다.

    돌아도 최신이면 `git fetch` + `merge-base` 뿐이라 싸고, 녹화를 깨뜨리는 부분
    (pip 설치·작업 재시작)은 updater.py 가 녹화 뒤로 미룬다.
    """
    t = read("register_tasks.ps1")
    m = re.search(r"\[int\]\$UpdateIntervalMinutes\s*=\s*(\d+)", t)
    assert m, "UpdateIntervalMinutes 기본값을 찾지 못했습니다"
    assert int(m.group(1)) == 1, f"자동 업데이트 주기가 {m.group(1)}분입니다(1분이어야)"


def test_user_backup_templates_present_and_bom():
    tdir = SCRIPTS / "user_backup_templates"
    for name in ("AutoDriveBackup.ps1", "Register-AutoBackupTask.ps1", "REVIEW_REQUIRED.txt"):
        p = tdir / name
        assert p.exists(), f"템플릿 누락: {name}"
        head = p.read_bytes()[:3]
        assert head == codecs.BOM_UTF8, \
            f"{name}: PS 5.1 이 CP949 로 오독하지 않도록 UTF-8 BOM 이 있어야"


@pytest.mark.parametrize("name", ["alfred_admin.bat", "timetable_edit.bat"])
def test_gui_launchers_self_elevate_best_effort(name):
    text = read(name)
    assert "-Verb RunAs" in text, f"{name}: 관리자 승격(-Verb RunAs)이 없습니다"
    # 재실행된 복사본이 다시 승격하지 않도록 마커 인자로 루프를 차단해야 합니다.
    # (net session 은 Server 서비스가 꺼지면 관리자여도 실패해 무한 승격=깜빡임을 냈습니다.)
    assert "--elevated" in text, f"{name}: 승격 루프 차단 마커(--elevated)가 없습니다"
    assert '"%~1"=="--elevated"' in text, f"{name}: 마커로 재승격을 건너뛰는 가드가 없습니다"
    # 승격 실패/취소에도 이어서 실행되도록 폴백 라벨이 있어야(그대로 실행).
    assert ":sn_go" in text, f"{name}: 승격 실패 시 폴백 라벨(:sn_go)이 없습니다"
    assert "_common.bat" in text, f"{name}: 승격 뒤 공통 환경(_common.bat)을 부르지 않습니다"


# ---------------------------------------------------------------------------
#  self-heal 갭(교차검증 #9/#10) 회귀 방지.
# ---------------------------------------------------------------------------
def test_activity_host_self_heals_silently():
    """네이티브 메시징 host 도 시스템 Python 제거 시 스스로 복구해야(단, stdout 안 더럽히게)."""
    t = read("activity_host.bat")
    assert "repair_env.ps1" in t, "activity_host 가 깨진 venv 를 복구(repair_env)하지 않습니다"
    # 복구 호출은 stdout 을 지키려 전부 nul 로 돌려야 한다(프로토콜 프레임 보호).
    line = next(ln for ln in t.splitlines() if "repair_env.ps1" in ln)
    assert ">nul 2>&1" in line and "<nul" in line, "repair 출력을 nul 로 돌려 stdout 을 지켜야 합니다"
    assert "_find_python.bat" in t.split("repair_env.ps1", 1)[1], "복구 뒤 파이썬을 다시 골라야 합니다"


def test_common_heals_when_venv_wholly_deleted():
    """.venv 를 통째로 지워 4개 마커가 모두 없어도, 커미셔닝 증거(config.toml)로 heal 발화."""
    t = read("_common.bat")
    # config.toml 로 SN_HEAL 을 켜는 줄(SYNCNOTE_CONFIG 줄과 달리 SN_HEAL=1 로 끝남).
    assert 'config.toml" set "SN_HEAL=1"' in t, \
        "SN_HEAL 트리거에 config.toml(커미셔닝 증거) 마커가 있어야 합니다"


# ---------------------------------------------------------------------------
# 설치 스크립트는 관리자 승격을 기본으로 한다(사용자 결정 2026-12-13): 창이 관리자가 아니면
# UAC 로 한 번 자기 자신을 다시 띄운다. 반대로 녹화·업데이트·GUI(doctor --json)는 UAC 를
# 띄우면 안 된다 — 수업 중 녹화가 막히거나 편집기가 깨진다.
# ---------------------------------------------------------------------------
_ELEVATE_INSTALLERS = ["setup.bat", "install_vault.bat"]
_NEVER_ELEVATE = ["record_now.bat", "record_schedule.bat", "record_watch.bat",
                  "record_guard.bat", "update.bat", "doctor.bat", "install_ffmpeg.bat"]


@pytest.mark.parametrize("name", _ELEVATE_INSTALLERS)
def test_installer_self_elevates(name):
    text = (SCRIPTS / name).read_text(encoding="utf-8-sig")
    assert 'if "%~1"=="--elevated" goto :sn_go' in text, f"{name}: 승격 루프 가드가 없음"
    assert "fltmc >nul 2>&1" in text, f"{name}: 관리자 감지(fltmc)가 없음"
    assert "-Verb RunAs" in text, f"{name}: UAC 승격(RunAs)이 없음"


@pytest.mark.parametrize("name", _NEVER_ELEVATE)
def test_recording_and_gui_scripts_do_not_force_uac(name):
    text = (SCRIPTS / name).read_text(encoding="utf-8-sig")
    assert "-Verb RunAs" not in text, f"{name}: 여기서 UAC 를 띄우면 녹화·편집기가 막힌다"


# ---------------------------------------------------------------------------
# VeraCrypt 설치 단계: 사람이 직접 실행하는 모든 .bat 에(2026-12-13 사용자 결정)
# ---------------------------------------------------------------------------
# 사람이 더블클릭·실행하는 스크립트. 작업 스케줄러가 부르는 것(record_schedule 등)은 UAC 에
# 답할 사람이 없으므로 넣지 않는다.
HAND_RUN = ("setup", "doctor", "timetable_edit", "set_password", "devices", "record_now",
            "stream_now", "transcribe_queue", "eclass_probe", "open_data_folder", "install_ffmpeg",
            "audio_check", "release", "alfred_admin", "install_vault", "install_tailscale", "show_timetable",
            "vault_test_make", "vault_test_clean", "vault_rescue", "admin_unlock", "admin_audit",
            "admin_totp_reset")
SCHEDULED = ("record_schedule", "record_watch", "record_guard", "eclass_sync", "transcribe_run",
             "remote_ops", "update", "home_backup", "home_prune", "record_audio", "stream_schedule",
             "activity_host", "admin_server")


@pytest.mark.parametrize("name", HAND_RUN)
def test_hand_run_scripts_have_the_veracrypt_step(name: str):
    text = (SCRIPTS / f"{name}.bat").read_bytes().decode("ascii")
    assert 'call "%~dp0_vault_step.bat"' in text, f"{name}.bat: VeraCrypt 설치 단계가 없습니다"
    if name != "setup":   # setup 은 가상환경을 만든 뒤(끝부분)에 부른다
        assert text.index("_vault_step.bat") > text.index('call "%~dp0_common.bat"')


@pytest.mark.parametrize("name", SCHEDULED)
def test_scheduled_scripts_do_not_install_veracrypt(name: str):
    p = SCRIPTS / f"{name}.bat"
    if not p.exists():
        pytest.skip("없는 스크립트")
    text = p.read_bytes().decode("ascii")
    assert "_vault_step.bat" not in text and "vault --install" not in text


def test_every_bat_is_classified_hand_run_or_scheduled():
    """새 .bat 을 추가하면 어느 쪽인지 정해 VeraCrypt 단계 여부를 결정하게 한다."""
    names = {p.stem for p in SCRIPTS.glob("*.bat") if not p.name.startswith("_")}
    unknown = names - set(HAND_RUN) - set(SCHEDULED)
    assert not unknown, f"HAND_RUN/SCHEDULED 에 분류되지 않은 스크립트: {sorted(unknown)}"


def test_vault_step_is_a_safe_no_op_when_installed():
    t = (SCRIPTS / "_vault_step.bat").read_bytes().decode("ascii")
    first_install = t.index('"%PY%" -m syncnote.vault --install')
    assert t.index(r"VeraCrypt\VeraCrypt.exe") < first_install, "설치돼 있으면 파이썬도 안 띄우고 끝"
    assert "SN_VAULT_TRIED" in t and "SN_VAULT_SKIP" in t
    assert "exit /b 0" in t.splitlines()[-1] or t.rstrip().endswith("exit /b 0"), "호출한 스크립트를 실패시키지 않음"


@pytest.mark.parametrize("name", ["record_now", "stream_now"])
def test_live_capture_scripts_install_veracrypt_only_after_the_session(name: str):
    """녹화·송출 시작을 UAC·설치(최대 수 분)로 늦추지 않고, 라이브 캡처와 겹치지 않게."""
    text = (SCRIPTS / f"{name}.bat").read_bytes().decode("ascii")
    run = max(i for i, ln in enumerate(text.splitlines()) if '"%PY%" -m syncnote' in ln)
    step = next(i for i, ln in enumerate(text.splitlines()) if "_vault_step.bat" in ln)
    assert step > run, f"{name}.bat: VeraCrypt 단계는 세션이 끝난 뒤"


def test_vault_step_tells_deferred_from_failed():
    t = (SCRIPTS / "_vault_step.bat").read_bytes().decode("ascii")
    assert t.index("errorlevel 3") < t.index("errorlevel 1"), "errorlevel N 은 N 이상 — 3 을 먼저"
    assert "vault_install_deferred" in t


def test_vault_step_registers_the_reaper_when_veracrypt_is_present():
    t = (SCRIPTS / "_vault_step.bat").read_bytes().decode("ascii")
    i = t.index(":sn_reaper")
    assert 'goto :sn_reaper' in t and "vault_reaper_task.ps1" in t[i:]
    assert "SN_REAPER_TRIED" in t[i:], "한 콘솔에서 한 번만 묻기"


# ---------------------------------------------------------------------
# Tailscale 복구 설치는 모든 스크립트에서(사용자 결정 2026-12-26) — 녹화 중이 아닐 때만
# ---------------------------------------------------------------------
_TS_SKIP = {"update": "자기 자신을 갱신 — 실행 중 이 파일이 바뀜", "activity_host": "표준 입출력 통신(출력이 섞이면 깨짐)"}
_TS_STEP_UNATTENDED = 'call "%~dp0_ts_step.bat" --unattended'


def _bat_lines(name: str) -> list[str]:
    return (SCRIPTS / f"{name}.bat").read_bytes().decode("ascii").splitlines()


@pytest.mark.parametrize("name", [n for n in HAND_RUN if n != "install_tailscale"])
def test_hand_run_scripts_have_the_tailscale_step(name: str):
    assert any('_ts_step.bat"' in ln and not ln.lstrip().upper().startswith("REM") for ln in _bat_lines(name))


@pytest.mark.parametrize("name", [n for n in SCHEDULED if n not in _TS_SKIP])
def test_scheduled_scripts_install_tailscale_unattended_without_losing_exit_code(name: str):
    lines = _bat_lines(name)
    i = next(k for k, ln in enumerate(lines) if ln.startswith(_TS_STEP_UNATTENDED))
    job = max(k for k, ln in enumerate(lines) if ln.startswith('"%PY%" -m syncnote'))
    if name in ("stream_schedule", "admin_server"):
        assert i < job, "작업 전에(Tailscale 이 없으면 송출·관리 서버가 안 됨)"
        return
    assert i == job + 1, "작업이 끝난 바로 다음 한 줄(녹화 시작을 늦추지 않고, update 가 파일을 바꿔도 안전)"
    assert lines[i] == _TS_STEP_UNATTENDED + " & call exit /b %%SN_TS_RC%%", "종료 코드 보존"
    assert all(not ln.strip() or ln.lstrip().upper().startswith("REM") for ln in lines[i + 1:])


def test_recording_scripts_never_install_before_the_recording():
    for name in ("record_now", "record_schedule", "record_watch", "record_guard", "record_audio"):
        lines = _bat_lines(name)
        job = max(k for k, ln in enumerate(lines) if ln.startswith('"%PY%" -m syncnote'))
        steps = [k for k, ln in enumerate(lines) if '_ts_step.bat"' in ln and not ln.lstrip().upper().startswith("REM")]
        assert steps and min(steps) > job, name


def test_ts_step_hands_back_the_callers_exit_code_and_orders_errorlevels():
    t = "\n".join(_bat_lines("_ts_step"))
    assert 'if /i "%~1"=="--unattended" set "SN_TS_RC=%ERRORLEVEL%"' in t
    assert "exit /b 0" not in t, "모든 출구가 SN_TS_RC 를 돌려줌"
    assert t.index("errorlevel 4") < t.index("errorlevel 3") < t.index("errorlevel 1")
    assert "ts_install_deferred" in t and (SCRIPTS / "msg" / "ts_install_deferred.txt").exists()
