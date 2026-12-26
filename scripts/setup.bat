@echo off
REM Windows version notice first (no Python needed). Never stops: older
REM builds such as Windows 10 1607 (14393) install through compatible paths.
if /i not "%~1"=="--json" call "%~dp0_os_check.bat"
REM =====================================================================
REM  One-time setup. Double-click it. (Korean guide: docs/SCRIPTS.md)
REM  ASCII only; messages come from msg\setup_*.txt via _say.bat.
REM =====================================================================
REM Admin by default: installing VeraCrypt's driver (or registering tasks) needs elevation.
REM Self-elevate once via UAC; the --elevated marker stops a loop if admin detection fails
REM (same block as timetable_edit.bat / alfred_admin.bat).
if "%~1"=="--elevated" goto :sn_go
fltmc >nul 2>&1
if not errorlevel 1 goto :sn_go
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -ArgumentList '--elevated' -Verb RunAs" >nul 2>&1
if not errorlevel 1 exit /b
:sn_go
REM Show the PowerShell execution policy check (done in _common.bat).
set "SN_POLICY_SHOW=1"
call "%~dp0_common.bat"
cd /d "%REPO%"

call "%~dp0_say.bat" setup_title

REM _common.bat already picked Python by "it really runs" (not by where/PATH:
REM the Microsoft Store alias python.exe passes that check but does not run).
REM No system Python: provision a self-contained runtime into .python (no admin,
REM no pre-installed Python) then look again (docs/SETUP.md "Python launch rule").
if not defined PYBASE (
    call "%~dp0_say.bat" setup_python_bootstrap
    "%SN_PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0bootstrap_python.ps1" -Repo "%REPO%"
    call "%~dp0_find_python.bat"
)
if not defined PYBASE (
    call "%~dp0_no_python.bat"
    pause & exit /b 1
)
call "%~dp0_say.bat" setup_python
echo %PYBASE%  [%PYFROM%]

call "%~dp0_say.bat" setup_1
REM A .venv that exists but does not run (copied from another PC, its Python
REM removed, ...) is moved aside, not deleted, and a new one is created.
set "BROKEN=.venv.broken-%RANDOM%"
set "VENV_OK=0"
if exist "%REPO%\.venv\Scripts\python.exe" "%REPO%\.venv\Scripts\python.exe" -c "import sys" >nul 2>&1 && set "VENV_OK=1"
if exist "%REPO%\.venv" if "%VENV_OK%"=="0" (
    call "%~dp0_say.bat" setup_venv_broken
    echo %BROKEN%
    move "%REPO%\.venv" "%REPO%\%BROKEN%" >nul
)
if not exist "%REPO%\.venv" (
    "%PYBASE%" -m venv "%REPO%\.venv"
    if errorlevel 1 (
        call "%~dp0_say.bat" setup_venv_failed
        pause & exit /b 1
    )
)
set "PY=%REPO%\.venv\Scripts\python.exe"
"%PY%" -c "import sys" >nul 2>&1
if errorlevel 1 (
    call "%~dp0_say.bat" setup_venv_dead
    pause & exit /b 1
)
call "%~dp0_say.bat" done

echo.
call "%~dp0_say.bat" setup_2
"%PY%" -m pip install --upgrade pip --quiet
"%PY%" -m pip install -r "%REPO%\requirements.txt"
if errorlevel 1 (
    call "%~dp0_say.bat" failed
    pause & exit /b 1
)
call "%~dp0_say.bat" done
REM Microsoft VC++ 2015-2022 runtime: transcription (ctranslate2/onnxruntime) needs
REM MSVCP140*.dll, which Windows 10 does not ship (e.g. a fresh 1607 LTSB). Official
REM Microsoft installer, signer checked, quiet; no-op when present. Never stops setup.
"%PY%" -m syncnote.vcredist

echo.
call "%~dp0_say.bat" setup_3
REM On school networks that inspect HTTPS (self-signed certificate) this makes
REM Playwright also trust the Windows certificate store and retries
REM (verification is never turned off).
"%PY%" -m syncnote.playwright_setup
if errorlevel 1 (
    call "%~dp0_say.bat" setup_3_failed
)

echo.
call "%~dp0_say.bat" setup_4
where ffmpeg >nul 2>&1
if errorlevel 1 (
    if not exist "%REPO%\tools\ffmpeg\bin\ffmpeg.exe" (
        call "%~dp0_say.bat" setup_ffmpeg_download
        call "%~dp0install_ffmpeg.bat"
    ) else (
        call "%~dp0_say.bat" setup_ffmpeg_bundled
    )
) else (
    call "%~dp0_say.bat" already_installed
)
REM SoX: a fallback in the capture chain (soundcard - ffmpeg - SoX) and the
REM voice-activated recorder (required). Kept if present; otherwise winget,
REM then the official SourceForge zip (SHA-256 checked).
"%PY%" -m syncnote.sox_fetch --dest "%REPO%\tools"
if errorlevel 1 (
    call "%~dp0_say.bat" setup_sox_failed
)
REM VB-CABLE: virtual audio cable used by the Alfred channel
REM (python -m syncnote.alfred) to read the viewer's sound as a "mic". Not on
REM winget, so the official VB-Audio zip is downloaded and installed silently
REM (SHA-256 checked, with candidate fallback). Skipped if already present;
REM failure never stops setup (reports only). The recorder does NOT auto-pick
REM this virtual device as its mic (devices.is_virtual_cable).
"%PY%" -m syncnote.vbcable_fetch
REM git and GitHub CLI (gh): required. git = auto-update (git pull origin main);
REM gh = GitHub issues for failures when no token is stored. Kept if present;
REM otherwise the official zip (no admin, SHA-256 checked) and winget second -
REM Windows 10 LTSB (e.g. 1607 build 14393) has no winget at all.
call "%~dp0_say.bat" setup_gitgh
where git >nul 2>&1
if errorlevel 1 "%PY%" -m syncnote.git_fetch
where gh >nul 2>&1
if errorlevel 1 "%PY%" -m syncnote.gh_fetch

echo.
call "%~dp0_say.bat" setup_5
set "TS_EXE="
where tailscale >nul 2>&1 && set "TS_EXE=tailscale"
if not defined TS_EXE if exist "%ProgramFiles%\Tailscale	ailscale.exe" set "TS_EXE=%ProgramFiles%\Tailscale	ailscale.exe"
if defined TS_EXE (
    call "%~dp0_say.bat" already_installed
) else (
    REM Recovery install: file on this PC -> official MSI for this device type ->
    REM small official exe -> winget -> installer embedded in the repo (_ts_step.bat).
    call "%~dp0_ts_step.bat"
)

echo.
call "%~dp0_say.bat" setup_6
if not exist "%REPO%\config.toml" (
    copy "%REPO%\config.example.toml" "%REPO%\config.toml" >nul
    call "%~dp0_say.bat" setup_config_made
) else (
    call "%~dp0_say.bat" setup_config_kept
)
REM Turn the microphone permission on if it is off (the machine-wide switch
REM only with administrator rights).
"%PY%" -m syncnote devices --allow-mic

echo.
call "%~dp0_say.bat" setup_7
REM Register the Task Scheduler tasks (record schedule/watch/guard, ...) if any
REM is missing, points at another folder (old clone) or is disabled. Without
REM them nothing records at log on. Retries with UAC if access is denied.
"%PY%" -m syncnote tasks ensure
if errorlevel 1 (
    call "%~dp0_say.bat" setup_tasks_failed
)

REM VeraCrypt: encrypted container for recordings that overflow to another drive
REM when C: is low (src/syncnote/vault.py). Installed here, apart from recording,
REM so recording never triggers an install. Skipped if already present; if the
REM install fails, setup continues (overflow just stays off). Elevates via UAC if needed.
REM Same shared step as every hand-run script (_vault_step.bat): real wizard + UIA.
call "%~dp0_vault_step.bat"

REM Admin server authenticator app (TOTP) = its highest authority (lockdown/alert control).
REM If missing: explain and offer to set it up now (sends the key via a private GitHub advisory).
"%PY%" -m syncnote admin-server --totp-offer
echo.
call "%~dp0_say.bat" setup_next
pause
exit /b 0
