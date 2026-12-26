@echo off
REM Windows version notice first (no Python needed). Never stops: older
REM builds such as Windows 10 1607 (14393) install through compatible paths.
if /i not "%~1"=="--json" call "%~dp0_os_check.bat"
REM Environment check. Arguments are passed through (editor uses --json).
REM Show the PowerShell execution policy check (done in _common.bat).
set "SN_POLICY_SHOW=1"
call "%~dp0_common.bat"
REM VeraCrypt install step for scripts a person runs (no-op once installed).
REM Not with --json: the timetable editor parses that output.
if /i not "%~1"=="--json" call "%~dp0_vault_step.bat"
REM Tailscale recovery install (no-op once installed; live streaming needs it).
if /i not "%~1"=="--json" call "%~dp0_ts_step.bat"
"%PY%" -m syncnote doctor %*
REM Then register missing Task Scheduler tasks (UAC if access is denied).
REM Not with --json: the timetable editor parses that output (it registers
REM on save instead).
if /i not "%~1"=="--json" (
    echo.
    call "%~dp0_say.bat" doctor_tasks
    "%PY%" -m syncnote tasks ensure
    REM VB-CABLE (Alfred channel): check and, if missing, install (self-elevates
    REM via UAC). Idempotent - does nothing once 'CABLE Output' exists. Not with
    REM --json: the timetable editor parses doctor output.
    "%PY%" -m syncnote.vbcable_fetch
    REM VC++ runtime for transcription (installs the official Microsoft package if missing).
    "%PY%" -m syncnote.vcredist
    REM Admin server authenticator app (TOTP) = its highest authority. If missing, explain and offer setup.
    "%PY%" -m syncnote admin-server --totp-offer
)
echo.
pause
