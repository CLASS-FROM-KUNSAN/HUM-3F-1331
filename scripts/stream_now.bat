@echo off
REM =====================================================================
REM  Start live audio streaming (inside the Tailscale network).
REM  The link is posted as a GitHub issue. Settings: [stream].
REM    stream_now.bat                     as configured
REM    stream_now.bat -l <name> -m 100    name and length
REM    stream_now.bat --source mic        microphone
REM    stream_now.bat --screen            sound and screen (independent of recording)
REM    stream_now.bat --no-issue          no issue
REM  Ctrl+C here stops it, turns tailscale serve off and closes the issue.
REM =====================================================================
call "%~dp0_common.bat"
REM Tailscale must exist to open the link: recovery install if missing (no-op otherwise).
call "%~dp0_ts_step.bat"
"%PY%" -m syncnote stream start %*
REM VeraCrypt install step AFTER the session ends: never delays the start
REM or overlaps a live capture (stream-only has no lock file to gate on).
call "%~dp0_vault_step.bat"
echo.
pause
