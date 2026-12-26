@echo off
REM =====================================================================
REM  Admin server, on this PC only, by a person. Two jobs:
REM  * Locked down: release it. All four must match: student id, password,
REM    GitHub owner token (revoked right after the check) and the
REM    authenticator app code.
REM  * Not locked: manage the admin server and the live stream, each on
REM    its own: sessions, wrong-password counters, alarm, activity log
REM    and allowed or blocked devices. Anything that lets someone in
REM    needs an app code. The log can be checked but not erased.
REM  Run it from the Windows account that runs the admin server.
REM  Nothing secret goes on the command line (it would stay in history).
REM    admin_unlock.bat --new-app    locked down AND lost phone: register a
REM                                  new app after the other three and the
REM                                  security questions have matched
REM  Lost phone but not locked: admin_totp_reset.bat
REM =====================================================================
call "%~dp0_common.bat"
"%PY%" -m syncnote admin-unlock %*
set "SN_UNLOCK_RC=%ERRORLEVEL%"
REM VeraCrypt install step for scripts a person runs (no-op once installed).
call "%~dp0_vault_step.bat"
REM Tailscale recovery install (no-op once installed; deferred while recording).
call "%~dp0_ts_step.bat"
echo.
pause
exit /b %SN_UNLOCK_RC%
