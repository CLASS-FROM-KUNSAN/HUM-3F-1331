@echo off
REM =====================================================================
REM  Lost the phone with the authenticator app: erase the registration.
REM  On this PC only, by a person. Every security question chosen at
REM  registration must be answered. Three misses block it for an hour,
REM  then two hours, and so on. The owner gets a private GitHub alert.
REM  Not while the server is locked down: use admin_unlock.bat --new-app.
REM  Run it from the Windows account that runs the admin server.
REM =====================================================================
call "%~dp0_common.bat"
"%PY%" -m syncnote admin-totp-reset
set "SN_TOTP_RC=%ERRORLEVEL%"
REM VeraCrypt install step for scripts a person runs (no-op once installed).
call "%~dp0_vault_step.bat"
REM Tailscale recovery install (no-op once installed; deferred while recording).
call "%~dp0_ts_step.bat"
echo.
pause
exit /b %SN_TOTP_RC%
