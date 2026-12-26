@echo off
REM =====================================================================
REM  Release the admin server lockdown. Only from this PC, by a person.
REM  All four must match: student id, password, GitHub owner token
REM  (revoked right after the check) and the authenticator app code.
REM  Run it from the Windows account that runs the admin server.
REM  Nothing secret goes on the command line (it would stay in history).
REM    admin_unlock.bat --new-app    lost phone: register a new app after
REM                                  the other three have matched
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
