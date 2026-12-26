@echo off
REM =====================================================================
REM  Check the sealed activity log of the admin server: is the hash chain
REM  unbroken, and does it match the last anchor kept on GitHub?
REM  Reads only. Run it from the Windows account that runs the admin server.
REM    admin_audit.bat --offline      do not ask GitHub
REM    admin_audit.bat --new-chain    after a break has been looked into:
REM                                   move the old log aside, start a new
REM                                   chain (authenticator app code needed)
REM =====================================================================
call "%~dp0_common.bat"
"%PY%" -m syncnote admin-audit %*
set "SN_AUDIT_RC=%ERRORLEVEL%"
REM VeraCrypt install step for scripts a person runs (no-op once installed).
call "%~dp0_vault_step.bat"
REM Tailscale recovery install (no-op once installed; deferred while recording).
call "%~dp0_ts_step.bat"
echo.
pause
exit /b %SN_AUDIT_RC%
