@echo off
REM Always-on admin server inside the Tailscale network (three gates:
REM this device, student id, Windows account). [admin_server] in config.
call "%~dp0_common.bat"
REM Tailscale must exist before the server: recovery install (admin only, no UAC; deferred while recording).
call "%~dp0_ts_step.bat" --unattended
"%PY%" -m syncnote admin-server %*
exit /b %ERRORLEVEL%
