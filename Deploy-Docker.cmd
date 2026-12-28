@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" scripts\deploy.py %*
) else (
  python scripts\deploy.py %*
)
if errorlevel 1 (
  echo Deployment did not finish. Review the message above.
  pause
  exit /b 1
)
echo The SecAudit dashboard is ready. You can close this window.
pause
