@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo Setting up SecAudit for the first time...
    python -m venv .venv
    if errorlevel 1 goto failed
    ".venv\Scripts\python.exe" -m pip install -r requirements-dev.txt
    if errorlevel 1 goto failed
)
echo Starting SecAudit on this computer. Leave this window open while monitoring.
".venv\Scripts\python.exe" -m secaudit serve --open %*
if errorlevel 1 goto failed
exit /b 0
:failed
echo Check the error above and the troubleshooting section in README.md.
pause
exit /b 1
