@echo off
echo Starting Nexora DLP Agent...
cd /d "%~dp0"
call venv\Scripts\activate
set PYTHONPATH=%~dp0
python -m agent.main
pause
