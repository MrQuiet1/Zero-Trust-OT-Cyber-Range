@echo off
REM One-step start for Windows: creates .venv, installs dependencies, starts the range.
setlocal
cd /d "%~dp0"
set "PY=python"
where py >nul 2>nul
if %errorlevel%==0 set "PY=py -3"
if not exist ".venv\Scripts\python.exe" (
  echo Creating virtual environment in .venv ...
  %PY% -m venv .venv
  if errorlevel 1 goto fail
)
echo Installing dependencies ...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r requirements.txt
if errorlevel 1 goto fail
".venv\Scripts\python.exe" run.py %*
goto end
:fail
echo.
echo Setup failed. Install Python 3.10 or newer from https://www.python.org/downloads/
echo (tick "Add python.exe to PATH" during installation) and run this file again.
pause
:end
endlocal
