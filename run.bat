@echo off
REM Double-click launcher for Windows. Creates a venv, installs requirements,
REM creates the first admin (once) and starts the app. The window stays open
REM (pause) so you can read any error message.
setlocal
cd /d "%~dp0"
title Student Support System

set PY=
where py >nul 2>nul
if not errorlevel 1 set PY=py -3
if "%PY%"=="" (
  where python >nul 2>nul
  if not errorlevel 1 set PY=python
)
if "%PY%"=="" goto nopython

if exist venv\Scripts\python.exe goto havevenv
echo Creating virtual environment...
%PY% -m venv venv
if errorlevel 1 goto fail

:havevenv
call venv\Scripts\activate.bat
echo Installing requirements...
python -m pip install --quiet --upgrade pip
python -m pip install --quiet -r requirements.txt
if errorlevel 1 goto fail

python manage.py bootstrap
if errorlevel 1 goto fail

echo.
echo Starting the app at http://127.0.0.1:5000  (press Ctrl+C to stop)
python app.py
goto end

:nopython
echo Python 3 was not found. Install it from https://www.python.org/downloads/
echo and tick "Add python.exe to PATH" in the installer.
goto end

:fail
echo.
echo Something went wrong - see the message above.

:end
pause
