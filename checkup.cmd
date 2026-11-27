@echo off
setlocal
chcp 65001 >nul
set "PYTHONIOENCODING=utf-8"
rem Double-click wrapper: same as running "py cc_checkup.py" in a terminal.
py -3 -c "import sys; sys.exit(sys.version_info < (3, 7))" >nul 2>nul
if not errorlevel 1 (
    set "PY_CMD=py -3"
) else (
    python -c "import sys; sys.exit(sys.version_info < (3, 7))" >nul 2>nul
    if errorlevel 1 goto no_python
    set "PY_CMD=python"
)
%PY_CMD% -B "%~dp0cc_checkup.py" %*
set "RESULT=%errorlevel%"
if not "%RESULT%"=="0" pause
exit /b %RESULT%

:no_python
echo Python 3.7 or newer is required.
echo Install it with:  winget install Python.Python.3.12
echo Or download it from https://www.python.org/downloads/ (opening the page now).
start "" https://www.python.org/downloads/
pause
exit /b 1
