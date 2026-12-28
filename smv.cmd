@echo off
setlocal DisableDelayedExpansion
if not "%~1"=="" goto run
py -3 -X utf8 "%~dp0stinger.py" --help
set "rc=%errorlevel%"
pause
exit /b %rc%
:run
py -3 -X utf8 "%~dp0stinger.py" %*
exit /b %errorlevel%
