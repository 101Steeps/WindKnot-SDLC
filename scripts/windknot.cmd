@echo off
setlocal DisableDelayedExpansion
set "NoDefaultCurrentDirectoryInExePath=1"
py.exe -3.14 -B -E -s "%~dp0windknot_runtime.py" %*
exit /b %errorlevel%
