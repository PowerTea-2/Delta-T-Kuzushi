@echo off
rem Delta-T installer for Windows 10/11: double-click this file.
rem Installs MSYS2 and the libraries if needed, builds Delta-T and adds it to
rem the Start menu.  Options (see packaging\windows\install.ps1):
rem   install.bat -Firewall      also allow Delta-T through Windows Firewall
rem   install.bat -Uninstall     remove Delta-T
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0packaging\windows\install.ps1" %*
set rc=%errorlevel%
if not "%rc%"=="0" (
    echo.
    echo Installation failed - see the messages above.
)
echo.
pause
exit /b %rc%
