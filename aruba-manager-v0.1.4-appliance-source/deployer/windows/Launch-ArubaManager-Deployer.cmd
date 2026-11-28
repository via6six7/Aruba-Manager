@echo off
setlocal
cd /d "%~dp0"
where pwsh.exe >nul 2>&1
if %errorlevel%==0 (
  pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Deploy-ArubaManager.ps1"
) else (
  powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Deploy-ArubaManager.ps1"
)
set rc=%errorlevel%
echo.
if not %rc%==0 echo Deployment exited with code %rc%.
pause
exit /b %rc%
