@echo off
setlocal
set "APPDIR=%~dp0"
title Aruba Manager v0.1.4 - Deployment Control Center

rem A prebuilt independently signed launcher may be supplied separately.
if exist "%APPDIR%ArubaManager-Deploy.exe" goto :launch_exe

rem Built-in Windows GUI. No Python or Tkinter installation is required.
where powershell.exe >nul 2>nul
if errorlevel 1 (
    echo ERROR: Windows PowerShell is unavailable or blocked.
    echo See README-FIX.md. Do not bypass company security policy.
    pause
    exit /b 1
)
if not exist "%APPDIR%Launch-ArubaManager-GUI.ps1" (
    echo ERROR: Launch-ArubaManager-GUI.ps1 is missing from this folder.
    pause
    exit /b 1
)

powershell.exe -NoLogo -NoProfile -STA -File "%APPDIR%Launch-ArubaManager-GUI.ps1"
if errorlevel 1 (
    echo.
    echo The GUI could not start. Check your Windows execution policy and the error above.
    echo This launcher intentionally does not disable PowerShell security policy.
    pause
    exit /b 1
)
exit /b 0

:launch_exe
"%APPDIR%ArubaManager-Deploy.exe"
exit /b %errorlevel%
