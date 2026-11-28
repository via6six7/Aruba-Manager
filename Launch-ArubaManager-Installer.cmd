@echo off
setlocal
cd /d "%~dp0"
title Aruba Manager Guided Installer

echo Verifying the complete installer package...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Verify-Package.ps1"
if errorlevel 1 (
  echo.
  echo Package verification failed. The installer was not started.
  echo Re-download and re-extract the complete package, then try again.
  echo.
  pause
  exit /b 1
)

echo.
echo Starting the packaged guided installer...
echo A verified source-build fallback is used only if the packaged executable is missing or stale.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Build-And-Launch.ps1"
if errorlevel 1 (
  echo.
  echo The installer could not be prepared or started.
  echo Review the message above. Do not disable antivirus protection.
  echo.
  pause
  exit /b 1
)
exit /b 0
