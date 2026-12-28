@echo off
chcp 65001 >nul
title CleanRoom X-Ray v3.3 - Opt-In Safe Auto-Cleaner
echo ============================================================================
echo   CLEANROOM X-RAY v3.3 ^| OPT-IN SAFE AUTO-CLEANER (100%% OFFLINE)
echo   PREVIEW FIRST  ^|  QUARANTINE-FIRST (.disabled)  ^|  ZERO NETWORK CALLS
echo ============================================================================
echo.
if not exist "%~dp0CleanRoom_Cleaner.ps1" (
    echo [ERROR] CleanRoom_Cleaner.ps1 not found beside this launcher.
    echo Keep both files inside the same folder and retry.
    pause
    exit /b 1
)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [NOTICE] Running without Administrator elevation.
    echo          Recommended: right-click RUN_CLEANER.bat -^> Run as administrator
    echo          to cover all user profiles and run Windows Defender scans.
    echo.
)
echo [INFO] Launching CleanRoom_Cleaner.ps1 (v3.3, preview before any changes)...
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0CleanRoom_Cleaner.ps1"
echo.
echo [DONE] Review cleanup_receipt.txt on your Desktop (if cleanup was run).
pause
