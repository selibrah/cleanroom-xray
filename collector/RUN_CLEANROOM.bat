@echo off
chcp 65001 >nul
title CleanRoom X-Ray - Offline Forensic Collector
echo ============================================================================
echo   CLEANROOM X-RAY  ^|  100%% OFFLINE ^& READ-ONLY WINDOWS COLLECTOR
echo   ZERO NETWORK CALLS  ^|  ZERO PASSWORDS/COOKIES  ^|  NO FILE EXECUTION
echo ============================================================================
echo.
if not exist "%~dp0CleanRoom_Collector.ps1" (
    echo [ERROR] CleanRoom_Collector.ps1 not found beside this launcher.
    echo Keep both files inside the same folder and retry.
    pause
    exit /b 1
)
echo [INFO] Launching CleanRoom_Collector.ps1 in visible PowerShell window...
echo [TIP]  For maximum safety, keep Airplane Mode / Wi-Fi OFF while scanning.
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0CleanRoom_Collector.ps1"
echo.
echo [DONE] Review the Desktop\CleanRoom_Bundle_* folder created above.
pause
