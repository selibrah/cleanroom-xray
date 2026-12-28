@echo off
chcp 65001 >nul
title CleanRoom X-Ray v3.4 - Offline Deep DFIR Collector
echo ============================================================================
echo   CLEANROOM X-RAY v3.4 ^| 100%% OFFLINE ^& READ-ONLY WINDOWS COLLECTOR
echo   ZERO NETWORK CALLS  ^|  ZERO PASSWORDS/COOKIES  ^|  NO FILE EXECUTION
echo ============================================================================
echo.
if not exist "%~dp0CleanRoom_Collector.ps1" (
    echo [ERROR] CleanRoom_Collector.ps1 not found beside this launcher.
    echo Keep both files inside the same folder and retry.
    pause
    exit /b 1
)
echo [INFO] Launching CleanRoom_Collector.ps1 (cleanroom.v3.4, 13 modules, 205s budget)...
echo [TIP]  Best results: Disconnect Wi-Fi / Airplane Mode ON, close browsers,
echo        and right-click RUN_CLEANROOM.bat -^> Run as administrator.
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0CleanRoom_Collector.ps1"
echo.
echo [DONE] Review the Desktop\CleanRoom_Bundle_* folder created above.
pause
