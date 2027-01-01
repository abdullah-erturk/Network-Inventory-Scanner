@echo off
chcp 65001 >nul
rem Builds NetScan.cmd, NetScan.exe and/or dist\NetScan.msix.
rem Double-click for interactive menu, or drag src\build.ps1 onto this file.
set "NS_BUILD=%~dp0build.ps1"
set "NS_MODE="

if /I "%~x1"==".ps1" (
    set "NS_BUILD=%~1"
    set "NS_MODE=%~2"
) else if not "%~1"=="" (
    set "NS_MODE=%~1"
)

if not "%NS_MODE%"=="" goto :run

echo.
echo   =================================================================
echo     		NetScan Builder ^| by Abdullah ERTURK
echo   =================================================================
echo     [1] NetScan.cmd only               		(Portable / GitHub)
echo     [2] NetScan.exe + NetScan.msix     		(Microsoft Store)
echo     [3] All (NetScan.cmd + .exe + .msix)
echo     [4] NetScan.exe only               		(Pure C# WinForms)
echo   =================================================================
echo.
set "NS_CH="
set /p "NS_CH=Select an option [1-4, default 1]: "
if "%NS_CH%"=="2" set "NS_MODE=msix"
if "%NS_CH%"=="3" set "NS_MODE=all"
if "%NS_CH%"=="4" set "NS_MODE=exe"
if "%NS_MODE%"=="" set "NS_MODE=cmd"

:run
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%NS_BUILD%" -Mode "%NS_MODE%" -NoPause
echo.
pause
