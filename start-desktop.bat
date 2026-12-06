@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PROFILE=release"
if /I "%~1"=="dev" set "PROFILE=debug"
if /I "%~1"=="debug" set "PROFILE=debug"
if /I "%~1"=="release" set "PROFILE=release"
if not "%~2"=="" goto :usage
if not "%~1"=="" if /I not "%~1"=="dev" if /I not "%~1"=="debug" if /I not "%~1"=="release" goto :usage

if "%PROFILE%"=="release" (
  set "BINARY=target\release\bugfound-desktop.exe"
  set "BUILD_MODE=--release"
) else (
  set "BINARY=target\debug\bugfound-desktop.exe"
  set "BUILD_MODE="
)

echo Building BugFound Desktop (%PROFILE%)...
cargo build %BUILD_MODE% -p bugfound-desktop
if errorlevel 1 exit /b 1

if not exist "%BINARY%" (
  echo ERROR: Desktop executable was not produced: %BINARY%
  exit /b 1
)

"%BINARY%"
set "EXIT_CODE=%ERRORLEVEL%"
endlocal & exit /b %EXIT_CODE%

:usage
echo Usage: start-desktop.bat [dev^|release]
echo Default: release
exit /b 2
