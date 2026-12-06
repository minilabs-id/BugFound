@echo off
REM Developer loop for BugFound Desktop (Tauri 2 + React).
REM
REM   dev.bat          start the app in dev mode (hot reload)
REM   dev.bat info     print the toolchain/project report only
REM
REM What happens: Tauri starts the Vite dev server (port 1420), compiles the
REM Rust shell and opens the app window. Editing React/TS/CSS reloads instantly
REM (Vite HMR); editing Rust recompiles and relaunches the window.
setlocal EnableExtensions
cd /d "%~dp0"

if not exist "frontend\node_modules" (
  echo Installing frontend dependencies ^(one time^)...
  pushd frontend
  call corepack pnpm install --frozen-lockfile
  popd
  if not exist "frontend\node_modules" (
    echo ERROR: frontend dependencies are missing; run "corepack pnpm --dir frontend install" manually.
    exit /b 1
  )
)

cd crates\bugfound-app

if /I "%~1"=="info" (
  "..\..\frontend\node_modules\.bin\tauri.CMD" info
  exit /b %ERRORLEVEL%
)

"..\..\frontend\node_modules\.bin\tauri.CMD" dev
exit /b %ERRORLEVEL%
