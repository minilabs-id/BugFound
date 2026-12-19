@echo off
rem BugFound production gate: satu perintah untuk seluruh rangkaian verifikasi.
rem Usage: scripts\prod-gate.cmd
rem Exit 0 hanya bila semua gate hijau.

setlocal enabledelayedexpansion
set FAILED=0

echo [1/10] cargo fmt --check
cargo fmt --all -- --check
if errorlevel 1 set FAILED=1

echo [2/10] cargo clippy -D warnings
cargo clippy --workspace --all-targets -- -D warnings
if errorlevel 1 set FAILED=1

echo [3/10] cargo test --workspace
cargo test --workspace
if errorlevel 1 set FAILED=1

echo [4/10] cargo deny check
cargo deny check
if errorlevel 1 set FAILED=1

echo [5/10] frontend typecheck
node frontend\node_modules\typescript\bin\tsc --noEmit -p frontend
if errorlevel 1 set FAILED=1

echo [6/10] frontend class check
node frontend\scripts\check-classes.mjs
if errorlevel 1 set FAILED=1

echo [7/10] frontend vitest
node frontend\node_modules\vitest\vitest.mjs run --root frontend
if errorlevel 1 set FAILED=1

echo [8/10] frontend build
node frontend\node_modules\vite\bin\vite.js build frontend --outDir dist
if errorlevel 1 set FAILED=1

echo [9/10] eval harness self-tests
python eval\score.py --self-test
if errorlevel 1 set FAILED=1
python eval\export_trace.py --self-test
if errorlevel 1 set FAILED=1
python eval\agent_eval.py --self-test
if errorlevel 1 set FAILED=1
python -m py_compile eval\score.py eval\export_trace.py eval\agent_eval.py eval\fixtures\mock-llm\server.py eval\fixtures\multitenant-lab\server.py
if errorlevel 1 set FAILED=1

echo [10/10] deterministic fixture score (strict)
python eval\score.py eval\results\multitenant-lab\report.md --manifest eval\results\multitenant-lab\manifest.json --finding-map eval\results\multitenant-lab\finding-map.json --replay eval\results\multitenant-lab\replay.jsonl --strict --min-recall 1 --min-precision 1 >nul
if errorlevel 1 set FAILED=1

if %FAILED% neq 0 (
  echo PROD GATE: FAILED
  exit /b 1
)
echo PROD GATE: ALL GREEN
exit /b 0
