@echo off
cd /d "%~dp0"

rem Memory Optimizer launcher: double-click to start (no console window)
set "PYW="
for /d %%D in ("%LOCALAPPDATA%\Doubao\User Data\sandbox_runtime\bases\*") do (
  if exist "%%~fD\python\pythonw.exe" set "PYW=%%~fD\python\pythonw.exe"
)
if not defined PYW (
  for %%P in (pythonw.exe) do if not "%%~$PATH:P"=="" set "PYW=%%~$PATH:P"
)
if not defined PYW (
  echo Python not found. Please install Python 3.
  pause
  exit /b 1
)

start "" "%PYW%" "%~dp0memory_optimizer.py" %*
