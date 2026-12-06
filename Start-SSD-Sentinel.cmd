@echo off
if not exist "%~dp0src-tauri\target\release\ssd-sentinel.exe" (
  echo Rust binary not found. Run "npm install" and "npm run desktop:build" first.
  pause
  exit /b 1
)
start "" "%~dp0src-tauri\target\release\ssd-sentinel.exe" %*
