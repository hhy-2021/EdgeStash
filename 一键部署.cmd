@echo off
setlocal
chcp 65001 >nul
title EdgeStash
cd /d "%~dp0" || exit /b 1
if /i not "%~1"=="--dry-run" if not "%~1"=="" exit /b 2
where.exe npm.cmd >nul 2>nul
if errorlevel 1 (
  echo 请先从 https://nodejs.org/ 安装 Node.js 24，再重新打开此文件。
  goto failed
)
if not exist "node_modules\.bin\wrangler.cmd" (
  call npm ci
  if errorlevel 1 goto failed
)
if /i "%~1"=="--dry-run" goto check
call npm run setup
if errorlevel 1 goto failed
pause
exit /b 0
:check
call npm run setup -- --dry-run
exit /b %errorlevel%
:failed
if /i not "%~1"=="--dry-run" pause
exit /b 1
