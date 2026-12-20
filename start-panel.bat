@echo off
cd /d "%~dp0"
title Discord Bot Panel
echo Menjalankan Discord Bot & Panel di http://localhost:3000 ...
start "" cmd /c "timeout /t 2 /nobreak >nul && start http://localhost:3000"
node index.js
pause
