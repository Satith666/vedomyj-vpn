@echo off
chcp 65001 >nul
cd /d "%~dp0"
rem Ключи подписи выпусков VEDOMYJ VPN — один раз, только у владельца. Ключи остаются на этом компьютере.
if exist "python\python.exe" ( "python\python.exe" build\make_keys.py %* & pause & exit /b )
where py >nul 2>nul && ( py -3 build\make_keys.py %* & pause & exit /b )
where python >nul 2>nul && ( python build\make_keys.py %* & pause & exit /b )
echo Python не найден. Установи его с https://www.python.org/downloads/ (отметь "Add python.exe to PATH").
pause
