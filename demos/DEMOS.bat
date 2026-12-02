@echo off
chcp 65001 >nul
title ARGOS Demos — XSS / CDP / Extension
color 0C

echo.
echo   ╔════════════════════════════════════════════════════╗
echo   ║          ARGOS — Demos de Explotación             ║
echo   ╠════════════════════════════════════════════════════╣
echo   ║                                                    ║
echo   ║   1. XSS → Cookie Theft                            ║
echo   ║   2. CDP Port Exposed → Remote Cookie Theft         ║
echo   ║   3. Evil Extension → Cookie + Credential Theft    ║
echo   ║   4. Todos (XSS + Extension collector)              ║
echo   ║                                                    ║
echo   ╚════════════════════════════════════════════════════╝
echo.

set /p choice="  Selecciona demo (1-4): "

if "%choice%"=="1" (
    echo.
    echo   [1] Iniciando servidor XSS Cookie Theft...
    echo   Banco: http://localhost:5000  |  Colector: http://localhost:5001
    echo.
    python "%~dp0xss-cookie-theft\server.py"
)

if "%choice%"=="2" (
    echo.
    echo   [2] Escaneando puerto CDP...
    echo.
    python "%~dp0cdp-port-exposed\cdp_exploit.py"
)

if "%choice%"=="3" (
    echo.
    echo   [3] Iniciando colector para Evil Extension...
    echo   Dashboard: http://localhost:5001
    echo.
    echo   INSTALA LA EXTENSIÓN EN CHROME:
    echo     1. chrome://extensions
    echo     2. Modo desarrollador ON
    echo     3. Cargar descomprimida: %~dp0evil-extension
    echo.
    python "%~dp0evil-extension\collector.py"
)

if "%choice%"=="4" (
    echo.
    echo   [4] Iniciando XSS + Extension collector...
    echo   Banco: http://localhost:5000  |  Colector: http://localhost:5001
    echo.
    start "XSS Cookie Theft" python "%~dp0xss-cookie-theft\server.py"
    timeout /t 2 /nobreak >nul
    echo   Extension colector en mismo puerto 5001 (compartido)
    echo.
    echo   INSTALA LA EXTENSIÓN EN CHROME:
    echo     1. chrome://extensions
    echo     2. Modo desarrollador ON
    echo     3. Cargar descomprimida: %~dp0evil-extension
    echo.
    python "%~dp0evil-extension\collector.py"
)

pause