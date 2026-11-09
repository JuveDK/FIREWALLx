@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"

:: 1. Comprobacion de Privilegios de Administrador (Requerido para WFP en Kernel)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [FIREWALLx] Solicitando privilegios de Administrador para control de Kernel WFP...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd -ArgumentList '/k \"\"%~f0\"\"' -Verb RunAs"
    exit /b
)

title FIREWALLx - Cortafuegos Soberano Windows 11

:: 2. Verificar existencia de binarios compilados
if not exist "%~dp0target\release\firewallx-daemon.exe" (
    echo [!] ERROR: No se encontro target\release\firewallx-daemon.exe
    echo     Ejecute build.ps1 antes de iniciar.
    pause
    exit /b 1
)

:: 3. Lanzar motor Demonio si no esta corriendo
powershell -NoProfile -Command "if (-not (Get-Process -Name 'firewallx-daemon' -ErrorAction SilentlyContinue)) { exit 0 } else { exit 1 }" >nul 2>&1
if %errorlevel% equ 0 (
    echo [*] Iniciando Demonio FIREWALLx en segundo plano...
    start "" "%~dp0target\release\firewallx-daemon.exe"
)

:: 4. Lanzar icono de Bandeja (Tray) si no esta corriendo
powershell -NoProfile -Command "if (-not (Get-Process -Name 'firewallx-tray' -ErrorAction SilentlyContinue)) { exit 0 } else { exit 1 }" >nul 2>&1
if %errorlevel% equ 0 (
    echo [*] Iniciando Monitor de Bandeja...
    start "" "%~dp0target\release\firewallx-tray.exe"
)

:: 5. Esperar activamente hasta que el Named Pipe del daemon este disponible (max 10 segundos)
echo [*] Sincronizando con el demonio de seguridad en kernel...
powershell -NoProfile -ExecutionPolicy Bypass -Command "0..20 | ForEach-Object { if ([System.IO.File]::Exists('\\.\pipe\firewallx_ipc')) { exit 0 }; Start-Sleep -Milliseconds 500 }; exit 1" >nul 2>&1

:: 6. Lanzar TUI directamente en ESTA consola (con raw mode, mouse y teclado nativo)
"%~dp0target\release\firewallx-tui.exe"
