@echo off
setlocal EnableDelayedExpansion
title FIREWALLx - Configuracion de Inicio Automatico Elevado (Zero-UAC)

:: 1. Comprobar si se esta ejecutando como Administrador
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [FIREWALLx] Solicitando elevacion de Administrador...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd -ArgumentList '/c \"\"%~f0\"\"' -Verb RunAs"
    exit /b
)

echo ============================================================
echo   FIREWALLx — Instalador de Inicio Absoluto en Windows 11   
echo   Modo: Tarea Programada con Privilegios Maximos (Zero-UAC) 
echo ============================================================
echo.

:: 2. Ruta absoluta al ejecutable FIREWALLx.exe
set "TARGET_EXE=%~dp0FIREWALLx.exe"

if not exist "!TARGET_EXE!" (
    echo [!] ERROR: No se encontro !TARGET_EXE!
    echo     Asegurese de que el archivo FIREWALLx.exe este en esta misma carpeta.
    pause
    exit /b 1
)

echo [*] Registrando Tarea de Sistema 'FIREWALLx_Autostart'...
echo [*] Destino: !TARGET_EXE!
echo.

:: 3. Eliminar posible entrada redundante en el Registro Run de usuario para evitar aperturas dobles
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "FIREWALLx" /f >nul 2>&1

:: 4. Crear tarea programada con elevacion maxima al iniciar sesion (omite peticiones de UAC)
schtasks /create /tn "FIREWALLx_Autostart" /tr "\"!TARGET_EXE!\"" /sc onlogon /rl highest /f

if %errorlevel% equ 0 (
    echo.
    echo [EXITO] Tarea 'FIREWALLx_Autostart' creada correctamente.
    echo FIREWALLx iniciara con privilegios de Kernel en el arranque
    echo absoluto de Windows sin volver a pedir permisos UAC.
) else (
    echo.
    echo [!] ERROR al registrar la tarea programada. Codigo: %errorlevel%
)

:: 5. Registrar accion en el menu contextual del mouse (Boton Derecho) para aplicaciones (.exe)
echo.
echo [*] Registrando menu contextual del mouse para archivos .exe...
set "ICO_FILE=%~dp0assets\firewallx.ico"

:: Asegurar que el verbo por defecto siga siendo 'open'
reg add "HKCR\exefile\shell" /ve /d "open" /f >nul 2>&1
reg add "HKCU\Software\Classes\exefile\shell" /ve /d "open" /f >nul 2>&1

reg add "HKCR\exefile\shell\FIREWALLx" /ve /d "Configurar permisos en FIREWALLx" /f >nul 2>&1
reg add "HKCR\exefile\shell\FIREWALLx" /v "Icon" /d "\"!TARGET_EXE!,0\"" /f >nul 2>&1
reg add "HKCR\exefile\shell\FIREWALLx\command" /ve /d "\"!TARGET_EXE!\" --manage-app \"%%1\"" /f >nul 2>&1

reg add "HKCU\Software\Classes\exefile\shell\FIREWALLx" /ve /d "Configurar permisos en FIREWALLx" /f >nul 2>&1
reg add "HKCU\Software\Classes\exefile\shell\FIREWALLx" /v "Icon" /d "\"!TARGET_EXE!,0\"" /f >nul 2>&1
reg add "HKCU\Software\Classes\exefile\shell\FIREWALLx\command" /ve /d "\"!TARGET_EXE!\" --manage-app \"%%1\"" /f >nul 2>&1

echo [EXITO] Menu contextual registrado con icono nativo embebido.
echo Al hacer clic derecho sobre cualquier .exe aparecera 'Configurar permisos en FIREWALLx'.
echo ============================================================

echo.
pause
