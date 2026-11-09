# ============================================================
# FIREWALLx - Lanzador Soberano para Windows 11
# ============================================================
param([switch]$Elevated)

Set-Location $PSScriptRoot

# 1. Verificacion y Elevacion de Privilegios de Administrador
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ((-not $isAdmin) -and (-not $Elevated)) {
    try {
        Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`" -Elevated" -Verb RunAs
        exit 0
    } catch {
        # Si el usuario declina UAC, continuar
    }
}

# 2. Rutas de ejecutables
$daemonExe = Join-Path $PSScriptRoot "target\release\firewallx-daemon.exe"
$trayExe   = Join-Path $PSScriptRoot "target\release\firewallx-tray.exe"
$tuiExe    = Join-Path $PSScriptRoot "target\release\firewallx-tui.exe"

# Compilar si faltan binarios
if ((-not (Test-Path $daemonExe)) -or (-not (Test-Path $trayExe)) -or (-not (Test-Path $tuiExe))) {
    & (Join-Path $PSScriptRoot "build.ps1")
}

# 3. Iniciar Demonio si no esta corriendo (100% en segundo plano, sin ventana)
$daemonRunning = Get-Process -Name "firewallx-daemon" -ErrorAction SilentlyContinue
if (-not $daemonRunning) {
    Start-Process -FilePath $daemonExe -Verb RunAs -WindowStyle Hidden
    Start-Sleep -Milliseconds 400
}

# 4. Iniciar Bandeja si no esta corriendo (Icono junto al reloj, sin ventana)
$trayRunning = Get-Process -Name "firewallx-tray" -ErrorAction SilentlyContinue
if (-not $trayRunning) {
    Start-Process -FilePath $trayExe -WindowStyle Hidden
    Start-Sleep -Milliseconds 300
}

# 5. Iniciar la UNICA ventana de la interfaz (Consola TUI)
$tuiRunning = Get-Process -Name "firewallx-tui" -ErrorAction SilentlyContinue
if (-not $tuiRunning) {
    Start-Process -FilePath $tuiExe
}

# 6. Salir limpiamente sin dejar ninguna ventana adicional
exit 0
