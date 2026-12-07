# Script de compilacion y empaquetado de FIREWALLx con icono
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   Compilando FIREWALLx Release con Icono de Identidad       " -ForegroundColor Yellow
Write-Host "============================================================" -ForegroundColor Cyan

# 1. Asegurar ruta de ensamblador para dlltool
$env:PATH = "D:\.rustup\toolchains\stable-x86_64-pc-windows-gnu\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained;$env:PATH"

# 2. Compilar binarios de produccion
Write-Host "[1/3] Compilando crates en modo release..." -ForegroundColor Green
cargo build --release
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Fallo la compilacion de cargo." -ForegroundColor Red
    exit 1
}

# 2.1 Sincronizar binarios al target local si CARGO_TARGET_DIR apunta a otra unidad/directorio
$localRelease = Join-Path $PSScriptRoot "target\release"
if (-not (Test-Path $localRelease)) {
    New-Item -ItemType Directory -Path $localRelease -Force | Out-Null
}
if ($env:CARGO_TARGET_DIR) {
    $cacheRelease = Join-Path $env:CARGO_TARGET_DIR "release"
    if (Test-Path $cacheRelease) {
        Get-ChildItem -Path $cacheRelease -Filter "firewallx-*.exe" | ForEach-Object {
            Copy-Item -Path $_.FullName -Destination $localRelease -Force
        }
    }
}

# 2.2 Sincronizar el lanzador principal FIREWALLx.exe en la raiz y en target\release
$launcherBin = Join-Path $localRelease "firewallx-launcher.exe"
if (Test-Path $launcherBin) {
    Copy-Item -Path $launcherBin -Destination (Join-Path $PSScriptRoot "FIREWALLx.exe") -Force
    Copy-Item -Path $launcherBin -Destination (Join-Path $localRelease "FIREWALLx.exe") -Force
}

# 3. Incrustar icono en los ejecutables PE
Write-Host "[2/3] Incrustando icono en ejecutables PE..." -ForegroundColor Green
if (Get-Command python -ErrorAction SilentlyContinue) {
    python scripts\embed_icon.py
} else {
    Write-Host "[AVISO] Python no detectado para incrustar icono automaticamente." -ForegroundColor Yellow
}

Write-Host "[3/3] Listo. Binarios disponibles con icono en target\release" -ForegroundColor Cyan

