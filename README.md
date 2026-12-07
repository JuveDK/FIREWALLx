# 🔥 FIREWALLx

Firewall interactivo y monitor de tráfico de red para **Windows 11**, desarrollado 100% en **Rust** sobre la API nativa de **Windows Filtering Platform (WFP)**.

Diseñado bajo el principio de **cero confianza y cero interferencia de Windows**: opera en una subcapa WFP con peso máximo de kernel (`0xFFFF`), evaluando y bloqueando tráfico antes de que el firewall nativo (`MpsSvc`) o las excepciones internas del sistema puedan intervenir.

![FIREWALLx Dashboard](assets/screenshot-dashboard.jpg)

---

## ✨ Características Principales

- **Subcapa WFP de Máxima Prioridad (`0xFFFF`)**: Jerarquía explícita de filtros en kernel:
  - `Peso 20`: **Kill Switch** instantáneo (corta todo el tráfico IPv4/IPv6 excepto loopback).
  - `Peso 15`: Reglas explícitas de usuario (Permitir / Bloquear en 4 capas ALE y transporte).
  - `Peso 10`: Exenciones críticas del SO (`svchost`, `explorer`, `services`, etc.).
  - `Peso 5`: **Default-Deny** en modo *WhitelistStrict*.
- **Interfaz TUI 100% interactiva con Ratón y Teclado**: Construida con `ratatui` + `crossterm`, con pestañas (`Dashboard`, `Verificador`, `Reglas Apps`, `Reglas Puertos`, `Telemetría`, `Conexiones Activas`), cola de modales interactivos y acciones en 1 clic.
- **Verificador Profundo de Paquetes (Bajo Demanda)**: 0% de CPU en reposo; al activarse decodifica IPv4/IPv6, TCP/UDP, **DNS**, **TLS SNI** y **QUIC Initial (HTTP/3)** con volcado hexadecimal/ASCII.
- **Escudo Anti-Telemetría y Anti-DoH/DoT**: Bloqueo por **Service SID** (aislando servicios dentro de `svchost.exe` como `NT SERVICE\DiagTrack`), CIDRs de telemetría, puerto DoT (`853`) y endpoints DoH públicos.
- **Integridad por Hash SHA-256**: Cada regla de aplicación valida el hash del ejecutable en disco para evitar suplantaciones.
- **Reglas Temporales y Alcance de Red**: Autorizaciones de `5m`, `15m`, `30m`, `1h`, `24h` o permanentes, con clasificación visual de alcance (`Loopback`, `LAN Privada`, `Internet Pública`).
- **Centinela en Bandeja + Inicio Zero-UAC**: `firewallx-tray` en el área de notificación Win32 y registro automático en el Programador de Tareas (`HighestAvailable`).

---

## 🏗️ Arquitectura del Workspace

| Crate | Rol |
| :--- | :--- |
| `firewallx-launcher` | Lanzador maestro (`FIREWALLx.exe`) con elevación UAC y arranque coordinado |
| `firewallx-daemon` | Servicio central, servidor Named Pipe IPC (`\\.\pipe\firewallx_ipc`) y REST local (`127.0.0.1:8388`) |
| `firewallx-core` | Motor WFP (`fwpuclnt.dll`), almacén de reglas, auditor de sockets (`iphlpapi.dll`) y SHA-256 |
| `firewallx-tui` | Interfaz de consola interactiva con soporte completo de ratón |
| `firewallx-tray` | Centinela en bandeja del sistema Win32 sin ventana de consola |
| `firewallx-sniffer` | Parsers L3/L4 y L7 (DNS, TLS SNI, QUIC) bajo demanda |
| `firewallx-telemetry` | Catálogos de telemetría de Windows 11, Service SIDs y endpoints DoH |
| `firewallx-ipc` | Protocolo y transporte Named Pipes compartido |

---

## 🚀 Compilación y Uso

### Requisitos
- **Windows 11** (x64)
- **Rust** (toolchain MSVC estable)
- Privilegios de **Administrador** (requeridos por WFP)

### Compilar desde el código fuente
```powershell
# Compilar todo el workspace en modo release
cargo build --workspace --release
```
O usando el script de construcción incluido:
```powershell
.\build.ps1
```

### Ejecución
- **Inicio rápido**: Ejecuta `FIREWALLx.exe` o `run.bat` / `INICIAR_FIREWALLX.bat`.
- **Inicio automático con Windows (Zero-UAC)**: Ejecuta `CONFIGURAR_INICIO_AUTOMATICO.bat` como Administrador para registrar la tarea `FIREWALLx_Autostart`.

---

## 📚 Documentación Adicional

- [DOCUMENTACION.md](DOCUMENTACION.md) — Especificación técnica completa del sistema.
- [MANUAL_DE_USUARIO_TUI.md](MANUAL_DE_USUARIO_TUI.md) — Guía de uso de la interfaz TUI y atajos.
- [MAPA_DEL_PROYECTO.md](MAPA_DEL_PROYECTO.md) — Atlas arquitectónico y flujos de datos.

---

## 👤 Autor

**Juvenal Hernández Córdova (JDK / JDKime)**

## 📄 Licencia

Este proyecto está licenciado bajo **GNU General Public License v3.0 (GPL-3.0)** — consulta el archivo [LICENSE](LICENSE) para más detalles.
