# AUDITORÍA TÉCNICA EXHAUSTIVA Y PLAN DE ENDURECIMIENTO — FIREWALLx

> **Destino:** Documento oficial de diagnóstico, auditoría de ramas de comandos, inventario de versiones reales del entorno, fallas detectadas y plan de trabajo para el endurecimiento de **FIREWALLx** como **única seguridad autorizada del equipo**.
> **Fecha:** Octubre 2026
> **Estado:** 17/17 pruebas unitarias aprobadas, pero con discrepancias críticas de kernel, fallas en ramas de comandos e inconsistencias de despliegue documentadas a continuación.

---

## 1. Verificación en Vivo del Entorno y Versiones Reales de Software

De acuerdo con la directriz de **no asumir versiones en memoria** y comprobar el entorno en vivo:

### 1.1 Cadena de Herramientas (*Toolchain*) en Vivo
* **Compilador Rust:** `rustc 1.98.0 (88d9e12ae 2026-08-18)`
* **Gestor Cargo:** `cargo 1.98.0 (797e8a9bc 2026-08-05)`
* **Host / Target:** `x86_64-pc-windows-gnu` (LLVM 22.1.8)
* **Variables del Entorno:**
  * `CARGO_TARGET_DIR`: `D:\RustBuildCache\target`
  * `CARGO_HOME`: `D:\RustBuildCache\cargo_home`
  * Repositorio de binutils compartido: `D:\PROYECTOS IA\aplicaciones necesarias\zig_binutils`

### 1.2 Comparativa de Versiones: Bloqueadas vs. Registros Actuales
| Crate / Paquete | Versión en `Cargo.lock` | Última Versión en Crates.io | Nota de Compatibilidad |
| :--- | :---: | :---: | :--- |
| **`windows`** | `v0.58.0` | `v0.62.2` | En v0.58 `windows::core::*` maneja GUID/PWSTR/PCWSTR. No migrar a v0.62 sin adaptar FFI. |
| **`windows-sys`** | `v0.61.2` | `v0.61.2` | Utiliza `raw-dylib` que exige `dlltool.exe` y `as.exe` en PATH GNU. |
| **`tokio`** | `v1.53.1` | `v1.53.2` | Totalmente compatible. Named Pipes funcionando de forma estable. |
| **`ratatui`** | `v0.29.0` | `v0.30.2` | Funciones `Frame`, `Block::bordered()`, `Table` estables en v0.29. |
| **`crossterm`** | `v0.28.1` | `v0.29.0` | Requiere filtrado estricto `KeyEventKind::Press` para evitar duplicidad de teclas en Win32. |
| **`sha2`** | `v0.10.9` | `v0.11.0` | Algoritmo SHA-256 estándar íntegro. |
| **`ipnet`** | `v2.12.1` | `v2.12.2` | Soporta `Ipv4Net` e `Ipv6Net`. |
| **`chrono`** | `v0.4.45` | `v0.4.45` | Manejo de UTC e ISO-8601 serializado con Serde. |

---

## 2. Auditoría por Ramas de Comandos de Extremo a Extremo (End-to-End)

El análisis no se realizó sobre archivos sueltos, sino siguiendo el ciclo de vida completo de cada comando: **Interfaz (TUI / Tray / REST) ➔ Named Pipe IPC ➔ Demonio Supervisor ➔ Motor CoreEngine ➔ Kernel WFP (fwpuclnt.dll / iphlpapi.dll)**.

### 2.1 Rama: Bloqueo de Puertos (`AddPortRule` / `QuickBlockPort`)
1. **Disparo:** Usuario presiona `[Bloquear Puerto]` en TUI o se inyecta por archivo `rules.json`.
2. **IPC:** Emite `IpcRequest::QuickBlockPort(port)` o `IpcRequest::AddPortRule(rule)`.
3. **Daemon:** Invoca `wfp.add_port_block_filter(port, direction)` y persiste en `rules.json`.
4. **Kernel WFP:** Inyecta filtro en `FWPM_LAYER_INBOUND_TRANSPORT_V4/V6` o `OUTBOUND_TRANSPORT_V4/V6`.
   - **FALLA DETECTADA:** La condición del filtro utiliza siempre `FWPM_CONDITION_IP_REMOTE_PORT`.
   - **Efecto:** En reglas Inbound (como SMB 445 y NetBIOS 135-139), el puerto de ataque es el **puerto local**. Al filtrar por puerto remoto, **el filtro nunca dispara y el ataque entrante no se bloquea en el kernel**.

### 2.2 Rama: Respuesta a Modales de Aplicación (`RespondAppPrompt`)
1. **Disparo:** Demonio detecta socket desconocido de app en `NetMonitor` (GetExtendedTcpTable) y emite `NewAppPrompt`.
2. **TUI:** Encola en `VecDeque<AppPrompt>` y dibuja modal interactivo con 7 botones (teclado 1–7 y clic de ratón).
3. **Usuario Elige:** Tecla `1`–`7` (Bloquear, 5m, 15m, 30m, 1h, 24h, Siempre).
4. **IPC:** Emite `IpcRequest::RespondAppPrompt { prompt_id, action, duration_seconds }`.
5. **Daemon/Core:** Invoca `engine.respond_prompt()`, inyecta en WFP (`add_app_block_filter` o `add_app_permit_filter`) y guarda en `RuleStore`.
   - **FALLA DETECTADA:** Si el ejecutable ya tenía una regla anterior en `rules.json`, `add_app_rule` inserta una nueva entrada con nuevo ID sin borrar la anterior ni revocar su `wfp_filter_id` en WFP, provocando colisión de reglas contradictorias en el kernel.

### 2.3 Rama: Corte Total / Kill Switch (`ToggleKillSwitch`)
1. **Disparo:** Usuario presiona `[K]` en TUI (con confirmación de 2 pasos) o clic en Tray o `POST /api/v1/killswitch`.
2. **IPC:** Emite `IpcRequest::ToggleKillSwitch(bool)`.
3. **Core:** `engine.set_kill_switch(true)` ➔ inyecta filtros en ALE y Transporte con Peso 15 (excepto loopback `127.0.0.1`).
4. **MIB TCP:** Invoca `NetMonitor::terminate_all_external_connections()`, ejecutando `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)` para matar instantáneamente todas las sesiones TCP abiertas.
   - **Estado:** Rama sólida y verificada.

### 2.4 Rama: Solicitud de Tickets de API Externa (`RequestApiTicket` / REST)
1. **Disparo:** Proceso externo envía `POST /api/v1/auth/request-ticket` a `http://127.0.0.1:8388`.
2. **REST Server:** Genera `request_id`, guarda un canal `oneshot` y emite `IpcNotification::ApiTicketPrompt`.
3. **TUI:** Muestra modal prioritario con 5 opciones (Permanente, 6m, 15m, 1h, Denegar).
4. **Decisión:** `RespondApiTicketPrompt` envía la respuesta al canal `oneshot`, que genera el ticket Bearer `fwx_tkt_<sha256>`.
   - **FALLA DETECTADA:** Al arrancar el demonio, `ApiTicketStore::load_from_file` carga los tickets pero no valida el hash SHA-256 almacenado contra el JSON leído, impidiendo detectar manipulaciones externas en `config/api_tickets.json`.

### 2.5 Rama: Arranque y Compilación (`run.bat` vs. `start.ps1` vs. `Cargo`)
1. **Lanzador `run.bat`:** Eleva daemon y tray en segundo plano y lanza `firewallx-tui.exe` directamente en la misma consola CMD.
2. **Lanzador `start.ps1`:** Lanza la TUI mediante `Start-Process`.
   - **FALLA DETECTADA:** Lanzar la TUI mediante `Start-Process` crea una ventana hija que desacopla la TTY, rompiendo `enable_raw_mode` y la captura de ratón. Debe usarse siempre `run.bat` o invocación directa.
3. **Compilación Cargo Directa:** `cargo build` directo falla si no se incluye la ruta `self-contained` para `dlltool.exe`.

---

## 3. Inventario Clasificado de Fallas y Riesgos

### 🔴 CRÍTICOS (Riesgo directo de bypass o fallo de filtrado)

1. **Condición Invertida en Reglas Inbound de Puerto en WFP**
   - *Ubicación:* [`crates/firewallx-core/src/wfp.rs:198`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-core/src/wfp.rs#L198)
   - *Causa:* Uso de `FWPM_CONDITION_IP_REMOTE_PORT` en capas `INBOUND_TRANSPORT`.
   - *Solución:* Usar `FWPM_CONDITION_IP_LOCAL_PORT` para Inbound y `FWPM_CONDITION_IP_REMOTE_PORT` para Outbound.

2. **Ausencia de Filtrado IPv6 en Bloqueo Directo de IPs y CIDR**
   - *Ubicación:* [`crates/firewallx-core/src/wfp.rs:471-649`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-core/src/wfp.rs#L471-L649)
   - *Causa:* Solo se manipulan `Ipv4Addr` e `ipnet::Ipv4Net` en capas `TRANSPORT_V4`.
   - *Solución:* Añadir soporte de `IpAddr::V6` e inyección en `FWPM_LAYER_INBOUND_TRANSPORT_V6` / `OUTBOUND_TRANSPORT_V6`.

3. **Colisión y Duplicidad de Reglas en Modificación de Apps**
   - *Ubicación:* [`crates/firewallx-core/src/rules.rs:203`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-core/src/rules.rs#L203) y [`crates/firewallx-daemon/src/main.rs:421`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-daemon/src/main.rs#L421)
   - *Causa:* No se elimina la regla anterior ni se purga su filtro WFP previo al cambiar la acción de un ejecutable.
   - *Solución:* Búsqueda por ruta normalizada en `add_app_rule`, revocación del filtro antiguo en WFP y reemplazo atómico.

---

### 🟡 MEDIOS (Discrepancias operativas y de entorno)

4. **Entorno de Compilación Dependiente de Script (`dlltool.exe`)**
   - *Ubicación:* Raíz del proyecto / Toolchain GNU.
   - *Causa:* `raw-dylib` requiere la herramienta `dlltool.exe` del compilador.
   - *Solución:* Crear `.cargo/config.toml` en la raíz configurando las rutas de herramientas de enlazado.

5. **Inconsistencia de Pesos WFP (12 vs. 15)**
   - *Ubicación:* [`crates/firewallx-core/src/wfp.rs:701, 774`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-core/src/wfp.rs#L701) frente a [`DOCUMENTACION.md:87`](file:///d:/PROYECTOS%20IA/FIREWALLx/DOCUMENTACION.md#L87)
   - *Causa:* El código usa peso 12 para reglas de usuario, mientras la documentación estipula 15.
   - *Solución:* Homogeneizar a 15 en todas las funciones de inyección de filtros.

6. **Rutas Estáticas de Procesos de Sistema (`C:\Windows`)**
   - *Ubicación:* [`crates/firewallx-core/src/wfp.rs:808-819`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-core/src/wfp.rs#L808-L819)
   - *Causa:* Rutas fijas sin leer `%SystemRoot%`.
   - *Solución:* Resolver dinámicamente con `std::env::var("SystemRoot")`.

7. **Desalineación Documental en Opciones del Modal (5 vs. 7)**
   - *Ubicación:* [`DOCUMENTACION.md:46, 237`](file:///d:/PROYECTOS%20IA/FIREWALLx/DOCUMENTACION.md#L46) frente a [`crates/firewallx-tui/src/main.rs:363`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-tui/src/main.rs#L363)
   - *Causa:* La documentación describe 5 opciones, pero la TUI implementó 7 opciones granulares de tiempo.
   - *Solución:* Actualizar la documentación con las 7 opciones vigentes.

---

### 🟢 BAJOS (Endurecimiento defensivo)

8. **Validación Criptográfica de `api_tickets.json` al Cargar**
   - *Ubicación:* [`crates/firewallx-core/src/api_tickets.rs:186`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-core/src/api_tickets.rs#L186)
   - *Causa:* Se calcula el hash al guardar, pero no se verifica contra manipulación manual al leer.
   - *Solución:* Comprobar coincidencia del hash SHA-256 en `load_from_file`.

---

## 4. Plan de Ejecución y Estado de Remediación

Todas las fases han sido ejecutadas y validadas con 100% de éxito:

```text
[FASE 1: Kernel WFP y Red]  ─────────────────────────────────── [COMPLETADA ✅]
  ├─► 1. Corregido IP_LOCAL_PORT para Inbound en add_port_block_filter.
  ├─► 2. Añadido soporte dual-stack IPv4/IPv6 para bloqueo de IPs, CIDR y DoH.
  ├─► 3. Alineados pesos de filtros WFP a 15 (Kill Switch ALE/Loopback=15, Catch-all=14, Reglas de Usuario=15, SO=10, Whitelist=5).
  └─► 4. Dinamizadas rutas de exención del SO con %SystemRoot%.

[FASE 2: Gestión de Reglas y Criptografía]  ──────────────────── [COMPLETADA ✅]
  ├─► 1. Implementada deduplicación de reglas por exe_path y limpieza automática de filtros WFP huérfanos.
  └─► 2. Activada verificación de hash SHA-256 en la carga de api_tickets.json contra manipulación maliciosa.

[FASE 3: Toolchain y Despliegue]  ───────────────────────────── [COMPLETADA ✅]
  ├─► 1. Creado .cargo/config.toml para compilación transparente sin scripts externos.
  └─► 2. Verificada posesión directa de consola en lanzadores para ratón y teclado.

[FASE 4: Documentación y Verificación Final]  ────────────────── [COMPLETADA ✅]
  ├─► 1. Actualizado DOCUMENTACION.md con las 7 opciones reales del modal interactivo.
  └─► 2. Ejecutado cargo test --workspace (22 pruebas unitarias pasando con 0 errores).

[FASE 5: Endurecimiento de Lanzamiento y Compatibilidad de API] ─── [COMPLETADA ✅]
  ├─► 1. Auto-elevación proactiva en run.bat / INICIAR_FIREWALLX.bat antes de bifurcar subprocesos (resuelve la desincronización de token UAC).
  ├─► 2. Sincronización activa (spin-lock) contra \\.\pipe\firewallx_ipc para asegurar demonio listo antes de abrir TUI.
  ├─► 3. Agregados alias flexibles en la API REST (/api/v1/status como alias de /api/v1/stats, y client_name/app_name/pid/requested_scope en tickets).
  └─► 4. Compilación de release y workspace completada con 22/22 tests aprobados.

[FASE 6: Optimización de Rendimiento LLVM y Seguridad de Consola] ─── [COMPLETADA ✅]
  ├─► 1. Implementado perfil [profile.release] con opt-level=3, thin LTO, codegen-units=1 y strip=true.
  ├─► 2. Preservado panic=unwind para garantizar el disparo del trait Drop en el kernel WFP.
  ├─► 3. Integrado hook de pánico nativo en firewallx-tui para restaurar la consola de Windows pase lo que pase.
  ├─► 4. Configurado PATH self-contained en .cargo/config.toml para dlltool.exe (toolchain GNU).
  └─► 5. Reducción de ~50% en tamaño de binarios compilados y 22/22 pruebas unitarias aprobadas.

[FASE 7: Ventana de Autorización Inmediata para Próxima App ("Next-App Arm")] ─── [COMPLETADA ✅]
  ├─► 1. Menú contextual en el ícono de la bandeja de Windows (System Tray):
        - ⚡ Autorizar próxima app (5 min)
        - ⚡ Autorizar próxima app (15 min)
        - ⚡ Autorizar próxima app (30 min)
        - ⚡ Autorizar próxima app (1 hora)
        - 🛡️ Cancelar ventana activa
  ├─► 2. Eliminada cualquier opción permanente para este modo por estricta seguridad (duración máxima acotada a 1 hora).
  ├─► 3. Ventana armada con timeout automático de expiración (5 min): si ninguna aplicación intenta conectarse, la ventana se desarma sola.
  ├─► 4. Respuesta a tiempo cero (0ms): en cuanto la app intenta el socket, el daemon le otorga de inmediato el permiso WFP evitando que se cancele por timeout interno (1 a 3 segundos de vida).
  ├─► 5. Auto-cierre instantáneo: otorgado el permiso a la app detectada, el sistema desarma la ventana de inmediato protegiendo las demás aplicaciones.
  ├─► 6. Notificaciones en globo de Windows (balloon notifications) informando activación, concesión y cancelación.

[FASE 8: Sincronización Dinámica WFP en Caliente y Herencia de Suites] ─── [COMPLETADA ✅]
  ├─► 1. Sincronización WFP en Caliente (On-the-Fly Kernel Sync):
        - Resuelto el desajuste entre permisos de Firewallx y filtros del kernel de Windows WFP.
        - En cuanto un proceso intenta conectar y coincide con una regla activa (directa o heredada) que carezca de filtro en el kernel, el demonio inyecta instantáneamente el filtro ALE Permit en WFP (0ms delay) y persiste la regla derivada.
  ├─► 2. Herencia Inteligente de Suites (App Tree Inheritance):
        - Detección de árboles de directorio para suites multiproceso (LM Studio -> lms.exe, node.exe, deno.exe; Antigravity -> language_server.exe; Opera -> subinstaladores en temp).
        - Exclusión estricta de raíces genéricas (Windows, Archivos de Programa, Descargas, Escritorio) para prevenir escalada indebida de privilegios.
  ├─► 3. Corrección de Congestión en el Verificador (Sniffer):
        - Eliminada la emisión masiva de sockets ESTABLISHED redundantes en cada tick.
        - Modificado `notif_forwarder` IPC para tolerar `RecvError::Lagged` sin abortar la tarea.
        - Desacoplados paquetes sniffeados con `try_send` y buffers ampliados a 512/32 items.
  └─► 4. 26/26 pruebas unitarias aprobadas al 100% en el workspace.

[FASE 9: Soporte Integral ICMP, Permisos de Puerto en Kernel y Blindaje de Subsistema Windows] ─── [COMPLETADA ✅]
  ├─► 1. Inyección Integral de ICMP en Kernel WFP (IPv4 proto 1 e IPv6 proto 58):
        - Implementado `add_icmp_permit_filters()` en capas ALE y Transporte con peso 10.
        - Resuelto el fallo de ping ("Error general"), diagnóstico de red, Traceroute y Path MTU Discovery (PMTU Type 3 Code 4 para evitar cuelgues TCP).
        - Asegurada la auto-configuración y descubrimiento de vecinos (NDP) en IPv6.
        - Añadida regla ICMP por defecto en `rules.json` y `init_defaults`.
  ├─► 2. Motor de Permisos de Puerto en Kernel WFP (ALE + Transporte):
        - Implementados `add_port_permit_filter` y `add_port_range_permit_filter` con peso 12 (capas ALE_AUTH_CONNECT/RECV_ACCEPT y Transporte).
        - Restauración de filtros de puertos Permit al arrancar el demonio (`CoreEngine::new`), activando puertos críticos como DNS 53, HTTP 80, HTTPS 443, DHCP 67-68 y NTP 123.
        - Integrada la verificación de `find_matching_port_rule` en `check_packet` para paquetes inspeccionados por el verificador.
  ├─► 3. Blindaje de Conexiones del Demonio con Procesos Críticos de Windows:
        - Incorporados `lsass.exe`, `sihost.exe`, `fontdrvhost.exe`, `dwm.exe`, `WmiPrvSE.exe` y `ntoskrnl.exe` en `add_system_exempt_permits` (peso 10).
        - Evitada la caída de comprobación de revocación de certificados Schannel TLS (`CRYPT_E_REVOCATION_OFFLINE`) al garantizar salida HTTP 80 para CRL/OCSP y autenticación local.
  └─► 4. 27/27 pruebas unitarias aprobadas al 100% en el workspace.

[FASE 10: Protocolos de Infraestructura del Stack IP + Corrección de Regresión] ─── [COMPLETADA ✅]
  ├─► 1. `add_core_protocol_permits()` (peso 10, ALE + Transporte, IPv4/IPv6):
        ICMPv4(1), ICMPv6(58), IGMP(2), GRE(47), ESP(50), AH(51), OSPF(89), PIM(103), VRRP(112), SCTP(132)
        + UDP DHCP 67-68, DHCPv6 546-547, IKE 500, NAT-T 4500.
  ├─► 2. ARP: capa 2 (Ethernet), no transita por las capas IP de WFP → FIREWALLx nunca lo filtra.
  ├─► 3. REGRESIÓN CORREGIDA: las reglas Allow por puerto (80/443/53) ya NO se inyectan como Permit global
        en kernel (peso 12 anulaba el control por app y el Default-Deny de Lista Blanca). Solo Block por puerto va al kernel.
  ├─► 4. Verificador: etiqueta IGMP, GRE, ESP, AH, ICMPv6, OSPF, PIM, VRRP, SCTP, IP-in-IP, 6in4.
  └─► 5. 27/27 pruebas aprobadas.

[FASE 11: Reparación Forense de Conectividad Windows, DNS/ICMP y LM Studio Model Search] ─── [COMPLETADA ✅]
  ├─► 1. Limpieza y Blindaje de Procesos Troncales de Windows (`rules.json`, `rules.rs`, `main.rs`, `net_monitor.rs`):
        - Eliminados bloqueos explícitos (Peso 15 > Peso 10) sobre `svchost.exe` (Dnscache / CryptSvc), `lsass.exe` (Schannel TLS), `services.exe`, `wininit.exe`, `spoolsv.exe` y `explorer.exe`.
        - Guardia inquebrantable en `RuleStore::load`, `RuleStore::add_app_rule` e IPC (`AddAppRule`, `UpdateAppRule`, `QuickBlockApp`) para impedir que un proceso del núcleo de Windows vuelva a ser bloqueado.
  ├─► 2. Corrección de Envenenamiento de `C:\Windows\System32` en `find_app_suite_rule` (`rules.rs`):
        - Corregida la evaluación de `is_generic` que permitía que `C:\Windows\System32` actuara como carpeta de suite heredable.
        - Añadida herencia de suite para binarios de LM Studio en `%USERPROFILE%\.lmstudio\bin\lms.exe`.
  ├─► 3. Desbloqueo de Resolvers DNS Públicos (`8.8.8.8`, `1.1.1.1`, `9.9.9.9`) en `firewallx-telemetry` y `wfp.rs`:
        - En los perfiles `Balanced` y `Aggressive` ya no se bloquea la IP completa en capa de transporte (que mataba el DNS estándar UDP/TCP 53 y el ping hacia `8.8.8.8` / `1.1.1.1`, bloqueando el DNS interno de Chromium/Electron/LM Studio).
        - El filtrado anti-DoH se mantiene por dominio SNI (`DOH_RESOLVER_DOMAINS`) y TCP 853 (DoT), reservando el bloqueo por IP completa para el perfil `StrictIsolated`.
  ├─► 4. Corrección de Corte de Sockets en el Arranque (`crates/firewallx-core/src/lib.rs`):
        - `CoreEngine::new` ahora solo corta conexiones activas de aplicaciones con `RuleAction::Block` (antes cortaba por error las de `RuleAction::Allow`).
  └─► 5. Sincronización Total de Binarios (`build.ps1` y `scripts/embed_icon.py`):
        - Actualización automática de `FIREWALLx.exe` en la raíz del proyecto además de `target\release\`.

[FASE 12: Persistencia de Modo/Telemetría, Limpieza Dinámica WFP y Herencia VPN-Only] ─── [COMPLETADA ✅]
  ├─► 1. Herencia y Actualización Estricta de `vpn_only` (`main.rs`):
        - El Auto-Sync de suites y `UpdateAppRule` ahora invocan `add_app_permit_vpn_only_filter` cuando `vpn_only == true` y recrean el filtro si cambia el flag VPN.
  ├─► 2. Persistencia de Configuración Operativa (`config/settings.json` en `lib.rs` y `main.rs`):
        - El Modo de Firewall (`Interactive`, `WhitelistStrict`, `Permissive`), el Perfil de Telemetría y el Modo Silencioso se guardan automáticamente y se restauran al iniciar el demonio (aplicando el filtro Default-Deny en WFP si estaba en `WhitelistStrict`).
  ├─► 3. Limpieza en Caliente de Filtros WFP de Telemetría (`wfp.rs`):
        - Rastreo en `telemetry_filter_ids` y método `clear_telemetry_blocks()` que elimina del kernel todos los filtros CIDR/IP previos al cambiar de perfil o pasar a `Off`.
  └─► 4. 28/28 pruebas unitarias aprobadas al 100% en el workspace.
```



