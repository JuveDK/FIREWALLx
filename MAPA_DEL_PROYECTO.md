# MAPA DEL PROYECTO — FIREWALLx (Atlas Arquitectónico Integral)

> **Propósito:** Este documento es la **carta topográfica y estructural** del sistema **FIREWALLx**. No es una bitácora lineal de tareas pasadas, sino el plano general que describe la anatomía de componentes, topología de datos, jerarquías de ejecución, flujos de tráfico y garantías de seguridad vigentes en toda la solución.

---

## 1. Topología General de Componentes y Límites de Confianza

```text
                                 [ USUARIO / OPERADOR ]
                                     │               │
                     (Doble clic / Menú)      (Teclado + Ratón 100%)
                                     ▼               ▼
                        ┌──────────────────┐   ┌────────────────────────┐
                        │  firewallx-tray  │   │      firewallx-tui     │
                        │ (Bandeja Win32)  │   │   (Terminal Ratatui)   │
                        └────────┬─────────┘   └───────────┬────────────┘
                                 │                         │
                                 │     Named Pipe IPC      │
                                 │ (\\.\pipe\firewallx_ipc)│
                                 │ (BE Framing + Multiplex)│
                                 ▼                         ▼
            ┌───────────────────────────────────────────────────────────────┐
            │               firewallx-daemon (Servicio Central)             │
            │                                                               │
            │  ┌───────────────────────┐         ┌───────────────────────┐  │
            │  │  Servidor REST Local  │         │   Auditor en Vivo     │  │
            │  │ (127.0.0.1:8388 HTTP) │         │ (Sockets + LOLBins)   │  │
            │  │  Tickets Criptográficos│         │  (iphlpapi.dll MIB)   │  │
            │  └───────────────────────┘         └───────────────────────┘  │
            │                                                               │
            │  ┌─────────────────────────────────────────────────────────┐  │
            │  │              CoreEngine (firewallx-core)                │  │
            │  │  ├─ RuleStore (rules.json - Apps, IPs, Puertos, SIDs)   │  │
            │  │  ├─ ApiTicketStore (api_tickets.json - Bearer tokens)   │  │
            │  │  ├─ TelemetryShield (firewallx-telemetry)               │  │
            │  │  ├─ PacketSniffer (firewallx-sniffer - L7 DNS/TLS/QUIC) │  │
            │  │  └─ PersistedStats (config/stats.json - Ciclo 30s)      │  │
            │  └────────────────────────┬────────────────────────────────┘  │
            └───────────────────────────┼───────────────────────────────────┘
                                        │
                         Llamadas FFI nativas (fwpuclnt.dll)
                                        ▼
    ═════════════════════════════════════════════════════════════════════════════
                       KERNEL DE WINDOWS 11 (WFP Engine)
         Subcapa FIREWALLX_SUBLAYER_GUID (Peso 0xFFFF - Máxima Prioridad)
    ═════════════════════════════════════════════════════════════════════════════
         [ Peso 20 ]  Kill Switch (Bloqueo total IPv4/IPv6 excepto Loopback)
         [ Peso 15 ]  Reglas explícitas de usuario (Bloqueo / Permiso en 4 capas ALE)
         [ Peso 10 ]  Exenciones críticas del SO (svchost, explorer, services)
         [ Peso  5 ]  Default-Deny Catch-All (Lista blanca real para apps huérfanas)
    ═════════════════════════════════════════════════════════════════════════════
```

---

## 2. Mapa por Crates y Responsabilidades Funcionales

| Crate | Binario / Lib | Rol Principal en el Ecosistema | Componentes Internos Clave |
| :--- | :--- | :--- | :--- |
| [`firewallx-launcher`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-launcher) | `FIREWALLx.exe` | Lanzador maestro con UAC elevation, validación de componentes y arranque coordinado. | Elevación por token, spin-lock Named Pipe, arranque de TUI y demonio. |
| [`firewallx-core`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-core) | Librería de Dominio | Núcleo de control de firewall, integración FFI con WFP, auditor de sockets y gestión de reglas. | `WfpEngine`, `RuleStore`, `NetMonitor`, `ApiTicketStore`, `CoreEngine`. |
| [`firewallx-daemon`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-daemon) | `firewallx-daemon.exe` | Proceso servicio supervisor, servidor Named Pipe IPC, servidor REST local y temporizadores. | `main.rs`, `rest_server.rs`, bucle de auditoría periódica (500ms), ticker de auto-expiración (1s), persistencia `pending_prompts`. |
| [`firewallx-tui`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-tui) | `firewallx-tui.exe` | Interfaz interactiva de consola enriquecida con soporte de ratón nativo y cola de modales. | `app.rs` (estado y `VecDeque`), `ui.rs` (render y `NetworkScope`), `mouse.rs` (hit-testing de áreas), actor IPC. |
| [`firewallx-tray`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-tray) | `firewallx-tray.exe` | Centinela de escritorio en área de notificación Win32 (al lado del reloj) sin ventana de consola. | Bucle Win32 puro, menú contextual dinámico, listener de eventos IPC, disparador de consola TUI. |
| [`firewallx-sniffer`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-sniffer) | Librería | Auditor pasivo e inspector profundo de protocolos L3/L4 y L7 bajo demanda (0% CPU en reposo). | Parsers para IPv4/IPv6, TCP, UDP, DNS (53), TLS SNI (443) y HTTP/3 QUIC Initial (443). |
| [`firewallx-telemetry`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-telemetry) | Librería | Base de conocimiento de telemetría de Windows 11, Service SIDs, CIDRs Azure y evasión DoH/DoT. | Perfiles (`Balanced`, `Aggressive`, `TotalIsolation`, `Disabled`), catálogos de endpoints y resolutores. |
| [`firewallx-ipc`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-ipc) | Librería | Tipos de datos compartidos y transporte de bajo nivel con Named Pipes. | `NetworkScope` (`Loopback`, `LocalNetwork`, `Internet`), `IpcRequest`, `IpcResponse`, `IpcNotification`, `IpcServerMessage`. |

---

## 3. Matriz de Flujos de Tráfico y Datos

### 3.1 Flujo de Conexión de una Nueva Aplicación (Modo Interactivo / Whitelist)
```text
[ Aplicación Inicia Socket ]
              │
              ▼
   (Kernel WFP - Capas ALE)
              │
   ¿Tiene regla explícita?
       ├── SÍ (Permit peso 15) ──► Tráfico Concedido en microsegundos
       ├── SÍ (Block peso 15)  ──► Tráfico Descartado inmediatamente
       └── NO (Sin regla)
              │
              ├─► Modo Interactivo: Demonio detecta socket en NetMonitor de inmediato
              ├─► Modo WhitelistStrict: Tráfico bloqueado por Default-Deny (Peso 5) en Kernel
              │
              └─► Demonio: NetMonitor detecta nuevo socket (TCP/UDP)
                      ├─► Clasifica procedencia: UserManual (👤), BackgroundAuto (⚙️) o Suspicious (⚠️)
                      ├─► Si puerto coincide con regla Allow (ej. 80/443) y no es sospechosa:
                      │       ├─► Registra automáticamente con [⚡ Auto-Pto: XXXX]
                      │       └─► Concede acceso WFP y emite notificación a TUI y Tray
                      ├─► Si es Sospechosa o no está en rango de puerto permitido:
                      │       └─► Crea AppPrompt y lo emite vía IPC a clientes
                      ▼
              [ TUI Interfaz ]
                      │
                      ├─► Encola en VecDeque<AppPrompt> (Muestra contador "N pendientes")
                      ├─► Usuario elige opción ([1] Bloquear, [2] 5m, [3] 1h, [4] Siempre)
                      ▼
              [ Demonio / CoreEngine ]
                      │
                      ├─► Actualiza RuleStore (guarda en config/rules.json)
                      └─► Inyecta filtros en las 4 capas ALE de WFP registrando
                          todos los IDs en el mapa de desinstalación limpia
```

### 3.2 Flujo del Verificador Pasivo (Sniffer bajo demanda)
```text
[ Botón Verificador [ON] en TUI ]
              │
              ▼
     (IPC: ToggleSniffer)
              │
              ▼
    [ Hilo Sniffer Despierta ]
              │
              ├─► Decodifica tramas crudas (L3: IPv4/IPv6, L4: TCP/UDP)
              ├─► Inspección L7:
              │       ├─ Puerto 53  ──► Parser DNS (Query Hostname)
              │       ├─ Puerto 443 ──► Parser TLS ClientHello (SNI)
              │       └─ UDP 443    ──► Parser QUIC (HTTP/3 Initial SNI)
              ├─► Asocia PID local y ejecutable responsable
              ├─► Si el destino coincide con telemetría ──► Marca paquete en rojo
              ▼
    [ Difusión a TUI vía canal broadcast IPC ]
              │
              └─► Se visualiza en tabla interactiva con hexdump y opción de bloqueo en 1-clic
```

---

## 4. Jerarquía y Mecánica del Motor WFP en Kernel

El kernel de Windows evalúa las reglas respetando estrictamente el orden de subcapas y pesos decrecientes:

```text
SUBCAPA FIREWALLx (GUID: 0x3e1d6c84_92bf_41c0_bc57_a82441983e20, Peso 0xFFFF)
 │
 ├── [PESO 20] KILL SWITCH (Pánico Global)
 │       └─ Bloquea todo transporte entrante y saliente excepto Loopback (127.0.0.1).
 │          Prevalece incluso sobre cualquier permiso previo.
 │
 ├── [PESO 15] REGLAS EXPLÍCITAS DE USUARIO / SISTEMA
 │       ├─ Bloqueo o Permiso por Aplicación (4 capas ALE simultáneas: Connect/Accept IPv4/IPv6).
 │       ├─ Bloqueo por IP fija o Subred CIDR (Pools Azure / Telemetría).
 │       ├─ Bloqueo por Puerto TCP/UDP (Inbound / Outbound / Both).
 │       └─ Bloqueo de Evasión DNS (DoT puerto 853 e IPs de DoH públicas).
 │
 ├── [PESO 10] EXENCIONES DE SUPERVIVENCIA DEL SISTEMA OPERATIVO
 │       └─ Permisos ALE automáticos para binarios vitales (svchost, services, smss,
 │          csrss, wininit, spoolsv, winlogon, RuntimeBroker, explorer, SearchIndexer).
 │
 └── [PESO  5] MODO WHITELIST REAL (Default-Deny)
         └─ Filtro catch-all universal sin condiciones en las 4 capas ALE.
            Cualquier proceso desconocido que no posea un permiso explícito de peso 15
            es bloqueado a nivel de kernel.
```

### Gestión de Identificadores Múltiples (Multi-Layer Tracking)
Cada regla de aplicación o puerto abarca de 2 a 4 capas de red distintas en WFP (IPv4 e IPv6, Connect y Recv/Accept). El motor `WfpEngine` almacena una tabla hash sincronizada `rule_filters: Mutex<HashMap<u64, Vec<u64>>>` vinculando el identificador maestro de la regla con todos los filtros de kernel hijos. La revocación o expiración de una regla elimina atómicamente la totalidad de los filtros asociados, erradicando filtros huérfanos.

---

## 5. Esquema de Datos y Persistencia Local

```text
d:\PROYECTOS IA\FIREWALLx\
 ├── AUDITORIA_Y_FALLAS.md    # Registro exhaustivo de fallas de kernel y plan de endurecimiento
 ├── config/
 │    ├── rules.json          # Reglas persistidas de aplicaciones, puertos, IPs y Service SIDs
 │    │                       #   - Expiración temporal (expires_at ISO-8601)
 │    │                       #   - Hash de integridad binaria (SHA-256)
 │    │                       #   - Enlace a identificador WFP activo de sesión
 │    │
 │    ├── stats.json          # Contadores globales acumulados (auto-guardados cada 30s)
 │    │                       #   - total_inspected, total_allowed, total_blocked, telemetry_blocked
 │    │
 │    └── api_tickets.json    # Tokens de autenticación Bearer emitidos para clientes REST externos
 │                            #   - Permisos/Scopes (ReadOnly, RuleManagement, FullControl)
 │                            #   - Duración (Permanente, 6 min, 15 min, 1 hora)
```

---

## 6. Canales de Control y Experiencia de Usuario

### 6.1 Consola Interactiva TUI (`firewallx-tui`)
* **Acceso y Navegación:** Pestañas `[1] Dashboard`, `[2] Verificador`, `[3] Reglas Apps`, `[4] Reglas Puertos`, `[5] Telemetría`, `[6] Conexiones`.
* **Soporte de Ratón:** Clic en pestañas, selección de registros en tablas, scroll en listas y accionamiento de botones de acción rápida.
* **Cola No Bloqueante de Modales:** Las alertas entrantes no se solapan ni se pierden; se atienden secuencialmente o se posponen con `Esc`.

### 6.2 Centinela en Bandeja del Sistema (`firewallx-tray`)
* **Ubicación:** Notificación nativa junto al reloj del sistema.
* **Funciones:** Doble clic para abrir/enfocar la TUI; menú secundario con alternador instantáneo de Kill Switch, Modo Silencioso, comprobación de estado de subcapa WFP y apagado ordenado.

### 6.3 Interfaz Programática REST (`http://127.0.0.1:8388`)
* **Seguridad:** Requiere ticket Bearer aprobado interactivamente por el usuario en la TUI.
* **Operaciones:** Consulta de telemetría y estadísticas, auditoría de reglas, inyección remota de bloqueos de IP y mando de Kill Switch.

---

## 7. Directrices de Arranque y Despliegue

```text
[ INICIAR_FIREWALLX.bat / run.bat ] (Ejecutar como Administrador)
       │
       ├─► 1. Comprueba privilegios elevados requeridos por FwpmEngineOpen0.
       ├─► 2. Valida binarios optimizados en target/release/ (asiste compilación si faltan).
       ├─► 3. Arranca firewallx-daemon.exe en segundo plano sin ventana.
       ├─► 4. Arranca firewallx-tray.exe en segundo plano con icono en bandeja.
       ├─► 5. Espera sincronización del Named Pipe IPC.
       └─► 6. Ejecuta firewallx-tui.exe directamente en la consola principal
              garantizando posesión de TTY para raw_mode y captura 100% de ratón.
```



