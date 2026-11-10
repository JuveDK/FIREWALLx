# FIREWALLx — Documentación Técnica del Sistema

## 1. Visión General y Principio Fundamental
**FIREWALLx** es un firewall interactivo y monitor de tráfico de red para **Windows 11**, desarrollado íntegramente en **Rust** (100%), concebido para **reemplazar y subordinar por completo al firewall de fábrica de Windows** (`MpsSvc`) y aniquilar la telemetría interna y conexiones ocultas del sistema operativo.

### ⚠️ Principio Inquebrantable: Cero Confianza y Cero Interferencia de Windows
1. **Windows NO tiene la última palabra ni derecho a réplica:** Microsoft suele crear excepciones ocultas y regenerar reglas en segundo plano con cada actualización. FIREWALLx opera en una **subcapa WFP con peso `0xFFFF` (máxima prioridad de kernel)**. Si FIREWALLx decide bloquear un paquete, el paquete muere; Windows no puede perdonarlo ni eludirlo.
2. **Bloqueo por Destino Físico (IPs y SNI), no por lo que Windows dice ser:** Windows camufla su telemetría asignándola a procesos aparentemente intocables como `System`, `NT Kernel` o instancias genéricas de `svchost.exe`. FIREWALLx inspecciona el **destino físico (IP, CIDR y SNI TLS en el handshake)**: si el destino pertenece a la red de recolección de datos de Microsoft, se bloquea sin importar qué nombre de proceso intente disfrazarlo.
3. **Auditoría Independiente a Nivel de Controlador de Red:** El verificador de paquetes (sniffer) lee directamente los bytes que van hacia la tarjeta de red en crudo, sin preguntarle al sistema operativo, haciendo imposible que Windows esconda tráfico del núcleo.

---

## 2. Diagnóstico: El Problema de la Telemetría en Windows 11

### 2.1 ¿Por qué el Firewall de Windows no la detiene?
El firewall integrado de Windows opera como una interfaz sobre WFP, pero:
* **Excepciones hardcodeadas:** Microsoft incorpora subcapas con reglas internas privilegiadas para componentes como `DiagTrack` (Experiencias del usuario conectado y telemetría), `WerSvc` (Informe de errores), telemetría de Cortana/Copilot y comprobaciones de red NCSI (`msftconnecttest.com`).
* **Restauración en actualizaciones:** Cualquier actualización mensual (`Windows Update`) sobrescribe las políticas y reactiva reglas de fábrica.
* **Canales DNS sobre HTTPS (DoH) e IPs directas:** Múltiples servicios de Windows 11 no resuelven nombres por servidores DNS locales ni respetan el archivo `hosts`; dirigen tráfico cifrado directamente a direcciones IP de Azure / clusters de telemetría.

### 2.2 La Solución de FIREWALLx
* **Subcapa WFP de Máxima Prioridad (`0xFFFF`):** Los filtros de FIREWALLx se evalúan **antes** de que el tráfico llegue al firewall nativo o a los servicios internos de Windows.
* **Inspección L7 (SNI / DNS):** Identificación del destino real de las conexiones TLS incluso en el puerto 443 a través del análisis de cabeceras *ClientHello* (SNI).
* **Control interactivo por aplicación (ALE):** Detección a nivel de socket mediante las capas `ALE_AUTH_CONNECT` y `ALE_AUTH_RECV_ACCEPT`, asociando cada conexión con la ruta exacta del ejecutable (`.exe`) y su identificador de proceso (PID).
* **Modo Whitelist con Default-Deny en Kernel:** Todo el tráfico de aplicaciones sin una regla explícita es bloqueado en WFP (no solo en la TUI) mediante un filtro catch-all de peso 5 en las 4 capas ALE.

---

## 3. Justificación Tecnológica: ¿Por qué 100% Rust?

1. **Rendimiento C/C++ sin Garbage Collector:** Latencia cero en el procesamiento de paquetes y evaluación de reglas en tiempo real.
2. **Seguridad en Memoria (*Memory Safety*):** Previene vulnerabilidades clásicas de firewalls (desbordamientos de búfer, use-after-free, condiciones de carrera en sockets).
3. **Acceso Nativo al Kernel de Windows:** Mediante enlaces directos FFI a `fwpuclnt.dll` e `iphlpapi.dll`.
4. **Bajo Consumo de Recursos:** Menos de 15 MB de RAM en ejecución completa frente a soluciones basadas en Electron o .NET que superan los 200 MB.
5. **Binarios Estáticos Autónomos:** Sin necesidad de instalar runtimes ni dependencias externas en el sistema.

---

## 4. Arquitectura de la Interfaz TUI con Ratón al 100%

Para evitar incompatibilidades entre compilaciones de Windows 11 (WinRT, toasts rotos por servicios deshabilitados, dependencias de shell), **toda la interacción reside en la TUI**:

* **Navegación Visual con Ratón:** Clic en pestañas superiores (`Dashboard`, `Verificador`, `Reglas Apps`, `Reglas Puertos`, `Telemetría`, `Conexiones Activas`).
* **Selección e Inspección:** Clic en cualquier fila de la lista de paquetes para desplegar instantáneamente su desglose hexadecimal, ASCII, PID y dominio asociado en el panel lateral.
* **Botones de Acción con Ratón:** Botones en pantalla (`[Bloquear IP]`, `[Bloquear Puerto]`, `[Bloquear App]`).
* **Cola de Modales Interactivos:** Cuando nuevos procesos solicitan acceso a la red, se encolan en una `VecDeque` y se muestran uno por uno en un modal flotante. El título del modal indica cuántos siguen pendientes (ej. `(3 pendientes)`). Las decisiones se aplican por clic de ratón o teclado (`1`–`7`). `Esc` pospone la alerta actual al final de la cola.
* **Compatibilidad Total de Teclado y Ratón:** `EnableMouseCapture` y `enable_raw_mode` se activan correctamente al lanzar la TUI directamente desde `run.bat` en su propia consola.

---

## 5. Verificador e Inspector Profundo de Paquetes (Bajo Demanda)

* **Modo Reposo (OFF por defecto):** El motor WFP en el kernel gestiona el filtrado a velocidad de cable sin sobrecarga de CPU para el usuario.
* **Modo Auditoría (ON mediante botón `[ 🔴 / 🟢 ]`):**
  * Habilita un hilo asíncrono que decodifica paquetes de red en tiempo real.
  * Parser DNS: Detecta dominios consultados.
  * Parser TLS SNI: Extrae el nombre del host en conexiones HTTPS seguras.
  * Resaltado visual de paquetes sospechosos o clasificados como telemetría de Windows.
  * Capacidad de **bloqueo directo con 1 clic de ratón** desde la tabla de auditoría.

---

## 6. Capacidades Avanzadas de Seguridad y Usabilidad

### 6.1 Filtrado por Service SID (`svchost.exe`)
En Windows 11, múltiples servicios del sistema comparten el mismo ejecutable (`svchost.exe`). FIREWALLx implementa filtrado a nivel de **Service SID** (ej. `NT SERVICE\DiagTrack`), permitiendo aislar y aniquilar los servicios de telemetría de Microsoft sin comprometer la resolución DNS ni los servicios legítimos del sistema operativo.

### 6.2 Verificación de Integridad de Apps por Hash (SHA-256)
Para evitar que troyanos o scripts maliciosos se disfracen o suplanten ejecutables permitidos (ej. renombrarse a `chrome.exe`), cada regla almacena el hash criptográfico SHA-256 del binario. Si el binario en disco cambia, la regla se invalida y se dispara una alerta de integridad.

### 6.3 Reglas Temporales con Auto-Expiración y Aviso
Permite autorizar una aplicación de forma provisional con 5 ventanas de tiempo seleccionables (5 min, 15 min, 30 min, 1 hora, 24 horas) o de forma permanente. Un temporizador asíncrono en segundo plano revoca la regla en el kernel al cumplirse el plazo y emite un aviso visual en la TUI.

### 6.4 Modo Pánico / Kill Switch Instantáneo
Un botón de seguridad de máxima prioridad en la TUI (`[ 🚨 KILL SWITCH ]`) que corta el 100% del tráfico IPv4 e IPv6 entrante y saliente en microsegundos, dejando únicamente operativa la interfaz local (*loopback* `127.0.0.1`). El Kill Switch es accesible con ratón incluso con modales activos.

### 6.5 Prevención de Fugas por DoH / DoT y Soporte Dual IPv4 + IPv6
* Neutralización de evasiones de DNS cifrado (puerto DoT 853 y listas de endpoints DoH públicos conocidos: Google, Cloudflare, Quad9, OpenDNS, AdGuard, NextDNS).
* Soporte nativo dual-stack IPv4 (`FWPM_LAYER_ALE_AUTH_CONNECT_V4`) e IPv6 (`FWPM_LAYER_ALE_AUTH_CONNECT_V6`).

### 6.6 Modo Silencioso / No Molestar (Gaming / Presentation)
Opción para suprimir modales emergentes durante sesiones de juego o trabajo a pantalla completa. Las conexiones desconocidas se bloquean silenciosamente sin interrumpir al usuario.

### 6.7 Modos de Operación y Whitelist Real (Default-Deny en Kernel)
FIREWALLx opera de manera predeterminada en **Modo Interactivo**:
* **Modo Interactivo (Predeterminado):** Cualquier aplicación no registrada que intente conectar dispara inmediatamente un prompt emergente interactivo en la TUI sin ser bloqueada a ciegas de antemano.
* **Modo WhitelistStrict (Lista Blanca Estricta):** Bloquea físicamente en el kernel cualquier tráfico no registrado mediante un filtro catch-all `Default-Deny` de peso 5.

La jerarquía de filtros WFP en la subcapa de máxima prioridad `0xFFFF` es:

| Tipo de filtro | Peso WFP | Efecto |
|:---|:---:|:---|
| **Kill Switch (Bloqueo Pánico Global)** | `20` | Prevalece incondicionalmente sobre cualquier permiso previo |
| **Block / Permit explícito del usuario** | `15` | Reglas explícitas en 4 capas ALE o transporte |
| **Permit de proceso de sistema (svchost, explorer, etc.)** | `10` | Protege la funcionalidad crítica del SO |
| **Default-Deny catch-all (Modo WhitelistStrict)** | `5` | Bloquea todo el tráfico de apps sin regla explícita |

Los procesos críticos del SO (svchost, services, smss, csrss, wininit, spoolsv, winlogon, RuntimeBroker, explorer, SearchIndexer) reciben automáticamente un filtro Permit de peso 10 para preservar la operatividad del sistema.

### 6.8 Trazabilidad Multicapa de Filtros WFP y Erradicación de Huérfanos
Las reglas de aplicación y puertos operan a través de múltiples capas del kernel simultáneamente (ej. 4 capas ALE para IPv4/IPv6 en Connect y Accept, y hasta 4 capas de transporte para puertos). El motor `WfpEngine` implementa un registro atómico `rule_filters: Mutex<HashMap<u64, Vec<u64>>>` que mapea el ID principal con la totalidad de los subfiltros instalados. De este modo, la expiración o eliminación manual de una regla revoca íntegramente todos sus filtros en el kernel WFP sin dejar residuos fantasma en memoria.

### 6.10 Clasificación del Alcance de Red (LAN vs Internet Pública)
Para evitar errores humanos al autorizar o bloquear tráfico, cada solicitud es analizada y clasificada antes de presentarse al usuario:
* **`🏠 Local (Loopback)`:** Tráfico interno de la máquina (`127.0.0.1`, `::1`).
* **`🏢 Red Interna (LAN Privada)`:** Conexiones hacia o desde dispositivos de la red local (IPv4 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, Multicast e IPv6 Unique Local `fc00::/7` / Link-Local `fe80::/10`). Destacado en color verde en la interfaz.
* **`🌐 Internet Externa (WAN Pública)`:** Salida directa hacia servidores o servicios de Internet público. Destacado con código de alerta ámbar/rojo.

### 6.11 Flujo Unificado de Alertas: Cero Modales Emergentes en Windows
* **Extirpación de `MessageBoxW`:** Se eliminaron las ventanas emergentes nativas bloqueantes de Windows que quedaban detrás de la barra de tareas o desordenaban el escritorio.
* **Integración Notificación ➔ Terminal (TUI):** Cuando una aplicación desconocida conecta, Windows muestra únicamente un aviso informativo no intrusivo en la bandeja del sistema. Al hacer clic sobre él, enfoca inmediatamente la consola interactiva (o la abre automáticamente en Windows Terminal / consola propia si estaba cerrada/en segundo plano).
* **Persistencia e Hidratación de Alertas en Demonio:** Las alertas pendientes no se pierden si la consola TUI estaba cerrada; el demonio las almacena en memoria de kernel (`pending_prompts`) y las inyecta inmediatamente al abrir la TUI (`GetStatus`), desplegando el modal interactivo con todas las decisiones pendientes.

### 6.12 Inicio Automático con Privilegios Máximos (Zero-UAC)
* Mediante el script `CONFIGURAR_INICIO_AUTOMATICO.bat`, FIREWALLx se registra en el Programador de Tareas de Windows como `FIREWALLx_Autostart` bajo el nivel de ejecución `HighestAvailable`.
* Esto garantiza que el demonio y el cortafuegos tomen el control del kernel WFP desde el arranque absoluto del sistema sin mostrar el diálogo de confirmación UAC de Windows cada vez.

---

## 7. Estructura Modular del Código Fuente

```text
FIREWALLx/
├── Cargo.toml                       # Configuración del workspace modular
├── FIREWALLx.exe                    # Lanzador unificado de arranque oficial
├── DOCUMENTACION.md                 # Documentación técnica del sistema
├── MANUAL_DE_USUARIO_TUI.md         # Guía de uso de la interfaz de consola
├── MAPA_DEL_PROYECTO.md             # Atlas arquitectónico y mapa de componentes
├── AUDITORIA_Y_FALLAS.md            # Auditoría técnica integral y fallas detectadas
├── CONFIGURAR_INICIO_AUTOMATICO.bat # Instalador de arranque automático Zero-UAC
├── INICIAR_FIREWALLX.bat            # Script de inicio manual con elevación
├── run.bat                          # Lanzador rápido
├── config/
│   ├── rules.json                   # Reglas persistidas de apps, puertos e IPs
│   ├── stats.json                   # Estadísticas acumuladas (auto-persistidas cada 30s)
│   └── api_tickets.json             # Tickets de acceso de clientes API externos
└── crates/
    ├── firewallx-launcher/          # Lanzador oficial con elevación y detección de binarios
    ├── firewallx-telemetry/         # Firmas, dominios, IPs, Service SIDs y listas de telemetría
    ├── firewallx-ipc/               # Protocolo y transporte Named Pipes (NetworkScope, IPC framing)
    ├── firewallx-core/              # Motor WFP en kernel, almacén de reglas, SHA-256 y expiración
    ├── firewallx-sniffer/           # Verificador profundo de paquetes bajo demanda (DNS/SNI/QUIC)
    ├── firewallx-daemon/            # Demonio supervisor de Windows (WFP, Named Pipes, REST)
    ├── firewallx-tui/               # Interfaz interactiva de consola (Ratatui, ratón y modales)
    └── firewallx-tray/              # Centinela en bandeja de sistema (Notificaciones e inicio de TUI)
```

---

## 8. Guía de Herramientas, Versiones Actuales y Registro Técnico del Entorno

### 8.1 Cadena de Herramientas (*Toolchain*) y Compilación
* **Compilador Rust:** `rustc 1.98.0 (88d9e12ae 2026-08-18)` / `cargo 1.98.0`.
* **Target Nativo:** `x86_64-pc-windows-gnu`.
* **Ruta Base de Toolchains:** `D:\.rustup\toolchains\stable-x86_64-pc-windows-gnu`.
* **Generador de Importación Dinámica (`windows-link v0.2.1` y `raw-dylib`):**
  * En versiones modernas de `windows-sys` (v0.61+) y `windows-link`, Microsoft adoptó la vinculación `raw-dylib` para generar bibliotecas de importación al vuelo.
  * Para el target GNU de Windows, `rustc` invoca `dlltool.exe` ubicado en `lib/rustlib/x86_64-pc-windows-gnu/bin/self-contained`.
  * **Corrección crítica documentada:** `dlltool.exe` requiere la presencia del ensamblador GNU de 64 bits (`as.exe` / `x86_64-w64-mingw32-as.exe`). El ensamblador fue enlazado dentro del directorio `self-contained`, garantizando que la generación de stubs para `kernel32.dll`, `ntdll.dll`, `fwpuclnt.dll` e `iphlpapi.dll` compile limpiamente.

### 8.2 Versión y Convenciones de `windows` (v0.58.0)
* **Namespace Core:** Tipos como `PWSTR`, `PCWSTR`, `GUID` y `Result` residen en `windows::core::*` (no en `Foundation`).
* **Manejo de WFP en Kernel:**
  * Funciones de apertura de sesión: `FwpmEngineOpen0`, `FwpmEngineClose0` vinculadas dinámicamente a `fwpuclnt.dll`.
  * Constante de autenticación RPC: `RPC_C_AUTHN_DEFAULT = 0xFFFFFFFF`.
  * Capas ALE: `FWPM_LAYER_ALE_AUTH_CONNECT_V4`, `FWPM_LAYER_ALE_AUTH_CONNECT_V6`, `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4/V6`.
  * Capas de Transporte: `FWPM_LAYER_INBOUND_TRANSPORT_V4/V6` y `OUTBOUND_TRANSPORT_V4/V6`.
  * `FwpmGetAppIdFromFileName0`: Requiere ruta absoluta al `.exe`. Retorna `0` (éxito) con `app_id_blob` no nulo si el exe existe en disco. Retorna error (`!=0`) si no existe o no es accesible. El motor detecta el caso `Ok(0)` (fallo silencioso) como filtro no instalado.

### 8.3 Versión y Convenciones de `ratatui` (v0.29.0) y `crossterm` (v0.28.1)
* **Pintado de la TUI:** Uso del cierre `terminal.draw(|frame| { ... })` donde `frame` es `&mut Frame`.
* **Widgets Modernos:** `Block::bordered()`, `Paragraph`, `Table` con `Row` estilizadas, y `Clear` para superponer modales interactivos.
* **Captura y Coordenadas de Ratón:**
  * Activación: `crossterm::execute!(stdout, EnableMouseCapture)`.
  * Desactivación: `crossterm::execute!(stdout, DisableMouseCapture)`.
  * Eventos: `MouseEventKind::Down(MouseButton::Left)` **y** `MouseEventKind::Up(MouseButton::Left)` — ambos procesados para compatibilidad con Windows Terminal.
  * Filtro de teclas: Solo `KeyEventKind::Press` — se descartan `Repeat` y `Release` para evitar doble disparo en Windows.
  * **Requisito crítico de consola:** La TUI debe ser lanzada como proceso directo dueño de la consola. Lanzarla a través de `Start-Process` en PowerShell intermedio rompe `enable_raw_mode()` y `EnableMouseCapture`. El `run.bat` la lanza directamente en su propia ventana de consola.

### 8.4 Versión y Convenciones de `tokio` (v1.53.1) e IPC Multiplexado
* **Named Pipes en Windows:**
  * Servidor: `tokio::net::windows::named_pipe::ServerOptions`.
  * Cliente: `tokio::net::windows::named_pipe::ClientOptions`.
  * Comunicación con enmarcado por longitud (*Length-Prefixed Framing*): Búfer de 4 bytes big-endian que indica la longitud exacta del payload JSON.
  * **Protocolo Multiplexado `IpcServerMessage`:** Distinción explícita entre respuestas a peticiones (`IpcServerMessage::Response`) y eventos asíncronos (`IpcServerMessage::Notification`).
  * **Timeout IPC:** `tokio::time::timeout(200ms)` en `send_ipc_req()` de la TUI para evitar congelamiento de la interfaz si el demonio tarda.

---

## 9. API REST y Sistema de Autorización por Tickets

Para permitir la interoperabilidad segura con aplicaciones externas (dashboards locales, herramientas de diagnóstico, bots o scripts de administración):

### 9.1 Principio de Cero Acceso sin Ticket Aprobado
Ningún proceso externo puede consultar el estado ni inyectar reglas en el firewall sin presentar un **Ticket Bearer criptográfico válido**.
* Cuando una aplicación solicita acceso (`POST /api/v1/auth/request-ticket`), el demonio emite una alerta interactiva a la TUI de FIREWALLx.
* El usuario revisa en pantalla el nombre del proceso, su PID y su ruta física en disco, pudiendo conceder acceso **Permanente**, **por 6 minutos**, **por 15 minutos**, **por 1 hora** o **Denegarlo** (5 opciones disponibles tanto por teclado 1-5 como por clic de ratón).
* Los tickets temporales se purgan automáticamente en el kernel y en el demonio al expirar el tiempo concedido.

### 9.2 Endpoints del Servidor REST (`http://127.0.0.1:8388`)
* `POST /api/v1/auth/request-ticket`: Solicitud interactiva de ticket (admite campos flexibles: `client_name`/`app_name`/`name`, `client_pid`/`pid`, `client_path`/`path`/`exe_path` y `scope`/`requested_scope`).
* `POST /api/v1/auth/revoke`: Revocación del ticket del llamante.
* `GET /api/v1/stats` (o `GET /api/v1/status`): Métricas en vivo (requiere ticket con scope `ReadOnly`). Devuelve el estado de `wfp_active`.
* `GET /api/v1/rules`: Lista de reglas activas (requiere `ReadOnly`).
* `POST /api/v1/rules/block-ip`: Bloqueo inmediato de IP o CIDR en WFP (requiere `RuleManagement`).
* `POST /api/v1/killswitch`: Activación o desactivación del Kill Switch (requiere `FullControl`).

---

## 10. Soporte e Inspección Nativa de HTTP/3 (QUIC sobre UDP 443)

En Windows 11, los servicios en segundo plano de Microsoft migran automáticamente su tráfico de telemetría hacia el protocolo **HTTP/3 (RFC 9000, RFC 9114)** mediante **QUIC sobre UDP en el puerto 443** para evitar el análisis tradicional de firewalls:

* **Módulo `Http3QuicParser` ([`quic_parser.rs`](file:///d:/PROYECTOS%20IA/FIREWALLx/crates/firewallx-sniffer/src/quic_parser.rs)):**
  * Detecta los paquetes Initial de QUIC mediante el análisis de bits del Long Header (`0xc0`).
  * Desempaqueta los marcos CRYPTO e inspecciona la extensión TLS 1.3 Server Name Indication (SNI).
  * Si el dominio extraído coincide con la lista de telemetría de Microsoft, el paquete se clasifica como telemetría neutralizada.

---

## 11. Monitor en la Bandeja del Sistema (`firewallx-tray`)

Para permitir la supervisión constante sin mantener consolas abiertas permanentemente:
* **Subflujo GUI Puro (`#![windows_subsystem = "windows"]`):** No genera ninguna ventana de consola sobrante en el escritorio.
* **Icono de Notificación de Windows (Junto al Reloj):** Utiliza las APIs nativas de Win32 Shell (`Shell_NotifyIconW`, `NOTIFYICONDATAW`, `NIM_ADD`). Muestra el icono oficial y el estado de protección en el tooltip.
* **Menú Contextual (Clic Derecho):**
  * `[🛡️ Abrir FIREWALLx]`: Abre o enfoca la consola interactiva TUI.
  * `[⚡ Autorizar próxima app (5m / 15m / 30m / 1h)]`: Arma la ventana de autorización automática para aplicaciones sensibles con timeouts rápidos (instaladores/actualizadores que abortan si no tienen red en 1 a 3 segundos). Otorga acceso inmediato en 0ms y se auto-desarma al detectar la aplicación.
  * `[🛡️ Cancelar ventana activa]`: Desarma la ventana activa si se desea cancelar la autorización previa.
  * `[🚨 Kill Switch]`: Alterna el corte de emergencia de red mediante IPC.
  * `[🔕 Modo Silencioso]`: Alterna el estado de notificaciones no intrusivas.
  * `[📊 WFP Subcapa 0xFFFF: Activa]`: Indicador de estado de protección en vivo.
  * `[🔄 Reiniciar Motor Demonio]`: Reinicio seguro de servicios.
  * `[🛑 Salir de FIREWALLx]`: Cierre ordenado de la protección y limpieza de recursos.
* **Sincronización Reactiva:** El tray consulta el estado al arrancar y mantiene un listener en segundo plano de notificaciones IPC para reflejar en tiempo real cambios del Kill Switch, Modo Silencioso y las alertas globo (balloons) cuando una aplicación es autorizada por la ventana de concesión rápida.

---

## 12. Lanzamiento del Sistema

### 12.1 Cómo iniciar FIREWALLx
Hacer doble clic en `run.bat` o `INICIAR_FIREWALLX.bat`. El script:
1. Verifica automáticamente si la consola posee privilegios de Administrador mediante `net session`; si no los tiene, solicita elevación UAC automáticamente y transfiere el flujo a una consola elevada sin requerir clic derecho manual.
2. Lanza `firewallx-daemon.exe` y `firewallx-tray.exe` en segundo plano (sin ventanas redundantes).
3. Realiza una sincronización activa (*spin-lock* sobre el Named Pipe `\\.\pipe\firewallx_ipc`) garantizando que el demonio en kernel esté 100% listo antes de levantar la interfaz gráfica.
4. Lanza `firewallx-tui.exe` **directamente en la misma consola** para garantizar la posesión exclusiva del raw mode y la captura de eventos de mouse y teclado.

> **Importante:** No lanzar la TUI a través de `Start-Process` de PowerShell ni desde otra ventana intermediaria — el raw mode y la captura de ratón requieren que la TUI sea dueña directa de la consola.

### 12.2 Atajos de Teclado
| Tecla | Acción |
|:---|:---|
| `1`–`6` | Cambiar de pestaña (Dashboard, Verificador, Apps, Puertos, Telemetría, Conexiones) |
| `K` | Activar / desactivar Kill Switch (Corte Total) |
| `S` | Activar / desactivar Modo Silencioso |
| `Espacio` | Activar / desactivar el Verificador/Sniffer (en pestaña Verificador) |
| `↑` / `↓` | Desplazar lista |
| `PgUp` / `PgDn` | Desplazar 4 filas |
| `Home` / `End` | Ir al inicio / final de la lista |
| `1` / `B` (en modal de app) | Bloquear Siempre (permanente en kernel WFP) |
| `2` (en modal de app) | Permitir temporal por 5 minutos |
| `3` (en modal de app) | Permitir temporal por 1 hora |
| `4` / `P` (en modal de app) | Permitir Siempre (permanente en kernel WFP) |
| `Esc` (en modal de app) | Posponer la alerta actual (se mueve al final de la cola) |
| `1`–`5` (en modal de ticket) | Conceder ticket Siempre [1], 6 min [2], 15 min [3], 1 hora [4] o Denegar [5] |
| `Ctrl+C` / `Q` | Salir de la TUI |
