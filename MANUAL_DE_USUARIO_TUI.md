# GUÍA MANUAL DE OPERACIÓN Y FUNCIONAMIENTO DE LA INTERFAZ (TUI) — FIREWALLx

> **Destino:** Manual de usuario para el administrador de **FIREWALLx**.  
> **Propósito:** Explicar con precisión visual y técnica cada botón, menú, pestaña, atajo y modal tal y como se ve en la pantalla de la consola.

---

## 1. Estructura General de la Pantalla

La consola se organiza siempre en tres secciones fijas:
```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ [Cabecera Global]: Logo | Pestañas [1-6] | [-] Silencio | [!] Corte Total              │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ [Área Central Dinámica]: Contenido de la pestaña activa seleccionada                   │
│                                                                                        │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ [Pie de Página]: Controles y atajos contextuales | Estado en tiempo real               │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Barra Superior (Cabecera Global)

Se mantiene visible en todo momento y responde tanto a **teclado** como a **clic del ratón**:

```text
┌──────────────────────────┬─────────────────────────────────────────────────┬──────────────────┬──────────────────────┐
│ [#] FIREWALLx Win11      │ 1.Dashboard 2.Verificador 3.Apps 4.Puertos ... │ [+] SILENCIO: OFF│ [!] CORTE TOTAL      │
└──────────────────────────┴─────────────────────────────────────────────────┴──────────────────┴──────────────────────┘
```

### Explicación de Botones y Controles Superiores:

1. **`[#] FIREWALLx Win11` (Identificador):**
   * Muestra la marca y confirma que la consola está enlazada al entorno nativo de Windows 11.
2. **Selector de Pestañas (`1.Dashboard` a `6.Conexiones`):**
   * **Cómo usarlo:** Pulsa los números `1`, `2`, `3`, `4`, `5`, `6` en tu teclado o haz **clic izquierdo** directamente sobre el recuadro de la pestaña deseada.
   * La pestaña activa se ilumina con fondo **Cian brillante** y texto en negro para destacar de inmediato dónde te encuentras.
3. **`[+] SILENCIO: OFF` / `[-] SILENCIO: ON`:**
   * **Atajo de teclado:** Tecla `S` (o clic izquierdo sobre el botón).
   * **Función:** Activa o desactiva el **Modo Silencioso**. 
     * Cuando está **ON** (Fondo Amarillo), el firewall suprime las ventanas emergentes automáticas para no interrumpirte mientras juegas o trabajas a pantalla completa.
     * Las conexiones bloqueadas siguen protegiéndose en segundo plano en el kernel WFP sin molestarte.
4. **`[!] CORTE TOTAL` (Kill Switch de Emergencia):**
   * **Atajo de teclado:** Tecla `K` (o clic izquierdo sobre el botón).
   * **Mecanismo de Seguridad en 2 Pasos:** Al presionarlo por primera vez, no corta inmediatamente; en el pie de página solicita confirmación:
     `[!] ¿ACTIVAR CORTE TOTAL? Presione [K] o [ENTER] para confirmar, [ESC] para cancelar`.
   * **Efecto al activarse (Fondo Rojo Intermitente):** Corta **instantáneamente** toda conexión de red entrante y saliente en el hardware/kernel (mediante WFP y borrado atómico de la tabla TCP con `SetTcpEntry`). Tu equipo queda aislado de Internet en 0 milisegundos.

---

## 3. Pestaña 1: Dashboard (`1.Dashboard`)

Es el panel de control y estado general de la seguridad.

```text
┌─ Seguridad de Red ─────────────────────────────────────────────────────────────────────┐
│ ESTADO DEL KERNEL: ACTIVO EN SUBCAPA WFP 0xFFFF   [🛡️ PROTECCIÓN ACTIVA]                │
│ El firewall de fábrica de Windows está subordinado. Las excepciones de telemetría ...  │
└────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Total Analizados ──┬─ Paquetes Permitidos ─┬─ Total Bloqueados ──┬─ Telemetría Neutralizada ┐
│                     │                       │                     │                          │
│        14,280       │         13,105        │        1,175        │        [#] 452           │
└─────────────────────┴───────────────────────┴─────────────────────┴──────────────────────────┘
┌─ Resumen de Configuración ─────────────────────────────────────────────────────────────┐
│ Modo de Operación: Interactivo (Preguntar)                                             │
│ Perfil Anti-Telemetría: Balanceado                                                     │
│ Reglas de Aplicaciones Activas: 18                                                     │
│ Reglas de Puertos Registradas: 6                                                       │
│ Conexiones Activas Monitoreadas: 24                                                    │
│ API REST Local (127.0.0.1:8388): HABILITADA CON TICKETS DE AUTORIZACIÓN                │
│ Inspección de Protocolos: HTTP/3 (QUIC / UDP 443) + HTTP/2 / TLS 1.3 + DNS             │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

* **Insignia `[⚡ VENTANA ARMADA - ESPERANDO APP]`:** Se ilumina en amarillo brillante cuando activaste la autorización anticipada para la próxima aplicación desde el icono de la bandeja junto al reloj. Si la protección está normal, muestra `[🛡️ PROTECCIÓN ACTIVA]`.
* **Tarjetas de Métricas:** Conteo en tiempo real de paquetes inspeccionados, permitidos, bloqueados y telemetría de Windows descartada.
* **Resumen de Configuración:** Detalla qué puertos, reglas y protocolos están cargados en el motor.

---

## 4. Pestaña 2: Verificador de Paquetes (`2.Verificador`)

Auditoría forense de tráfico en tiempo real.

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ [ACTIVO ● EN VIVO] VERIFICADOR DE PAQUETES (Presione [ESPACIO] o Clic para pausar)     │
└────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Tráfico Capturado (1-18/18) [EN VIVO] ─────────────┬─ Inspector Forense Detallado ────┐
│ Hora     Proto  Aplicación  Destino        SNI/Host │ Protocolo: TCP | Tamaño: 54 B    │
│ 19:40:12 TCP    firefox.exe 142.250.190.46 google...│ Proceso: firefox.exe (PID: 8124) │
│ 19:40:15 UDP    system      20.189.173.12  vortex...│ Ruta: C:\Program Files\Mozilla...│
│                                                     │ Destino: 142.250.190.46:443      │
│                                                     │ Dominio / SNI: google.com        │
│                                                     │ Telemetría Win11: NO             │
└─────────────────────────────────────────────────────┴──────────────────────────────────┘
┌──────────────────────────┬──────────────────────────┬──────────────────────────────────┐
│     [X] Bloquear IP      │   [X] Bloquear Puerto    │     [X] Bloquear Aplicación      │
└──────────────────────────┴──────────────────────────┴──────────────────────────────────┘
```

### Acciones en el Verificador:
1. **Pausar / Reanudar:** Presiona la **barra espaciadora** `[ESPACIO]` o haz clic en el botón verde superior.
2. **Seleccionar un Paquete:** Haz clic izquierdo sobre cualquier fila de la tabla para cargar su informe forense en el panel lateral.
3. **Bloqueo Inmediato:** Con un paquete seleccionado, haz clic en:
   * **`[X] Bloquear IP`:** Inyecta regla en el kernel WFP bloqueando esa IP y corta los sockets activos.
   * **`[X] Bloquear Puerto`:** Bloquea el puerto de destino en todo el sistema.
   * **`[X] Bloquear Aplicación`:** Bloquea permanentemente el `.exe` responsable.

---

## 5. Modal de Decisión: Nueva Aplicación Detectada

Cuando una aplicación intenta conectarse por primera vez y no tiene regla previa, la consola congela la vista y levanta este modal limpio y claro, indicando de forma explícita el **tipo y alcance de red** para evitar errores:

```text
╔═ [!] ALERTA DE CONEXIÓN - FIREWALLx ═══════════════════════════════════════════════════╗
║ Alcance de Red: 🌐 RED EXTERNA / INTERNET PÚBLICA (Salida directa a la WAN)            ║
║ Aplicación: spotify.exe (PID: 9480)                                                    ║
║ Ruta: C:\Users\Admin\AppData\Roaming\Spotify\spotify.exe                               ║
║ Destino: 35.186.224.25:443 | Protocolo: TCP | Origen: 👤 Manual de Usuario            ║
║                                                                                        ║
║ --- Seleccione una acción [1] / [2] / [3] / [4] o [ESC] para posponer ---               ║
║ ┌────────────────────┬────────────────────┬────────────────────┬─────────────────────┐ ║
║ │ [1 / B. Bloquear]  │ [2. Permitir 5 min]│ [3. Permitir 1 hora│ [4 / P. Siempre]    │ ║
║ └────────────────────┴────────────────────┴────────────────────┴─────────────────────┘ ║
╚════════════════════════════════════════════════════════════════════════════════════════╝
```

### Etiquetas de Alcance de Red:
1. **`🔄 RED LOCAL / LOOPBACK` (Cian):** Tráfico interno exclusivo de esta máquina (`127.0.0.1` / `::1`).
2. **`🏢 RED INTERNA / LAN PRIVADA` (Verde):** Conexión con dispositivos dentro de tu red local o WiFi (`192.168.x.x`, `10.x.x.x`, subredes privadas).
3. **`🌐 RED EXTERNA / INTERNET PÚBLICA` (Rojo/Ámbar):** Conexión directa hacia servidores públicos en la nube/Internet.

### Integración con las Notificaciones de Windows:
* Las molestas ventanas emergentes superpuestas de Windows han sido eliminadas.
* Ahora, al hacer clic en el globo de notificación de Windows (junto al reloj) o sobre el icono de FIREWALLx, se abre o restaura inmediatamente esta consola con el modal listo para responder.
* Si la consola estaba cerrada en segundo plano, el sistema recupera automáticamente todas las alertas acumuladas en el demonio y las presenta una a una en orden de llegada.

### ¿Qué hace cada botón del modal?

| Opción en Pantalla | Tecla Rápida | Efecto en el Sistema |
| :--- | :---: | :--- |
| **`[1 / B. Bloquear]`** *(Rojo)* | `1`, `b`, `B` | **Bloquea permanentemente** el ejecutable en el kernel WFP. Mata inmediatamente cualquier conexión que haya intentado iniciar. |
| **`[2. Permitir 5 min]`** *(Cian)* | `2` | **Acceso temporal de 5 minutos**. Ideal para instaladores rápidos o comprobaciones puntuales. Al vencer, los sockets se cortan y el acceso se revoca automáticamente. |
| **`[3. Permitir 1 hora]`** *(Amarillo)* | `3` | **Acceso temporal de 1 hora**. Ideal para juegos o sesiones de trabajo prolongadas sin dejar la aplicación abierta de por vida. |
| **`[4 / P. Siempre]`** *(Verde)* | `4`, `p`, `P` | **Autorización permanente**. Genera una regla definitiva con firma hash SHA-256 para tus aplicaciones de confianza. |
| **`[ESC]` (Posponer)** | `Esc` | Mueve la alerta al final de la cola para que puedas decidir sobre otra aplicación pendiente sin bloquearla de inmediato. |

*(Nota: Todos los botones también se pueden pulsar directamente con el **ratón**).*

---

## 6. Modal de Integridad de Aplicación (Cambio de Hash Detectado)

Cuando una aplicación autorizada se actualiza (por ejemplo, el IDE Antigravity, un navegador o un runtime de desarrollo), su binario en disco cambia y su hash SHA-256 difiere de la firma guardada en las reglas.

Para protegerte contra binarios alterados o troyanos pero permitir que tus herramientas legítimas se actualicen sin fricción, FIREWALLx despliega el **Modal de Integridad**:

```text
╔═ [!] ALERTA DE INTEGRIDAD: HASH MODIFICADO ══════════════════════════════════════════════╗
║ Aplicación: antigravity.exe                                                              ║
║ Ruta: D:\PROYECTOS IA\FIREWALLx\bin\antigravity.exe                                      ║
║ Hash Esperado: 43a854da...                                                               ║
║ Hash Actual:   df5030f1...                                                               ║
║                                                                                          ║
║ El ejecutable ha cambiado desde su última aprobación.                                    ║
║ ¿Es una actualización legítima o un binario sospechoso?                                  ║
║ ┌──────────────────────────────────────────────┬───────────────────────────────────────┐ ║
║ │ [U. Actualizar Hash (Versión de Confianza)]  │ [B. Bloquear Aplicación (Sospechosa)] │ ║
║ └──────────────────────────────────────────────┴───────────────────────────────────────┘ ║
╚══════════════════════════════════════════════════════════════════════════════════════════╝
```

### ¿Qué hace cada botón del modal de integridad?

| Opción en Pantalla | Tecla Rápida | Efecto en el Sistema |
| :--- | :---: | :--- |
| **`[U. Actualizar Hash]`** *(Verde)* | `u`, `U` | **Actualiza la firma SHA-256:** Calcula inmediatamente el nuevo hash del ejecutable en disco, lo guarda de forma persistente en `rules.json`, actualiza la regla en memoria y restablece el acceso normal de red para la versión actualizada. |
| **`[B. Bloquear Aplicación]`** *(Rojo)* | `b`, `B` | **Bloquea la aplicación:** Cambia la regla inmediatamente a `Block` en el kernel WFP, denegando el tráfico del binario modificado hasta que decidas investigarlo. |
| **`[ESC]` (Posponer)** | `Esc` | Mantiene la regla en estado de cuarentena temporal y cierra el modal para continuar inspeccionando otras pantallas. |

*(Nota: Ambos botones pueden pulsarse con clic del **ratón** o con las teclas rápidas `U` y `B`).*

---

## 7. Pestañas 3, 4, 5 y 6

* **`3.Apps` (Reglas de Aplicaciones):** Lista todas las reglas registradas con su estado (Permanente o Temporal), hash de verificación, integridad y la nueva columna **Origen / Rango** con colores distintivos:
  * `👤 Manual` *(Verde)*: Aplicación ejecutada interactivamente por el usuario.
  * `⚙️ Fondo` *(Amarillo)*: Servicios o tareas ejecutadas en segundo plano.
  * `⚡ Auto-Pto: XXXX` *(Ámbar)*: Aplicación registrada automáticamente porque su tráfico coincide con un puerto permitido (ej. 80/443).
  * `⚠️ Sospechosa` *(Rojo)*: Procesos en carpetas temporales o clasificados como LOLBins (no reciben auto-aprobación).
  * **Interacción:** Puedes usar la rueda del ratón o las teclas `[↑]` y `[↓]` (o clic directo en la fila) para seleccionar cualquier aplicación. Al seleccionarla:
    * Presiona `[B]` para **Bloquearla de inmediato** en el Kernel WFP.
    * Presiona `[A]` para **Permitirla permanentemente**.
* **`4.Puertos` (Reglas de Puertos e IPs):** Muestra los puertos bloqueados (ej. SMB 445, NetBIOS 135-139) y las subredes/IPs bloqueadas directamente en el hardware de red.
* **`5.Telemetría` (Escudo Anti-Telemetría Win11):** Permite elegir con las teclas `1`, `2`, `3` o con un clic el nivel de bloqueo:
  * `[●] 1. Balanceado:` Bloquea telemetría sin romper servicios comunes.
  * `[●] 2. Agresivo:` Bloquea telemetría, Edge, diagnósticos y servicios de Cortana.
  * `[●] 3. Aislamiento Total:` Bloqueo estricto de todos los endpoints de Microsoft.
* **`6.Conexiones` (Conexiones Activas):** Monitor en tiempo real de todos los sockets abiertos del sistema operativo con su PID y estado TCP.

---

## 8. Pie de Página (Footer Contextual)

Ubicado en la parte inferior, te recuerda en todo momento los atajos válidos para la pestaña en la que estás:

```text
 [Controles]: [1-6] Pestañas | [K] Corte Total | [S] Silencio | [Q] Salir | Estado: Listo
```

* **Salir de la TUI:** Pulsa `Q` o `Ctrl+C` (el firewall y el servicio en segundo plano continuarán protegiendo tu equipo sin interrupciones).

