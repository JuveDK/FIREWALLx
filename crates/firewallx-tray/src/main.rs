#![windows_subsystem = "windows"]

use std::path::PathBuf;
use std::process::Command;
use std::os::windows::process::CommandExt;
use std::sync::atomic::{AtomicBool, Ordering};
use windows::core::*;
use windows::Win32::Foundation::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use firewallx_ipc::transport::IpcClientHelper;
use firewallx_ipc::{IpcRequest, IpcResponse, IpcNotification, IpcServerMessage, PIPE_NAME};

const CREATE_NO_WINDOW: u32 = 0x08000000;

const WM_TRAYICON: u32 = WM_USER + 101;

const IDM_OPEN: usize = 1001;
const IDM_KILLSWITCH: usize = 1002;
const IDM_SILENT: usize = 1003;
const IDM_STATUS: usize = 1004;
const IDM_RESTART_DAEMON: usize = 1005;
const IDM_EXIT: usize = 1006;
const IDM_NEXT_APP_5M: usize = 1010;
const IDM_NEXT_APP_15M: usize = 1011;
const IDM_NEXT_APP_30M: usize = 1012;
const IDM_NEXT_APP_1H: usize = 1013;
const IDM_NEXT_APP_CANCEL: usize = 1014;

// Acciones para la alerta interactiva en bandeja
const IDM_PROMPT_BLOCK: usize = 1020;
const IDM_PROMPT_ALLOW_5M: usize = 1021;
const IDM_PROMPT_ALLOW_15M: usize = 1022;
const IDM_PROMPT_ALLOW_1H: usize = 1023;
const IDM_PROMPT_ALLOW_ALWAYS: usize = 1024;
const IDM_PROMPT_ALLOW_VPN: usize = 1025;
const IDM_PROMPT_DISMISS: usize = 1026;

static KILL_SWITCH_ACTIVE: AtomicBool = AtomicBool::new(false);
static SILENT_MODE_ACTIVE: AtomicBool = AtomicBool::new(false);
static NEXT_APP_ARMED: AtomicBool = AtomicBool::new(false);
static TRAY_HWND_RAW: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);
static PENDING_PROMPT: std::sync::Mutex<Option<firewallx_ipc::AppPrompt>> = std::sync::Mutex::new(None);

fn get_base_dir() -> PathBuf {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            // Si está en target/release, o en la raíz
            if dir.ends_with("release") || dir.ends_with("debug") {
                if let Some(target_dir) = dir.parent() {
                    if let Some(project_root) = target_dir.parent() {
                        return project_root.to_path_buf();
                    }
                }
            }
            return dir.to_path_buf();
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn get_executable_path(name: &str) -> PathBuf {
    let base = get_base_dir();
    // 1. Probar en target\release
    let release_candidate = base.join("target").join("release").join(name);
    if release_candidate.exists() {
        return release_candidate;
    }
    // 2. Probar en el mismo directorio que el tray.exe
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            let local_candidate = dir.join(name);
            if local_candidate.exists() {
                return local_candidate;
            }
        }
    }
    release_candidate
}

fn ensure_daemon_running() {
    let daemon_path = get_executable_path("firewallx-daemon.exe");
    if !daemon_path.exists() {
        return;
    }

    // Comprobar si el demonio responde por Named Pipe
    let pipe_available = unsafe {
        use windows::Win32::System::Pipes::WaitNamedPipeW;
        use windows::core::PCWSTR;
        let pipe_name: Vec<u16> = r"\\.\pipe\firewallx_ipc".encode_utf16().chain(std::iter::once(0)).collect();
        WaitNamedPipeW(PCWSTR(pipe_name.as_ptr()), 50).as_bool()
    };

    if !pipe_available {
        let _ = Command::new(&daemon_path)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
}

fn open_tui_console() {
    unsafe {
        let wide_title: Vec<u16> = "FIREWALLx - Cortafuegos Soberano Windows 11".encode_utf16().chain(std::iter::once(0)).collect();
        if let Ok(hwnd) = FindWindowW(PCWSTR::null(), PCWSTR(wide_title.as_ptr())) {
            if !hwnd.0.is_null() {
                let _ = ShowWindow(hwnd, SW_RESTORE);
                let _ = SetForegroundWindow(hwnd);
                return;
            }
        }
    }

    let tui_path = get_executable_path("firewallx-tui.exe");
    if tui_path.exists() {
        let _ = Command::new(&tui_path).spawn();
    }
}

fn toggle_kill_switch_ipc() {
    let new_val = !KILL_SWITCH_ACTIVE.load(Ordering::SeqCst);
    KILL_SWITCH_ACTIVE.store(new_val, Ordering::SeqCst);
    
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        if let Ok(rt) = rt {
            rt.block_on(async {
                if let Ok(mut client) = IpcClientHelper::connect(PIPE_NAME).await {
                    let _ = IpcClientHelper::send_request(&mut client, &IpcRequest::ToggleKillSwitch(new_val)).await;
                }
            });
        }
    });
}

fn toggle_silent_mode_ipc() {
    let new_val = !SILENT_MODE_ACTIVE.load(Ordering::SeqCst);
    SILENT_MODE_ACTIVE.store(new_val, Ordering::SeqCst);

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        if let Ok(rt) = rt {
            rt.block_on(async {
                if let Ok(mut client) = IpcClientHelper::connect(PIPE_NAME).await {
                    let _ = IpcClientHelper::send_request(&mut client, &IpcRequest::ToggleSilentMode(new_val)).await;
                }
            });
        }
    });
}

fn arm_next_app_ipc(duration_seconds: u64) {
    NEXT_APP_ARMED.store(true, Ordering::SeqCst);
    show_tray_balloon(
        "⚡ FIREWALLx: Ventana de Autorización Armada",
        &format!("Inicia tu app ahora. La próxima app que solicite conexión será autorizada de inmediato por {} min.", duration_seconds / 60)
    );

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        if let Ok(rt) = rt {
            rt.block_on(async {
                if let Ok(mut client) = IpcClientHelper::connect(PIPE_NAME).await {
                    let _ = IpcClientHelper::send_request(&mut client, &IpcRequest::ArmNextApp {
                        grant_duration_seconds: duration_seconds,
                        window_timeout_seconds: 300, // 5 minutos de ventana de espera
                    }).await;
                }
            });
        }
    });
}

fn disarm_next_app_ipc() {
    NEXT_APP_ARMED.store(false, Ordering::SeqCst);
    show_tray_balloon(
        "🛡️ FIREWALLx: Ventana Cancelada",
        "La ventana de autorización para la próxima app fue desactivada. Protección estricta reanudada."
    );

    std::thread::spawn(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        if let Ok(rt) = rt {
            rt.block_on(async {
                if let Ok(mut client) = IpcClientHelper::connect(PIPE_NAME).await {
                    let _ = IpcClientHelper::send_request(&mut client, &IpcRequest::DisarmNextApp).await;
                }
            });
        }
    });
}

fn respond_prompt_ipc(prompt_id: u64, action: firewallx_ipc::RuleAction, duration_seconds: Option<u64>, vpn_only: bool) {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        if let Ok(rt) = rt {
            rt.block_on(async {
                if let Ok(mut client) = IpcClientHelper::connect(PIPE_NAME).await {
                    let _ = IpcClientHelper::send_request(&mut client, &IpcRequest::RespondAppPrompt {
                        prompt_id,
                        action,
                        duration_seconds,
                        vpn_only,
                    }).await;
                }
            });
        }
    });
}

fn show_tray_balloon(title: &str, info: &str) {
    let raw = TRAY_HWND_RAW.load(Ordering::SeqCst);
    if raw != 0 {
        let hwnd = HWND(raw as *mut std::ffi::c_void);
        unsafe {
            let mut nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                uFlags: NIF_INFO,
                dwInfoFlags: NIIF_INFO,
                ..Default::default()
            };

            // Se reserva la última posición para garantizar el terminador nulo si el texto se trunca
            let title_u16: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
            let copy_len_title = title_u16.len().min(nid.szInfoTitle.len() - 1);
            nid.szInfoTitle[..copy_len_title].copy_from_slice(&title_u16[..copy_len_title]);

            let info_u16: Vec<u16> = info.encode_utf16().chain(std::iter::once(0)).collect();
            let copy_len_info = info_u16.len().min(nid.szInfo.len() - 1);
            nid.szInfo[..copy_len_info].copy_from_slice(&info_u16[..copy_len_info]);

            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }
}

/// Muestra un diálogo emergente modal nativo de Windows (TopMost) cuando una nueva aplicación solicita red.
/// Pregunta directamente al usuario si desea Permitir o Bloquear, sin necesidad de tener abierta la consola TUI.
fn spawn_native_prompt_dialog(prompt: firewallx_ipc::AppPrompt) {
    std::thread::spawn(move || {
        let (scope_icon, scope_title, scope_color_note) = match prompt.network_scope {
            firewallx_ipc::NetworkScope::Loopback => ("🔄", "[RED LOCAL - LOOPBACK (127.0.0.1)]", "Tráfico interno exclusivo de esta máquina."),
            firewallx_ipc::NetworkScope::LocalNetwork => ("🏢", "[RED INTERNA - LAN PRIVADA (Local)]", "Conexión con dispositivos en tu red de área local / WiFi / Subred privada."),
            firewallx_ipc::NetworkScope::Internet => ("🌐", "[RED EXTERNA - INTERNET PÚBLICA (WAN)]", "¡ATENCIÓN! Tráfico saliente hacia servidores públicos de Internet."),
        };

        let title = format!("{} FIREWALLx - Alerta: {}\0", scope_icon, scope_title);
        let port_info = if let Some(p) = prompt.inherited_port {
            format!("Puerto: {}", p)
        } else {
            format!("Destino: {}:{} ({})", prompt.remote_ip, prompt.remote_port, prompt.protocol)
        };

        let message = format!(
            "════════════════════════════════════════════════════════════\n\
            TIPO DE RED: {} {}\n\
            Nota: {}\n\
            ════════════════════════════════════════════════════════════\n\n\
            • Aplicación: {}\n\
            • PID: {}\n\
            • {}\n\
            • Origen: {}\n\
            • Ruta: {}\n\n\
            ¿Deseas permitir la conexión de esta aplicación?\n\n\
            [ SÍ ]     -> Permitir Siempre\n\
            [ NO ]     -> Bloquear en Kernel WFP\n\
            [CANCELAR] -> Conceder 5 minutos temporales\0",
            scope_icon,
            scope_title,
            scope_color_note,
            prompt.process_name,
            prompt.pid,
            port_info,
            prompt.origin,
            prompt.process_path
        );

        let wide_title: Vec<u16> = title.encode_utf16().collect();
        let wide_msg: Vec<u16> = message.encode_utf16().collect();

        unsafe {
            let hwnd_owner = {
                let raw = TRAY_HWND_RAW.load(Ordering::SeqCst);
                if raw != 0 {
                    let h = HWND(raw as *mut std::ffi::c_void);
                    let _ = SetForegroundWindow(h);
                    h
                } else {
                    HWND(std::ptr::null_mut())
                }
            };

            // Flags para forzar visualización sobre absolutamente todas las ventanas:
            // MB_SYSTEMMODAL (0x1000) ancla el diálogo al frente de todo el escritorio de Windows
            // MB_TOPMOST (0x40000) + MB_SETFOREGROUND (0x10000) fuerzan el Z-order superior
            let res = MessageBoxW(
                hwnd_owner,
                PCWSTR(wide_msg.as_ptr()),
                PCWSTR(wide_title.as_ptr()),
                MB_YESNOCANCEL | MB_ICONQUESTION | MB_SYSTEMMODAL | MB_TOPMOST | MB_SETFOREGROUND,
            );

            match res {
                IDYES => {
                    respond_prompt_ipc(prompt.prompt_id, firewallx_ipc::RuleAction::Allow, None, false);
                    show_tray_balloon(
                        "🛡️ FIREWALLx: Concedido Siempre",
                        &format!("'{}' autorizada de forma permanente.", prompt.process_name)
                    );
                }
                IDNO => {
                    respond_prompt_ipc(prompt.prompt_id, firewallx_ipc::RuleAction::Block, None, false);
                    show_tray_balloon(
                        "🛑 FIREWALLx: Bloqueada",
                        &format!("'{}' ha sido bloqueada en kernel WFP.", prompt.process_name)
                    );
                }
                IDCANCEL => {
                    respond_prompt_ipc(prompt.prompt_id, firewallx_ipc::RuleAction::Allow, Some(300), false);
                    show_tray_balloon(
                        "⏱️ FIREWALLx: Concedido 5 min",
                        &format!("'{}' autorizada temporalmente por 5 minutos.", prompt.process_name)
                    );
                }
                _ => {}
            }

            // Limpiar la alerta de pendientes si coincide
            if let Ok(mut lock) = PENDING_PROMPT.lock() {
                if let Some(p) = lock.as_ref() {
                    if p.prompt_id == prompt.prompt_id {
                        *lock = None;
                    }
                }
            }
        }
    });
}

fn restart_daemon_proc() {
    std::thread::spawn(|| {
        // BAJO-02: Intentar cierre limpio antes de forzar - el Drop del WfpEngine cierra la sesión WFP
        let _ = Command::new("cmd")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/c", "taskkill /IM firewallx-daemon.exe"])
            .output();
        std::thread::sleep(std::time::Duration::from_millis(2000));
        // Si sigue corriendo, forzar cierre
        let _ = Command::new("cmd")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/c", "taskkill /F /IM firewallx-daemon.exe"])
            .output();
        std::thread::sleep(std::time::Duration::from_millis(500));
        ensure_daemon_running();
    });
}

/// MED-03: Consulta el estado actual del daemon vía IPC y sincroniza las variables globales.
fn sync_state_from_daemon() {
    std::thread::spawn(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        if let Ok(rt) = rt {
            rt.block_on(async {
                if let Ok(mut client) = IpcClientHelper::connect(PIPE_NAME).await {
                    if let Ok(IpcResponse::Status { stats, .. }) = IpcClientHelper::send_request(&mut client, &IpcRequest::GetStatus).await {
                        KILL_SWITCH_ACTIVE.store(stats.kill_switch_active, Ordering::SeqCst);
                        SILENT_MODE_ACTIVE.store(stats.silent_mode_active, Ordering::SeqCst);
                    }
                }
            });
        }
    });
}

/// MED-03: Inicia un hilo de escucha de notificaciones IPC para mantener el tray sincronizado.
/// Cuando el daemon emite KillSwitch/SilentMode changes (desde TUI u otros), el tray se actualiza.
fn start_notification_listener() {
    std::thread::spawn(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        if let Ok(rt) = rt {
            rt.block_on(async {
                loop {
                    // Esperar a que el daemon esté disponible
                    tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;

                    let client = IpcClientHelper::connect(PIPE_NAME).await;
                    let Ok(mut pipe) = client else { continue };

                    // Primera sincronización de estado
                    if let Ok(IpcResponse::Status { stats, .. }) = IpcClientHelper::send_request(&mut pipe, &IpcRequest::GetStatus).await {
                        KILL_SWITCH_ACTIVE.store(stats.kill_switch_active, Ordering::SeqCst);
                        SILENT_MODE_ACTIVE.store(stats.silent_mode_active, Ordering::SeqCst);
                    }

                    // Bucle de escucha de notificaciones
                    loop {
                        use tokio::io::AsyncReadExt;
                        let mut len_buf = [0u8; 4];
                        if pipe.read_exact(&mut len_buf).await.is_err() {
                            break; // Reconectar
                        }
                        let len = u32::from_be_bytes(len_buf) as usize;
                        if len == 0 || len > 4 * 1024 * 1024 { break; }

                        let mut data = vec![0u8; len];
                        if pipe.read_exact(&mut data).await.is_err() { break; }

                        if let Ok(msg) = serde_json::from_slice::<IpcServerMessage>(&data) {
                            match msg {
                                IpcServerMessage::Notification(IpcNotification::StatsUpdated(stats)) => {
                                    KILL_SWITCH_ACTIVE.store(stats.kill_switch_active, Ordering::SeqCst);
                                    SILENT_MODE_ACTIVE.store(stats.silent_mode_active, Ordering::SeqCst);
                                }
                                IpcServerMessage::Notification(IpcNotification::NextAppGranted { app_name, duration_seconds, .. }) => {
                                    NEXT_APP_ARMED.store(false, Ordering::SeqCst);
                                    show_tray_balloon(
                                        "✅ FIREWALLx: Conexión Concedida",
                                        &format!("La aplicación '{}' fue autorizada exitosamente por {} min.", app_name, duration_seconds / 60)
                                    );
                                }
                                IpcServerMessage::Notification(IpcNotification::TempRuleExpired { app_name, .. }) => {
                                    show_tray_balloon(
                                        "⏳ FIREWALLx: Acceso Temporal Finalizado",
                                        &format!("El tiempo de acceso concedido a '{}' finalizó. Tráfico bloqueado en kernel.", app_name)
                                    );
                                }
                                IpcServerMessage::Notification(IpcNotification::NewAppPrompt(prompt)) => {
                                    let origin_label = match prompt.origin {
                                        firewallx_ipc::AppOrigin::UserManual => "Usuario Manual",
                                        firewallx_ipc::AppOrigin::BackgroundAuto => "Segundo Plano / Servicio",
                                        firewallx_ipc::AppOrigin::Suspicious => "⚠️ SOSPECHOSO (Temp/LOLBin)",
                                        firewallx_ipc::AppOrigin::ExplicitRule => "Explícita",
                                    };
                                    let port_label = if let Some(p) = prompt.inherited_port {
                                        format!(" | Puerto: {}", p)
                                    } else {
                                        format!(" | Puerto: {}", prompt.remote_port)
                                    };

                                    let scope_tag = match prompt.network_scope {
                                        firewallx_ipc::NetworkScope::Loopback => "🔄 [LOCAL/LOOPBACK]",
                                        firewallx_ipc::NetworkScope::LocalNetwork => "🏢 [RED INTERNA / LAN]",
                                        firewallx_ipc::NetworkScope::Internet => "🌐 [INTERNET / WAN]",
                                    };

                                    let title = if prompt.inherited_port.is_some() {
                                        "⚡ FIREWALLx: [Auto-Rango] App Detectada"
                                    } else if prompt.is_lolbin || prompt.origin == firewallx_ipc::AppOrigin::Suspicious {
                                        "🚨 FIREWALLx: [ALERTA SOSPECHOSA] Proceso Detectado"
                                    } else {
                                        "🛡️ FIREWALLx: Solicitud de Conexión"
                                    };

                                    let body = format!("{} - {}{}\n{}\nHaz clic para Bloquear o Conceder Tiempo.", scope_tag, prompt.process_name, port_label, origin_label);

                                    // Guardar la alerta activa para desplegar menú con botones de acción directa
                                    if let Ok(mut lock) = PENDING_PROMPT.lock() {
                                        *lock = Some(prompt.clone());
                                    }

                                    show_tray_balloon(title, &body);

                                    // Lanzar ventana emergente nativa interactiva en primer plano (TopMost)
                                    // para asegurar que el usuario la vea inmediatamente aunque la consola esté cerrada
                                    spawn_native_prompt_dialog(prompt);
                                }
                                IpcServerMessage::Notification(IpcNotification::PromptResolved { prompt_id, .. }) => {
                                    // Sincronización cruzada: Si el prompt fue resuelto desde la TUI u otro cliente,
                                    // limpiarlo inmediatamente del tray para no mostrarlo duplicado
                                    if let Ok(mut lock) = PENDING_PROMPT.lock() {
                                        if let Some(p) = lock.as_ref() {
                                            if p.prompt_id == prompt_id {
                                                *lock = None;
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }

                    // Si la conexión se perdió, esperar antes de reconectar
                    tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
                }
            });
        }
    });
}

unsafe fn load_tray_icon() -> HICON {
    let base = get_base_dir();
    let ico_path = base.join("assets").join("firewallx.ico");
    
    if ico_path.exists() {
        let wide_path: Vec<u16> = ico_path.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
        let handle = LoadImageW(
            HINSTANCE(std::ptr::null_mut()),
            PCWSTR(wide_path.as_ptr()),
            IMAGE_ICON,
            0,
            0,
            LR_LOADFROMFILE | LR_DEFAULTSIZE,
        );
        if let Ok(h) = handle {
            return HICON(h.0);
        }
    }

    // Fallback: icono de la aplicación o escudo
    LoadIconW(HINSTANCE(std::ptr::null_mut()), IDI_SHIELD).unwrap_or_else(|_| {
        LoadIconW(HINSTANCE(std::ptr::null_mut()), IDI_APPLICATION).unwrap_or(HICON(std::ptr::null_mut()))
    })
}

unsafe fn show_context_menu(hwnd: HWND) {
    let hmenu = CreatePopupMenu().unwrap_or(HMENU(std::ptr::null_mut()));
    if hmenu.0.is_null() {
        return;
    }

    let ks_active = KILL_SWITCH_ACTIVE.load(Ordering::SeqCst);
    let sm_active = SILENT_MODE_ACTIVE.load(Ordering::SeqCst);

    let ks_text = if ks_active {
        "[!] Corte Total: [ACTIVO] (Cortando Todo)"
    } else {
        "[!] Corte Total: Desactivado"
    };

    let sm_text = if sm_active {
        "[-] Modo Silencioso: [ACTIVADO]"
    } else {
        "[+] Modo Silencioso: Desactivado"
    };

    let wide_open: Vec<u16> = "[Abrir] Consola interactiva FIREWALLx\0".encode_utf16().collect();
    let wide_ks: Vec<u16> = format!("{}\0", ks_text).encode_utf16().collect();
    let wide_sm: Vec<u16> = format!("{}\0", sm_text).encode_utf16().collect();
    let wide_status: Vec<u16> = "[*] WFP Subcapa 0xFFFF: Activa (Telemetria Neutralizada)\0".encode_utf16().collect();
    let wide_restart: Vec<u16> = "[Reiniciar] Motor Demonio\0".encode_utf16().collect();
    let wide_exit: Vec<u16> = "[X] Salir de FIREWALLx\0".encode_utf16().collect();

    // Si hay una alerta de aplicación activa, insertarla con máxima prioridad en el menú
    let maybe_prompt = PENDING_PROMPT.lock().ok().and_then(|guard| guard.clone());
    if let Some(prompt) = maybe_prompt {
        let origin_str = match prompt.origin {
            firewallx_ipc::AppOrigin::UserManual => "Usuario Manual",
            firewallx_ipc::AppOrigin::BackgroundAuto => "Segundo Plano",
            firewallx_ipc::AppOrigin::Suspicious => "⚠️ SOSPECHOSO",
            firewallx_ipc::AppOrigin::ExplicitRule => "Explícita",
        };
        let pto_str = if let Some(p) = prompt.inherited_port {
            format!(" [Pto: {}]", p)
        } else {
            format!(" [Pto: {}]", prompt.remote_port)
        };

        let scope_badge = match prompt.network_scope {
            firewallx_ipc::NetworkScope::Loopback => "🔄 [LOCAL 127.0.0.1]",
            firewallx_ipc::NetworkScope::LocalNetwork => "🏢 [RED INTERNA / LAN]",
            firewallx_ipc::NetworkScope::Internet => "🌐 [INTERNET EXTERNO / WAN]",
        };

        let prompt_header: Vec<u16> = format!("🚨 {} - {}{} ({})\0", scope_badge, prompt.process_name, pto_str, origin_str).encode_utf16().collect();
        let wide_prompt_block: Vec<u16> = "🛑 [1] BLOQUEAR AHORA\0".encode_utf16().collect();
        let wide_prompt_5m: Vec<u16> = "⏱️ [2] Permitir 5 Minutos\0".encode_utf16().collect();
        let wide_prompt_15m: Vec<u16> = "⏱️ [3] Permitir 15 Minutos\0".encode_utf16().collect();
        let wide_prompt_1h: Vec<u16> = "⏱️ [4] Permitir 1 Hora\0".encode_utf16().collect();
        let wide_prompt_always: Vec<u16> = "🛡️ [5] Permitir Siempre\0".encode_utf16().collect();
        let wide_prompt_vpn: Vec<u16> = "🔒 [6] Permitir SOLO POR VPN\0".encode_utf16().collect();
        let wide_prompt_dismiss: Vec<u16> = "❌ Descartar Alerta de Bandeja\0".encode_utf16().collect();

        let _ = AppendMenuW(hmenu, MF_STRING, 0, PCWSTR(prompt_header.as_ptr()));
        let _ = EnableMenuItem(hmenu, 0, MF_GRAYED);
        let _ = AppendMenuW(hmenu, MF_STRING, IDM_PROMPT_BLOCK, PCWSTR(wide_prompt_block.as_ptr()));
        let _ = AppendMenuW(hmenu, MF_STRING, IDM_PROMPT_ALLOW_5M, PCWSTR(wide_prompt_5m.as_ptr()));
        let _ = AppendMenuW(hmenu, MF_STRING, IDM_PROMPT_ALLOW_15M, PCWSTR(wide_prompt_15m.as_ptr()));
        let _ = AppendMenuW(hmenu, MF_STRING, IDM_PROMPT_ALLOW_1H, PCWSTR(wide_prompt_1h.as_ptr()));
        let _ = AppendMenuW(hmenu, MF_STRING, IDM_PROMPT_ALLOW_ALWAYS, PCWSTR(wide_prompt_always.as_ptr()));
        let _ = AppendMenuW(hmenu, MF_STRING, IDM_PROMPT_ALLOW_VPN, PCWSTR(wide_prompt_vpn.as_ptr()));
        let _ = AppendMenuW(hmenu, MF_STRING, IDM_PROMPT_DISMISS, PCWSTR(wide_prompt_dismiss.as_ptr()));
        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
    }

    let _ = AppendMenuW(hmenu, MF_STRING, IDM_OPEN, PCWSTR(wide_open.as_ptr()));
    let _ = SetMenuDefaultItem(hmenu, IDM_OPEN as u32, 0);

    let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());

    // Submenú de Autorización Rápida para la Próxima App
    let hsubmenu = CreatePopupMenu().unwrap_or(HMENU(std::ptr::null_mut()));
    let wide_sub_5m: Vec<u16> = "[5m]  Conceder 5 minutos de acceso\0".encode_utf16().collect();
    let wide_sub_15m: Vec<u16> = "[15m] Conceder 15 minutos de acceso\0".encode_utf16().collect();
    let wide_sub_30m: Vec<u16> = "[30m] Conceder 30 minutos de acceso\0".encode_utf16().collect();
    let wide_sub_1h: Vec<u16> = "[1h]  Conceder 1 hora de acceso (Máximo)\0".encode_utf16().collect();
    let wide_sub_cancel: Vec<u16> = "[X]   Cancelar ventana armada\0".encode_utf16().collect();

    let _ = AppendMenuW(hsubmenu, MF_STRING, IDM_NEXT_APP_5M, PCWSTR(wide_sub_5m.as_ptr()));
    let _ = AppendMenuW(hsubmenu, MF_STRING, IDM_NEXT_APP_15M, PCWSTR(wide_sub_15m.as_ptr()));
    let _ = AppendMenuW(hsubmenu, MF_STRING, IDM_NEXT_APP_30M, PCWSTR(wide_sub_30m.as_ptr()));
    let _ = AppendMenuW(hsubmenu, MF_STRING, IDM_NEXT_APP_1H, PCWSTR(wide_sub_1h.as_ptr()));
    if NEXT_APP_ARMED.load(Ordering::SeqCst) {
        let _ = AppendMenuW(hsubmenu, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(hsubmenu, MF_STRING, IDM_NEXT_APP_CANCEL, PCWSTR(wide_sub_cancel.as_ptr()));
    }

    let next_app_label = if NEXT_APP_ARMED.load(Ordering::SeqCst) {
        "[⚡] Ventana Próxima App: [ARMADA - Esperando]\0"
    } else {
        "[⚡] Autorizar Próxima App (Ventana 5 min)\0"
    };
    let wide_next_app: Vec<u16> = next_app_label.encode_utf16().collect();
    let _ = AppendMenuW(hmenu, MF_POPUP, hsubmenu.0 as usize, PCWSTR(wide_next_app.as_ptr()));

    let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(hmenu, MF_STRING, IDM_STATUS, PCWSTR(wide_status.as_ptr()));
    let _ = EnableMenuItem(hmenu, IDM_STATUS as u32, MF_GRAYED);

    let ks_flags = MF_STRING | if ks_active { MF_CHECKED } else { MF_UNCHECKED };
    let _ = AppendMenuW(hmenu, ks_flags, IDM_KILLSWITCH, PCWSTR(wide_ks.as_ptr()));

    let sm_flags = MF_STRING | if sm_active { MF_CHECKED } else { MF_UNCHECKED };
    let _ = AppendMenuW(hmenu, sm_flags, IDM_SILENT, PCWSTR(wide_sm.as_ptr()));

    let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(hmenu, MF_STRING, IDM_RESTART_DAEMON, PCWSTR(wide_restart.as_ptr()));
    let _ = AppendMenuW(hmenu, MF_STRING, IDM_EXIT, PCWSTR(wide_exit.as_ptr()));

    let mut cursor_pos = POINT { x: 0, y: 0 };
    let _ = GetCursorPos(&mut cursor_pos);

    // Protocolo oficial Win32 para Menús de Notificación en Bandeja:
    // 1. Poner la ventana en primer plano para transferir el foco al menú
    let _ = SetForegroundWindow(hwnd);

    // 2. Desplegar el menú exactamente en las coordenadas del cursor del ratón (sobre el icono)
    // TPM_BOTTOMALIGN hace que el menú crezca hacia arriba desde el cursor si está en la barra inferior,
    // y TPM_RIGHTALIGN lo alinea hacia la izquierda del cursor para no salirse de la pantalla.
    let _ = TrackPopupMenu(
        hmenu,
        TPM_BOTTOMALIGN | TPM_RIGHTALIGN,
        cursor_pos.x,
        cursor_pos.y,
        0,
        hwnd,
        None,
    );

    // 3. Requerido por la documentación de Microsoft (KB135788) para forzar el cierre
    // inmediato del menú cuando el usuario hace clic fuera de él.
    let _ = PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0));
    let _ = DestroyMenu(hmenu);
}

unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_TRAYICON => {
            let event = (lparam.0 & 0xffff) as u32;
            match event {
                WM_RBUTTONUP => {
                    show_context_menu(hwnd);
                }
                WM_LBUTTONDBLCLK => {
                    open_tui_console();
                }
                // Si el usuario hace clic en el globo/notificación de Windows
                NIN_BALLOONUSERCLICK | WM_LBUTTONUP
                    if PENDING_PROMPT.lock().map(|g| g.is_some()).unwrap_or(false) => {
                        show_context_menu(hwnd);
                    }
                _ => {}
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let cmd_id = wparam.0 & 0xffff;
            match cmd_id {
                IDM_OPEN => open_tui_console(),
                IDM_PROMPT_BLOCK => {
                    if let Ok(mut lock) = PENDING_PROMPT.lock() {
                        if let Some(prompt) = lock.take() {
                            respond_prompt_ipc(prompt.prompt_id, firewallx_ipc::RuleAction::Block, None, false);
                            show_tray_balloon("🛑 FIREWALLx: Bloqueada", &format!("{} ha sido bloqueada permanentemente.", prompt.process_name));
                        }
                    }
                }
                IDM_PROMPT_ALLOW_5M => {
                    if let Ok(mut lock) = PENDING_PROMPT.lock() {
                        if let Some(prompt) = lock.take() {
                            respond_prompt_ipc(prompt.prompt_id, firewallx_ipc::RuleAction::Allow, Some(300), false);
                            show_tray_balloon("⏱️ FIREWALLx: Concedido 5 min", &format!("{} autorizada por 5 minutos.", prompt.process_name));
                        }
                    }
                }
                IDM_PROMPT_ALLOW_15M => {
                    if let Ok(mut lock) = PENDING_PROMPT.lock() {
                        if let Some(prompt) = lock.take() {
                            respond_prompt_ipc(prompt.prompt_id, firewallx_ipc::RuleAction::Allow, Some(900), false);
                            show_tray_balloon("⏱️ FIREWALLx: Concedido 15 min", &format!("{} autorizada por 15 minutos.", prompt.process_name));
                        }
                    }
                }
                IDM_PROMPT_ALLOW_1H => {
                    if let Ok(mut lock) = PENDING_PROMPT.lock() {
                        if let Some(prompt) = lock.take() {
                            respond_prompt_ipc(prompt.prompt_id, firewallx_ipc::RuleAction::Allow, Some(3600), false);
                            show_tray_balloon("⏱️ FIREWALLx: Concedido 1 hora", &format!("{} autorizada por 1 hora.", prompt.process_name));
                        }
                    }
                }
                IDM_PROMPT_ALLOW_ALWAYS => {
                    if let Ok(mut lock) = PENDING_PROMPT.lock() {
                        if let Some(prompt) = lock.take() {
                            respond_prompt_ipc(prompt.prompt_id, firewallx_ipc::RuleAction::Allow, None, false);
                            show_tray_balloon("🛡️ FIREWALLx: Permitido Siempre", &format!("{} autorizada de forma permanente.", prompt.process_name));
                        }
                    }
                }
                IDM_PROMPT_ALLOW_VPN => {
                    if let Ok(mut lock) = PENDING_PROMPT.lock() {
                        if let Some(prompt) = lock.take() {
                            respond_prompt_ipc(prompt.prompt_id, firewallx_ipc::RuleAction::Allow, None, true);
                            show_tray_balloon("🔒 FIREWALLx: Permitido Solo VPN", &format!("{} autorizada únicamente bajo interfaces VPN.", prompt.process_name));
                        }
                    }
                }
                IDM_PROMPT_DISMISS => {
                    if let Ok(mut lock) = PENDING_PROMPT.lock() {
                        *lock = None;
                    }
                }
                IDM_NEXT_APP_5M => arm_next_app_ipc(300),
                IDM_NEXT_APP_15M => arm_next_app_ipc(900),
                IDM_NEXT_APP_30M => arm_next_app_ipc(1800),
                IDM_NEXT_APP_1H => arm_next_app_ipc(3600),
                IDM_NEXT_APP_CANCEL => disarm_next_app_ipc(),
                IDM_KILLSWITCH => toggle_kill_switch_ipc(),
                IDM_SILENT => toggle_silent_mode_ipc(),
                IDM_RESTART_DAEMON => restart_daemon_proc(),
                IDM_EXIT => {
                    // Limpiar icono
                    let nid = NOTIFYICONDATAW {
                        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                        hWnd: hwnd,
                        uID: 1,
                        ..Default::default()
                    };
                    let _ = Shell_NotifyIconW(NIM_DELETE, &nid);

                    // BAJO-02: Cierre limpio del demonio (la sesión WFP dinámica se libera en Drop)
                    let _ = Command::new("cmd")
                        .creation_flags(CREATE_NO_WINDOW)
                        .args(["/c", "taskkill /IM firewallx-daemon.exe"])
                        .output();
                    std::thread::sleep(std::time::Duration::from_millis(1500));
                    // Forzar si no respondió
                    let _ = Command::new("cmd")
                        .creation_flags(CREATE_NO_WINDOW)
                        .args(["/c", "taskkill /F /IM firewallx-daemon.exe"])
                        .output();

                    PostQuitMessage(0);
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            let nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                ..Default::default()
            };
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn main() {
    unsafe {
        // Asegurar que el demonio está corriendo
        ensure_daemon_running();

        // MED-03: Sincronizar estado inicial desde el daemon y suscribirse a notificaciones
        sync_state_from_daemon();
        start_notification_listener();

        let class_name = w!("FIREWALLx_TrayClass");
        let hinstance = GetModuleHandleW(PCWSTR::null()).unwrap_or(HMODULE(std::ptr::null_mut()));

        let icon = load_tray_icon();

        let wnd_class = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: HINSTANCE(hinstance.0),
            lpszClassName: class_name,
            hIcon: icon,
            ..Default::default()
        };

        let _ = RegisterClassW(&wnd_class);

        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            class_name,
            w!("FIREWALLx Tray Monitor"),
            WS_POPUP,
            0,
            0,
            0,
            0,
            HWND(std::ptr::null_mut()),
            HMENU(std::ptr::null_mut()),
            HINSTANCE(hinstance.0),
            None,
        ).unwrap_or(HWND(std::ptr::null_mut()));

        TRAY_HWND_RAW.store(hwnd.0 as isize, Ordering::SeqCst);

        let mut nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: 1,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_TRAYICON,
            hIcon: icon,
            ..Default::default()
        };

        let tip = "FIREWALLx - Cortafuegos Soberano Windows 11\0";
        let tip_u16: Vec<u16> = tip.encode_utf16().collect();
        let copy_len = tip_u16.len().min(nid.szTip.len() - 1);
        nid.szTip[..copy_len].copy_from_slice(&tip_u16[..copy_len]);

        // Intentar registrar el icono en la barra de tareas; si Explorer está iniciando o reintentando, esperar
        for _ in 0..5 {
            let res = Shell_NotifyIconW(NIM_ADD, &nid);
            if res.as_bool() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }

        // Bucle de mensajes estándar de Windows
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, HWND(std::ptr::null_mut()), 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
