#![windows_subsystem = "windows"]

use std::path::PathBuf;
use std::process::Command;
use std::os::windows::process::CommandExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use windows::core::*;
use windows::Win32::Foundation::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use firewallx_ipc::transport::IpcClientHelper;
use firewallx_ipc::{IpcRequest, IpcResponse, IpcNotification, IpcServerMessage, PIPE_NAME};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const CREATE_NEW_CONSOLE: u32 = 0x00000010;
const NIN_KEYSELECT_VAL: u32 = NIN_SELECT + 1;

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

static KILL_SWITCH_ACTIVE: AtomicBool = AtomicBool::new(false);
static SILENT_MODE_ACTIVE: AtomicBool = AtomicBool::new(false);
static NEXT_APP_ARMED: AtomicBool = AtomicBool::new(false);
static TRAY_HWND_RAW: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);
static LAST_OPEN_TUI_MS: AtomicU64 = AtomicU64::new(0);
static PENDING_PROMPTS: std::sync::Mutex<Vec<firewallx_ipc::AppPrompt>> = std::sync::Mutex::new(Vec::new());
static ACTIVE_POPUP_PROMPTS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<u64>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));
static POPUP_COOLDOWN: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
static POPUP_SERIAL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
        // Evitar lanzar un segundo demonio si ya está iniciando (ej. desde Task Scheduler al arrancar)
        let already_running = Command::new("tasklist")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/FI", "IMAGENAME eq firewallx-daemon.exe", "/NH"])
            .output()
            .map(|out| String::from_utf8_lossy(&out.stdout).to_lowercase().contains("firewallx-daemon.exe"))
            .unwrap_or(false);

        if !already_running {
            let _ = Command::new(&daemon_path)
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        }
    }
}

unsafe extern "system" fn enum_windows_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if hwnd.0 as isize == TRAY_HWND_RAW.load(Ordering::SeqCst) {
        return BOOL(1);
    }
    if !IsWindowVisible(hwnd).as_bool() {
        return BOOL(1);
    }
    let mut pid = 0u32;
    let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
    if pid == std::process::id() {
        return BOOL(1);
    }

    let mut title_buf = [0u16; 512];
    let len = GetWindowTextW(hwnd, &mut title_buf);
    if len > 0 {
        let title = String::from_utf16_lossy(&title_buf[..len as usize]).to_lowercase();
        if !title.contains("tray monitor") && (title.contains("cortafuegos soberano") || title.contains("firewallx -") || title.contains("firewallx-tui")) {
            let out_ptr = lparam.0 as *mut HWND;
            *out_ptr = hwnd;
            return BOOL(0); // Detener búsqueda, encontrado
        }
    }

    if pid != 0 && is_pid_firewallx_tui(pid) {
        let out_ptr = lparam.0 as *mut HWND;
        *out_ptr = hwnd;
        return BOOL(0);
    }
    BOOL(1)
}

fn is_pid_firewallx_tui(pid: u32) -> bool {
    // SAFETY: OpenProcess y QueryFullProcessImageNameW leen el nombre de imagen de un PID con un buffer delimitado.
    unsafe {
        use windows::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};
        if let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            let mut path_buf = [0u16; 512];
            let mut size = path_buf.len() as u32;
            let success = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, windows::core::PWSTR(path_buf.as_mut_ptr()), &mut size);
            let _ = CloseHandle(h);
            if success.is_ok() {
                let path = String::from_utf16_lossy(&path_buf[..size as usize]).to_lowercase();
                return path.ends_with("firewallx-tui.exe");
            }
        }
    }
    false
}

fn open_tui_console() {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let prev_ms = LAST_OPEN_TUI_MS.load(Ordering::SeqCst);
    if now_ms.saturating_sub(prev_ms) < 500 {
        return;
    }
    LAST_OPEN_TUI_MS.store(now_ms, Ordering::SeqCst);

    // 1. Verificar con el mutex de instancia única si la TUI realmente está ejecutándose
    if firewallx_ipc::SingleInstanceGuard::is_already_running("FIREWALLx_Tui_SingleInstance") {
        // SAFETY: EnumWindows y APIs de foco de ventana (ShowWindow, SetForegroundWindow) operan sobre HWNDs válidos.
        unsafe {
            let _ = AllowSetForegroundWindow(ASFW_ANY);
            let mut target_hwnd = HWND(std::ptr::null_mut());
            let _ = EnumWindows(Some(enum_windows_proc), LPARAM(&mut target_hwnd as *mut _ as isize));
            if !target_hwnd.0.is_null() {
                let _ = ShowWindow(target_hwnd, SW_RESTORE);
                let _ = SetForegroundWindow(target_hwnd);
                let _ = BringWindowToTop(target_hwnd);
                return;
            }
        }
    }

    // 2. Si el tray no tiene permisos de Administrador, delegar al lanzador con elevación UAC
    // SAFETY: IsUserAnAdmin consulta el token del proceso actual de forma segura sin mutar memoria.
    let is_admin = unsafe { IsUserAnAdmin().as_bool() };
    if !is_admin {
        let base = get_base_dir();
        let launcher_path = base.join("FIREWALLx.exe");
        let target_exe = if launcher_path.exists() {
            launcher_path
        } else {
            get_executable_path("firewallx-tui.exe")
        };
        if target_exe.exists() {
            let wide_exe: Vec<u16> = target_exe.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
            let wide_verb: Vec<u16> = "runas\0".encode_utf16().collect();
            // SAFETY: ShellExecuteW solicita elevación UAC con punteros UTF-16 válidos terminados en nulo.
            let res = unsafe {
                ShellExecuteW(
                    HWND(std::ptr::null_mut()),
                    PCWSTR(wide_verb.as_ptr()),
                    PCWSTR(wide_exe.as_ptr()),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    SW_NORMAL,
                )
            };
            if (res.0 as usize) > 32 {
                return;
            }
        }
    }

    // 3. Si no está abierta, abrirla en una ventana de terminal dedicada (-w new evita choques UAC con -w 0)
    let tui_path = get_executable_path("firewallx-tui.exe");
    if tui_path.exists() {
        let tui_str = tui_path.to_string_lossy().to_string();
        let wt_spawn = Command::new("wt")
            .args(["-w", "new", "--title", "FIREWALLx - Cortafuegos Soberano Windows 11", &tui_str])
            .spawn();

        if wt_spawn.is_err() {
            // Alternativa nativa directa en consola nueva de Windows (sin cmd /c start que oculta errores)
            let _ = Command::new(&tui_path)
                .creation_flags(CREATE_NEW_CONSOLE)
                .spawn();
        }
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

fn update_tray_tooltip(pending_count: usize) {
    let raw = TRAY_HWND_RAW.load(Ordering::SeqCst);
    if raw != 0 {
        let hwnd = HWND(raw as *mut std::ffi::c_void);
        let tip = if pending_count > 0 {
            format!("FIREWALLx - {} solicitud(es) pendiente(s) (Clic para abrir)\0", pending_count)
        } else {
            "FIREWALLx - Cortafuegos Soberano Windows 11\0".to_string()
        };
        // SAFETY: Shell_NotifyIconW actualiza el tooltip del icono en bandeja con NOTIFYICONDATAW válido.
        unsafe {
            let mut nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                uFlags: NIF_TIP | NIF_SHOWTIP,
                ..Default::default()
            };
            let tip_u16: Vec<u16> = tip.encode_utf16().collect();
            let copy_len = tip_u16.len().min(nid.szTip.len() - 1);
            nid.szTip[..copy_len].copy_from_slice(&tip_u16[..copy_len]);
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }
}

fn show_tray_balloon(title: &str, info: &str) {
    let raw = TRAY_HWND_RAW.load(Ordering::SeqCst);
    if raw != 0 {
        let hwnd = HWND(raw as *mut std::ffi::c_void);
        // SAFETY: Shell_NotifyIconW muestra una notificación nativa en la bandeja del sistema utilizando NOTIFYICONDATAW.
        unsafe {
            let mut nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                uFlags: NIF_INFO | NIF_SHOWTIP,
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

/// Muestra un cuadro de diálogo interactivo (Sí = Permitir siempre, No = Bloquear siempre, Cancelar = Posponer)
/// en un hilo dedicado para no bloquear el listener IPC ni el loop de mensajes del tray.
fn spawn_interactive_prompt_popup(prompt: firewallx_ipc::AppPrompt) {
    let norm_path = prompt.process_path.to_ascii_lowercase();
    {
        let Ok(mut cd) = POPUP_COOLDOWN.lock() else { return; };
        if let Some(prev) = cd.get(&norm_path) {
            if prev.elapsed() < std::time::Duration::from_secs(60) {
                return;
            }
        }
        if cd.len() > 256 {
            cd.clear();
        }
    }
    {
        let Ok(mut active) = ACTIVE_POPUP_PROMPTS.lock() else { return; };
        if !active.insert(prompt.prompt_id) {
            return;
        }
    }

    std::thread::spawn(move || {
        let _serial = POPUP_SERIAL_LOCK.lock();

        // Verificar que la alerta siga pendiente (pudo haberse resuelto desde la TUI mientras esperaba)
        let still_pending = PENDING_PROMPTS
            .lock()
            .map(|lock| lock.iter().any(|p| p.prompt_id == prompt.prompt_id || p.process_path.eq_ignore_ascii_case(&prompt.process_path)))
            .unwrap_or(true);
        if !still_pending {
            if let Ok(mut active) = ACTIVE_POPUP_PROMPTS.lock() {
                active.remove(&prompt.prompt_id);
            }
            return;
        }

        let origin_label = match prompt.origin {
            firewallx_ipc::AppOrigin::UserManual => "Usuario Manual",
            firewallx_ipc::AppOrigin::BackgroundAuto => "Segundo Plano / Servicio",
            firewallx_ipc::AppOrigin::Suspicious => "SOSPECHOSO (Temp/LOLBin)",
            firewallx_ipc::AppOrigin::ExplicitRule => "Explícita",
        };
        let scope_label = match prompt.network_scope {
            firewallx_ipc::NetworkScope::Loopback => "Local / Loopback",
            firewallx_ipc::NetworkScope::LocalNetwork => "Red Interna (LAN)",
            firewallx_ipc::NetworkScope::Internet => "Internet (WAN)",
        };
        let title_str = if prompt.is_lolbin || prompt.origin == firewallx_ipc::AppOrigin::Suspicious {
            "FIREWALLx — Alerta de Proceso Sospechoso"
        } else {
            "FIREWALLx — Solicitud de Salida de Red"
        };
        let body_str = format!(
            "Aplicación: {} (PID: {})\nRuta: {}\nDestino: {}:{} ({})\nÁmbito: {} | Origen: {}\n\n¿Permitir acceso de red a esta aplicación?\n• Sí = Permitir siempre\n• No = Bloquear siempre\n• Cancelar = Posponer (gestionar en consola)",
            prompt.process_name,
            prompt.pid,
            prompt.process_path,
            prompt.remote_ip,
            prompt.remote_port,
            prompt.protocol,
            scope_label,
            origin_label
        );

        let wide_title: Vec<u16> = title_str.encode_utf16().chain(std::iter::once(0)).collect();
        let wide_body: Vec<u16> = body_str.encode_utf16().chain(std::iter::once(0)).collect();
        let icon_flag = if prompt.is_lolbin || prompt.origin == firewallx_ipc::AppOrigin::Suspicious {
            MB_ICONWARNING
        } else {
            MB_ICONQUESTION
        };

        // SAFETY: MessageBoxW recibe punteros nulos terminados en 0 válidos mientras dura la llamada.
        let choice = unsafe {
            MessageBoxW(
                HWND(std::ptr::null_mut()),
                PCWSTR(wide_body.as_ptr()),
                PCWSTR(wide_title.as_ptr()),
                MB_YESNOCANCEL | icon_flag | MB_TOPMOST | MB_SETFOREGROUND,
            )
        };

        if let Ok(mut active) = ACTIVE_POPUP_PROMPTS.lock() {
            active.remove(&prompt.prompt_id);
        }

        let action_opt = if choice == IDYES {
            Some(firewallx_ipc::RuleAction::Allow)
        } else if choice == IDNO {
            Some(firewallx_ipc::RuleAction::Block)
        } else {
            if let Ok(mut cd) = POPUP_COOLDOWN.lock() {
                cd.insert(prompt.process_path.to_ascii_lowercase(), std::time::Instant::now());
            }
            None
        };

        if let Some(action) = action_opt {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                let prompt_id = prompt.prompt_id;
                let proc_path = prompt.process_path.clone();
                rt.block_on(async move {
                    if let Ok(mut client) = IpcClientHelper::connect(PIPE_NAME).await {
                        let _ = IpcClientHelper::send_request(
                            &mut client,
                            &IpcRequest::RespondAppPrompt {
                                prompt_id,
                                action,
                                duration_seconds: None,
                                vpn_only: false,
                            },
                        )
                        .await;
                    }
                });
                let rem = if let Ok(mut lock) = PENDING_PROMPTS.lock() {
                    lock.retain(|p| p.prompt_id != prompt_id && !p.process_path.eq_ignore_ascii_case(&proc_path));
                    lock.len()
                } else {
                    0
                };
                update_tray_tooltip(rem);
            }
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
                    let Ok(mut pipe) = IpcClientHelper::connect(PIPE_NAME).await else {
                        // Esperar a que el daemon esté disponible
                        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
                        continue;
                    };

                    // Primera sincronización de estado y cola de alertas pendientes
                    if let Ok(IpcResponse::Status { stats, pending_prompts, .. }) = IpcClientHelper::send_request(&mut pipe, &IpcRequest::GetStatus).await {
                        KILL_SWITCH_ACTIVE.store(stats.kill_switch_active, Ordering::SeqCst);
                        SILENT_MODE_ACTIVE.store(stats.silent_mode_active, Ordering::SeqCst);
                        let pending_len = if let Ok(mut lock) = PENDING_PROMPTS.lock() {
                            *lock = pending_prompts;
                            lock.len()
                        } else {
                            0
                        };
                        update_tray_tooltip(pending_len);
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

                                    let body = format!("{} - {}{}\n{}\nHaz clic aquí para abrir la terminal y gestionar el permiso.", scope_tag, prompt.process_name, port_label, origin_label);

                                    // Encolar alerta sin sobrescribir las pendientes anteriores
                                    let pending_count = if let Ok(mut lock) = PENDING_PROMPTS.lock() {
                                        if !lock.iter().any(|p| p.prompt_id == prompt.prompt_id || p.process_path.eq_ignore_ascii_case(&prompt.process_path)) {
                                            lock.push(prompt.clone());
                                        }
                                        lock.len()
                                    } else {
                                        1
                                    };

                                    let final_title = if pending_count > 1 {
                                        format!("{} ({} pendientes)", title, pending_count)
                                    } else {
                                        title.to_string()
                                    };

                                    let final_body = if pending_count > 1 {
                                        format!("{} - {}{}\n{} (+{} más en cola)\nHaz clic aquí para gestionarlas en la terminal.", scope_tag, prompt.process_name, port_label, origin_label, pending_count - 1)
                                    } else {
                                        body
                                    };

                                    // Notificación no intrusiva en bandeja + actualizar tooltip + popup interactivo
                                    update_tray_tooltip(pending_count);
                                    show_tray_balloon(&final_title, &final_body);
                                    spawn_interactive_prompt_popup(prompt);
                                }
                                IpcServerMessage::Notification(IpcNotification::PromptResolved { prompt_id, process_path }) => {
                                    if let Ok(mut active) = ACTIVE_POPUP_PROMPTS.lock() {
                                        active.remove(&prompt_id);
                                    }
                                    // Sincronización cruzada: retirar solo la alerta resuelta sin borrar las demás pendientes
                                    let rem = if let Ok(mut lock) = PENDING_PROMPTS.lock() {
                                        lock.retain(|p| p.prompt_id != prompt_id && !p.process_path.eq_ignore_ascii_case(&process_path));
                                        lock.len()
                                    } else {
                                        0
                                    };
                                    update_tray_tooltip(rem);
                                }
                                IpcServerMessage::Notification(IpcNotification::IntegrityWarning { app_name, exe_path, .. }) => {
                                    show_tray_balloon(
                                        "⚠️ FIREWALLx: Aplicación Modificada en Disco",
                                        &format!("'{}' cambió su firma SHA-256 ({}).\nHaz clic aquí para abrir la terminal y actualizar o bloquear.", app_name, exe_path)
                                    );
                                }
                                IpcServerMessage::Notification(IpcNotification::ApiTicketPrompt(req)) => {
                                    show_tray_balloon(
                                        "🔑 FIREWALLx: Solicitud de Ticket API",
                                        &format!("'{}' (PID: {}) solicita acceso API ({}).\nHaz clic aquí para aprobar o denegar en la terminal.", req.client_name, req.client_pid, req.scope)
                                    );
                                }
                                IpcServerMessage::Notification(IpcNotification::QueuesCleared) => {
                                    if let Ok(mut active) = ACTIVE_POPUP_PROMPTS.lock() {
                                        active.clear();
                                    }
                                    if let Ok(mut lock) = PENDING_PROMPTS.lock() {
                                        lock.clear();
                                    }
                                    update_tray_tooltip(0);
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

// SAFETY: LoadImageW y LoadIconW cargan recursos de iconos Win32 sin mutar memoria ajena.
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

// SAFETY: CreatePopupMenu y TrackPopupMenu interactúan con la interfaz de menús de Windows sobre el HWND del tray.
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
                WM_RBUTTONUP | WM_CONTEXTMENU => {
                    show_context_menu(hwnd);
                }
                WM_LBUTTONDBLCLK | NIN_BALLOONUSERCLICK | NIN_SELECT | NIN_KEYSELECT_VAL | WM_LBUTTONUP => {
                    open_tui_console();
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let cmd_id = wparam.0 & 0xffff;
            match cmd_id {
                IDM_OPEN => open_tui_console(),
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
    // Guardia RAII de instancia única: jamás duplicar iconos ni escuchas en bandeja
    let Some(_single_instance_guard) = firewallx_ipc::SingleInstanceGuard::try_acquire("FIREWALLx_Tray_SingleInstance") else {
        return;
    };

    // SAFETY: Registro de clase de ventana Win32 y bucle de mensajes GetMessageW estándar.
    unsafe {
        // Asegurar que el demonio está corriendo
        ensure_daemon_running();

        // MED-03: Suscribirse a notificaciones IPC (realiza GetStatus inicial apenas conecta)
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
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP,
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
                nid.Anonymous.uVersion = NOTIFYICON_VERSION_4;
                let _ = Shell_NotifyIconW(NIM_SETVERSION, &nid);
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
