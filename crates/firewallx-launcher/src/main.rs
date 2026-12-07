use std::path::{Path, PathBuf};
use std::process::Command;
use std::os::windows::process::CommandExt;
use std::thread;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
use windows::Win32::System::Pipes::WaitNamedPipeW;
use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, EnumWindows, GetWindowTextW, MessageBoxW, SetForegroundWindow, ShowWindow,
    MB_ICONERROR, MB_OK, SW_RESTORE,
};
use windows::core::PCWSTR;

const CREATE_NO_WINDOW: u32 = 0x08000000;

/// Espera de forma limpia a que el Named Pipe del demonio acepte conexiones usando `WaitNamedPipeW`,
/// evitando sondas `Path::exists()` que abren y cierran handles fantasma sobre el servidor IPC.
fn wait_for_named_pipe(pipe_name: &str, timeout: Duration) -> bool {
    let wide_pipe: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    let start = Instant::now();
    while start.elapsed() < timeout {
        // SAFETY: `wide_pipe` es una cadena UTF-16 terminada en nulo válida durante toda la llamada Win32.
        let ready = unsafe { WaitNamedPipeW(PCWSTR(wide_pipe.as_ptr()), 200).as_bool() };
        if ready {
            return true;
        }
        thread::sleep(Duration::from_millis(150));
    }
    false
}

fn show_error_dialog(title: &str, message: &str) {
    let wide_title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let wide_msg: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: MessageBoxW es una API Win32 que muestra un cuadro modal nativo con punteros válidos a cadenas UTF-16 terminadas en nulo.
    unsafe {
        let _ = MessageBoxW(
            HWND(std::ptr::null_mut()),
            PCWSTR(wide_msg.as_ptr()),
            PCWSTR(wide_title.as_ptr()),
            MB_ICONERROR | MB_OK,
        );
    }
}

fn get_base_dir() -> PathBuf {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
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

fn find_executable(name: &str, base: &Path) -> Option<PathBuf> {
    let candidate = base.join(name);
    if candidate.exists() {
        return Some(candidate);
    }
    let candidate_rel = base.join("target").join("release").join(name);
    if candidate_rel.exists() {
        return Some(candidate_rel);
    }
    let candidate_cache = PathBuf::from(r"D:\RustBuildCache\target\release").join(name);
    if candidate_cache.exists() {
        return Some(candidate_cache);
    }
    let candidate_bin = base.join("bin").join(name);
    if candidate_bin.exists() {
        return Some(candidate_bin);
    }
    None
}

fn is_process_running(proc_name: &str) -> bool {
    let output = Command::new("tasklist")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["/FI", &format!("IMAGENAME eq {}", proc_name), "/NH"])
        .output();

    if let Ok(out) = output {
        let text = String::from_utf8_lossy(&out.stdout);
        text.to_lowercase().contains(&proc_name.to_lowercase())
    } else {
        false
    }
}

fn is_user_an_admin() -> bool {
    // SAFETY: IsUserAnAdmin consulta el token del proceso actual de forma segura sin efectos secundarios.
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() }
}

fn relaunch_as_admin() -> bool {
    if let Ok(exe_path) = std::env::current_exe() {
        let exe_str = exe_path.to_string_lossy().to_string();
        let wide_exe: Vec<u16> = exe_str.encode_utf16().chain(std::iter::once(0)).collect();
        let wide_verb: Vec<u16> = "runas\0".encode_utf16().collect();

        let args: Vec<String> = std::env::args().skip(1).map(|a| {
            if a.contains(' ') { format!("\"{}\"", a) } else { a }
        }).collect();
        let args_str = args.join(" ");
        let wide_params: Vec<u16> = args_str.encode_utf16().chain(std::iter::once(0)).collect();

        // SAFETY: ShellExecuteW solicita elevación UAC con cadenas UTF-16 válidas y terminadas en nulo.
        unsafe {
            let hinst = windows::Win32::UI::Shell::ShellExecuteW(
                HWND(std::ptr::null_mut()),
                PCWSTR(wide_verb.as_ptr()),
                PCWSTR(wide_exe.as_ptr()),
                if args_str.is_empty() { PCWSTR::null() } else { PCWSTR(wide_params.as_ptr()) },
                PCWSTR::null(),
                windows::Win32::UI::WindowsAndMessaging::SW_NORMAL,
            );
            (hinst.0 as usize) > 32
        }
    } else {
        false
    }
}

unsafe extern "system" fn enum_windows_find_tui(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if !windows::Win32::UI::WindowsAndMessaging::IsWindowVisible(hwnd).as_bool() {
        return BOOL(1);
    }
    let mut title_buf = [0u16; 512];
    let len = GetWindowTextW(hwnd, &mut title_buf);
    if len > 0 {
        let title = String::from_utf16_lossy(&title_buf[..len as usize]).to_lowercase();
        if !title.contains("tray monitor") && (title.contains("cortafuegos soberano") || title.contains("firewallx -") || title.contains("firewallx-tui")) {
            let out_ptr = lparam.0 as *mut HWND;
            *out_ptr = hwnd;
            return BOOL(0);
        }
    }
    BOOL(1)
}

fn focus_existing_tui_window() -> bool {
    let mut target_hwnd = HWND(std::ptr::null_mut());
    // SAFETY: EnumWindows itera las ventanas de nivel superior y pasa el puntero target_hwnd como LPARAM.
    unsafe {
        let _ = EnumWindows(Some(enum_windows_find_tui), LPARAM(&mut target_hwnd as *mut _ as isize));
        if !target_hwnd.0.is_null() {
            let _ = ShowWindow(target_hwnd, SW_RESTORE);
            let _ = SetForegroundWindow(target_hwnd);
            let _ = BringWindowToTop(target_hwnd);
            return true;
        }
    }
    false
}

fn send_queue_manual_prompt(path: &str) -> bool {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    if let Ok(rt) = rt {
        rt.block_on(async {
            if let Ok(mut client) = firewallx_ipc::IpcClientHelper::connect(firewallx_ipc::PIPE_NAME).await {
                let req = firewallx_ipc::IpcRequest::QueueManualPrompt { path: path.to_string() };
                firewallx_ipc::IpcClientHelper::send_request(&mut client, &req).await.is_ok()
            } else {
                false
            }
        })
    } else {
        false
    }
}

fn install_context_menu(base: &Path) {
    let launcher_exe = base.join("FIREWALLx.exe");
    let launcher_str = launcher_exe.to_string_lossy().to_string();
    let ico_path = base.join("assets").join("firewallx.ico");
    let ico_str = if ico_path.exists() {
        format!("\"{}\"", ico_path.to_string_lossy())
    } else {
        format!("\"{}\",0", launcher_str)
    };

    println!("[*] Registrando entrada en menu contextual de Windows Explorer...");
    println!("[*] Ejecutable: {}", launcher_str);
    println!("[*] Icono: {}", ico_str);

    // Asegurar que el verbo por defecto para archivos .exe siga siendo 'open'
    let _ = Command::new("reg")
        .args(["add", r"HKCR\exefile\shell", "/ve", "/d", "open", "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();

    let _ = Command::new("reg")
        .args(["add", r"HKCU\Software\Classes\exefile\shell", "/ve", "/d", "open", "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();

    // Registrar menú contextual de FIREWALLx con icono explícito entrecomillado
    let _ = Command::new("reg")
        .args(["add", r"HKCR\exefile\shell\FIREWALLx", "/ve", "/d", "Configurar permisos en FIREWALLx", "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();

    let _ = Command::new("reg")
        .args(["add", r"HKCR\exefile\shell\FIREWALLx", "/v", "Icon", "/d", &ico_str, "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();

    let _ = Command::new("reg")
        .args(["add", r"HKCR\exefile\shell\FIREWALLx\command", "/ve", "/d", &format!("\"{}\" --manage-app \"%1\"", launcher_str), "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();

    let _ = Command::new("reg")
        .args(["add", r"HKCU\Software\Classes\exefile\shell\FIREWALLx", "/ve", "/d", "Configurar permisos en FIREWALLx", "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();

    let _ = Command::new("reg")
        .args(["add", r"HKCU\Software\Classes\exefile\shell\FIREWALLx", "/v", "Icon", "/d", &ico_str, "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();

    let _ = Command::new("reg")
        .args(["add", r"HKCU\Software\Classes\exefile\shell\FIREWALLx\command", "/ve", "/d", &format!("\"{}\" --manage-app \"%1\"", launcher_str), "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();

    println!("[✓] Menu contextual registrado exitosamente con icono de escudo.");
}

fn uninstall_context_menu() {
    println!("[*] Desinstalando menu contextual...");
    let _ = Command::new("reg")
        .args(["delete", r"HKCR\exefile\shell\FIREWALLx", "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();

    let _ = Command::new("reg")
        .args(["delete", r"HKCU\Software\Classes\exefile\shell\FIREWALLx", "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    println!("[✓] Menu contextual eliminado.");
}

fn main() {
    let base = get_base_dir();

    // Comprobar flags especiales de instalación / desinstalación del menú contextual
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    if cli_args.iter().any(|a| a == "--install-context-menu") {
        if !is_user_an_admin() {
            let _ = relaunch_as_admin();
            return;
        }
        install_context_menu(&base);
        return;
    }
    if cli_args.iter().any(|a| a == "--uninstall-context-menu") {
        if !is_user_an_admin() {
            let _ = relaunch_as_admin();
            return;
        }
        uninstall_context_menu();
        return;
    }

    // Extraer argumento --manage-app si existe (sin indexación directa para cero bounds-checks innecesarios)
    let mut managed_app_path: Option<String> = None;
    let mut args_iter = cli_args.iter();
    while let Some(arg) = args_iter.next() {
        if arg == "--manage-app" {
            if let Some(next_val) = args_iter.next() {
                managed_app_path = Some(next_val.trim_matches('"').to_string());
                break;
            }
        } else if let Some(stripped) = arg.strip_prefix("--manage-app=") {
            managed_app_path = Some(stripped.trim_matches('"').to_string());
            break;
        }
    }

    // Si viene desde el menú contextual para gestionar una app:
    if let Some(target_path) = managed_app_path {
        // 1. Sensado: Si la TUI ya está abierta, no abrir segunda instancia
        if is_process_running("firewallx-tui.exe") {
            println!("[*] Instancia de FIREWALLx TUI detectada. Encolando alerta y enfocando ventana...");
            if !send_queue_manual_prompt(&target_path) && !is_user_an_admin() && relaunch_as_admin() {
                return;
            }
            let _ = focus_existing_tui_window();
            // Salir de inmediato: jamás abrir otra ventana ni ejecutar la app destino
            return;
        }

        // 2. Si la TUI no está abierta, verificar que el usuario sea Admin para iniciar el motor
        if !is_user_an_admin() && relaunch_as_admin() {
            return;
        }

        // Iniciar demonio si no está activo
        let daemon_exe = match find_executable("firewallx-daemon.exe", &base) {
            Some(p) => p,
            None => {
                show_error_dialog("FIREWALLx — Error", "No se encontró firewallx-daemon.exe");
                return;
            }
        };
        if !is_process_running("firewallx-daemon.exe") {
            let _ = Command::new(&daemon_exe)
                .current_dir(daemon_exe.parent().unwrap_or(&base))
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        }

        let tray_exe = find_executable("firewallx-tray.exe", &base);
        if let Some(tray) = tray_exe {
            if !is_process_running("firewallx-tray.exe") {
                let _ = Command::new(&tray)
                    .current_dir(tray.parent().unwrap_or(&base))
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn();
            }
        }

        // Esperar named pipe vía WaitNamedPipeW (sin conexiones fantasma por Path::exists)
        let _ = wait_for_named_pipe(r"\\.\pipe\firewallx_ipc", Duration::from_secs(10));

        // Encolar prompt en el demonio antes de abrir la TUI
        let _ = send_queue_manual_prompt(&target_path);

        // Lanzar la TUI limpiamente (solo el ejecutable de la TUI, sin pasar el target path como comando)
        let tui_exe = match find_executable("firewallx-tui.exe", &base) {
            Some(p) => p,
            None => {
                show_error_dialog("FIREWALLx — Error", "No se encontró firewallx-tui.exe");
                return;
            }
        };

        let tui_str = tui_exe.to_string_lossy().to_string();
        if Command::new("wt")
            .args(["-w", "new", "--title", "FIREWALLx - Cortafuegos Soberano Windows 11", &tui_str])
            .spawn()
            .is_err()
        {
            let _ = Command::new(&tui_exe)
                .creation_flags(0x00000010) // CREATE_NEW_CONSOLE
                .spawn();
        }
        return;
    }

    // Arranque normal de FIREWALLx (sin parámetros de app)
    // Evitar carreras por doble clic rápido sobre FIREWALLx.exe
    if firewallx_ipc::SingleInstanceGuard::is_already_running("FIREWALLx_Launcher_SingleInstance") {
        let _ = focus_existing_tui_window();
        return;
    }

    if !is_user_an_admin() {
        println!("[*] Solicitando elevacion de Administrador para control de Kernel WFP...");
        if relaunch_as_admin() {
            std::process::exit(0);
        } else {
            show_error_dialog(
                "FIREWALLx — Permisos Requeridos",
                "FIREWALLx requiere privilegios de Administrador para interactuar con el Kernel WFP de Windows 11.\nPor favor, confirme el cuadro de diálogo de UAC para continuar.",
            );
            return;
        }
    }

    let Some(_launcher_guard) = firewallx_ipc::SingleInstanceGuard::try_acquire("FIREWALLx_Launcher_SingleInstance") else {
        let _ = focus_existing_tui_window();
        return;
    };

    let daemon_exe = match find_executable("firewallx-daemon.exe", &base) {
        Some(p) => p,
        None => {
            show_error_dialog(
                "FIREWALLx — Error de Inicialización",
                "No se encontró 'firewallx-daemon.exe'.",
            );
            return;
        }
    };

    let tray_exe = find_executable("firewallx-tray.exe", &base);
    let tui_exe = match find_executable("firewallx-tui.exe", &base) {
        Some(p) => p,
        None => {
            show_error_dialog(
                "FIREWALLx — Error de Inicialización",
                "No se encontró 'firewallx-tui.exe'.",
            );
            return;
        }
    };

    println!("============================================================");
    println!("      FIREWALLx — Lanzador Oficial Nativo Windows 11        ");
    println!("============================================================");

    if !is_process_running("firewallx-daemon.exe") {
        println!("[*] Iniciando Demonio FIREWALLx en segundo plano...");
        let spawn_res = Command::new(&daemon_exe)
            .current_dir(daemon_exe.parent().unwrap_or(&base))
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();

        if let Err(e) = spawn_res {
            show_error_dialog(
                "FIREWALLx — Error de Daemon",
                &format!("No se pudo iniciar el demonio de seguridad: {}", e),
            );
            return;
        }
    } else {
        println!("[✓] Demonio FIREWALLx ya activo en segundo plano.");
    }

    if let Some(tray) = tray_exe {
        if !is_process_running("firewallx-tray.exe") {
            println!("[*] Iniciando Monitor de Bandeja (System Tray)...");
            let _ = Command::new(&tray)
                .current_dir(tray.parent().unwrap_or(&base))
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        } else {
            println!("[✓] Monitor de Bandeja ya activo.");
        }
    }

    // Sensado: Si la TUI ya está abierta en arranque normal, solo enfocarla
    if is_process_running("firewallx-tui.exe") {
        println!("[*] Interfaz de usuario ya activa. Enfocando ventana existente...");
        let _ = focus_existing_tui_window();
        return;
    }

    println!("[*] Sincronizando con el motor de kernel WFP...");
    let pipe_ready = wait_for_named_pipe(r"\\.\pipe\firewallx_ipc", Duration::from_secs(10));

    if !pipe_ready {
        println!("[!] Advertencia: Tiempo de espera del Named Pipe agotado. Iniciando interfaz de todos modos...");
    } else {
        println!("[✓] Conexión establecida con el kernel.");
    }

    println!("[*] Lanzando interfaz interactiva...");
    let tui_str = tui_exe.to_string_lossy().to_string();
    if Command::new("wt")
        .args(["-w", "new", "--title", "FIREWALLx - Cortafuegos Soberano Windows 11", &tui_str])
        .spawn()
        .is_err()
    {
        let _ = Command::new(&tui_exe)
            .creation_flags(0x00000010) // CREATE_NEW_CONSOLE
            .spawn();
    }
}
