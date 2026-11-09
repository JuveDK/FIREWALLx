use std::path::{Path, PathBuf};
use std::process::Command;
use std::os::windows::process::CommandExt;
use std::thread;
use std::time::{Duration, Instant};
use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
use windows::core::PCWSTR;

const CREATE_NO_WINDOW: u32 = 0x08000000;

fn show_error_dialog(title: &str, message: &str) {
    let wide_title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let wide_msg: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let _ = MessageBoxW(
            windows::Win32::Foundation::HWND(std::ptr::null_mut()),
            PCWSTR(wide_msg.as_ptr()),
            PCWSTR(wide_title.as_ptr()),
            MB_ICONERROR | MB_OK,
        );
    }
}

fn get_base_dir() -> PathBuf {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            // Si está dentro de target/release o target/debug, apuntar a la raíz del proyecto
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
    // 1. En la carpeta raíz o carpeta actual
    let candidate = base.join(name);
    if candidate.exists() {
        return Some(candidate);
    }
    // 2. En target/release
    let candidate_rel = base.join("target").join("release").join(name);
    if candidate_rel.exists() {
        return Some(candidate_rel);
    }
    // 3. En bin/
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
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() }
}

fn relaunch_as_admin() -> bool {
    if let Ok(exe_path) = std::env::current_exe() {
        let exe_str = exe_path.to_string_lossy().to_string();
        let wide_exe: Vec<u16> = exe_str.encode_utf16().chain(std::iter::once(0)).collect();
        let wide_verb: Vec<u16> = "runas\0".encode_utf16().collect();

        unsafe {
            let hinst = windows::Win32::UI::Shell::ShellExecuteW(
                windows::Win32::Foundation::HWND(std::ptr::null_mut()),
                PCWSTR(wide_verb.as_ptr()),
                PCWSTR(wide_exe.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                windows::Win32::UI::WindowsAndMessaging::SW_NORMAL,
            );
            (hinst.0 as usize) > 32
        }
    } else {
        false
    }
}

fn main() {
    // 0. Comprobación y Elevación Automática de Privilegios de Administrador (UAC)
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

    let base = get_base_dir();

    let daemon_exe = match find_executable("firewallx-daemon.exe", &base) {
        Some(p) => p,
        None => {
            show_error_dialog(
                "FIREWALLx — Error de Inicialización",
                "No se encontró 'firewallx-daemon.exe'.\nAsegúrese de compilar el proyecto antes de iniciar.",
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

    // 1. Lanzar el Demonio central si no está en ejecución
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

    // 2. Lanzar el Monitor de Bandeja (Tray) si no está en ejecución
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

    // 3. Esperar activamente hasta que el Named Pipe esté listo (máximo 10 segundos)
    println!("[*] Sincronizando con el motor de kernel WFP...");
    let pipe_path = Path::new(r"\\.\pipe\firewallx_ipc");
    let start_wait = Instant::now();
    let mut pipe_ready = false;

    while start_wait.elapsed() < Duration::from_secs(10) {
        if pipe_path.exists() {
            pipe_ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }

    if !pipe_ready {
        println!("[!] Advertencia: Tiempo de espera del Named Pipe agotado. Iniciando interfaz de todos modos...");
    } else {
        println!("[✓] Conexión establecida con el kernel.");
    }

    // 4. Lanzar y ceder el control de la consola actual a la TUI interactiva
    println!("[*] Lanzando interfaz interactiva...");
    let mut child = match Command::new("cmd")
        .args(["/c", "start", "wt", "-w", "0", "nt", "--title", "FIREWALLx - Cortafuegos Soberano Windows 11", &tui_exe.to_string_lossy()])
        .spawn()
    {
        Ok(_) => return,
        Err(_) => {
            // Si wt (Windows Terminal) falla, lanzar directamente con cmd start estándar
            let _ = Command::new("cmd")
                .args(["/c", "start", "FIREWALLx - Cortafuegos Soberano Windows 11", &tui_exe.to_string_lossy()])
                .spawn();
            return;
        }
    };
}
