pub mod app;
pub mod ui;
pub mod mouse;

use std::io::stdout;
use std::time::Duration;
use anyhow::Result;
use crossterm::{
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers, MouseEventKind, MouseButton},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use tokio::sync::{mpsc, oneshot, watch};

use app::{AppState, ActiveTab};
use mouse::{handle_mouse_click, handle_mouse_scroll, TuiAction};
use ui::render_ui;
use firewallx_ipc::{
    IpcRequest, IpcResponse, IpcNotification, IpcServerMessage,
    IpcClientHelper, PIPE_NAME, RuleAction
};

type IpcRequestMsg = (IpcRequest, oneshot::Sender<Result<IpcResponse>>);

enum BgUpdate {
    Status {
        mode: firewallx_ipc::FirewallMode,
        telemetry_profile: String,
        sniffer_active: bool,
        stats: firewallx_ipc::SystemStats,
        pending_prompts: Vec<firewallx_ipc::AppPrompt>,
        pending_integrity_warnings: Vec<firewallx_ipc::IntegrityWarningInfo>,
        pending_ticket_prompts: Vec<firewallx_ipc::ApiTicketRequest>,
        pending_expired_notices: Vec<firewallx_ipc::ExpiredRuleNotice>,
    },
    Connections(Vec<firewallx_ipc::ActiveConnectionInfo>),
    Rules {
        app_rules: Vec<firewallx_ipc::AppRule>,
        port_rules: Vec<firewallx_ipc::PortRule>,
        ip_rules: Vec<firewallx_ipc::IpRule>,
        service_rules: Vec<firewallx_ipc::ServiceRule>,
    },
    Tickets(usize),
}

async fn send_ipc_req(
    req_tx: &mpsc::Sender<IpcRequestMsg>,
    req: IpcRequest,
) -> Option<IpcResponse> {
    let (resp_tx, resp_rx) = oneshot::channel();
    if req_tx.send((req, resp_tx)).await.is_ok() {
        // 6000ms: holgado para operaciones WFP + corte de sockets sin desconectar el pipe
        tokio::time::timeout(Duration::from_millis(6000), resp_rx)
            .await
            .ok()
            .and_then(|r| r.ok())
            .and_then(|r| r.ok())
    } else {
        None
    }
}

fn report_ipc_result(app: &mut AppState, resp: Option<IpcResponse>, ok_prefix: &str) -> bool {
    match resp {
        Some(IpcResponse::Ok(msg)) => {
            app.set_status(&format!("{}{}", ok_prefix, msg));
            true
        }
        Some(IpcResponse::Error(err)) => {
            app.set_status(&format!("[!] {}", err));
            false
        }
        Some(_) => {
            app.set_status(ok_prefix.trim_end());
            true
        }
        None => {
            app.set_status("[!] Sin respuesta del demonio FIREWALLx (verifique que firewallx-daemon esté activo)");
            false
        }
    }
}

async fn refresh_rules_and_stats(
    req_tx: &mpsc::Sender<IpcRequestMsg>,
    app: &mut AppState,
) {
    if let Some(IpcResponse::Rules { app_rules, port_rules, ip_rules, service_rules }) =
        send_ipc_req(req_tx, IpcRequest::GetRules).await
    {
        app.update_rules(app_rules, port_rules, ip_rules, service_rules);
    }
    if app.active_tab == ActiveTab::Connections || app.active_tab == ActiveTab::PortRules {
        if let Some(IpcResponse::ActiveConnections(conns)) =
            send_ipc_req(req_tx, IpcRequest::GetActiveConnections).await
        {
            app.update_connections(conns);
        }
    }
    if let Some(IpcResponse::Status { stats, .. }) =
        send_ipc_req(req_tx, IpcRequest::GetStatus).await
    {
        app.stats = stats;
    }
}

async fn execute_submit_add_port_rule(
    req_tx: &mpsc::Sender<IpcRequestMsg>,
    app: &mut AppState,
) -> bool {
    let port_str = app.add_port_input_port.trim().to_string();
    let parsed = if let Some((s_str, e_str)) = port_str.split_once('-') {
        match (s_str.trim().parse::<u16>(), e_str.trim().parse::<u16>()) {
            (Ok(s), Ok(e)) if s > 0 && s <= e => Some((s, e)),
            _ => None,
        }
    } else {
        match port_str.parse::<u16>() {
            Ok(p) if p > 0 => Some((p, p)),
            _ => None,
        }
    };

    if let Some((port_start, port_end)) = parsed {
        let protocol = match app.add_port_input_protocol {
            0 => firewallx_ipc::NetProtocol::Tcp,
            1 => firewallx_ipc::NetProtocol::Udp,
            _ => firewallx_ipc::NetProtocol::Any,
        };
        let direction = match app.add_port_input_direction {
            0 => firewallx_ipc::RuleDirection::Outbound,
            1 => firewallx_ipc::RuleDirection::Inbound,
            _ => firewallx_ipc::RuleDirection::Both,
        };
        let action = match app.add_port_input_action {
            0 => firewallx_ipc::RuleAction::Block,
            _ => firewallx_ipc::RuleAction::Allow,
        };
        let description = if app.add_port_input_desc.trim().is_empty() {
            if port_start == port_end {
                format!("Regla manual puerto {}", port_start)
            } else {
                format!("Regla manual rango {}-{}", port_start, port_end)
            }
        } else {
            app.add_port_input_desc.trim().to_string()
        };

        let rule = firewallx_ipc::PortRule {
            id: 0,
            port_start,
            port_end,
            protocol,
            direction,
            action,
            description,
            enabled: true,
            hit_count: 0,
            wfp_filter_id: None,
        };

        let _ = send_ipc_req(req_tx, IpcRequest::AddPortRule(rule)).await;
        app.add_port_modal_open = false;
        app.add_port_input_port.clear();
        app.add_port_input_desc.clear();
        app.set_status(&format!("🛡️ Regla de puerto(s) {} guardada en kernel", port_str));
        refresh_rules_and_stats(req_tx, app).await;
        true
    } else {
        app.set_status("[!] Error: Ingrese un puerto válido (1-65535) o rango (ej: 8000-8080)");
        false
    }
}

#[cfg(windows)]
fn focus_existing_tui_window() {
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, EnumWindows, GetWindowTextW, GetWindowThreadProcessId,
        SetForegroundWindow, ShowWindow, SW_RESTORE,
    };

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if !windows::Win32::UI::WindowsAndMessaging::IsWindowVisible(hwnd).as_bool() {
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
            if !title.contains("tray monitor")
                && (title.contains("cortafuegos soberano") || title.contains("firewallx -") || title.contains("firewallx-tui"))
            {
                let out_ptr = lparam.0 as *mut HWND;
                *out_ptr = hwnd;
                return BOOL(0);
            }
        }
        BOOL(1)
    }

    // SAFETY: EnumWindows y APIs de foco operan sobre HWNDs válidos de nivel superior.
    unsafe {
        let mut target_hwnd = HWND(std::ptr::null_mut());
        let _ = EnumWindows(Some(enum_proc), LPARAM(&mut target_hwnd as *mut _ as isize));
        if !target_hwnd.0.is_null() {
            let _ = ShowWindow(target_hwnd, SW_RESTORE);
            let _ = SetForegroundWindow(target_hwnd);
            let _ = BringWindowToTop(target_hwnd);
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
        use windows::Win32::UI::WindowsAndMessaging::SW_NORMAL;
        use windows::core::PCWSTR;

        // Si ya hay otra instancia de la TUI abierta, solo enfocarla (y enviar --manage-app si aplica)
        if firewallx_ipc::SingleInstanceGuard::is_already_running("FIREWALLx_Tui_SingleInstance") {
            let cli_args: Vec<String> = std::env::args().collect();
            for i in 0..cli_args.len() {
                if (cli_args[i] == "--manage-app" && i + 1 < cli_args.len()) || cli_args[i].starts_with("--manage-app=") {
                    let target_path = if cli_args[i].starts_with("--manage-app=") {
                        cli_args[i]["--manage-app=".len()..].trim_matches('"').to_string()
                    } else {
                        cli_args[i + 1].trim_matches('"').to_string()
                    };
                    if let Ok(mut client) = IpcClientHelper::connect(PIPE_NAME).await {
                        let _ = IpcClientHelper::send_request(&mut client, &IpcRequest::QueueManualPrompt { path: target_path }).await;
                    }
                    break;
                }
            }
            focus_existing_tui_window();
            return Ok(());
        }

        // Garantizar privilegios de Administrador para poder conectar al Named Pipe del daemon elevado
        // SAFETY: IsUserAnAdmin y ShellExecuteW son llamadas Win32 estándar con cadenas UTF-16 terminadas en nulo.
        let is_admin = unsafe { IsUserAnAdmin().as_bool() };
        if !is_admin {
            if let Ok(exe_path) = std::env::current_exe() {
                let exe_str = exe_path.to_string_lossy().to_string();
                let wide_exe: Vec<u16> = exe_str.encode_utf16().chain(std::iter::once(0)).collect();
                let wide_verb: Vec<u16> = "runas\0".encode_utf16().collect();
                let args: Vec<String> = std::env::args().skip(1).map(|a| {
                    if a.contains(' ') { format!("\"{}\"", a) } else { a }
                }).collect();
                let args_str = args.join(" ");
                let wide_params: Vec<u16> = args_str.encode_utf16().chain(std::iter::once(0)).collect();
                let res = unsafe {
                    ShellExecuteW(
                        HWND(std::ptr::null_mut()),
                        PCWSTR(wide_verb.as_ptr()),
                        PCWSTR(wide_exe.as_ptr()),
                        if args_str.is_empty() { PCWSTR::null() } else { PCWSTR(wide_params.as_ptr()) },
                        PCWSTR::null(),
                        SW_NORMAL,
                    )
                };
                if (res.0 as usize) > 32 {
                    return Ok(());
                }
            }
        }
    }

    // Guardia RAII de instancia única: si ya hay una TUI abierta, reenviar --manage-app (si existe), enfocarla y salir
    let Some(_single_instance_guard) = firewallx_ipc::SingleInstanceGuard::try_acquire("FIREWALLx_Tui_SingleInstance") else {
        let cli_args: Vec<String> = std::env::args().collect();
        for i in 0..cli_args.len() {
            if (cli_args[i] == "--manage-app" && i + 1 < cli_args.len()) || cli_args[i].starts_with("--manage-app=") {
                let target_path = if cli_args[i].starts_with("--manage-app=") {
                    cli_args[i]["--manage-app=".len()..].trim_matches('"').to_string()
                } else {
                    cli_args[i + 1].trim_matches('"').to_string()
                };
                if let Ok(mut client) = IpcClientHelper::connect(PIPE_NAME).await {
                    let _ = IpcClientHelper::send_request(&mut client, &IpcRequest::QueueManualPrompt { path: target_path }).await;
                }
                break;
            }
        }
        #[cfg(windows)]
        focus_existing_tui_window();
        return Ok(());
    };
    #[cfg(windows)]
    // SAFETY: SetConsoleTitleW, GetConsoleWindow y SendMessageW operan sobre handles válidos de consola Win32.
    unsafe {
        use windows::Win32::System::Console::{GetConsoleWindow, SetConsoleTitleW};
        use windows::Win32::UI::WindowsAndMessaging::{
            SendMessageW, WM_SETICON, ICON_BIG, ICON_SMALL, LoadImageW, IMAGE_ICON,
            LR_LOADFROMFILE, LR_DEFAULTSIZE, HICON,
        };
        use windows::core::PCWSTR;

        let wide_title: Vec<u16> = "FIREWALLx - Cortafuegos Soberano Windows 11\0".encode_utf16().collect();
        let _ = SetConsoleTitleW(PCWSTR(wide_title.as_ptr()));

        let hwnd = GetConsoleWindow();
        if !hwnd.0.is_null() {
            let base_candidates = [
                std::path::PathBuf::from("assets\\firewallx.ico"),
                std::path::PathBuf::from("..\\..\\assets\\firewallx.ico"),
            ];
            let ico_path = base_candidates.into_iter().find(|p| p.exists())
                .or_else(|| {
                    std::env::current_exe().ok().and_then(|exe| {
                        exe.parent().and_then(|p1| {
                            let a1 = p1.join("assets").join("firewallx.ico");
                            if a1.exists() { Some(a1) } else {
                                p1.parent().and_then(|p2| p2.parent().map(|p3| p3.join("assets").join("firewallx.ico")))
                            }
                        })
                    })
                });

            if let Some(ico) = ico_path {
                if ico.exists() {
                    let wide_ico: Vec<u16> = ico.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
                    if let Ok(h) = LoadImageW(
                        windows::Win32::Foundation::HINSTANCE(std::ptr::null_mut()),
                        PCWSTR(wide_ico.as_ptr()),
                        IMAGE_ICON,
                        0,
                        0,
                        LR_LOADFROMFILE | LR_DEFAULTSIZE,
                    ) {
                        let icon = HICON(h.0);
                        let _ = SendMessageW(hwnd, WM_SETICON, windows::Win32::Foundation::WPARAM(ICON_BIG as usize), windows::Win32::Foundation::LPARAM(icon.0 as isize));
                        let _ = SendMessageW(hwnd, WM_SETICON, windows::Win32::Foundation::WPARAM(ICON_SMALL as usize), windows::Win32::Foundation::LPARAM(icon.0 as isize));
                    }
                }
            }
        }
    }

    // Instalar gancho de pánico para restaurar la consola de Windows pase lo que pase
    let default_panic = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(std::io::stdout(), LeaveAlternateScreen, DisableMouseCapture);
        default_panic(info);
    }));

    enable_raw_mode()?;
    let mut stdout = stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = AppState::new();

    // Detección de invocación desde el Menú Contextual del mouse de Windows Explorer
    let cli_args: Vec<String> = std::env::args().collect();
    for i in 0..cli_args.len() {
        if (cli_args[i] == "--manage-app" && i + 1 < cli_args.len()) || cli_args[i].starts_with("--manage-app=") {
            let target_path = if cli_args[i].starts_with("--manage-app=") {
                cli_args[i]["--manage-app=".len()..].trim_matches('"').to_string()
            } else {
                cli_args[i + 1].trim_matches('"').to_string()
            };
            let app_name = std::path::Path::new(&target_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Aplicación")
                .to_string();

            let prompt = firewallx_ipc::AppPrompt {
                prompt_id: 0,
                pid: 0,
                process_name: app_name.clone(),
                process_path: target_path.clone(),
                sha256_hash: None,
                remote_ip: "Cualquiera (Menú Contextual)".to_string(),
                remote_port: 0,
                protocol: "Todos".to_string(),
                domain: None,
                is_lolbin: false,
                lolbin_warning: None,
                timestamp: chrono::Utc::now(),
                origin: firewallx_ipc::AppOrigin::UserManual,
                inherited_port: None,
                vpn_only: false,
                network_scope: firewallx_ipc::NetworkScope::Internet,
            };
            app.active_prompt.push_front(prompt);
            app.set_status(&format!("Configurando permisos para '{}' desde menú contextual", app_name));
            break;
        }
    }

    // Canales para el actor de fondo IPC
    let (req_tx, mut req_rx) = mpsc::channel::<IpcRequestMsg>(32);
    let (notif_tx, mut notif_rx) = mpsc::unbounded_channel::<IpcNotification>();
    let (conn_status_tx, conn_status_rx) = watch::channel::<bool>(false);

    // Tarea asíncrona dedicada: Conexión y gestión continua del Named Pipe
    tokio::spawn(async move {
        loop {
            match IpcClientHelper::connect(PIPE_NAME).await {
                Ok(client) => {
                    let _ = conn_status_tx.send(true);
                    let (mut reader, mut writer) = tokio::io::split(client);

                    // Canal interno para canalizar las respuestas hacia la petición en curso
                    let (resp_dispatch_tx, mut resp_dispatch_rx) = mpsc::channel::<IpcResponse>(32);

                    // Tarea dedicada SOLO a leer del pipe sin cancelaciones de select!
                    let notif_tx_reader = notif_tx.clone();
                    let reader_handle = tokio::spawn(async move {
                        use tokio::io::AsyncReadExt;
                        loop {
                            let mut len_buf = [0u8; 4];
                            match reader.read_exact(&mut len_buf).await {
                                Ok(_) => {},
                                Err(_) => break, // Pipe desconectado
                            }
                            let len = u32::from_be_bytes(len_buf) as usize;
                            if len == 0 || len > 10 * 1024 * 1024 {
                                break;
                            }
                            let mut buf = vec![0u8; len];
                            if reader.read_exact(&mut buf).await.is_err() {
                                break;
                            }
                            if let Ok(msg) = serde_json::from_slice::<IpcServerMessage>(&buf) {
                                match msg {
                                    IpcServerMessage::Notification(notif) => {
                                        let _ = notif_tx_reader.send(notif);
                                    }
                                    IpcServerMessage::Response(resp) => {
                                        let _ = resp_dispatch_tx.send(resp).await;
                                    }
                                }
                            }
                        }
                    });

                    // Bucle de escritura y despacho de peticiones
                    use tokio::io::AsyncWriteExt;
                    while let Some((req, resp_tx)) = req_rx.recv().await {
                        let Ok(buf) = serde_json::to_vec(&req) else { continue };
                        let len = (buf.len() as u32).to_be_bytes();
                        if writer.write_all(&len).await.is_err()
                            || writer.write_all(&buf).await.is_err()
                            || writer.flush().await.is_err()
                        {
                            let _ = resp_tx.send(Err(anyhow::anyhow!("Fallo al escribir en pipe")));
                            break;
                        }

                        // Esperar la respuesta correspondiente (6000ms para soportar cargas pesadas sin desconectar)
                        match tokio::time::timeout(Duration::from_millis(6000), resp_dispatch_rx.recv()).await {
                            Ok(Some(resp)) => {
                                let _ = resp_tx.send(Ok(resp));
                            }
                            _ => {
                                let _ = resp_tx.send(Err(anyhow::anyhow!("Timeout o pipe cerrado esperando respuesta")));
                                break;
                            }
                        }
                    }

                    reader_handle.abort();
                    let _ = conn_status_tx.send(false);
                }
                Err(_) => {
                    let _ = conn_status_tx.send(false);
                    tokio::time::sleep(Duration::from_millis(1000)).await;
                }
            }
        }
    });

    // Esperar activamente a que se establezca la primera conexión con el demonio (hasta 2500ms)
    let start_wait = std::time::Instant::now();
    while !*conn_status_rx.borrow() && start_wait.elapsed() < Duration::from_millis(2500) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Cargar estado inicial si está conectado
    if *conn_status_rx.borrow() {
        app.set_status("Conectado con éxito al Demonio FIREWALLx");
        if let Some(IpcResponse::Status { mode, telemetry_profile, sniffer_active, stats, pending_prompts, pending_integrity_warnings, pending_ticket_prompts, pending_expired_notices, .. }) =
            send_ipc_req(&req_tx, IpcRequest::GetStatus).await
        {
            app.mode = mode;
            app.telemetry_profile = telemetry_profile;
            app.sniffer_active = sniffer_active;
            app.kill_switch_active = stats.kill_switch_active;
            app.silent_mode_active = stats.silent_mode_active;
            app.stats = stats;
            // Hidratar inmediatamente TODAS las alertas pendientes que ya existían en el demonio
            for p in pending_prompts {
                if !app.active_prompt.iter().any(|existing| existing.prompt_id == p.prompt_id || existing.process_path.eq_ignore_ascii_case(&p.process_path)) {
                    app.active_prompt.push_back(p);
                }
            }
            for w in pending_integrity_warnings {
                if !app.active_integrity_prompt.iter().any(|(_, existing, _, _)| existing.eq_ignore_ascii_case(&w.exe_path)) {
                    app.active_integrity_prompt.push_back((w.app_name, w.exe_path, w.expected_hash, w.current_hash));
                }
            }
            for t in pending_ticket_prompts {
                if !app.active_ticket_prompt.iter().any(|existing| existing.request_id == t.request_id) {
                    app.active_ticket_prompt.push_back(t);
                }
            }
            for e in pending_expired_notices {
                if !app.expired_notice.iter().any(|(_, existing, _)| existing.eq_ignore_ascii_case(&e.exe_path)) {
                    app.expired_notice.push_back((e.app_name, e.exe_path, e.expired_at));
                }
            }
        }

        if let Some(IpcResponse::Rules { app_rules, port_rules, ip_rules, service_rules }) =
            send_ipc_req(&req_tx, IpcRequest::GetRules).await
        {
            app.update_rules(app_rules, port_rules, ip_rules, service_rules);
        }

        if let Some(IpcResponse::ActiveConnections(conns)) =
            send_ipc_req(&req_tx, IpcRequest::GetActiveConnections).await
        {
            app.update_connections(conns);
        }

        if let Some(IpcResponse::RecentPackets(packets)) =
            send_ipc_req(&req_tx, IpcRequest::GetRecentPackets).await
        {
            for pkt in packets {
                app.add_packet(pkt);
            }
            app.apply_sort_sniffer();
        }
    } else {
        app.set_status("[!] Modo Independiente: Demonio no detectado (Inicie firewallx-daemon)");
    }

    // Canal asíncrono desacoplado para actualizaciones periódicas (CERO BLOQUEOS en el hilo de UI)
    let (bg_tx, mut bg_rx) = mpsc::unbounded_channel::<BgUpdate>();
    let (active_tab_tx, active_tab_rx) = watch::channel::<ActiveTab>(app.active_tab);

    let req_tx_bg = req_tx.clone();
    let conn_status_rx_bg = conn_status_rx.clone();
    let active_tab_rx_bg = active_tab_rx.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(1000));
        let mut prev_rule_counts: Option<(usize, usize, usize, usize)> = None;
        let mut prev_tab = ActiveTab::Dashboard;
        let mut rules_poll_ticks: u8 = 0;

        loop {
            interval.tick().await;
            if !*conn_status_rx_bg.borrow() {
                continue;
            }
            let cur_tab = *active_tab_rx_bg.borrow();
            let mut rules_changed = false;

            // 1. Refrescar estado y stats
            if let Some(IpcResponse::Status {
                mode,
                telemetry_profile,
                sniffer_active,
                app_rules_count,
                port_rules_count,
                ip_rules_count,
                service_rules_count,
                stats,
                pending_prompts,
                pending_integrity_warnings,
                pending_ticket_prompts,
                pending_expired_notices,
            }) = send_ipc_req(&req_tx_bg, IpcRequest::GetStatus).await
            {
                let counts = (app_rules_count, port_rules_count, ip_rules_count, service_rules_count);
                if prev_rule_counts != Some(counts) {
                    prev_rule_counts = Some(counts);
                    rules_changed = true;
                }
                let _ = bg_tx.send(BgUpdate::Status {
                    mode,
                    telemetry_profile,
                    sniffer_active,
                    stats,
                    pending_prompts,
                    pending_integrity_warnings,
                    pending_ticket_prompts,
                    pending_expired_notices,
                });
            }

            // 2. Refrescar conexiones solo si está en pestaña Connections o PortRules
            if cur_tab == ActiveTab::Connections || cur_tab == ActiveTab::PortRules {
                if let Some(IpcResponse::ActiveConnections(conns)) =
                    send_ipc_req(&req_tx_bg, IpcRequest::GetActiveConnections).await
                {
                    let _ = bg_tx.send(BgUpdate::Connections(conns));
                }
            }

            // 3. Refrescar reglas en AppRules/PortRules solo si cambió algún contador, al cambiar de pestaña o cada 5s
            if cur_tab == ActiveTab::AppRules || cur_tab == ActiveTab::PortRules {
                rules_poll_ticks = rules_poll_ticks.saturating_add(1);
                if rules_changed || cur_tab != prev_tab || rules_poll_ticks >= 5 {
                    rules_poll_ticks = 0;
                    if let Some(IpcResponse::Rules { app_rules, port_rules, ip_rules, service_rules }) =
                        send_ipc_req(&req_tx_bg, IpcRequest::GetRules).await
                    {
                        let _ = bg_tx.send(BgUpdate::Rules { app_rules, port_rules, ip_rules, service_rules });
                    }
                }
            } else {
                rules_poll_ticks = 0;
            }
            prev_tab = cur_tab;

            // 4. Refrescar tickets si está en Dashboard
            if cur_tab == ActiveTab::Dashboard {
                if let Some(IpcResponse::ApiTicketList(tickets)) =
                    send_ipc_req(&req_tx_bg, IpcRequest::ListApiTickets).await
                {
                    let count = tickets.iter().filter(|t| t.is_active).count();
                    let _ = bg_tx.send(BgUpdate::Tickets(count));
                }
            }
        }
    });

    let mut needs_redraw = true;
    let mut last_draw = std::time::Instant::now();

    loop {
        // 0. Recibir actualizaciones periódicas asíncronas de fondo (CERO BLOQUEO DEL HILO DE UI)
        while let Ok(update) = bg_rx.try_recv() {
            needs_redraw = true;
            match update {
                BgUpdate::Status { mode, telemetry_profile, sniffer_active, stats, pending_prompts, pending_integrity_warnings, pending_ticket_prompts, pending_expired_notices } => {
                    app.mode = mode;
                    app.telemetry_profile = telemetry_profile;
                    app.sniffer_active = sniffer_active;
                    app.kill_switch_active = stats.kill_switch_active;
                    app.silent_mode_active = stats.silent_mode_active;
                    app.stats = stats;
                    for p in pending_prompts {
                        if !app.active_prompt.iter().any(|existing| existing.prompt_id == p.prompt_id || existing.process_path.eq_ignore_ascii_case(&p.process_path)) {
                            app.active_prompt.push_back(p);
                        }
                    }
                    for w in pending_integrity_warnings {
                        let key = w.exe_path.trim().to_lowercase();
                        if !app.snoozed_integrity_paths.contains(&key)
                            && !app.active_integrity_prompt.iter().any(|(_, existing, _, _)| existing.eq_ignore_ascii_case(&w.exe_path))
                        {
                            app.active_integrity_prompt.push_back((w.app_name, w.exe_path, w.expected_hash, w.current_hash));
                        }
                    }
                    for t in pending_ticket_prompts {
                        if !app.active_ticket_prompt.iter().any(|existing| existing.request_id == t.request_id) {
                            app.active_ticket_prompt.push_back(t);
                        }
                    }
                    for e in pending_expired_notices {
                        if !app.expired_notice.iter().any(|(_, existing, _)| existing.eq_ignore_ascii_case(&e.exe_path)) {
                            app.expired_notice.push_back((e.app_name, e.exe_path, e.expired_at));
                        }
                    }
                }
                BgUpdate::Connections(conns) => {
                    app.update_connections(conns);
                }
                BgUpdate::Rules { app_rules, port_rules, ip_rules, service_rules } => {
                    app.update_rules(app_rules, port_rules, ip_rules, service_rules);
                }
                BgUpdate::Tickets(count) => {
                    app.active_api_tickets_count = count;
                }
            }
        }

        // 1. Recibir notificaciones en tiempo real del demonio (limitado por iteración para no saturar el hilo de UI)
        let mut notif_count = 0;
        while let Ok(notif) = notif_rx.try_recv() {
            needs_redraw = true;
            match notif {
                IpcNotification::ApiTicketPrompt(prompt) => {
                    if !app.active_ticket_prompt.iter().any(|r| r.request_id == prompt.request_id) {
                        app.active_ticket_prompt.push_back(prompt);
                    }
                    let pending = app.active_ticket_prompt.len();
                    app.set_status(&format!("[*] Solicitud de Ticket de API recibida ({} pendiente(s))", pending));
                }
                IpcNotification::NewAppPrompt(prompt) => {
                    let app_name = prompt.process_name.clone();
                    // Solo encolar si no hay ya una alerta pendiente para esta misma app
                    if !app.active_prompt.iter().any(|p| p.process_path.eq_ignore_ascii_case(&prompt.process_path)) {
                        app.active_prompt.push_back(prompt);
                    }
                    let pending = app.active_prompt.len();
                    app.set_status(&format!("[!] Alerta: {} — {} app(s) esperando decision", app_name, pending));
                }
                IpcNotification::PacketSniffed(pkt) => {
                    app.add_packet(pkt);
                }
                IpcNotification::TempRuleExpired { app_name, exe_path, expired_at, .. } => {
                    if !app.expired_notice.iter().any(|(_, p, _)| p.eq_ignore_ascii_case(&exe_path)) {
                        app.expired_notice.push_back((app_name.clone(), exe_path, expired_at));
                    }
                    let pending = app.expired_notice.len();
                    app.set_status(&format!("[!] Regla temporal de {} expirada ({} aviso(s))", app_name, pending));
                }
                IpcNotification::StatsUpdated(stats) => {
                    app.stats = stats;
                }
                IpcNotification::TelemetryDropped { ip, domain, reason } => {
                    app.stats.telemetry_blocked += 1;
                    app.set_status(&format!("[X] Telemetria bloqueada: {} ({})", domain.unwrap_or(ip), reason));
                }
                IpcNotification::NextAppArmed { grant_duration_seconds, .. } => {
                    app.next_app_armed = true;
                    app.set_status(&format!("⚡ Ventana Armada: Proxima app autorizada por {} min", grant_duration_seconds / 60));
                }
                IpcNotification::NextAppDisarmed => {
                    app.next_app_armed = false;
                    app.set_status("🛡️ Ventana Desarmada: Proteccion estricta reanudada");
                }
                IpcNotification::NextAppGranted { app_name, duration_seconds, .. } => {
                    app.next_app_armed = false;
                    app.set_status(&format!("⚡ Concedido acceso a '{}' por {} min (Ventana cerrada)", app_name, duration_seconds / 60));
                }
                IpcNotification::PromptResolved { prompt_id, process_path } => {
                    app.active_prompt.retain(|p| p.prompt_id != prompt_id && !p.process_path.eq_ignore_ascii_case(&process_path));
                    app.set_status(&format!("Alerta de '{}' resuelta externamente", process_path));
                }
                IpcNotification::IntegrityResolved { exe_path } => {
                    app.purge_integrity_for_path(&exe_path);
                    app.snoozed_integrity_paths.remove(&exe_path.trim().to_lowercase());
                }
                IpcNotification::ApiTicketResolved { request_id } => {
                    app.active_ticket_prompt.retain(|r| r.request_id != request_id);
                }
                IpcNotification::QueuesCleared => {
                    app.active_prompt.clear();
                    app.active_integrity_prompt.clear();
                    app.snoozed_integrity_paths.clear();
                    app.active_ticket_prompt.clear();
                    app.expired_notice.clear();
                    app.packets.clear();
                    app.selected_packet_idx = 0;
                    app.sniffer_scroll = 0;
                    app.set_status("[*] Colas de alertas, verificador y estadísticas reiniciadas");
                }
                IpcNotification::IntegrityWarning { app_name, exe_path, expected_hash, current_hash } => {
                    app.snoozed_integrity_paths.remove(&exe_path.trim().to_lowercase());
                    if !app.active_integrity_prompt.iter().any(|(_, p, _, _)| p.eq_ignore_ascii_case(&exe_path)) {
                        app.active_integrity_prompt.push_back((app_name.clone(), exe_path, expected_hash, current_hash));
                    }
                    let pending = app.active_integrity_prompt.len();
                    app.set_status(&format!("[⚠️] Aplicacion '{}' modificada en disco ({} alerta(s))", app_name, pending));
                }
                IpcNotification::SnifferStateChanged(active) => {
                    app.sniffer_active = active;
                    app.set_status(if active { "[+] Verificador / Sniffer ACTIVO en vivo" } else { "[-] Verificador en reposo" });
                }
                _ => {}
            }
            notif_count += 1;
            if notif_count >= 100 {
                break;
            }
        }

        // 2. Renderizar interfaz solo si hubo cambios o cada 250ms (evita 50 FPS en reposo absoluto)
        if needs_redraw || last_draw.elapsed() >= Duration::from_millis(250) {
            terminal.draw(|frame| {
                render_ui(frame, &mut app);
            })?;
            needs_redraw = false;
            last_draw = std::time::Instant::now();
        }

        // 3. Comprobar eventos de ratón y teclado (con timeout de 20ms para respuesta instantánea)
        if event::poll(Duration::from_millis(20))? {
            match event::read()? {
                // Teclado
                Event::Key(key) => {
                    // Filtrar eventos Release/Repeat — en Windows crossterm 0.28 emite Press+Release por cada tecla
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    needs_redraw = true;
                    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                        break;
                    }
                    if app.add_port_modal_open {
                        match key.code {
                            KeyCode::Esc => {
                                app.add_port_modal_open = false;
                                app.set_status("Operación cancelada: Regla de puerto descartada");
                            }
                            KeyCode::Tab | KeyCode::Down => {
                                app.add_port_active_field = (app.add_port_active_field + 1) % 6;
                            }
                            KeyCode::BackTab | KeyCode::Up => {
                                app.add_port_active_field = if app.add_port_active_field == 0 { 5 } else { app.add_port_active_field - 1 };
                            }
                            KeyCode::Enter => {
                                execute_submit_add_port_rule(&req_tx, &mut app).await;
                            }
                            KeyCode::Char(' ') => {
                                match app.add_port_active_field {
                                    1 => app.add_port_input_protocol = (app.add_port_input_protocol + 1) % 3,
                                    2 => app.add_port_input_direction = (app.add_port_input_direction + 1) % 3,
                                    3 => app.add_port_input_action = if app.add_port_input_action == 0 { 1 } else { 0 },
                                    4 if app.add_port_input_desc.len() < 50 => {
                                        app.add_port_input_desc.push(' ');
                                    }
                                    5 => {
                                        execute_submit_add_port_rule(&req_tx, &mut app).await;
                                    }
                                    _ => {}
                                }
                            }
                            KeyCode::Left => {
                                match app.add_port_active_field {
                                    1 => app.add_port_input_protocol = if app.add_port_input_protocol == 0 { 2 } else { app.add_port_input_protocol - 1 },
                                    2 => app.add_port_input_direction = if app.add_port_input_direction == 0 { 2 } else { app.add_port_input_direction - 1 },
                                    3 => app.add_port_input_action = if app.add_port_input_action == 0 { 1 } else { 0 },
                                    _ => {}
                                }
                            }
                            KeyCode::Right => {
                                match app.add_port_active_field {
                                    1 => app.add_port_input_protocol = (app.add_port_input_protocol + 1) % 3,
                                    2 => app.add_port_input_direction = (app.add_port_input_direction + 1) % 3,
                                    3 => app.add_port_input_action = if app.add_port_input_action == 0 { 1 } else { 0 },
                                    _ => {}
                                }
                            }
                            KeyCode::Backspace => {
                                match app.add_port_active_field {
                                    0 => { app.add_port_input_port.pop(); }
                                    4 => { app.add_port_input_desc.pop(); }
                                    _ => {}
                                }
                            }
                            KeyCode::Char(c) => {
                                match app.add_port_active_field {
                                    0 => {
                                        if (c.is_ascii_digit() || c == '-') && app.add_port_input_port.len() < 12 {
                                            app.add_port_input_port.push(c);
                                        }
                                    }
                                    4 if app.add_port_input_desc.len() < 50 => {
                                        app.add_port_input_desc.push(c);
                                    }
                                    _ => {}
                                }
                            }
                            _ => {}
                        }
                    } else if let Some((app_name, exe_path, _, _)) = app.active_integrity_prompt.front().cloned() {
                        match key.code {
                            KeyCode::Char('u') | KeyCode::Char('U') | KeyCode::Char('1') => {
                                app.purge_integrity_for_path(&exe_path);
                                let _ = send_ipc_req(&req_tx, IpcRequest::UpdateAppHash(exe_path.clone())).await;
                                refresh_rules_and_stats(&req_tx, &mut app).await;
                                let rem = app.active_integrity_prompt.len();
                                app.set_status(&format!("Hash actualizado para '{}' ({} restante(s))", app_name, rem));
                            }
                            KeyCode::Char('b') | KeyCode::Char('B') | KeyCode::Char('2') => {
                                app.purge_integrity_for_path(&exe_path);
                                let _ = send_ipc_req(&req_tx, IpcRequest::QuickBlockApp(exe_path.clone())).await;
                                refresh_rules_and_stats(&req_tx, &mut app).await;
                                let rem = app.active_integrity_prompt.len();
                                app.set_status(&format!("Aplicación '{}' bloqueada por seguridad ({} restante(s))", app_name, rem));
                            }
                            KeyCode::Esc => {
                                if app.active_integrity_prompt.len() > 1 {
                                    if let Some(front) = app.active_integrity_prompt.pop_front() {
                                        app.active_integrity_prompt.push_back(front);
                                    }
                                    app.set_status(&format!("Aviso de integridad pospuesto ({} pendiente(s))", app.active_integrity_prompt.len()));
                                } else {
                                    if let Some((_, path, _, _)) = app.active_integrity_prompt.pop_front() {
                                        app.snoozed_integrity_paths.insert(path.trim().to_lowercase());
                                    }
                                    app.set_status("Aviso de integridad pospuesto");
                                }
                            }
                            _ => {}
                        }
                    } else if let Some(ticket_req) = app.active_ticket_prompt.front().cloned() {
                        let req_id = ticket_req.request_id;
                        match key.code {
                            KeyCode::Char('1') => {
                                app.active_ticket_prompt.pop_front();
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondApiTicketPrompt {
                                    request_id: req_id,
                                    approved: true,
                                    duration_seconds: None,
                                }).await;
                                app.set_status(&format!("Ticket de API concedido: Permanente ({} restante(s))", app.active_ticket_prompt.len()));
                            }
                            KeyCode::Char('2') => {
                                app.active_ticket_prompt.pop_front();
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondApiTicketPrompt {
                                    request_id: req_id,
                                    approved: true,
                                    duration_seconds: Some(360),
                                }).await;
                                app.set_status(&format!("Ticket de API concedido: 6 minutos ({} restante(s))", app.active_ticket_prompt.len()));
                            }
                            KeyCode::Char('3') => {
                                app.active_ticket_prompt.pop_front();
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondApiTicketPrompt {
                                    request_id: req_id,
                                    approved: true,
                                    duration_seconds: Some(900),
                                }).await;
                                app.set_status(&format!("Ticket de API concedido: 15 minutos ({} restante(s))", app.active_ticket_prompt.len()));
                            }
                            KeyCode::Char('4') => {
                                app.active_ticket_prompt.pop_front();
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondApiTicketPrompt {
                                    request_id: req_id,
                                    approved: true,
                                    duration_seconds: Some(3600),
                                }).await;
                                app.set_status(&format!("Ticket de API concedido: 1 hora ({} restante(s))", app.active_ticket_prompt.len()));
                            }
                            KeyCode::Char('5') => {
                                app.active_ticket_prompt.pop_front();
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondApiTicketPrompt {
                                    request_id: req_id,
                                    approved: false,
                                    duration_seconds: None,
                                }).await;
                                app.set_status(&format!("Ticket de API: Solicitud Denegada ({} restante(s))", app.active_ticket_prompt.len()));
                            }
                            KeyCode::Esc => {
                                app.active_ticket_prompt.pop_front();
                                app.set_status(&format!("Modal pospuesto — {} ticket(s) pendiente(s)", app.active_ticket_prompt.len()));
                            }
                            _ => {}
                        }
                    } else if let Some(prompt) = app.active_prompt.front().cloned() {
                        let p_id = prompt.prompt_id;
                        let p_path = prompt.process_path.clone();
                        let p_name = prompt.process_name.clone();
                        let mut handled = false;
                        match key.code {
                            KeyCode::Char('1') | KeyCode::Char('b') | KeyCode::Char('B') => {
                                if p_id == 0 {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::QuickBlockApp(p_path.clone())).await;
                                } else {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::RespondAppPrompt {
                                        prompt_id: p_id,
                                        action: RuleAction::Block,
                                        duration_seconds: None,
                                        vpn_only: false,
                                    }).await;
                                }
                                let purged = app.purge_prompts_for_path(&p_path);
                                app.set_status(&format!("Decisión: Bloquear Siempre '{}' ({} resuelta(s))", p_name, purged));
                                handled = true;
                            }
                            KeyCode::Char('2') => {
                                if p_id == 0 {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::AddAppRule(firewallx_ipc::AppRule {
                                        id: 0,
                                        name: p_name.clone(),
                                        exe_path: p_path.clone(),
                                        sha256_hash: None,
                                        action: RuleAction::Allow,
                                        direction: firewallx_ipc::RuleDirection::Both,
                                        is_temporary: true,
                                        expires_at: Some(chrono::Utc::now() + chrono::Duration::seconds(300)),
                                        service_sid: None,
                                        enabled: true,
                                        hit_count: 0,
                                        created_at: chrono::Utc::now(),
                                        wfp_filter_id: None,
                                        origin: firewallx_ipc::AppOrigin::UserManual,
                                        inherited_port: None,
                                        vpn_only: false,
                                    })).await;
                                } else {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::RespondAppPrompt {
                                        prompt_id: p_id,
                                        action: RuleAction::Allow,
                                        duration_seconds: Some(300), // 5 minutos
                                        vpn_only: false,
                                    }).await;
                                }
                                let purged = app.purge_prompts_for_path(&p_path);
                                app.set_status(&format!("Decisión: Permitir 5 min '{}' ({} resuelta(s))", p_name, purged));
                                handled = true;
                            }
                            KeyCode::Char('3') => {
                                if p_id == 0 {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::AddAppRule(firewallx_ipc::AppRule {
                                        id: 0,
                                        name: p_name.clone(),
                                        exe_path: p_path.clone(),
                                        sha256_hash: None,
                                        action: RuleAction::Allow,
                                        direction: firewallx_ipc::RuleDirection::Both,
                                        is_temporary: true,
                                        expires_at: Some(chrono::Utc::now() + chrono::Duration::seconds(3600)),
                                        service_sid: None,
                                        enabled: true,
                                        hit_count: 0,
                                        created_at: chrono::Utc::now(),
                                        wfp_filter_id: None,
                                        origin: firewallx_ipc::AppOrigin::UserManual,
                                        inherited_port: None,
                                        vpn_only: false,
                                    })).await;
                                } else {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::RespondAppPrompt {
                                        prompt_id: p_id,
                                        action: RuleAction::Allow,
                                        duration_seconds: Some(3600), // 1 hora
                                        vpn_only: false,
                                    }).await;
                                }
                                let purged = app.purge_prompts_for_path(&p_path);
                                app.set_status(&format!("Decisión: Permitir 1 hora '{}' ({} resuelta(s))", p_name, purged));
                                handled = true;
                            }
                            KeyCode::Char('4') | KeyCode::Char('p') | KeyCode::Char('P') => {
                                if p_id == 0 {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::QuickAllowApp(p_path.clone())).await;
                                } else {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::RespondAppPrompt {
                                        prompt_id: p_id,
                                        action: RuleAction::Allow,
                                        duration_seconds: None, // Siempre
                                        vpn_only: false,
                                    }).await;
                                }
                                let purged = app.purge_prompts_for_path(&p_path);
                                app.set_status(&format!("Decisión: Permitir Siempre '{}' ({} alerta(s) similar(es) resuelta(s))", p_name, purged));
                                handled = true;
                            }
                            KeyCode::Char('5') | KeyCode::Char('v') | KeyCode::Char('V') => {
                                if p_id == 0 {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::AddAppRule(firewallx_ipc::AppRule {
                                        id: 0,
                                        name: p_name.clone(),
                                        exe_path: p_path.clone(),
                                        sha256_hash: None,
                                        action: RuleAction::Allow,
                                        direction: firewallx_ipc::RuleDirection::Both,
                                        is_temporary: false,
                                        expires_at: None,
                                        service_sid: None,
                                        enabled: true,
                                        hit_count: 0,
                                        created_at: chrono::Utc::now(),
                                        wfp_filter_id: None,
                                        origin: firewallx_ipc::AppOrigin::UserManual,
                                        inherited_port: None,
                                        vpn_only: true,
                                    })).await;
                                } else {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::RespondAppPrompt {
                                        prompt_id: p_id,
                                        action: RuleAction::Allow,
                                        duration_seconds: None, // Siempre
                                        vpn_only: true,
                                    }).await;
                                }
                                let purged = app.purge_prompts_for_path(&p_path);
                                app.set_status(&format!("Decisión: Permitir SOLO POR VPN '{}' ({} alerta(s) resuelta(s))", p_name, purged));
                                handled = true;
                            }
                            KeyCode::Esc => {
                                // Posponer: mover al final de la cola para ver la siguiente
                                app.active_prompt.pop_front();
                                app.active_prompt.push_back(prompt);
                                let pending = app.active_prompt.len();
                                app.set_status(&format!("Alerta pospuesta — {} pendiente(s)", pending));
                            }
                            _ => {}
                        }
                        if handled {
                            refresh_rules_and_stats(&req_tx, &mut app).await;
                        }
                    } else if !app.expired_notice.is_empty() {
                        match key.code {
                            KeyCode::Enter | KeyCode::Esc | KeyCode::Char(' ') => {
                                if let Some((_, exe_path, _)) = app.expired_notice.pop_front() {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::DismissExpiredNotice { exe_path: Some(exe_path) }).await;
                                }
                                let rem = app.expired_notice.len();
                                if rem > 0 {
                                    app.set_status(&format!("Aviso cerrado — {} aviso(s) temporal(es) restante(s)", rem));
                                } else {
                                    app.set_status("Aviso de expiración cerrado");
                                }
                            }
                            _ => {}
                        }
                    } else {
                        match key.code {
                            KeyCode::Char('q') | KeyCode::Char('Q') => {
                                break;
                            }
                            KeyCode::Char('1') => { app.active_tab = ActiveTab::Dashboard; let _ = active_tab_tx.send(ActiveTab::Dashboard); }
                            KeyCode::Char('2') => { app.active_tab = ActiveTab::Sniffer; let _ = active_tab_tx.send(ActiveTab::Sniffer); }
                            KeyCode::Char('3') => { app.active_tab = ActiveTab::AppRules; let _ = active_tab_tx.send(ActiveTab::AppRules); }
                            KeyCode::Char('4') => { app.active_tab = ActiveTab::PortRules; let _ = active_tab_tx.send(ActiveTab::PortRules); }
                            KeyCode::Char('5') => { app.active_tab = ActiveTab::Telemetry; let _ = active_tab_tx.send(ActiveTab::Telemetry); }
                            KeyCode::Char('6') => { app.active_tab = ActiveTab::Connections; let _ = active_tab_tx.send(ActiveTab::Connections); }
                            KeyCode::Tab => {
                                if app.active_tab == ActiveTab::PortRules {
                                    app.active_port_subview = (app.active_port_subview + 1) % 3;
                                    let sub_name = match app.active_port_subview {
                                        0 => "Panel Superior: Reglas de Puertos",
                                        1 => "Panel Medio: Conexiones del Puerto",
                                        _ => "Panel Inferior: Reglas de IP Bloqueadas",
                                    };
                                    app.set_status(&format!("Foco cambiado con [Tab]: {}", sub_name));
                                }
                            }
                            KeyCode::BackTab => {
                                if app.active_tab == ActiveTab::PortRules {
                                    app.active_port_subview = if app.active_port_subview == 0 { 2 } else { app.active_port_subview - 1 };
                                    let sub_name = match app.active_port_subview {
                                        0 => "Panel Superior: Reglas de Puertos",
                                        1 => "Panel Medio: Conexiones del Puerto",
                                        _ => "Panel Inferior: Reglas de IP Bloqueadas",
                                    };
                                    app.set_status(&format!("Foco cambiado con [Shift+Tab]: {}", sub_name));
                                }
                            }
                            KeyCode::Char('k') | KeyCode::Char('K') => {
                                if !app.kill_switch_active {
                                    if !app.kill_switch_confirm_pending {
                                        app.kill_switch_confirm_pending = true;
                                        app.set_status("[!] ¿ACTIVAR CORTE TOTAL? Presione [K] o [ENTER] para confirmar, [ESC] para cancelar");
                                    } else {
                                        app.kill_switch_confirm_pending = false;
                                        app.kill_switch_active = true;
                                        let _ = send_ipc_req(&req_tx, IpcRequest::ToggleKillSwitch(true)).await;
                                        app.set_status("[!] CORTE TOTAL ACTIVADO — Toda comunicación externa bloqueada");
                                    }
                                } else {
                                    // Desactivar no requiere confirmación para que la salida del pánico sea inmediata
                                    app.kill_switch_confirm_pending = false;
                                    app.kill_switch_active = false;
                                    let _ = send_ipc_req(&req_tx, IpcRequest::ToggleKillSwitch(false)).await;
                                    app.set_status("[*] Corte Total Desactivado — Conectividad restaurada");
                                }
                            }
                            KeyCode::Enter => {
                                if app.kill_switch_confirm_pending {
                                    app.kill_switch_confirm_pending = false;
                                    app.kill_switch_active = true;
                                    let _ = send_ipc_req(&req_tx, IpcRequest::ToggleKillSwitch(true)).await;
                                    app.set_status("[!] CORTE TOTAL ACTIVADO — Toda comunicación externa bloqueada");
                                }
                            }
                            KeyCode::Esc => {
                                if app.kill_switch_confirm_pending {
                                    app.kill_switch_confirm_pending = false;
                                    app.set_status("[*] Activación de Corte Total cancelada por el usuario");
                                }
                            }
                            KeyCode::Char('s') | KeyCode::Char('S') => {
                                let new_state = !app.silent_mode_active;
                                app.silent_mode_active = new_state;
                                let _ = send_ipc_req(&req_tx, IpcRequest::ToggleSilentMode(new_state)).await;
                                app.set_status(if new_state { "[-] Modo Silencioso Activado (No Molestar)" } else { "[+] Modo Silencioso Desactivado" });
                            }
                            KeyCode::Char('r') | KeyCode::Char('R') => {
                                if app.active_tab == ActiveTab::Dashboard || app.active_tab == ActiveTab::Sniffer {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::ResetQueuesAndStats).await;
                                    app.active_prompt.clear();
                                    app.active_integrity_prompt.clear();
                                    app.snoozed_integrity_paths.clear();
                                    app.active_ticket_prompt.clear();
                                    app.expired_notice.clear();
                                    app.packets.clear();
                                    app.selected_packet_idx = 0;
                                    app.sniffer_scroll = 0;
                                    app.set_status("[*] Cola de alertas, verificador y estadísticas reseteadas a 0");
                                }
                            }
                            KeyCode::Char(' ') => {
                                if app.active_tab == ActiveTab::Sniffer {
                                    let new_state = !app.sniffer_active;
                                    app.sniffer_active = new_state;
                                    let _ = send_ipc_req(&req_tx, IpcRequest::ToggleSniffer(new_state)).await;
                                    app.set_status(if new_state { "[+] Verificador / Sniffer Iniciado" } else { "[-] Verificador en Reposo" });
                                }
                            }
                            KeyCode::Down => {
                                if app.active_tab == ActiveTab::AppRules && !app.app_rules.is_empty() {
                                    if app.selected_rule_idx + 1 < app.app_rules.len() {
                                        app.selected_rule_idx += 1;
                                        let visible_height = app.layout_areas.app_rules_table.height.saturating_sub(4) as usize;
                                        if app.selected_rule_idx >= app.rules_scroll + visible_height.max(1) {
                                            app.rules_scroll = (app.selected_rule_idx + 1).saturating_sub(visible_height.max(1));
                                        }
                                    }
                                } else if app.active_tab == ActiveTab::PortRules {
                                    match app.active_port_subview {
                                        1 => {
                                            let selected_rule = app.port_rules.get(app.selected_port_rule_idx);
                                            let matching_count = if let Some(rule) = selected_rule {
                                                app.connections.iter().filter(|c| {
                                                    let l_port = c.local_addr.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).unwrap_or(0);
                                                    let r_port = c.remote_addr.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).unwrap_or(0);
                                                    (l_port >= rule.port_start && l_port <= rule.port_end) || (r_port >= rule.port_start && r_port <= rule.port_end)
                                                }).count()
                                            } else {
                                                0
                                            };
                                            if matching_count > 0 && app.selected_port_conn_idx + 1 < matching_count {
                                                app.selected_port_conn_idx += 1;
                                                let visible_height = app.layout_areas.port_detail_table.height.saturating_sub(4) as usize;
                                                if app.selected_port_conn_idx >= app.port_detail_scroll + visible_height.max(1) {
                                                    app.port_detail_scroll = (app.selected_port_conn_idx + 1).saturating_sub(visible_height.max(1));
                                                }
                                            }
                                        }
                                        2 => {
                                            if !app.ip_rules.is_empty() && app.selected_ip_rule_idx + 1 < app.ip_rules.len() {
                                                app.selected_ip_rule_idx += 1;
                                                let visible_height = app.layout_areas.ip_rules_table.height.saturating_sub(4) as usize;
                                                if app.selected_ip_rule_idx >= app.ip_rules_scroll + visible_height.max(1) {
                                                    app.ip_rules_scroll = (app.selected_ip_rule_idx + 1).saturating_sub(visible_height.max(1));
                                                }
                                            }
                                        }
                                        _ => {
                                            if !app.port_rules.is_empty() && app.selected_port_rule_idx + 1 < app.port_rules.len() {
                                                app.selected_port_rule_idx += 1;
                                                let visible_height = app.layout_areas.port_rules_table.height.saturating_sub(4) as usize;
                                                if app.selected_port_rule_idx >= app.port_rules_scroll + visible_height.max(1) {
                                                    app.port_rules_scroll = (app.selected_port_rule_idx + 1).saturating_sub(visible_height.max(1));
                                                }
                                            }
                                        }
                                    }
                                } else if app.active_tab == ActiveTab::Connections && !app.connections.is_empty() {
                                    if app.selected_connection_idx + 1 < app.connections.len() {
                                        app.selected_connection_idx += 1;
                                        let visible_height = app.layout_areas.connections_table.height.saturating_sub(4) as usize;
                                        if app.selected_connection_idx >= app.connections_scroll + visible_height.max(1) {
                                            app.connections_scroll = (app.selected_connection_idx + 1).saturating_sub(visible_height.max(1));
                                        }
                                    }
                                } else {
                                    handle_mouse_scroll(&mut app, 0, 0, true);
                                }
                            }
                            KeyCode::Up => {
                                if app.active_tab == ActiveTab::AppRules && !app.app_rules.is_empty() {
                                    if app.selected_rule_idx > 0 {
                                        app.selected_rule_idx -= 1;
                                        if app.selected_rule_idx < app.rules_scroll {
                                            app.rules_scroll = app.selected_rule_idx;
                                        }
                                    }
                                } else if app.active_tab == ActiveTab::PortRules {
                                    match app.active_port_subview {
                                        1 => {
                                            if app.selected_port_conn_idx > 0 {
                                                app.selected_port_conn_idx -= 1;
                                                if app.selected_port_conn_idx < app.port_detail_scroll {
                                                    app.port_detail_scroll = app.selected_port_conn_idx;
                                                }
                                            }
                                        }
                                        2 => {
                                            if app.selected_ip_rule_idx > 0 {
                                                app.selected_ip_rule_idx -= 1;
                                                if app.selected_ip_rule_idx < app.ip_rules_scroll {
                                                    app.ip_rules_scroll = app.selected_ip_rule_idx;
                                                }
                                            }
                                        }
                                        _ => {
                                            if app.selected_port_rule_idx > 0 {
                                                app.selected_port_rule_idx -= 1;
                                                if app.selected_port_rule_idx < app.port_rules_scroll {
                                                    app.port_rules_scroll = app.selected_port_rule_idx;
                                                }
                                            }
                                        }
                                    }
                                } else if app.active_tab == ActiveTab::Connections && !app.connections.is_empty() {
                                    if app.selected_connection_idx > 0 {
                                        app.selected_connection_idx -= 1;
                                        if app.selected_connection_idx < app.connections_scroll {
                                            app.connections_scroll = app.selected_connection_idx;
                                        }
                                    }
                                } else {
                                    handle_mouse_scroll(&mut app, 0, 0, false);
                                }
                            }
                            KeyCode::Char('b') | KeyCode::Char('B') => {
                                if app.active_tab == ActiveTab::AppRules && !app.app_rules.is_empty() {
                                    if let Some(rule) = app.app_rules.get(app.selected_rule_idx).cloned() {
                                        let resp = send_ipc_req(&req_tx, IpcRequest::QuickBlockApp(rule.exe_path.clone())).await;
                                        report_ipc_result(&mut app, resp, "🛑 ");
                                        refresh_rules_and_stats(&req_tx, &mut app).await;
                                    }
                                } else if app.active_tab == ActiveTab::Connections && !app.connections.is_empty() {
                                    if let Some(conn) = app.connections.get(app.selected_connection_idx).cloned() {
                                        let path = conn.process_path.unwrap_or_else(|| conn.process_name.clone());
                                        let resp = send_ipc_req(&req_tx, IpcRequest::QuickBlockApp(path)).await;
                                        report_ipc_result(&mut app, resp, "🛑 ");
                                        refresh_rules_and_stats(&req_tx, &mut app).await;
                                    }
                                }
                            }
                            KeyCode::Char('a') | KeyCode::Char('A') => {
                                if app.active_tab == ActiveTab::AppRules && !app.app_rules.is_empty() {
                                    if let Some(mut rule) = app.app_rules.get(app.selected_rule_idx).cloned() {
                                        rule.enabled = true;
                                        rule.is_temporary = false;
                                        rule.expires_at = None;
                                        rule.action = RuleAction::Allow;
                                        rule.vpn_only = false;
                                        rule.origin = firewallx_ipc::AppOrigin::ExplicitRule;
                                        let resp = send_ipc_req(&req_tx, IpcRequest::UpdateAppRule(rule.clone())).await;
                                        report_ipc_result(&mut app, resp, "🛡️ ");
                                        refresh_rules_and_stats(&req_tx, &mut app).await;
                                    }
                                } else if app.active_tab == ActiveTab::Connections && !app.connections.is_empty() {
                                    if let Some(conn) = app.connections.get(app.selected_connection_idx).cloned() {
                                        let path = conn.process_path.unwrap_or_else(|| conn.process_name.clone());
                                        let resp = send_ipc_req(&req_tx, IpcRequest::QuickAllowApp(path)).await;
                                        report_ipc_result(&mut app, resp, "🛡️ ");
                                        refresh_rules_and_stats(&req_tx, &mut app).await;
                                    }
                                } else if app.active_tab == ActiveTab::PortRules {
                                    app.add_port_modal_open = true;
                                    app.add_port_active_field = 0;
                                    app.add_port_input_port.clear();
                                    app.add_port_input_desc.clear();
                                }
                            }
                            KeyCode::Char('p') | KeyCode::Char('P') => {
                                if app.active_tab == ActiveTab::Connections && !app.connections.is_empty() {
                                    if let Some(conn) = app.connections.get(app.selected_connection_idx).cloned() {
                                        if let Some((_, port_str)) = conn.remote_addr.rsplit_once(':') {
                                            if let Ok(p) = port_str.parse::<u16>() {
                                                if p > 0 {
                                                    let resp = send_ipc_req(&req_tx, IpcRequest::QuickBlockPort(p)).await;
                                                    report_ipc_result(&mut app, resp, "🚪 ");
                                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            KeyCode::Char('i') | KeyCode::Char('I') => {
                                if app.active_tab == ActiveTab::Connections && !app.connections.is_empty() {
                                    if let Some(conn) = app.connections.get(app.selected_connection_idx).cloned() {
                                        if let Some((ip_str, _)) = conn.remote_addr.rsplit_once(':') {
                                            let clean_ip = ip_str.trim_matches('[').trim_matches(']').to_string();
                                            if !clean_ip.is_empty() && clean_ip != "*" && clean_ip != "0.0.0.0" {
                                                let resp = send_ipc_req(&req_tx, IpcRequest::QuickBlockIp(clean_ip.clone())).await;
                                                report_ipc_result(&mut app, resp, "🌐 ");
                                                refresh_rules_and_stats(&req_tx, &mut app).await;
                                            }
                                        }
                                    }
                                }
                            }
                            KeyCode::Char('x') | KeyCode::Char('X') => {
                                if app.active_tab == ActiveTab::Connections && !app.connections.is_empty() {
                                    if let Some(conn) = app.connections.get(app.selected_connection_idx).cloned() {
                                        let resp = send_ipc_req(&req_tx, IpcRequest::TerminateConnection { pid: conn.pid, remote_addr: Some(conn.remote_addr.clone()) }).await;
                                        report_ipc_result(&mut app, resp, "✂️ ");
                                        if let Some(IpcResponse::ActiveConnections(conns)) =
                                            send_ipc_req(&req_tx, IpcRequest::GetActiveConnections).await
                                        {
                                            app.update_connections(conns);
                                        }
                                    }
                                }
                            }
                            KeyCode::Char('v') | KeyCode::Char('V') => {
                                if app.active_tab == ActiveTab::AppRules && !app.app_rules.is_empty() {
                                    if let Some(mut rule) = app.app_rules.get(app.selected_rule_idx).cloned() {
                                        rule.enabled = true;
                                        rule.action = RuleAction::Allow;
                                        rule.vpn_only = !rule.vpn_only;
                                        rule.origin = firewallx_ipc::AppOrigin::ExplicitRule;
                                        let vpn_state = if rule.vpn_only { "SOLO POR VPN 🔒" } else { "DIRECTA + VPN 🌐" };
                                        let resp = send_ipc_req(&req_tx, IpcRequest::UpdateAppRule(rule.clone())).await;
                                        if report_ipc_result(&mut app, resp, "🔒 ") {
                                            app.set_status(&format!("🔒 Regla '{}' actualizada a: Permitir {}", rule.name, vpn_state));
                                        }
                                        refresh_rules_and_stats(&req_tx, &mut app).await;
                                    }
                                }
                            }
                            KeyCode::Char('d') | KeyCode::Char('D') | KeyCode::Delete => {
                                if app.active_tab == ActiveTab::AppRules && !app.app_rules.is_empty() {
                                    if let Some(rule) = app.app_rules.get(app.selected_rule_idx).cloned() {
                                        let resp = send_ipc_req(&req_tx, IpcRequest::DeleteAppRule(rule.id)).await;
                                        report_ipc_result(&mut app, resp, "🗑️ ");
                                        refresh_rules_and_stats(&req_tx, &mut app).await;
                                    }
                                } else if app.active_tab == ActiveTab::PortRules {
                                    if app.active_port_subview == 2 {
                                        if let Some(rule) = app.ip_rules.get(app.selected_ip_rule_idx).cloned() {
                                            let resp = send_ipc_req(&req_tx, IpcRequest::DeleteIpRule(rule.id)).await;
                                            report_ipc_result(&mut app, resp, "🗑️ ");
                                            refresh_rules_and_stats(&req_tx, &mut app).await;
                                        }
                                    } else if !app.port_rules.is_empty() {
                                        if let Some(rule) = app.port_rules.get(app.selected_port_rule_idx).cloned() {
                                            let resp = send_ipc_req(&req_tx, IpcRequest::DeletePortRule(rule.id)).await;
                                            report_ipc_result(&mut app, resp, "🗑️ ");
                                            refresh_rules_and_stats(&req_tx, &mut app).await;
                                        }
                                    }
                                }
                            }
                            KeyCode::PageDown => {
                                for _ in 0..4 {
                                    handle_mouse_scroll(&mut app, 0, 0, true);
                                }
                            }
                            KeyCode::PageUp => {
                                for _ in 0..4 {
                                    handle_mouse_scroll(&mut app, 0, 0, false);
                                }
                            }
                            KeyCode::Home => {
                                match app.active_tab {
                                    ActiveTab::Sniffer => {
                                        app.sniffer_scroll = 0;
                                        app.selected_packet_idx = 0;
                                        app.sniffer_follow_latest = true;
                                    }
                                    ActiveTab::AppRules => {
                                        app.rules_scroll = 0;
                                        app.selected_rule_idx = 0;
                                    }
                                    ActiveTab::PortRules => {
                                        app.port_rules_scroll = 0;
                                        app.selected_port_rule_idx = 0;
                                    }
                                    ActiveTab::Telemetry => app.telemetry_scroll = 0,
                                    ActiveTab::Connections => {
                                        app.connections_scroll = 0;
                                        app.selected_connection_idx = 0;
                                    }
                                    _ => {}
                                }
                            }
                            KeyCode::End => {
                                match app.active_tab {
                                    ActiveTab::Sniffer => {
                                        let total = app.packets.len();
                                        app.sniffer_scroll = total.saturating_sub(1);
                                        app.selected_packet_idx = total.saturating_sub(1);
                                        app.sniffer_follow_latest = false;
                                    }
                                    ActiveTab::AppRules => {
                                        let last = app.app_rules.len().saturating_sub(1);
                                        app.rules_scroll = last;
                                        app.selected_rule_idx = last;
                                    }
                                    ActiveTab::PortRules => {
                                        let last = app.port_rules.len().saturating_sub(1);
                                        app.port_rules_scroll = last;
                                        app.selected_port_rule_idx = last;
                                    }
                                    ActiveTab::Telemetry => {
                                        let total = firewallx_telemetry::TELEMETRY_DOMAINS.len().max(firewallx_telemetry::TELEMETRY_SERVICES.len());
                                        app.telemetry_scroll = total.saturating_sub(5);
                                    }
                                    ActiveTab::Connections => {
                                        let last = app.connections.len().saturating_sub(1);
                                        app.connections_scroll = last;
                                        app.selected_connection_idx = last;
                                    }
                                    _ => {}
                                }
                            }
                            _ => {}
                        }
                    }
                }

                // Ratón (Clic y Scroll)
                Event::Mouse(mouse_event) => {
                    match mouse_event.kind {
                        MouseEventKind::Down(MouseButton::Left) => {
                            needs_redraw = true;
                            let action = handle_mouse_click(&mut app, mouse_event.column, mouse_event.row);
                            match action {
                                TuiAction::SwitchTab(tab) => {
                                    app.active_tab = tab;
                                    let _ = active_tab_tx.send(tab);
                                }
                                TuiAction::ToggleKillSwitch => {
                                    if !app.kill_switch_active {
                                        if !app.kill_switch_confirm_pending {
                                            app.kill_switch_confirm_pending = true;
                                            app.set_status("[!] ¿ACTIVAR CORTE TOTAL? Presione [K] o [ENTER] para confirmar, [ESC] para cancelar");
                                        } else {
                                            app.kill_switch_confirm_pending = false;
                                            app.kill_switch_active = true;
                                            let _ = send_ipc_req(&req_tx, IpcRequest::ToggleKillSwitch(true)).await;
                                            app.set_status("[!] CORTE TOTAL ACTIVADO — Toda comunicación externa bloqueada");
                                        }
                                    } else {
                                        app.kill_switch_confirm_pending = false;
                                        app.kill_switch_active = false;
                                        let _ = send_ipc_req(&req_tx, IpcRequest::ToggleKillSwitch(false)).await;
                                        app.set_status("[*] Corte Total Desactivado — Conectividad restaurada");
                                    }
                                }
                                TuiAction::ToggleSilentMode => {
                                    let new_state = !app.silent_mode_active;
                                    app.silent_mode_active = new_state;
                                    let _ = send_ipc_req(&req_tx, IpcRequest::ToggleSilentMode(new_state)).await;
                                    app.set_status(if new_state { "[-] Silencioso: ON" } else { "[+] Silencioso: OFF" });
                                }
                                TuiAction::ToggleSniffer => {
                                    let new_state = !app.sniffer_active;
                                    app.sniffer_active = new_state;
                                    let _ = send_ipc_req(&req_tx, IpcRequest::ToggleSniffer(new_state)).await;
                                    app.set_status(if new_state { "[+] Sniffer Iniciado por Clic" } else { "[-] Sniffer en Reposo" });
                                }
                                TuiAction::QuickBlockIp(ip) => {
                                    let resp = send_ipc_req(&req_tx, IpcRequest::QuickBlockIp(ip.clone())).await;
                                    report_ipc_result(&mut app, resp, "[X] ");
                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                }
                                TuiAction::QuickBlockPort(port) => {
                                    let resp = send_ipc_req(&req_tx, IpcRequest::QuickBlockPort(port)).await;
                                    report_ipc_result(&mut app, resp, "[X] ");
                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                }
                                TuiAction::QuickBlockApp(path) => {
                                    let resp = send_ipc_req(&req_tx, IpcRequest::QuickBlockApp(path.clone())).await;
                                    report_ipc_result(&mut app, resp, "🛑 ");
                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                }
                                TuiAction::QuickAllowApp(path) => {
                                    let resp = send_ipc_req(&req_tx, IpcRequest::QuickAllowApp(path.clone())).await;
                                    report_ipc_result(&mut app, resp, "🛡️ ");
                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                }
                                TuiAction::ToggleAppVpnOnly => {
                                    if let Some(mut rule) = app.app_rules.get(app.selected_rule_idx).cloned() {
                                        rule.enabled = true;
                                        rule.action = RuleAction::Allow;
                                        rule.vpn_only = !rule.vpn_only;
                                        rule.origin = firewallx_ipc::AppOrigin::ExplicitRule;
                                        let vpn_state = if rule.vpn_only { "SOLO POR VPN 🔒" } else { "DIRECTA + VPN 🌐" };
                                        let resp = send_ipc_req(&req_tx, IpcRequest::UpdateAppRule(rule.clone())).await;
                                        if report_ipc_result(&mut app, resp, "🔒 ") {
                                            app.set_status(&format!("🔒 Regla '{}' actualizada a: Permitir {}", rule.name, vpn_state));
                                        }
                                        refresh_rules_and_stats(&req_tx, &mut app).await;
                                    }
                                }
                                TuiAction::DeleteAppRule(id) => {
                                    let resp = send_ipc_req(&req_tx, IpcRequest::DeleteAppRule(id)).await;
                                    report_ipc_result(&mut app, resp, "🗑️ ");
                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                }
                                TuiAction::TerminateConnection(pid) => {
                                    let remote_addr = app.connections.get(app.selected_connection_idx).map(|c| c.remote_addr.clone());
                                    let resp = send_ipc_req(&req_tx, IpcRequest::TerminateConnection { pid, remote_addr }).await;
                                    report_ipc_result(&mut app, resp, "✂️ ");
                                    if let Some(IpcResponse::ActiveConnections(conns)) =
                                        send_ipc_req(&req_tx, IpcRequest::GetActiveConnections).await
                                    {
                                        app.update_connections(conns);
                                    }
                                }
                                TuiAction::RespondPrompt { prompt_id, allow, duration_seconds } => {
                                    let target_path = app.active_prompt.iter()
                                        .find(|p| p.prompt_id == prompt_id)
                                        .map(|p| p.process_path.clone());

                                    let act = if allow { RuleAction::Allow } else { RuleAction::Block };
                                    if prompt_id == 0 {
                                        if let Some(path) = &target_path {
                                            if allow {
                                                if let Some(secs) = duration_seconds {
                                                    let _ = send_ipc_req(&req_tx, IpcRequest::AddAppRule(firewallx_ipc::AppRule {
                                                        id: 0,
                                                        name: std::path::Path::new(path).file_name().and_then(|n| n.to_str()).unwrap_or("App").to_string(),
                                                        exe_path: path.clone(),
                                                        sha256_hash: None,
                                                        action: RuleAction::Allow,
                                                        direction: firewallx_ipc::RuleDirection::Both,
                                                        is_temporary: true,
                                                        expires_at: Some(chrono::Utc::now() + chrono::Duration::seconds(secs as i64)),
                                                        service_sid: None,
                                                        enabled: true,
                                                        hit_count: 0,
                                                        created_at: chrono::Utc::now(),
                                                        wfp_filter_id: None,
                                                        origin: firewallx_ipc::AppOrigin::UserManual,
                                                        inherited_port: None,
                                                        vpn_only: false,
                                                    })).await;
                                                } else {
                                                    let _ = send_ipc_req(&req_tx, IpcRequest::QuickAllowApp(path.clone())).await;
                                                }
                                            } else {
                                                let _ = send_ipc_req(&req_tx, IpcRequest::QuickBlockApp(path.clone())).await;
                                            }
                                        }
                                    } else {
                                        let _ = send_ipc_req(&req_tx, IpcRequest::RespondAppPrompt {
                                            prompt_id,
                                            action: act,
                                            duration_seconds,
                                            vpn_only: false,
                                        }).await;
                                    }

                                    if let Some(path) = target_path {
                                        let purged = app.purge_prompts_for_path(&path);
                                        app.set_status(&format!("Decisión aplicada en kernel ({} alerta(s) similar(es) resuelta(s))", purged));
                                    } else {
                                        app.active_prompt.retain(|p| p.prompt_id != prompt_id);
                                        app.set_status(&format!("Decisión aplicada en kernel — {} pendiente(s)", app.active_prompt.len()));
                                    }
                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                }
                                TuiAction::RespondTicketPrompt { request_id, approved, duration_seconds } => {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::RespondApiTicketPrompt {
                                        request_id,
                                        approved,
                                        duration_seconds,
                                    }).await;
                                    app.set_status(if approved { "Ticket de API concedido por el usuario" } else { "Ticket de API denegado" });
                                }
                                TuiAction::DismissExpiredNotice(exe_path) => {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::DismissExpiredNotice { exe_path: Some(exe_path) }).await;
                                    app.set_status("Aviso de expiración cerrado");
                                }
                                TuiAction::UpdateAppHash(path) => {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::UpdateAppHash(path.clone())).await;
                                    app.set_status(&format!("[*] Hash actualizado para: {}", path));
                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                }
                                TuiAction::BlockModifiedApp(path) => {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::QuickBlockApp(path.clone())).await;
                                    app.set_status(&format!("[X] Aplicación {} bloqueada en kernel", path));
                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                }
                                TuiAction::SetTelemetryProfile(prof) => {
                                    app.telemetry_profile = prof.clone();
                                    let _ = send_ipc_req(&req_tx, IpcRequest::SetTelemetryProfile(prof.clone())).await;
                                    app.set_status(&format!("[*] Perfil Anti-Telemetría cambiado a: {}", prof));
                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                }
                                TuiAction::DeletePortRule(id) => {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::DeletePortRule(id)).await;
                                    app.set_status("🗑️ Regla de puerto eliminada de WFP y disco");
                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                }
                                TuiAction::DeleteIpRule(id) => {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::DeleteIpRule(id)).await;
                                    app.set_status("🗑️ Regla de IP eliminada de WFP y disco");
                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                }
                                TuiAction::OpenAddPortModal => {
                                    app.add_port_modal_open = true;
                                    app.add_port_active_field = 0;
                                    app.add_port_input_port.clear();
                                    app.add_port_input_desc.clear();
                                }
                                TuiAction::CloseAddPortModal => {
                                    app.add_port_modal_open = false;
                                }
                                TuiAction::SubmitAddPortRule => {
                                    execute_submit_add_port_rule(&req_tx, &mut app).await;
                                }
                                _ => {}
                            }
                        }
                        MouseEventKind::ScrollUp => {
                            needs_redraw = true;
                            handle_mouse_scroll(&mut app, mouse_event.column, mouse_event.row, false);
                        }
                        MouseEventKind::ScrollDown => {
                            needs_redraw = true;
                            handle_mouse_scroll(&mut app, mouse_event.column, mouse_event.row, true);
                        }
                        _ => {}
                    }
                }
                Event::Resize(_, _) => {
                    needs_redraw = true;
                }
                _ => {}
            }
        }
    }

    // Restauración limpia de la terminal
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen, DisableMouseCapture)?;
    terminal.show_cursor()?;

    Ok(())
}
