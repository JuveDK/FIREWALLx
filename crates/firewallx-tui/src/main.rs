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

async fn send_ipc_req(
    req_tx: &mpsc::Sender<IpcRequestMsg>,
    req: IpcRequest,
) -> Option<IpcResponse> {
    let (resp_tx, resp_rx) = oneshot::channel();
    if req_tx.send((req, resp_tx)).await.is_ok() {
        // 3000ms: necesario para ToggleKillSwitch (WFP + SetTcpEntry en loop)
        // y para QuickBlockApp (itera sobre todas las conexiones activas)
        tokio::time::timeout(Duration::from_millis(3000), resp_rx)
            .await
            .ok()
            .and_then(|r| r.ok())
            .and_then(|r| r.ok())
    } else {
        None
    }
}

async fn refresh_rules_and_stats(
    req_tx: &mpsc::Sender<IpcRequestMsg>,
    app: &mut AppState,
) {
    if let Some(IpcResponse::Rules { app_rules, port_rules, ip_rules, service_rules }) =
        send_ipc_req(req_tx, IpcRequest::GetRules).await
    {
        app.app_rules = app_rules;
        app.port_rules = port_rules;
        app.ip_rules = ip_rules;
        app.service_rules = service_rules;
    }
    if let Some(IpcResponse::Status { stats, .. }) =
        send_ipc_req(req_tx, IpcRequest::GetStatus).await
    {
        app.stats = stats;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(windows)]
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
                    let (resp_dispatch_tx, mut resp_dispatch_rx) = mpsc::channel::<IpcResponse>(8);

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

                        // Esperar la respuesta correspondiente
                        match tokio::time::timeout(Duration::from_millis(1500), resp_dispatch_rx.recv()).await {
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

    // Esperar activamente a que se establezca la primera conexión con el demonio (hasta 1500ms)
    let start_wait = std::time::Instant::now();
    while !*conn_status_rx.borrow() && start_wait.elapsed() < Duration::from_millis(1500) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Cargar estado inicial si está conectado
    if *conn_status_rx.borrow() {
        app.set_status("Conectado con éxito al Demonio FIREWALLx");
        if let Some(IpcResponse::Status { mode, telemetry_profile, sniffer_active, stats, pending_prompts, .. }) =
            send_ipc_req(&req_tx, IpcRequest::GetStatus).await
        {
            app.mode = mode;
            app.telemetry_profile = telemetry_profile;
            app.sniffer_active = sniffer_active;
            app.kill_switch_active = stats.kill_switch_active;
            app.silent_mode_active = stats.silent_mode_active;
            app.stats = stats;
            // Hidratar inmediatamente las alertas pendientes que ya existían en el demonio
            for p in pending_prompts {
                if !app.active_prompt.iter().any(|existing| existing.prompt_id == p.prompt_id || existing.process_path == p.process_path) {
                    app.active_prompt.push_back(p);
                }
            }
        }

        if let Some(IpcResponse::Rules { app_rules, port_rules, ip_rules, service_rules }) =
            send_ipc_req(&req_tx, IpcRequest::GetRules).await
        {
            app.app_rules = app_rules;
            app.port_rules = port_rules;
            app.ip_rules = ip_rules;
            app.service_rules = service_rules;
        }

        if let Some(IpcResponse::ActiveConnections(conns)) =
            send_ipc_req(&req_tx, IpcRequest::GetActiveConnections).await
        {
            app.connections = conns;
        }
    } else {
        app.set_status("[!] Modo Independiente: Demonio no detectado (Inicie firewallx-daemon)");
    }

    let mut last_refresh = std::time::Instant::now();

    loop {
        // 1. Recibir notificaciones en tiempo real del demonio (limitado por iteración para no saturar el hilo de UI)
        let mut notif_count = 0;
        while let Ok(notif) = notif_rx.try_recv() {
            match notif {
                IpcNotification::ApiTicketPrompt(prompt) => {
                    app.active_ticket_prompt = Some(prompt);
                    app.set_status("[*] Solicitud de Ticket de API recibida");
                }
                IpcNotification::NewAppPrompt(prompt) => {
                    let app_name = prompt.process_name.clone();
                    // Solo encolar si no hay ya una alerta pendiente para esta misma app
                    if !app.active_prompt.iter().any(|p| p.process_path == prompt.process_path) {
                        app.active_prompt.push_back(prompt);
                    }
                    let pending = app.active_prompt.len();
                    app.set_status(&format!("[!] Alerta: {} — {} app(s) esperando decision", app_name, pending));
                }
                IpcNotification::PacketSniffed(pkt) => {
                    app.add_packet(pkt);
                }
                IpcNotification::TempRuleExpired { app_name, exe_path, expired_at, .. } => {
                    app.expired_notice = Some((app_name.clone(), exe_path, expired_at));
                    app.set_status(&format!("[!] Regla temporal de {} expirada", app_name));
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
                    app.active_prompt.retain(|p| p.prompt_id != prompt_id && p.process_path != process_path);
                    app.set_status(&format!("Alerta de '{}' resuelta externamente", process_path));
                }
                IpcNotification::IntegrityWarning { app_name, exe_path, expected_hash, current_hash } => {
                    app.active_integrity_prompt = Some((app_name.clone(), exe_path, expected_hash, current_hash));
                    app.set_status(&format!("[⚠️] Aplicacion '{}' modificada en disco", app_name));
                }
                _ => {}
            }
            notif_count += 1;
            if notif_count >= 50 {
                break;
            }
        }

        // 2. Renderizar interfaz
        terminal.draw(|frame| {
            render_ui(frame, &mut app);
        })?;

        // 3. Comprobar eventos de ratón y teclado (con timeout de 20ms para mantener ~50 FPS)
        if event::poll(Duration::from_millis(20))? {
            match event::read()? {
                // Teclado
                Event::Key(key) => {
                    // Filtrar eventos Release/Repeat — en Windows crossterm 0.28 emite Press+Release por cada tecla
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                        break;
                    }
                    if let Some((app_name, exe_path, _, _)) = app.active_integrity_prompt.clone() {
                        match key.code {
                            KeyCode::Char('u') | KeyCode::Char('U') | KeyCode::Char('1') => {
                                app.active_integrity_prompt = None;
                                let _ = send_ipc_req(&req_tx, IpcRequest::UpdateAppHash(exe_path.clone())).await;
                                refresh_rules_and_stats(&req_tx, &mut app).await;
                                app.set_status(&format!("Hash actualizado para '{}' (Versión confirmada)", app_name));
                            }
                            KeyCode::Char('b') | KeyCode::Char('B') | KeyCode::Char('2') => {
                                app.active_integrity_prompt = None;
                                let _ = send_ipc_req(&req_tx, IpcRequest::QuickBlockApp(exe_path.clone())).await;
                                refresh_rules_and_stats(&req_tx, &mut app).await;
                                app.set_status(&format!("Aplicación '{}' bloqueada por seguridad", app_name));
                            }
                            KeyCode::Esc => {
                                app.active_integrity_prompt = None;
                                app.set_status("Aviso de integridad pospuesto");
                            }
                            _ => {}
                        }
                    } else if let Some(ticket_req) = app.active_ticket_prompt.clone() {
                        let req_id = ticket_req.request_id;
                        match key.code {
                            KeyCode::Char('1') => {
                                app.active_ticket_prompt = None;
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondApiTicketPrompt {
                                    request_id: req_id,
                                    approved: true,
                                    duration_seconds: None,
                                }).await;
                                app.set_status("Ticket de API concedido: Permanente");
                            }
                            KeyCode::Char('2') => {
                                app.active_ticket_prompt = None;
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondApiTicketPrompt {
                                    request_id: req_id,
                                    approved: true,
                                    duration_seconds: Some(360),
                                }).await;
                                app.set_status("Ticket de API concedido: 6 minutos");
                            }
                            KeyCode::Char('3') => {
                                app.active_ticket_prompt = None;
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondApiTicketPrompt {
                                    request_id: req_id,
                                    approved: true,
                                    duration_seconds: Some(900),
                                }).await;
                                app.set_status("Ticket de API concedido: 15 minutos");
                            }
                            KeyCode::Char('4') => {
                                app.active_ticket_prompt = None;
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondApiTicketPrompt {
                                    request_id: req_id,
                                    approved: true,
                                    duration_seconds: Some(3600),
                                }).await;
                                app.set_status("Ticket de API concedido: 1 hora");
                            }
                            KeyCode::Char('5') => {
                                app.active_ticket_prompt = None;
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondApiTicketPrompt {
                                    request_id: req_id,
                                    approved: false,
                                    duration_seconds: None,
                                }).await;
                                app.set_status("Ticket de API: Solicitud Denegada");
                            }
                            KeyCode::Esc => {
                                app.active_ticket_prompt = None;
                                app.set_status("Modal pospuesto — el ticket permanece pendiente");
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
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondAppPrompt {
                                    prompt_id: p_id,
                                    action: RuleAction::Block,
                                    duration_seconds: None,
                                    vpn_only: false,
                                }).await;
                                let purged = app.purge_prompts_for_path(&p_path);
                                app.set_status(&format!("Decisión: Bloquear Siempre '{}' ({} resuelta(s))", p_name, purged));
                                handled = true;
                            }
                            KeyCode::Char('2') => {
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondAppPrompt {
                                    prompt_id: p_id,
                                    action: RuleAction::Allow,
                                    duration_seconds: Some(300), // 5 minutos
                                    vpn_only: false,
                                }).await;
                                let purged = app.purge_prompts_for_path(&p_path);
                                app.set_status(&format!("Decisión: Permitir 5 min '{}' ({} resuelta(s))", p_name, purged));
                                handled = true;
                            }
                            KeyCode::Char('3') => {
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondAppPrompt {
                                    prompt_id: p_id,
                                    action: RuleAction::Allow,
                                    duration_seconds: Some(3600), // 1 hora
                                    vpn_only: false,
                                }).await;
                                let purged = app.purge_prompts_for_path(&p_path);
                                app.set_status(&format!("Decisión: Permitir 1 hora '{}' ({} resuelta(s))", p_name, purged));
                                handled = true;
                            }
                            KeyCode::Char('4') | KeyCode::Char('p') | KeyCode::Char('P') => {
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondAppPrompt {
                                    prompt_id: p_id,
                                    action: RuleAction::Allow,
                                    duration_seconds: None, // Siempre
                                    vpn_only: false,
                                }).await;
                                let purged = app.purge_prompts_for_path(&p_path);
                                app.set_status(&format!("Decisión: Permitir Siempre '{}' ({} alerta(s) similar(es) resuelta(s))", p_name, purged));
                                handled = true;
                            }
                            KeyCode::Char('5') | KeyCode::Char('v') | KeyCode::Char('V') => {
                                let _ = send_ipc_req(&req_tx, IpcRequest::RespondAppPrompt {
                                    prompt_id: p_id,
                                    action: RuleAction::Allow,
                                    duration_seconds: None, // Siempre
                                    vpn_only: true,
                                }).await;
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
                    } else {
                        match key.code {
                            KeyCode::Char('q') | KeyCode::Char('Q') => {
                                if app.expired_notice.is_none() {
                                    break;
                                }
                            }
                            KeyCode::Char('1') => app.active_tab = ActiveTab::Dashboard,
                            KeyCode::Char('2') => app.active_tab = ActiveTab::Sniffer,
                            KeyCode::Char('3') => app.active_tab = ActiveTab::AppRules,
                            KeyCode::Char('4') => app.active_tab = ActiveTab::PortRules,
                            KeyCode::Char('5') => app.active_tab = ActiveTab::Telemetry,
                            KeyCode::Char('6') => app.active_tab = ActiveTab::Connections,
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
                                } else if app.expired_notice.is_some() {
                                    app.expired_notice = None;
                                }
                            }
                            KeyCode::Esc => {
                                if app.kill_switch_confirm_pending {
                                    app.kill_switch_confirm_pending = false;
                                    app.set_status("[*] Activación de Corte Total cancelada por el usuario");
                                } else if app.expired_notice.is_some() {
                                    app.expired_notice = None;
                                }
                            }
                            KeyCode::Char('s') | KeyCode::Char('S') => {
                                let new_state = !app.silent_mode_active;
                                app.silent_mode_active = new_state;
                                let _ = send_ipc_req(&req_tx, IpcRequest::ToggleSilentMode(new_state)).await;
                                app.set_status(if new_state { "[-] Modo Silencioso Activado (No Molestar)" } else { "[+] Modo Silencioso Desactivado" });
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
                                        let visible_height = app.layout_areas.content_area.height.saturating_sub(4) as usize;
                                        if app.selected_rule_idx >= app.rules_scroll + visible_height {
                                            app.rules_scroll += 1;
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
                                } else {
                                    handle_mouse_scroll(&mut app, 0, 0, false);
                                }
                            }
                            KeyCode::Char('b') | KeyCode::Char('B') => {
                                if app.active_tab == ActiveTab::AppRules && !app.app_rules.is_empty() {
                                    if let Some(rule) = app.app_rules.get(app.selected_rule_idx).cloned() {
                                        let path = rule.exe_path.clone();
                                        let _ = send_ipc_req(&req_tx, IpcRequest::QuickBlockApp(path.clone())).await;
                                        app.set_status(&format!("🛑 Aplicación bloqueada inmediatamente: {}", rule.name));
                                        refresh_rules_and_stats(&req_tx, &mut app).await;
                                    }
                                }
                            }
                            KeyCode::Char('a') | KeyCode::Char('A') => {
                                if app.active_tab == ActiveTab::AppRules && !app.app_rules.is_empty() {
                                    if let Some(mut rule) = app.app_rules.get(app.selected_rule_idx).cloned() {
                                        rule.action = RuleAction::Allow;
                                        rule.origin = firewallx_ipc::AppOrigin::ExplicitRule;
                                        let _ = send_ipc_req(&req_tx, IpcRequest::UpdateAppRule(rule.clone())).await;
                                        app.set_status(&format!("🛡️ Aplicación permitida permanentemente: {}", rule.name));
                                        refresh_rules_and_stats(&req_tx, &mut app).await;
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
                                        if !app.packets.is_empty() {
                                            app.selected_packet_idx = app.packets.len() - 1;
                                        }
                                    }
                                    ActiveTab::AppRules => app.rules_scroll = 0,
                                    ActiveTab::PortRules => app.port_rules_scroll = 0,
                                    ActiveTab::Telemetry => app.telemetry_scroll = 0,
                                    ActiveTab::Connections => app.connections_scroll = 0,
                                    _ => {}
                                }
                            }
                            KeyCode::End => {
                                match app.active_tab {
                                    ActiveTab::Sniffer => {
                                        let total = app.packets.len();
                                        app.sniffer_scroll = total.saturating_sub(1);
                                        if total > 0 {
                                            app.selected_packet_idx = 0;
                                        }
                                    }
                                    ActiveTab::AppRules => app.rules_scroll = app.app_rules.len().saturating_sub(1),
                                    ActiveTab::PortRules => app.port_rules_scroll = app.port_rules.len().saturating_sub(1),
                                    ActiveTab::Telemetry => {
                                        let total = firewallx_telemetry::TELEMETRY_DOMAINS.len().max(firewallx_telemetry::TELEMETRY_SERVICES.len());
                                        app.telemetry_scroll = total.saturating_sub(5);
                                    }
                                    ActiveTab::Connections => app.connections_scroll = app.connections.len().saturating_sub(1),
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
                        MouseEventKind::Down(MouseButton::Left) | MouseEventKind::Up(MouseButton::Left) => {
                            let action = handle_mouse_click(&mut app, mouse_event.column, mouse_event.row);
                            match action {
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
                                    let _ = send_ipc_req(&req_tx, IpcRequest::QuickBlockIp(ip.clone())).await;
                                    app.set_status(&format!("[X] IP {} bloqueada en kernel", ip));
                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                }
                                TuiAction::QuickBlockPort(port) => {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::QuickBlockPort(port)).await;
                                    app.set_status(&format!("[X] Puerto {} bloqueado en kernel", port));
                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                }
                                TuiAction::QuickBlockApp(path) => {
                                    let _ = send_ipc_req(&req_tx, IpcRequest::QuickBlockApp(path.clone())).await;
                                    app.set_status(&format!("[X] Aplicación {} bloqueada en kernel", path));
                                    refresh_rules_and_stats(&req_tx, &mut app).await;
                                }
                                TuiAction::RespondPrompt { prompt_id, allow, duration_seconds } => {
                                    let target_path = app.active_prompt.iter()
                                        .find(|p| p.prompt_id == prompt_id)
                                        .map(|p| p.process_path.clone());

                                    let act = if allow { RuleAction::Allow } else { RuleAction::Block };
                                    let _ = send_ipc_req(&req_tx, IpcRequest::RespondAppPrompt {
                                        prompt_id,
                                        action: act,
                                        duration_seconds,
                                        vpn_only: false,
                                    }).await;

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
                                _ => {}
                            }
                        }
                        MouseEventKind::ScrollUp => {
                            handle_mouse_scroll(&mut app, mouse_event.column, mouse_event.row, false);
                        }
                        MouseEventKind::ScrollDown => {
                            handle_mouse_scroll(&mut app, mouse_event.column, mouse_event.row, true);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }

        // 4. Tareas en segundo plano (refresco periódico inteligente según pestaña)
        if last_refresh.elapsed() >= Duration::from_millis(1500) {
            last_refresh = std::time::Instant::now();
            let is_connected = *conn_status_rx.borrow();

            if is_connected {
                // Siempre refrescar estado y estadísticas globales
                if let Some(IpcResponse::Status { mode, telemetry_profile, sniffer_active, stats, pending_prompts, .. }) =
                    send_ipc_req(&req_tx, IpcRequest::GetStatus).await
                {
                    app.mode = mode;
                    app.telemetry_profile = telemetry_profile;
                    app.sniffer_active = sniffer_active;
                    app.kill_switch_active = stats.kill_switch_active;
                    app.silent_mode_active = stats.silent_mode_active;
                    app.stats = stats;
                    // Mantener sincronizadas las alertas pendientes
                    for p in pending_prompts {
                        if !app.active_prompt.iter().any(|existing| existing.prompt_id == p.prompt_id || existing.process_path == p.process_path) {
                            app.active_prompt.push_back(p);
                        }
                    }
                }

                // Solo consultar la tabla de conexiones de Windows si el usuario está mirando esa pestaña
                if app.active_tab == ActiveTab::Connections {
                    if let Some(IpcResponse::ActiveConnections(conns)) =
                        send_ipc_req(&req_tx, IpcRequest::GetActiveConnections).await
                    {
                        app.connections = conns;
                    }
                }

                // Refrescar reglas si está en cualquiera de las pestañas de reglas
                if app.active_tab == ActiveTab::AppRules || app.active_tab == ActiveTab::PortRules {
                    if let Some(IpcResponse::Rules { app_rules, port_rules, ip_rules, service_rules }) =
                        send_ipc_req(&req_tx, IpcRequest::GetRules).await
                    {
                        app.app_rules = app_rules;
                        app.port_rules = port_rules;
                        app.ip_rules = ip_rules;
                        app.service_rules = service_rules;
                    }
                }

                // Refrescar tickets si está en el Dashboard
                if app.active_tab == ActiveTab::Dashboard {
                    if let Some(IpcResponse::ApiTicketList(tickets)) =
                        send_ipc_req(&req_tx, IpcRequest::ListApiTickets).await
                    {
                        app.active_api_tickets_count = tickets.iter().filter(|t| t.is_active).count();
                    }
                }
            } else {
                app.set_status("[!] Modo Independiente: Demonio no detectado (Inicie firewallx-daemon)");
            }
        }
    }

    // Restauración limpia de la terminal
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen, DisableMouseCapture)?;
    terminal.show_cursor()?;

    Ok(())
}
