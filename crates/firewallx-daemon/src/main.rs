#![windows_subsystem = "windows"]

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use anyhow::{Context, Result};
use tracing::{info, warn, error};
use tokio::sync::broadcast;
use firewallx_core::{CoreEngine, NetMonitor};
use firewallx_sniffer::PacketSniffer;
use firewallx_ipc::{
    IpcRequest, IpcResponse, IpcNotification, IpcServerHelper, PIPE_NAME,
    RuleAction
};
use firewallx_telemetry::TelemetryProfile;

pub mod rest_server;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    info!("============================================================");
    info!("   FIREWALLx — Demonio de Seguridad en Kernel de Win11       ");
    info!("   Principio: Cero Confianza y Cero Interferencia de Windows ");
    info!("============================================================");

    let is_admin = unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() };
    if !is_admin {
        warn!("¡AVISO! firewallx-daemon se inició SIN privilegios de Administrador.");
        warn!("Intentando auto-elevación con permisos de Administrador vía UAC...");
        if let Ok(exe_path) = std::env::current_exe() {
            let wide_path: Vec<u16> = exe_path.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
            let wide_verb: Vec<u16> = "runas\0".encode_utf16().collect();
            let res = unsafe {
                windows::Win32::UI::Shell::ShellExecuteW(
                    windows::Win32::Foundation::HWND::default(),
                    windows::core::PCWSTR(wide_verb.as_ptr()),
                    windows::core::PCWSTR(wide_path.as_ptr()),
                    windows::core::PCWSTR::null(),
                    windows::core::PCWSTR::null(),
                    windows::Win32::UI::WindowsAndMessaging::SW_HIDE,
                )
            };
            if res.0 as usize > 32 {
                info!("Demonio auto-elevado en proceso secundario. Finalizando instancia no privilegiada.");
                return Ok(());
            } else {
                error!("No se pudo obtener elevación UAC (Código: {:?}). WFP no podrá registrar filtros.", res);
            }
        }
    } else {
        info!("[+] Privilegios de Administrador confirmados. Control total del kernel WFP disponible.");
    }

    let config_dir = if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if parent.ends_with("release") || parent.ends_with("debug") {
                if let Some(target) = parent.parent() {
                    if let Some(root) = target.parent() {
                        root.join("config")
                    } else {
                        parent.join("config")
                    }
                } else {
                    parent.join("config")
                }
            } else {
                parent.join("config")
            }
        } else {
            std::env::current_dir()?.join("config")
        }
    } else {
        std::env::current_dir()?.join("config")
    };
    let engine = Arc::new(CoreEngine::new(config_dir).context("Fallo al inicializar CoreEngine")?);
    let sniffer = Arc::new(PacketSniffer::new(engine.telemetry.clone()));

    info!("Motor WFP registrado en Subcapa 0xFFFF con Máxima Prioridad.");

    let (notif_tx, _) = broadcast::channel::<IpcNotification>(512);

    // Estado compartido para la API REST y Tickets
    let rest_state = Arc::new(rest_server::RestServerState {
        engine: engine.clone(),
        sniffer: sniffer.clone(),
        notif_tx: notif_tx.clone(),
        pending_requests: parking_lot::Mutex::new(std::collections::HashMap::new()),
    });

    // Iniciar Servidor REST local en 127.0.0.1:8388
    let rest_state_clone = rest_state.clone();
    tokio::spawn(async move {
        rest_server::start_rest_server(
            "127.0.0.1:8388",
            rest_state_clone,
        ).await;
    });

    // Tarea asíncrona: Reenviar paquetes del sniffer hacia clientes IPC (TUI)
    let mut sniffer_rx = sniffer.subscribe();
    let notif_tx_sniff = notif_tx.clone();
    tokio::spawn(async move {
        loop {
            match sniffer_rx.recv().await {
                Ok(pkt) => {
                    let _ = notif_tx_sniff.send(IpcNotification::PacketSniffed(pkt));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::debug!("Canal del verificador con retraso, {} paquetes omitidos", skipped);
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    // Tarea asíncrona: Auditor de Conexiones Activas y Detección de Nuevas Apps / LOLBins
    let engine_auditor = engine.clone();
    let sniffer_auditor = sniffer.clone();
    let notif_tx_auditor = notif_tx.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(500));
        let mut proc_cache: std::collections::HashMap<u32, (String, String)> = std::collections::HashMap::new();
        let mut sha_cache: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let mut warned_hashes: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut tick_counter: u64 = 0;
        loop {
            interval.tick().await;
            tick_counter = tick_counter.wrapping_add(1);

            // Cada 60 ticks (~30 seg), limpiar la caché para descartar PIDs reciclados y revalidar hashes
            if tick_counter.is_multiple_of(60) {
                proc_cache.clear();
                sha_cache.clear();
                warned_hashes.clear();
            }

            let connections = NetMonitor::get_active_connections();
            let mode = *engine_auditor.mode.read();
            let is_sniffer_active = sniffer_auditor.is_active();

            for conn in &connections {
                let (name, path) = proc_cache
                    .entry(conn.pid)
                    .or_insert_with(|| NetMonitor::get_process_info(conn.pid))
                    .clone();
                if path.is_empty() || conn.pid == 0 || conn.pid == 4 {
                    continue;
                }

                // 1. Si el sniffer está activo, generar paquetes capturados para la TUI
                if is_sniffer_active {
                    // Usar rsplit_once para separar el último ':' como puerto,
                    // compatible con IPv4 ("1.2.3.4:443") e IPv6 ("::1:443", "*:*")
                    let (r_ip, r_port) = if let Some((ip_part, port_part)) = conn.remote_addr.rsplit_once(':') {
                        (ip_part.to_string(), port_part.parse::<u16>().ok())
                    } else {
                        (conn.remote_addr.clone(), None)
                    };

                    let (l_ip, l_port) = if let Some((ip_part, port_part)) = conn.local_addr.rsplit_once(':') {
                        (ip_part.to_string(), port_part.parse::<u16>().ok())
                    } else {
                        (conn.local_addr.clone(), None)
                    };
                    let l_ip = if l_ip.is_empty() { "127.0.0.1".to_string() } else { l_ip };

                    if !r_ip.is_empty() && r_ip != "0.0.0.0" && r_ip != "*" && r_ip != "::" {
                        let mut pkt = firewallx_ipc::CapturedPacket {
                            id: 0,
                            timestamp: chrono::Utc::now(),
                            protocol: conn.protocol.clone(),
                            src_ip: l_ip,
                            src_port: l_port,
                            dst_ip: r_ip.clone(),
                            dst_port: r_port,
                            process_id: Some(conn.pid),
                            process_name: Some(name.clone()),
                            process_path: Some(path.clone()),
                            domain_name: None,
                            is_telemetry: false,
                            telemetry_desc: None,
                            payload_preview: Some(format!("Estado del socket: {}\nPID: {} [{}]", conn.state, conn.pid, name)),
                            length: 64,
                            action_taken: "ENLACE ACTIVO".to_string(),
                        };

                        let action = engine_auditor.check_packet(&mut pkt);

                        // MED-02: Emitir TelemetryDropped si el paquete es bloqueado por telemetría
                        if pkt.is_telemetry && action == RuleAction::Block {
                            let _ = notif_tx_auditor.send(IpcNotification::TelemetryDropped {
                                ip: pkt.dst_ip.clone(),
                                domain: pkt.domain_name.clone(),
                                reason: pkt.telemetry_desc.clone().unwrap_or_else(|| "Telemetría Windows".to_string()),
                            });
                        }

                        sniffer_auditor.emit_packet(pkt);
                    }
                }

                // 2. Verificar si hay regla existente o si la app es nueva
                let maybe_rule = engine_auditor.rules.read().find_app_rule_by_path(&path).cloned();
                if let Some(app_rule) = maybe_rule {
                    // Comprobar integridad del binario contra el hash registrado (usando caché para 0% lag)
                    if let Some(expected_hash) = &app_rule.sha256_hash {
                        let current_hash = sha_cache
                            .entry(path.clone())
                            .or_insert_with(|| firewallx_core::RuleStore::compute_file_sha256(&path).unwrap_or_default())
                            .clone();

                        if !current_hash.is_empty() && !current_hash.eq_ignore_ascii_case(expected_hash)
                            && !warned_hashes.contains(&path) {
                                warned_hashes.insert(path.clone());
                                warn!("[!] ADVERTENCIA DE INTEGRIDAD: {} ha sido modificado! Esperado: {}, Actual: {}", name, expected_hash, current_hash);
                                let _ = notif_tx_auditor.send(IpcNotification::IntegrityWarning {
                                    app_name: name.clone(),
                                    exe_path: path.clone(),
                                    expected_hash: expected_hash.clone(),
                                    current_hash,
                                });
                            }
                    }
                } else if !NetMonitor::is_system_exempt_process(&name) {
                    // Comprobar si la ventana de "Próxima Aplicación" está armada
                    let arm_decision = {
                        let mut arm_guard = engine_auditor.next_app_arm.write();
                        if let Some(arm) = arm_guard.as_ref() {
                            if chrono::Utc::now() <= arm.expires_at {
                                let duration = arm.grant_duration_seconds;
                                // Consumir la ventana inmediatamente (one-shot por app)
                                *arm_guard = None;
                                Some(duration)
                            } else {
                                // Expiró la ventana de espera sin que apareciera ninguna app
                                *arm_guard = None;
                                None
                            }
                        } else {
                            None
                        }
                    };

                    if let Some(duration_seconds) = arm_decision {
                        // Conceder acceso instantáneo en Kernel WFP (0 milisegundos de delay)
                        let fid = engine_auditor.wfp.add_app_permit_filter(&path).ok().filter(|&id| id > 0);
                        let expires_at = Some(chrono::Utc::now() + chrono::Duration::seconds(duration_seconds as i64));
                        let sha = sha_cache.entry(path.clone()).or_insert_with(|| firewallx_core::RuleStore::compute_file_sha256(&path).unwrap_or_default()).clone();
                        let sha_opt = if sha.is_empty() { None } else { Some(sha) };

                        let (rule_id, superseded_fid) = engine_auditor.rules.write().add_app_rule(firewallx_ipc::AppRule {
                            id: 0,
                            name: name.clone(),
                            exe_path: path.clone(),
                            sha256_hash: sha_opt,
                            action: RuleAction::Allow,
                            direction: firewallx_ipc::RuleDirection::Both,
                            is_temporary: true,
                            expires_at,
                            service_sid: None,
                            enabled: true,
                            hit_count: 1,
                            created_at: chrono::Utc::now(),
                            wfp_filter_id: fid,
                            origin: firewallx_ipc::AppOrigin::UserManual,
                            inherited_port: None,
                            vpn_only: false,
                        });
                        if let Some(old_fid) = superseded_fid {
                            let _ = engine_auditor.wfp.delete_filter(old_fid);
                        }
                        info!("[⚡ ACCESO RÁPIDO CONCEDIDO] App '{}' autorizada en kernel por {}s (Regla ID: {})", name, duration_seconds, rule_id);
                        let _ = notif_tx_auditor.send(IpcNotification::NextAppGranted {
                            app_name: name.clone(),
                            exe_path: path.clone(),
                            duration_seconds,
                        });
                        let _ = notif_tx_auditor.send(IpcNotification::StatsUpdated(engine_auditor.get_stats()));
                    } else if (mode == firewallx_ipc::FirewallMode::Interactive || mode == firewallx_ipc::FirewallMode::WhitelistStrict) && !engine_auditor.silent_mode_active.load(Ordering::SeqCst) {
                        // Descartar únicamente sockets puramente de Loopback local
                        let is_pure_loopback = conn.remote_addr.starts_with("127.")
                            || conn.remote_addr.starts_with("[::1]")
                            || conn.remote_addr.starts_with("::1")
                            || (conn.local_addr.starts_with("127.") && (conn.remote_addr.is_empty() || conn.remote_addr == "*:*"));

                        if !is_pure_loopback {
                            let (r_ip, r_port) = if let Some((ip_part, port_part)) = conn.remote_addr.rsplit_once(':') {
                                (ip_part.to_string(), port_part.parse::<u16>().unwrap_or(0))
                            } else {
                                (conn.remote_addr.clone(), 0u16)
                            };
                            let r_ip = if r_ip.is_empty() || r_ip == "*" { "Desconocido".to_string() } else { r_ip };

                            // Clasificar procedencia / origen del proceso
                            let origin = NetMonitor::detect_process_origin(conn.pid, &path, &name);

                            // Verificar si el puerto de destino coincide con una regla de puerto permitida (ej. 80, 443, etc.)
                            let matching_port_rule = if r_port > 0 {
                                engine_auditor.rules.read().find_matching_port_rule(r_port, &conn.protocol).cloned()
                            } else {
                                None
                            };

                            let is_port_allowed = matching_port_rule.as_ref().map(|pr| pr.action == RuleAction::Allow).unwrap_or(false);

                            // HÍBRIDO POTENCIADO:
                            // Si la app está en un puerto permitido (ej. 80/443) y NO es sospechosa:
                            // -> Se registra automáticamente como aplicación permitida, pero identificada con su origen y el puerto heredado.
                            // -> Si es SOSPECHOSA (ej. en %TEMP%, LOLBin): NO se auto-permite; se exige decisión inmediata o bloqueo.
                            if is_port_allowed && origin != firewallx_ipc::AppOrigin::Suspicious {
                                let sha = sha_cache.entry(path.clone()).or_insert_with(|| firewallx_core::RuleStore::compute_file_sha256(&path).unwrap_or_default()).clone();
                                let sha_opt = if sha.is_empty() { None } else { Some(sha) };

                                let fid = engine_auditor.wfp.add_app_permit_filter(&path).ok().filter(|&id| id > 0);

                                let (rule_id, superseded_fid) = engine_auditor.rules.write().add_app_rule(firewallx_ipc::AppRule {
                                    id: 0,
                                    name: name.clone(),
                                    exe_path: path.clone(),
                                    sha256_hash: sha_opt.clone(),
                                    action: RuleAction::Allow,
                                    direction: firewallx_ipc::RuleDirection::Both,
                                    is_temporary: false,
                                    expires_at: None,
                                    service_sid: None,
                                    enabled: true,
                                    hit_count: 1,
                                    created_at: chrono::Utc::now(),
                                    wfp_filter_id: fid,
                                    origin,
                                    inherited_port: Some(r_port),
                                    vpn_only: false,
                                });

                                if let Some(old_fid) = superseded_fid {
                                    let _ = engine_auditor.wfp.delete_filter(old_fid);
                                }

                                info!("[⚡ AUTO-PERMITIDA POR RANGO] App '{}' (PID: {}, Origen: {:?}) permitida por puerto {} (Regla ID: {})", name, conn.pid, origin, r_port, rule_id);

                                // Notificar a los clientes (TUI y Tray) para aviso y posibilidad de cancelación/bloqueo
                                let prompt_id = engine_auditor.next_prompt_id();
                                let network_scope = firewallx_ipc::NetworkScope::classify_ip(&r_ip);
                                let prompt = firewallx_ipc::AppPrompt {
                                    prompt_id,
                                    pid: conn.pid,
                                    process_name: name.clone(),
                                    process_path: path.clone(),
                                    sha256_hash: sha_opt,
                                    remote_ip: r_ip.clone(),
                                    remote_port: r_port,
                                    protocol: conn.protocol.clone(),
                                    domain: None,
                                    is_lolbin: false,
                                    lolbin_warning: None,
                                    timestamp: chrono::Utc::now(),
                                    origin,
                                    inherited_port: Some(r_port),
                                    vpn_only: false,
                                    network_scope,
                                };

                                {
                                    let mut prompts = engine_auditor.pending_prompts.write();
                                    if !prompts.iter().any(|p| p.process_path == path) {
                                        prompts.push(prompt.clone());
                                    }
                                }

                                let _ = notif_tx_auditor.send(IpcNotification::NewAppPrompt(prompt));
                                let _ = notif_tx_auditor.send(IpcNotification::StatsUpdated(engine_auditor.get_stats()));
                            } else {
                                // Caso normal o Sospechoso: presentar modal interactivo sin auto-aprobar
                                let mut prompts = engine_auditor.pending_prompts.write();
                                if !prompts.iter().any(|p| p.process_path == path) {
                                    let prompt_id = engine_auditor.next_prompt_id();
                                    let lolbin_warning = NetMonitor::check_lolbin(&name).map(|s| s.to_string());
                                    let is_lolbin = lolbin_warning.is_some();
                                    let sha256_hash = sha_cache
                                        .entry(path.clone())
                                        .or_insert_with(|| firewallx_core::RuleStore::compute_file_sha256(&path).unwrap_or_default())
                                        .clone();
                                    let sha256_hash = if sha256_hash.is_empty() { None } else { Some(sha256_hash) };

                                    let network_scope = firewallx_ipc::NetworkScope::classify_ip(&r_ip);
                                    let prompt = firewallx_ipc::AppPrompt {
                                        prompt_id,
                                        pid: conn.pid,
                                        process_name: name.clone(),
                                        process_path: path.clone(),
                                        sha256_hash,
                                        remote_ip: r_ip,
                                        remote_port: r_port,
                                        protocol: conn.protocol.clone(),
                                        domain: None,
                                        is_lolbin,
                                        lolbin_warning,
                                        timestamp: chrono::Utc::now(),
                                        origin,
                                        inherited_port: if is_port_allowed { Some(r_port) } else { None },
                                        vpn_only: false,
                                        network_scope,
                                    };

                                    prompts.push(prompt.clone());
                                    let _ = notif_tx_auditor.send(IpcNotification::NewAppPrompt(prompt));
                                    info!("[*] Alerta de Nueva App emitida para TUI/Tray: {} (PID: {}, Origen: {:?})", name, conn.pid, origin);
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    // Tarea asíncrona: Chequeo de expiración de reglas temporales y tickets de API cada segundo
    let engine_exp_clone = engine.clone();
    let notif_tx_exp = notif_tx.clone();

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;

            // 1. Reglas temporales de apps
            let expired_rules = engine_exp_clone.check_and_prune_expired();
            for rule in expired_rules {
                info!("⏳ Regla temporal expirada para: {} (Ruta: {})", rule.name, rule.exe_path);
                // Cortar inmediatamente los sockets activos de la aplicación cuyo acceso temporal caducó
                let killed = NetMonitor::terminate_connections_for_exe(&rule.exe_path);
                if killed > 0 {
                    info!("🔌 Cortados {} sockets TCP activos de {} por término de acceso temporal", killed, rule.name);
                }
                let _ = notif_tx_exp.send(IpcNotification::TempRuleExpired {
                    rule_id: rule.id,
                    app_name: rule.name,
                    exe_path: rule.exe_path,
                    expired_at: chrono::Utc::now(),
                });
            }

            // 2. Tickets de API expirados
            let expired_tickets = engine_exp_clone.api_tickets.prune_expired();
            for ticket in expired_tickets {
                info!("⌛ Ticket de API expirado: {} ({})", ticket.ticket_id, ticket.client_name);
                let _ = notif_tx_exp.send(IpcNotification::ApiTicketExpired {
                    ticket_id: ticket.ticket_id,
                    client_name: ticket.client_name,
                });
            }
        }
    });

    // Tarea asíncrona: Persistencia periódica de stats en disco (cada 30 segundos)
    let engine_stats_save = engine.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            engine_stats_save.save_stats();
        }
    });

    // Servidor IPC por Named Pipes de Windows
    info!("Iniciando servidor IPC en: {}", PIPE_NAME);

    loop {
        match IpcServerHelper::create_pipe_server(PIPE_NAME) {
            Ok(server) => {
                if let Err(e) = server.connect().await {
                    warn!("Error al conectar cliente de Named Pipe: {}", e);
                    continue;
                }

                let engine_client = engine.clone();
                let sniffer_client = sniffer.clone();
                let rest_state_ipc = rest_state.clone();
                let notif_rx = notif_tx.subscribe();
                let notif_tx_ipc = notif_tx.clone();

                tokio::spawn(async move {
                    handle_ipc_client(server, engine_client, sniffer_client, rest_state_ipc, notif_rx, notif_tx_ipc).await;
                });
            }
            Err(e) => {
                error!("Fallo crítico al crear Named Pipe Server: {}. Reintentando en 1s...", e);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

async fn handle_ipc_client(
    pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    engine: Arc<CoreEngine>,
    sniffer: Arc<PacketSniffer>,
    rest_state: Arc<rest_server::RestServerState>,
    mut notif_rx: broadcast::Receiver<IpcNotification>,
    notif_tx: broadcast::Sender<IpcNotification>,
) {
    let (mut reader, mut writer) = tokio::io::split(pipe);

    // Canal mpsc para serializar los mensajes de respuesta y notificación enviados al cliente
    let (tx_out, mut rx_out) = tokio::sync::mpsc::channel::<firewallx_ipc::IpcServerMessage>(128);

    // Tarea 1: Escritor dedicado (nunca colisiona con el lector)
    let writer_task = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        while let Some(msg) = rx_out.recv().await {
            let Ok(buf) = serde_json::to_vec(&msg) else { continue };
            let len = (buf.len() as u32).to_be_bytes();
            if writer.write_all(&len).await.is_err()
                || writer.write_all(&buf).await.is_err()
                || writer.flush().await.is_err()
            {
                break;
            }
        }
    });

    // Tarea 2: Reenvío de notificaciones al escritor
    let tx_out_notif = tx_out.clone();
    let notif_forwarder = tokio::spawn(async move {
        while let Ok(notif) = notif_rx.recv().await {
            if tx_out_notif.send(firewallx_ipc::IpcServerMessage::Notification(notif)).await.is_err() {
                break;
            }
        }
    });

    // Bucle principal: Lector dedicado sin interrupción (lee frames completos de forma atómica)
    use tokio::io::AsyncReadExt;
    loop {
        let mut len_buf = [0u8; 4];
        match reader.read_exact(&mut len_buf).await {
            Ok(_) => {},
            Err(_) => break, // Cliente desconectado
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > 10 * 1024 * 1024 {
            break;
        }
        let mut buf = vec![0u8; len];
        if reader.read_exact(&mut buf).await.is_err() {
            break;
        }

        if let Ok(req) = serde_json::from_slice::<IpcRequest>(&buf) {
            let resp = process_request(req, &engine, &sniffer, &rest_state, &notif_tx);
            if tx_out.send(firewallx_ipc::IpcServerMessage::Response(resp)).await.is_err() {
                break;
            }
        }
    }

    notif_forwarder.abort();
    writer_task.abort();
}

fn process_request(
    req: IpcRequest,
    engine: &CoreEngine,
    sniffer: &PacketSniffer,
    rest_state: &rest_server::RestServerState,
    notif_tx: &broadcast::Sender<IpcNotification>,
) -> IpcResponse {
    match req {
        IpcRequest::GetStatus => {
            let (app_rules, port_rules, ip_rules, service_rules) = engine.rules.read().get_all_rules();
            let current_mode = *engine.mode.read();
            let profile_str = engine.telemetry.read().profile.to_string();

            let pending = engine.pending_prompts.read().clone();

            IpcResponse::Status {
                mode: current_mode,
                telemetry_profile: profile_str,
                sniffer_active: sniffer.is_active(),
                app_rules_count: app_rules.len(),
                port_rules_count: port_rules.len(),
                ip_rules_count: ip_rules.len(),
                service_rules_count: service_rules.len(),
                stats: engine.get_stats(),
                pending_prompts: pending,
            }
        }

        IpcRequest::GetRules => {
            let (app_rules, port_rules, ip_rules, service_rules) = engine.rules.read().get_all_rules();
            IpcResponse::Rules {
                app_rules,
                port_rules,
                ip_rules,
                service_rules,
            }
        }

        IpcRequest::GetActiveConnections => {
            let connections = NetMonitor::get_active_connections();
            IpcResponse::ActiveConnections(connections)
        }

        IpcRequest::AddAppRule(mut rule) => {
            // Inyectar filtro WFP según la acción solicitada
            if rule.enabled {
                if rule.action == RuleAction::Block {
                    let fid = engine.wfp.add_app_block_filter(&rule.exe_path).ok().filter(|&id| id > 0);
                    rule.wfp_filter_id = fid;
                    // Cortar inmediatamente sockets activos del ejecutable bloqueado
                    let killed = NetMonitor::terminate_connections_for_exe(&rule.exe_path);
                    if killed > 0 {
                        info!("[!] AddAppRule Block: {} sockets cortados para {}", killed, rule.exe_path);
                    }
                } else if rule.action == RuleAction::Allow {
                    if rule.vpn_only {
                        let fid = engine.wfp.add_app_permit_vpn_only_filter(&rule.exe_path).ok().filter(|&id| id > 0);
                        rule.wfp_filter_id = fid;
                    } else {
                        let fid = engine.wfp.add_app_permit_filter(&rule.exe_path).ok().filter(|&id| id > 0);
                        rule.wfp_filter_id = fid;
                    }
                }
            }
            let (id, superseded_fid) = engine.rules.write().add_app_rule(rule);
            if let Some(old_fid) = superseded_fid {
                let _ = engine.wfp.delete_filter(old_fid);
            }
            IpcResponse::Ok(format!("Regla de aplicación añadida (ID: {})", id))
        }

        IpcRequest::DeleteAppRule(id) => {
            if let Some(rule) = engine.rules.write().delete_app_rule(id) {
                if let Some(fid) = rule.wfp_filter_id {
                    let _ = engine.wfp.delete_filter(fid);
                }
                IpcResponse::Ok("Regla de aplicación eliminada".to_string())
            } else {
                IpcResponse::Error("Regla no encontrada".to_string())
            }
        }

        IpcRequest::UpdateAppRule(mut rule) => {
            // Si la regla se desactiva, remover filtro WFP
            if !rule.enabled {
                if let Some(fid) = rule.wfp_filter_id.take() {
                    let _ = engine.wfp.delete_filter(fid);
                }
            } else {
                // Si la acción cambió o el filtro no existe, re-crear el filtro apropiado en kernel
                let needs_new_filter = rule.wfp_filter_id.is_none() || {
                    let old_rule = engine.rules.read().find_app_rule_by_path(&rule.exe_path).cloned();
                    old_rule.map(|r| r.action != rule.action).unwrap_or(false)
                };

                if needs_new_filter {
                    if rule.action == RuleAction::Block {
                        let fid = engine.wfp.add_app_block_filter(&rule.exe_path).ok().filter(|&id| id > 0);
                        rule.wfp_filter_id = fid;
                        // Cortar inmediatamente sockets activos del ejecutable recién bloqueado
                        let killed = NetMonitor::terminate_connections_for_exe(&rule.exe_path);
                        if killed > 0 {
                            info!("[!] UpdateAppRule Block: {} sockets cortados para {}", killed, rule.exe_path);
                        }
                    } else if rule.action == RuleAction::Allow {
                        let fid = engine.wfp.add_app_permit_filter(&rule.exe_path).ok().filter(|&id| id > 0);
                        rule.wfp_filter_id = fid;
                    }
                }
            }
            let (_id, superseded_fid) = engine.rules.write().add_app_rule(rule);
            if let Some(old_fid) = superseded_fid {
                let _ = engine.wfp.delete_filter(old_fid);
            }
            IpcResponse::Ok("Regla de aplicación actualizada".to_string())
        }

        IpcRequest::AddPortRule(mut rule) => {
            // Instalar filtro WFP para todo el rango de puertos si la regla es de bloqueo activo
            if rule.action == RuleAction::Block && rule.enabled {
                let fid = engine.wfp.add_port_range_block_filter(rule.port_start, rule.port_end, rule.direction)
                    .ok().filter(|&id| id > 0);
                rule.wfp_filter_id = fid;
            }
            let id = engine.rules.write().add_port_rule(rule);
            IpcResponse::Ok(format!("Regla de puerto añadida (ID: {})", id))
        }

        IpcRequest::DeletePortRule(id) => {
            if let Some(rule) = engine.rules.write().delete_port_rule(id) {
                if let Some(fid) = rule.wfp_filter_id {
                    let _ = engine.wfp.delete_filter(fid);
                }
                IpcResponse::Ok("Regla de puerto eliminada".to_string())
            } else {
                IpcResponse::Error("Regla de puerto no encontrada".to_string())
            }
        }

        IpcRequest::AddIpRule(mut rule) => {
            // MED-01: Inyectar filtro WFP si la regla es de bloqueo activo
            if rule.action == RuleAction::Block && rule.enabled {
                let fid = engine.wfp.add_ip_or_cidr_block_filter(&rule.target, firewallx_ipc::RuleDirection::Both).ok().filter(|&id| id > 0);
                rule.wfp_filter_id = fid;
            }
            let id = engine.rules.write().add_ip_rule(rule);
            IpcResponse::Ok(format!("Regla de IP añadida (ID: {})", id))
        }

        IpcRequest::DeleteIpRule(id) => {
            if let Some(rule) = engine.rules.write().delete_ip_rule(id) {
                if let Some(fid) = rule.wfp_filter_id {
                    let _ = engine.wfp.delete_filter(fid);
                }
                IpcResponse::Ok("Regla de IP eliminada".to_string())
            } else {
                IpcResponse::Error("Regla de IP no encontrada".to_string())
            }
        }

        IpcRequest::AddServiceRule(rule) => {
            let id = engine.rules.write().add_service_rule(rule);
            IpcResponse::Ok(format!("Regla de servicio añadida (ID: {})", id))
        }

        IpcRequest::DeleteServiceRule(id) => {
            if engine.rules.write().delete_service_rule(id) {
                IpcResponse::Ok("Regla de servicio eliminada".to_string())
            } else {
                IpcResponse::Error("Regla de servicio no encontrada".to_string())
            }
        }

        IpcRequest::SetMode(mode) => {
            if let Err(e) = engine.set_firewall_mode(mode) {
                warn!("Error al aplicar modo {} en kernel: {}", mode, e);
            }
            // Notificar a la TUI para que actualice el estado del modo inmediatamente
            let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
            IpcResponse::Ok(format!("Modo cambiado a: {}", mode))
        }

        IpcRequest::SetTelemetryProfile(prof_str) => {
            let new_prof = match prof_str.to_lowercase().as_str() {
                "desactivado" | "off" => TelemetryProfile::Off,
                "agresivo" | "aggressive" => TelemetryProfile::Aggressive,
                "aislamiento total" | "strict" => TelemetryProfile::StrictIsolated,
                _ => TelemetryProfile::Balanced,
            };
            engine.telemetry.write().set_profile(new_prof);
            engine.wfp.apply_telemetry_blocks(&engine.telemetry.read());
            IpcResponse::Ok(format!("Perfil de telemetría establecido a: {}", new_prof))
        }

        IpcRequest::ToggleSniffer(enable) => {
            sniffer.set_active(enable);
            IpcResponse::Ok(format!("Sniffer {}", if enable { "ACTIVADO" } else { "DESACTIVADO" }))
        }

        IpcRequest::ToggleKillSwitch(enable) => {
            let result = engine.set_kill_switch(enable);
            if result.is_err() {
                warn!("Error aplicando Kill Switch en WFP: {:?}", result);
            }
            // Notificar a la TUI para actualizar estado del botón inmediatamente
            let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
            IpcResponse::Ok(format!("Corte Total {}", if enable { "ACTIVADO" } else { "DESACTIVADO" }))
        }

        IpcRequest::ToggleSilentMode(enable) => {
            engine.set_silent_mode(enable);
            // Notificar a la TUI para actualizar estado del botón inmediatamente
            let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
            IpcResponse::Ok(format!("Modo Silencioso {}", if enable { "ACTIVADO" } else { "DESACTIVADO" }))
        }

        IpcRequest::RespondAppPrompt { prompt_id, action, duration_seconds, vpn_only } => {
            if let Some(prompt) = engine.respond_prompt_ext(prompt_id, action, duration_seconds, vpn_only) {
                if action == RuleAction::Block {
                    let _ = NetMonitor::terminate_connections_for_pid(prompt.pid);
                }
                let dur_str = match duration_seconds {
                    Some(s) => format!("temporal por {}s", s),
                    None => "permanente".to_string(),
                };
                let vpn_str = if vpn_only { " [SOLO VPN]" } else { "" };
                let _ = notif_tx.send(IpcNotification::PromptResolved {
                    prompt_id: prompt.prompt_id,
                    process_path: prompt.process_path.clone(),
                });
                let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
                IpcResponse::Ok(format!("Decisión aplicada para {} ({:?}{}, {})", prompt.process_name, action, vpn_str, dur_str))
            } else {
                IpcResponse::Error("Prompt no encontrado o ya respondido".to_string())
            }
        }

        IpcRequest::QuickBlockIp(ip) => {
            let fid = engine.wfp.add_ip_or_cidr_block_filter(&ip, firewallx_ipc::RuleDirection::Both).ok().filter(|&id| id > 0);
            let killed = NetMonitor::terminate_connections_for_remote_ip(&ip);
            let rule_id = engine.rules.write().add_ip_rule(firewallx_ipc::IpRule {
                id: 0,
                target: ip.clone(),
                action: RuleAction::Block,
                description: format!("Bloqueo Rápido de IP/CIDR {}", ip),
                enabled: true,
                hit_count: 0,
                wfp_filter_id: fid,
            });
            IpcResponse::Ok(format!("IP/CIDR {} bloqueada en kernel ({} sockets cortados, Regla ID: {})", ip, killed, rule_id))
        }

        IpcRequest::QuickBlockPort(port) => {
            let fid = engine.wfp.add_port_block_filter(port, firewallx_ipc::RuleDirection::Both).ok().filter(|&id| id > 0);
            let rule_id = engine.rules.write().add_port_rule(firewallx_ipc::PortRule {
                id: 0,
                port_start: port,
                port_end: port,
                protocol: firewallx_ipc::NetProtocol::Any,
                direction: firewallx_ipc::RuleDirection::Both,
                action: RuleAction::Block,
                description: format!("Bloqueo Rápido de Puerto {}", port),
                enabled: true,
                hit_count: 0,
                wfp_filter_id: fid,
            });
            IpcResponse::Ok(format!("Puerto {} bloqueado en kernel (Regla ID: {})", port, rule_id))
        }

        IpcRequest::QuickBlockApp(path) => {
            let name = std::path::Path::new(&path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("App")
                .to_string();

            let fid = engine.wfp.add_app_block_filter(&path).ok().filter(|&id| id > 0);

            // Usar terminate_connections_for_exe() que ya normaliza rutas y evita duplicados
            let killed_sockets = NetMonitor::terminate_connections_for_exe(&path);

            let (rule_id, superseded_fid) = engine.rules.write().add_app_rule(firewallx_ipc::AppRule {
                id: 0,
                name,
                exe_path: path.clone(),
                sha256_hash: firewallx_core::RuleStore::compute_file_sha256(&path),
                action: RuleAction::Block,
                direction: firewallx_ipc::RuleDirection::Both,
                is_temporary: false,
                expires_at: None,
                service_sid: None,
                enabled: true,
                hit_count: 1,
                created_at: chrono::Utc::now(),
                wfp_filter_id: fid,
                origin: firewallx_ipc::AppOrigin::ExplicitRule,
                inherited_port: None,
                vpn_only: false,
            });
            if let Some(old_fid) = superseded_fid {
                let _ = engine.wfp.delete_filter(old_fid);
            }
            engine.stats.total_blocked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
            IpcResponse::Ok(format!("Aplicación {} bloqueada ({} sockets cortados, Regla ID: {})", path, killed_sockets, rule_id))
        }

        IpcRequest::UpdateAppHash(path) => {
            if let Some(new_hash) = engine.rules.write().update_app_hash(&path) {
                info!("Hash actualizado para '{}': {}", path, new_hash);
                let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
                IpcResponse::Ok(format!("Hash actualizado con éxito para {}: {}", path, new_hash))
            } else {
                IpcResponse::Error(format!("No se encontró regla o el archivo no existe: {}", path))
            }
        }

        IpcRequest::ClearStats => {
            engine.stats.total_inspected.store(0, std::sync::atomic::Ordering::Relaxed);
            engine.stats.total_allowed.store(0, std::sync::atomic::Ordering::Relaxed);
            engine.stats.total_blocked.store(0, std::sync::atomic::Ordering::Relaxed);
            engine.stats.telemetry_blocked.store(0, std::sync::atomic::Ordering::Relaxed);
            engine.save_stats(); // Persistir el reset inmediatamente
            IpcResponse::Ok("Estadísticas reiniciadas".to_string())
        }

        IpcRequest::ArmNextApp { grant_duration_seconds, window_timeout_seconds } => {
            engine.arm_next_app(grant_duration_seconds, window_timeout_seconds);
            let _ = notif_tx.send(IpcNotification::NextAppArmed {
                grant_duration_seconds: grant_duration_seconds.min(3600),
                window_timeout_seconds,
            });
            IpcResponse::Ok(format!("Ventana de autorización armada: {}s de espera, {}s de permiso concedido", window_timeout_seconds, grant_duration_seconds.min(3600)))
        }

        IpcRequest::DisarmNextApp => {
            engine.disarm_next_app();
            let _ = notif_tx.send(IpcNotification::NextAppDisarmed);
            IpcResponse::Ok("Ventana de autorización desarmada".to_string())
        }

        // --- Gestión de Tickets de API Externa ---
        IpcRequest::RequestApiTicket { client_name, client_pid, client_path, scope } => {
            let ticket = engine.api_tickets.issue_ticket(&client_name, client_pid, &client_path, scope, None);
            IpcResponse::ApiTicketGranted(ticket)
        }

        IpcRequest::RespondApiTicketPrompt { request_id, approved, duration_seconds } => {
            if let Some(sender) = rest_state.pending_requests.lock().remove(&request_id) {
                let _ = sender.send(Some((approved, duration_seconds)));
                IpcResponse::Ok("Decisión de ticket entregada al cliente HTTP".to_string())
            } else {
                IpcResponse::Error("Petición de ticket no encontrada o expirada".to_string())
            }
        }

        IpcRequest::ListApiTickets => {
            IpcResponse::ApiTicketList(engine.api_tickets.list_tickets())
        }

        IpcRequest::RevokeApiTicket { ticket_id } => {
            if engine.api_tickets.revoke_ticket(&ticket_id) {
                IpcResponse::Ok("Ticket de API revocado".to_string())
            } else {
                IpcResponse::Error("Ticket no encontrado".to_string())
            }
        }

        IpcRequest::Ping => IpcResponse::Pong,
    }
}
