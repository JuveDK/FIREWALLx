#![windows_subsystem = "windows"]

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use anyhow::{Context, Result};
use tracing::{info, warn, error};
use tokio::sync::broadcast;
use firewallx_core::{
    CoreEngine, NetMonitor, RuleStore, WfpEventKind, WfpFilterKind,
    nt_device_path_to_win32, canonicalize_win32_case,
};
use firewallx_sniffer::PacketSniffer;
use firewallx_ipc::{
    IpcRequest, IpcResponse, IpcNotification, IpcServerHelper, PIPE_NAME,
    RuleAction
};
use firewallx_telemetry::TelemetryProfile;

pub mod rest_server;

type ShaCacheEntry = (u64, Option<std::time::SystemTime>, String);

fn get_cached_sha256(
    cache: &mut std::collections::HashMap<String, ShaCacheEntry>,
    exe_path: &str,
    verify_metadata: bool,
) -> String {
    if !verify_metadata {
        if let Some((_, _, sha)) = cache.get(exe_path) {
            return sha.clone();
        }
    }
    let meta = std::fs::metadata(exe_path).ok();
    let file_len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let mtime = meta.and_then(|m| m.modified().ok());
    if let Some((prev_len, prev_mtime, prev_sha)) = cache.get(exe_path) {
        if *prev_len == file_len && *prev_mtime == mtime {
            return prev_sha.clone();
        }
    }
    if cache.len() >= 512 {
        cache.clear();
    }
    let sha = RuleStore::compute_file_sha256_cached(exe_path).unwrap_or_default();
    cache.insert(exe_path.to_string(), (file_len, mtime, sha.clone()));
    sha
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    info!("============================================================");
    info!("   FIREWALLx — Demonio de Seguridad en Kernel de Win11       ");
    info!("   Principio: Cero Confianza y Cero Interferencia de Windows ");
    info!("============================================================");

    // Comprobar instancia única ANTES de solicitar elevación UAC
    if firewallx_ipc::SingleInstanceGuard::is_already_running("FIREWALLx_Daemon_SingleInstance") {
        info!("[*] Otra instancia de firewallx-daemon ya está activa. Finalizando instancia duplicada.");
        return Ok(());
    }

    // SAFETY: IsUserAnAdmin consulta el token del proceso actual de forma segura.
    let is_admin = unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() };
    if !is_admin {
        warn!("¡AVISO! firewallx-daemon se inició SIN privilegios de Administrador.");
        warn!("Intentando auto-elevación con permisos de Administrador vía UAC...");
        if let Ok(exe_path) = std::env::current_exe() {
            let wide_path: Vec<u16> = exe_path.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
            let wide_verb: Vec<u16> = "runas\0".encode_utf16().collect();
            // SAFETY: ShellExecuteW solicita elevación UAC con cadenas UTF-16 válidas y terminadas en nulo.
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

    // Guardia RAII de instancia única (evita que dos firewallx-daemon compitan por el mismo Named Pipe)
    let Some(_single_instance_guard) = firewallx_ipc::SingleInstanceGuard::try_acquire("FIREWALLx_Daemon_SingleInstance") else {
        info!("[*] Otra instancia de firewallx-daemon ya está activa. Finalizando instancia duplicada.");
        return Ok(());
    };

    // Activar SeDebugPrivilege para inspección forense de procesos del sistema y UAC
    if NetMonitor::enable_debug_privilege() {
        info!("[+] Privilegio SeDebugPrivilege activado en el token del demonio.");
    } else {
        warn!("[!] No se pudo activar SeDebugPrivilege (posible restricción de políticas de seguridad).");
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
    let (sniffer_notif_tx, _) = broadcast::channel::<IpcNotification>(256);

    // Estado compartido para la API REST y Tickets
    let rest_state = Arc::new(rest_server::RestServerState {
        engine: engine.clone(),
        sniffer: sniffer.clone(),
        notif_tx: notif_tx.clone(),
        pending_requests: parking_lot::Mutex::new(std::collections::HashMap::new()),
        pending_ticket_prompts: parking_lot::Mutex::new(Vec::new()),
    });

    // Iniciar Servidor REST local en 127.0.0.1:8388
    let rest_state_clone = rest_state.clone();
    tokio::spawn(async move {
        rest_server::start_rest_server(
            "127.0.0.1:8388",
            rest_state_clone,
        ).await;
    });

    // Tarea asíncrona: Reenviar paquetes del sniffer hacia clientes IPC (TUI) por canal aislado
    let mut sniffer_rx = sniffer.subscribe();
    let sniffer_notif_tx_sniff = sniffer_notif_tx.clone();
    tokio::spawn(async move {
        loop {
            match sniffer_rx.recv().await {
                Ok(pkt) => {
                    let _ = sniffer_notif_tx_sniff.send(IpcNotification::PacketSniffed(pkt));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::debug!("Canal del verificador con retraso, {} paquetes omitidos", skipped);
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    // Tarea asíncrona: Motor de Eventos en Tiempo Real del Kernel WFP (0ms, TCP/UDP/ICMP, IPv4/IPv6).
    // Garantiza cero escapes de aplicaciones efímeras (<500ms), captura tráfico UDP real con IP destino
    // y contabiliza bloqueos reales de Telemetría Win11 / Default-Deny / Kill Switch en el kernel.
    let (_wfp_event_sub_guard, wfp_events_active) = match engine.wfp.subscribe_net_events() {
        Ok((sub, mut wfp_rx)) => {
            let engine_ev = engine.clone();
            let sniffer_ev = sniffer.clone();
            let notif_tx_ev = notif_tx.clone();
            let sniffer_notif_tx_ev = sniffer_notif_tx.clone();
            tokio::spawn(async move {
                let mut flush_interval = tokio::time::interval(Duration::from_millis(400));
                let mut stats_dirty = false;
                let mut tel_notif_cooldown: std::collections::HashMap<String, std::time::Instant> = std::collections::HashMap::new();
                let mut prompt_renotify_cooldown: std::collections::HashMap<String, std::time::Instant> = std::collections::HashMap::new();
                let mut self_heal_cooldown: std::collections::HashMap<String, std::time::Instant> = std::collections::HashMap::new();
                let mut nt_path_cache: std::collections::HashMap<String, String> = std::collections::HashMap::new();

                loop {
                    tokio::select! {
                        maybe_ev = wfp_rx.recv() => {
                            let Some(ev) = maybe_ev else { break; };

                            let exe_path_opt: Option<String> = ev.nt_app_path.as_deref().and_then(|nt| {
                                let resolved = if let Some(cached) = nt_path_cache.get(nt) {
                                    cached.clone()
                                } else {
                                    let win32 = canonicalize_win32_case(&nt_device_path_to_win32(nt));
                                    if nt_path_cache.len() >= 512 {
                                        nt_path_cache.clear();
                                    }
                                    nt_path_cache.insert(nt.to_string(), win32.clone());
                                    win32
                                };
                                if resolved.is_empty() { None } else { Some(resolved) }
                            });

                            let app_name_opt: Option<&str> = exe_path_opt.as_deref().and_then(|p| {
                                std::path::Path::new(p)
                                    .file_name()
                                    .and_then(|n| n.to_str())
                            });

                            let mut is_telemetry_drop = false;
                            let mut telemetry_desc: Option<String> = None;
                            let mut drop_fkind = WfpFilterKind::External;
                            let action_label: &'static str;

                            match ev.kind {
                                WfpEventKind::Drop => {
                                    let fkind = engine_ev.wfp.classify_filter_id(ev.filter_id);
                                    drop_fkind = fkind;
                                    let tel_match: Option<(String, String)> = ev.remote_ip.parse().ok().and_then(|ip| {
                                        engine_ev.telemetry.read().is_ip_blocked(&ip).map(|(d, c)| (d.to_string(), c.to_string()))
                                    });
                                    is_telemetry_drop = fkind == WfpFilterKind::Telemetry || tel_match.is_some();

                                    if is_telemetry_drop {
                                        let reason = tel_match
                                            .as_ref()
                                            .map(|(d, c)| format!("{} [{}]", d, c))
                                            .unwrap_or_else(|| "Telemetría Win11 (Kernel WFP)".to_string());
                                        telemetry_desc = Some(reason.clone());
                                        engine_ev.stats.total_inspected.fetch_add(1, Ordering::Relaxed);
                                        engine_ev.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                                        engine_ev.stats.telemetry_blocked.fetch_add(1, Ordering::Relaxed);
                                        stats_dirty = true;
                                        action_label = "BLOQUEADO (Telemetría Win11 - Kernel WFP)";

                                        let now = std::time::Instant::now();
                                        let should_notify = tel_notif_cooldown
                                            .get(&ev.remote_ip)
                                            .map(|prev| now.duration_since(*prev) >= Duration::from_secs(5))
                                            .unwrap_or(true);
                                        if should_notify {
                                            if tel_notif_cooldown.len() > 256 {
                                                tel_notif_cooldown.clear();
                                            }
                                            tel_notif_cooldown.insert(ev.remote_ip.clone(), now);
                                            let _ = sniffer_notif_tx_ev.send(IpcNotification::TelemetryDropped {
                                                ip: ev.remote_ip.clone(),
                                                domain: None,
                                                reason,
                                            });
                                        }
                                    } else {
                                        match fkind {
                                            WfpFilterKind::KillSwitch => {
                                                engine_ev.stats.total_inspected.fetch_add(1, Ordering::Relaxed);
                                                engine_ev.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                                                stats_dirty = true;
                                                action_label = "BLOQUEADO (Corte Total - Kernel WFP)";
                                            }
                                            WfpFilterKind::DefaultDeny => {
                                                engine_ev.stats.total_inspected.fetch_add(1, Ordering::Relaxed);
                                                engine_ev.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                                                stats_dirty = true;
                                                action_label = "BLOQUEADO (Lista Blanca - Kernel WFP)";
                                            }
                                            WfpFilterKind::FirewallxRule => {
                                                engine_ev.stats.total_inspected.fetch_add(1, Ordering::Relaxed);
                                                engine_ev.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                                                stats_dirty = true;
                                                action_label = "BLOQUEADO (Regla Kernel WFP)";
                                            }
                                            WfpFilterKind::Telemetry => {
                                                // Ya cubierto por is_telemetry_drop arriba
                                                action_label = "BLOQUEADO (Telemetría Win11 - Kernel WFP)";
                                            }
                                            WfpFilterKind::External => {
                                                action_label = "BLOQUEADO (Filtro WFP Externo)";
                                            }
                                        }
                                    }
                                }
                                WfpEventKind::Allow => {
                                    engine_ev.stats.total_inspected.fetch_add(1, Ordering::Relaxed);
                                    engine_ev.stats.total_allowed.fetch_add(1, Ordering::Relaxed);
                                    stats_dirty = true;
                                    action_label = "PERMITIDO (Kernel WFP)";
                                }
                            }

                            // Detección instantánea (0ms) de apps desconocidas y auto-sanación de filtros WFP
                            // sin jamás bloquear el bucle con lectura SHA-256 de archivos gigantes (ej. 235 MB).
                            if let (Some(exe_path), Some(app_name)) = (exe_path_opt.as_deref(), app_name_opt) {
                                let is_win32_file = exe_path.len() >= 3 && exe_path.as_bytes()[1] == b':';
                                if is_win32_file && !NetMonitor::is_system_exempt_process(app_name) {
                                    let matched_rule = engine_ev.rules.read().find_app_rule_fast(exe_path).cloned();

                                    // AUTO-SANACIÓN KERNEL WFP: si la app tiene regla Allow activa (no VPN-only)
                                    // pero WFP devolvió Drop no causado por Telemetría/KillSwitch/Puerto bloqueado,
                                    // purgar cualquier filtro BLOCK huérfano en BFE y reinstalar el Permit atómicamente.
                                    if ev.kind == WfpEventKind::Drop
                                        && !is_telemetry_drop
                                        && drop_fkind != WfpFilterKind::KillSwitch
                                        && !engine_ev.kill_switch_active.load(Ordering::SeqCst)
                                    {
                                        if let Some(ref rule) = matched_rule {
                                            if rule.action == RuleAction::Allow && rule.enabled && !rule.vpn_only {
                                                let port_is_blocked = ev.remote_port > 0
                                                    && engine_ev.rules.read()
                                                        .find_matching_port_rule(ev.remote_port, &ev.protocol)
                                                        .is_some_and(|pr| pr.action == RuleAction::Block);
                                                if !port_is_blocked {
                                                    let norm_key = RuleStore::normalize_exe_path(exe_path);
                                                    let now = std::time::Instant::now();
                                                    let should_heal = self_heal_cooldown
                                                        .get(&norm_key)
                                                        .map(|prev| now.duration_since(*prev) >= Duration::from_secs(5))
                                                        .unwrap_or(true);
                                                    if should_heal {
                                                        if self_heal_cooldown.len() > 256 {
                                                            self_heal_cooldown.clear();
                                                        }
                                                        self_heal_cooldown.insert(norm_key, now);
                                                        let _mut_guard = engine_ev.app_mutation_lock.lock();
                                                        let still_allow = engine_ev.rules.read()
                                                            .find_app_rule_fast(exe_path)
                                                            .is_some_and(|r| r.action == RuleAction::Allow && r.enabled && !r.vpn_only);
                                                        if still_allow {
                                                            if let Ok(fid) = engine_ev.wfp.add_app_permit_filter(exe_path) {
                                                                if fid > 0 {
                                                                    if RuleStore::normalize_exe_path(&rule.exe_path) == RuleStore::normalize_exe_path(exe_path) {
                                                                        engine_ev.rules.write().set_app_rule_wfp_filter_id(rule.id, Some(fid));
                                                                    }
                                                                    warn!("[⚡ WFP SELF-HEAL] App permitida '{}' estaba siendo bloqueada (Drop FID: {}); filtro Permit restaurado (FID: {})", app_name, ev.filter_id, fid);
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    if matched_rule.is_none() {
                                        let is_pure_loopback = ev.is_loopback
                                            || ev.remote_ip.starts_with("127.")
                                            || ev.remote_ip == "::1";

                                        if !is_pure_loopback {
                                            // 1. Comprobar ventana de "Próxima Aplicación" (0ms, fast-path atómico)
                                            let arm_decision = engine_ev.consume_next_app_arm();

                                            if let Some(duration_seconds) = arm_decision {
                                                let sha_opt = engine_ev.try_get_fast_sha256(exe_path);
                                                let needs_bg_sha = sha_opt.is_none();
                                                let rule_id = {
                                                    let _mut_guard = engine_ev.app_mutation_lock.lock();
                                                    let fid = engine_ev.wfp.add_app_permit_filter(exe_path).ok().filter(|&id| id > 0);
                                                    let expires_at = Some(chrono::Utc::now() + chrono::Duration::seconds(duration_seconds as i64));

                                                    let (rid, superseded_fid) = engine_ev.rules.write().add_app_rule(firewallx_ipc::AppRule {
                                                        id: 0,
                                                        name: app_name.to_string(),
                                                        exe_path: exe_path.to_string(),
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
                                                        if Some(old_fid) != fid {
                                                            let _ = engine_ev.wfp.delete_filter(old_fid);
                                                        }
                                                    }
                                                    rid
                                                };
                                                if needs_bg_sha {
                                                    CoreEngine::schedule_background_sha256(Arc::clone(&engine_ev), exe_path.to_string());
                                                }
                                                info!("[⚡ KERNEL 0ms ACCESO RÁPIDO] App '{}' autorizada por {}s (Regla ID: {})", app_name, duration_seconds, rule_id);
                                                let _ = notif_tx_ev.send(IpcNotification::NextAppGranted {
                                                    app_name: app_name.to_string(),
                                                    exe_path: exe_path.to_string(),
                                                    duration_seconds,
                                                });
                                                let _ = notif_tx_ev.send(IpcNotification::StatsUpdated(engine_ev.get_stats()));
                                            } else {
                                                let mode = *engine_ev.mode.read();
                                                if (mode == firewallx_ipc::FirewallMode::Interactive || mode == firewallx_ipc::FirewallMode::WhitelistStrict)
                                                    && !engine_ev.silent_mode_active.load(Ordering::SeqCst)
                                                {
                                                    let norm_exe = RuleStore::normalize_exe_path(exe_path);
                                                    let existing_prompt = engine_ev.pending_prompts.read()
                                                        .iter()
                                                        .find(|p| RuleStore::normalize_exe_path(&p.process_path) == norm_exe)
                                                        .cloned();

                                                    if let Some(existing) = existing_prompt {
                                                        let now = std::time::Instant::now();
                                                        let should_renotify = prompt_renotify_cooldown
                                                            .get(&norm_exe)
                                                            .map(|prev| now.duration_since(*prev) >= Duration::from_secs(15))
                                                            .unwrap_or(true);
                                                        if should_renotify {
                                                            if prompt_renotify_cooldown.len() > 256 {
                                                                prompt_renotify_cooldown.clear();
                                                            }
                                                            prompt_renotify_cooldown.insert(norm_exe, now);
                                                            let _ = notif_tx_ev.send(IpcNotification::NewAppPrompt(existing));
                                                        }
                                                    } else {
                                                        // Preparar metadatos SIN bloquear por SHA-256 de archivos grandes
                                                        let resolved_pid = {
                                                            let conns = engine_ev.cached_connections.read();
                                                            conns.iter()
                                                                .find(|c| c.process_path.as_deref().is_some_and(|p| RuleStore::normalize_exe_path(p) == norm_exe))
                                                                .map(|c| c.pid)
                                                                .unwrap_or(0)
                                                        };

                                                        let prompt_id = engine_ev.next_prompt_id();
                                                        let lolbin_warning = NetMonitor::check_lolbin(app_name).map(|s| s.to_string());
                                                        let is_lolbin = lolbin_warning.is_some();
                                                        let sha_opt = engine_ev.try_get_fast_sha256(exe_path);

                                                        let r_ip = if ev.remote_ip.is_empty() { "Desconocido".to_string() } else { ev.remote_ip.clone() };
                                                        let origin = NetMonitor::detect_process_origin(resolved_pid, exe_path, app_name);
                                                        let is_port_allowed = if ev.remote_port > 0 {
                                                            engine_ev.rules.read()
                                                                .find_matching_port_rule(ev.remote_port, &ev.protocol)
                                                                .map(|pr| pr.action == RuleAction::Allow)
                                                                .unwrap_or(false)
                                                        } else {
                                                            false
                                                        };
                                                        let network_scope = firewallx_ipc::NetworkScope::classify_ip(&r_ip);

                                                        let prompt = firewallx_ipc::AppPrompt {
                                                            prompt_id,
                                                            pid: resolved_pid,
                                                            process_name: app_name.to_string(),
                                                            process_path: exe_path.to_string(),
                                                            sha256_hash: sha_opt,
                                                            remote_ip: r_ip,
                                                            remote_port: ev.remote_port,
                                                            protocol: ev.protocol.clone(),
                                                            domain: None,
                                                            is_lolbin,
                                                            lolbin_warning,
                                                            timestamp: chrono::Utc::now(),
                                                            origin,
                                                            inherited_port: if is_port_allowed { Some(ev.remote_port) } else { None },
                                                            vpn_only: false,
                                                            network_scope,
                                                        };

                                                        let inserted = {
                                                            let mut prompts = engine_ev.pending_prompts.write();
                                                            if !prompts.iter().any(|p| RuleStore::normalize_exe_path(&p.process_path) == norm_exe) {
                                                                prompts.push(prompt.clone());
                                                                true
                                                            } else {
                                                                false
                                                            }
                                                        };
                                                        if inserted {
                                                            prompt_renotify_cooldown.insert(norm_exe, std::time::Instant::now());
                                                            let _ = notif_tx_ev.send(IpcNotification::NewAppPrompt(prompt));
                                                            info!("[⚡ KERNEL WFP 0ms] Nueva App detectada: {} ({} -> {}:{}, PID: {})", app_name, ev.protocol, ev.remote_ip, ev.remote_port, resolved_pid);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Alimentar el Verificador (2.V) con eventos reales del kernel (incluyendo UDP/QUIC con IP remota real)
                            if sniffer_ev.is_active() {
                                let process_name = app_name_opt.map(|s| s.to_string());
                                let pkt = firewallx_ipc::CapturedPacket {
                                    id: sniffer_ev.next_packet_id(),
                                    timestamp: chrono::Utc::now(),
                                    protocol: ev.protocol,
                                    src_ip: if ev.local_ip.is_empty() { "0.0.0.0".to_string() } else { ev.local_ip },
                                    src_port: if ev.local_port > 0 { Some(ev.local_port) } else { None },
                                    dst_ip: if ev.remote_ip.is_empty() { "0.0.0.0".to_string() } else { ev.remote_ip },
                                    dst_port: if ev.remote_port > 0 { Some(ev.remote_port) } else { None },
                                    process_id: None,
                                    process_name,
                                    process_path: exe_path_opt,
                                    domain_name: None,
                                    is_telemetry: is_telemetry_drop,
                                    telemetry_desc,
                                    payload_preview: Some(format!("Evento Kernel WFP | FilterID: {} | LayerID: {}", ev.filter_id, ev.layer_id)),
                                    length: 64,
                                    action_taken: action_label.to_string(),
                                };
                                sniffer_ev.emit_packet(pkt);
                            }
                        }
                        _ = flush_interval.tick() => {
                            if stats_dirty {
                                stats_dirty = false;
                                let _ = notif_tx_ev.send(IpcNotification::StatsUpdated(engine_ev.get_stats()));
                            }
                        }
                    }
                }
            });
            (Some(sub), true)
        }
        Err(e) => {
            warn!("[!] Suscripción WFP NetEvents no disponible ({}); operando con auditor por tabla de sockets.", e);
            (None, false)
        }
    };

    // Tarea asíncrona: Auditor de Conexiones Activas y Detección de Nuevas Apps / LOLBins
    let engine_auditor = engine.clone();
    let sniffer_auditor = sniffer.clone();
    let notif_tx_auditor = notif_tx.clone();
    let sniffer_notif_tx_auditor = sniffer_notif_tx.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(500));
        let mut sha_cache: std::collections::HashMap<String, ShaCacheEntry> = std::collections::HashMap::new();
        let mut warned_hashes: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut seen_audited_sockets: std::collections::HashMap<(u32, String, String, String), String> = std::collections::HashMap::new();
        let mut seen_sniffer_sockets: std::collections::HashMap<(u32, String, String, String), String> = std::collections::HashMap::new();
        let mut was_sniffer_active: bool = false;
        let mut tick_counter: u64 = 0;
        loop {
            interval.tick().await;
            tick_counter = tick_counter.wrapping_add(1);

            // Cada 60 ticks (~30 seg), revalidar metadatos (tamaño + mtime) en lugar de borrar la caché SHA-256 completa
            let revalidate_hashes = tick_counter.is_multiple_of(60);
            if revalidate_hashes && warned_hashes.len() > 256 {
                warned_hashes.clear();
            }

            let connections = NetMonitor::get_active_connections();
            engine_auditor.set_active_connections_count(connections.len());
            *engine_auditor.cached_connections.write() = connections.clone();
            let mode = *engine_auditor.mode.read();
            let is_sniffer_active = sniffer_auditor.is_active();

            if is_sniffer_active != was_sniffer_active {
                seen_sniffer_sockets.clear();
            }
            was_sniffer_active = is_sniffer_active;

            if tick_counter.is_multiple_of(30) && (!seen_audited_sockets.is_empty() || !seen_sniffer_sockets.is_empty()) {
                let current_keys: std::collections::HashSet<(u32, String, String, String)> = connections
                    .iter()
                    .map(|c| (c.pid, c.protocol.clone(), c.local_addr.clone(), c.remote_addr.clone()))
                    .collect();
                seen_audited_sockets.retain(|k, _| current_keys.contains(k));
                seen_sniffer_sockets.retain(|k, _| current_keys.contains(k));
            }

            let mut established_emitted_this_tick = 0usize;
            let mut stats_changed_this_tick = false;
            let mut audited_paths: std::collections::HashSet<&str> = std::collections::HashSet::with_capacity(64);
            for conn in &connections {
                if conn.pid == 0 || conn.pid == 4 {
                    continue;
                }
                let Some(path) = conn.process_path.as_deref().filter(|p| !p.is_empty()) else {
                    continue;
                };
                let name = conn.process_name.as_str();

                // 1. Auditoría por tabla de sockets (solo como respaldo cuando WFP NetEvents no está activo;
                //    cuando WFP NetEvents está activo, las métricas y el Verificador provienen del kernel en 0ms).
                if !wfp_events_active {
                    let (r_ip, r_port) = if let Some((ip_part, port_part)) = conn.remote_addr.rsplit_once(':') {
                        (ip_part.to_string(), port_part.parse::<u16>().ok())
                    } else {
                        (conn.remote_addr.clone(), None)
                    };

                    if !r_ip.is_empty() && r_ip != "0.0.0.0" && r_ip != "*" && r_ip != "::" {
                        let socket_key = (conn.pid, conn.protocol.clone(), conn.local_addr.clone(), conn.remote_addr.clone());

                        let needs_audit = match seen_audited_sockets.get(&socket_key) {
                            Some(prev_state) => prev_state != &conn.state,
                            None => true,
                        };

                        let needs_sniffer_emit = if is_sniffer_active {
                            match seen_sniffer_sockets.get(&socket_key) {
                                Some(prev_state) => {
                                    if prev_state != &conn.state {
                                        true
                                    } else if conn.state == "ESTABLISHED" && tick_counter.is_multiple_of(10) && established_emitted_this_tick < 3 {
                                        established_emitted_this_tick += 1;
                                        true
                                    } else {
                                        false
                                    }
                                }
                                None => true,
                            }
                        } else {
                            false
                        };

                        if needs_audit || needs_sniffer_emit {
                            let (l_ip, l_port) = if let Some((ip_part, port_part)) = conn.local_addr.rsplit_once(':') {
                                (ip_part.to_string(), port_part.parse::<u16>().ok())
                            } else {
                                (conn.local_addr.clone(), None)
                            };
                            let l_ip = if l_ip.is_empty() { "127.0.0.1".to_string() } else { l_ip };

                            let mut pkt = firewallx_ipc::CapturedPacket {
                                id: sniffer_auditor.next_packet_id(),
                                timestamp: chrono::Utc::now(),
                                protocol: conn.protocol.clone(),
                                src_ip: l_ip,
                                src_port: l_port,
                                dst_ip: r_ip,
                                dst_port: r_port,
                                process_id: Some(conn.pid),
                                process_name: Some(name.to_string()),
                                process_path: Some(path.to_string()),
                                domain_name: None,
                                is_telemetry: false,
                                telemetry_desc: None,
                                payload_preview: Some(format!("Estado del socket: {}\nPID: {} [{}]", conn.state, conn.pid, name)),
                                length: 64,
                                action_taken: if conn.state == "ESTABLISHED" || conn.state == "LISTENING" {
                                    conn.state.clone()
                                } else {
                                    "ENLACE ACTIVO".to_string()
                                },
                            };

                            let cached_sha = get_cached_sha256(&mut sha_cache, path, revalidate_hashes);
                            let cached_sha_opt = if cached_sha.is_empty() { None } else { Some(cached_sha.as_str()) };

                            let action = engine_auditor.check_packet_with_options(&mut pkt, cached_sha_opt, needs_audit);

                            if needs_audit {
                                seen_audited_sockets.insert(socket_key.clone(), conn.state.clone());
                                stats_changed_this_tick = true;

                                // MED-02: Emitir TelemetryDropped si el paquete es bloqueado por telemetría
                                if pkt.is_telemetry && action == RuleAction::Block {
                                    let _ = sniffer_notif_tx_auditor.send(IpcNotification::TelemetryDropped {
                                        ip: pkt.dst_ip.clone(),
                                        domain: pkt.domain_name.clone(),
                                        reason: pkt.telemetry_desc.clone().unwrap_or_else(|| "Telemetría Windows".to_string()),
                                    });
                                }
                            }

                            if needs_sniffer_emit {
                                seen_sniffer_sockets.insert(socket_key, conn.state.clone());
                                sniffer_auditor.emit_packet(pkt);
                            }
                        }
                    }
                }

                // 2. Verificar regla, auto-sync WFP e integridad UNA vez por ejecutable único en este tick
                if !audited_paths.insert(path) {
                    continue;
                }

                let maybe_rule = engine_auditor.rules.read().find_app_rule_fast(path).cloned();
                if let Some(app_rule) = maybe_rule {
                    // Sincronización dinámica en caliente con el Kernel WFP:
                    // Si la aplicación o suite está autorizada en Firewallx, garantizar que el kernel WFP
                    // tenga el filtro ALE activo para este ejecutable exacto, eliminando cualquier desincronización.
                    if app_rule.action == RuleAction::Allow && app_rule.enabled {
                        let is_inherited = firewallx_core::RuleStore::normalize_exe_path(&app_rule.exe_path)
                            != firewallx_core::RuleStore::normalize_exe_path(path);
                        let needs_wfp_sync = is_inherited || app_rule.wfp_filter_id.is_none();

                        if needs_wfp_sync {
                            let _mut_guard = engine_auditor.app_mutation_lock.lock();
                            let permit_res = if app_rule.vpn_only {
                                engine_auditor.wfp.add_app_permit_vpn_only_filter(path)
                            } else {
                                engine_auditor.wfp.add_app_permit_filter(path)
                            };
                            match permit_res {
                                Ok(fid) if fid > 0 => {
                                    info!("[⚡ AUTO-SYNC WFP] Binario '{}' sincronizado con kernel WFP (Heredado de '{}', VPN-Only: {}, FID: {})",
                                          name, app_rule.name, app_rule.vpn_only, fid);
                                    if is_inherited {
                                        let sha_opt = engine_auditor.try_get_fast_sha256(path);
                                        let need_bg_sha = sha_opt.is_none();

                                        let (_new_id, superseded_fid) = engine_auditor.rules.write().add_app_rule(firewallx_ipc::AppRule {
                                            id: 0,
                                            name: format!("{} [{}]", app_rule.name, name),
                                            exe_path: path.to_string(),
                                            sha256_hash: sha_opt,
                                            action: RuleAction::Allow,
                                            direction: app_rule.direction,
                                            is_temporary: false,
                                            expires_at: None,
                                            service_sid: None,
                                            enabled: true,
                                            hit_count: 1,
                                            created_at: chrono::Utc::now(),
                                            wfp_filter_id: Some(fid),
                                            origin: firewallx_ipc::AppOrigin::ExplicitRule,
                                            inherited_port: None,
                                            vpn_only: app_rule.vpn_only,
                                        });
                                        if let Some(old_fid) = superseded_fid {
                                            if old_fid != fid {
                                                let _ = engine_auditor.wfp.delete_filter(old_fid);
                                            }
                                        }
                                        if need_bg_sha {
                                            CoreEngine::schedule_background_sha256(engine_auditor.clone(), path.to_string());
                                        }
                                    } else {
                                        engine_auditor.rules.write().set_app_rule_wfp_filter_id(app_rule.id, Some(fid));
                                    }
                                    let _ = notif_tx_auditor.send(IpcNotification::StatsUpdated(engine_auditor.get_stats()));
                                }
                                Ok(_) => {}
                                Err(e) => {
                                    warn!("[!] Error al sincronizar filtro WFP para '{}': {}", path, e);
                                }
                            }
                        }
                    } else if app_rule.action == RuleAction::Block && app_rule.enabled {
                        let is_inherited = firewallx_core::RuleStore::normalize_exe_path(&app_rule.exe_path)
                            != firewallx_core::RuleStore::normalize_exe_path(path);
                        let needs_block_sync = is_inherited || app_rule.wfp_filter_id.is_none();
                        if needs_block_sync {
                            let _mut_guard = engine_auditor.app_mutation_lock.lock();
                            if let Ok(fid) = engine_auditor.wfp.add_app_block_filter(path) {
                                if fid > 0 {
                                    let killed = NetMonitor::terminate_connections_for_exe(path);
                                    info!("[⚡ AUTO-SYNC BLOCK] Binario '{}' bloqueado en kernel WFP ({} sockets cortados, FID: {})", name, killed, fid);
                                    if is_inherited {
                                        let (_new_id, superseded_fid) = engine_auditor.rules.write().add_app_rule(firewallx_ipc::AppRule {
                                            id: 0,
                                            name: format!("{} [{}]", app_rule.name, name),
                                            exe_path: path.to_string(),
                                            sha256_hash: None,
                                            action: RuleAction::Block,
                                            direction: app_rule.direction,
                                            is_temporary: false,
                                            expires_at: None,
                                            service_sid: None,
                                            enabled: true,
                                            hit_count: 1,
                                            created_at: chrono::Utc::now(),
                                            wfp_filter_id: Some(fid),
                                            origin: firewallx_ipc::AppOrigin::ExplicitRule,
                                            inherited_port: None,
                                            vpn_only: false,
                                        });
                                        if let Some(old_fid) = superseded_fid {
                                            if old_fid != fid {
                                                let _ = engine_auditor.wfp.delete_filter(old_fid);
                                            }
                                        }
                                    } else {
                                        // FIX CRÍTICO: Persistir siempre el fid en la regla existente para evitar
                                        // re-inyectar filtros BLOCK huérfanos cada 500ms en el kernel WFP.
                                        engine_auditor.rules.write().set_app_rule_wfp_filter_id(app_rule.id, Some(fid));
                                    }
                                    let _ = notif_tx_auditor.send(IpcNotification::StatsUpdated(engine_auditor.get_stats()));
                                }
                            }
                        }
                    }

                    // Comprobar integridad del binario contra el hash registrado (revalidación incremental por metadata)
                    if let Some(expected_hash) = &app_rule.sha256_hash {
                        let current_hash = get_cached_sha256(&mut sha_cache, path, revalidate_hashes);

                        if !current_hash.is_empty() && !current_hash.eq_ignore_ascii_case(expected_hash) {
                            if !warned_hashes.contains(path) {
                                warned_hashes.insert(path.to_string());
                                let is_new = engine_auditor.push_integrity_warning(firewallx_ipc::IntegrityWarningInfo {
                                    app_name: name.to_string(),
                                    exe_path: path.to_string(),
                                    expected_hash: expected_hash.clone(),
                                    current_hash: current_hash.clone(),
                                });
                                if is_new {
                                    warn!("[!] ADVERTENCIA DE INTEGRIDAD: {} ha sido modificado! Esperado: {}, Actual: {}", name, expected_hash, current_hash);
                                    let _ = notif_tx_auditor.send(IpcNotification::IntegrityWarning {
                                        app_name: name.to_string(),
                                        exe_path: path.to_string(),
                                        expected_hash: expected_hash.clone(),
                                        current_hash,
                                    });
                                }
                            }
                        } else {
                            warned_hashes.remove(path);
                        }
                    }
                } else if !NetMonitor::is_system_exempt_process(name) {
                    // Comprobar si la ventana de "Próxima Aplicación" está armada (fast-path atómico)
                    let arm_decision = engine_auditor.consume_next_app_arm();

                    if let Some(duration_seconds) = arm_decision {
                        // Conceder acceso instantáneo en Kernel WFP (0 milisegundos de delay)
                        let _mut_guard = engine_auditor.app_mutation_lock.lock();
                        let fid = engine_auditor.wfp.add_app_permit_filter(path).ok().filter(|&id| id > 0);
                        let expires_at = Some(chrono::Utc::now() + chrono::Duration::seconds(duration_seconds as i64));
                        let sha_opt = engine_auditor.try_get_fast_sha256(path);
                        let need_bg_sha = sha_opt.is_none();

                        let (rule_id, superseded_fid) = engine_auditor.rules.write().add_app_rule(firewallx_ipc::AppRule {
                            id: 0,
                            name: name.to_string(),
                            exe_path: path.to_string(),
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
                        if need_bg_sha {
                            CoreEngine::schedule_background_sha256(engine_auditor.clone(), path.to_string());
                        }
                        info!("[⚡ ACCESO RÁPIDO CONCEDIDO] App '{}' autorizada en kernel por {}s (Regla ID: {})", name, duration_seconds, rule_id);
                        let _ = notif_tx_auditor.send(IpcNotification::NextAppGranted {
                            app_name: name.to_string(),
                            exe_path: path.to_string(),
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
                            let already_pending = engine_auditor.pending_prompts.read()
                                .iter()
                                .any(|p| p.process_path.eq_ignore_ascii_case(path));

                            if !already_pending {
                                let (r_ip, r_port) = if let Some((ip_part, port_part)) = conn.remote_addr.rsplit_once(':') {
                                    (ip_part.to_string(), port_part.parse::<u16>().unwrap_or(0))
                                } else {
                                    (conn.remote_addr.clone(), 0u16)
                                };
                                let r_ip = r_ip.trim_start_matches('[').trim_end_matches(']').to_string();
                                let r_ip = if r_ip.is_empty() || r_ip == "*" { "Desconocido".to_string() } else { r_ip };

                                // Clasificar procedencia y calcular SHA-256 FUERA del write-lock para evitar bloqueos IPC
                                let origin = NetMonitor::detect_process_origin(conn.pid, path, name);
                                let is_port_allowed = if r_port > 0 {
                                    engine_auditor.rules.read()
                                        .find_matching_port_rule(r_port, &conn.protocol)
                                        .map(|pr| pr.action == RuleAction::Allow)
                                        .unwrap_or(false)
                                } else {
                                    false
                                };

                                let prompt_id = engine_auditor.next_prompt_id();
                                let lolbin_warning = NetMonitor::check_lolbin(name).map(|s| s.to_string());
                                let is_lolbin = lolbin_warning.is_some();
                                let sha256_hash = engine_auditor.try_get_fast_sha256(path);
                                if sha256_hash.is_none() {
                                    CoreEngine::schedule_background_sha256(engine_auditor.clone(), path.to_string());
                                }
                                let network_scope = firewallx_ipc::NetworkScope::classify_ip(&r_ip);

                                let prompt = firewallx_ipc::AppPrompt {
                                    prompt_id,
                                    pid: conn.pid,
                                    process_name: name.to_string(),
                                    process_path: path.to_string(),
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

                                // En Modo Interactivo / WhitelistStrict: Exigir decisión explícita del operador
                                // para TODA nueva aplicación. Jamás auto-permitir en kernel sin confirmación.
                                let inserted = {
                                    let mut prompts = engine_auditor.pending_prompts.write();
                                    if !prompts.iter().any(|p| p.process_path.eq_ignore_ascii_case(path)) {
                                        prompts.push(prompt.clone());
                                        true
                                    } else {
                                        false
                                    }
                                };
                                if inserted {
                                    let _ = notif_tx_auditor.send(IpcNotification::NewAppPrompt(prompt));
                                    info!("[*] Alerta de Nueva App emitida para TUI/Tray: {} (PID: {}, Origen: {:?})", name, conn.pid, origin);
                                }
                            }
                        }
                    }
                }
            }

            if stats_changed_this_tick {
                let _ = notif_tx_auditor.send(IpcNotification::StatsUpdated(engine_auditor.get_stats()));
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
                let expired_at = chrono::Utc::now();
                engine_exp_clone.push_expired_notice(firewallx_ipc::ExpiredRuleNotice {
                    app_name: rule.name.clone(),
                    exe_path: rule.exe_path.clone(),
                    expired_at,
                });
                let _ = notif_tx_exp.send(IpcNotification::TempRuleExpired {
                    rule_id: rule.id,
                    app_name: rule.name,
                    exe_path: rule.exe_path,
                    expired_at,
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
                let sniffer_notif_rx = sniffer_notif_tx.subscribe();
                let notif_tx_ipc = notif_tx.clone();

                tokio::spawn(async move {
                    handle_ipc_client(server, engine_client, sniffer_client, rest_state_ipc, notif_rx, sniffer_notif_rx, notif_tx_ipc).await;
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
    mut sniffer_notif_rx: broadcast::Receiver<IpcNotification>,
    notif_tx: broadcast::Sender<IpcNotification>,
) {
    let (mut reader, mut writer) = tokio::io::split(pipe);

    // Canal mpsc para serializar los mensajes de respuesta y notificación enviados al cliente
    let (tx_out, mut rx_out) = tokio::sync::mpsc::channel::<firewallx_ipc::IpcServerMessage>(512);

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

    // Tarea 2: Reenvío de notificaciones al escritor (canal crítico aislado del sniffer)
    let tx_out_notif = tx_out.clone();
    let notif_forwarder = tokio::spawn(async move {
        let mut crit_open = true;
        let mut sniff_open = true;
        while crit_open || sniff_open {
            tokio::select! {
                biased;
                res = notif_rx.recv(), if crit_open => {
                    match res {
                        Ok(notif) => {
                            if tx_out_notif.send(firewallx_ipc::IpcServerMessage::Notification(notif)).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::debug!("[IPC] Canal crítico saltó {} notificaciones por retardo", skipped);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            crit_open = false;
                        }
                    }
                }
                res = sniffer_notif_rx.recv(), if sniff_open => {
                    match res {
                        Ok(notif) => {
                            if let Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) =
                                tx_out_notif.try_send(firewallx_ipc::IpcServerMessage::Notification(notif))
                            {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::debug!("[IPC] Canal sniffer saltó {} paquetes por retardo", skipped);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            sniff_open = false;
                        }
                    }
                }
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
            let eng = Arc::clone(&engine);
            let snf = Arc::clone(&sniffer);
            let rst = Arc::clone(&rest_state);
            let ntx = notif_tx.clone();
            let resp = tokio::task::spawn_blocking(move || {
                process_request(req, &eng, &snf, &rst, &ntx)
            })
            .await
            .unwrap_or_else(|e| IpcResponse::Error(format!("Error interno ejecutando comando IPC: {}", e)));
            if tx_out.send(firewallx_ipc::IpcServerMessage::Response(resp)).await.is_err() {
                break;
            }
        }
    }

    notif_forwarder.abort();
    writer_task.abort();
}

/// Resuelve y normaliza la ruta de ejecutable para reglas manuales; si viene solo el nombre (ej. "app.exe")
/// busca su ruta completa real en conexiones activas o reglas existentes para que WFP pueda crear el AppId.
fn resolve_exe_path_for_manual_rule(engine: &CoreEngine, raw_path: &str) -> String {
    let clean = firewallx_core::wfp::clean_win32_path(raw_path);
    let is_abs = (clean.len() >= 3 && clean.as_bytes()[1] == b':' && clean.as_bytes()[2] == b'\\')
        || (clean.len() >= 8 && clean[..8].eq_ignore_ascii_case(r"\device\"));
    if is_abs {
        return clean;
    }

    let needle = std::path::Path::new(&clean)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&clean);

    // 1. Buscar en conexiones activas en caché
    if let Some(found) = engine.cached_connections.read().iter().find_map(|c| {
        let p = c.process_path.as_deref()?;
        let p_clean = firewallx_core::wfp::clean_win32_path(p);
        let has_drive = p_clean.len() >= 3 && p_clean.as_bytes()[1] == b':' && p_clean.as_bytes()[2] == b'\\';
        if !has_drive {
            return None;
        }
        let fname = std::path::Path::new(&p_clean).file_name().and_then(|n| n.to_str())?;
        if fname.eq_ignore_ascii_case(needle) || c.process_name.eq_ignore_ascii_case(needle) {
            Some(p_clean)
        } else {
            None
        }
    }) {
        return found;
    }

    // 2. Buscar en reglas de aplicación ya registradas
    let (app_rules, _, _, _) = engine.rules.read().get_all_rules();
    if let Some(found) = app_rules.into_iter().find_map(|r| {
        let p_clean = firewallx_core::wfp::clean_win32_path(&r.exe_path);
        let has_drive = p_clean.len() >= 3 && p_clean.as_bytes()[1] == b':' && p_clean.as_bytes()[2] == b'\\';
        if !has_drive {
            return None;
        }
        let fname = std::path::Path::new(&p_clean).file_name().and_then(|n| n.to_str())?;
        if fname.eq_ignore_ascii_case(needle) || r.name.eq_ignore_ascii_case(needle) {
            Some(p_clean)
        } else {
            None
        }
    }) {
        return found;
    }

    clean
}

fn process_request(
    req: IpcRequest,
    engine: &Arc<CoreEngine>,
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
            let pending_integrity_warnings = engine.pending_integrity_warnings.read().clone();
            let pending_ticket_prompts = rest_state.pending_ticket_prompts.lock().clone();
            let pending_expired_notices = engine.pending_expired_notices.read().clone();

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
                pending_integrity_warnings,
                pending_ticket_prompts,
                pending_expired_notices,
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
            let connections = engine.cached_connections.read().clone();
            IpcResponse::ActiveConnections(connections)
        }

        IpcRequest::AddAppRule(mut rule) => {
            let _mut_guard = engine.app_mutation_lock.lock();
            rule.exe_path = resolve_exe_path_for_manual_rule(engine, &rule.exe_path);
            let exe_name = std::path::Path::new(&rule.exe_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&rule.name)
                .to_string();
            if rule.action == RuleAction::Block && NetMonitor::is_system_exempt_process(&exe_name) {
                return IpcResponse::Error(format!(
                    "Protección de Kernel: '{}' es un proceso troncal de Windows y no puede ser bloqueado.",
                    exe_name
                ));
            }
            let mut need_bg_sha = false;
            if rule.sha256_hash.is_none() {
                rule.sha256_hash = engine.try_get_fast_sha256(&rule.exe_path);
                need_bg_sha = rule.sha256_hash.is_none();
            }
            // Inyectar/reemplazar atómicamente el filtro WFP según la acción solicitada
            if rule.enabled {
                if rule.action == RuleAction::Block {
                    let fid = engine.wfp.add_app_block_filter(&rule.exe_path).ok().filter(|&id| id > 0);
                    if engine.wfp.is_active() && fid.is_none() {
                        return IpcResponse::Error(format!(
                            "No se pudo instalar filtro de kernel WFP para '{}' (ruta de ejecutable no válida o inaccesible).",
                            rule.exe_path
                        ));
                    }
                    rule.wfp_filter_id = fid;
                    // Cortar inmediatamente sockets activos del ejecutable bloqueado
                    let killed = NetMonitor::terminate_connections_for_exe(&rule.exe_path);
                    engine.refresh_cached_connections();
                    if killed > 0 {
                        info!("[!] AddAppRule Block: {} sockets cortados para {}", killed, rule.exe_path);
                    }
                } else if rule.action == RuleAction::Allow {
                    let fid = if rule.vpn_only {
                        engine.wfp.add_app_permit_vpn_only_filter(&rule.exe_path).ok().filter(|&id| id > 0)
                    } else {
                        engine.wfp.add_app_permit_filter(&rule.exe_path).ok().filter(|&id| id > 0)
                    };
                    if engine.wfp.is_active() && fid.is_none() {
                        return IpcResponse::Error(format!(
                            "No se pudo instalar filtro Permit en kernel WFP para '{}' (ruta no válida).",
                            rule.exe_path
                        ));
                    }
                    rule.wfp_filter_id = fid;
                    if rule.vpn_only {
                        let _ = NetMonitor::terminate_connections_for_exe(&rule.exe_path);
                        engine.refresh_cached_connections();
                    }
                }
            } else {
                if let Some(fid) = rule.wfp_filter_id.take() {
                    let _ = engine.wfp.delete_filter(fid);
                }
                let _ = engine.wfp.remove_app_filters_by_path(&rule.exe_path);
            }
            let target_path = rule.exe_path.clone();
            let new_fid = rule.wfp_filter_id;
            let (id, superseded_fid) = engine.rules.write().add_app_rule(rule);
            if let Some(old_fid) = superseded_fid {
                if Some(old_fid) != new_fid {
                    let _ = engine.wfp.delete_filter(old_fid);
                }
            }
            if need_bg_sha {
                CoreEngine::schedule_background_sha256(Arc::clone(engine), target_path.clone());
            }
            if engine.clear_prompts_for_path(&target_path) > 0 {
                let _ = notif_tx.send(IpcNotification::PromptResolved {
                    prompt_id: 0,
                    process_path: target_path.clone(),
                });
            }
            engine.clear_integrity_warning(&target_path);
            let _ = notif_tx.send(IpcNotification::IntegrityResolved { exe_path: target_path });
            let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
            IpcResponse::Ok(format!("Regla de aplicación aplicada en kernel (ID: {})", id))
        }

        IpcRequest::DeleteAppRule(id) => {
            let _mut_guard = engine.app_mutation_lock.lock();
            if let Some(rule) = engine.rules.write().delete_app_rule(id) {
                if let Some(fid) = rule.wfp_filter_id {
                    let _ = engine.wfp.delete_filter(fid);
                }
                let _ = engine.wfp.remove_app_filters_by_path(&rule.exe_path);
                if *engine.mode.read() == firewallx_ipc::FirewallMode::WhitelistStrict {
                    let _ = NetMonitor::terminate_connections_for_exe(&rule.exe_path);
                    engine.refresh_cached_connections();
                }
                engine.clear_integrity_warning(&rule.exe_path);
                let _ = notif_tx.send(IpcNotification::IntegrityResolved { exe_path: rule.exe_path });
                let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
                IpcResponse::Ok("Regla de aplicación eliminada del kernel y disco".to_string())
            } else {
                IpcResponse::Error("Regla no encontrada".to_string())
            }
        }

        IpcRequest::UpdateAppRule(mut rule) => {
            let _mut_guard = engine.app_mutation_lock.lock();
            rule.exe_path = resolve_exe_path_for_manual_rule(engine, &rule.exe_path);
            let exe_name = std::path::Path::new(&rule.exe_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&rule.name)
                .to_string();
            if rule.action == RuleAction::Block && NetMonitor::is_system_exempt_process(&exe_name) {
                return IpcResponse::Error(format!(
                    "Protección de Kernel: '{}' es un proceso troncal de Windows y no puede ser bloqueado.",
                    exe_name
                ));
            }
            // Si la regla se desactiva, remover todos los filtros WFP asociados a esta app
            if !rule.enabled {
                if let Some(fid) = rule.wfp_filter_id.take() {
                    let _ = engine.wfp.delete_filter(fid);
                }
                let _ = engine.wfp.remove_app_filters_by_path(&rule.exe_path);
            } else {
                // Reemplazar SIEMPRE atómicamente el filtro en kernel WFP para reflejo inmediato (0ms)
                // y erradicar cualquier desincronización o filtro huérfano previo.
                if rule.action == RuleAction::Block {
                    let fid = engine.wfp.add_app_block_filter(&rule.exe_path).ok().filter(|&id| id > 0);
                    if engine.wfp.is_active() && fid.is_none() {
                        return IpcResponse::Error(format!(
                            "No se pudo aplicar filtro Block en kernel WFP para '{}' (ruta no válida).",
                            rule.exe_path
                        ));
                    }
                    rule.wfp_filter_id = fid;
                    let killed = NetMonitor::terminate_connections_for_exe(&rule.exe_path);
                    engine.refresh_cached_connections();
                    if killed > 0 {
                        info!("[!] UpdateAppRule Block: {} sockets cortados para {}", killed, rule.exe_path);
                    }
                } else if rule.action == RuleAction::Allow {
                    let fid = if rule.vpn_only {
                        engine.wfp.add_app_permit_vpn_only_filter(&rule.exe_path).ok().filter(|&id| id > 0)
                    } else {
                        engine.wfp.add_app_permit_filter(&rule.exe_path).ok().filter(|&id| id > 0)
                    };
                    if engine.wfp.is_active() && fid.is_none() {
                        return IpcResponse::Error(format!(
                            "No se pudo aplicar filtro Permit en kernel WFP para '{}' (ruta no válida).",
                            rule.exe_path
                        ));
                    }
                    rule.wfp_filter_id = fid;
                    if rule.vpn_only {
                        let _ = NetMonitor::terminate_connections_for_exe(&rule.exe_path);
                        engine.refresh_cached_connections();
                    }
                    let mut need_bg_sha = false;
                    if let Some(fresh_sha) = engine.try_get_fast_sha256(&rule.exe_path) {
                        rule.sha256_hash = Some(fresh_sha);
                    } else {
                        need_bg_sha = true;
                    }
                    if need_bg_sha {
                        CoreEngine::schedule_background_sha256(Arc::clone(engine), rule.exe_path.clone());
                    }
                }
            }
            let target_path = rule.exe_path.clone();
            let new_fid = rule.wfp_filter_id;
            let (_id, superseded_fid) = engine.rules.write().add_app_rule(rule);
            if let Some(old_fid) = superseded_fid {
                if Some(old_fid) != new_fid {
                    let _ = engine.wfp.delete_filter(old_fid);
                }
            }
            if engine.clear_prompts_for_path(&target_path) > 0 {
                let _ = notif_tx.send(IpcNotification::PromptResolved {
                    prompt_id: 0,
                    process_path: target_path.clone(),
                });
            }
            engine.clear_integrity_warning(&target_path);
            let _ = notif_tx.send(IpcNotification::IntegrityResolved { exe_path: target_path });
            let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
            IpcResponse::Ok("Regla de aplicación actualizada y aplicada en kernel".to_string())
        }

        IpcRequest::AddPortRule(mut rule) => {
            // Instalar filtro WFP Block para todo el rango de puertos si la regla está habilitada.
            // Allow por puerto NO se inyecta en kernel (anularía el control por aplicación).
            if rule.enabled && rule.action == RuleAction::Block {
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
            engine.save_settings();
            let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
            IpcResponse::Ok(format!("Perfil de telemetría establecido a: {}", new_prof))
        }

        IpcRequest::ToggleSniffer(enable) => {
            sniffer.set_active(enable);
            let _ = notif_tx.send(IpcNotification::SnifferStateChanged(enable));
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
                let dur_str = match duration_seconds {
                    Some(s) => format!("temporal por {}s", s),
                    None => "permanente".to_string(),
                };
                let vpn_str = if vpn_only { " [SOLO VPN]" } else { "" };
                let _ = notif_tx.send(IpcNotification::PromptResolved {
                    prompt_id: prompt.prompt_id,
                    process_path: prompt.process_path.clone(),
                });
                let _ = notif_tx.send(IpcNotification::IntegrityResolved {
                    exe_path: prompt.process_path.clone(),
                });
                let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
                IpcResponse::Ok(format!("Decisión aplicada en kernel para {} ({:?}{}, {})", prompt.process_name, action, vpn_str, dur_str))
            } else {
                IpcResponse::Error("Prompt no encontrado o ya respondido".to_string())
            }
        }

        IpcRequest::QuickBlockIp(ip) => {
            let fid = engine.wfp.add_ip_or_cidr_block_filter(&ip, firewallx_ipc::RuleDirection::Both).ok().filter(|&id| id > 0);
            let killed = NetMonitor::terminate_connections_for_remote_ip(&ip);
            engine.refresh_cached_connections();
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

        IpcRequest::QuickBlockApp(raw_path) => {
            let _mut_guard = engine.app_mutation_lock.lock();
            let path = resolve_exe_path_for_manual_rule(engine, &raw_path);
            let name = std::path::Path::new(&path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("App")
                .to_string();

            if NetMonitor::is_system_exempt_process(&name) {
                return IpcResponse::Error(format!(
                    "Protección de Kernel: '{}' es un proceso troncal de Windows y no puede ser bloqueado.",
                    name
                ));
            }

            let fid = engine.wfp.add_app_block_filter(&path).ok().filter(|&id| id > 0);
            if engine.wfp.is_active() && fid.is_none() {
                return IpcResponse::Error(format!(
                    "No se pudo bloquear '{}' en kernel WFP: ruta de ejecutable incompleta o inaccesible.",
                    path
                ));
            }

            // Cortar inmediatamente todos los sockets activos del ejecutable y refrescar tabla de conexiones
            let killed_sockets = NetMonitor::terminate_connections_for_exe(&path);
            engine.refresh_cached_connections();

            let sha = engine.try_get_fast_sha256(&path);
            let need_bg_sha = sha.is_none();

            let (rule_id, superseded_fid) = engine.rules.write().add_app_rule(firewallx_ipc::AppRule {
                id: 0,
                name: name.clone(),
                exe_path: path.clone(),
                sha256_hash: sha,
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
                if Some(old_fid) != fid {
                    let _ = engine.wfp.delete_filter(old_fid);
                }
            }
            if need_bg_sha {
                CoreEngine::schedule_background_sha256(Arc::clone(engine), path.clone());
            }
            if engine.clear_prompts_for_path(&path) > 0 {
                let _ = notif_tx.send(IpcNotification::PromptResolved {
                    prompt_id: 0,
                    process_path: path.clone(),
                });
            }
            engine.clear_integrity_warning(&path);
            let _ = notif_tx.send(IpcNotification::IntegrityResolved { exe_path: path.clone() });
            engine.stats.total_blocked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
            IpcResponse::Ok(format!("Aplicación '{}' bloqueada en kernel ({} sockets cortados, Regla ID: {})", name, killed_sockets, rule_id))
        }

        IpcRequest::QuickAllowApp(raw_path) => {
            let _mut_guard = engine.app_mutation_lock.lock();
            let path = resolve_exe_path_for_manual_rule(engine, &raw_path);
            let name = std::path::Path::new(&path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("App")
                .to_string();

            let fid = engine.wfp.add_app_permit_filter(&path).ok().filter(|&id| id > 0);
            if engine.wfp.is_active() && fid.is_none() {
                return IpcResponse::Error(format!(
                    "No se pudo permitir '{}' en kernel WFP: ruta de ejecutable incompleta o inaccesible.",
                    path
                ));
            }

            let sha = engine.try_get_fast_sha256(&path);
            let need_bg_sha = sha.is_none();

            let (rule_id, superseded_fid) = engine.rules.write().add_app_rule(firewallx_ipc::AppRule {
                id: 0,
                name: name.clone(),
                exe_path: path.clone(),
                sha256_hash: sha,
                action: RuleAction::Allow,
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
                if Some(old_fid) != fid {
                    let _ = engine.wfp.delete_filter(old_fid);
                }
            }
            if need_bg_sha {
                CoreEngine::schedule_background_sha256(Arc::clone(engine), path.clone());
            }
            if engine.clear_prompts_for_path(&path) > 0 {
                let _ = notif_tx.send(IpcNotification::PromptResolved {
                    prompt_id: 0,
                    process_path: path.clone(),
                });
            }
            engine.clear_integrity_warning(&path);
            let _ = notif_tx.send(IpcNotification::IntegrityResolved { exe_path: path.clone() });
            engine.stats.total_allowed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
            IpcResponse::Ok(format!("Aplicación '{}' permitida en kernel WFP (Regla ID: {})", name, rule_id))
        }

        IpcRequest::TerminateConnection { pid, remote_addr: _ } => {
            let killed = NetMonitor::terminate_connections_for_pid(pid);
            engine.refresh_cached_connections();
            IpcResponse::Ok(format!("Conexión de PID {} cortada ({} socket(s) eliminados)", pid, killed))
        }

        IpcRequest::UpdateAppHash(path) => {
            if let Some(new_hash) = engine.rules.write().update_app_hash(&path) {
                info!("Hash actualizado para '{}': {}", path, new_hash);
                engine.clear_integrity_warning(&path);
                let _ = notif_tx.send(IpcNotification::IntegrityResolved { exe_path: path.clone() });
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
            let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
            IpcResponse::Ok("Estadísticas reiniciadas".to_string())
        }

        IpcRequest::GetRecentPackets => {
            IpcResponse::RecentPackets(sniffer.get_recent_packets())
        }

        IpcRequest::ResetQueuesAndStats => {
            let (p_cleared, i_cleared) = engine.clear_pending_queues();
            let t_cleared = {
                let mut tickets = rest_state.pending_ticket_prompts.lock();
                let n = tickets.len();
                tickets.clear();
                let mut reqs = rest_state.pending_requests.lock();
                for (_, tx) in reqs.drain() {
                    let _ = tx.send(Some((false, None)));
                }
                n
            };
            let pkt_cleared = sniffer.clear_recent_packets();
            engine.stats.total_inspected.store(0, std::sync::atomic::Ordering::Relaxed);
            engine.stats.total_allowed.store(0, std::sync::atomic::Ordering::Relaxed);
            engine.stats.total_blocked.store(0, std::sync::atomic::Ordering::Relaxed);
            engine.stats.telemetry_blocked.store(0, std::sync::atomic::Ordering::Relaxed);
            engine.save_stats();
            let _ = notif_tx.send(IpcNotification::QueuesCleared);
            let _ = notif_tx.send(IpcNotification::StatsUpdated(engine.get_stats()));
            info!(
                "[*] Colas y estadísticas reseteadas (Prompts: {}, Integridad: {}, Tickets: {}, Paquetes: {})",
                p_cleared, i_cleared, t_cleared, pkt_cleared
            );
            IpcResponse::Ok(format!(
                "Colas y estadísticas reiniciadas (Alertas: {}, Integridad: {}, Tickets: {}, Paquetes: {})",
                p_cleared, i_cleared, t_cleared, pkt_cleared
            ))
        }

        IpcRequest::DismissExpiredNotice { exe_path } => {
            engine.dismiss_expired_notice(exe_path.as_deref());
            IpcResponse::Ok("Aviso temporal descartado".to_string())
        }

        IpcRequest::QueueManualPrompt { path } => {
            let path = resolve_exe_path_for_manual_rule(engine, &path);
            let name = std::path::Path::new(&path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("App")
                .to_string();
            let prompt_id = engine.next_prompt_id();
            let sha = engine.compute_cached_sha256(&path);
            let prompt = firewallx_ipc::AppPrompt {
                prompt_id,
                pid: 0,
                process_name: name.clone(),
                process_path: path.clone(),
                sha256_hash: sha,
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
            {
                let mut prompts = engine.pending_prompts.write();
                prompts.retain(|p| !p.process_path.eq_ignore_ascii_case(&path));
                prompts.push(prompt.clone());
            }
            let _ = notif_tx.send(IpcNotification::NewAppPrompt(prompt));
            info!("[*] Prompt Manual de Menú Contextual encolado para: {} ({})", name, path);
            IpcResponse::Ok(format!("Prompt interactivo encolado para {}", name))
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
            rest_state.pending_ticket_prompts.lock().retain(|r| r.request_id != request_id);
            let _ = notif_tx.send(IpcNotification::ApiTicketResolved { request_id: request_id.clone() });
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
