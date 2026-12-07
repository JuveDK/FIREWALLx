pub mod rules;
pub mod wfp;
pub mod net_monitor;
pub mod api_tickets;

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::path::PathBuf;
use parking_lot::RwLock;
use anyhow::Result;
use chrono::Utc;
use tracing::info;

pub use rules::{RuleStore, FAST_SHA256_MAX_BYTES};
pub use wfp::{WfpEngine, WfpEventKind, WfpFilterKind, WfpKernelEvent, WfpNetEventSubscription, nt_device_path_to_win32, canonicalize_win32_case};
pub use net_monitor::NetMonitor;
pub use api_tickets::ApiTicketStore;

use firewallx_ipc::{
    FirewallMode, RuleAction, RuleDirection, AppRule,
    AppPrompt, SystemStats, CapturedPacket
};
use firewallx_telemetry::{TelemetryShield, TelemetryProfile};

#[derive(Debug, Clone)]
pub struct NextAppArm {
    pub grant_duration_seconds: u64,
    pub expires_at: chrono::DateTime<Utc>,
}

pub struct CoreEngine {
    pub rules: Arc<RwLock<RuleStore>>,
    pub wfp: Arc<WfpEngine>,
    pub telemetry: Arc<RwLock<TelemetryShield>>,
    pub mode: Arc<RwLock<FirewallMode>>,
    pub stats: Arc<SystemStatsCounter>,
    pub pending_prompts: Arc<RwLock<Vec<AppPrompt>>>,
    pub pending_integrity_warnings: Arc<RwLock<Vec<firewallx_ipc::IntegrityWarningInfo>>>,
    pub pending_expired_notices: Arc<RwLock<Vec<firewallx_ipc::ExpiredRuleNotice>>>,
    pub api_tickets: Arc<ApiTicketStore>,
    pub kill_switch_active: AtomicBool,
    pub silent_mode_active: AtomicBool,
    pub next_app_arm: Arc<RwLock<Option<NextAppArm>>>,
    has_next_app_arm: AtomicBool,
    pub cached_connections: Arc<RwLock<Vec<firewallx_ipc::ActiveConnectionInfo>>>,
    active_connections_count: AtomicUsize,
    active_connections_initialized: AtomicBool,
    next_prompt_id: AtomicU64,
    /// Mutex de serialización atómica para mutaciones `WFP ↔ RuleStore` por aplicación.
    /// Impide carreras entre comandos IPC concurrentes, timeouts TUI y el auditor de 500ms.
    pub app_mutation_lock: parking_lot::Mutex<()>,
    /// Directorio de configuración — usado para persistir stats.json
    pub config_dir: PathBuf,
}

pub struct SystemStatsCounter {
    pub total_inspected: AtomicU64,
    pub total_allowed: AtomicU64,
    pub total_blocked: AtomicU64,
    pub telemetry_blocked: AtomicU64,
}

impl Default for SystemStatsCounter {
    fn default() -> Self {
        Self {
            total_inspected: AtomicU64::new(0),
            total_allowed: AtomicU64::new(0),
            total_blocked: AtomicU64::new(0),
            telemetry_blocked: AtomicU64::new(0),
        }
    }
}

/// Estructura simple para persistir los stats acumulados en disco
#[derive(serde::Serialize, serde::Deserialize, Default)]
struct PersistedStats {
    total_inspected: u64,
    total_allowed: u64,
    total_blocked: u64,
    telemetry_blocked: u64,
}

/// Estado operativo persistente del motor (modo de firewall, perfil de telemetría y modo silencioso)
#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedSettings {
    firewall_mode: FirewallMode,
    telemetry_profile: String,
    silent_mode: bool,
}

impl Default for PersistedSettings {
    fn default() -> Self {
        Self {
            firewall_mode: FirewallMode::Interactive,
            telemetry_profile: "Balanced".to_string(),
            silent_mode: false,
        }
    }
}

impl CoreEngine {
    pub fn new(config_dir: PathBuf) -> Result<Self> {
        let rules_path = config_dir.join("rules.json");
        let mut rule_store = RuleStore::new(rules_path);
        let tickets_path = config_dir.join("api_tickets.json");
        let ticket_store = ApiTicketStore::new(Some(tickets_path));
        let wfp = WfpEngine::new()?;

        // Cargar configuración operativa persistida (settings.json)
        let settings_path = config_dir.join("settings.json");
        let persisted_settings: PersistedSettings = if settings_path.exists() {
            std::fs::read_to_string(&settings_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            PersistedSettings::default()
        };

        let initial_telemetry_profile = match persisted_settings.telemetry_profile.to_lowercase().as_str() {
            "desactivado" | "off" => TelemetryProfile::Off,
            "agresivo" | "aggressive" => TelemetryProfile::Aggressive,
            "aislamiento total" | "strict" | "strictisolated" => TelemetryProfile::StrictIsolated,
            _ => TelemetryProfile::Balanced,
        };
        let telemetry = TelemetryShield::new(initial_telemetry_profile);

        // CRIT-05: Verificar que el motor WFP se inicializó correctamente.
        // Si is_active=false, el daemon NO está elevado como Administrador y
        // ningún filtro de red se instalará en el kernel — el sistema queda desprotegido.
        if !wfp.is_active() {
            tracing::error!("╔══════════════════════════════════════════════════════════════╗");
            tracing::error!("║  ADVERTENCIA CRÍTICA: Motor WFP NO ACTIVO                    ║");
            tracing::error!("║  El demonio FIREWALLx debe ejecutarse como ADMINISTRADOR.    ║");
            tracing::error!("║  Sin privilegios elevados, NINGÚN filtro de red se instala.  ║");
            tracing::error!("║  El tráfico de red NO ESTÁ SIENDO INTERCEPTADO.              ║");
            tracing::error!("╚══════════════════════════════════════════════════════════════╝");
        }

        wfp.apply_telemetry_blocks(&telemetry);

        // CRIT-04: Reinyectar reglas persistidas en WFP al arrancar.
        // La sesión WFP es dinámica (FWPM_SESSION_FLAG_DYNAMIC), por lo que al reiniciar
        // todos los filtros desaparecen. Aquí los restauramos desde rules.json.
        {
            let (app_rules, port_rules, ip_rules, _svc) = rule_store.get_all_rules();
            for mut rule in app_rules {
                if rule.enabled {
                    if rule.action == RuleAction::Block {
                        match wfp.add_app_block_filter(&rule.exe_path) {
                            Ok(fid) if fid > 0 => {
                                info!("[Startup] Filtro WFP restaurado: App BLOQUEADA '{}' (ID: {})", rule.exe_path, fid);
                                rule.wfp_filter_id = Some(fid);
                                let _ = rule_store.add_app_rule(rule);
                            }
                            Ok(_) => {
                                tracing::warn!("[Startup] Filtro WFP Block falló silenciosamente para '{}' (FwpmGetAppIdFromFileName0 no encontró el exe o acceso denegado)", rule.exe_path);
                                if rule.wfp_filter_id.take().is_some() {
                                    let _ = rule_store.add_app_rule(rule);
                                }
                            }
                            Err(e) => {
                                tracing::warn!("[Startup] Error al restaurar filtro Block para '{}': {}", rule.exe_path, e);
                                if rule.wfp_filter_id.take().is_some() {
                                    let _ = rule_store.add_app_rule(rule);
                                }
                            }
                        }
                    } else if rule.action == RuleAction::Allow {
                        let permit_res = if rule.vpn_only {
                            wfp.add_app_permit_vpn_only_filter(&rule.exe_path)
                        } else {
                            wfp.add_app_permit_filter(&rule.exe_path)
                        };
                        match permit_res {
                            Ok(fid) if fid > 0 => {
                                info!("[Startup] Filtro WFP restaurado: App PERMITIDA '{}' (VPN-Only: {}, ID: {})", rule.exe_path, rule.vpn_only, fid);
                                rule.wfp_filter_id = Some(fid);
                                let _ = rule_store.add_app_rule(rule);
                            }
                            Ok(_) => {
                                tracing::warn!("[Startup] Filtro WFP Permit falló silenciosamente para '{}' (FwpmGetAppIdFromFileName0 no encontró el exe o acceso denegado)", rule.exe_path);
                                if rule.wfp_filter_id.take().is_some() {
                                    let _ = rule_store.add_app_rule(rule);
                                }
                            }
                            Err(e) => {
                                tracing::warn!("[Startup] Error al restaurar filtro Permit para '{}': {}", rule.exe_path, e);
                                if rule.wfp_filter_id.take().is_some() {
                                    let _ = rule_store.add_app_rule(rule);
                                }
                            }
                        }
                    }
                }
            }
            for mut rule in ip_rules {
                if rule.action == RuleAction::Block && rule.enabled {
                    match wfp.add_ip_or_cidr_block_filter(&rule.target, RuleDirection::Both) {
                        Ok(fid) if fid > 0 => {
                            info!("[Startup] Filtro WFP restaurado: IP/CIDR bloqueada '{}' (ID: {})", rule.target, fid);
                            rule.wfp_filter_id = Some(fid);
                            rule_store.add_ip_rule(rule);
                        }
                        Ok(_) => {}
                        Err(e) => {
                            tracing::warn!("No se pudo restaurar filtro WFP para IP '{}': {}", rule.target, e);
                        }
                    }
                }
            }
            for mut rule in port_rules {
                if rule.enabled && rule.action == RuleAction::Block {
                    match wfp.add_port_range_block_filter(rule.port_start, rule.port_end, rule.direction) {
                        Ok(fid) if fid > 0 => {
                            info!("[Startup] Filtro WFP restaurado: Puerto(s) {}-{} bloqueado(s) (ID: {})", rule.port_start, rule.port_end, fid);
                            rule.wfp_filter_id = Some(fid);
                            rule_store.add_port_rule(rule);
                        }
                        Ok(_) => {}
                        Err(e) => {
                            tracing::warn!("No se pudo restaurar filtro WFP Block para puerto {}-{}: {}", rule.port_start, rule.port_end, e);
                        }
                    }
                    // Las reglas de puerto Allow (80/443/53...) NO se inyectan como Permit global en kernel:
                    // un Permit por puerto (peso 12) anularía el control por aplicación y el Default-Deny
                    // de Lista Blanca. Los protocolos/puertos de infraestructura se cubren en add_core_protocol_permits().
                }
            }
        }

        // Proteger procesos de sistema críticos antes de activar el default-deny.
        // Instala filtros Permit (peso 10) para svchost, explorer, winlogon, lsass, etc.
        wfp.add_system_exempt_permits();

        // Proteger comunicación Loopback local (peso 10) para asegurar IPC y REST
        wfp.add_loopback_permit_filters();

        // Protocolos de infraestructura del stack IP (peso 10): ICMP/ICMPv6, IGMP, GRE, ESP, AH,
        // OSPF, PIM, VRRP, SCTP + UDP DHCP/DHCPv6/IKE/NAT-T. ARP (capa 2) no pasa por WFP-IP.
        let _ = wfp.add_core_protocol_permits();

        // El filtro Default-Deny solo se activa explícitamente en modo WhitelistStrict.
        // En modo Interactivo (predeterminado), las conexiones desconocidas generan un prompt
        // en tiempo real sin ser cortadas a nivel de hardware antes de que el usuario decida.

        // Cortar inmediatamente los sockets activos de aplicaciones explícitamente BLOQUEADAS al arrancar
        // (jamás cortar conexiones de aplicaciones PERMITIDAS para no interrumpir descargas ni sesiones).
        {
            let (app_rules, _, _, _) = rule_store.get_all_rules();
            for rule in app_rules {
                if rule.enabled && rule.action == RuleAction::Block {
                    let _ = NetMonitor::terminate_connections_for_exe(&rule.exe_path);
                }
            }
        }

        // Cargar stats acumulados persistidos (para preservar contadores entre reinicios)
        let stats_path = config_dir.join("stats.json");
        let persisted_stats: PersistedStats = if stats_path.exists() {
            std::fs::read_to_string(&stats_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            PersistedStats::default()
        };

        let stats_counter = SystemStatsCounter {
            total_inspected: AtomicU64::new(persisted_stats.total_inspected),
            total_allowed: AtomicU64::new(persisted_stats.total_allowed),
            total_blocked: AtomicU64::new(persisted_stats.total_blocked),
            telemetry_blocked: AtomicU64::new(persisted_stats.telemetry_blocked),
        };

        info!("[Startup] Stats restaurados: {} paquetes inspeccionados, {} permitidos, {} bloqueados, {} telemetría.",
            persisted_stats.total_inspected, persisted_stats.total_allowed,
            persisted_stats.total_blocked, persisted_stats.telemetry_blocked);

        // Si el modo persistido era BlockAll, degradar a Interactive al arrancar para no dejar
        // al usuario sin red de forma imprevista tras un reinicio de Windows; WhitelistStrict y Permissive se preservan.
        let initial_mode = if persisted_settings.firewall_mode == FirewallMode::BlockAll {
            FirewallMode::Interactive
        } else {
            persisted_settings.firewall_mode
        };

        if initial_mode == FirewallMode::WhitelistStrict {
            let _ = wfp.add_default_deny_filter();
        }

        let engine = Self {
            rules: Arc::new(RwLock::new(rule_store)),
            wfp: Arc::new(wfp),
            telemetry: Arc::new(RwLock::new(telemetry)),
            mode: Arc::new(RwLock::new(initial_mode)),
            stats: Arc::new(stats_counter),
            pending_prompts: Arc::new(RwLock::new(Vec::new())),
            pending_integrity_warnings: Arc::new(RwLock::new(Vec::new())),
            pending_expired_notices: Arc::new(RwLock::new(Vec::new())),
            api_tickets: Arc::new(ticket_store),
            kill_switch_active: AtomicBool::new(false),
            silent_mode_active: AtomicBool::new(persisted_settings.silent_mode),
            next_app_arm: Arc::new(RwLock::new(None)),
            has_next_app_arm: AtomicBool::new(false),
            cached_connections: Arc::new(RwLock::new(Vec::new())),
            active_connections_count: AtomicUsize::new(0),
            active_connections_initialized: AtomicBool::new(false),
            next_prompt_id: AtomicU64::new(1),
            app_mutation_lock: parking_lot::Mutex::new(()),
            config_dir,
        };
        engine.save_settings();
        Ok(engine)
    }

    /// Persiste el modo de firewall, perfil de telemetría y modo silencioso en config/settings.json
    pub fn save_settings(&self) {
        let settings_path = self.config_dir.join("settings.json");
        let persisted = PersistedSettings {
            firewall_mode: *self.mode.read(),
            telemetry_profile: self.telemetry.read().profile.to_string(),
            silent_mode: self.silent_mode_active.load(Ordering::SeqCst),
        };
        if let Ok(json) = serde_json::to_string_pretty(&persisted) {
            let _ = std::fs::write(&settings_path, json);
        }
    }

    /// Persiste los stats acumulados en config/stats.json
    pub fn save_stats(&self) {
        let stats_path = self.config_dir.join("stats.json");
        let persisted = PersistedStats {
            total_inspected: self.stats.total_inspected.load(Ordering::Relaxed),
            total_allowed: self.stats.total_allowed.load(Ordering::Relaxed),
            total_blocked: self.stats.total_blocked.load(Ordering::Relaxed),
            telemetry_blocked: self.stats.telemetry_blocked.load(Ordering::Relaxed),
        };
        if let Ok(json) = serde_json::to_string_pretty(&persisted) {
            let _ = std::fs::write(&stats_path, json);
        }
    }

    pub fn set_kill_switch(&self, enable: bool) -> Result<()> {
        self.kill_switch_active.store(enable, Ordering::SeqCst);
        if enable {
            self.wfp.enable_kill_switch()?;
            // Reseteo forzoso e inmediato de todas las sesiones TCP externas abiertas
            let severed = NetMonitor::terminate_all_external_connections();
            info!("[!] Corte Total: {} conexiones TCP remotas terminadas inmediatamente.", severed);
        } else {
            self.wfp.disable_kill_switch()?;
        }
        Ok(())
    }

    pub fn set_firewall_mode(&self, mode: FirewallMode) -> Result<()> {
        // Si salimos de BlockAll, apagar primero el kill switch WFP
        let prev_mode = *self.mode.read();
        if prev_mode == FirewallMode::BlockAll && mode != FirewallMode::BlockAll {
            self.kill_switch_active.store(false, Ordering::SeqCst);
            let _ = self.wfp.disable_kill_switch();
        }

        *self.mode.write() = mode;
        match mode {
            FirewallMode::WhitelistStrict => {
                self.wfp.add_default_deny_filter()?;
                info!("Modo WhitelistStrict aplicado en kernel (Default-Deny activo)");
            }
            FirewallMode::Permissive | FirewallMode::Interactive => {
                self.wfp.remove_default_deny_filter()?;
                info!("Modo {} aplicado en kernel (Default-Deny removido)", mode);
            }
            FirewallMode::BlockAll => {
                // BlockAll usa la infraestructura del Kill Switch pero no es
                // el mismo botón — marcar kill_switch_active solo si no está ya activo
                if !self.kill_switch_active.load(Ordering::SeqCst) {
                    self.wfp.enable_kill_switch()?;
                    let _ = NetMonitor::terminate_all_external_connections();
                }
                info!("Modo BlockAll aplicado en kernel (Bloqueo total)");
            }
        }
        self.save_settings();
        Ok(())
    }

    pub fn set_silent_mode(&self, enable: bool) {
        self.silent_mode_active.store(enable, Ordering::SeqCst);
        self.save_settings();
        info!("Modo Silencioso: {}", if enable { "ACTIVADO" } else { "DESACTIVADO" });
    }

    /// Arma la ventana temporal de autorización para la próxima app desconocida
    /// grant_duration_seconds: duración máxima de la regla (ej. 300s, 900s, 3600s). Máx 3600s.
    /// window_timeout_seconds: tiempo máximo de espera a que aparezca la app (ej. 300s = 5 min).
    pub fn arm_next_app(&self, grant_duration_seconds: u64, window_timeout_seconds: u64) {
        // Por seguridad, limitar duración máxima a 3600 segundos (1 hora)
        let capped_duration = grant_duration_seconds.min(3600);
        let expires_at = Utc::now() + chrono::Duration::seconds(window_timeout_seconds as i64);
        *self.next_app_arm.write() = Some(NextAppArm {
            grant_duration_seconds: capped_duration,
            expires_at,
        });
        self.has_next_app_arm.store(true, Ordering::Release);
        info!("[⚡] Ventana de Autorización Armada: Esperando próxima aplicación por {}s (Concederá {}s de acceso).", window_timeout_seconds, capped_duration);
    }

    /// Desarma la ventana de autorización previa
    pub fn disarm_next_app(&self) {
        *self.next_app_arm.write() = None;
        self.has_next_app_arm.store(false, Ordering::Release);
        info!("[⚡] Ventana de Autorización desarmada manualmente.");
    }

    /// Consume atómicamente la ventana "Próxima Aplicación" si está armada y vigente (fast-path sin lock cuando está desarmada).
    pub fn consume_next_app_arm(&self) -> Option<u64> {
        if !self.has_next_app_arm.load(Ordering::Acquire) {
            return None;
        }
        let mut arm_guard = self.next_app_arm.write();
        if let Some(arm) = arm_guard.as_ref() {
            let duration = if Utc::now() <= arm.expires_at {
                Some(arm.grant_duration_seconds)
            } else {
                None
            };
            *arm_guard = None;
            self.has_next_app_arm.store(false, Ordering::Release);
            duration
        } else {
            self.has_next_app_arm.store(false, Ordering::Release);
            None
        }
    }

    /// Actualiza el contador atómico de conexiones activas desde el auditor para evitar syscalls redundantes en `get_stats()`.
    pub fn set_active_connections_count(&self, count: usize) {
        self.active_connections_count.store(count, Ordering::Relaxed);
        self.active_connections_initialized.store(true, Ordering::Release);
    }

    pub fn get_stats(&self) -> SystemStats {
        let conn_count = if self.active_connections_initialized.load(Ordering::Acquire) {
            self.active_connections_count.load(Ordering::Relaxed)
        } else {
            NetMonitor::get_active_connections_count()
        };
        SystemStats {
            total_packets_inspected: self.stats.total_inspected.load(Ordering::Relaxed),
            total_allowed: self.stats.total_allowed.load(Ordering::Relaxed),
            total_blocked: self.stats.total_blocked.load(Ordering::Relaxed),
            telemetry_blocked: self.stats.telemetry_blocked.load(Ordering::Relaxed),
            active_connections_count: conn_count,
            kill_switch_active: self.kill_switch_active.load(Ordering::SeqCst),
            silent_mode_active: self.silent_mode_active.load(Ordering::SeqCst),
            wfp_active: self.wfp.is_active(),
        }
    }

    pub fn check_packet(&self, packet: &mut CapturedPacket) -> RuleAction {
        self.check_packet_with_options(packet, None, true)
    }

    /// Evalúa un paquete contra Kill Switch, telemetría, reglas y modo de firewall.
    /// - `cached_sha`: SHA-256 precalculado en caché para evitar lecturas repetitivas del .exe en disco.
    /// - `count_stats`: si es `false`, clasifica `packet.action_taken` sin volver a sumar contadores.
    pub fn check_packet_with_options(
        &self,
        packet: &mut CapturedPacket,
        cached_sha: Option<&str>,
        count_stats: bool,
    ) -> RuleAction {
        if count_stats {
            self.stats.total_inspected.fetch_add(1, Ordering::Relaxed);
        }

        // 0. Si el Kill Switch está activo, muerte inmediata a todo paquete excepto loopback local
        if self.kill_switch_active.load(Ordering::SeqCst) {
            if packet.dst_ip == "127.0.0.1" || packet.dst_ip == "::1" || packet.src_ip == "127.0.0.1" || packet.src_ip == "::1" {
                packet.action_taken = "PERMITIDO (Corte Total - Loopback Local)".to_string();
                if count_stats {
                    self.stats.total_allowed.fetch_add(1, Ordering::Relaxed);
                }
                return RuleAction::Allow;
            }
            packet.action_taken = "BLOQUEADO (Corte Total / Pánico)".to_string();
            if count_stats {
                self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
            }
            return RuleAction::Block;
        }

        // 1. Verificación contra Escudo de Telemetría (IPs físicas)
        if let Ok(ip) = packet.dst_ip.parse() {
            let tel_lock = self.telemetry.read();
            if let Some((desc, cat)) = tel_lock.is_ip_blocked(&ip) {
                packet.is_telemetry = true;
                packet.telemetry_desc = Some(format!("{} [{}]", desc, cat));
                packet.action_taken = "BLOQUEADO (Telemetría Win11 - IP)".to_string();
                if count_stats {
                    self.stats.telemetry_blocked.fetch_add(1, Ordering::Relaxed);
                    self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                }
                return RuleAction::Block;
            }
        }

        // 2. Verificación contra Escudo de Telemetría (Dominios SNI o DNS)
        if let Some(domain) = &packet.domain_name {
            let tel_lock = self.telemetry.read();
            if let Some((desc, cat)) = tel_lock.is_domain_blocked(domain) {
                packet.is_telemetry = true;
                packet.telemetry_desc = Some(format!("{} [{}]", desc, cat));
                packet.action_taken = "BLOQUEADO (Telemetría Win11 - Dominio/SNI)".to_string();
                if count_stats {
                    self.stats.telemetry_blocked.fetch_add(1, Ordering::Relaxed);
                    self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                }
                return RuleAction::Block;
            }
        }

        // 2.5. Verificación contra Escudo de Telemetría (Service SIDs / Servicios de Windows)
        if let Some(proc_name) = &packet.process_name {
            let tel_lock = self.telemetry.read();
            let svc_candidate = if let Some(start) = proc_name.find('[') {
                if let Some(end) = proc_name.find(']') {
                    &proc_name[start + 1..end]
                } else {
                    proc_name.as_str()
                }
            } else {
                proc_name.as_str()
            };

            if let Some(svc_info) = tel_lock.is_service_blocked(svc_candidate) {
                packet.is_telemetry = true;
                packet.telemetry_desc = Some(format!("{} [{}]", svc_info.description, svc_info.category));
                packet.action_taken = format!("BLOQUEADO (Telemetría Win11 - {})", svc_info.service_sid);
                if count_stats {
                    self.stats.telemetry_blocked.fetch_add(1, Ordering::Relaxed);
                    self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                }
                return RuleAction::Block;
            }
        }

        // 3. Verificación de Reglas de Aplicación (con chequeo de integridad SHA-256)
        if let Some(path) = &packet.process_path {
            let rules_lock = self.rules.read();
            if let Some(app_rule) = rules_lock.find_app_rule_by_path(path) {
                // Chequeo de integridad: si el hash cambió, alertar
                if let Some(expected_hash) = &app_rule.sha256_hash {
                    let integrity_ok = match cached_sha {
                        Some(sha) if !sha.is_empty() => sha.eq_ignore_ascii_case(expected_hash),
                        _ => RuleStore::verify_integrity(path, expected_hash),
                    };
                    if !integrity_ok {
                        packet.action_taken = "BLOQUEADO (Alerta de Integridad: Hash SHA-256 no coincide)".to_string();
                        if count_stats {
                            self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                        }
                        return RuleAction::Block;
                    }
                }

                match app_rule.action {
                    RuleAction::Allow => {
                        packet.action_taken = "PERMITIDO (Regla de App)".to_string();
                        if count_stats {
                            self.stats.total_allowed.fetch_add(1, Ordering::Relaxed);
                        }
                        return RuleAction::Allow;
                    }
                    RuleAction::Block => {
                        packet.action_taken = "BLOQUEADO (Regla de App)".to_string();
                        if count_stats {
                            self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                        }
                        return RuleAction::Block;
                    }
                    RuleAction::Ask => {}
                }
            }
        }

        // 3.25 Procesos exentos del sistema (tienen filtro Permit explícito en WFP)
        if let Some(proc_name) = &packet.process_name {
            if NetMonitor::is_system_exempt_process(proc_name) {
                packet.action_taken = "PERMITIDO (Sistema Win11)".to_string();
                if count_stats {
                    self.stats.total_allowed.fetch_add(1, Ordering::Relaxed);
                }
                return RuleAction::Allow;
            }
        }

        // 3.5 Verificación de Reglas de Puerto y Protocolo (incluyendo ICMP, DNS 53, HTTP 80, HTTPS 443)
        {
            let rules_lock = self.rules.read();
            let port_val = packet.dst_port.unwrap_or(0);
            if let Some(port_rule) = rules_lock.find_matching_port_rule(port_val, &packet.protocol) {
                // Allow por puerto solo es veredicto final para ICMP (infraestructura);
                // para TCP/UDP la decisión de permitir depende de la regla de aplicación / modo.
                let is_infra = port_rule.protocol == firewallx_ipc::NetProtocol::Icmp;
                match port_rule.action {
                    RuleAction::Allow if is_infra => {
                        packet.action_taken = format!("PERMITIDO (Regla Puerto/Proto: {})", port_rule.description);
                        if count_stats {
                            self.stats.total_allowed.fetch_add(1, Ordering::Relaxed);
                        }
                        return RuleAction::Allow;
                    }
                    RuleAction::Block => {
                        packet.action_taken = format!("BLOQUEADO (Regla Puerto/Proto: {})", port_rule.description);
                        if count_stats {
                            self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                        }
                        return RuleAction::Block;
                    }
                    _ => {}
                }
            }
        }

        // 4. Verificación según el Modo de Firewall
        let current_mode = *self.mode.read();
        match current_mode {
            FirewallMode::Permissive => {
                packet.action_taken = "PERMITIDO (Modo Permisivo)".to_string();
                if count_stats {
                    self.stats.total_allowed.fetch_add(1, Ordering::Relaxed);
                }
                RuleAction::Allow
            }
            FirewallMode::BlockAll => {
                packet.action_taken = "BLOQUEADO (Bloqueo Total)".to_string();
                if count_stats {
                    self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                }
                RuleAction::Block
            }
            FirewallMode::WhitelistStrict => {
                packet.action_taken = "BLOQUEADO (Lista Blanca Estricta)".to_string();
                if count_stats {
                    self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                }
                RuleAction::Block
            }
            FirewallMode::Interactive => {
                // Si está en Modo Silencioso, no abrimos prompts, bloqueamos silenciosamente
                if self.silent_mode_active.load(Ordering::SeqCst) {
                    packet.action_taken = "BLOQUEADO (Modo Silencioso / No Molestar)".to_string();
                    if count_stats {
                        self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                    }
                    return RuleAction::Block;
                }

                // Señalizar que este paquete requiere decisión del usuario.
                // El auditor de conexiones en firewallx-daemon es el responsable de
                // detectar nuevas apps y encolar los AppPrompt — esto evita IDs duplicados
                // si check_packet() y el auditor generasen prompts independientemente.
                packet.action_taken = "PENDIENTE (Prompt Interactivo)".to_string();
                RuleAction::Ask
            }
        }
    }

    pub fn next_prompt_id(&self) -> u64 {
        self.next_prompt_id.fetch_add(1, Ordering::SeqCst)
    }

    /// Calcula el hash SHA-256 de un binario usando la caché global validada por `(tamaño, mtime)`.
    pub fn compute_cached_sha256(&self, exe_path: &str) -> Option<String> {
        RuleStore::compute_file_sha256_cached(exe_path)
    }

    /// Devuelve el SHA-256 en O(1) desde caché o lo calcula síncronamente solo si el archivo es ≤ 8 MB.
    /// Para binarios grandes (ej. Discord 235 MB) retorna `None` al instante sin bloquear WFP ni IPC.
    pub fn try_get_fast_sha256(&self, exe_path: &str) -> Option<String> {
        RuleStore::compute_file_sha256_fast_or_cached(exe_path, FAST_SHA256_MAX_BYTES)
    }

    /// Calcula el SHA-256 de un binario grande en un hilo de fondo sin bloquear comandos IPC ni WFP,
    /// actualizando silenciosamente la regla persistida una vez completado.
    pub fn schedule_background_sha256(engine: Arc<CoreEngine>, exe_path: String) {
        if exe_path.trim().is_empty() {
            return;
        }
        tokio::task::spawn_blocking(move || {
            if let Some(sha) = RuleStore::compute_file_sha256_cached(&exe_path) {
                let _mut_guard = engine.app_mutation_lock.lock();
                engine.rules.write().set_app_rule_sha256(&exe_path, sha);
            }
        });
    }

    /// Elimina de `pending_prompts` todas las alertas pendientes asociadas a la ruta especificada.
    pub fn clear_prompts_for_path(&self, exe_path: &str) -> usize {
        let norm = RuleStore::normalize_exe_path(exe_path);
        let mut prompts = self.pending_prompts.write();
        let before = prompts.len();
        prompts.retain(|p| RuleStore::normalize_exe_path(&p.process_path) != norm);
        before.saturating_sub(prompts.len())
    }

    /// Actualiza inmediatamente la tabla de conexiones en caché tras cortar sockets o cambiar reglas.
    pub fn refresh_cached_connections(&self) {
        let conns = NetMonitor::get_active_connections();
        self.set_active_connections_count(conns.len());
        *self.cached_connections.write() = conns;
    }

    /// Registra o actualiza una advertencia de integridad. Devuelve true solo si es nueva
    /// o si cambió el hash observado (evita re-notificaciones repetitivas cada 30s).
    pub fn push_integrity_warning(&self, warning: firewallx_ipc::IntegrityWarningInfo) -> bool {
        let norm = RuleStore::normalize_exe_path(&warning.exe_path);
        let mut list = self.pending_integrity_warnings.write();
        if let Some(existing) = list.iter_mut().find(|w| RuleStore::normalize_exe_path(&w.exe_path) == norm) {
            let changed = !existing.current_hash.eq_ignore_ascii_case(&warning.current_hash)
                || !existing.expected_hash.eq_ignore_ascii_case(&warning.expected_hash);
            *existing = warning;
            changed
        } else {
            list.push(warning);
            true
        }
    }

    pub fn clear_integrity_warning(&self, exe_path: &str) {
        let norm = RuleStore::normalize_exe_path(exe_path);
        self.pending_integrity_warnings
            .write()
            .retain(|w| RuleStore::normalize_exe_path(&w.exe_path) != norm);
    }

    pub fn push_expired_notice(&self, notice: firewallx_ipc::ExpiredRuleNotice) {
        let norm = RuleStore::normalize_exe_path(&notice.exe_path);
        let mut list = self.pending_expired_notices.write();
        list.retain(|n| RuleStore::normalize_exe_path(&n.exe_path) != norm);
        if list.len() >= 50 {
            list.remove(0);
        }
        list.push(notice);
    }

    pub fn dismiss_expired_notice(&self, exe_path: Option<&str>) {
        let mut list = self.pending_expired_notices.write();
        if let Some(path) = exe_path {
            let norm = RuleStore::normalize_exe_path(path);
            list.retain(|n| RuleStore::normalize_exe_path(&n.exe_path) != norm);
        } else if !list.is_empty() {
            list.remove(0);
        }
    }

    /// Vacía todas las colas de alertas pendientes del motor y devuelve (prompts_limpiados, integridad_limpiadas).
    pub fn clear_pending_queues(&self) -> (usize, usize) {
        let mut prompts = self.pending_prompts.write();
        let p_count = prompts.len();
        prompts.clear();
        let mut integrity = self.pending_integrity_warnings.write();
        let i_count = integrity.len();
        integrity.clear();
        self.pending_expired_notices.write().clear();
        (p_count, i_count)
    }

    pub fn respond_prompt(&self, prompt_id: u64, action: RuleAction, duration_seconds: Option<u64>) -> Option<AppPrompt> {
        self.respond_prompt_ext(prompt_id, action, duration_seconds, false)
    }

    pub fn respond_prompt_ext(&self, prompt_id: u64, action: RuleAction, duration_seconds: Option<u64>, vpn_only: bool) -> Option<AppPrompt> {
        // Extraer el prompt y limpiar duplicados de la misma ruta ANTES de operar sobre WFP/disco
        let prompt = {
            let mut prompts = self.pending_prompts.write();
            let pos = prompts.iter().position(|p| p.prompt_id == prompt_id)?;
            let p = prompts.remove(pos);
            let norm = RuleStore::normalize_exe_path(&p.process_path);
            prompts.retain(|other| RuleStore::normalize_exe_path(&other.process_path) != norm);
            p
        };

        let is_temporary = duration_seconds.is_some();
        let expires_at = duration_seconds.map(|secs| Utc::now() + chrono::Duration::seconds(secs as i64));

        // Serializar mutación atómica WFP ↔ RuleStore (cero carreras con auditor o comandos concurrentes)
        let _mut_guard = self.app_mutation_lock.lock();

        let mut wfp_fid = None;
        if action == RuleAction::Block {
            if let Ok(fid) = self.wfp.add_app_block_filter(&prompt.process_path) {
                if fid > 0 {
                    wfp_fid = Some(fid);
                }
            }
            // Cortar inmediatamente TODOS los sockets del ejecutable (multi-proceso y PID=0 desde kernel/menú)
            let _ = NetMonitor::terminate_connections_for_exe(&prompt.process_path);
            if prompt.pid > 0 {
                let _ = NetMonitor::terminate_connections_for_pid(prompt.pid);
            }
            self.refresh_cached_connections();
            self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
        } else if action == RuleAction::Allow {
            // Permitir atómicamente en kernel WFP (eliminando cualquier filtro Block previo, incluso huérfanos en BFE)
            let permit_res = if vpn_only {
                self.wfp.add_app_permit_vpn_only_filter(&prompt.process_path)
            } else {
                self.wfp.add_app_permit_filter(&prompt.process_path)
            };

            if let Ok(fid) = permit_res {
                if fid > 0 {
                    wfp_fid = Some(fid);
                }
            }
            if vpn_only {
                let _ = NetMonitor::terminate_connections_for_exe(&prompt.process_path);
                self.refresh_cached_connections();
            }
            self.clear_integrity_warning(&prompt.process_path);
            self.stats.total_allowed.fetch_add(1, Ordering::Relaxed);
        }

        // SHA-256 rápido (caché o ≤ 8 MB); si es binario grande se calculará en segundo plano sin retrasar la respuesta
        let sha = prompt
            .sha256_hash
            .clone()
            .or_else(|| self.try_get_fast_sha256(&prompt.process_path));

        let superseded_fid = {
            let mut rules = self.rules.write();
            let (_rule_id, superseded) = rules.add_app_rule(AppRule {
                id: 0,
                name: prompt.process_name.clone(),
                exe_path: prompt.process_path.clone(),
                sha256_hash: sha,
                action,
                direction: RuleDirection::Both,
                is_temporary,
                expires_at,
                service_sid: None,
                enabled: true,
                hit_count: 1,
                created_at: Utc::now(),
                wfp_filter_id: wfp_fid,
                origin: prompt.origin,
                inherited_port: prompt.inherited_port,
                vpn_only,
            });
            superseded
        };

        if let Some(old_fid) = superseded_fid {
            if Some(old_fid) != wfp_fid {
                let _ = self.wfp.delete_filter(old_fid);
            }
        }

        Some(prompt)
    }

    pub fn check_and_prune_expired(&self) -> Vec<AppRule> {
        // Fast-path de solo lectura: evitar write lock cada segundo si ninguna regla temporal venció
        if !self.rules.read().has_expired_rules() {
            return Vec::new();
        }
        let _mut_guard = self.app_mutation_lock.lock();
        let expired = {
            let mut rules = self.rules.write();
            rules.check_expired_rules()
        };
        for rule in &expired {
            if let Some(fid) = rule.wfp_filter_id {
                let _ = self.wfp.delete_filter(fid);
            }
            let _ = self.wfp.remove_app_filters_by_path(&rule.exe_path);
        }
        expired
    }
}
