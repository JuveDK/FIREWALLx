pub mod rules;
pub mod wfp;
pub mod net_monitor;
pub mod api_tickets;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::path::PathBuf;
use parking_lot::RwLock;
use anyhow::Result;
use chrono::Utc;
use tracing::info;

pub use rules::RuleStore;
pub use wfp::WfpEngine;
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
    pub api_tickets: Arc<ApiTicketStore>,
    pub kill_switch_active: AtomicBool,
    pub silent_mode_active: AtomicBool,
    pub next_app_arm: Arc<RwLock<Option<NextAppArm>>>,
    next_prompt_id: AtomicU64,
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

impl CoreEngine {
    pub fn new(config_dir: PathBuf) -> Result<Self> {
        let rules_path = config_dir.join("rules.json");
        let mut rule_store = RuleStore::new(rules_path);
        let tickets_path = config_dir.join("api_tickets.json");
        let ticket_store = ApiTicketStore::new(Some(tickets_path));
        let wfp = WfpEngine::new()?;
        let telemetry = TelemetryShield::new(TelemetryProfile::Balanced);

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
                            }
                            Err(e) => {
                                tracing::warn!("[Startup] Error al restaurar filtro Block para '{}': {}", rule.exe_path, e);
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
                            }
                            Err(e) => {
                                tracing::warn!("[Startup] Error al restaurar filtro Permit para '{}': {}", rule.exe_path, e);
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
                if rule.action == RuleAction::Block && rule.enabled {
                    match wfp.add_port_range_block_filter(rule.port_start, rule.port_end, rule.direction) {
                        Ok(fid) if fid > 0 => {
                            info!("[Startup] Filtro WFP restaurado: Puerto(s) {}-{} bloqueado(s) (ID: {})", rule.port_start, rule.port_end, fid);
                            rule.wfp_filter_id = Some(fid);
                            rule_store.add_port_rule(rule);
                        }
                        Ok(_) => {}
                        Err(e) => {
                            tracing::warn!("No se pudo restaurar filtro WFP para puerto {}-{}: {}", rule.port_start, rule.port_end, e);
                        }
                    }
                }
            }
        }

        // Proteger procesos de sistema críticos antes de activar el default-deny.
        // Instala filtros Permit (peso 10) para svchost, explorer, winlogon, etc.
        wfp.add_system_exempt_permits();

        // Proteger comunicación Loopback local (peso 10) para asegurar IPC y REST
        wfp.add_loopback_permit_filters();

        // El filtro Default-Deny solo se activa explícitamente en modo WhitelistStrict.
        // En modo Interactivo (predeterminado), las conexiones desconocidas generan un prompt
        // en tiempo real sin ser cortadas a nivel de hardware antes de que el usuario decida.

        // Cortar sockets previamente colgados en SYN_SENT o rechazados durante el arranque
        // para que las aplicaciones autorizadas reconecten instantáneamente sin sufrir
        // el timeout de 2-3 minutos de la pila TCP de Windows.
        {
            let (app_rules, _, _, _) = rule_store.get_all_rules();
            for rule in app_rules {
                if rule.enabled && rule.action == RuleAction::Allow {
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

        Ok(Self {
            rules: Arc::new(RwLock::new(rule_store)),
            wfp: Arc::new(wfp),
            telemetry: Arc::new(RwLock::new(telemetry)),
            mode: Arc::new(RwLock::new(FirewallMode::Interactive)),
            stats: Arc::new(stats_counter),
            pending_prompts: Arc::new(RwLock::new(Vec::new())),
            api_tickets: Arc::new(ticket_store),
            kill_switch_active: AtomicBool::new(false),
            silent_mode_active: AtomicBool::new(false),
            next_app_arm: Arc::new(RwLock::new(None)),
            next_prompt_id: AtomicU64::new(1),
            config_dir,
        })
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
        Ok(())
    }

    pub fn set_silent_mode(&self, enable: bool) {
        self.silent_mode_active.store(enable, Ordering::SeqCst);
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
        info!("[⚡] Ventana de Autorización Armada: Esperando próxima aplicación por {}s (Concederá {}s de acceso).", window_timeout_seconds, capped_duration);
    }

    /// Desarma la ventana de autorización previa
    pub fn disarm_next_app(&self) {
        *self.next_app_arm.write() = None;
        info!("[⚡] Ventana de Autorización desarmada manualmente.");
    }

    pub fn get_stats(&self) -> SystemStats {
        let conn_count = NetMonitor::get_active_connections_count();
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
        self.stats.total_inspected.fetch_add(1, Ordering::Relaxed);

        // 0. Si el Kill Switch está activo, muerte inmediata a todo paquete excepto loopback local
        if self.kill_switch_active.load(Ordering::SeqCst) {
            if packet.dst_ip == "127.0.0.1" || packet.dst_ip == "::1" || packet.src_ip == "127.0.0.1" || packet.src_ip == "::1" {
                packet.action_taken = "PERMITIDO (Corte Total - Loopback Local)".to_string();
                self.stats.total_allowed.fetch_add(1, Ordering::Relaxed);
                return RuleAction::Allow;
            }
            packet.action_taken = "BLOQUEADO (Corte Total / Pánico)".to_string();
            self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
            return RuleAction::Block;
        }

        // 1. Verificación contra Escudo de Telemetría (IPs físicas)
        if let Ok(ip) = packet.dst_ip.parse() {
            let tel_lock = self.telemetry.read();
            if let Some((desc, cat)) = tel_lock.is_ip_blocked(&ip) {
                packet.is_telemetry = true;
                packet.telemetry_desc = Some(format!("{} [{}]", desc, cat));
                packet.action_taken = "BLOQUEADO (Telemetría Win11 - IP)".to_string();
                self.stats.telemetry_blocked.fetch_add(1, Ordering::Relaxed);
                self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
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
                self.stats.telemetry_blocked.fetch_add(1, Ordering::Relaxed);
                self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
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
                self.stats.telemetry_blocked.fetch_add(1, Ordering::Relaxed);
                self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                return RuleAction::Block;
            }
        }

        // 3. Verificación de Reglas de Aplicación (con chequeo de integridad SHA-256)
        if let Some(path) = &packet.process_path {
            let rules_lock = self.rules.read();
            if let Some(app_rule) = rules_lock.find_app_rule_by_path(path) {
                // Chequeo de integridad: si el hash cambió, alertar
                if let Some(expected_hash) = &app_rule.sha256_hash {
                    if !RuleStore::verify_integrity(path, expected_hash) {
                        packet.action_taken = "BLOQUEADO (Alerta de Integridad: Hash SHA-256 no coincide)".to_string();
                        self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                        return RuleAction::Block;
                    }
                }

                match app_rule.action {
                    RuleAction::Allow => {
                        packet.action_taken = "PERMITIDO (Regla de App)".to_string();
                        self.stats.total_allowed.fetch_add(1, Ordering::Relaxed);
                        return RuleAction::Allow;
                    }
                    RuleAction::Block => {
                        packet.action_taken = "BLOQUEADO (Regla de App)".to_string();
                        self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                        return RuleAction::Block;
                    }
                    RuleAction::Ask => {}
                }
            }
        }

        // 4. Verificación según el Modo de Firewall
        let current_mode = *self.mode.read();
        match current_mode {
            FirewallMode::Permissive => {
                packet.action_taken = "PERMITIDO (Modo Permisivo)".to_string();
                self.stats.total_allowed.fetch_add(1, Ordering::Relaxed);
                RuleAction::Allow
            }
            FirewallMode::BlockAll => {
                packet.action_taken = "BLOQUEADO (Bloqueo Total)".to_string();
                self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                RuleAction::Block
            }
            FirewallMode::WhitelistStrict => {
                packet.action_taken = "BLOQUEADO (Lista Blanca Estricta)".to_string();
                self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                RuleAction::Block
            }
            FirewallMode::Interactive => {
                // Si está en Modo Silencioso, no abrimos prompts, bloqueamos silenciosamente
                if self.silent_mode_active.load(Ordering::SeqCst) {
                    packet.action_taken = "BLOQUEADO (Modo Silencioso / No Molestar)".to_string();
                    self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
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

    pub fn respond_prompt(&self, prompt_id: u64, action: RuleAction, duration_seconds: Option<u64>) -> Option<AppPrompt> {
        self.respond_prompt_ext(prompt_id, action, duration_seconds, false)
    }

    pub fn respond_prompt_ext(&self, prompt_id: u64, action: RuleAction, duration_seconds: Option<u64>, vpn_only: bool) -> Option<AppPrompt> {
        let mut prompts = self.pending_prompts.write();
        if let Some(pos) = prompts.iter().position(|p| p.prompt_id == prompt_id) {
            let prompt = prompts.remove(pos);

            let is_temporary = duration_seconds.is_some();
            let expires_at = duration_seconds.map(|secs| Utc::now() + chrono::Duration::seconds(secs as i64));

            let mut wfp_fid = None;
            if action == RuleAction::Block {
                if let Ok(fid) = self.wfp.add_app_block_filter(&prompt.process_path) {
                    if fid > 0 {
                        wfp_fid = Some(fid);
                    }
                }
                self.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
            } else if action == RuleAction::Allow {
                // Permitir explícitamente en kernel WFP (con o sin restricción VPN)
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
                self.stats.total_allowed.fetch_add(1, Ordering::Relaxed);
            }

            let mut rules = self.rules.write();
            let (_rule_id, superseded_fid) = rules.add_app_rule(AppRule {
                id: 0,
                name: prompt.process_name.clone(),
                exe_path: prompt.process_path.clone(),
                sha256_hash: prompt.sha256_hash.clone(),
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

            if let Some(old_fid) = superseded_fid {
                let _ = self.wfp.delete_filter(old_fid);
            }

            Some(prompt)
        } else {
            None
        }
    }

    pub fn check_and_prune_expired(&self) -> Vec<AppRule> {
        let mut rules = self.rules.write();
        let expired = rules.check_expired_rules();
        for rule in &expired {
            if let Some(fid) = rule.wfp_filter_id {
                let _ = self.wfp.delete_filter(fid);
            }
        }
        expired
    }
}
