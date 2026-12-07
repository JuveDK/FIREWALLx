use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;
use std::time::SystemTime;
use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Digest};
use firewallx_ipc::{AppRule, PortRule, IpRule, ServiceRule, RuleAction, RuleDirection, NetProtocol};

/// Umbral máximo de archivo (8 MB) para calcular SHA-256 síncronamente en hot-paths IPC/WFP.
/// Binarios mayores (ej. Discord 235 MB, Electron, juegos) se hashean en segundo plano sin bloquear WFP ni timeouts IPC.
pub const FAST_SHA256_MAX_BYTES: u64 = 8 * 1024 * 1024;

type GlobalShaCache = HashMap<String, (u64, Option<SystemTime>, String)>;
static GLOBAL_SHA256_CACHE: LazyLock<parking_lot::Mutex<GlobalShaCache>> =
    LazyLock::new(|| parking_lot::Mutex::new(HashMap::new()));

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleConfig {
    pub app_rules: Vec<AppRule>,
    pub port_rules: Vec<PortRule>,
    pub ip_rules: Vec<IpRule>,
    pub service_rules: Vec<ServiceRule>,
}

pub struct RuleStore {
    app_rules: HashMap<u64, AppRule>,
    /// Índice O(1) de ruta normalizada -> rule_id para acelerar lookups en eventos WFP 0ms
    app_path_index: HashMap<String, u64>,
    port_rules: HashMap<u64, PortRule>,
    ip_rules: HashMap<u64, IpRule>,
    service_rules: HashMap<u64, ServiceRule>,
    next_id: AtomicU64,
    config_path: PathBuf,
}

impl RuleStore {
    pub fn new<P: AsRef<Path>>(config_path: P) -> Self {
        let path = config_path.as_ref().to_path_buf();
        let mut store = Self {
            app_rules: HashMap::new(),
            app_path_index: HashMap::new(),
            port_rules: HashMap::new(),
            ip_rules: HashMap::new(),
            service_rules: HashMap::new(),
            next_id: AtomicU64::new(1),
            config_path: path,
        };

        if store.config_path.exists() {
            let _ = store.load();
        } else {
            store.init_defaults();
            let _ = store.save();
        }

        store
    }

    pub fn compute_file_sha256<P: AsRef<Path>>(path: P) -> Option<String> {
        let mut file = File::open(path).ok()?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 262_144];
        loop {
            let count = file.read(&mut buffer).ok()?;
            if count == 0 { break; }
            hasher.update(&buffer[..count]);
        }
        Some(format!("{:x}", hasher.finalize()))
    }

    /// Calcula el SHA-256 usando caché global validada por `(tamaño, mtime)`.
    pub fn compute_file_sha256_cached(path: &str) -> Option<String> {
        let clean = Self::normalize_exe_path(path);
        if clean.is_empty() {
            return None;
        }
        let meta = fs::metadata(path).ok()?;
        let len = meta.len();
        let mtime = meta.modified().ok();
        {
            let cache = GLOBAL_SHA256_CACHE.lock();
            if let Some((prev_len, prev_mtime, prev_sha)) = cache.get(&clean) {
                if *prev_len == len && *prev_mtime == mtime && !prev_sha.is_empty() {
                    return Some(prev_sha.clone());
                }
            }
        }
        let sha = Self::compute_file_sha256(path)?;
        let mut cache = GLOBAL_SHA256_CACHE.lock();
        if cache.len() >= 1024 {
            cache.clear();
        }
        cache.insert(clean, (len, mtime, sha.clone()));
        Some(sha)
    }

    /// Devuelve el SHA-256 inmediatamente desde caché si `(tamaño, mtime)` coincide,
    /// o lo calcula síncronamente SOLO si el binario no excede `max_sync_bytes` (ej. 8 MB).
    /// Para binarios grandes sin caché retorna `None` en O(1) para jamás congelar locks IPC/WFP.
    pub fn compute_file_sha256_fast_or_cached(path: &str, max_sync_bytes: u64) -> Option<String> {
        let clean = Self::normalize_exe_path(path);
        if clean.is_empty() {
            return None;
        }
        let meta = fs::metadata(path).ok()?;
        let len = meta.len();
        let mtime = meta.modified().ok();
        {
            let cache = GLOBAL_SHA256_CACHE.lock();
            if let Some((prev_len, prev_mtime, prev_sha)) = cache.get(&clean) {
                if *prev_len == len && *prev_mtime == mtime && !prev_sha.is_empty() {
                    return Some(prev_sha.clone());
                }
            }
        }
        if len > max_sync_bytes {
            return None;
        }
        let sha = Self::compute_file_sha256(path)?;
        let mut cache = GLOBAL_SHA256_CACHE.lock();
        if cache.len() >= 1024 {
            cache.clear();
        }
        cache.insert(clean, (len, mtime, sha.clone()));
        Some(sha)
    }

    pub fn verify_integrity(path: &str, expected_hash: &str) -> bool {
        if let Some(current) = Self::compute_file_sha256_cached(path) {
            current.eq_ignore_ascii_case(expected_hash)
        } else {
            false
        }
    }

    fn init_defaults(&mut self) {
        self.add_port_rule(PortRule {
            id: 0,
            port_start: 0,
            port_end: 0,
            protocol: NetProtocol::Icmp,
            direction: RuleDirection::Both,
            action: RuleAction::Allow,
            description: "Protocolo ICMP (Ping, Diagnóstico y PMTU Discovery)".to_string(),
            enabled: true,
            hit_count: 0,
            wfp_filter_id: None,
        });

        self.add_port_rule(PortRule {
            id: 0,
            port_start: 67,
            port_end: 68,
            protocol: NetProtocol::Udp,
            direction: RuleDirection::Both,
            action: RuleAction::Allow,
            description: "Configuración Dinámica de Red DHCP (UDP 67-68)".to_string(),
            enabled: true,
            hit_count: 0,
            wfp_filter_id: None,
        });

        self.add_port_rule(PortRule {
            id: 0,
            port_start: 123,
            port_end: 123,
            protocol: NetProtocol::Udp,
            direction: RuleDirection::Outbound,
            action: RuleAction::Allow,
            description: "Sincronización de Tiempo de Red NTP (UDP 123)".to_string(),
            enabled: true,
            hit_count: 0,
            wfp_filter_id: None,
        });

        self.add_port_rule(PortRule {
            id: 0,
            port_start: 53,
            port_end: 53,
            protocol: NetProtocol::Udp,
            direction: RuleDirection::Outbound,
            action: RuleAction::Allow,
            description: "Consultas DNS estándar (UDP 53)".to_string(),
            enabled: true,
            hit_count: 0,
            wfp_filter_id: None,
        });

        self.add_port_rule(PortRule {
            id: 0,
            port_start: 80,
            port_end: 80,
            protocol: NetProtocol::Tcp,
            direction: RuleDirection::Outbound,
            action: RuleAction::Allow,
            description: "Navegación Web HTTP (TCP 80)".to_string(),
            enabled: true,
            hit_count: 0,
            wfp_filter_id: None,
        });

        self.add_port_rule(PortRule {
            id: 0,
            port_start: 443,
            port_end: 443,
            protocol: NetProtocol::Tcp,
            direction: RuleDirection::Outbound,
            action: RuleAction::Allow,
            description: "Navegación Segura HTTPS (TCP 443)".to_string(),
            enabled: true,
            hit_count: 0,
            wfp_filter_id: None,
        });

        self.add_port_rule(PortRule {
            id: 0,
            port_start: 853,
            port_end: 853,
            protocol: NetProtocol::Tcp,
            direction: RuleDirection::Outbound,
            action: RuleAction::Block,
            description: "Bloqueo de evasión DNS sobre TLS (TCP 853)".to_string(),
            enabled: true,
            hit_count: 0,
            wfp_filter_id: None,
        });

        self.add_port_rule(PortRule {
            id: 0,
            port_start: 445,
            port_end: 445,
            protocol: NetProtocol::Tcp,
            direction: RuleDirection::Inbound,
            action: RuleAction::Block,
            description: "Bloqueo SMB Inbound (TCP 445)".to_string(),
            enabled: true,
            hit_count: 0,
            wfp_filter_id: None,
        });

        self.add_port_rule(PortRule {
            id: 0,
            port_start: 135,
            port_end: 139,
            protocol: NetProtocol::Tcp,
            direction: RuleDirection::Inbound,
            action: RuleAction::Block,
            description: "Bloqueo NetBIOS/RPC Inbound (TCP 135-139)".to_string(),
            enabled: true,
            hit_count: 0,
            wfp_filter_id: None,
        });
    }

    pub fn load(&mut self) -> Result<()> {
        let content = fs::read_to_string(&self.config_path)
            .with_context(|| format!("No se pudo leer archivo de reglas {:?}", self.config_path))?;
        let config: RuleConfig = serde_json::from_str(&content)?;

        let mut max_id = 0u64;
        self.app_rules.clear();
        self.app_path_index.clear();
        for mut rule in config.app_rules {
            if rule.id > max_id { max_id = rule.id; }
            let exe_name = std::path::Path::new(&rule.exe_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&rule.name);
            // Blindaje de integridad: procesos troncales de Windows jamás pueden cargarse con Block
            if rule.action == RuleAction::Block && crate::net_monitor::NetMonitor::is_system_exempt_process(exe_name) {
                rule.action = RuleAction::Allow;
                rule.wfp_filter_id = None;
            }
            let norm_path = Self::normalize_exe_path(&rule.exe_path);
            self.app_path_index.insert(norm_path, rule.id);
            self.app_rules.insert(rule.id, rule);
        }

        self.port_rules.clear();
        for rule in config.port_rules {
            if rule.id > max_id { max_id = rule.id; }
            self.port_rules.insert(rule.id, rule);
        }

        self.ip_rules.clear();
        for rule in config.ip_rules {
            if rule.id > max_id { max_id = rule.id; }
            self.ip_rules.insert(rule.id, rule);
        }

        self.service_rules.clear();
        for rule in config.service_rules {
            if rule.id > max_id { max_id = rule.id; }
            self.service_rules.insert(rule.id, rule);
        }

        self.next_id.store(max_id + 1, Ordering::SeqCst);
        Ok(())
    }

    pub fn save(&self) -> Result<()> {
        if let Some(parent) = self.config_path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        let config = RuleConfig {
            app_rules: self.app_rules.values().cloned().collect(),
            port_rules: self.port_rules.values().cloned().collect(),
            ip_rules: self.ip_rules.values().cloned().collect(),
            service_rules: self.service_rules.values().cloned().collect(),
        };

        let json = serde_json::to_string_pretty(&config)?;
        fs::write(&self.config_path, json)
            .with_context(|| format!("Error al escribir archivo de reglas {:?}", self.config_path))?;
        Ok(())
    }

    /// Añade o actualiza una regla de aplicación deduplicando por `exe_path`.
    /// Si ya existía una regla para esa ruta, se actualiza en el mismo ID y se retorna
    /// una tupla `(rule_id, Option<superseded_wfp_filter_id>)` para que el daemon/WFP
    /// limpie el filtro viejo y evite filtros huérfanos en el kernel.
    pub fn add_app_rule(&mut self, mut rule: AppRule) -> (u64, Option<u64>) {
        let exe_name = std::path::Path::new(&rule.exe_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&rule.name)
            .to_string();
        if rule.action == RuleAction::Block && crate::net_monitor::NetMonitor::is_system_exempt_process(&exe_name) {
            rule.action = RuleAction::Allow;
        }
        if rule.sha256_hash.is_none() {
            rule.sha256_hash = Self::compute_file_sha256_fast_or_cached(&rule.exe_path, FAST_SHA256_MAX_BYTES);
        }

        let clean_path = Self::normalize_exe_path(&rule.exe_path);
        let mut superseded_wfp_fid = None;

        // Buscar O(1) si ya existía una regla para esta ruta exacta normalizada
        let existing_id = self.app_path_index.get(&clean_path).copied().or_else(|| {
            self.app_rules.iter().find_map(|(id, r)| {
                if Self::normalize_exe_path(&r.exe_path) == clean_path {
                    Some(*id)
                } else {
                    None
                }
            })
        });

        let id = if let Some(old_id) = existing_id {
            if let Some(old_rule) = self.app_rules.get(&old_id) {
                // Si el filtro WFP nuevo difiere del anterior, guardamos el viejo para que sea eliminado
                if old_rule.wfp_filter_id != rule.wfp_filter_id {
                    superseded_wfp_fid = old_rule.wfp_filter_id;
                }
            }
            rule.id = old_id;
            old_id
        } else {
            if rule.id == 0 {
                rule.id = self.next_id.fetch_add(1, Ordering::SeqCst);
            }
            rule.id
        };

        self.app_path_index.insert(clean_path, id);
        self.app_rules.insert(id, rule);
        let _ = self.save();
        (id, superseded_wfp_fid)
    }

    pub fn get_app_rule_by_id(&self, id: u64) -> Option<&AppRule> {
        self.app_rules.get(&id)
    }

    /// Busca una regla de aplicación exactamente por ruta normalizada (O(1)), sin herencia de suite ni por nombre.
    pub fn find_app_rule_exact(&self, exe_path: &str) -> Option<&AppRule> {
        let clean = Self::normalize_exe_path(exe_path);
        self.app_path_index
            .get(&clean)
            .and_then(|id| self.app_rules.get(id))
    }

    /// Actualiza únicamente el `wfp_filter_id` de una regla existente en memoria y disco
    /// sin re-hashear ni alterar `created_at`.
    pub fn set_app_rule_wfp_filter_id(&mut self, id: u64, wfp_filter_id: Option<u64>) -> bool {
        if let Some(rule) = self.app_rules.get_mut(&id) {
            if rule.wfp_filter_id != wfp_filter_id {
                rule.wfp_filter_id = wfp_filter_id;
                let _ = self.save();
            }
            true
        } else {
            false
        }
    }

    pub fn normalize_exe_path(p: &str) -> String {
        let clean = p.trim().trim_matches('"').to_lowercase().replace('/', "\\");
        if let Some(stripped) = clean.strip_prefix(r"\\?\") {
            stripped.to_string()
        } else {
            clean
        }
    }

    /// Busca si un binario pertenece al árbol de instalación de una aplicación que ya posee regla (Suite / App Bundle).
    /// Por ejemplo, subprocesos internos de Antigravity (language_server.exe) o LM Studio (node.exe, lms.exe).
    pub fn find_app_suite_rule(&self, exe_path: &str) -> Option<&AppRule> {
        let clean = Self::normalize_exe_path(exe_path);
        self.find_app_suite_rule_clean(&clean)
    }

    fn find_app_suite_rule_clean(&self, clean: &str) -> Option<&AppRule> {

        // Caso especial: Instaladores dinámicos de navegadores (ej. Opera) que descomprimen en %TEMP%
        let is_opera_target = clean.contains("opera") && (
            clean.contains("setup") || clean.contains("install") || clean.contains(r"\temp\") || clean.contains(r"\programs\opera")
        );
        if is_opera_target {
            if let Some(rule) = self.app_rules.values().find(|r| {
                if !r.enabled { return false; }
                let r_clean = Self::normalize_exe_path(&r.exe_path);
                r_clean.contains("opera") && (r_clean.contains("setup") || r.name.to_lowercase().contains("opera"))
            }) {
                return Some(rule);
            }
        }

        // Caso especial: LM Studio y sus binarios CLI/helpers en %USERPROFILE%\.lmstudio\ o AppData\Roaming\LM Studio
        if clean.contains(r"\.lmstudio\") || clean.contains(r"\lm studio\") {
            if let Some(rule) = self.app_rules.values().find(|r| {
                if !r.enabled { return false; }
                let r_clean = Self::normalize_exe_path(&r.exe_path);
                r_clean.ends_with(r"\lm studio.exe") || r.name.eq_ignore_ascii_case("lm studio.exe")
            }) {
                return Some(rule);
            }
        }

        // Raíces genéricas que NUNCA deben heredar reglas a ciegas
        let generic_roots = [
            r"c:\windows",
            r"c:\program files",
            r"c:\program files (x86)",
            r"c:\users",
            r"c:\programdata",
            r"c:\temp",
        ];

        for rule in self.app_rules.values() {
            if !rule.enabled {
                continue;
            }
            let rule_clean = Self::normalize_exe_path(&rule.exe_path);
            if let Some(parent) = std::path::Path::new(&rule_clean).parent() {
                let parent_str = parent.to_string_lossy().to_lowercase();

                // Descartar raíces genéricas, todo el árbol C:\Windows\* o carpetas de usuario/descargas/escritorio
                let is_generic = parent_str.starts_with(r"c:\windows")
                    || generic_roots.contains(&parent_str.as_str())
                    || parent_str.ends_with(r"\downloads")
                    || parent_str.ends_with(r"\descargas")
                    || parent_str.ends_with(r"\desktop")
                    || parent_str.ends_with(r"\escritorio")
                    || parent_str.ends_with(r"\appdata")
                    || parent_str.ends_with(r"\appdata\local")
                    || parent_str.ends_with(r"\appdata\roaming")
                    || parent_str.ends_with(r"\appdata\local\programs")
                    || parent_str.ends_with(r"\temp")
                    || parent_str.ends_with(r"\tmp");

                if is_generic || parent_str.len() < 10 {
                    continue;
                }

                let parent_with_sep = if parent_str.ends_with('\\') {
                    parent_str
                } else {
                    format!("{}\\", parent_str)
                };

                if clean.starts_with(&parent_with_sep) {
                    return Some(rule);
                }
            }
        }
        None
    }

    /// Actualiza únicamente el `sha256_hash` de una regla existente (usado por hashing asíncrono en segundo plano)
    /// sin modificar `wfp_filter_id`, `action` ni `created_at`.
    pub fn set_app_rule_sha256(&mut self, exe_path: &str, sha256: String) -> bool {
        let clean = Self::normalize_exe_path(exe_path);
        let found_id = self.app_path_index.get(&clean).copied().or_else(|| {
            self.app_rules.iter().find_map(|(id, r)| {
                if Self::normalize_exe_path(&r.exe_path) == clean {
                    Some(*id)
                } else {
                    None
                }
            })
        });
        if let Some(id) = found_id {
            if let Some(rule) = self.app_rules.get_mut(&id) {
                if rule.sha256_hash.as_deref() != Some(sha256.as_str()) {
                    rule.sha256_hash = Some(sha256);
                    let _ = self.save();
                }
                return true;
            }
        }
        false
    }

    pub fn find_app_rule_by_path(&self, exe_path: &str) -> Option<&AppRule> {
        self.find_app_rule_internal(exe_path, false)
    }

    /// Variante no bloqueante para hot-paths de eventos WFP (0ms): nunca lee archivos >8MB en disco
    /// mientras sostiene el read-lock de `RuleStore`.
    pub fn find_app_rule_fast(&self, exe_path: &str) -> Option<&AppRule> {
        self.find_app_rule_internal(exe_path, true)
    }

    fn find_app_rule_internal(&self, exe_path: &str, fast_only: bool) -> Option<&AppRule> {
        let clean = Self::normalize_exe_path(exe_path);

        // Primera pasada O(1): match exacto por ruta completa normalizada (máxima confianza)
        if let Some(&rule_id) = self.app_path_index.get(&clean) {
            if let Some(rule) = self.app_rules.get(&rule_id) {
                if rule.enabled {
                    return Some(rule);
                }
            }
        }

        // Segunda pasada: coincidencia por suite / árbol de directorio de aplicación instalada
        // Si una aplicación madre (ej. Antigravity.exe o LM Studio.exe) está permitida/bloqueada,
        // sus subprocesos internos ubicados dentro de su carpeta de instalación heredan automáticamente la regla.
        if let Some(suite_rule) = self.find_app_suite_rule_clean(&clean) {
            return Some(suite_rule);
        }

        let file_name = std::path::Path::new(&clean)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&clean);

        // Tercera pasada: coincidencia por nombre de archivo para binarios que se hayan movido
        // o ejecutado desde otra ruta.
        // SEGURIDAD: Para reglas de PERMISO (Allow), se exige que el binario posea
        // un hash SHA-256 verificado que coincida exactamente con la regla. Esto previene
        // que binarios no autorizados en directorios temporales (ej. C:\Temp\chrome.exe)
        // hereden permisos de aplicaciones legítimas o evadan las alertas interactivas.
        self.app_rules.values().find(|r| {
            if !r.enabled {
                return false;
            }
            let r_file_name = std::path::Path::new(r.exe_path.trim())
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(r.exe_path.trim());

            if !r_file_name.eq_ignore_ascii_case(file_name) {
                return false;
            }

            match r.action {
                RuleAction::Allow => {
                    if let Some(expected_hash) = &r.sha256_hash {
                        if fast_only {
                            Self::compute_file_sha256_fast_or_cached(exe_path, FAST_SHA256_MAX_BYTES)
                                .is_some_and(|cur| cur.eq_ignore_ascii_case(expected_hash))
                        } else {
                            Self::verify_integrity(exe_path, expected_hash)
                        }
                    } else {
                        false
                    }
                }
                RuleAction::Block => true,
                RuleAction::Ask => false,
            }
        })
    }

    pub fn delete_app_rule(&mut self, id: u64) -> Option<AppRule> {
        let removed = self.app_rules.remove(&id);
        if let Some(ref rule) = removed {
            let norm = Self::normalize_exe_path(&rule.exe_path);
            if self.app_path_index.get(&norm) == Some(&id) {
                self.app_path_index.remove(&norm);
            }
            let _ = self.save();
        }
        removed
    }

    /// Actualiza el hash SHA-256 de una aplicación existente computando el hash fresco desde disco.
    pub fn update_app_hash(&mut self, exe_path: &str) -> Option<String> {
        let clean = Self::normalize_exe_path(exe_path);
        let new_hash = Self::compute_file_sha256(exe_path)?;
        
        let found_id = self.app_path_index.get(&clean).copied().or_else(|| {
            self.app_rules.iter().find_map(|(id, r)| {
                if Self::normalize_exe_path(&r.exe_path) == clean {
                    Some(*id)
                } else {
                    None
                }
            })
        });

        if let Some(id) = found_id {
            if let Some(rule) = self.app_rules.get_mut(&id) {
                rule.sha256_hash = Some(new_hash.clone());
                let _ = self.save();
                return Some(new_hash);
            }
        }
        None
    }

    pub fn add_port_rule(&mut self, mut rule: PortRule) -> u64 {
        if rule.id == 0 {
            rule.id = self.next_id.fetch_add(1, Ordering::SeqCst);
        }
        let id = rule.id;
        self.port_rules.insert(id, rule);
        let _ = self.save();
        id
    }

    pub fn find_matching_port_rule(&self, port: u16, protocol: &str) -> Option<&PortRule> {
        let proto = if protocol.eq_ignore_ascii_case("TCP") || protocol.eq_ignore_ascii_case("TCP6") {
            NetProtocol::Tcp
        } else if protocol.eq_ignore_ascii_case("UDP") || protocol.eq_ignore_ascii_case("UDP6") {
            NetProtocol::Udp
        } else if protocol.eq_ignore_ascii_case("ICMP") || protocol.eq_ignore_ascii_case("ICMP6") {
            NetProtocol::Icmp
        } else {
            NetProtocol::Any
        };

        self.port_rules.values().find(|r| {
            if !r.enabled {
                return false;
            }
            let proto_match = r.protocol == NetProtocol::Any || r.protocol == proto;
            let port_match = if r.protocol == NetProtocol::Icmp || proto == NetProtocol::Icmp {
                true
            } else {
                port >= r.port_start && port <= r.port_end
            };
            proto_match && port_match
        })
    }

    pub fn delete_port_rule(&mut self, id: u64) -> Option<PortRule> {
        let removed = self.port_rules.remove(&id);
        if removed.is_some() {
            let _ = self.save();
        }
        removed
    }

    pub fn add_ip_rule(&mut self, mut rule: IpRule) -> u64 {
        if rule.id == 0 {
            rule.id = self.next_id.fetch_add(1, Ordering::SeqCst);
        }
        let id = rule.id;
        self.ip_rules.insert(id, rule);
        let _ = self.save();
        id
    }

    pub fn delete_ip_rule(&mut self, id: u64) -> Option<IpRule> {
        let removed = self.ip_rules.remove(&id);
        if removed.is_some() {
            let _ = self.save();
        }
        removed
    }

    pub fn add_service_rule(&mut self, mut rule: ServiceRule) -> u64 {
        if rule.id == 0 {
            rule.id = self.next_id.fetch_add(1, Ordering::SeqCst);
        }
        let id = rule.id;
        self.service_rules.insert(id, rule);
        let _ = self.save();
        id
    }

    pub fn delete_service_rule(&mut self, id: u64) -> bool {
        let removed = self.service_rules.remove(&id).is_some();
        if removed {
            let _ = self.save();
        }
        removed
    }

    pub fn has_expired_rules(&self) -> bool {
        let now = Utc::now();
        self.app_rules
            .values()
            .any(|r| r.is_temporary && r.expires_at.is_some_and(|exp| now >= exp))
    }

    pub fn check_expired_rules(&mut self) -> Vec<AppRule> {
        let now = Utc::now();
        let expired_ids: Vec<u64> = self
            .app_rules
            .values()
            .filter(|r| r.is_temporary && r.expires_at.is_some_and(|exp| now >= exp))
            .map(|r| r.id)
            .collect();

        let mut expired_rules = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            if let Some(rule) = self.app_rules.remove(&id) {
                let norm = Self::normalize_exe_path(&rule.exe_path);
                if self.app_path_index.get(&norm) == Some(&id) {
                    self.app_path_index.remove(&norm);
                }
                expired_rules.push(rule);
            }
        }

        if !expired_rules.is_empty() {
            let _ = self.save();
        }

        expired_rules
    }

    pub fn get_all_rules(&self) -> (Vec<AppRule>, Vec<PortRule>, Vec<IpRule>, Vec<ServiceRule>) {
        (
            self.app_rules.values().cloned().collect(),
            self.port_rules.values().cloned().collect(),
            self.ip_rules.values().cloned().collect(),
            self.service_rules.values().cloned().collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rule_store_temporary_expiration() {
        let temp_dir = std::env::temp_dir().join(format!("firewallx_test_{}.json", Utc::now().timestamp_nanos_opt().unwrap_or(0)));
        let mut store = RuleStore::new(&temp_dir);

        let past_time = Utc::now() - chrono::Duration::seconds(10);
        let (id, _) = store.add_app_rule(AppRule {
            id: 0,
            name: "TempApp.exe".to_string(),
            exe_path: r"C:\Temp\TempApp.exe".to_string(),
            sha256_hash: None,
            action: RuleAction::Allow,
            direction: RuleDirection::Both,
            is_temporary: true,
            expires_at: Some(past_time),
            service_sid: None,
            enabled: true,
            hit_count: 0,
            created_at: Utc::now(),
            wfp_filter_id: None,
            origin: firewallx_ipc::AppOrigin::ExplicitRule,
            inherited_port: None,
            vpn_only: false,
        });

        assert_eq!(store.app_rules.len(), 1);
        let expired = store.check_expired_rules();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].id, id);
        assert_eq!(store.app_rules.len(), 0);

        let _ = fs::remove_file(temp_dir);
    }

    #[test]
    fn test_app_suite_inheritance_and_sync() {
        let temp_dir = std::env::temp_dir().join(format!("firewallx_suite_test_{}.json", Utc::now().timestamp_nanos_opt().unwrap_or(0)));
        let mut store = RuleStore::new(&temp_dir);

        // Regla para suite de LM Studio
        let _ = store.add_app_rule(AppRule {
            id: 0,
            name: "LM Studio.exe".to_string(),
            exe_path: r"C:\Program Files\LM Studio\LM Studio.exe".to_string(),
            sha256_hash: None,
            action: RuleAction::Allow,
            direction: RuleDirection::Both,
            is_temporary: false,
            expires_at: None,
            service_sid: None,
            enabled: true,
            hit_count: 0,
            created_at: Utc::now(),
            wfp_filter_id: Some(100),
            origin: firewallx_ipc::AppOrigin::ExplicitRule,
            inherited_port: None,
            vpn_only: false,
        });

        // 1. Subproceso dentro de la suite hereda Allow
        let helper = r"C:\Program Files\LM Studio\resources\app\.webpack\lms.exe";
        let matched = store.find_app_rule_by_path(helper);
        assert!(matched.is_some(), "Subproceso de LM Studio debe heredar la regla de suite");
        assert_eq!(matched.unwrap().name, "LM Studio.exe");

        // 2. Archivo en descargas NO debe heredar regla de suite de otro instalador
        let _ = store.add_app_rule(AppRule {
            id: 0,
            name: "OperaSetup.exe".to_string(),
            exe_path: r"D:\PERFILWIN\DESCARGAS\OperaSetup.exe".to_string(),
            sha256_hash: None,
            action: RuleAction::Allow,
            direction: RuleDirection::Both,
            is_temporary: false,
            expires_at: None,
            service_sid: None,
            enabled: true,
            hit_count: 0,
            created_at: Utc::now(),
            wfp_filter_id: Some(200),
            origin: firewallx_ipc::AppOrigin::ExplicitRule,
            inherited_port: None,
            vpn_only: false,
        });

        let random_download = r"D:\PERFILWIN\DESCARGAS\random_file.exe";
        assert!(store.find_app_suite_rule(random_download).is_none(), "Carpeta de descargas no debe actuar como suite para binarios no relacionados");

        // 3. Sub-instalador de Opera en temp hereda regla
        let opera_temp = r"C:\Users\JDK\AppData\Local\Temp\Opera_Installer_Sub.exe";
        assert!(store.find_app_suite_rule(opera_temp).is_some(), "Instalador temporal de Opera debe heredar regla");

        // 4. CLI de LM Studio en %USERPROFILE%\.lmstudio\bin\lms.exe hereda regla de LM Studio
        let lms_user_bin = r"C:\Users\JDK\.lmstudio\bin\lms.exe";
        assert!(store.find_app_suite_rule(lms_user_bin).is_some(), "Binario .lmstudio debe heredar regla de LM Studio");

        // 5. C:\Windows\System32 jamás debe actuar como suite heredable para otros ejecutables del sistema
        let _ = store.add_app_rule(AppRule {
            id: 0,
            name: "curl.exe".to_string(),
            exe_path: r"C:\Windows\System32\curl.exe".to_string(),
            sha256_hash: None,
            action: RuleAction::Allow,
            direction: RuleDirection::Both,
            is_temporary: false,
            expires_at: None,
            service_sid: None,
            enabled: true,
            hit_count: 0,
            created_at: Utc::now(),
            wfp_filter_id: Some(300),
            origin: firewallx_ipc::AppOrigin::ExplicitRule,
            inherited_port: None,
            vpn_only: false,
        });
        assert!(store.find_app_suite_rule(r"C:\Windows\System32\notepad.exe").is_none(), "C:\\Windows\\System32 nunca debe heredar reglas como suite");

        let _ = fs::remove_file(temp_dir);
    }

    #[test]
    fn test_path_spoofing_prevention() {
        let temp_dir = std::env::temp_dir().join(format!("firewallx_spoof_test_{}.json", Utc::now().timestamp_nanos_opt().unwrap_or(0)));
        let mut store = RuleStore::new(&temp_dir);

        // Regla Allow para app en C:\Program Files\App\app.exe sin hash o con hash esperado
        let _ = store.add_app_rule(AppRule {
            id: 0,
            name: "app.exe".to_string(),
            exe_path: r"C:\Program Files\App\app.exe".to_string(),
            sha256_hash: Some("abcdef1234567890".to_string()),
            action: RuleAction::Allow,
            direction: RuleDirection::Both,
            is_temporary: false,
            expires_at: None,
            service_sid: None,
            enabled: true,
            hit_count: 0,
            created_at: Utc::now(),
            wfp_filter_id: None,
            origin: firewallx_ipc::AppOrigin::ExplicitRule,
            inherited_port: None,
            vpn_only: false,
        });

        // 1. Coincidencia exacta de ruta debe funcionar
        assert!(store.find_app_rule_by_path(r"C:\Program Files\App\app.exe").is_some());

        // 2. Intento de suplantación desde C:\Temp\app.exe (archivo inexistente o hash distinto) NO debe coincidir
        assert!(store.find_app_rule_by_path(r"C:\Temp\app.exe").is_none());

        // 3. Si la regla fuera de bloqueo (Block), debe bloquear también por nombre
        let _ = store.add_app_rule(AppRule {
            id: 0,
            name: "malware.exe".to_string(),
            exe_path: r"C:\Known\malware.exe".to_string(),
            sha256_hash: None,
            action: RuleAction::Block,
            direction: RuleDirection::Both,
            is_temporary: false,
            expires_at: None,
            service_sid: None,
            enabled: true,
            hit_count: 0,
            created_at: Utc::now(),
            wfp_filter_id: None,
            origin: firewallx_ipc::AppOrigin::ExplicitRule,
            inherited_port: None,
            vpn_only: false,
        });
        assert!(store.find_app_rule_by_path(r"C:\AnyOtherPath\malware.exe").is_some());

        let _ = fs::remove_file(temp_dir);
    }

    #[test]
    fn test_find_matching_port_rule() {
        let temp_dir = std::env::temp_dir().join(format!("firewallx_port_match_test_{}.json", Utc::now().timestamp_nanos_opt().unwrap_or(0)));
        let store = RuleStore::new(&temp_dir);

        // Por defecto, init_defaults añade TCP 80, TCP 443, UDP 53 e ICMP como Allow
        assert!(store.find_matching_port_rule(80, "TCP").is_some());
        assert!(store.find_matching_port_rule(443, "TCP").is_some());
        assert!(store.find_matching_port_rule(53, "UDP").is_some());
        assert!(store.find_matching_port_rule(0, "ICMP").is_some());
        assert!(store.find_matching_port_rule(0, "ICMP6").is_some());

        // Puerto no registrado
        assert!(store.find_matching_port_rule(8080, "TCP").is_none());
        assert!(store.find_matching_port_rule(80, "UDP").is_none());

        let _ = fs::remove_file(temp_dir);
    }

    #[test]
    fn test_wfp_icmp_and_port_permit_engine() {
        use crate::wfp::WfpEngine;
        let wfp = WfpEngine::new().expect("WfpEngine::new should succeed");
        
        // Verificar que los métodos de API de ICMP y Port Permit corran sin pánico
        let icmp_res = wfp.add_core_protocol_permits();
        assert!(icmp_res.is_ok(), "add_core_protocol_permits must succeed");

        let port_permit_res = wfp.add_port_permit_filter(443, NetProtocol::Tcp, RuleDirection::Outbound);
        assert!(port_permit_res.is_ok(), "add_port_permit_filter must succeed");

        let port_range_res = wfp.add_port_range_permit_filter(67, 68, NetProtocol::Udp, RuleDirection::Both);
        assert!(port_range_res.is_ok(), "add_port_range_permit_filter must succeed");
    }

    #[test]
    fn test_settings_persistence_and_telemetry_cleanup() {
        let temp_dir = std::env::temp_dir().join(format!("firewallx_settings_test_{}", Utc::now().timestamp_nanos_opt().unwrap_or(0)));
        let _ = fs::create_dir_all(&temp_dir);

        {
            let engine = crate::CoreEngine::new(temp_dir.clone()).expect("CoreEngine init");
            engine.set_firewall_mode(firewallx_ipc::FirewallMode::WhitelistStrict).expect("set mode");
            engine.set_silent_mode(true);
            engine.telemetry.write().set_profile(firewallx_telemetry::TelemetryProfile::Off);
            engine.wfp.apply_telemetry_blocks(&engine.telemetry.read());
            engine.save_settings();
        }

        // Al reabrir desde el mismo directorio, debe restaurar WhitelistStrict, Off y silent_mode = true
        {
            let engine2 = crate::CoreEngine::new(temp_dir.clone()).expect("CoreEngine reload");
            assert_eq!(*engine2.mode.read(), firewallx_ipc::FirewallMode::WhitelistStrict);
            assert_eq!(engine2.telemetry.read().profile, firewallx_telemetry::TelemetryProfile::Off);
            assert!(engine2.silent_mode_active.load(Ordering::SeqCst));
        }

        let _ = fs::remove_dir_all(temp_dir);
    }
}
