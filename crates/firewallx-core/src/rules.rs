use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Digest};
use firewallx_ipc::{AppRule, PortRule, IpRule, ServiceRule, RuleAction, RuleDirection, NetProtocol};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleConfig {
    pub app_rules: Vec<AppRule>,
    pub port_rules: Vec<PortRule>,
    pub ip_rules: Vec<IpRule>,
    pub service_rules: Vec<ServiceRule>,
}

pub struct RuleStore {
    app_rules: HashMap<u64, AppRule>,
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
        let mut buffer = [0u8; 8192];
        loop {
            let count = file.read(&mut buffer).ok()?;
            if count == 0 { break; }
            hasher.update(&buffer[..count]);
        }
        Some(format!("{:x}", hasher.finalize()))
    }

    pub fn verify_integrity(path: &str, expected_hash: &str) -> bool {
        if let Some(current) = Self::compute_file_sha256(path) {
            current.eq_ignore_ascii_case(expected_hash)
        } else {
            false
        }
    }

    fn init_defaults(&mut self) {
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
        for rule in config.app_rules {
            if rule.id > max_id { max_id = rule.id; }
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
        if rule.sha256_hash.is_none() {
            rule.sha256_hash = Self::compute_file_sha256(&rule.exe_path);
        }

        let clean_path = rule.exe_path.trim().to_lowercase();
        let mut superseded_wfp_fid = None;

        // Buscar si ya existía una regla para esta ruta exacta
        let existing_id = self.app_rules.iter().find_map(|(id, r)| {
            if r.exe_path.trim().to_lowercase() == clean_path {
                Some(*id)
            } else {
                None
            }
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

        self.app_rules.insert(id, rule);
        let _ = self.save();
        (id, superseded_wfp_fid)
    }

    pub fn normalize_exe_path(p: &str) -> String {
        let clean = p.trim().to_lowercase().replace('/', "\\");
        if let Some(stripped) = clean.strip_prefix(r"\\?\") {
            stripped.to_string()
        } else {
            clean
        }
    }

    pub fn find_app_rule_by_path(&self, exe_path: &str) -> Option<&AppRule> {
        let clean = Self::normalize_exe_path(exe_path);
        let file_name = std::path::Path::new(&clean)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&clean);

        // Primera pasada: match exacto por ruta completa normalizada (máxima confianza)
        if let Some(rule) = self.app_rules.values().find(|r| {
            r.enabled && Self::normalize_exe_path(&r.exe_path) == clean
        }) {
            return Some(rule);
        }

        // Segunda pasada: coincidencia por nombre de archivo para binarios que se hayan movido
        // o ejecutado desde otra ruta.
        // SEGURIDAD: Para reglas de PERMISO (Allow), se exige que el binario posea
        // un hash SHA-256 verificado que coincida exactamente con la regla. Esto previene
        // que binarios no autorizados en directorios temporales (ej. C:\Temp\chrome.exe)
        // hereden permisos de aplicaciones legítimas o evadan las alertas interactivas.
        self.app_rules.values().find(|r| {
            if !r.enabled {
                return false;
            }
            let r_clean = r.exe_path.trim().to_lowercase();
            let r_file_name = std::path::Path::new(&r_clean)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&r_clean);

            if r_file_name != file_name {
                return false;
            }

            match r.action {
                RuleAction::Allow => {
                    if let Some(expected_hash) = &r.sha256_hash {
                        Self::verify_integrity(exe_path, expected_hash)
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
        if removed.is_some() {
            let _ = self.save();
        }
        removed
    }

    /// Actualiza el hash SHA-256 de una aplicación existente computando el hash fresco desde disco.
    pub fn update_app_hash(&mut self, exe_path: &str) -> Option<String> {
        let clean = exe_path.trim().to_lowercase();
        let new_hash = Self::compute_file_sha256(exe_path)?;
        
        let found_id = self.app_rules.iter().find_map(|(id, r)| {
            if r.exe_path.trim().to_lowercase() == clean {
                Some(*id)
            } else {
                None
            }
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
        let proto = match protocol.to_uppercase().as_str() {
            "TCP" => NetProtocol::Tcp,
            "UDP" => NetProtocol::Udp,
            "ICMP" => NetProtocol::Icmp,
            _ => NetProtocol::Any,
        };

        self.port_rules.values().find(|r| {
            if !r.enabled {
                return false;
            }
            let proto_match = r.protocol == NetProtocol::Any || r.protocol == proto;
            let port_match = port >= r.port_start && port <= r.port_end;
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

    pub fn check_expired_rules(&mut self) -> Vec<AppRule> {
        let now = Utc::now();
        let mut expired_ids = Vec::new();
        let mut expired_rules = Vec::new();

        for rule in self.app_rules.values() {
            if rule.is_temporary {
                if let Some(expires_at) = rule.expires_at {
                    if now >= expires_at {
                        expired_ids.push(rule.id);
                        expired_rules.push(rule.clone());
                    }
                }
            }
        }

        for id in expired_ids {
            self.app_rules.remove(&id);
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

        // Por defecto, init_defaults añade TCP 80, TCP 443 y UDP 53 como Allow
        assert!(store.find_matching_port_rule(80, "TCP").is_some());
        assert!(store.find_matching_port_rule(443, "TCP").is_some());
        assert!(store.find_matching_port_rule(53, "UDP").is_some());

        // Puerto no registrado
        assert!(store.find_matching_port_rule(8080, "TCP").is_none());
        assert!(store.find_matching_port_rule(80, "UDP").is_none());

        let _ = fs::remove_file(temp_dir);
    }
}
