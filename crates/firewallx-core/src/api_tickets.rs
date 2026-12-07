use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use parking_lot::RwLock;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Digest};
use firewallx_ipc::{ApiScope, ApiTicket};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TicketStorageFormat {
    tickets: Vec<ApiTicket>,
    sha256: String,
}

pub struct ApiTicketStore {
    tickets: Arc<RwLock<HashMap<String, ApiTicket>>>,
    config_path: Option<PathBuf>,
}

impl ApiTicketStore {
    pub fn new(config_path: Option<PathBuf>) -> Self {
        let store = Self {
            tickets: Arc::new(RwLock::new(HashMap::new())),
            config_path,
        };

        if let Some(ref path) = store.config_path {
            let _ = store.load_from_file(path);
        }

        store
    }

    /// Genera un nuevo Ticket con un token criptográfico
    pub fn issue_ticket(
        &self,
        client_name: &str,
        client_pid: u32,
        client_path: &str,
        scope: ApiScope,
        duration_seconds: Option<u64>,
    ) -> ApiTicket {
        let now = Utc::now();
        let expires_at = duration_seconds.map(|s| now + chrono::Duration::seconds(s as i64));

        // Generar un token único con SHA-256 basado en entropía y marcas de tiempo
        let mut hasher = Sha256::new();
        hasher.update(now.timestamp_nanos_opt().unwrap_or(0).to_le_bytes());
        hasher.update(client_pid.to_le_bytes());
        hasher.update(client_name.as_bytes());
        hasher.update(client_path.as_bytes());
        let hash = hasher.finalize();
        let token_hex = format!("fwx_tkt_{:x}", hash);

        let ticket = ApiTicket {
            ticket_id: token_hex.clone(),
            client_name: client_name.to_string(),
            client_pid,
            client_path: client_path.to_string(),
            scope,
            created_at: now,
            expires_at,
            is_active: true,
        };

        self.tickets.write().insert(token_hex, ticket.clone());
        self.save_internal();
        ticket
    }

    /// Valida si un token existe, está activo y no ha expirado
    pub fn validate_ticket(&self, token: &str, required_scope: Option<ApiScope>) -> Result<ApiTicket, String> {
        let mut tickets = self.tickets.write();
        if let Some(ticket) = tickets.get_mut(token) {
            if !ticket.is_active {
                return Err("El ticket de API ha sido revocado".to_string());
            }

            // Verificar si expiró
            if let Some(exp) = ticket.expires_at {
                if exp <= Utc::now() {
                    ticket.is_active = false;
                    return Err("El ticket de API ha expirado".to_string());
                }
            }

            // Verificar scope
            if let Some(req_scope) = required_scope {
                match (ticket.scope, req_scope) {
                    (ApiScope::FullControl, _) => {} // Control Total cubre todo
                    (ApiScope::RuleManagement, ApiScope::RuleManagement) | (ApiScope::RuleManagement, ApiScope::ReadOnly) => {}
                    (ApiScope::ReadOnly, ApiScope::ReadOnly) => {}
                    _ => return Err(format!("Permiso insuficiente. Requiere {:?} pero el ticket posee {:?}", req_scope, ticket.scope)),
                }
            }

            Ok(ticket.clone())
        } else {
            Err("Ticket de API no válido o inexistente".to_string())
        }
    }

    /// Revoca un ticket existente
    pub fn revoke_ticket(&self, ticket_id: &str) -> bool {
        let mut tickets = self.tickets.write();
        if let Some(ticket) = tickets.get_mut(ticket_id) {
            ticket.is_active = false;
            drop(tickets);
            self.save_internal();
            true
        } else {
            false
        }
    }

    /// Purgar tickets vencidos y devolver la lista de los que acaban de expirar
    pub fn prune_expired(&self) -> Vec<ApiTicket> {
        let now = Utc::now();
        // Fast-path de solo lectura: evitar write lock cada segundo cuando ningún ticket expiró
        let has_expired = self
            .tickets
            .read()
            .values()
            .any(|t| t.is_active && t.expires_at.is_some_and(|exp| exp <= now));
        if !has_expired {
            return Vec::new();
        }

        let mut tickets = self.tickets.write();
        let expired: Vec<ApiTicket> = tickets
            .values_mut()
            .filter_map(|ticket| {
                if ticket.is_active && ticket.expires_at.is_some_and(|exp| exp <= now) {
                    ticket.is_active = false;
                    Some(ticket.clone())
                } else {
                    None
                }
            })
            .collect();

        if !expired.is_empty() {
            drop(tickets);
            self.save_internal();
        }

        expired
    }

    /// Lista todos los tickets registrados
    pub fn list_tickets(&self) -> Vec<ApiTicket> {
        self.tickets.read().values().cloned().collect()
    }

    /// Cantidad de tickets activos actualmente
    pub fn active_tickets_count(&self) -> usize {
        let now = Utc::now();
        self.tickets
            .read()
            .values()
            .filter(|t| t.is_active && t.expires_at.is_none_or(|exp| exp > now))
            .count()
    }

    fn save_internal(&self) {
        if let Some(ref path) = self.config_path {
            let _ = self.save_to_file(path);
        }
    }

    pub fn save_to_file(&self, path: &Path) -> std::io::Result<()> {
        let list: Vec<ApiTicket> = self.tickets.read().values().cloned().collect();
        let json = serde_json::to_string_pretty(&list)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        let mut hasher = Sha256::new();
        hasher.update(json.as_bytes());
        let hash = format!("{:x}", hasher.finalize());

        let storage = TicketStorageFormat {
            tickets: list,
            sha256: hash,
        };

        let final_json = serde_json::to_string_pretty(&storage)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(path, final_json)
    }

    pub fn load_from_file(&self, path: &Path) -> std::io::Result<()> {
        if !path.exists() {
            return Ok(());
        }

        let content = std::fs::read_to_string(path)?;
        let storage: TicketStorageFormat = serde_json::from_str(&content)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;

        // Verificación de integridad criptográfica contra manipulación externa
        let tickets_json = serde_json::to_string_pretty(&storage.tickets)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let mut hasher = Sha256::new();
        hasher.update(tickets_json.as_bytes());
        let computed_hash = format!("{:x}", hasher.finalize());

        if !storage.sha256.is_empty() && !storage.sha256.eq_ignore_ascii_case(&computed_hash) {
            tracing::error!(
                "[!] ALERTA DE INTEGRIDAD: Archivo de tickets {:?} fue modificado externamente o está corrupto. Esperado: {}, Calculado: {}. Rechazando carga.",
                path, storage.sha256, computed_hash
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Firma SHA-256 de integridad de tickets inválida",
            ));
        }

        let mut map = self.tickets.write();
        map.clear();
        map.extend(storage.tickets.into_iter().map(|t| (t.ticket_id.clone(), t)));

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_issue_and_validate_ticket() {
        let store = ApiTicketStore::new(None);
        let ticket = store.issue_ticket(
            "TestClient.exe",
            1234,
            r"C:\App\TestClient.exe",
            ApiScope::FullControl,
            Some(360), // 6 min
        );

        assert!(ticket.ticket_id.starts_with("fwx_tkt_"));
        assert!(ticket.is_active);

        // Validar con scope adecuado
        let val = store.validate_ticket(&ticket.ticket_id, Some(ApiScope::ReadOnly));
        assert!(val.is_ok());

        // Revocar
        assert!(store.revoke_ticket(&ticket.ticket_id));
        let val_revoked = store.validate_ticket(&ticket.ticket_id, None);
        assert!(val_revoked.is_err());
    }

    #[test]
    fn test_expired_ticket_pruning() {
        let store = ApiTicketStore::new(None);
        // Ticket ya vencido (hace 10 segundos)
        let mut ticket = store.issue_ticket(
            "ExpiredClient.exe",
            5678,
            r"C:\App\ExpiredClient.exe",
            ApiScope::ReadOnly,
            None,
        );
        ticket.expires_at = Some(Utc::now() - chrono::Duration::seconds(10));
        store.tickets.write().insert(ticket.ticket_id.clone(), ticket.clone());

        // Al purgar debe reportarlo
        let pruned = store.prune_expired();
        assert_eq!(pruned.len(), 1);
        assert_eq!(pruned[0].ticket_id, ticket.ticket_id);

        // Ahora al validar debe fallar por inactivo/expirado
        assert!(store.validate_ticket(&ticket.ticket_id, None).is_err());
    }

    #[test]
    fn test_ticket_storage_integrity_verification() {
        let temp_file = std::env::temp_dir().join(format!("fwx_ticket_test_{}.json", Utc::now().timestamp_nanos_opt().unwrap_or(0)));
        let store = ApiTicketStore::new(Some(temp_file.clone()));

        let _ = store.issue_ticket(
            "SignedClient.exe",
            4321,
            r"C:\App\SignedClient.exe",
            ApiScope::FullControl,
            Some(3600),
        );

        // 1. Carga legítima debe ser exitosa
        let store2 = ApiTicketStore::new(None);
        assert!(store2.load_from_file(&temp_file).is_ok());
        assert_eq!(store2.tickets.read().len(), 1);

        // 2. Modificación maliciosa del contenido (tampering)
        let tampered_content = std::fs::read_to_string(&temp_file).unwrap()
            .replace("SignedClient.exe", "MalwareClient.exe");
        std::fs::write(&temp_file, tampered_content).unwrap();

        // 3. Carga tras manipulación debe ser rechazada por error de integridad
        let store3 = ApiTicketStore::new(None);
        assert!(store3.load_from_file(&temp_file).is_err());

        let _ = std::fs::remove_file(temp_file);
    }
}

