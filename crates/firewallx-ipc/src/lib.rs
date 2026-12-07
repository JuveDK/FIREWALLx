use serde::{Deserialize, Serialize};
use chrono::{DateTime, Utc};

pub const PIPE_NAME: &str = r"\\.\pipe\firewallx_ipc";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[derive(Default)]
pub enum FirewallMode {
    #[default]
    Interactive,     // Preguntar al usuario cuando una app desconocida conecta
    WhitelistStrict, // Bloquear todo lo que no esté explícitamente permitido
    BlockAll,        // Modo Pánico / Kill Switch
    Permissive,      // Solo registro, permitir todo
}


impl std::fmt::Display for FirewallMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FirewallMode::Interactive => write!(f, "Interactivo (Preguntar)"),
            FirewallMode::WhitelistStrict => write!(f, "Lista Blanca Estricta"),
            FirewallMode::BlockAll => write!(f, "Bloqueo Total (Pánico)"),
            FirewallMode::Permissive => write!(f, "Permisivo (Solo Registro)"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleAction {
    Allow,
    Block,
    Ask,
}

impl std::fmt::Display for RuleAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleAction::Allow => write!(f, "Permitir"),
            RuleAction::Block => write!(f, "Bloquear"),
            RuleAction::Ask => write!(f, "Preguntar"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetProtocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

impl std::fmt::Display for NetProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetProtocol::Tcp => write!(f, "TCP"),
            NetProtocol::Udp => write!(f, "UDP"),
            NetProtocol::Icmp => write!(f, "ICMP"),
            NetProtocol::Any => write!(f, "Cualquiera"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleDirection {
    Inbound,
    Outbound,
    Both,
}

impl std::fmt::Display for RuleDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleDirection::Inbound => write!(f, "Entrante"),
            RuleDirection::Outbound => write!(f, "Saliente"),
            RuleDirection::Both => write!(f, "Ambas"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[derive(Default)]
pub enum AppOrigin {
    UserManual,      // Iniciado interactivamente por el usuario (ej. vía explorer/terminal)
    BackgroundAuto,  // Iniciado automáticamente en segundo plano / servicio / tarea
    Suspicious,      // Origen sospechoso (ej. %TEMP%, descarga sin firmar, LOLBin)
    #[default]
    ExplicitRule,    // Regla explícita creada manualmente o previamente por el usuario
}


impl std::fmt::Display for AppOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppOrigin::UserManual => write!(f, "Usuario"),
            AppOrigin::BackgroundAuto => write!(f, "Segundo Plano"),
            AppOrigin::Suspicious => write!(f, "Sospechoso"),
            AppOrigin::ExplicitRule => write!(f, "Explícita"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRule {
    pub id: u64,
    pub name: String,
    pub exe_path: String,
    pub sha256_hash: Option<String>,
    pub action: RuleAction,
    pub direction: RuleDirection,
    pub is_temporary: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub service_sid: Option<String>,
    pub enabled: bool,
    pub hit_count: u64,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub wfp_filter_id: Option<u64>,
    #[serde(default)]
    pub origin: AppOrigin,
    #[serde(default)]
    pub inherited_port: Option<u16>,
    #[serde(default)]
    pub vpn_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortRule {
    pub id: u64,
    pub port_start: u16,
    pub port_end: u16,
    pub protocol: NetProtocol,
    pub direction: RuleDirection,
    pub action: RuleAction,
    pub description: String,
    pub enabled: bool,
    pub hit_count: u64,
    #[serde(default)]
    pub wfp_filter_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpRule {
    pub id: u64,
    pub target: String, // IPv4 o IPv6 (IP individual o CIDR)
    pub action: RuleAction,
    pub description: String,
    pub enabled: bool,
    pub hit_count: u64,
    #[serde(default)]
    pub wfp_filter_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRule {
    pub id: u64,
    pub service_name: String,
    pub service_sid: String,
    pub action: RuleAction,
    pub description: String,
    pub enabled: bool,
    pub hit_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedPacket {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    pub protocol: String,
    pub src_ip: String,
    pub src_port: Option<u16>,
    pub dst_ip: String,
    pub dst_port: Option<u16>,
    pub process_id: Option<u32>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub domain_name: Option<String>,
    pub is_telemetry: bool,
    pub telemetry_desc: Option<String>,
    pub payload_preview: Option<String>,
    pub length: usize,
    pub action_taken: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[derive(Default)]
pub enum NetworkScope {
    Loopback,       // 127.0.0.1 / ::1
    LocalNetwork,   // LAN Privada: 192.168.x.x, 10.x.x.x, 172.16-31.x.x, Link-Local
    #[default]
    Internet,       // WAN Pública / Internet Externa
}

impl std::fmt::Display for NetworkScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetworkScope::Loopback => write!(f, "🏠 Local (Loopback)"),
            NetworkScope::LocalNetwork => write!(f, "🏢 Red Interna (LAN Privada)"),
            NetworkScope::Internet => write!(f, "🌐 Internet Externa (WAN Pública)"),
        }
    }
}

impl NetworkScope {
    pub fn classify_ip(ip_str: &str) -> Self {
        if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
            match ip {
                std::net::IpAddr::V4(v4) => {
                    if v4.is_loopback() {
                        NetworkScope::Loopback
                    } else if v4.is_private() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() {
                        NetworkScope::LocalNetwork
                    } else {
                        NetworkScope::Internet
                    }
                }
                std::net::IpAddr::V6(v6) => {
                    if v6.is_loopback() {
                        NetworkScope::Loopback
                    } else if v6.is_multicast() || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80 {
                        // Unique Local Address (fc00::/7) o Link-Local (fe80::/10)
                        NetworkScope::LocalNetwork
                    } else {
                        NetworkScope::Internet
                    }
                }
            }
        } else {
            NetworkScope::Internet
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppPrompt {
    pub prompt_id: u64,
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub sha256_hash: Option<String>,
    pub remote_ip: String,
    pub remote_port: u16,
    pub protocol: String,
    pub domain: Option<String>,
    pub is_lolbin: bool,
    pub lolbin_warning: Option<String>,
    pub timestamp: DateTime<Utc>,
    #[serde(default)]
    pub origin: AppOrigin,
    #[serde(default)]
    pub inherited_port: Option<u16>,
    #[serde(default)]
    pub vpn_only: bool,
    #[serde(default)]
    pub network_scope: NetworkScope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStats {
    pub total_packets_inspected: u64,
    pub total_allowed: u64,
    pub total_blocked: u64,
    pub telemetry_blocked: u64,
    pub active_connections_count: usize,
    pub kill_switch_active: bool,
    pub silent_mode_active: bool,
    /// true si el motor WFP está activo en el kernel (requiere ejecución como Administrador)
    #[serde(default = "default_true")]
    pub wfp_active: bool,
}

fn default_true() -> bool { true }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveConnectionInfo {
    pub protocol: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub pid: u32,
    pub process_name: String,
    pub state: String,
    #[serde(default)]
    pub process_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApiScope {
    ReadOnly,
    RuleManagement,
    FullControl,
}

impl std::fmt::Display for ApiScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiScope::ReadOnly => write!(f, "Solo Lectura"),
            ApiScope::RuleManagement => write!(f, "Gestión de Reglas"),
            ApiScope::FullControl => write!(f, "Control Total"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiTicket {
    pub ticket_id: String, // e.g. "fwx_tkt_..."
    pub client_name: String,
    pub client_pid: u32,
    pub client_path: String,
    pub scope: ApiScope,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>, // None = permanente, Some = temporal
    pub is_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiTicketRequest {
    pub request_id: String,
    pub client_name: String,
    pub client_pid: u32,
    pub client_path: String,
    pub scope: ApiScope,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityWarningInfo {
    pub app_name: String,
    pub exe_path: String,
    pub expected_hash: String,
    pub current_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExpiredRuleNotice {
    pub app_name: String,
    pub exe_path: String,
    pub expired_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    GetStatus,
    GetRules,
    GetActiveConnections,
    AddAppRule(AppRule),
    DeleteAppRule(u64),
    UpdateAppRule(AppRule),
    AddPortRule(PortRule),
    DeletePortRule(u64),
    AddIpRule(IpRule),
    DeleteIpRule(u64),
    AddServiceRule(ServiceRule),
    DeleteServiceRule(u64),
    SetMode(FirewallMode),
    SetTelemetryProfile(String),
    ToggleSniffer(bool),
    ToggleKillSwitch(bool),
    ToggleSilentMode(bool),
    RespondAppPrompt {
        prompt_id: u64,
        action: RuleAction,
        duration_seconds: Option<u64>, // None = Permanente, Some(N) = Temporal por N segundos
        #[serde(default)]
        vpn_only: bool,
    },
    QuickBlockIp(String),
    QuickBlockPort(u16),
    QuickBlockApp(String),
    QuickAllowApp(String),
    TerminateConnection {
        pid: u32,
        remote_addr: Option<String>,
    },
    UpdateAppHash(String),
    ClearStats,
    /// Devuelve el historial reciente de paquetes capturados por el verificador (hasta 200)
    GetRecentPackets,
    /// Resetea todas las colas de alertas pendientes, buffer del verificador y estadísticas acumuladas
    ResetQueuesAndStats,
    /// Descarta un aviso de regla temporal expirada ya leído por el usuario
    DismissExpiredNotice {
        exe_path: Option<String>,
    },
    /// Encola un prompt interactivo manual para una aplicación específica (ej. desde el menú contextual)
    QueueManualPrompt { path: String },
    /// Arma la ventana de autorización automática para la próxima app detectada
    ArmNextApp {
        grant_duration_seconds: u64, // Duración que tendrá la regla de la app (máx 3600s / 1 hora)
        window_timeout_seconds: u64, // Tiempo que la ventana esperará a que aparezca la app (ej: 300s = 5 min)
    },
    /// Cancela o desarma la ventana de autorización previa
    DisarmNextApp,
    // Tickets de API Externa
    RequestApiTicket {
        client_name: String,
        client_pid: u32,
        client_path: String,
        scope: ApiScope,
    },
    RespondApiTicketPrompt {
        request_id: String,
        approved: bool,
        duration_seconds: Option<u64>,
    },
    ListApiTickets,
    RevokeApiTicket {
        ticket_id: String,
    },
    Ping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcResponse {
    Status {
        mode: FirewallMode,
        telemetry_profile: String,
        sniffer_active: bool,
        app_rules_count: usize,
        port_rules_count: usize,
        ip_rules_count: usize,
        service_rules_count: usize,
        stats: SystemStats,
        #[serde(default)]
        pending_prompts: Vec<AppPrompt>,
        #[serde(default)]
        pending_integrity_warnings: Vec<IntegrityWarningInfo>,
        #[serde(default)]
        pending_ticket_prompts: Vec<ApiTicketRequest>,
        #[serde(default)]
        pending_expired_notices: Vec<ExpiredRuleNotice>,
    },
    Rules {
        app_rules: Vec<AppRule>,
        port_rules: Vec<PortRule>,
        ip_rules: Vec<IpRule>,
        service_rules: Vec<ServiceRule>,
    },
    ActiveConnections(Vec<ActiveConnectionInfo>),
    RecentPackets(Vec<CapturedPacket>),
    ApiTicketGranted(ApiTicket),
    ApiTicketDenied(String),
    ApiTicketList(Vec<ApiTicket>),
    Ok(String),
    Error(String),
    Pong,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcNotification {
    NewAppPrompt(AppPrompt),
    PacketSniffed(CapturedPacket),
    SnifferStateChanged(bool),
    TelemetryDropped {
        ip: String,
        domain: Option<String>,
        reason: String,
    },
    TempRuleExpired {
        rule_id: u64,
        app_name: String,
        exe_path: String,
        expired_at: DateTime<Utc>,
    },
    IntegrityWarning {
        app_name: String,
        exe_path: String,
        expected_hash: String,
        current_hash: String,
    },
    StatsUpdated(SystemStats),
    NextAppArmed {
        grant_duration_seconds: u64,
        window_timeout_seconds: u64,
    },
    NextAppDisarmed,
    NextAppGranted {
        app_name: String,
        exe_path: String,
        duration_seconds: u64,
    },
    // Evento emitido cuando un prompt es resuelto (desde TUI, Tray o API) para descartarlo en todos los clientes
    PromptResolved {
        prompt_id: u64,
        process_path: String,
    },
    IntegrityResolved {
        exe_path: String,
    },
    ApiTicketResolved {
        request_id: String,
    },
    /// Notifica a todos los clientes (TUI/Tray) que las colas pendientes y el buffer fueron reseteados
    QueuesCleared,
    // Eventos de Tickets de API
    ApiTicketPrompt(ApiTicketRequest),
    ApiTicketRevoked {
        ticket_id: String,
        client_name: String,
    },
    ApiTicketExpired {
        ticket_id: String,
        client_name: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcServerMessage {
    Response(IpcResponse),
    Notification(IpcNotification),
}

pub mod transport;
pub use transport::{IpcServerHelper, IpcClientHelper};

/// Guardia RAII de instancia única basada en Mutex nombrado de Windows.
/// Impide ejecutar múltiples instancias simultáneas del mismo binario (daemon, tray, tui, launcher).
pub struct SingleInstanceGuard {
    handle: windows::Win32::Foundation::HANDLE,
}

// SAFETY: El HANDLE de un Mutex de kernel Win32 es seguro de mantener durante la vida del proceso.
unsafe impl Send for SingleInstanceGuard {}
unsafe impl Sync for SingleInstanceGuard {}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_invalid() && !self.handle.0.is_null() {
            // SAFETY: handle fue adquirido por CreateMutexW y pertenece exclusivamente a este guard.
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

impl SingleInstanceGuard {
    /// Comprueba si ya existe una instancia activa sin adquirir el mutex (útil antes de elevar UAC).
    pub fn is_already_running(mutex_id: &str) -> bool {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED};
        use windows::Win32::System::Threading::{OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};

        for prefix in ["Global", "Local"] {
            let wide: Vec<u16> = format!("{}\\{}\0", prefix, mutex_id).encode_utf16().collect();
            // SAFETY: OpenMutexW recibe una cadena UTF-16 terminada en nulo y cierra el handle si existe.
            unsafe {
                match OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(wide.as_ptr())) {
                    Ok(h) => {
                        let _ = CloseHandle(h);
                        return true;
                    }
                    Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                        return true;
                    }
                    Err(_) => {}
                }
            }
        }
        false
    }

    /// Intenta adquirir el mutex de instancia única para `mutex_id`.
    /// Devuelve `Some(guard)` si esta es la primera instancia, o `None` si ya hay otra en ejecución.
    pub fn try_acquire(mutex_id: &str) -> Option<Self> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS};
        use windows::Win32::System::Threading::{CreateMutexW, OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};

        // 1. Verificar primero si ya existe en Global\ o Local\ (incluye detección de instancia elevada)
        if Self::is_already_running(mutex_id) {
            return None;
        }

        let global_name: Vec<u16> = format!("Global\\{}\0", mutex_id).encode_utf16().collect();
        let local_name: Vec<u16> = format!("Local\\{}\0", mutex_id).encode_utf16().collect();

        // SAFETY: CreateMutexW y OpenMutexW operan con cadenas UTF-16 válidas y cierran handles duplicados.
        unsafe {
            match CreateMutexW(None, false, PCWSTR(global_name.as_ptr())) {
                Ok(h) => {
                    if GetLastError() == ERROR_ALREADY_EXISTS {
                        let _ = CloseHandle(h);
                        return None;
                    }
                    return Some(Self { handle: h });
                }
                Err(_) => {
                    // Comprobar nuevamente si falló porque otro proceso elevado lo creó en la carrera
                    if let Err(oe) = OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(global_name.as_ptr())) {
                        if oe.code() == ERROR_ACCESS_DENIED.to_hresult() {
                            return None;
                        }
                    }
                }
            }

            if let Ok(h) = CreateMutexW(None, false, PCWSTR(local_name.as_ptr())) {
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    let _ = CloseHandle(h);
                    return None;
                }
                return Some(Self { handle: h });
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipc_request_serialization() {
        let req = IpcRequest::RespondAppPrompt {
            prompt_id: 42,
            action: RuleAction::Allow,
            duration_seconds: Some(900), // 15 min
            vpn_only: false,
        };

        let json = serde_json::to_string(&req).expect("Failed to serialize request");
        let decoded: IpcRequest = serde_json::from_str(&json).expect("Failed to deserialize request");

        match decoded {
            IpcRequest::RespondAppPrompt { prompt_id, action, duration_seconds, vpn_only } => {
                assert_eq!(prompt_id, 42);
                assert_eq!(action, RuleAction::Allow);
                assert_eq!(duration_seconds, Some(900));
                assert!(!vpn_only);
            }
            _ => panic!("Incorrect request type"),
        }
    }

    #[test]
    fn test_app_rule_temporary_flag() {
        let rule = AppRule {
            id: 1,
            name: "Installer.exe".to_string(),
            exe_path: r"C:\Temp\Installer.exe".to_string(),
            sha256_hash: Some("abcdef1234567890".to_string()),
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            is_temporary: true,
            expires_at: Some(Utc::now()),
            service_sid: None,
            enabled: true,
            hit_count: 0,
            created_at: Utc::now(),
            wfp_filter_id: None,
            origin: AppOrigin::UserManual,
            inherited_port: None,
            vpn_only: false,
        };

        let json = serde_json::to_string(&rule).unwrap();
        let decoded: AppRule = serde_json::from_str(&json).unwrap();
        assert!(decoded.is_temporary);
        assert_eq!(decoded.name, "Installer.exe");
    }

    #[test]
    fn test_api_ticket_serialization() {
        let ticket = ApiTicket {
            ticket_id: "fwx_tkt_123456789abcdef".to_string(),
            client_name: "TestDashboard".to_string(),
            client_pid: 1234,
            client_path: r"C:\Tools\TestDashboard.exe".to_string(),
            scope: ApiScope::FullControl,
            created_at: Utc::now(),
            expires_at: Some(Utc::now() + chrono::Duration::seconds(360)),
            is_active: true,
        };

        let json = serde_json::to_string(&ticket).unwrap();
        let decoded: ApiTicket = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.ticket_id, "fwx_tkt_123456789abcdef");
        assert_eq!(decoded.scope, ApiScope::FullControl);
        assert!(decoded.expires_at.is_some());
    }

    #[test]
    fn test_single_instance_guard_blocks_second_acquire() {
        let name = format!("FIREWALLx_Test_Mutex_{}", std::process::id());
        let first = SingleInstanceGuard::try_acquire(&name);
        assert!(first.is_some(), "La primera adquisición debe tener éxito");
        assert!(SingleInstanceGuard::is_already_running(&name), "Debe detectar instancia activa");
        let second = SingleInstanceGuard::try_acquire(&name);
        assert!(second.is_none(), "La segunda adquisición debe ser rechazada");
        drop(first);
        let third = SingleInstanceGuard::try_acquire(&name);
        assert!(third.is_some(), "Tras liberar el guard, debe permitir nueva adquisición");
    }
}
