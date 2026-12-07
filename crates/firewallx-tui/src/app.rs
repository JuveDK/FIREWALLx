use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use chrono::{DateTime, Utc};
use ratatui::layout::Rect;
use serde::{Deserialize, Serialize};
use firewallx_ipc::{
    AppRule, PortRule, IpRule, ServiceRule, CapturedPacket,
    AppPrompt, SystemStats, ActiveConnectionInfo, FirewallMode,
    ApiTicketRequest
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Dashboard = 0,
    Sniffer = 1,
    AppRules = 2,
    PortRules = 3,
    Telemetry = 4,
    Connections = 5,
}

impl ActiveTab {
    pub fn from_index(idx: usize) -> Self {
        match idx {
            0 => ActiveTab::Dashboard,
            1 => ActiveTab::Sniffer,
            2 => ActiveTab::AppRules,
            3 => ActiveTab::PortRules,
            4 => ActiveTab::Telemetry,
            5 => ActiveTab::Connections,
            _ => ActiveTab::Dashboard,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SortDirection {
    Ascending,
    Descending,
}

impl SortDirection {
    pub fn toggle(&self) -> Self {
        match self {
            SortDirection::Ascending => SortDirection::Descending,
            SortDirection::Descending => SortDirection::Ascending,
        }
    }
    pub fn indicator(&self) -> &'static str {
        match self {
            SortDirection::Ascending => " ▲",
            SortDirection::Descending => " ▼",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedUiPrefs {
    connections_sort: (usize, SortDirection),
    app_rules_sort: (usize, SortDirection),
    sniffer_sort: (usize, SortDirection),
    port_rules_sort: (usize, SortDirection),
    #[serde(default = "default_port_detail_sort")]
    port_detail_sort: (usize, SortDirection),
    #[serde(default = "default_ip_rules_sort")]
    ip_rules_sort: (usize, SortDirection),
}

fn default_port_detail_sort() -> (usize, SortDirection) {
    (1, SortDirection::Ascending)
}

fn default_ip_rules_sort() -> (usize, SortDirection) {
    (0, SortDirection::Ascending)
}

impl Default for PersistedUiPrefs {
    fn default() -> Self {
        Self {
            connections_sort: (0, SortDirection::Ascending),
            app_rules_sort: (0, SortDirection::Ascending),
            sniffer_sort: (0, SortDirection::Descending),
            port_rules_sort: (0, SortDirection::Ascending),
            port_detail_sort: default_port_detail_sort(),
            ip_rules_sort: default_ip_rules_sort(),
        }
    }
}

fn resolve_ui_prefs_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if parent.ends_with("release") || parent.ends_with("debug") {
                if let Some(target) = parent.parent() {
                    if let Some(root) = target.parent() {
                        return root.join("config").join("ui_prefs.json");
                    }
                }
            }
            return parent.join("config").join("ui_prefs.json");
        }
    }
    PathBuf::from("config").join("ui_prefs.json")
}

#[derive(Default, Clone)]
pub struct LayoutAreas {
    pub tabs: Vec<Rect>,
    pub kill_switch_btn: Rect,
    pub silent_mode_btn: Rect,
    pub sniffer_toggle_btn: Rect,
    pub packet_table: Rect,
    pub sniffer_header_cols: Vec<Rect>,
    pub inspector_area: Rect,
    pub block_ip_btn: Rect,
    pub block_port_btn: Rect,
    pub block_app_btn: Rect,
    pub modal_btn_block_always: Rect,
    pub modal_btn_allow_5m: Rect,
    pub modal_btn_allow_1h: Rect,
    pub modal_btn_allow_always: Rect,
    pub modal_btn_close_notif: Rect,
    // Botones del Modal de Advertencia de Integridad
    pub modal_integrity_btn_update: Rect,
    pub modal_integrity_btn_block: Rect,
    // Botones del Modal de Ticket de API
    pub modal_ticket_btn_always: Rect,
    pub modal_ticket_btn_6m: Rect,
    pub modal_ticket_btn_15m: Rect,
    pub modal_ticket_btn_1h: Rect,
    pub modal_ticket_btn_deny: Rect,
    pub content_area: Rect,
    pub btn_telemetry_balanced: Rect,
    pub btn_telemetry_aggressive: Rect,
    pub btn_telemetry_strict: Rect,
    pub btn_telemetry_off: Rect,
    pub connections_table: Rect,
    pub connections_header_cols: Vec<Rect>,
    pub btn_conn_block_app: Rect,
    pub btn_conn_allow_app: Rect,
    pub btn_conn_block_port: Rect,
    pub btn_conn_block_ip: Rect,
    pub btn_conn_terminate: Rect,
    pub app_rules_table: Rect,
    pub app_rules_header_cols: Vec<Rect>,
    pub btn_app_block: Rect,
    pub btn_app_allow: Rect,
    pub btn_app_vpn: Rect,
    pub btn_app_delete: Rect,
    pub port_rules_table: Rect,
    pub port_rules_header_cols: Vec<Rect>,
    pub port_detail_table: Rect,
    pub port_detail_header_cols: Vec<Rect>,
    pub ip_rules_table: Rect,
    pub ip_rules_header_cols: Vec<Rect>,
    pub btn_port_add: Rect,
    pub btn_port_delete: Rect,
    pub btn_ip_delete: Rect,
    pub modal_add_port_save_btn: Rect,
    pub modal_add_port_cancel_btn: Rect,
    pub modal_add_port_field_port: Rect,
    pub modal_add_port_field_proto: Rect,
    pub modal_add_port_field_dir: Rect,
    pub modal_add_port_field_act: Rect,
    pub modal_add_port_field_desc: Rect,
}


pub struct AppState {
    pub active_tab: ActiveTab,
    pub mode: FirewallMode,
    pub telemetry_profile: String,
    pub sniffer_active: bool,
    pub kill_switch_active: bool,
    pub silent_mode_active: bool,
    pub stats: SystemStats,
    pub app_rules: Vec<AppRule>,
    pub port_rules: Vec<PortRule>,
    pub ip_rules: Vec<IpRule>,
    pub service_rules: Vec<ServiceRule>,
    pub connections: Vec<ActiveConnectionInfo>,
    pub packets: Vec<CapturedPacket>,
    pub selected_packet_idx: usize,
    pub selected_rule_idx: usize,
    pub selected_connection_idx: usize,
    pub selected_port_rule_idx: usize,
    pub selected_ip_rule_idx: usize,
    pub sniffer_scroll: usize,
    pub sniffer_inspector_scroll: usize,
    pub sniffer_follow_latest: bool,
    pub rules_scroll: usize,
    pub port_rules_scroll: usize,
    pub port_detail_scroll: usize,
    pub selected_port_conn_idx: usize,
    pub ip_rules_scroll: usize,
    pub active_port_subview: usize,
    pub telemetry_scroll: usize,
    pub connections_scroll: usize,
    pub active_prompt: VecDeque<AppPrompt>,
    pub active_integrity_prompt: VecDeque<(String, String, String, String)>, // (app_name, exe_path, expected_hash, current_hash)
    pub snoozed_integrity_paths: HashSet<String>,
    pub active_ticket_prompt: VecDeque<ApiTicketRequest>,
    pub active_api_tickets_count: usize,
    pub expired_notice: VecDeque<(String, String, DateTime<Utc>)>,
    pub status_message: Option<(String, DateTime<Utc>)>,
    pub kill_switch_confirm_pending: bool,
    pub next_app_armed: bool,
    pub layout_areas: LayoutAreas,
    // Estado de Ordenamiento Persistente por Pestaña/Tabla (Columna actual, Dirección)
    pub connections_sort: (usize, SortDirection),
    pub app_rules_sort: (usize, SortDirection),
    pub sniffer_sort: (usize, SortDirection),
    pub port_rules_sort: (usize, SortDirection),
    pub port_detail_sort: (usize, SortDirection),
    pub ip_rules_sort: (usize, SortDirection),
    prefs_path: Option<PathBuf>,
    // Estado del Modal para Agregar Reglas de Puertos
    pub add_port_modal_open: bool,
    pub add_port_input_port: String,
    pub add_port_input_protocol: u8,   // 0: TCP, 1: UDP, 2: TCP+UDP
    pub add_port_input_direction: u8,  // 0: Salida (Outbound), 1: Entrada (Inbound), 2: Ambas (Both)
    pub add_port_input_action: u8,     // 0: Bloquear (Block), 1: Permitir (Allow)
    pub add_port_input_desc: String,
    pub add_port_active_field: usize,  // 0: Puerto, 1: Protocolo, 2: Dirección, 3: Acción, 4: Descripción
}

impl AppState {
    pub fn new() -> Self {
        let prefs_path = if cfg!(test) { None } else { Some(resolve_ui_prefs_path()) };
        let prefs = prefs_path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<PersistedUiPrefs>(&s).ok())
            .unwrap_or_default();

        Self {
            active_tab: ActiveTab::Dashboard,
            mode: FirewallMode::Interactive,
            telemetry_profile: "Balanceado".to_string(),
            sniffer_active: false,
            kill_switch_active: false,
            silent_mode_active: false,
            next_app_armed: false,
            active_integrity_prompt: VecDeque::new(),
            snoozed_integrity_paths: HashSet::new(),
            stats: SystemStats {
                total_packets_inspected: 0,
                total_allowed: 0,
                total_blocked: 0,
                telemetry_blocked: 0,
                active_connections_count: 0,
                kill_switch_active: false,
                silent_mode_active: false,
                wfp_active: true,
            },
            app_rules: Vec::new(),
            port_rules: Vec::new(),
            ip_rules: Vec::new(),
            service_rules: Vec::new(),
            connections: Vec::new(),
            packets: Vec::new(),
            selected_packet_idx: 0,
            selected_rule_idx: 0,
            selected_connection_idx: 0,
            selected_port_rule_idx: 0,
            selected_ip_rule_idx: 0,
            sniffer_scroll: 0,
            sniffer_inspector_scroll: 0,
            sniffer_follow_latest: true,
            rules_scroll: 0,
            port_rules_scroll: 0,
            port_detail_scroll: 0,
            selected_port_conn_idx: 0,
            ip_rules_scroll: 0,
            active_port_subview: 0,
            telemetry_scroll: 0,
            connections_scroll: 0,
            active_prompt: VecDeque::new(),
            active_ticket_prompt: VecDeque::new(),
            active_api_tickets_count: 0,
            expired_notice: VecDeque::new(),
            status_message: Some(("Conectado al Demonio FIREWALLx".to_string(), Utc::now())),
            kill_switch_confirm_pending: false,
            layout_areas: LayoutAreas::default(),
            connections_sort: (prefs.connections_sort.0.min(5), prefs.connections_sort.1),
            app_rules_sort: (prefs.app_rules_sort.0.min(6), prefs.app_rules_sort.1),
            sniffer_sort: (prefs.sniffer_sort.0.min(5), prefs.sniffer_sort.1),
            port_rules_sort: (prefs.port_rules_sort.0.min(5), prefs.port_rules_sort.1),
            port_detail_sort: (prefs.port_detail_sort.0.min(4), prefs.port_detail_sort.1),
            ip_rules_sort: (prefs.ip_rules_sort.0.min(3), prefs.ip_rules_sort.1),
            prefs_path,
            add_port_modal_open: false,
            add_port_input_port: String::new(),
            add_port_input_protocol: 0,
            add_port_input_direction: 0,
            add_port_input_action: 0, // Bloquear por defecto para seguridad soberana
            add_port_input_desc: String::new(),
            add_port_active_field: 0,
        }
    }

    fn save_sort_prefs(&self) {
        let Some(ref path) = self.prefs_path else { return };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let prefs = PersistedUiPrefs {
            connections_sort: self.connections_sort,
            app_rules_sort: self.app_rules_sort,
            sniffer_sort: self.sniffer_sort,
            port_rules_sort: self.port_rules_sort,
            port_detail_sort: self.port_detail_sort,
            ip_rules_sort: self.ip_rules_sort,
        };
        if let Ok(json) = serde_json::to_string_pretty(&prefs) {
            let _ = std::fs::write(path, json);
        }
    }

    fn count_active_connections_for_port_rule(conns: &[ActiveConnectionInfo], rule: &PortRule) -> usize {
        conns
            .iter()
            .filter(|c| {
                let l_port = c.local_addr.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).unwrap_or(0);
                let r_port = c.remote_addr.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).unwrap_or(0);
                (l_port >= rule.port_start && l_port <= rule.port_end)
                    || (r_port >= rule.port_start && r_port <= rule.port_end)
            })
            .count()
    }

    pub fn toggle_sort_connections(&mut self, col: usize) {
        let sel_key = self.connections.get(self.selected_connection_idx).map(|c| {
            (c.pid, c.protocol.clone(), c.local_addr.clone(), c.remote_addr.clone())
        });
        if self.connections_sort.0 == col {
            self.connections_sort.1 = self.connections_sort.1.toggle();
        } else {
            self.connections_sort = (col, SortDirection::Ascending);
        }
        self.apply_sort_connections();
        if let Some(key) = sel_key {
            if let Some(pos) = self.connections.iter().position(|c| {
                c.pid == key.0 && c.protocol == key.1 && c.local_addr == key.2 && c.remote_addr == key.3
            }) {
                self.selected_connection_idx = pos;
            }
        }
        self.save_sort_prefs();
    }

    pub fn apply_sort_connections(&mut self) {
        let (col, dir) = self.connections_sort;
        self.connections.sort_by(|a, b| {
            let cmp = match col {
                0 => a.protocol.cmp(&b.protocol),
                1 => a.process_name.to_lowercase().cmp(&b.process_name.to_lowercase()),
                2 => a.pid.cmp(&b.pid),
                3 => a.local_addr.cmp(&b.local_addr),
                4 => a.remote_addr.cmp(&b.remote_addr),
                5 => a.state.cmp(&b.state),
                _ => std::cmp::Ordering::Equal,
            };
            let directed = if dir == SortDirection::Ascending { cmp } else { cmp.reverse() };
            directed
                .then_with(|| a.process_name.to_lowercase().cmp(&b.process_name.to_lowercase()))
                .then_with(|| a.pid.cmp(&b.pid))
                .then_with(|| a.protocol.cmp(&b.protocol))
                .then_with(|| a.local_addr.cmp(&b.local_addr))
                .then_with(|| a.remote_addr.cmp(&b.remote_addr))
        });
    }

    /// Reemplaza las conexiones activas manteniendo el ordenamiento actual y la fila seleccionada.
    pub fn update_connections(&mut self, conns: Vec<ActiveConnectionInfo>) {
        let sel_key = self.connections.get(self.selected_connection_idx).map(|c| {
            (c.pid, c.protocol.clone(), c.local_addr.clone(), c.remote_addr.clone())
        });
        self.connections = conns;
        self.apply_sort_connections();
        if let Some(key) = sel_key {
            if let Some(pos) = self.connections.iter().position(|c| {
                c.pid == key.0 && c.protocol == key.1 && c.local_addr == key.2 && c.remote_addr == key.3
            }) {
                self.selected_connection_idx = pos;
            } else if !self.connections.is_empty() && self.selected_connection_idx >= self.connections.len() {
                self.selected_connection_idx = self.connections.len() - 1;
            }
        } else if !self.connections.is_empty() && self.selected_connection_idx >= self.connections.len() {
            self.selected_connection_idx = self.connections.len() - 1;
        }
        // Si la tabla de puertos está ordenada por conexiones en uso (col 4), actualizar su orden también
        if self.port_rules_sort.0 == 4 && !self.port_rules.is_empty() {
            let sel_port_id = self.port_rules.get(self.selected_port_rule_idx).map(|r| r.id);
            self.apply_sort_port_rules();
            if let Some(id) = sel_port_id {
                if let Some(pos) = self.port_rules.iter().position(|r| r.id == id) {
                    self.selected_port_rule_idx = pos;
                }
            }
        }
    }

    pub fn toggle_sort_app_rules(&mut self, col: usize) {
        let sel_id = self.app_rules.get(self.selected_rule_idx).map(|r| r.id);
        if self.app_rules_sort.0 == col {
            self.app_rules_sort.1 = self.app_rules_sort.1.toggle();
        } else {
            self.app_rules_sort = (col, SortDirection::Ascending);
        }
        self.apply_sort_app_rules();
        if let Some(id) = sel_id {
            if let Some(pos) = self.app_rules.iter().position(|r| r.id == id) {
                self.selected_rule_idx = pos;
            }
        }
        self.save_sort_prefs();
    }

    pub fn apply_sort_app_rules(&mut self) {
        let (col, dir) = self.app_rules_sort;
        self.app_rules.sort_by(|a, b| {
            let cmp = match col {
                0 => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                1 => format!("{}", a.action).cmp(&format!("{}", b.action)),
                2 => format!("{}", a.origin).cmp(&format!("{}", b.origin)),
                3 => format!("{}", a.direction).cmp(&format!("{}", b.direction)),
                4 => a.sha256_hash.is_some().cmp(&b.sha256_hash.is_some()),
                5 => (a.vpn_only, a.is_temporary).cmp(&(b.vpn_only, b.is_temporary)),
                6 => a.exe_path.to_lowercase().cmp(&b.exe_path.to_lowercase()),
                _ => std::cmp::Ordering::Equal,
            };
            let directed = if dir == SortDirection::Ascending { cmp } else { cmp.reverse() };
            directed
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                .then_with(|| a.exe_path.to_lowercase().cmp(&b.exe_path.to_lowercase()))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    /// Reemplaza todas las reglas preservando el ordenamiento actual y los elementos seleccionados en cada tabla.
    pub fn update_rules(
        &mut self,
        app_rules: Vec<AppRule>,
        port_rules: Vec<PortRule>,
        ip_rules: Vec<IpRule>,
        service_rules: Vec<ServiceRule>,
    ) {
        let sel_app_id = self.app_rules.get(self.selected_rule_idx).map(|r| r.id);
        let sel_port_id = self.port_rules.get(self.selected_port_rule_idx).map(|r| r.id);
        let sel_ip_id = self.ip_rules.get(self.selected_ip_rule_idx).map(|r| r.id);

        self.app_rules = app_rules;
        self.port_rules = port_rules;
        self.ip_rules = ip_rules;
        self.service_rules = service_rules;

        self.apply_sort_app_rules();
        self.apply_sort_port_rules();
        self.apply_sort_ip_rules();

        if let Some(id) = sel_app_id {
            if let Some(pos) = self.app_rules.iter().position(|r| r.id == id) {
                self.selected_rule_idx = pos;
                let visible_h = self.layout_areas.app_rules_table.height.saturating_sub(4).max(1) as usize;
                if self.selected_rule_idx < self.rules_scroll {
                    self.rules_scroll = self.selected_rule_idx;
                } else if self.selected_rule_idx >= self.rules_scroll + visible_h {
                    self.rules_scroll = (self.selected_rule_idx + 1).saturating_sub(visible_h);
                }
            } else if !self.app_rules.is_empty() && self.selected_rule_idx >= self.app_rules.len() {
                self.selected_rule_idx = self.app_rules.len() - 1;
            }
        } else if !self.app_rules.is_empty() && self.selected_rule_idx >= self.app_rules.len() {
            self.selected_rule_idx = self.app_rules.len() - 1;
        }

        if let Some(id) = sel_port_id {
            if let Some(pos) = self.port_rules.iter().position(|r| r.id == id) {
                self.selected_port_rule_idx = pos;
            } else if !self.port_rules.is_empty() && self.selected_port_rule_idx >= self.port_rules.len() {
                self.selected_port_rule_idx = self.port_rules.len() - 1;
            }
        } else if !self.port_rules.is_empty() && self.selected_port_rule_idx >= self.port_rules.len() {
            self.selected_port_rule_idx = self.port_rules.len() - 1;
        }

        if let Some(id) = sel_ip_id {
            if let Some(pos) = self.ip_rules.iter().position(|r| r.id == id) {
                self.selected_ip_rule_idx = pos;
            } else if !self.ip_rules.is_empty() && self.selected_ip_rule_idx >= self.ip_rules.len() {
                self.selected_ip_rule_idx = self.ip_rules.len() - 1;
            }
        } else if !self.ip_rules.is_empty() && self.selected_ip_rule_idx >= self.ip_rules.len() {
            self.selected_ip_rule_idx = self.ip_rules.len() - 1;
        }
    }

    pub fn toggle_sort_sniffer(&mut self, col: usize) {
        let sel_id = self.packets.get(self.selected_packet_idx).map(|p| p.id);
        if self.sniffer_sort.0 == col {
            self.sniffer_sort.1 = self.sniffer_sort.1.toggle();
        } else {
            let default_dir = if col == 0 { SortDirection::Descending } else { SortDirection::Ascending };
            self.sniffer_sort = (col, default_dir);
        }
        self.apply_sort_sniffer();
        if let Some(id) = sel_id {
            if let Some(pos) = self.packets.iter().position(|p| p.id == id) {
                self.selected_packet_idx = pos;
            }
        }
        self.save_sort_prefs();
    }

    pub fn apply_sort_sniffer(&mut self) {
        let (col, dir) = self.sniffer_sort;
        self.packets.sort_by(|a, b| {
            let cmp = match col {
                0 => a.timestamp.cmp(&b.timestamp).then_with(|| a.id.cmp(&b.id)),
                1 => a.protocol.cmp(&b.protocol),
                2 => a
                    .process_name
                    .as_deref()
                    .unwrap_or("Sistema")
                    .to_lowercase()
                    .cmp(&b.process_name.as_deref().unwrap_or("Sistema").to_lowercase()),
                3 => a.dst_ip.cmp(&b.dst_ip).then_with(|| a.dst_port.cmp(&b.dst_port)),
                4 => a
                    .domain_name
                    .as_deref()
                    .unwrap_or("")
                    .to_lowercase()
                    .cmp(&b.domain_name.as_deref().unwrap_or("").to_lowercase()),
                5 => a.action_taken.cmp(&b.action_taken),
                _ => std::cmp::Ordering::Equal,
            };
            let directed = if dir == SortDirection::Ascending { cmp } else { cmp.reverse() };
            directed.then_with(|| b.id.cmp(&a.id))
        });
    }

    pub fn toggle_sort_port_rules(&mut self, col: usize) {
        let sel_id = self.port_rules.get(self.selected_port_rule_idx).map(|r| r.id);
        if self.port_rules_sort.0 == col {
            self.port_rules_sort.1 = self.port_rules_sort.1.toggle();
        } else {
            self.port_rules_sort = (col, SortDirection::Ascending);
        }
        self.apply_sort_port_rules();
        if let Some(id) = sel_id {
            if let Some(pos) = self.port_rules.iter().position(|r| r.id == id) {
                self.selected_port_rule_idx = pos;
            }
        }
        self.save_sort_prefs();
    }

    pub fn apply_sort_port_rules(&mut self) {
        let (col, dir) = self.port_rules_sort;
        let conns = &self.connections;
        self.port_rules.sort_by(|a, b| {
            let cmp = match col {
                0 => a.port_start.cmp(&b.port_start).then_with(|| a.port_end.cmp(&b.port_end)),
                1 => format!("{}", a.protocol).cmp(&format!("{}", b.protocol)),
                2 => format!("{}", a.direction).cmp(&format!("{}", b.direction)),
                3 => format!("{}", a.action).cmp(&format!("{}", b.action)),
                4 => {
                    let ca = Self::count_active_connections_for_port_rule(conns, a);
                    let cb = Self::count_active_connections_for_port_rule(conns, b);
                    ca.cmp(&cb).then_with(|| a.hit_count.cmp(&b.hit_count))
                }
                5 => a.description.to_lowercase().cmp(&b.description.to_lowercase()),
                _ => std::cmp::Ordering::Equal,
            };
            let directed = if dir == SortDirection::Ascending { cmp } else { cmp.reverse() };
            directed
                .then_with(|| a.port_start.cmp(&b.port_start))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    pub fn toggle_sort_port_detail(&mut self, col: usize) {
        if self.port_detail_sort.0 == col {
            self.port_detail_sort.1 = self.port_detail_sort.1.toggle();
        } else {
            self.port_detail_sort = (col, SortDirection::Ascending);
        }
        self.save_sort_prefs();
    }

    /// Devuelve las conexiones coincidentes con la regla de puerto seleccionada, ordenadas según `port_detail_sort`.
    pub fn sorted_port_detail_connections(&self) -> Vec<&ActiveConnectionInfo> {
        let Some(rule) = self.port_rules.get(self.selected_port_rule_idx) else {
            return Vec::new();
        };
        let mut conns: Vec<&ActiveConnectionInfo> = self
            .connections
            .iter()
            .filter(|c| {
                let l_port = c.local_addr.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).unwrap_or(0);
                let r_port = c.remote_addr.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).unwrap_or(0);
                (l_port >= rule.port_start && l_port <= rule.port_end)
                    || (r_port >= rule.port_start && r_port <= rule.port_end)
            })
            .collect();

        let (col, dir) = self.port_detail_sort;
        conns.sort_by(|a, b| {
            let cmp = match col {
                0 => a.pid.cmp(&b.pid),
                1 => a.process_name.to_lowercase().cmp(&b.process_name.to_lowercase()),
                2 => a.local_addr.cmp(&b.local_addr),
                3 => a.remote_addr.cmp(&b.remote_addr),
                4 => a.state.cmp(&b.state),
                _ => std::cmp::Ordering::Equal,
            };
            let directed = if dir == SortDirection::Ascending { cmp } else { cmp.reverse() };
            directed
                .then_with(|| a.process_name.to_lowercase().cmp(&b.process_name.to_lowercase()))
                .then_with(|| a.pid.cmp(&b.pid))
                .then_with(|| a.local_addr.cmp(&b.local_addr))
                .then_with(|| a.remote_addr.cmp(&b.remote_addr))
        });
        conns
    }

    pub fn toggle_sort_ip_rules(&mut self, col: usize) {
        let sel_id = self.ip_rules.get(self.selected_ip_rule_idx).map(|r| r.id);
        if self.ip_rules_sort.0 == col {
            self.ip_rules_sort.1 = self.ip_rules_sort.1.toggle();
        } else {
            self.ip_rules_sort = (col, SortDirection::Ascending);
        }
        self.apply_sort_ip_rules();
        if let Some(id) = sel_id {
            if let Some(pos) = self.ip_rules.iter().position(|r| r.id == id) {
                self.selected_ip_rule_idx = pos;
            }
        }
        self.save_sort_prefs();
    }

    pub fn apply_sort_ip_rules(&mut self) {
        let (col, dir) = self.ip_rules_sort;
        self.ip_rules.sort_by(|a, b| {
            let cmp = match col {
                0 => a.target.cmp(&b.target),
                1 => format!("{}", a.action).cmp(&format!("{}", b.action)),
                2 => a.wfp_filter_id.is_some().cmp(&b.wfp_filter_id.is_some()),
                3 => a.description.to_lowercase().cmp(&b.description.to_lowercase()),
                _ => std::cmp::Ordering::Equal,
            };
            let directed = if dir == SortDirection::Ascending { cmp } else { cmp.reverse() };
            directed
                .then_with(|| a.target.cmp(&b.target))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    pub fn add_packet(&mut self, packet: CapturedPacket) {
        let sel_id = if !self.sniffer_follow_latest {
            self.packets.get(self.selected_packet_idx).map(|p| p.id)
        } else {
            None
        };

        if self.packets.len() >= 200 {
            // Eliminar el paquete más antiguo por (timestamp, id), sin asumir que está en índice 0
            if let Some((oldest_idx, _)) = self
                .packets
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| (p.timestamp, p.id))
            {
                self.packets.remove(oldest_idx);
            }
        }

        let new_id = packet.id;
        self.packets.push(packet);
        self.apply_sort_sniffer();

        if self.sniffer_follow_latest && self.sniffer_scroll == 0 {
            if self.sniffer_sort == (0, SortDirection::Descending) {
                self.selected_packet_idx = 0;
            } else if let Some(pos) = self.packets.iter().position(|p| p.id == new_id) {
                self.selected_packet_idx = pos;
            }
        } else if let Some(id) = sel_id {
            if let Some(pos) = self.packets.iter().position(|p| p.id == id) {
                self.selected_packet_idx = pos;
            } else if !self.packets.is_empty() && self.selected_packet_idx >= self.packets.len() {
                self.selected_packet_idx = self.packets.len() - 1;
            }
        }
    }

    pub fn set_status(&mut self, msg: &str) {
        self.status_message = Some((msg.to_string(), Utc::now()));
    }

    /// Elimina de la cola todas las alertas pendientes asociadas a la misma aplicación
    pub fn purge_prompts_for_path(&mut self, exe_path: &str) -> usize {
        let initial_len = self.active_prompt.len();
        self.active_prompt.retain(|p| !p.process_path.eq_ignore_ascii_case(exe_path));
        initial_len.saturating_sub(self.active_prompt.len())
    }

    /// Elimina de la cola de integridad todas las alertas asociadas a una ruta específica
    pub fn purge_integrity_for_path(&mut self, exe_path: &str) -> usize {
        let initial_len = self.active_integrity_prompt.len();
        self.active_integrity_prompt.retain(|(_, p, _, _)| !p.eq_ignore_ascii_case(exe_path));
        initial_len.saturating_sub(self.active_integrity_prompt.len())
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}
