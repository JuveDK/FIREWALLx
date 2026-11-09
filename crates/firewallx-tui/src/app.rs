use std::collections::VecDeque;
use chrono::{DateTime, Utc};
use ratatui::layout::Rect;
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

#[derive(Default)]
pub struct LayoutAreas {
    pub tabs: Vec<Rect>,
    pub kill_switch_btn: Rect,
    pub silent_mode_btn: Rect,
    pub sniffer_toggle_btn: Rect,
    pub packet_table: Rect,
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
    pub sniffer_scroll: usize,
    pub sniffer_inspector_scroll: usize,
    pub rules_scroll: usize,
    pub port_rules_scroll: usize,
    pub telemetry_scroll: usize,
    pub connections_scroll: usize,
    pub active_prompt: VecDeque<AppPrompt>,
    pub active_integrity_prompt: Option<(String, String, String, String)>, // (app_name, exe_path, expected_hash, current_hash)
    pub active_ticket_prompt: Option<ApiTicketRequest>,
    pub active_api_tickets_count: usize,
    pub expired_notice: Option<(String, String, DateTime<Utc>)>,
    pub status_message: Option<(String, DateTime<Utc>)>,
    pub kill_switch_confirm_pending: bool,
    pub next_app_armed: bool,
    pub layout_areas: LayoutAreas,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            active_tab: ActiveTab::Dashboard,
            mode: FirewallMode::Interactive,
            telemetry_profile: "Balanceado".to_string(),
            sniffer_active: false,
            kill_switch_active: false,
            silent_mode_active: false,
            next_app_armed: false,
            active_integrity_prompt: None,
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
            sniffer_scroll: 0,
            sniffer_inspector_scroll: 0,
            rules_scroll: 0,
            port_rules_scroll: 0,
            telemetry_scroll: 0,
            connections_scroll: 0,
            active_prompt: VecDeque::new(),
            active_ticket_prompt: None,
            active_api_tickets_count: 0,
            expired_notice: None,
            status_message: Some(("Conectado al Demonio FIREWALLx".to_string(), Utc::now())),
            kill_switch_confirm_pending: false,
            layout_areas: LayoutAreas::default(),
        }
    }

    pub fn add_packet(&mut self, packet: CapturedPacket) {
        if self.packets.len() >= 200 {
            self.packets.remove(0);
            if self.sniffer_scroll > 0 {
                self.sniffer_scroll = self.sniffer_scroll.saturating_sub(1);
            }
            self.selected_packet_idx = self.selected_packet_idx.saturating_sub(1);
        }
        self.packets.push(packet);
        if self.sniffer_scroll == 0 {
            self.selected_packet_idx = self.packets.len().saturating_sub(1);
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
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}
