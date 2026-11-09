use ratatui::layout::Rect;
use crate::app::{AppState, ActiveTab};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuiAction {
    SwitchTab(ActiveTab),
    ToggleKillSwitch,
    ToggleSilentMode,
    ToggleSniffer,
    QuickBlockIp(String),
    QuickBlockPort(u16),
    QuickBlockApp(String),
    RespondPrompt {
        prompt_id: u64,
        allow: bool,
        duration_seconds: Option<u64>,
    },
    RespondTicketPrompt {
        request_id: String,
        approved: bool,
        duration_seconds: Option<u64>,
    },
    DismissExpiredNotice,
    UpdateAppHash(String),
    BlockModifiedApp(String),
    SetTelemetryProfile(String),
    None,
}

pub fn contains_point(rect: Rect, x: u16, y: u16) -> bool {
    x >= rect.x && x < rect.x + rect.width && y >= rect.y && y < rect.y + rect.height
}

pub fn handle_mouse_click(app: &mut AppState, x: u16, y: u16) -> TuiAction {
    let areas = &app.layout_areas;

    // 1. Si hay modal de expiración abierto, atender clic en modal
    if app.expired_notice.is_some() {
        if contains_point(areas.modal_btn_close_notif, x, y) {
            app.expired_notice = None;
            return TuiAction::DismissExpiredNotice;
        }
        // Permitir Kill Switch de emergencia aunque haya aviso de regla expirada
        if contains_point(areas.kill_switch_btn, x, y) {
            return TuiAction::ToggleKillSwitch;
        }
        return TuiAction::None;
    }

    // 2. Si hay modal de Advertencia de Integridad (binario modificado/actualizado)
    if let Some((_, exe_path, _, _)) = &app.active_integrity_prompt {
        let path_clone = exe_path.clone();
        if contains_point(areas.modal_integrity_btn_update, x, y) {
            app.active_integrity_prompt = None;
            return TuiAction::UpdateAppHash(path_clone);
        }
        if contains_point(areas.modal_integrity_btn_block, x, y) {
            app.active_integrity_prompt = None;
            return TuiAction::BlockModifiedApp(path_clone);
        }
        if contains_point(areas.kill_switch_btn, x, y) {
            return TuiAction::ToggleKillSwitch;
        }
        return TuiAction::None;
    }

    // 3. Si hay modal de Solicitud de Ticket de API abierto
    if let Some(req) = &app.active_ticket_prompt {
        let req_id = req.request_id.clone();
        if contains_point(areas.modal_ticket_btn_always, x, y) {
            app.active_ticket_prompt = None;
            return TuiAction::RespondTicketPrompt { request_id: req_id, approved: true, duration_seconds: None };
        }
        if contains_point(areas.modal_ticket_btn_6m, x, y) {
            app.active_ticket_prompt = None;
            return TuiAction::RespondTicketPrompt { request_id: req_id, approved: true, duration_seconds: Some(360) };
        }
        if contains_point(areas.modal_ticket_btn_15m, x, y) {
            app.active_ticket_prompt = None;
            return TuiAction::RespondTicketPrompt { request_id: req_id, approved: true, duration_seconds: Some(900) };
        }
        if contains_point(areas.modal_ticket_btn_1h, x, y) {
            app.active_ticket_prompt = None;
            return TuiAction::RespondTicketPrompt { request_id: req_id, approved: true, duration_seconds: Some(3600) };
        }
        if contains_point(areas.modal_ticket_btn_deny, x, y) {
            app.active_ticket_prompt = None;
            return TuiAction::RespondTicketPrompt { request_id: req_id, approved: false, duration_seconds: None };
        }
        // Permitir Kill Switch de emergencia aunque haya modal de ticket activo
        if contains_point(areas.kill_switch_btn, x, y) {
            return TuiAction::ToggleKillSwitch;
        }
        return TuiAction::None;
    }

    // 3. Si hay modal de Alerta de Conexión abierto, atender botones del modal
    if let Some(prompt) = app.active_prompt.front() {
        let p_id = prompt.prompt_id;
        if contains_point(areas.modal_btn_block_always, x, y) {
            return TuiAction::RespondPrompt { prompt_id: p_id, allow: false, duration_seconds: None };
        }
        if contains_point(areas.modal_btn_allow_5m, x, y) {
            return TuiAction::RespondPrompt { prompt_id: p_id, allow: true, duration_seconds: Some(300) };
        }
        if contains_point(areas.modal_btn_allow_1h, x, y) {
            return TuiAction::RespondPrompt { prompt_id: p_id, allow: true, duration_seconds: Some(3600) };
        }
        if contains_point(areas.modal_btn_allow_always, x, y) {
            return TuiAction::RespondPrompt { prompt_id: p_id, allow: true, duration_seconds: None };
        }
        // Permitir Kill Switch de emergencia aunque haya un modal activo
        if contains_point(areas.kill_switch_btn, x, y) {
            return TuiAction::ToggleKillSwitch;
        }
        return TuiAction::None;
    }

    // 3. Clics en la Barra Superior (Botones Globales y Pestañas)
    if contains_point(areas.kill_switch_btn, x, y) {
        return TuiAction::ToggleKillSwitch;
    }
    if contains_point(areas.silent_mode_btn, x, y) {
        return TuiAction::ToggleSilentMode;
    }

    for (idx, tab_rect) in areas.tabs.iter().enumerate() {
        if contains_point(*tab_rect, x, y) {
            app.active_tab = ActiveTab::from_index(idx);
            return TuiAction::SwitchTab(app.active_tab);
        }
    }

    // 4. Clics específicos según pestaña activa
    match app.active_tab {
        ActiveTab::Sniffer => {
            if contains_point(areas.sniffer_toggle_btn, x, y) {
                return TuiAction::ToggleSniffer;
            }

            // Clic en fila de la tabla de paquetes
            if contains_point(areas.packet_table, x, y) && y >= areas.packet_table.y + 2 {
                let row_offset = (y - (areas.packet_table.y + 2)) as usize;
                let visible_height = areas.packet_table.height.saturating_sub(4) as usize;
                let total = app.packets.len();
                let max_scroll = total.saturating_sub(visible_height.max(1));
                let current_scroll = app.sniffer_scroll.min(max_scroll);
                let target_rev = current_scroll + row_offset;
                if target_rev < total {
                    app.selected_packet_idx = total - 1 - target_rev;
                    app.sniffer_inspector_scroll = 0;
                }
            }

            // Clic en botones de acción rápida
            let is_ip_click = contains_point(areas.block_ip_btn, x, y);
            let is_port_click = contains_point(areas.block_port_btn, x, y);
            let is_app_click = contains_point(areas.block_app_btn, x, y);

            if is_ip_click || is_port_click || is_app_click {
                let packet_data = app.packets.get(app.selected_packet_idx)
                    .map(|pkt| (pkt.dst_ip.clone(), pkt.dst_port, pkt.process_path.clone()));

                if let Some((dst_ip, dst_port, process_path)) = packet_data {
                    if is_ip_click {
                        return TuiAction::QuickBlockIp(dst_ip);
                    }
                    if is_port_click {
                        if let Some(p) = dst_port {
                            return TuiAction::QuickBlockPort(p);
                        } else {
                            app.set_status("[!] El paquete seleccionado no especifica un puerto de destino");
                        }
                    }
                    if is_app_click {
                        if let Some(path) = process_path {
                            return TuiAction::QuickBlockApp(path);
                        } else {
                            app.set_status("[!] Tráfico de sistema o sin ruta de aplicación asociada para bloquear");
                        }
                    }
                } else {
                    app.set_status("[!] Debe seleccionar un paquete en la tabla antes de bloquearlo");
                }
            }
        }
        ActiveTab::AppRules => {
            // Clic sobre una fila de la tabla de Reglas de Aplicaciones
            if contains_point(areas.content_area, x, y) && y >= areas.content_area.y + 2 {
                let row_offset = (y - (areas.content_area.y + 2)) as usize;
                let visible_height = areas.content_area.height.saturating_sub(4) as usize;
                let total = app.app_rules.len();
                let max_scroll = total.saturating_sub(visible_height.max(1));
                let current_scroll = app.rules_scroll.min(max_scroll);
                let target_idx = current_scroll + row_offset;
                if target_idx < total {
                    app.selected_rule_idx = target_idx;
                    if let Some(rule) = app.app_rules.get(target_idx) {
                        app.set_status(&format!("Seleccionada: {} | [B] Bloquear | [A] Permitir", rule.name));
                    }
                }
            }
        }
        ActiveTab::Telemetry => {
            if contains_point(areas.btn_telemetry_balanced, x, y) {
                return TuiAction::SetTelemetryProfile("Balanceado".to_string());
            }
            if contains_point(areas.btn_telemetry_aggressive, x, y) {
                return TuiAction::SetTelemetryProfile("Agresivo".to_string());
            }
            if contains_point(areas.btn_telemetry_strict, x, y) {
                return TuiAction::SetTelemetryProfile("Aislamiento Total".to_string());
            }
            if contains_point(areas.btn_telemetry_off, x, y) {
                return TuiAction::SetTelemetryProfile("Desactivado".to_string());
            }
        }
        _ => {}
    }

    TuiAction::None
}

pub fn handle_mouse_scroll(app: &mut AppState, x: u16, y: u16, is_down: bool) {
    let delta = 3; // 3 filas por muesca estándar de Windows
    match app.active_tab {
        ActiveTab::Sniffer => {
            // Si el cursor está sobre el panel de inspección profunda
            if contains_point(app.layout_areas.inspector_area, x, y) {
                if is_down {
                    app.sniffer_inspector_scroll = app.sniffer_inspector_scroll.saturating_add(delta);
                } else {
                    app.sniffer_inspector_scroll = app.sniffer_inspector_scroll.saturating_sub(delta);
                }
            } else {
                // Sobre la tabla de paquetes o área general del sniffer
                let total = app.packets.len();
                let visible_height = app.layout_areas.packet_table.height.saturating_sub(4) as usize;
                let max_scroll = total.saturating_sub(visible_height.max(1));

                if is_down {
                    // Scroll abajo: avanzar hacia paquetes más antiguos en la lista
                    app.sniffer_scroll = (app.sniffer_scroll + delta).min(max_scroll);
                } else {
                    // Scroll arriba: retroceder hacia los paquetes más recientes (tiempo real)
                    app.sniffer_scroll = app.sniffer_scroll.saturating_sub(delta);
                }

                // Sincronizar el paquete seleccionado visible al desplazarse
                if total > 0 {
                    let target_rev = app.sniffer_scroll.min(total - 1);
                    app.selected_packet_idx = total - 1 - target_rev;
                    app.sniffer_inspector_scroll = 0;
                }
            }
        }
        ActiveTab::AppRules => {
            let total = app.app_rules.len();
            let visible_height = app.layout_areas.content_area.height.saturating_sub(4) as usize;
            let max_scroll = total.saturating_sub(visible_height.max(1));
            if is_down {
                app.rules_scroll = (app.rules_scroll + delta).min(max_scroll);
            } else {
                app.rules_scroll = app.rules_scroll.saturating_sub(delta);
            }
        }
        ActiveTab::PortRules => {
            let total = app.port_rules.len();
            let visible_height = app.layout_areas.content_area.height.saturating_sub(4) as usize;
            let max_scroll = total.saturating_sub(visible_height.max(1));
            if is_down {
                app.port_rules_scroll = (app.port_rules_scroll + delta).min(max_scroll);
            } else {
                app.port_rules_scroll = app.port_rules_scroll.saturating_sub(delta);
            }
        }
        ActiveTab::Telemetry => {
            let total = firewallx_telemetry::TELEMETRY_DOMAINS.len().max(firewallx_telemetry::TELEMETRY_SERVICES.len());
            let max_scroll = total.saturating_sub(5);
            if is_down {
                app.telemetry_scroll = (app.telemetry_scroll + delta).min(max_scroll);
            } else {
                app.telemetry_scroll = app.telemetry_scroll.saturating_sub(delta);
            }
        }
        ActiveTab::Connections => {
            let total = app.connections.len();
            let visible_height = app.layout_areas.content_area.height.saturating_sub(4) as usize;
            let max_scroll = total.saturating_sub(visible_height.max(1));
            if is_down {
                app.connections_scroll = (app.connections_scroll + delta).min(max_scroll);
            } else {
                app.connections_scroll = app.connections_scroll.saturating_sub(delta);
            }
        }
        _ => {}
    }
}
