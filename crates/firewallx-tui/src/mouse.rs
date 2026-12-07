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
    QuickAllowApp(String),
    ToggleAppVpnOnly,
    DeleteAppRule(u64),
    DeletePortRule(u64),
    DeleteIpRule(u64),
    TerminateConnection(u32),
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
    DismissExpiredNotice(String),
    UpdateAppHash(String),
    BlockModifiedApp(String),
    SetTelemetryProfile(String),
    OpenAddPortModal,
    CloseAddPortModal,
    SubmitAddPortRule,
    None,
}

pub fn contains_point(rect: Rect, x: u16, y: u16) -> bool {
    x >= rect.x && x < rect.x + rect.width && y >= rect.y && y < rect.y + rect.height
}

fn get_clicked_column(header_cols: &[Rect], table_rect: Rect, click_x: u16, fallback_pcts: &[u16]) -> usize {
    if !header_cols.is_empty() {
        for (i, col_rect) in header_cols.iter().enumerate() {
            // Incluir el 1 carácter de separación (column_spacing) a la derecha para evitar zonas muertas
            if click_x >= col_rect.x && click_x <= col_rect.x.saturating_add(col_rect.width) {
                return i;
            }
        }
        if let Some(first) = header_cols.first() {
            if click_x < first.x {
                return 0;
            }
        }
        return header_cols.len().saturating_sub(1);
    }

    let inner_w = table_rect.width.saturating_sub(2).max(1) as u32;
    let mut current_x = table_rect.x + 1;
    for (i, &p) in fallback_pcts.iter().enumerate() {
        let w = ((inner_w * p as u32) / 100).max(1) as u16;
        if click_x >= current_x && click_x < current_x + w {
            return i;
        }
        current_x = current_x.saturating_add(w);
    }
    fallback_pcts.len().saturating_sub(1)
}

pub fn handle_mouse_click(app: &mut AppState, x: u16, y: u16) -> TuiAction {
    let areas = app.layout_areas.clone();

    // Prioridad de modales estrictamente sincronizada con ui.rs y main.rs:
    // 1. Modal de Agregar Regla de Puerto
    if app.add_port_modal_open {
        if contains_point(areas.modal_add_port_save_btn, x, y) {
            return TuiAction::SubmitAddPortRule;
        }
        if contains_point(areas.modal_add_port_cancel_btn, x, y) {
            app.add_port_modal_open = false;
            return TuiAction::CloseAddPortModal;
        }
        if contains_point(areas.modal_add_port_field_port, x, y) {
            app.add_port_active_field = 0;
            return TuiAction::None;
        }
        if contains_point(areas.modal_add_port_field_proto, x, y) {
            app.add_port_active_field = 1;
            app.add_port_input_protocol = (app.add_port_input_protocol + 1) % 3;
            return TuiAction::None;
        }
        if contains_point(areas.modal_add_port_field_dir, x, y) {
            app.add_port_active_field = 2;
            app.add_port_input_direction = (app.add_port_input_direction + 1) % 3;
            return TuiAction::None;
        }
        if contains_point(areas.modal_add_port_field_act, x, y) {
            app.add_port_active_field = 3;
            app.add_port_input_action = if app.add_port_input_action == 0 { 1 } else { 0 };
            return TuiAction::None;
        }
        if contains_point(areas.modal_add_port_field_desc, x, y) {
            app.add_port_active_field = 4;
            return TuiAction::None;
        }
        if contains_point(areas.kill_switch_btn, x, y) {
            return TuiAction::ToggleKillSwitch;
        }
        return TuiAction::None;
    }

    // 2. Modal de Advertencia de Integridad (binario modificado/actualizado)
    if let Some((_, exe_path, _, _)) = app.active_integrity_prompt.front().cloned() {
        if contains_point(areas.modal_integrity_btn_update, x, y) {
            app.purge_integrity_for_path(&exe_path);
            return TuiAction::UpdateAppHash(exe_path);
        }
        if contains_point(areas.modal_integrity_btn_block, x, y) {
            app.purge_integrity_for_path(&exe_path);
            return TuiAction::BlockModifiedApp(exe_path);
        }
        if contains_point(areas.kill_switch_btn, x, y) {
            return TuiAction::ToggleKillSwitch;
        }
        return TuiAction::None;
    }

    // 3. Modal de Solicitud de Ticket de API abierto
    if let Some(req) = app.active_ticket_prompt.front().cloned() {
        let req_id = req.request_id;
        if contains_point(areas.modal_ticket_btn_always, x, y) {
            app.active_ticket_prompt.pop_front();
            return TuiAction::RespondTicketPrompt { request_id: req_id, approved: true, duration_seconds: None };
        }
        if contains_point(areas.modal_ticket_btn_6m, x, y) {
            app.active_ticket_prompt.pop_front();
            return TuiAction::RespondTicketPrompt { request_id: req_id, approved: true, duration_seconds: Some(360) };
        }
        if contains_point(areas.modal_ticket_btn_15m, x, y) {
            app.active_ticket_prompt.pop_front();
            return TuiAction::RespondTicketPrompt { request_id: req_id, approved: true, duration_seconds: Some(900) };
        }
        if contains_point(areas.modal_ticket_btn_1h, x, y) {
            app.active_ticket_prompt.pop_front();
            return TuiAction::RespondTicketPrompt { request_id: req_id, approved: true, duration_seconds: Some(3600) };
        }
        if contains_point(areas.modal_ticket_btn_deny, x, y) {
            app.active_ticket_prompt.pop_front();
            return TuiAction::RespondTicketPrompt { request_id: req_id, approved: false, duration_seconds: None };
        }
        // Permitir Kill Switch de emergencia aunque haya modal de ticket activo
        if contains_point(areas.kill_switch_btn, x, y) {
            return TuiAction::ToggleKillSwitch;
        }
        return TuiAction::None;
    }

    // 4. Modal de Alerta de Conexión abierto, atender botones del modal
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

    // 5. Modal de expiración de regla temporal abierto
    if let Some((_, exe_path, _)) = app.expired_notice.front().cloned() {
        if contains_point(areas.modal_btn_close_notif, x, y) {
            app.expired_notice.pop_front();
            return TuiAction::DismissExpiredNotice(exe_path);
        }
        // Permitir Kill Switch de emergencia aunque haya aviso de regla expirada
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

            // Clic en encabezado para ordenar o en fila de la tabla de paquetes
            if contains_point(areas.packet_table, x, y) {
                if y == areas.packet_table.y + 1 {
                    let col = get_clicked_column(&areas.sniffer_header_cols, areas.packet_table, x, &[11, 9, 20, 22, 20, 18]);
                    app.toggle_sort_sniffer(col);
                    let col_names = ["Hora", "Proto", "Aplicación", "Destino", "Dominio / SNI", "Estado"];
                    let name = col_names.get(col).copied().unwrap_or("Columna");
                    app.set_status(&format!("Orden Verificador: {}{}", name, app.sniffer_sort.1.indicator()));
                    return TuiAction::None;
                } else if y >= areas.packet_table.y + 2 {
                    let row_offset = (y - (areas.packet_table.y + 2)) as usize;
                    let visible_height = areas.packet_table.height.saturating_sub(4) as usize;
                    let total = app.packets.len();
                    let max_scroll = total.saturating_sub(visible_height.max(1));
                    let current_scroll = app.sniffer_scroll.min(max_scroll);
                    let target_idx = current_scroll + row_offset;
                    if target_idx < total {
                        app.selected_packet_idx = target_idx;
                        app.sniffer_inspector_scroll = 0;
                        app.sniffer_follow_latest = false;
                    }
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
            if contains_point(areas.btn_app_block, x, y) {
                if let Some(rule) = app.app_rules.get(app.selected_rule_idx) {
                    return TuiAction::QuickBlockApp(rule.exe_path.clone());
                }
            }
            if contains_point(areas.btn_app_allow, x, y) {
                if let Some(rule) = app.app_rules.get(app.selected_rule_idx) {
                    return TuiAction::QuickAllowApp(rule.exe_path.clone());
                }
            }
            if contains_point(areas.btn_app_vpn, x, y) {
                return TuiAction::ToggleAppVpnOnly;
            }
            if contains_point(areas.btn_app_delete, x, y) {
                if let Some(rule) = app.app_rules.get(app.selected_rule_idx) {
                    return TuiAction::DeleteAppRule(rule.id);
                }
            }

            // Clic en encabezado para ordenar o sobre una fila de la tabla de Reglas de Aplicaciones
            let table_area = if areas.app_rules_table.width > 0 { areas.app_rules_table } else { areas.content_area };
            if contains_point(table_area, x, y) {
                if y == table_area.y + 1 {
                    let col = get_clicked_column(&areas.app_rules_header_cols, table_area, x, &[17, 9, 14, 9, 8, 11, 32]);
                    app.toggle_sort_app_rules(col);
                    let col_names = ["Aplicación", "Acción", "Origen / Rango", "Dirección", "Hash", "Alcance", "Ruta Ejecutable"];
                    let name = col_names.get(col).copied().unwrap_or("Columna");
                    app.set_status(&format!("Orden Apps: {}{}", name, app.app_rules_sort.1.indicator()));
                    return TuiAction::None;
                } else if y >= table_area.y + 2 {
                    let row_offset = (y - (table_area.y + 2)) as usize;
                    let visible_height = table_area.height.saturating_sub(4) as usize;
                    let total = app.app_rules.len();
                    let max_scroll = total.saturating_sub(visible_height.max(1));
                    let current_scroll = app.rules_scroll.min(max_scroll);
                    let target_idx = current_scroll + row_offset;
                    if target_idx < total {
                        app.selected_rule_idx = target_idx;
                        if let Some(rule) = app.app_rules.get(target_idx) {
                            app.set_status(&format!("Seleccionada: {} | [B] Bloquear | [A] Permitir | [V] VPN | [D] Eliminar", rule.name));
                        }
                    }
                }
            }
        }
        ActiveTab::Connections => {
            if contains_point(areas.btn_conn_block_app, x, y) {
                if let Some(conn) = app.connections.get(app.selected_connection_idx) {
                    let path = conn.process_path.clone().unwrap_or_else(|| conn.process_name.clone());
                    return TuiAction::QuickBlockApp(path);
                }
            }
            if contains_point(areas.btn_conn_allow_app, x, y) {
                if let Some(conn) = app.connections.get(app.selected_connection_idx) {
                    let path = conn.process_path.clone().unwrap_or_else(|| conn.process_name.clone());
                    return TuiAction::QuickAllowApp(path);
                }
            }
            if contains_point(areas.btn_conn_block_port, x, y) {
                if let Some(conn) = app.connections.get(app.selected_connection_idx) {
                    if let Some((_, port_str)) = conn.remote_addr.rsplit_once(':') {
                        if let Ok(p) = port_str.parse::<u16>() {
                            if p > 0 {
                                return TuiAction::QuickBlockPort(p);
                            }
                        }
                    }
                    app.set_status("[!] Puerto remoto no válido para bloqueo");
                }
            }
            if contains_point(areas.btn_conn_block_ip, x, y) {
                if let Some(conn) = app.connections.get(app.selected_connection_idx) {
                    if let Some((ip_str, _)) = conn.remote_addr.rsplit_once(':') {
                        let clean_ip = ip_str.trim_matches('[').trim_matches(']');
                        if !clean_ip.is_empty() && clean_ip != "*" && clean_ip != "0.0.0.0" {
                            return TuiAction::QuickBlockIp(clean_ip.to_string());
                        }
                    }
                    app.set_status("[!] Dirección IP remota no válida para bloqueo");
                }
            }
            if contains_point(areas.btn_conn_terminate, x, y) {
                if let Some(conn) = app.connections.get(app.selected_connection_idx) {
                    return TuiAction::TerminateConnection(conn.pid);
                }
            }

            // Clic en encabezado para ordenar o en fila de la tabla de Conexiones
            let table_area = if areas.connections_table.width > 0 { areas.connections_table } else { areas.content_area };
            if contains_point(table_area, x, y) {
                if y == table_area.y + 1 {
                    let col = get_clicked_column(&areas.connections_header_cols, table_area, x, &[8, 22, 8, 24, 24, 14]);
                    app.toggle_sort_connections(col);
                    let col_names = ["Proto", "Proceso", "PID", "Dirección Local", "Dirección Remota", "Estado"];
                    let name = col_names.get(col).copied().unwrap_or("Columna");
                    app.set_status(&format!("Orden Conexiones: {}{}", name, app.connections_sort.1.indicator()));
                    return TuiAction::None;
                } else if y >= table_area.y + 2 {
                    let row_offset = (y - (table_area.y + 2)) as usize;
                    let visible_height = table_area.height.saturating_sub(4) as usize;
                    let total = app.connections.len();
                    let max_scroll = total.saturating_sub(visible_height.max(1));
                    let current_scroll = app.connections_scroll.min(max_scroll);
                    let target_idx = current_scroll + row_offset;
                    if target_idx < total {
                        app.selected_connection_idx = target_idx;
                        if let Some(conn) = app.connections.get(target_idx) {
                            app.set_status(&format!("Conexión Seleccionada: {} (PID: {}) | [B] Bloq App | [A] Permitir App | [P] Bloq Pto | [I] Bloq IP | [X] Cortar", conn.process_name, conn.pid));
                        }
                    }
                }
            }
        }
        ActiveTab::PortRules => {
            if contains_point(areas.btn_port_add, x, y) {
                app.add_port_modal_open = true;
                app.add_port_active_field = 0;
                return TuiAction::OpenAddPortModal;
            }
            if contains_point(areas.btn_port_delete, x, y) {
                if let Some(rule) = app.port_rules.get(app.selected_port_rule_idx) {
                    return TuiAction::DeletePortRule(rule.id);
                }
            }
            if contains_point(areas.btn_ip_delete, x, y) {
                if let Some(rule) = app.ip_rules.get(app.selected_ip_rule_idx) {
                    return TuiAction::DeleteIpRule(rule.id);
                }
            }

            // Clic en encabezado para ordenar o en fila de la tabla de Puertos
            if contains_point(areas.port_rules_table, x, y) {
                app.active_port_subview = 0;
                if y == areas.port_rules_table.y + 1 {
                    let col = get_clicked_column(&areas.port_rules_header_cols, areas.port_rules_table, x, &[11, 10, 11, 10, 28, 30]);
                    app.toggle_sort_port_rules(col);
                    let col_names = ["Puerto(s)", "Protocolo", "Dirección", "Acción", "IPs Conectadas / En Uso", "Descripción"];
                    let name = col_names.get(col).copied().unwrap_or("Columna");
                    app.set_status(&format!("Orden Puertos: {}{}", name, app.port_rules_sort.1.indicator()));
                    return TuiAction::None;
                } else if y >= areas.port_rules_table.y + 2 {
                    let row_offset = (y - (areas.port_rules_table.y + 2)) as usize;
                    let visible_height = areas.port_rules_table.height.saturating_sub(4) as usize;
                    let total = app.port_rules.len();
                    let max_scroll = total.saturating_sub(visible_height.max(1));
                    let current_scroll = app.port_rules_scroll.min(max_scroll);
                    let target_idx = current_scroll + row_offset;
                    if target_idx < total {
                        app.selected_port_rule_idx = target_idx;
                        if let Some(rule) = app.port_rules.get(target_idx) {
                            app.set_status(&format!("Regla Puerto Seleccionada: {} [{}] | [A] Agregar | [D] Eliminar", rule.port_start, rule.action));
                        }
                    }
                }
            } else if contains_point(areas.port_detail_table, x, y) {
                app.active_port_subview = 1;
                if y == areas.port_detail_table.y + 1 {
                    let col = get_clicked_column(&areas.port_detail_header_cols, areas.port_detail_table, x, &[10, 24, 26, 26, 14]);
                    app.toggle_sort_port_detail(col);
                    let col_names = ["PID / ID", "Proceso / App", "Dirección Local", "Dirección Remota", "Estado"];
                    let name = col_names.get(col).copied().unwrap_or("Columna");
                    app.set_status(&format!("Orden Sockets del Puerto: {}{}", name, app.port_detail_sort.1.indicator()));
                    return TuiAction::None;
                } else if y >= areas.port_detail_table.y + 2 {
                    let row_offset = (y - (areas.port_detail_table.y + 2)) as usize;
                    let visible_height = areas.port_detail_table.height.saturating_sub(4) as usize;
                    let matching_count = app.sorted_port_detail_connections().len();
                    let max_scroll = matching_count.saturating_sub(visible_height.max(1));
                    let current_scroll = app.port_detail_scroll.min(max_scroll);
                    let target_idx = current_scroll + row_offset;
                    if target_idx < matching_count {
                        app.selected_port_conn_idx = target_idx;
                        app.set_status(&format!("Socket {} seleccionado en puerto | Use rueda para desplazar", target_idx + 1));
                    }
                }
            } else if contains_point(areas.ip_rules_table, x, y) {
                app.active_port_subview = 2;
                if y == areas.ip_rules_table.y + 1 {
                    let col = get_clicked_column(&areas.ip_rules_header_cols, areas.ip_rules_table, x, &[22, 12, 18, 48]);
                    app.toggle_sort_ip_rules(col);
                    let col_names = ["IP / Rango CIDR", "Acción", "Filtro Kernel", "Descripción"];
                    let name = col_names.get(col).copied().unwrap_or("Columna");
                    app.set_status(&format!("Orden IPs: {}{}", name, app.ip_rules_sort.1.indicator()));
                    return TuiAction::None;
                } else if y >= areas.ip_rules_table.y + 2 {
                    let row_offset = (y - (areas.ip_rules_table.y + 2)) as usize;
                    let visible_height = areas.ip_rules_table.height.saturating_sub(4) as usize;
                    let total = app.ip_rules.len();
                    let max_scroll = total.saturating_sub(visible_height.max(1));
                    let current_scroll = app.ip_rules_scroll.min(max_scroll);
                    let target_idx = current_scroll + row_offset;
                    if target_idx < total {
                        app.selected_ip_rule_idx = target_idx;
                        if let Some(rule) = app.ip_rules.get(target_idx) {
                            app.set_status(&format!("Regla IP Seleccionada: {} [{}] | [Del] Eliminar", rule.target, rule.action));
                        }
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
                    app.sniffer_scroll = (app.sniffer_scroll + delta).min(max_scroll);
                    app.sniffer_follow_latest = false;
                } else {
                    app.sniffer_scroll = app.sniffer_scroll.saturating_sub(delta);
                    if app.sniffer_scroll == 0 {
                        app.sniffer_follow_latest = true;
                    }
                }

                // Sincronizar el paquete seleccionado visible al desplazarse
                if total > 0 {
                    app.selected_packet_idx = app.sniffer_scroll.min(total - 1);
                    app.sniffer_inspector_scroll = 0;
                }
            }
        }
        ActiveTab::AppRules => {
            let total = app.app_rules.len();
            let visible_height = app.layout_areas.app_rules_table.height.saturating_sub(4) as usize;
            let max_scroll = total.saturating_sub(visible_height.max(1));
            if is_down {
                app.rules_scroll = (app.rules_scroll + delta).min(max_scroll);
            } else {
                app.rules_scroll = app.rules_scroll.saturating_sub(delta);
            }
            if app.selected_rule_idx < app.rules_scroll {
                app.selected_rule_idx = app.rules_scroll;
            } else if app.selected_rule_idx >= app.rules_scroll + visible_height.max(1) {
                app.selected_rule_idx = (app.rules_scroll + visible_height.max(1)).saturating_sub(1);
            }
        }
        ActiveTab::PortRules => {
            if contains_point(app.layout_areas.port_detail_table, x, y) {
                // Scroll en la ventana del medio (sockets en el puerto seleccionado)
                let selected_rule = app.port_rules.get(app.selected_port_rule_idx);
                let matching_count = if let Some(rule) = selected_rule {
                    app.connections.iter().filter(|c| {
                        let l_port = c.local_addr.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).unwrap_or(0);
                        let r_port = c.remote_addr.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).unwrap_or(0);
                        (l_port >= rule.port_start && l_port <= rule.port_end) || (r_port >= rule.port_start && r_port <= rule.port_end)
                    }).count()
                } else {
                    0
                };
                let visible_height = app.layout_areas.port_detail_table.height.saturating_sub(4) as usize;
                let max_scroll = matching_count.saturating_sub(visible_height.max(1));
                if is_down {
                    app.port_detail_scroll = (app.port_detail_scroll + delta).min(max_scroll);
                } else {
                    app.port_detail_scroll = app.port_detail_scroll.saturating_sub(delta);
                }
                if app.selected_port_conn_idx < app.port_detail_scroll {
                    app.selected_port_conn_idx = app.port_detail_scroll;
                } else if app.selected_port_conn_idx >= app.port_detail_scroll + visible_height.max(1) {
                    app.selected_port_conn_idx = (app.port_detail_scroll + visible_height.max(1)).saturating_sub(1);
                }
            } else if contains_point(app.layout_areas.ip_rules_table, x, y) {
                // Scroll en la ventana inferior (reglas IP)
                let total = app.ip_rules.len();
                let visible_height = app.layout_areas.ip_rules_table.height.saturating_sub(4) as usize;
                let max_scroll = total.saturating_sub(visible_height.max(1));
                if is_down {
                    app.ip_rules_scroll = (app.ip_rules_scroll + delta).min(max_scroll);
                } else {
                    app.ip_rules_scroll = app.ip_rules_scroll.saturating_sub(delta);
                }
                if app.selected_ip_rule_idx < app.ip_rules_scroll {
                    app.selected_ip_rule_idx = app.ip_rules_scroll;
                } else if app.selected_ip_rule_idx >= app.ip_rules_scroll + visible_height.max(1) {
                    app.selected_ip_rule_idx = (app.ip_rules_scroll + visible_height.max(1)).saturating_sub(1);
                }
            } else {
                // Scroll en la ventana superior (reglas de puertos)
                let total = app.port_rules.len();
                let visible_height = app.layout_areas.port_rules_table.height.saturating_sub(4) as usize;
                let max_scroll = total.saturating_sub(visible_height.max(1));
                if is_down {
                    app.port_rules_scroll = (app.port_rules_scroll + delta).min(max_scroll);
                } else {
                    app.port_rules_scroll = app.port_rules_scroll.saturating_sub(delta);
                }
                if app.selected_port_rule_idx < app.port_rules_scroll {
                    app.selected_port_rule_idx = app.port_rules_scroll;
                } else if app.selected_port_rule_idx >= app.port_rules_scroll + visible_height.max(1) {
                    app.selected_port_rule_idx = (app.port_rules_scroll + visible_height.max(1)).saturating_sub(1);
                }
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
            let visible_height = app.layout_areas.connections_table.height.saturating_sub(4) as usize;
            let max_scroll = total.saturating_sub(visible_height.max(1));
            if is_down {
                app.connections_scroll = (app.connections_scroll + delta).min(max_scroll);
            } else {
                app.connections_scroll = app.connections_scroll.saturating_sub(delta);
            }
            if app.selected_connection_idx < app.connections_scroll {
                app.selected_connection_idx = app.connections_scroll;
            } else if app.selected_connection_idx >= app.connections_scroll + visible_height.max(1) {
                app.selected_connection_idx = (app.connections_scroll + visible_height.max(1)).saturating_sub(1);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use firewallx_ipc::{ApiScope, ApiTicketRequest, AppOrigin, AppPrompt, NetworkScope};

    #[test]
    fn test_multiple_integrity_prompts_preserved_on_accept() {
        let mut app = AppState::new();
        app.layout_areas.modal_integrity_btn_update = Rect::new(10, 10, 20, 3);
        app.active_integrity_prompt.push_back((
            "Antigravity.exe".to_string(),
            r"C:\Apps\Antigravity.exe".to_string(),
            "old1".to_string(),
            "new1".to_string(),
        ));
        app.active_integrity_prompt.push_back((
            "language_server.exe".to_string(),
            r"C:\Apps\language_server.exe".to_string(),
            "old2".to_string(),
            "new2".to_string(),
        ));

        let act = handle_mouse_click(&mut app, 15, 11);
        assert_eq!(act, TuiAction::UpdateAppHash(r"C:\Apps\Antigravity.exe".to_string()));
        assert_eq!(app.active_integrity_prompt.len(), 1);
        assert_eq!(app.active_integrity_prompt.front().unwrap().0, "language_server.exe");
    }

    #[test]
    fn test_multiple_ticket_and_expired_notices_and_priority() {
        let mut app = AppState::new();
        app.layout_areas.modal_btn_allow_always = Rect::new(50, 10, 15, 3);
        app.layout_areas.modal_btn_close_notif = Rect::new(50, 10, 15, 3);
        app.layout_areas.modal_ticket_btn_always = Rect::new(50, 10, 15, 3);

        app.expired_notice.push_back(("app1.exe".to_string(), r"C:\app1.exe".to_string(), Utc::now()));
        app.expired_notice.push_back(("app2.exe".to_string(), r"C:\app2.exe".to_string(), Utc::now()));
        app.active_prompt.push_back(AppPrompt {
            prompt_id: 7,
            pid: 100,
            process_name: "net.exe".to_string(),
            process_path: r"C:\net.exe".to_string(),
            sha256_hash: None,
            remote_ip: "1.1.1.1".to_string(),
            remote_port: 443,
            protocol: "TCP".to_string(),
            domain: None,
            is_lolbin: false,
            lolbin_warning: None,
            timestamp: Utc::now(),
            origin: AppOrigin::UserManual,
            inherited_port: None,
            vpn_only: false,
            network_scope: NetworkScope::Internet,
        });

        // active_prompt debe tener prioridad sobre expired_notice (igual que ui.rs)
        let act = handle_mouse_click(&mut app, 55, 11);
        assert_eq!(act, TuiAction::RespondPrompt { prompt_id: 7, allow: true, duration_seconds: None });
        assert_eq!(app.expired_notice.len(), 2);

        // Si llega ticket prompt, tiene prioridad sobre active_prompt y mantiene la cola
        app.active_ticket_prompt.push_back(ApiTicketRequest {
            request_id: "r1".to_string(),
            client_name: "c1".to_string(),
            client_pid: 1,
            client_path: r"C:\c1.exe".to_string(),
            scope: ApiScope::ReadOnly,
            timestamp: Utc::now(),
        });
        app.active_ticket_prompt.push_back(ApiTicketRequest {
            request_id: "r2".to_string(),
            client_name: "c2".to_string(),
            client_pid: 2,
            client_path: r"C:\c2.exe".to_string(),
            scope: ApiScope::ReadOnly,
            timestamp: Utc::now(),
        });
        let act_t = handle_mouse_click(&mut app, 55, 11);
        assert_eq!(act_t, TuiAction::RespondTicketPrompt { request_id: "r1".to_string(), approved: true, duration_seconds: None });
        assert_eq!(app.active_ticket_prompt.len(), 1);
        assert_eq!(app.active_ticket_prompt.front().unwrap().request_id, "r2");

        // Al vaciar ticket y prompt, cerrar un expired_notice deja el segundo intacto
        app.active_ticket_prompt.clear();
        app.active_prompt.clear();
        let act_e = handle_mouse_click(&mut app, 55, 11);
        assert_eq!(act_e, TuiAction::DismissExpiredNotice(r"C:\app1.exe".to_string()));
        assert_eq!(app.expired_notice.len(), 1);
        assert_eq!(app.expired_notice.front().unwrap().0, "app2.exe");
    }

    #[test]
    fn test_column_sorting_persists_across_live_refreshes() {
        use crate::app::SortDirection;
        use firewallx_ipc::{ActiveConnectionInfo, AppRule, CapturedPacket, IpRule, NetProtocol, PortRule, RuleAction, RuleDirection};

        let mut app = AppState::new();

        // 1. Conexiones: ordenar por PID descendente y refrescar con orden desordenado
        app.connections_sort = (2, SortDirection::Descending);
        app.update_connections(vec![
            ActiveConnectionInfo {
                protocol: "TCP".into(),
                local_addr: "10.0.0.1:1000".into(),
                remote_addr: "1.1.1.1:443".into(),
                pid: 100,
                process_name: "a.exe".into(),
                state: "ESTABLISHED".into(),
                process_path: Some(r"C:\a.exe".into()),
            },
            ActiveConnectionInfo {
                protocol: "TCP".into(),
                local_addr: "10.0.0.1:2000".into(),
                remote_addr: "8.8.8.8:443".into(),
                pid: 500,
                process_name: "b.exe".into(),
                state: "ESTABLISHED".into(),
                process_path: Some(r"C:\b.exe".into()),
            },
        ]);
        assert_eq!(app.connections[0].pid, 500);
        assert_eq!(app.connections[1].pid, 100);

        // 2. Reglas de Apps, Puertos e IPs: ordenar por columna y refrescar manteniendo selección por ID
        app.app_rules_sort = (0, SortDirection::Descending);
        app.port_rules_sort = (0, SortDirection::Descending);
        app.ip_rules_sort = (0, SortDirection::Descending);
        app.update_rules(
            vec![
                AppRule {
                    id: 1, name: "alpha.exe".into(), exe_path: r"C:\alpha.exe".into(),
                    sha256_hash: None, action: RuleAction::Allow, direction: RuleDirection::Both,
                    is_temporary: false, expires_at: None, service_sid: None, enabled: true,
                    hit_count: 0, created_at: Utc::now(), wfp_filter_id: None,
                    origin: AppOrigin::ExplicitRule, inherited_port: None, vpn_only: false,
                },
                AppRule {
                    id: 2, name: "zeta.exe".into(), exe_path: r"C:\zeta.exe".into(),
                    sha256_hash: None, action: RuleAction::Block, direction: RuleDirection::Both,
                    is_temporary: false, expires_at: None, service_sid: None, enabled: true,
                    hit_count: 0, created_at: Utc::now(), wfp_filter_id: None,
                    origin: AppOrigin::ExplicitRule, inherited_port: None, vpn_only: false,
                },
            ],
            vec![
                PortRule {
                    id: 10, port_start: 80, port_end: 80, protocol: NetProtocol::Tcp,
                    direction: RuleDirection::Outbound, action: RuleAction::Allow,
                    description: "HTTP".into(), enabled: true, hit_count: 0, wfp_filter_id: None,
                },
                PortRule {
                    id: 11, port_start: 443, port_end: 443, protocol: NetProtocol::Tcp,
                    direction: RuleDirection::Outbound, action: RuleAction::Allow,
                    description: "HTTPS".into(), enabled: true, hit_count: 0, wfp_filter_id: None,
                },
            ],
            vec![
                IpRule {
                    id: 20, target: "1.1.1.1".into(), action: RuleAction::Block,
                    description: "A".into(), enabled: true, hit_count: 0, wfp_filter_id: None,
                },
                IpRule {
                    id: 21, target: "9.9.9.9".into(), action: RuleAction::Block,
                    description: "B".into(), enabled: true, hit_count: 0, wfp_filter_id: None,
                },
            ],
            vec![],
        );
        assert_eq!(app.app_rules[0].name, "zeta.exe");
        assert_eq!(app.port_rules[0].port_start, 443);
        assert_eq!(app.ip_rules[0].target, "9.9.9.9");

        // 3. Sniffer: ordenar por nombre de proceso ascendente y agregar paquete en vivo
        app.sniffer_sort = (2, SortDirection::Ascending);
        app.add_packet(CapturedPacket {
            id: 1, timestamp: Utc::now(), protocol: "TCP".into(),
            src_ip: "10.0.0.1".into(), src_port: Some(1234),
            dst_ip: "1.1.1.1".into(), dst_port: Some(443),
            process_id: Some(1), process_name: Some("opera.exe".into()),
            process_path: None, domain_name: None, is_telemetry: false,
            telemetry_desc: None, payload_preview: None, length: 64,
            action_taken: "PERMITIDO".into(),
        });
        app.add_packet(CapturedPacket {
            id: 2, timestamp: Utc::now(), protocol: "TCP".into(),
            src_ip: "10.0.0.1".into(), src_port: Some(1235),
            dst_ip: "8.8.8.8".into(), dst_port: Some(443),
            process_id: Some(2), process_name: Some("chrome.exe".into()),
            process_path: None, domain_name: None, is_telemetry: false,
            telemetry_desc: None, payload_preview: None, length: 64,
            action_taken: "PERMITIDO".into(),
        });
        assert_eq!(app.packets[0].process_name.as_deref(), Some("chrome.exe"));
        assert_eq!(app.packets[1].process_name.as_deref(), Some("opera.exe"));
    }
}
