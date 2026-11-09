use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Cell, Clear, Paragraph, Row, Table},
    Frame,
};
use crate::app::{AppState, ActiveTab};

pub fn render_ui(frame: &mut Frame, app: &mut AppState) {
    let size = frame.area();

    // División principal: Cabecera, Área de Contenido, Pie de Página
    let main_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header
            Constraint::Min(10),   // Content
            Constraint::Length(2), // Footer
        ])
        .split(size);

    render_header(frame, app, main_chunks[0]);
    render_content(frame, app, main_chunks[1]);
    render_footer(frame, app, main_chunks[2]);

    // Modales flotantes si hay alertas
    if let Some(integrity) = &app.active_integrity_prompt.clone() {
        render_integrity_modal(frame, app, integrity, size);
    } else if let Some(ticket_req) = &app.active_ticket_prompt.clone() {
        render_ticket_prompt_modal(frame, app, ticket_req, size);
    } else if let Some(prompt) = app.active_prompt.front().cloned() {
        render_prompt_modal(frame, app, &prompt, size);
    } else if let Some(notice) = &app.expired_notice.clone() {
        render_expired_modal(frame, app, notice, size);
    }
}

fn render_header(frame: &mut Frame, app: &mut AppState, area: Rect) {
    let header_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(28), // Logo / Título
            Constraint::Min(45),    // Pestañas
            Constraint::Length(18), // Botón Silencioso
            Constraint::Length(22), // Botón Corte Total
        ])
        .split(area);

    // 1. Título
    let title = Paragraph::new(Line::from(vec![
        Span::styled(" [#] FIREWALL", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::styled("x ", Style::default().fg(Color::LightRed).add_modifier(Modifier::BOLD)),
        Span::styled("Win11", Style::default().fg(Color::Gray)),
    ]))
    .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(title, header_chunks[0]);

    // 2. Pestañas clickeables
    let tab_titles = [
        "1.Dashboard",
        "2.Verificador",
        "3.Apps",
        "4.Puertos",
        "5.Telemetría",
        "6.Conexiones",
    ];

    let tab_count = tab_titles.len();
    let tab_constraints: Vec<Constraint> = (0..tab_count).map(|_| Constraint::Ratio(1, tab_count as u32)).collect();
    let tab_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints(tab_constraints)
        .split(header_chunks[1]);

    app.layout_areas.tabs = tab_chunks.to_vec();

    for (i, &title) in tab_titles.iter().enumerate() {
        let is_selected = app.active_tab == ActiveTab::from_index(i);
        let style = if is_selected {
            Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        };

        let tab_p = Paragraph::new(title)
            .alignment(Alignment::Center)
            .style(style)
            .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
        frame.render_widget(tab_p, tab_chunks[i]);
    }

    // 3. Botón Modo Silencioso
    app.layout_areas.silent_mode_btn = header_chunks[2];
    let silent_style = if app.silent_mode_active {
        Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Yellow)
    };
    let silent_text = if app.silent_mode_active { "[-] SILENCIO: ON" } else { "[+] SILENCIO: OFF" };
    let silent_p = Paragraph::new(silent_text)
        .alignment(Alignment::Center)
        .style(silent_style)
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(silent_p, header_chunks[2]);

    // 4. Botón Corte Total (ex Kill Switch)
    app.layout_areas.kill_switch_btn = header_chunks[3];
    let ks_style = if app.kill_switch_active {
        Style::default().fg(Color::White).bg(Color::Red).add_modifier(Modifier::BOLD | Modifier::SLOW_BLINK)
    } else {
        Style::default().fg(Color::Red)
    };
    let ks_text = if app.kill_switch_active { "[!] CORTE TOTAL: ACTIVO" } else { "[!] CORTE TOTAL" };
    let ks_p = Paragraph::new(ks_text)
        .alignment(Alignment::Center)
        .style(ks_style)
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(ks_p, header_chunks[3]);
}

fn render_content(frame: &mut Frame, app: &mut AppState, area: Rect) {
    app.layout_areas.content_area = area;
    match app.active_tab {
        ActiveTab::Dashboard => render_dashboard(frame, app, area),
        ActiveTab::Sniffer => render_sniffer(frame, app, area),
        ActiveTab::AppRules => render_app_rules(frame, app, area),
        ActiveTab::PortRules => render_port_rules(frame, app, area),
        ActiveTab::Telemetry => render_telemetry(frame, app, area),
        ActiveTab::Connections => render_connections(frame, app, area),
    }
}

fn render_dashboard(frame: &mut Frame, app: &AppState, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4), // Banner Estado Kernel
            Constraint::Length(6), // Tarjetas de Métricas
            Constraint::Min(6),    // Resumen de Protección
        ])
        .split(area);

    // 1. Banner Estado Kernel
    let (kernel_status_text, kernel_status_style, desc_line) = if app.kill_switch_active {
        (
            "MODO AISLAMIENTO / CORTE TOTAL ACTIVO (PANIC MODE)",
            Style::default().fg(Color::White).bg(Color::Red).add_modifier(Modifier::BOLD | Modifier::SLOW_BLINK),
            "¡CORTE TOTAL DE RED ACTIVADO! Todo el tráfico entrante y saliente está siendo bloqueado en hardware/kernel.",
        )
    } else if app.stats.wfp_active {
        (
            "ACTIVO EN SUBCAPA WFP 0xFFFF ",
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
            "El firewall de fábrica de Windows está subordinado. Las excepciones de telemetría de Microsoft son descartadas en hardware.",
        )
    } else {
        (
            "INACTIVO (SIN PRIVILEGIOS DE ADMINISTRADOR) ",
            Style::default().fg(Color::White).bg(Color::Red).add_modifier(Modifier::BOLD),
            "¡PELIGRO! El demonio se inició sin elevación. WFP no pudo abrirse y el tráfico NO está interceptado. Ejecute como Administrador.",
        )
    };

    let armed_badge = if app.next_app_armed {
        Span::styled(" [⚡ VENTANA ARMADA - ESPERANDO APP] ", Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD))
    } else {
        Span::styled(" [🛡️ PROTECCIÓN ACTIVA] ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
    };

    let banner_text = vec![
        Line::from(vec![
            Span::styled("ESTADO DEL KERNEL: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(kernel_status_text, kernel_status_style),
            armed_badge,
        ]),
        Line::from(vec![
            Span::raw(desc_line),
        ]),
    ];
    let banner_border_style = if app.kill_switch_active {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White)
    };
    let banner_p = Paragraph::new(banner_text)
        .block(Block::default().borders(Borders::ALL).border_style(banner_border_style).title(" Seguridad de Red ").border_type(BorderType::Rounded));
    frame.render_widget(banner_p, chunks[0]);

    // 2. Tarjetas de Métricas
    let stat_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 4),
            Constraint::Ratio(1, 4),
            Constraint::Ratio(1, 4),
            Constraint::Ratio(1, 4),
        ])
        .split(chunks[1]);

    let card1 = Paragraph::new(format!("\n{}", app.stats.total_packets_inspected))
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).title(" Total Analizados ").border_type(BorderType::Rounded));
    frame.render_widget(card1, stat_chunks[0]);

    let card2 = Paragraph::new(format!("\n{}", app.stats.total_allowed))
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).title(" Paquetes Permitidos ").border_type(BorderType::Rounded));
    frame.render_widget(card2, stat_chunks[1]);

    let card3 = Paragraph::new(format!("\n{}", app.stats.total_blocked))
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).title(" Total Bloqueados ").border_type(BorderType::Rounded));
    frame.render_widget(card3, stat_chunks[2]);

    let card4 = Paragraph::new(format!("\n[#] {}", app.stats.telemetry_blocked))
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).title(" Telemetría Win11 Neutralizada ").border_type(BorderType::Rounded));
    frame.render_widget(card4, stat_chunks[3]);

    // 3. Resumen de Políticas
    let summary_text = vec![
        Line::from(vec![
            Span::styled("Modo de Operación: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(format!("{}", app.mode), Style::default().fg(Color::Yellow)),
        ]),
        Line::from(vec![
            Span::styled("Perfil Anti-Telemetría: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(&app.telemetry_profile, Style::default().fg(Color::Magenta)),
        ]),
        Line::from(vec![
            Span::styled("Reglas de Aplicaciones Activas: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(format!("{}", app.app_rules.len())),
        ]),
        Line::from(vec![
            Span::styled("Reglas de Puertos Registradas: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(format!("{}", app.port_rules.len())),
        ]),
        Line::from(vec![
            Span::styled("Conexiones Activas Monitoreadas: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(format!("{}", app.connections.len())),
        ]),
        Line::from(vec![
            Span::styled("API REST Local (127.0.0.1:8388): ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled("HABILITADA CON TICKETS DE AUTORIZACIÓN", Style::default().fg(Color::LightGreen).add_modifier(Modifier::BOLD)),
            Span::raw(format!(" (Tickets Activos: {})", app.active_api_tickets_count)),
        ]),
        Line::from(vec![
            Span::styled("Inspección de Protocolos: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled("HTTP/3 (QUIC / UDP 443)", Style::default().fg(Color::LightCyan).add_modifier(Modifier::BOLD)),
            Span::raw(" + HTTP/2 / TLS 1.3 (TCP 443) + DNS (UDP/TCP 53)"),
        ]),
    ];
    let summary_p = Paragraph::new(summary_text)
        .block(Block::default().borders(Borders::ALL).title(" Resumen de Configuración ").border_type(BorderType::Rounded));
    frame.render_widget(summary_p, chunks[2]);
}

fn render_sniffer(frame: &mut Frame, app: &mut AppState, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Interruptor ON/OFF
            Constraint::Min(10),   // Tabla y Panel Lateral
            Constraint::Length(3), // Botones de Acción Rápida con Ratón
        ])
        .split(area);

    // 1. Interruptor ON/OFF
    app.layout_areas.sniffer_toggle_btn = chunks[0];
    let (toggle_text, toggle_style) = if app.sniffer_active {
        ("[ACTIVO ● EN VIVO] VERIFICADOR DE PAQUETES (Presione [ESPACIO] o Clic para pausar)", Style::default().fg(Color::Black).bg(Color::Green).add_modifier(Modifier::BOLD))
    } else {
        ("[EN REPOSO ○] VERIFICADOR DE PAQUETES (Presione [ESPACIO] o Clic para INICIAR)", Style::default().fg(Color::Yellow).bg(Color::DarkGray).add_modifier(Modifier::BOLD))
    };
    let toggle_p = Paragraph::new(toggle_text)
        .alignment(Alignment::Center)
        .style(toggle_style)
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(toggle_p, chunks[0]);

    // 2. Tabla (Izquierda) + Panel de Inspección (Derecha)
    let body_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(60), // Tabla de paquetes
            Constraint::Percentage(40), // Panel lateral
        ])
        .split(chunks[1]);

    app.layout_areas.packet_table = body_chunks[0];
    app.layout_areas.inspector_area = body_chunks[1];

    let total_packets = app.packets.len();
    let visible_height = body_chunks[0].height.saturating_sub(4) as usize;
    let max_scroll = total_packets.saturating_sub(visible_height.max(1));
    let current_scroll = app.sniffer_scroll.min(max_scroll);

    let visible_slice: Vec<(usize, &firewallx_ipc::CapturedPacket)> = app.packets
        .iter()
        .enumerate()
        .rev()
        .skip(current_scroll)
        .take(visible_height.max(1))
        .collect();

    // Tabla de paquetes
    let rows: Vec<Row> = visible_slice.iter().map(|(idx, pkt)| {
        let is_selected = *idx == app.selected_packet_idx;
        let time_str = pkt.timestamp.format("%H:%M:%S").to_string();
        let proto = pkt.protocol.clone();
        let target = format!("{}:{}", pkt.dst_ip, pkt.dst_port.unwrap_or(0));
        let domain = pkt.domain_name.clone().unwrap_or_else(|| "-".to_string());
        let app_name = pkt.process_name.clone().unwrap_or_else(|| "Sistema".to_string());

        let mut row_style = if pkt.is_telemetry {
            Style::default().fg(Color::Magenta)
        } else {
            Style::default().fg(Color::White)
        };

        if is_selected {
            row_style = row_style.bg(Color::DarkGray).add_modifier(Modifier::BOLD);
        }

        Row::new(vec![time_str, proto, app_name, target, domain, pkt.action_taken.clone()]).style(row_style)
    }).collect();

    let title_str = if total_packets > 0 {
        let start_num = current_scroll + 1;
        let end_num = (current_scroll + visible_slice.len()).min(total_packets);
        let live_tag = if current_scroll == 0 { " [EN VIVO]" } else { " [PAUSADO - SCROLL]" };
        format!(" Tráfico Capturado ({}-{}/{}){} ", start_num, end_num, total_packets, live_tag)
    } else if app.sniffer_active {
        " Tráfico Capturado [● AUDITANDO EN VIVO - Esperando tráfico de red...] ".to_string()
    } else {
        " Tráfico Capturado [○ EN REPOSO - Presione ESPACIO o Clic para Iniciar] ".to_string()
    };

    let packet_table = Table::new(
        rows,
        [
            Constraint::Length(9),
            Constraint::Length(6),
            Constraint::Length(14),
            Constraint::Length(22),
            Constraint::Length(25),
            Constraint::Min(12),
        ],
    )
    .header(Row::new(vec!["Hora", "Proto", "Aplicación", "Destino", "Dominio / SNI", "Estado"]).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
    .block(Block::default().borders(Borders::ALL).title(title_str).border_type(BorderType::Rounded));
    frame.render_widget(packet_table, body_chunks[0]);

    // Panel Lateral de Inspección Detallada
    let selected_packet = app.packets.get(app.selected_packet_idx);
    let detail_text = if let Some(pkt) = selected_packet {
        vec![
            Line::from(vec![
                Span::styled("Protocolo: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(&pkt.protocol),
                Span::raw(" | "),
                Span::styled("Tamaño: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(format!("{} bytes", pkt.length)),
            ]),
            Line::from(vec![
                Span::styled("Proceso: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::styled(pkt.process_name.as_deref().unwrap_or("Desconocido"), Style::default().fg(Color::Yellow)),
                Span::raw(format!(" (PID: {})", pkt.process_id.unwrap_or(0))),
            ]),
            Line::from(vec![
                Span::styled("Ruta .exe: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(pkt.process_path.as_deref().unwrap_or("N/A")),
            ]),
            Line::from(vec![
                Span::styled("Origen: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(format!("{}:{}", pkt.src_ip, pkt.src_port.unwrap_or(0))),
            ]),
            Line::from(vec![
                Span::styled("Destino: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(format!("{}:{}", pkt.dst_ip, pkt.dst_port.unwrap_or(0))),
            ]),
            Line::from(vec![
                Span::styled("Dominio / SNI: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::styled(pkt.domain_name.as_deref().unwrap_or("Sin SNI/DNS"), Style::default().fg(Color::Cyan)),
            ]),
            Line::from(vec![
                Span::styled("Telemetría Win11: ", Style::default().add_modifier(Modifier::BOLD)),
                if pkt.is_telemetry {
                    Span::styled(pkt.telemetry_desc.as_deref().unwrap_or("SÍ"), Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))
                } else {
                    Span::styled("NO", Style::default().fg(Color::Green))
                },
            ]),
            Line::from(""),
            Line::from(Span::styled("Volcado Hexadecimal / ASCII:", Style::default().add_modifier(Modifier::BOLD))),
            Line::from(pkt.payload_preview.as_deref().unwrap_or("Sin payload adicional")),
        ]
    } else if app.sniffer_active {
        vec![
            Line::from(Span::styled("● AUDITORÍA PROFUNDA EN TIEMPO REAL ACTIVA", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))),
            Line::from(""),
            Line::from("El verificador está inspeccionando sockets y flujo de paquetes."),
            Line::from("Los paquetes analizados aparecerán en tiempo real en la tabla."),
            Line::from(""),
            Line::from("Presione [ESPACIO] o haga clic en el botón superior para pausar."),
        ]
    } else {
        vec![
            Line::from(Span::styled("○ VERIFICADOR EN REPOSO (0% CPU)", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))),
            Line::from(""),
            Line::from("Presione la barra [ESPACIO] o haga clic en el botón superior"),
            Line::from("para iniciar la captura e inspección profunda de paquetes."),
        ]
    };

    let inspector_title = if app.sniffer_inspector_scroll > 0 {
        format!(" Inspector Profundo (Línea: {}) ", app.sniffer_inspector_scroll)
    } else {
        " Inspector Profundo ".to_string()
    };
    let detail_p = Paragraph::new(detail_text)
        .scroll((app.sniffer_inspector_scroll as u16, 0))
        .block(Block::default().borders(Borders::ALL).title(inspector_title).border_type(BorderType::Rounded));
    frame.render_widget(detail_p, body_chunks[1]);

    // 3. Botones de Acción Rápida con Ratón
    let action_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
        ])
        .split(chunks[2]);

    app.layout_areas.block_ip_btn = action_chunks[0];
    app.layout_areas.block_port_btn = action_chunks[1];
    app.layout_areas.block_app_btn = action_chunks[2];

    let b_ip = Paragraph::new("[X] Bloquear IP")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::LightRed).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(b_ip, action_chunks[0]);

    let b_port = Paragraph::new("[X] Bloquear Puerto")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(b_port, action_chunks[1]);

    let b_app = Paragraph::new("[X] Bloquear Aplicacion")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(b_app, action_chunks[2]);
}

fn render_app_rules(frame: &mut Frame, app: &AppState, area: Rect) {
    let visible_height = area.height.saturating_sub(4) as usize;
    let total = app.app_rules.len();
    let max_scroll = total.saturating_sub(visible_height.max(1));
    let current_scroll = app.rules_scroll.min(max_scroll);

    let rows: Vec<Row> = app.app_rules.iter().enumerate().skip(current_scroll).take(visible_height.max(1)).map(|(idx, rule)| {
        let is_selected = idx == app.selected_rule_idx;

        let (origin_tag, origin_style) = match rule.origin {
            firewallx_ipc::AppOrigin::ExplicitRule => {
                ("Explícita".to_string(), Style::default().fg(Color::Cyan))
            }
            firewallx_ipc::AppOrigin::UserManual => {
                ("👤 Manual".to_string(), Style::default().fg(Color::Green))
            }
            firewallx_ipc::AppOrigin::BackgroundAuto => {
                if let Some(p) = rule.inherited_port {
                    (format!("⚡ Auto-Pto: {}", p), Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
                } else {
                    ("⚙️ Fondo".to_string(), Style::default().fg(Color::Yellow))
                }
            }
            firewallx_ipc::AppOrigin::Suspicious => {
                ("⚠️ Sospechosa".to_string(), Style::default().fg(Color::LightRed).add_modifier(Modifier::BOLD))
            }
        };

        let action_style = match rule.action {
            firewallx_ipc::RuleAction::Allow => {
                if rule.inherited_port.is_some() {
                    Style::default().fg(Color::LightYellow)
                } else {
                    Style::default().fg(Color::Green)
                }
            }
            firewallx_ipc::RuleAction::Block => Style::default().fg(Color::Red),
            firewallx_ipc::RuleAction::Ask => Style::default().fg(Color::Yellow),
        };

        let temp_status = if rule.is_temporary {
            "[TEMP]".to_string()
        } else {
            "Permanente".to_string()
        };

        let sha_status = if rule.sha256_hash.is_some() { "[OK]" } else { "Sin Hash" };

        let row_style = if is_selected {
            action_style.add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            action_style
        };

        Row::new(vec![
            Cell::from(rule.name.clone()),
            Cell::from(format!("{}", rule.action)),
            Cell::from(Span::styled(origin_tag, origin_style)),
            Cell::from(format!("{}", rule.direction)),
            Cell::from(sha_status.to_string()),
            Cell::from(temp_status),
            Cell::from(rule.exe_path.clone()),
        ]).style(row_style)
    }).collect();

    let title = if total > visible_height && visible_height > 0 {
        format!(" Reglas de Aplicaciones Registradas [{}-{}/{}] (Usa [↑/↓] Seleccionar | [B] Bloquear | [A] Permitir) ",
            current_scroll + 1,
            (current_scroll + visible_height).min(total),
            total
        )
    } else {
        format!(" Reglas de Aplicaciones Registradas ({}) [Usa [↑/↓] Seleccionar | [B] Bloquear | [A] Permitir] ", total)
    };

    let table = Table::new(
        rows,
        [
            Constraint::Length(20),
            Constraint::Length(10),
            Constraint::Length(16),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(12),
            Constraint::Min(30),
        ],
    )
    .header(Row::new(vec!["Aplicación", "Acción", "Origen / Rango", "Dirección", "Hash", "Tipo", "Ruta Ejecutable"]).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
    .block(Block::default().borders(Borders::ALL).title(title).border_type(BorderType::Rounded));
    frame.render_widget(table, area);
}

fn render_port_rules(frame: &mut Frame, app: &AppState, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(55), // Tabla de Puertos
            Constraint::Percentage(45), // Tabla de IPs Bloqueadas
        ])
        .split(area);

    // 1. Tabla de Reglas de Puertos
    let port_area = chunks[0];
    let visible_height = port_area.height.saturating_sub(4) as usize;
    let total_ports = app.port_rules.len();
    let max_scroll = total_ports.saturating_sub(visible_height.max(1));
    let current_scroll = app.port_rules_scroll.min(max_scroll);

    let port_rows: Vec<Row> = app.port_rules.iter().skip(current_scroll).take(visible_height.max(1)).map(|rule| {
        let action_style = match rule.action {
            firewallx_ipc::RuleAction::Allow => Style::default().fg(Color::Green),
            firewallx_ipc::RuleAction::Block => Style::default().fg(Color::Red),
            firewallx_ipc::RuleAction::Ask => Style::default().fg(Color::Yellow),
        };

        let port_str = if rule.port_start == rule.port_end {
            format!("{}", rule.port_start)
        } else {
            format!("{}-{}", rule.port_start, rule.port_end)
        };

        Row::new(vec![
            port_str,
            format!("{}", rule.protocol),
            format!("{}", rule.direction),
            format!("{}", rule.action),
            rule.description.clone(),
        ]).style(action_style)
    }).collect();

    let port_title = format!(" Reglas de Puertos y Protocolos ({}) ", total_ports);
    let port_table = Table::new(
        port_rows,
        [
            Constraint::Length(14),
            Constraint::Length(10),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Min(30),
        ],
    )
    .header(Row::new(vec!["Puerto(s)", "Protocolo", "Dirección", "Acción", "Descripción"]).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
    .block(Block::default().borders(Borders::ALL).title(port_title).border_type(BorderType::Rounded));
    frame.render_widget(port_table, port_area);

    // 2. Tabla de Reglas de IPs Bloqueadas / Permitidas
    let ip_area = chunks[1];
    let ip_visible_height = ip_area.height.saturating_sub(4) as usize;
    let total_ips = app.ip_rules.len();

    let ip_rows: Vec<Row> = if total_ips == 0 {
        vec![Row::new(vec!["-", "Sin reglas de IP configuradas (Bloquee una IP desde el Sniffer con [X] Bloquear IP)", "-", "-"]).style(Style::default().fg(Color::DarkGray))]
    } else {
        app.ip_rules.iter().take(ip_visible_height.max(1)).map(|rule| {
            let action_style = match rule.action {
                firewallx_ipc::RuleAction::Allow => Style::default().fg(Color::Green),
                firewallx_ipc::RuleAction::Block => Style::default().fg(Color::Red),
                firewallx_ipc::RuleAction::Ask => Style::default().fg(Color::Yellow),
            };
            let wfp_tag = if rule.wfp_filter_id.is_some() { "[●] Kernel WFP" } else { "[○] Software" };

            Row::new(vec![
                rule.target.clone(),
                format!("{}", rule.action),
                wfp_tag.to_string(),
                rule.description.clone(),
            ]).style(action_style)
        }).collect()
    };

    let ip_title = format!(" IPs y Subredes Bloqueadas en Kernel ({}) ", total_ips);
    let ip_table = Table::new(
        ip_rows,
        [
            Constraint::Length(22),
            Constraint::Length(12),
            Constraint::Length(18),
            Constraint::Min(30),
        ],
    )
    .header(Row::new(vec!["IP / Rango CIDR", "Acción", "Filtro Kernel", "Descripción"]).style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)))
    .block(Block::default().borders(Borders::ALL).title(ip_title).border_type(BorderType::Rounded));
    frame.render_widget(ip_table, ip_area);
}

fn render_telemetry(frame: &mut Frame, app: &mut AppState, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5), // Estado del escudo
            Constraint::Length(3), // Botones de Selección de Perfil Anti-Telemetría
            Constraint::Min(10),   // Listas de dominios y SIDs
        ])
        .split(area);

    let status_text = vec![
        Line::from(vec![
            Span::styled("Perfil Anti-Telemetría Seleccionado: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(&app.telemetry_profile, Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD)),
        ]),
        Line::from("Bloquea endpoints de recolección de eventos (Vortex), diagnósticos (DiagTrack), reportes de caídas (Watson), DoH y telemetría de Edge."),
        Line::from("Las consultas salientes al puerto DoT 853 e IPs de resolvers DoH están bloqueadas en kernel para evitar fugas cifradas."),
    ];
    let status_p = Paragraph::new(status_text)
        .block(Block::default().borders(Borders::ALL).title(" Escudo Anti-Telemetría Win11 ").border_type(BorderType::Rounded));
    frame.render_widget(status_p, chunks[0]);

    // Botones interactivos de cambio de perfil
    let btn_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(chunks[1]);

    app.layout_areas.btn_telemetry_balanced = btn_chunks[0];
    app.layout_areas.btn_telemetry_aggressive = btn_chunks[1];
    app.layout_areas.btn_telemetry_strict = btn_chunks[2];
    app.layout_areas.btn_telemetry_off = btn_chunks[3];

    let current_prof = app.telemetry_profile.to_lowercase();

    let is_bal = current_prof.contains("balancead");
    let is_agg = current_prof.contains("agresiv");
    let is_iso = current_prof.contains("aislamient") || current_prof.contains("strict");
    let is_off = current_prof.contains("desactivad") || current_prof.contains("off");

    let style_bal = if is_bal {
        Style::default().fg(Color::Black).bg(Color::Green).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White).bg(Color::DarkGray)
    };
    let style_agg = if is_agg {
        Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White).bg(Color::DarkGray)
    };
    let style_iso = if is_iso {
        Style::default().fg(Color::White).bg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White).bg(Color::DarkGray)
    };
    let style_off = if is_off {
        Style::default().fg(Color::Black).bg(Color::Gray).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let p_bal = Paragraph::new(if is_bal { "[●] 1. Balanceado (Activo)" } else { "[ ] 1. Balanceado" })
        .alignment(Alignment::Center)
        .style(style_bal)
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    let p_agg = Paragraph::new(if is_agg { "[●] 2. Agresivo (Activo)" } else { "[ ] 2. Agresivo" })
        .alignment(Alignment::Center)
        .style(style_agg)
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    let p_iso = Paragraph::new(if is_iso { "[●] 3. Aislamiento Total" } else { "[ ] 3. Aislamiento Total" })
        .alignment(Alignment::Center)
        .style(style_iso)
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    let p_off = Paragraph::new(if is_off { "[●] 0. Desactivado" } else { "[ ] 0. Desactivado" })
        .alignment(Alignment::Center)
        .style(style_off)
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));

    frame.render_widget(p_bal, btn_chunks[0]);
    frame.render_widget(p_agg, btn_chunks[1]);
    frame.render_widget(p_iso, btn_chunks[2]);
    frame.render_widget(p_off, btn_chunks[3]);

    let list_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[2]);

    // Dominios
    let domains: Vec<Line> = firewallx_telemetry::TELEMETRY_DOMAINS.iter().map(|(dom, cat, _)| {
        Line::from(vec![
            Span::styled(format!("[X] {} ", dom), Style::default().fg(Color::LightRed)),
            Span::styled(format!("[{:?}]", cat), Style::default().fg(Color::DarkGray)),
        ])
    }).collect();
    let dom_title = if app.telemetry_scroll > 0 {
        format!(" Dominios Bloqueados en Kernel (Scroll: {}) ", app.telemetry_scroll)
    } else {
        " Dominios Bloqueados en Kernel (Scroll disponible) ".to_string()
    };
    let domains_p = Paragraph::new(domains)
        .scroll((app.telemetry_scroll as u16, 0))
        .block(Block::default().borders(Borders::ALL).title(dom_title).border_type(BorderType::Rounded));
    frame.render_widget(domains_p, list_chunks[0]);

    // Service SIDs
    let sids: Vec<Line> = firewallx_telemetry::TELEMETRY_SERVICES.iter().map(|srv| {
        Line::from(vec![
            Span::styled(format!("[*] {} ", srv.service_sid), Style::default().fg(Color::Yellow)),
            Span::styled(format!("({})", srv.description), Style::default().fg(Color::Gray)),
        ])
    }).collect();
    let sids_title = if app.telemetry_scroll > 0 {
        format!(" Servicios y SIDs de Telemetría Aislados (Scroll: {}) ", app.telemetry_scroll)
    } else {
        " Servicios y SIDs de Telemetría Aislados (Scroll disponible) ".to_string()
    };
    let sids_p = Paragraph::new(sids)
        .scroll((app.telemetry_scroll as u16, 0))
        .block(Block::default().borders(Borders::ALL).title(sids_title).border_type(BorderType::Rounded));
    frame.render_widget(sids_p, list_chunks[1]);
}

fn render_connections(frame: &mut Frame, app: &AppState, area: Rect) {
    let visible_height = area.height.saturating_sub(4) as usize;
    let total = app.connections.len();
    let max_scroll = total.saturating_sub(visible_height.max(1));
    let current_scroll = app.connections_scroll.min(max_scroll);

    let rows: Vec<Row> = app.connections.iter().skip(current_scroll).take(visible_height.max(1)).map(|conn| {
        Row::new(vec![
            conn.protocol.clone(),
            conn.process_name.clone(),
            format!("{}", conn.pid),
            conn.local_addr.clone(),
            conn.remote_addr.clone(),
            conn.state.clone(),
        ])
    }).collect();

    let title = if total > visible_height && visible_height > 0 {
        format!(" Conexiones Activas en Tiempo Real [{}-{}/{}] (Usa scroll del ratón) ",
            current_scroll + 1,
            (current_scroll + visible_height).min(total),
            total
        )
    } else {
        format!(" Conexiones Activas en Tiempo Real ({}) ", total)
    };

    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Length(22),
            Constraint::Length(8),
            Constraint::Length(25),
            Constraint::Length(25),
            Constraint::Min(12),
        ],
    )
    .header(Row::new(vec!["Proto", "Proceso", "PID", "Dirección Local", "Dirección Remota", "Estado"]).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
    .block(Block::default().borders(Borders::ALL).title(title).border_type(BorderType::Rounded));
    frame.render_widget(table, area);
}

fn render_footer(frame: &mut Frame, app: &AppState, area: Rect) {
    let (status_str, status_style) = if app.kill_switch_confirm_pending {
        (
            " [!] CONFIRMAR: Presione [K] o [ENTER] para activar Corte Total, [ESC] para cancelar ".to_string(),
            Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD),
        )
    } else if app.kill_switch_active {
        (
            " [!] CORTE TOTAL ACTIVO — Tráfico saliente y entrante bloqueado en Kernel WFP ".to_string(),
            Style::default().fg(Color::White).bg(Color::Red).add_modifier(Modifier::BOLD),
        )
    } else if let Some((msg, _)) = &app.status_message {
        (format!(" Estado: {}", msg), Style::default().fg(Color::Cyan))
    } else {
        (" Listo".to_string(), Style::default().fg(Color::Cyan))
    };

    let tab_hint = match app.active_tab {
        ActiveTab::Dashboard => "[1-6] Pestañas | [K] Corte Total | [S] Silencio | [Q] Salir",
        ActiveTab::Sniffer => "[ESPACIO] Pausar/Iniciar | [Clic Tabla] Ver Detalle | [K] Corte Total",
        ActiveTab::AppRules => "[Ruedita/Flechas] Desplazar reglas | [1-6] Pestañas",
        ActiveTab::PortRules => "[Ruedita/Flechas] Desplazar puertos e IPs | [1-6] Pestañas",
        ActiveTab::Telemetry => "[1-3] Cambiar Perfil Anti-Telemetría | [1-6] Pestañas",
        ActiveTab::Connections => "[Ruedita/Flechas] Desplazar conexiones activas | [1-6] Pestañas",
    };

    let footer_text = Line::from(vec![
        Span::styled(" [Controles]: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
        Span::raw(format!("{} |", tab_hint)),
        Span::styled(status_str, status_style),
    ]);

    let footer_p = Paragraph::new(footer_text);
    frame.render_widget(footer_p, area);
}

// =========================================================================
// MODALES FLOTANTES INTERACTIVOS (FASE 8)
// =========================================================================

fn render_prompt_modal(frame: &mut Frame, app: &mut AppState, prompt: &firewallx_ipc::AppPrompt, area: Rect) {
    let popup_width = 84;
    let popup_height = 14;
    let x = (area.width.saturating_sub(popup_width)) / 2;
    let y = (area.height.saturating_sub(popup_height)) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);

    let border_color = if prompt.is_lolbin { Color::Red } else { Color::Yellow };
    let pending = app.active_prompt.len();
    let title = if pending > 1 {
        format!(" [!] ALERTA DE CONEXIÓN ({} pendientes) - FIREWALLx ", pending)
    } else {
        " [!] ALERTA DE CONEXIÓN - FIREWALLx ".to_string()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(border_color))
        .title(title.as_str());
    frame.render_widget(block, popup_area);

    let inner_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5), // Datos del proceso
            Constraint::Length(1), // Separador
            Constraint::Length(3), // 7 Botones Clickables
            Constraint::Min(1),
        ])
        .margin(1)
        .split(popup_area);

    let lolbin_alert = if let Some(w) = &prompt.lolbin_warning {
        format!("[!] ATENCIÓN LOLBIN: {}", w)
    } else {
        String::new()
    };

    let (scope_icon, scope_label, scope_style) = match prompt.network_scope {
        firewallx_ipc::NetworkScope::Loopback => (
            "🔄",
            "RED LOCAL / LOOPBACK (127.0.0.1 - Tráfico Interno del Host)",
            Style::default().fg(Color::LightCyan).add_modifier(Modifier::BOLD),
        ),
        firewallx_ipc::NetworkScope::LocalNetwork => (
            "🏢",
            "RED INTERNA / LAN PRIVADA (Conexión dentro de tu red local)",
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        ),
        firewallx_ipc::NetworkScope::Internet => (
            "🌐",
            "RED EXTERNA / INTERNET PÚBLICA (Salida directa a la WAN)",
            Style::default().fg(Color::LightRed).add_modifier(Modifier::BOLD),
        ),
    };

    let p_info = vec![
        Line::from(vec![
            Span::styled("Alcance de Red: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(format!("{} ", scope_icon), Style::default()),
            Span::styled(scope_label, scope_style),
        ]),
        Line::from(vec![
            Span::styled("Aplicación: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(&prompt.process_name, Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw(format!(" (PID: {})", prompt.pid)),
        ]),
        Line::from(vec![
            Span::styled("Ruta: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(&prompt.process_path),
        ]),
        Line::from(vec![
            Span::styled("Destino: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(format!("{}:{}", prompt.remote_ip, prompt.remote_port)),
            Span::raw(" | Protocolo: "),
            Span::styled(&prompt.protocol, Style::default().fg(Color::Cyan)),
            Span::raw(" | Origen: "),
            match prompt.origin {
                firewallx_ipc::AppOrigin::UserManual => Span::styled("👤 Manual de Usuario", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
                firewallx_ipc::AppOrigin::BackgroundAuto => Span::styled("⚙️ Segundo Plano / Servicio", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                firewallx_ipc::AppOrigin::Suspicious => Span::styled("⚠️ SOSPECHOSO (Temp/LOLBin)", Style::default().fg(Color::LightRed).add_modifier(Modifier::BOLD)),
                firewallx_ipc::AppOrigin::ExplicitRule => Span::styled("Explícita", Style::default().fg(Color::Cyan)),
            },
            if let Some(p) = prompt.inherited_port {
                Span::styled(format!(" [En rango: {}]", p), Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
            } else {
                Span::raw("")
            },
        ]),
        Line::from(Span::styled(lolbin_alert, Style::default().fg(Color::LightRed).add_modifier(Modifier::BOLD))),
    ];

    let p = Paragraph::new(p_info);
    frame.render_widget(p, inner_chunks[0]);

    let sep = Paragraph::new("--- Seleccione una acción [1] / [2] / [3] / [4] o [ESC] para posponer ---")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::DarkGray));
    frame.render_widget(sep, inner_chunks[1]);

    // 4 Botones Espaciosos y Claros del Modal
    let btn_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(inner_chunks[2]);

    app.layout_areas.modal_btn_block_always = btn_chunks[0];
    app.layout_areas.modal_btn_allow_5m = btn_chunks[1];
    app.layout_areas.modal_btn_allow_1h = btn_chunks[2];
    app.layout_areas.modal_btn_allow_always = btn_chunks[3];

    let b1 = Paragraph::new("[1 / B. Bloquear]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::White).bg(Color::Red).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(b1, btn_chunks[0]);

    let b2 = Paragraph::new("[2. Permitir 5 min]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(b2, btn_chunks[1]);

    let b3 = Paragraph::new("[3. Permitir 1 hora]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(b3, btn_chunks[2]);

    let b4 = Paragraph::new("[4 / P. Siempre]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Black).bg(Color::Green).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(b4, btn_chunks[3]);
}

fn render_expired_modal(frame: &mut Frame, app: &mut AppState, notice: &(String, String, chrono::DateTime<chrono::Utc>), area: Rect) {
    let popup_width = 70;
    let popup_height = 10;
    let x = (area.width.saturating_sub(popup_width)) / 2;
    let y = (area.height.saturating_sub(popup_height)) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(Color::Yellow))
        .title(" [!] TÉRMINO DE ACCESO TEMPORAL ");
    frame.render_widget(block, popup_area);

    let inner_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Length(3),
        ])
        .margin(1)
        .split(popup_area);

    let time_str = notice.2.format("%H:%M:%S UTC").to_string();
    let text = vec![
        Line::from(vec![
            Span::styled("Aplicación: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(&notice.0, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(format!(" (Finalizó: {})", time_str)),
        ]),
        Line::from(vec![
            Span::styled("Ruta: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(&notice.1),
        ]),
        Line::from(Span::styled("El permiso temporal ha CADUCADO. Los sockets activos han sido CORTADOS y el tráfico bloqueado en kernel.", Style::default().fg(Color::LightRed))),
    ];
    let p = Paragraph::new(text);
    frame.render_widget(p, inner_chunks[0]);

    app.layout_areas.modal_btn_close_notif = inner_chunks[1];
    let close_btn = Paragraph::new("[ OK - Entendido (Presione ENTER o Clic) ]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(close_btn, inner_chunks[1]);
}

fn render_ticket_prompt_modal(
    frame: &mut Frame,
    app: &mut AppState,
    req: &firewallx_ipc::ApiTicketRequest,
    area: Rect,
) {
    let popup_width = 78;
    let popup_height = 14;
    let x = (area.width.saturating_sub(popup_width)) / 2;
    let y = (area.height.saturating_sub(popup_height)) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(Color::LightMagenta))
        .title(" [*] SOLICITUD DE TICKET - API DE FIREWALLx ");
    frame.render_widget(block, popup_area);

    let inner_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5), // Datos de la app
            Constraint::Length(1), // Separador
            Constraint::Length(3), // Botones
            Constraint::Min(1),
        ])
        .margin(1)
        .split(popup_area);

    let scope_str = format!("{}", req.scope);

    let p_info = vec![
        Line::from(vec![
            Span::styled("Aplicación: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(&req.client_name, Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw(format!(" (PID: {})", req.client_pid)),
        ]),
        Line::from(vec![
            Span::styled("Ruta: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(&req.client_path),
        ]),
        Line::from(vec![
            Span::styled("Nivel de Acceso Solicitado: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(scope_str, Style::default().fg(Color::LightCyan).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(Span::styled("[!] Esta aplicación solicita autorización para interactuar con FIREWALLx vía API.", Style::default().fg(Color::LightYellow))),
    ];

    let p = Paragraph::new(p_info);
    frame.render_widget(p, inner_chunks[0]);

    let sep = Paragraph::new("--- Deseas emitir un Ticket de Acceso? (Clic con raton o pulsa 1-5) ---")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::DarkGray));
    frame.render_widget(sep, inner_chunks[1]);

    let btn_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 5),
            Constraint::Ratio(1, 5),
            Constraint::Ratio(1, 5),
            Constraint::Ratio(1, 5),
            Constraint::Ratio(1, 5),
        ])
        .split(inner_chunks[2]);

    app.layout_areas.modal_ticket_btn_always = btn_chunks[0];
    app.layout_areas.modal_ticket_btn_6m = btn_chunks[1];
    app.layout_areas.modal_ticket_btn_15m = btn_chunks[2];
    app.layout_areas.modal_ticket_btn_1h = btn_chunks[3];
    app.layout_areas.modal_ticket_btn_deny = btn_chunks[4];

    let b1 = Paragraph::new("[1. Permanente]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Black).bg(Color::Green).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(b1, btn_chunks[0]);

    let b2 = Paragraph::new("[2. 6 min]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Black).bg(Color::LightCyan).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(b2, btn_chunks[1]);

    let b3 = Paragraph::new("[3. 15 min]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(b3, btn_chunks[2]);

    let b4 = Paragraph::new("[4. 1 hora]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(b4, btn_chunks[3]);

    let b5 = Paragraph::new("[5. Denegar]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::White).bg(Color::Red).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(b5, btn_chunks[4]);
}

fn render_integrity_modal(
    frame: &mut Frame,
    app: &mut AppState,
    info: &(String, String, String, String),
    area: Rect,
) {
    let popup_width = 82;
    let popup_height = 14;
    let x = (area.width.saturating_sub(popup_width)) / 2;
    let y = (area.height.saturating_sub(popup_height)) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(Color::Yellow))
        .title(" [⚠️] ADVERTENCIA DE INTEGRIDAD: APLICACIÓN MODIFICADA ");
    frame.render_widget(block, popup_area);

    let inner_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5), // Información
            Constraint::Length(1), // Separador
            Constraint::Length(3), // 2 Botones amplios
            Constraint::Min(1),
        ])
        .margin(1)
        .split(popup_area);

    let p_info = vec![
        Line::from(vec![
            Span::styled("Aplicación: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(&info.0, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(" (El binario .exe cambió en disco, posible actualización)"),
        ]),
        Line::from(vec![
            Span::styled("Ruta: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(&info.1),
        ]),
        Line::from(vec![
            Span::styled("Hash Actual:   ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(format!("{}...", &info.3[..16.min(info.3.len())]), Style::default().fg(Color::Yellow)),
            Span::raw(" | Registrado: "),
            Span::styled(format!("{}...", &info.2[..16.min(info.2.len())]), Style::default().fg(Color::DarkGray)),
        ]),
    ];
    let p = Paragraph::new(p_info);
    frame.render_widget(p, inner_chunks[0]);

    let sep = Paragraph::new("--- Presione [U] para actualizar versión o [B] para bloquear acceso ---")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::DarkGray));
    frame.render_widget(sep, inner_chunks[1]);

    let btn_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(50),
            Constraint::Percentage(50),
        ])
        .split(inner_chunks[2]);

    app.layout_areas.modal_integrity_btn_update = btn_chunks[0];
    app.layout_areas.modal_integrity_btn_block = btn_chunks[1];

    let b_update = Paragraph::new("[U. Actualizar Hash (Versión de Confianza)]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Black).bg(Color::Green).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(b_update, btn_chunks[0]);

    let b_block = Paragraph::new("[B. Bloquear Aplicación (Sospechosa)]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::White).bg(Color::Red).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(b_block, btn_chunks[1]);
}
