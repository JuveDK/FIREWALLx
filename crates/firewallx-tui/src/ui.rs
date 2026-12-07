use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Cell, Clear, Paragraph, Row, Table, Wrap},
    Frame,
};
use crate::app::{AppState, ActiveTab};

/// Calcula los `Rect` exactos de cada columna en la fila de cabecera de una tabla Ratatui
/// (mismo `Layout::horizontal(...).spacing(1)` que `Table` usa internamente).
fn compute_table_header_cols(table_area: Rect, constraints: &[Constraint]) -> Vec<Rect> {
    if table_area.width < 3 || table_area.height < 2 {
        return Vec::new();
    }
    let header_rect = Rect::new(
        table_area.x + 1,
        table_area.y + 1,
        table_area.width.saturating_sub(2),
        1,
    );
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints(constraints)
        .spacing(1)
        .split(header_rect)
        .to_vec()
}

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

    // Modales flotantes si hay alertas (prioridad sincronizada con mouse.rs y main.rs)
    if app.add_port_modal_open {
        render_add_port_modal(frame, app, size);
    } else if let Some(integrity) = app.active_integrity_prompt.front().cloned() {
        render_integrity_modal(frame, app, &integrity, size);
    } else if let Some(ticket_req) = app.active_ticket_prompt.front().cloned() {
        render_ticket_prompt_modal(frame, app, &ticket_req, size);
    } else if let Some(prompt) = app.active_prompt.front().cloned() {
        render_prompt_modal(frame, app, &prompt, size);
    } else if let Some(notice) = app.expired_notice.front().cloned() {
        render_expired_modal(frame, app, &notice, size);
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

    // 2. Pestañas clickeables con auto-ajuste dinámico según el ancho de terminal
    let tab_titles: [&str; 6] = if header_chunks[1].width >= 82 {
        [
            "1.Dashboard",
            "2.Verificador",
            "3.Apps",
            "4.Puertos",
            "5.Telemetría",
            "6.Conexiones",
        ]
    } else if header_chunks[1].width >= 60 {
        [
            "1.Dash",
            "2.Verif",
            "3.Apps",
            "4.Ptos",
            "5.Telem",
            "6.Conex",
        ]
    } else {
        ["1.D", "2.V", "3.A", "4.P", "5.T", "6.C"]
    };

    let tab_constraints: Vec<Constraint> = tab_titles
        .iter()
        .map(|t| Constraint::Min((t.chars().count() as u16) + 2))
        .collect();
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
        .wrap(Wrap { trim: true })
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
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Resumen de Configuración ").border_type(BorderType::Rounded));
    frame.render_widget(summary_p, chunks[2]);
}

fn render_sniffer(frame: &mut Frame, app: &mut AppState, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // 0: Interruptor ON/OFF
            Constraint::Min(8),    // 1: Tabla de Paquetes + Panel Lateral Hex
            Constraint::Length(5), // 2: Panel Horizontal Inferior de Detalle Completo (Sin Truncamiento)
            Constraint::Length(3), // 3: Botones de Acción Rápida con Ratón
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
            Constraint::Percentage(62), // Tabla de paquetes auto-ajustable
            Constraint::Percentage(38), // Panel lateral
        ])
        .split(chunks[1]);

    app.layout_areas.packet_table = body_chunks[0];
    app.layout_areas.inspector_area = body_chunks[1];

    let total_packets = app.packets.len();
    let visible_height = body_chunks[0].height.saturating_sub(4) as usize;
    let max_scroll = total_packets.saturating_sub(visible_height.max(1));
    let current_scroll = app.sniffer_scroll.min(max_scroll);

    if total_packets > 0 && app.selected_packet_idx >= total_packets {
        app.selected_packet_idx = total_packets - 1;
    }

    let visible_slice: Vec<(usize, &firewallx_ipc::CapturedPacket)> = app.packets
        .iter()
        .enumerate()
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
        let live_tag = if app.sniffer_follow_latest && current_scroll == 0 { " [EN VIVO ●]" } else { " [INSPECCIONANDO ⏸]" };
        format!(" Tráfico Capturado ({}-{}/{}){} ", start_num, end_num, total_packets, live_tag)
    } else if app.sniffer_active {
        " Tráfico Capturado [● AUDITANDO EN VIVO - Esperando tráfico de red...] ".to_string()
    } else {
        " Tráfico Capturado [○ EN REPOSO - Presione ESPACIO o Clic para Iniciar] ".to_string()
    };

    let (s_col, s_dir) = app.sniffer_sort;
    let sniffer_headers = vec![
        format!("Hora{}", if s_col == 0 { s_dir.indicator() } else { "" }),
        format!("Proto{}", if s_col == 1 { s_dir.indicator() } else { "" }),
        format!("Aplicación{}", if s_col == 2 { s_dir.indicator() } else { "" }),
        format!("Destino{}", if s_col == 3 { s_dir.indicator() } else { "" }),
        format!("Dominio / SNI{}", if s_col == 4 { s_dir.indicator() } else { "" }),
        format!("Estado{}", if s_col == 5 { s_dir.indicator() } else { "" }),
    ];

    let sniffer_col_constraints = [
        Constraint::Percentage(11),
        Constraint::Percentage(9),
        Constraint::Percentage(20),
        Constraint::Percentage(22),
        Constraint::Percentage(20),
        Constraint::Percentage(18),
    ];
    app.layout_areas.sniffer_header_cols = compute_table_header_cols(body_chunks[0], &sniffer_col_constraints);
    let packet_table = Table::new(rows, sniffer_col_constraints)
        .header(Row::new(sniffer_headers).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
        .block(Block::default().borders(Borders::ALL).title(title_str).border_type(BorderType::Rounded));
    frame.render_widget(packet_table, body_chunks[0]);

    // Panel Lateral de Inspección Detallada (con auto-wrap)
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
                Span::styled("Telemetría Win11: ", Style::default().add_modifier(Modifier::BOLD)),
                if pkt.is_telemetry {
                    Span::styled(pkt.telemetry_desc.as_deref().unwrap_or("SÍ"), Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))
                } else {
                    Span::styled("NO", Style::default().fg(Color::Green))
                },
            ]),
            Line::from(Span::styled("Volcado Hexadecimal / ASCII:", Style::default().add_modifier(Modifier::BOLD))),
            Line::from(pkt.payload_preview.as_deref().unwrap_or("Sin payload adicional")),
        ]
    } else if app.sniffer_active {
        vec![
            Line::from(Span::styled("● AUDITORÍA PROFUNDA EN TIEMPO REAL ACTIVA", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))),
            Line::from("El verificador está inspeccionando sockets y flujo de paquetes."),
            Line::from("Presione [ESPACIO] o haga clic en el botón superior para pausar."),
        ]
    } else {
        vec![
            Line::from(Span::styled("○ VERIFICADOR EN REPOSO (0% CPU)", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))),
            Line::from("Presione [ESPACIO] o haga clic en el botón superior para iniciar."),
        ]
    };

    let inspector_title = if app.sniffer_inspector_scroll > 0 {
        format!(" Inspector Hex / Payload (Línea: {}) ", app.sniffer_inspector_scroll)
    } else {
        " Inspector Hex / Payload ".to_string()
    };
    let detail_p = Paragraph::new(detail_text)
        .wrap(Wrap { trim: false })
        .scroll((app.sniffer_inspector_scroll as u16, 0))
        .block(Block::default().borders(Borders::ALL).title(inspector_title).border_type(BorderType::Rounded));
    frame.render_widget(detail_p, body_chunks[1]);

    // 2.5 Panel Horizontal Inferior de Detalle Completo del Paquete Seleccionado
    let bottom_detail_lines = if let Some(pkt) = selected_packet {
        vec![
            Line::from(vec![
                Span::styled(" ▶ Paquete #", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                Span::styled(format!("{} ", pkt.id), Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled("| App: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::styled(pkt.process_name.as_deref().unwrap_or("Sistema"), Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
                Span::raw(format!(" (PID: {}) ", pkt.process_id.unwrap_or(0))),
                Span::styled("| Flujo: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(format!("{}:{} ➔ {}:{} ({}) ", pkt.src_ip, pkt.src_port.unwrap_or(0), pkt.dst_ip, pkt.dst_port.unwrap_or(0), pkt.protocol)),
                Span::styled("| SNI/DNS: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::styled(pkt.domain_name.as_deref().unwrap_or("Directo / Sin SNI"), Style::default().fg(Color::LightCyan)),
            ]),
            Line::from(vec![
                Span::styled("   Ruta Ejecutable: ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                Span::raw(pkt.process_path.as_deref().unwrap_or("Núcleo / Stack IP de Windows")),
                Span::styled("  |  Veredicto: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled(&pkt.action_taken, Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
            ]),
        ]
    } else {
        vec![Line::from(Span::styled(
            " Seleccione cualquier paquete en la tabla para ver aquí su ruta completa, SNI, origen/destino y veredicto sin recortes.",
            Style::default().fg(Color::DarkGray),
        ))]
    };
    let bottom_detail_p = Paragraph::new(bottom_detail_lines)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" 🔍 Detalle Completo del Paquete Seleccionado (Auto-Ajuste) ")
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::Cyan)),
        );
    frame.render_widget(bottom_detail_p, chunks[2]);

    // 3. Botones de Acción Rápida con Ratón
    let action_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
        ])
        .split(chunks[3]);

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

fn render_app_rules(frame: &mut Frame, app: &mut AppState, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(7),    // 1. Tabla de Reglas de Aplicaciones (Auto-ajustable)
            Constraint::Length(6), // 2. Panel Horizontal Inferior: Detalle Completo de App Seleccionada
            Constraint::Length(3), // 3. Botones de Acción (Bloquear, Permitir, Solo VPN, Eliminar)
            Constraint::Length(4), // 4. Mapa de Caracteres / Leyenda Compacta con Wrap
        ])
        .split(area);

    let table_area = chunks[0];
    app.layout_areas.app_rules_table = table_area;

    let visible_height = table_area.height.saturating_sub(4) as usize;
    let total = app.app_rules.len();
    let max_scroll = total.saturating_sub(visible_height.max(1));
    let current_scroll = app.rules_scroll.min(max_scroll);

    if total > 0 && app.selected_rule_idx >= total {
        app.selected_rule_idx = total - 1;
    }

    let rows: Vec<Row> = app.app_rules.iter().enumerate().skip(current_scroll).take(visible_height.max(1)).map(|(idx, rule)| {
        let is_selected = idx == app.selected_rule_idx;

        let (origin_tag, origin_style) = match rule.origin {
            firewallx_ipc::AppOrigin::ExplicitRule => {
                ("🛡️ Explícita".to_string(), Style::default().fg(Color::Cyan))
            }
            firewallx_ipc::AppOrigin::UserManual => {
                ("👤 Manual".to_string(), Style::default().fg(Color::Green))
            }
            firewallx_ipc::AppOrigin::BackgroundAuto => {
                if let Some(p) = rule.inherited_port {
                    (format!("⚡ Auto-Pto:{}", p), Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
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

        let temp_status = if rule.vpn_only && rule.is_temporary {
            "[TEMP+VPN 🔒]".to_string()
        } else if rule.vpn_only {
            "[Solo VPN 🔒]".to_string()
        } else if rule.is_temporary {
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

    let sel_info = if let Some(rule) = app.app_rules.get(app.selected_rule_idx) {
        format!(" | Sel: {} [{}]", rule.name, rule.action)
    } else {
        "".to_string()
    };

    let title = format!(" Reglas de Aplicaciones ({}) [↑/↓ Seleccionar | Clic Encabezado Ordenar]{} ", total, sel_info);

    let (a_col, a_dir) = app.app_rules_sort;
    let app_headers = vec![
        format!("Aplicación{}", if a_col == 0 { a_dir.indicator() } else { "" }),
        format!("Acción{}", if a_col == 1 { a_dir.indicator() } else { "" }),
        format!("Origen / Rango{}", if a_col == 2 { a_dir.indicator() } else { "" }),
        format!("Dirección{}", if a_col == 3 { a_dir.indicator() } else { "" }),
        format!("Hash{}", if a_col == 4 { a_dir.indicator() } else { "" }),
        format!("Alcance{}", if a_col == 5 { a_dir.indicator() } else { "" }),
        format!("Ruta Ejecutable{}", if a_col == 6 { a_dir.indicator() } else { "" }),
    ];

    let app_col_constraints = [
        Constraint::Percentage(17),
        Constraint::Percentage(9),
        Constraint::Percentage(14),
        Constraint::Percentage(9),
        Constraint::Percentage(8),
        Constraint::Percentage(11),
        Constraint::Percentage(32),
    ];
    app.layout_areas.app_rules_header_cols = compute_table_header_cols(table_area, &app_col_constraints);
    let table = Table::new(rows, app_col_constraints)
    .header(Row::new(app_headers).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
    .block(Block::default().borders(Borders::ALL).title(title).border_type(BorderType::Rounded));
    frame.render_widget(table, table_area);

    // 2. Panel Horizontal Inferior de Detalle Completo de la Aplicación Seleccionada
    let detail_lines = if let Some(rule) = app.app_rules.get(app.selected_rule_idx) {
        let act_color = match rule.action {
            firewallx_ipc::RuleAction::Allow => Color::Green,
            firewallx_ipc::RuleAction::Block => Color::Red,
            firewallx_ipc::RuleAction::Ask => Color::Yellow,
        };
        let vpn_badge = if rule.vpn_only { "SÍ (Túnel VPN obligatorio 🔒)" } else { "NO (Salida estándar)" };
        let wfp_badge = rule.wfp_filter_id.map(|id| format!("Filtro Kernel #{}", id)).unwrap_or_else(|| "Regla en Memoria/Archivo".to_string());
        let sha_full = rule.sha256_hash.as_deref().unwrap_or("No calculado");
        let exp_str = if rule.is_temporary {
            rule.expires_at.map(|e| format!("Temporal (Expira: {})", e.format("%H:%M:%S"))).unwrap_or_else(|| "Temporal".to_string())
        } else {
            "Permanente".to_string()
        };

        vec![
            Line::from(vec![
                Span::styled(" Aplicación: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled(format!("{} (ID #{}) ", rule.name, rule.id), Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
                Span::styled("| Estado: ", Style::default().fg(Color::DarkGray)),
                Span::styled(format!("{} ", rule.action), Style::default().fg(act_color).add_modifier(Modifier::BOLD)),
                Span::styled("| Dirección: ", Style::default().fg(Color::DarkGray)),
                Span::styled(format!("{} ", rule.direction), Style::default().fg(Color::Cyan)),
                Span::styled("| Solo VPN: ", Style::default().fg(Color::DarkGray)),
                Span::styled(vpn_badge, Style::default().fg(if rule.vpn_only { Color::Magenta } else { Color::Gray }).add_modifier(Modifier::BOLD)),
            ]),
            Line::from(vec![
                Span::styled(" Ruta Completa (.exe): ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled(&rule.exe_path, Style::default().fg(Color::Green)),
            ]),
            Line::from(vec![
                Span::styled(" SHA-256: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled(format!("{} ", sha_full), Style::default().fg(Color::Cyan)),
                Span::styled("| Motor: ", Style::default().fg(Color::DarkGray)),
                Span::styled(format!("{} ", wfp_badge), Style::default().fg(Color::White)),
                Span::styled("| Vigencia: ", Style::default().fg(Color::DarkGray)),
                Span::styled(exp_str, Style::default().fg(Color::LightYellow)),
            ]),
        ]
    } else {
        vec![Line::from(Span::styled(
            " Seleccione una aplicación en la tabla superior para inspeccionar su ruta completa, hash SHA-256 y estado de filtro WFP.",
            Style::default().fg(Color::DarkGray),
        ))]
    };

    let detail_panel = Paragraph::new(detail_lines)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" 📋 Detalle Completo de la Aplicación Seleccionada (Auto-Ajuste) ")
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::Yellow)),
        );
    frame.render_widget(detail_panel, chunks[1]);

    // 3. Barra de Botones de Acción (Proporcionales a todo el ancho)
    let btn_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 4), // [🛑 Bloquear App (B)]
            Constraint::Ratio(1, 4), // [🛡️ Permitir App (A)]
            Constraint::Ratio(1, 4), // [🔒 Solo VPN (V)]
            Constraint::Ratio(1, 4), // [🗑️ Eliminar Regla (D)]
        ])
        .split(chunks[2]);

    app.layout_areas.btn_app_block = btn_chunks[0];
    app.layout_areas.btn_app_allow = btn_chunks[1];
    app.layout_areas.btn_app_vpn = btn_chunks[2];
    app.layout_areas.btn_app_delete = btn_chunks[3];

    let p_block = Paragraph::new("[🛑 Bloquear Salida (B)]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(p_block, btn_chunks[0]);

    let p_allow = Paragraph::new("[🛡️ Permitir Acceso (A)]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(p_allow, btn_chunks[1]);

    let p_vpn = Paragraph::new("[🔒 Alternar Solo VPN (V)]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(p_vpn, btn_chunks[2]);

    let p_delete = Paragraph::new("[🗑️ Eliminar Regla (D)]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(p_delete, btn_chunks[3]);

    // 4. Mapa de Caracteres / Leyenda Compacta con Wrap
    let map_lines = vec![
        Line::from(vec![
            Span::styled(" 👤 Manual: ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            Span::raw("Iniciado por usuario | "),
            Span::styled("⚙️ Fondo: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw("Servicio/Sistema | "),
            Span::styled("⚡ Auto-Pto: ", Style::default().fg(Color::LightYellow).add_modifier(Modifier::BOLD)),
            Span::raw("Heredado por puerto | "),
            Span::styled("⚠️ Sospechosa: ", Style::default().fg(Color::LightRed).add_modifier(Modifier::BOLD)),
            Span::raw("%TEMP% o LOLBin | "),
            Span::styled("🛡️ Explícita: ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw("Fijada por operador"),
        ]),
        Line::from(vec![
            Span::styled(" 💡 Tip Control: ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw("Presione [B] para bloquear inmediatamente la salida a Internet de la app seleccionada, [A] para devolverle acceso, o [V] para forzar que solo salga por VPN."),
        ]),
    ];
    let legend_block = Paragraph::new(map_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default()
            .borders(Borders::ALL)
            .title(" 🗺️ Leyenda de Origen y Control Rápido ")
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Color::Cyan)));
    frame.render_widget(legend_block, chunks[3]);
}

fn render_port_rules(frame: &mut Frame, app: &mut AppState, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(34), // 1. Tabla de Reglas de Puertos con sockets en vivo
            Constraint::Length(3),      // 2. Barra de Botones de Puertos e IPs
            Constraint::Percentage(27), // 3. Panel de Conexiones/Procesos en el Puerto Seleccionado
            Constraint::Percentage(21), // 4. Tabla de IPs Bloqueadas
            Constraint::Length(5),      // 5. Panel Horizontal Inferior de Detalle Completo (Puerto / Socket / IP)
        ])
        .split(area);

    // 1. Tabla de Reglas de Puertos
    let port_area = chunks[0];
    app.layout_areas.port_rules_table = port_area;
    let visible_height = port_area.height.saturating_sub(4) as usize;
    let total_ports = app.port_rules.len();
    let max_scroll = total_ports.saturating_sub(visible_height.max(1));
    let current_scroll = app.port_rules_scroll.min(max_scroll);

    if total_ports > 0 && app.selected_port_rule_idx >= total_ports {
        app.selected_port_rule_idx = total_ports - 1;
    }

    let port_rows: Vec<Row> = app.port_rules.iter().enumerate().skip(current_scroll).take(visible_height.max(1)).map(|(idx, rule)| {
        let is_selected = idx == app.selected_port_rule_idx;
        let mut action_style = match rule.action {
            firewallx_ipc::RuleAction::Allow => Style::default().fg(Color::Green),
            firewallx_ipc::RuleAction::Block => Style::default().fg(Color::Red),
            firewallx_ipc::RuleAction::Ask => Style::default().fg(Color::Yellow),
        };

        if is_selected {
            action_style = action_style.add_modifier(Modifier::REVERSED | Modifier::BOLD);
        }

        let port_str = if rule.port_start == rule.port_end {
            format!("{}", rule.port_start)
        } else {
            format!("{}-{}", rule.port_start, rule.port_end)
        };

        // Correlacionar con conexiones activas en este puerto
        let conns_matching: Vec<&firewallx_ipc::ActiveConnectionInfo> = app.connections.iter().filter(|c| {
            let l_port = c.local_addr.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).unwrap_or(0);
            let r_port = c.remote_addr.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).unwrap_or(0);
            (l_port >= rule.port_start && l_port <= rule.port_end) || (r_port >= rule.port_start && r_port <= rule.port_end)
        }).collect();

        let count = conns_matching.len();
        let app_names: Vec<String> = conns_matching.iter()
            .map(|c| c.process_name.clone())
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .take(2)
            .collect();

        let mut ips: Vec<String> = conns_matching.iter()
            .filter_map(|c| {
                let r_clean = c.remote_addr.rsplit_once(':')
                    .map(|(ip, _)| ip.trim_matches('[').trim_matches(']').to_string())
                    .unwrap_or_default();
                if !r_clean.is_empty() && r_clean != "*" && r_clean != "0.0.0.0" && r_clean != "127.0.0.1" && r_clean != "::1" {
                    Some(r_clean)
                } else {
                    None
                }
            })
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        ips.sort();

        let usage_cell = if count == 0 {
            "○ Inactivo (0)".to_string()
        } else if ips.len() == 1 {
            format!("● {} act. [IP: {}]", count, ips[0])
        } else if ips.len() > 1 {
            format!("● {} act. ({} IPs: {}, +{})", count, ips.len(), ips[0], ips.len() - 1)
        } else if !app_names.is_empty() {
            format!("● {} act. [{}]", count, app_names.join(", "))
        } else {
            format!("● {} act.", count)
        };

        Row::new(vec![
            port_str,
            format!("{}", rule.protocol),
            format!("{}", rule.direction),
            format!("{}", rule.action),
            usage_cell,
            rule.description.clone(),
        ]).style(action_style)
    }).collect();

    let sel_port_label = if let Some(rule) = app.port_rules.get(app.selected_port_rule_idx) {
        format!(" | Sel: {} [{}]", rule.port_start, rule.action)
    } else {
        "".to_string()
    };

    let (p_col, p_dir) = app.port_rules_sort;
    let port_headers = vec![
        format!("Puerto(s){}", if p_col == 0 { p_dir.indicator() } else { "" }),
        format!("Protocolo{}", if p_col == 1 { p_dir.indicator() } else { "" }),
        format!("Dirección{}", if p_col == 2 { p_dir.indicator() } else { "" }),
        format!("Acción{}", if p_col == 3 { p_dir.indicator() } else { "" }),
        format!("IPs Conectadas / En Uso{}", if p_col == 4 { p_dir.indicator() } else { "" }),
        format!("Descripción{}", if p_col == 5 { p_dir.indicator() } else { "" }),
    ];

    let top_border_color = if app.active_port_subview == 0 { Color::Cyan } else { Color::DarkGray };
    let port_title = format!(" Reglas de Puertos y Protocolos ({}) [A: +Agregar Regla] [D: Eliminar | Clic Encabezado Ordenar]{} ", total_ports, sel_port_label);
    let port_col_constraints = [
        Constraint::Percentage(11),
        Constraint::Percentage(10),
        Constraint::Percentage(11),
        Constraint::Percentage(10),
        Constraint::Percentage(28),
        Constraint::Percentage(30),
    ];
    app.layout_areas.port_rules_header_cols = compute_table_header_cols(port_area, &port_col_constraints);
    let port_table = Table::new(port_rows, port_col_constraints)
    .header(Row::new(port_headers).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
    .block(Block::default().borders(Borders::ALL).title(port_title).border_type(BorderType::Rounded).border_style(Style::default().fg(top_border_color)));
    frame.render_widget(port_table, port_area);

    // 2. Barra de Botones de Puertos e IPs (Proporcionales)
    let btn_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 3), // [➕ Agregar Puerto (A)]
            Constraint::Ratio(1, 3), // [🗑️ Eliminar Puerto (D)]
            Constraint::Ratio(1, 3), // [🗑️ Eliminar IP (Del)]
        ])
        .split(chunks[1]);

    app.layout_areas.btn_port_add = btn_chunks[0];
    app.layout_areas.btn_port_delete = btn_chunks[1];
    app.layout_areas.btn_ip_delete = btn_chunks[2];

    let p_add = Paragraph::new("[➕ Agregar Puerto (A)]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(p_add, btn_chunks[0]);

    let p_del = Paragraph::new("[🗑️ Eliminar Puerto (D)]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(p_del, btn_chunks[1]);

    let p_del_ip = Paragraph::new("[🗑️ Eliminar IP (Del)]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(p_del_ip, btn_chunks[2]);

    // 3. Panel Detallado de Conexiones Activas en el Puerto Seleccionado
    let detail_area = chunks[2];
    app.layout_areas.port_detail_table = detail_area;
    let selected_rule = app.port_rules.get(app.selected_port_rule_idx).cloned();
    let matching_conns: Vec<firewallx_ipc::ActiveConnectionInfo> = app
        .sorted_port_detail_connections()
        .into_iter()
        .cloned()
        .collect();
    let sel_port_title = if let Some(ref rule) = selected_rule {
        let p_label = if rule.port_start == rule.port_end {
            format!("Puerto {}", rule.port_start)
        } else {
            format!("Puertos {}-{}", rule.port_start, rule.port_end)
        };
        format!(" Conexiones y Tráfico IP en {} ({} sockets) [Clic Encabezado Ordenar] ", p_label, matching_conns.len())
    } else {
        " Conexiones y Tráfico IP en Puerto Seleccionado (0) ".to_string()
    };

    let detail_visible_height = detail_area.height.saturating_sub(4) as usize;
    let total_detail = matching_conns.len();
    let max_detail_scroll = total_detail.saturating_sub(detail_visible_height.max(1));
    let current_detail_scroll = app.port_detail_scroll.min(max_detail_scroll);

    if total_detail > 0 && app.selected_port_conn_idx >= total_detail {
        app.selected_port_conn_idx = total_detail - 1;
    }

    let detail_rows: Vec<Row> = if matching_conns.is_empty() {
        let port_packets: Vec<&firewallx_ipc::CapturedPacket> = if let Some(ref rule) = selected_rule {
            app.packets.iter().filter(|pkt| {
                let sp = pkt.src_port.unwrap_or(0);
                let dp = pkt.dst_port.unwrap_or(0);
                (sp >= rule.port_start && sp <= rule.port_end) || (dp >= rule.port_start && dp <= rule.port_end)
            }).take(8).collect()
        } else {
            Vec::new()
        };

        if port_packets.is_empty() {
            let empty_info = if let Some(ref rule) = selected_rule {
                if rule.port_start == 80 && rule.port_end == 80 {
                    "Sin tráfico en Puerto 80 (HTTP). Navegadores modernos usan HTTPS en Puerto 443."
                } else {
                    "Sin conexiones activas ni paquetes recientes en este puerto"
                }
            } else {
                "Sin conexiones activas ni paquetes recientes en este puerto"
            };
            vec![Row::new(vec![
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
                empty_info.to_string(),
            ]).style(Style::default().fg(Color::DarkGray))]
        } else {
            port_packets.into_iter().map(|pkt| {
                Row::new(vec![
                    format!("#{}", pkt.id),
                    pkt.process_name.clone().unwrap_or_else(|| "-".to_string()),
                    pkt.src_ip.clone(),
                    format!("{}:{}", pkt.dst_ip, pkt.dst_port.unwrap_or(0)),
                    format!("PAQUETE {}", pkt.action_taken),
                ]).style(Style::default().fg(Color::LightYellow))
            }).collect()
        }
    } else {
        matching_conns.iter().enumerate().skip(current_detail_scroll).take(detail_visible_height.max(1)).map(|(idx, c)| {
            let is_sel = app.active_port_subview == 1 && idx == app.selected_port_conn_idx;
            let state_color = match c.state.as_str() {
                "ESTABLISHED" => Color::Green,
                "LISTENING" => Color::Cyan,
                "SYN_SENT" => Color::Yellow,
                _ => Color::White,
            };
            let mut st = Style::default().fg(state_color);
            if is_sel {
                st = st.add_modifier(Modifier::REVERSED | Modifier::BOLD);
            }
            Row::new(vec![
                format!("{}", c.pid),
                c.process_name.clone(),
                c.local_addr.clone(),
                c.remote_addr.clone(),
                c.state.clone(),
            ]).style(st)
        }).collect()
    };

    let mid_border_color = if app.active_port_subview == 1 { Color::Cyan } else { Color::DarkGray };
    let (d_col, d_dir) = app.port_detail_sort;
    let detail_headers = vec![
        format!("PID / ID{}", if d_col == 0 { d_dir.indicator() } else { "" }),
        format!("Proceso / App{}", if d_col == 1 { d_dir.indicator() } else { "" }),
        format!("Dirección Local{}", if d_col == 2 { d_dir.indicator() } else { "" }),
        format!("Dirección Remota{}", if d_col == 3 { d_dir.indicator() } else { "" }),
        format!("Estado{}", if d_col == 4 { d_dir.indicator() } else { "" }),
    ];
    let detail_col_constraints = [
        Constraint::Percentage(10),
        Constraint::Percentage(24),
        Constraint::Percentage(26),
        Constraint::Percentage(26),
        Constraint::Percentage(14),
    ];
    app.layout_areas.port_detail_header_cols = compute_table_header_cols(detail_area, &detail_col_constraints);
    let detail_table = Table::new(detail_rows, detail_col_constraints)
    .header(Row::new(detail_headers).style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)))
    .block(Block::default().borders(Borders::ALL).title(sel_port_title).border_type(BorderType::Rounded).border_style(Style::default().fg(mid_border_color)));
    frame.render_widget(detail_table, detail_area);

    // 4. Tabla de Reglas de IPs Bloqueadas / Permitidas
    let ip_area = chunks[3];
    app.layout_areas.ip_rules_table = ip_area;
    let ip_visible_height = ip_area.height.saturating_sub(4) as usize;
    let total_ips = app.ip_rules.len();
    let max_ip_scroll = total_ips.saturating_sub(ip_visible_height.max(1));
    let current_ip_scroll = app.ip_rules_scroll.min(max_ip_scroll);

    if total_ips > 0 && app.selected_ip_rule_idx >= total_ips {
        app.selected_ip_rule_idx = total_ips - 1;
    }

    let ip_rows: Vec<Row> = if total_ips == 0 {
        vec![Row::new(vec!["-", "Sin reglas", "-", "Sin IPs bloqueadas (Use [X] en Sniffer o [I] en Conexiones)"]).style(Style::default().fg(Color::DarkGray))]
    } else {
        app.ip_rules.iter().enumerate().skip(current_ip_scroll).take(ip_visible_height.max(1)).map(|(idx, rule)| {
            let is_selected = app.active_port_subview == 2 && idx == app.selected_ip_rule_idx;
            let mut action_style = match rule.action {
                firewallx_ipc::RuleAction::Allow => Style::default().fg(Color::Green),
                firewallx_ipc::RuleAction::Block => Style::default().fg(Color::Red),
                firewallx_ipc::RuleAction::Ask => Style::default().fg(Color::Yellow),
            };
            if is_selected {
                action_style = action_style.add_modifier(Modifier::REVERSED | Modifier::BOLD);
            }
            let wfp_tag = if rule.wfp_filter_id.is_some() { "[●] Kernel WFP" } else { "[○] Software" };

            Row::new(vec![
                rule.target.clone(),
                format!("{}", rule.action),
                wfp_tag.to_string(),
                rule.description.clone(),
            ]).style(action_style)
        }).collect()
    };

    let sel_ip_label = if let Some(rule) = app.ip_rules.get(app.selected_ip_rule_idx) {
        format!(" | Sel: {} [{}]", rule.target, rule.action)
    } else {
        "".to_string()
    };

    let bot_border_color = if app.active_port_subview == 2 { Color::Cyan } else { Color::DarkGray };
    let ip_title = format!(" IPs y Subredes Bloqueadas en Kernel ({}) [Del: Eliminar | Clic Encabezado Ordenar]{} ", total_ips, sel_ip_label);
    let (i_col, i_dir) = app.ip_rules_sort;
    let ip_headers = vec![
        format!("IP / Rango CIDR{}", if i_col == 0 { i_dir.indicator() } else { "" }),
        format!("Acción{}", if i_col == 1 { i_dir.indicator() } else { "" }),
        format!("Filtro Kernel{}", if i_col == 2 { i_dir.indicator() } else { "" }),
        format!("Descripción{}", if i_col == 3 { i_dir.indicator() } else { "" }),
    ];
    let ip_col_constraints = [
        Constraint::Percentage(22),
        Constraint::Percentage(12),
        Constraint::Percentage(18),
        Constraint::Percentage(48),
    ];
    app.layout_areas.ip_rules_header_cols = compute_table_header_cols(ip_area, &ip_col_constraints);
    let ip_table = Table::new(ip_rows, ip_col_constraints)
    .header(Row::new(ip_headers).style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)))
    .block(Block::default().borders(Borders::ALL).title(ip_title).border_type(BorderType::Rounded).border_style(Style::default().fg(bot_border_color)));
    frame.render_widget(ip_table, ip_area);

    // 5. Panel Horizontal Inferior de Detalle Completo según Subvista Activa (0=Puerto, 1=Socket, 2=IP)
    let bottom_detail_lines = match app.active_port_subview {
        1 => {
            if let Some(c) = matching_conns.get(app.selected_port_conn_idx) {
                vec![
                    Line::from(vec![
                        Span::styled(" Socket en Puerto: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                        Span::styled(format!("{} (PID: {}) ", c.process_name, c.pid), Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
                        Span::styled("| Proto: ", Style::default().fg(Color::DarkGray)),
                        Span::styled(format!("{} ", c.protocol), Style::default().fg(Color::Cyan)),
                        Span::styled("| Local: ", Style::default().fg(Color::DarkGray)),
                        Span::styled(format!("{} ", c.local_addr), Style::default().fg(Color::Green)),
                        Span::styled("-> Remoto: ", Style::default().fg(Color::DarkGray)),
                        Span::styled(format!("{} [{}]", c.remote_addr, c.state), Style::default().fg(Color::LightYellow)),
                    ]),
                    Line::from(vec![
                        Span::styled(" Ruta Ejecutable: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                        Span::styled(c.process_path.as_deref().unwrap_or("Proceso de Sistema / Kernel"), Style::default().fg(Color::Green)),
                    ]),
                ]
            } else {
                vec![Line::from(Span::styled(" Sin socket seleccionado en este puerto.", Style::default().fg(Color::DarkGray)))]
            }
        }
        2 => {
            if let Some(ip_rule) = app.ip_rules.get(app.selected_ip_rule_idx) {
                let wfp_str = ip_rule.wfp_filter_id.map(|id| format!("Filtro WFP #{}", id)).unwrap_or_else(|| "Filtro en Software".to_string());
                vec![
                    Line::from(vec![
                        Span::styled(" Regla IP Seleccionada: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                        Span::styled(format!("{} ", ip_rule.target), Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
                        Span::styled("| Acción: ", Style::default().fg(Color::DarkGray)),
                        Span::styled(format!("{} ", ip_rule.action), Style::default().fg(Color::Yellow)),
                        Span::styled("| Motor: ", Style::default().fg(Color::DarkGray)),
                        Span::styled(wfp_str, Style::default().fg(Color::Cyan)),
                    ]),
                    Line::from(vec![
                        Span::styled(" Descripción Completa: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                        Span::styled(&ip_rule.description, Style::default().fg(Color::White)),
                    ]),
                ]
            } else {
                vec![Line::from(Span::styled(" Sin reglas de IP bloqueadas actualmente.", Style::default().fg(Color::DarkGray)))]
            }
        }
        _ => {
            if let Some(rule) = selected_rule {
                let p_range = if rule.port_start == rule.port_end {
                    format!("{}", rule.port_start)
                } else {
                    format!("{}-{}", rule.port_start, rule.port_end)
                };
                let wfp_str = rule.wfp_filter_id.map(|id| format!("Filtro WFP #{}", id)).unwrap_or_else(|| "Regla Base".to_string());
                let active_procs: Vec<String> = matching_conns.iter().map(|c| format!("{}({})", c.process_name, c.pid)).take(6).collect();
                let procs_str = if active_procs.is_empty() { "Ninguno activo".to_string() } else { active_procs.join(", ") };
                vec![
                    Line::from(vec![
                        Span::styled(" Puerto Seleccionado: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                        Span::styled(format!("{} ({}) ", p_range, rule.protocol), Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                        Span::styled("| Dirección: ", Style::default().fg(Color::DarkGray)),
                        Span::styled(format!("{} ", rule.direction), Style::default().fg(Color::White)),
                        Span::styled("| Acción: ", Style::default().fg(Color::DarkGray)),
                        Span::styled(format!("{} ", rule.action), Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
                        Span::styled("| ", Style::default().fg(Color::DarkGray)),
                        Span::styled(wfp_str, Style::default().fg(Color::Gray)),
                    ]),
                    Line::from(vec![
                        Span::styled(" Descripción: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                        Span::styled(format!("{} ", rule.description), Style::default().fg(Color::White)),
                        Span::styled("| Procesos en Puerto: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                        Span::styled(procs_str, Style::default().fg(Color::LightGreen)),
                    ]),
                ]
            } else {
                vec![Line::from(Span::styled(" Seleccione una regla de puerto, conexión o IP para ver sus detalles completos.", Style::default().fg(Color::DarkGray)))]
            }
        }
    };

    let bottom_detail = Paragraph::new(bottom_detail_lines)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" 📋 Detalle Completo del Elemento Seleccionado (Puerto / Socket / IP) ")
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::Yellow)),
        );
    frame.render_widget(bottom_detail, chunks[4]);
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
        .wrap(Wrap { trim: true })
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
        .wrap(Wrap { trim: true })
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
        .wrap(Wrap { trim: true })
        .scroll((app.telemetry_scroll as u16, 0))
        .block(Block::default().borders(Borders::ALL).title(sids_title).border_type(BorderType::Rounded));
    frame.render_widget(sids_p, list_chunks[1]);
}

fn render_connections(frame: &mut Frame, app: &mut AppState, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(8),    // 1. Tabla de Conexiones (Auto-ajustable)
            Constraint::Length(5), // 2. Panel Horizontal Inferior: Detalle Completo de Conexión Seleccionada
            Constraint::Length(3), // 3. Botones de Acción
        ])
        .split(area);

    let table_area = chunks[0];
    app.layout_areas.connections_table = table_area;

    let visible_height = table_area.height.saturating_sub(4) as usize;
    let total = app.connections.len();
    let max_scroll = total.saturating_sub(visible_height.max(1));
    let current_scroll = app.connections_scroll.min(max_scroll);

    if total > 0 && app.selected_connection_idx >= total {
        app.selected_connection_idx = total - 1;
    }

    let rows: Vec<Row> = app.connections.iter().enumerate().skip(current_scroll).take(visible_height.max(1)).map(|(idx, conn)| {
        let is_selected = idx == app.selected_connection_idx;
        let base_style = match conn.state.as_str() {
            "ESTABLISHED" => Style::default().fg(Color::Green),
            "LISTEN" | "LISTENING" => Style::default().fg(Color::Cyan),
            "TIME_WAIT" | "CLOSE_WAIT" => Style::default().fg(Color::DarkGray),
            "SYN_SENT" => Style::default().fg(Color::Yellow),
            _ => Style::default().fg(Color::White),
        };

        let row_style = if is_selected {
            base_style.add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            base_style
        };

        Row::new(vec![
            conn.protocol.clone(),
            conn.process_name.clone(),
            format!("{}", conn.pid),
            conn.local_addr.clone(),
            conn.remote_addr.clone(),
            conn.state.clone(),
        ]).style(row_style)
    }).collect();

    let sel_label = if let Some(conn) = app.connections.get(app.selected_connection_idx) {
        format!(" | Sel: {} (PID: {})", conn.process_name, conn.pid)
    } else {
        "".to_string()
    };

    let title = format!(" Conexiones Activas ({}) [↑/↓ Seleccionar | Clic Encabezado Ordenar]{} ", total, sel_label);

    let (c_col, c_dir) = app.connections_sort;
    let conn_headers = vec![
        format!("Proto{}", if c_col == 0 { c_dir.indicator() } else { "" }),
        format!("Proceso{}", if c_col == 1 { c_dir.indicator() } else { "" }),
        format!("PID{}", if c_col == 2 { c_dir.indicator() } else { "" }),
        format!("Dirección Local{}", if c_col == 3 { c_dir.indicator() } else { "" }),
        format!("Dirección Remota{}", if c_col == 4 { c_dir.indicator() } else { "" }),
        format!("Estado{}", if c_col == 5 { c_dir.indicator() } else { "" }),
    ];

    let conn_col_constraints = [
        Constraint::Percentage(8),
        Constraint::Percentage(22),
        Constraint::Percentage(8),
        Constraint::Percentage(24),
        Constraint::Percentage(24),
        Constraint::Percentage(14),
    ];
    app.layout_areas.connections_header_cols = compute_table_header_cols(table_area, &conn_col_constraints);
    let table = Table::new(rows, conn_col_constraints)
    .header(Row::new(conn_headers).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
    .block(Block::default().borders(Borders::ALL).title(title).border_type(BorderType::Rounded));
    frame.render_widget(table, table_area);

    // 2. Panel Horizontal Inferior de Detalle Completo de la Conexión Seleccionada
    let conn_detail_lines = if let Some(conn) = app.connections.get(app.selected_connection_idx) {
        let exe_str = conn.process_path.as_deref().unwrap_or("Proceso de Sistema / Sin ruta de usuario");
        let matched_rule = app.app_rules.iter().find(|r| {
            conn.process_path.as_ref().map(|p| r.exe_path.eq_ignore_ascii_case(p)).unwrap_or(false)
                || r.name.eq_ignore_ascii_case(&conn.process_name)
        });
        let rule_badge = if let Some(r) = matched_rule {
            format!("Regla Activa: {} {}", r.action, if r.vpn_only { "(Solo VPN 🔒)" } else { "" })
        } else {
            "Sin regla explícita en 3.Apps (Evaluado por modo general/puerto)".to_string()
        };

        vec![
            Line::from(vec![
                Span::styled(" Proceso: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled(format!("{} (PID: {}) ", conn.process_name, conn.pid), Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
                Span::styled("| Proto: ", Style::default().fg(Color::DarkGray)),
                Span::styled(format!("{} ", conn.protocol), Style::default().fg(Color::Cyan)),
                Span::styled("| Local: ", Style::default().fg(Color::DarkGray)),
                Span::styled(format!("{} ", conn.local_addr), Style::default().fg(Color::Green)),
                Span::styled("-> Remota: ", Style::default().fg(Color::DarkGray)),
                Span::styled(format!("{} ", conn.remote_addr), Style::default().fg(Color::LightYellow).add_modifier(Modifier::BOLD)),
                Span::styled(format!("[{}]", conn.state), Style::default().fg(Color::Cyan)),
            ]),
            Line::from(vec![
                Span::styled(" Ruta Ejecutable: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled(format!("{} ", exe_str), Style::default().fg(Color::Green)),
                Span::styled("| Estado Firewallx: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled(rule_badge, Style::default().fg(Color::LightCyan)),
            ]),
        ]
    } else {
        vec![Line::from(Span::styled(
            " Seleccione una conexión en la tabla superior para ver su ruta ejecutable completa, endpoints sin recortar y estado de regla.",
            Style::default().fg(Color::DarkGray),
        ))]
    };

    let conn_detail_panel = Paragraph::new(conn_detail_lines)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" 📋 Detalle Completo de la Conexión Seleccionada (Auto-Ajuste) ")
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::Yellow)),
        );
    frame.render_widget(conn_detail_panel, chunks[1]);

    // 3. Panel de botones de acción interactiva (Proporcionales)
    let btn_area = chunks[2];
    let btn_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 5), // [🛑 Bloquear App (B)]
            Constraint::Ratio(1, 5), // [🛡️ Permitir App (A)]
            Constraint::Ratio(1, 5), // [🚪 Bloq. Puerto (P)]
            Constraint::Ratio(1, 5), // [🌐 Bloquear IP (I)]
            Constraint::Ratio(1, 5), // [✂️ Cortar Socket (X)]
        ])
        .split(btn_area);

    app.layout_areas.btn_conn_block_app = btn_chunks[0];
    app.layout_areas.btn_conn_allow_app = btn_chunks[1];
    app.layout_areas.btn_conn_block_port = btn_chunks[2];
    app.layout_areas.btn_conn_block_ip = btn_chunks[3];
    app.layout_areas.btn_conn_terminate = btn_chunks[4];

    let p_block_app = Paragraph::new("[🛑 Bloquear App (B)]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(p_block_app, btn_chunks[0]);

    let p_allow_app = Paragraph::new("[🛡️ Permitir App (A)]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(p_allow_app, btn_chunks[1]);

    let p_block_port = Paragraph::new("[🚪 Bloq. Puerto (P)]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(p_block_port, btn_chunks[2]);

    let p_block_ip = Paragraph::new("[🌐 Bloquear IP (I)]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::LightRed).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(p_block_ip, btn_chunks[3]);

    let p_terminate = Paragraph::new("[✂️ Cortar Socket (X)]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(p_terminate, btn_chunks[4]);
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
        ActiveTab::Dashboard => "[1-6] Pestañas | [K] Corte Total | [S] Silencio | [R] Reset Cola/Stats | [Q] Salir",
        ActiveTab::Sniffer => "[ESPACIO] Pausar/Iniciar | [R] Limpiar Cola/Stats | [↑/↓ o Clic] Detalle | [K] Corte",
        ActiveTab::AppRules => "[↑/↓] Sel | [B] Bloquear | [A] Permitir | [V] Solo VPN | [D] Eliminar",
        ActiveTab::PortRules => "[↑/↓] Sel | [A] +Puerto | [D] Elim Puerto | [Del] Elim IP",
        ActiveTab::Telemetry => "[1-3 / 0] Cambiar Perfil Anti-Telemetría | [↑/↓] Scroll",
        ActiveTab::Connections => "[↑/↓] Sel | [B] Bloq App | [A] Permitir App | [P] Bloq Pto | [I] Bloq IP | [X] Cortar",
    };

    let footer_text = Line::from(vec![
        Span::styled(" [Controles]: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
        Span::raw(format!("{} |", tab_hint)),
        Span::styled(status_str, status_style),
    ]);

    let footer_p = Paragraph::new(footer_text).wrap(Wrap { trim: true });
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

    let pending = app.expired_notice.len();
    let title = if pending > 1 {
        format!(" [!] TÉRMINO DE ACCESO TEMPORAL ({} pendientes) ", pending)
    } else {
        " [!] TÉRMINO DE ACCESO TEMPORAL ".to_string()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(Color::Yellow))
        .title(title.as_str());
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

    let pending = app.active_ticket_prompt.len();
    let title = if pending > 1 {
        format!(" [*] SOLICITUD DE TICKET ({} pendientes) - API DE FIREWALLx ", pending)
    } else {
        " [*] SOLICITUD DE TICKET - API DE FIREWALLx ".to_string()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(Color::LightMagenta))
        .title(title.as_str());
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

    let pending = app.active_integrity_prompt.len();
    let title = if pending > 1 {
        format!(" [⚠️] ADVERTENCIA DE INTEGRIDAD ({} pendientes): APLICACIÓN MODIFICADA ", pending)
    } else {
        " [⚠️] ADVERTENCIA DE INTEGRIDAD: APLICACIÓN MODIFICADA ".to_string()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(Color::Yellow))
        .title(title.as_str());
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

fn render_add_port_modal(frame: &mut Frame, app: &mut AppState, area: Rect) {
    let popup_width = 72;
    let popup_height = 19;
    let x = (area.width.saturating_sub(popup_width)) / 2;
    let y = (area.height.saturating_sub(popup_height)) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(Color::Cyan))
        .title(" [➕] AGREGAR REGLA DE PUERTO EN KERNEL (WFP) ");
    frame.render_widget(block, popup_area);

    let inner_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2), // 0: Instrucción
            Constraint::Length(3), // 1: Campo Puerto / Rango
            Constraint::Length(2), // 2: Campo Protocolo
            Constraint::Length(2), // 3: Campo Dirección
            Constraint::Length(2), // 4: Campo Acción
            Constraint::Length(3), // 5: Campo Descripción
            Constraint::Length(3), // 6: Botones Guardar / Cancelar
        ])
        .margin(1)
        .split(popup_area);

    // 0: Instrucción
    let help_line = Line::from(vec![
        Span::styled("Use ", Style::default().fg(Color::DarkGray)),
        Span::styled("[TAB] / [FLECHAS] / Clic", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
        Span::styled(" para cambiar de campo. ", Style::default().fg(Color::DarkGray)),
        Span::styled("[ESPACIO]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
        Span::styled(" para alternar opciones.", Style::default().fg(Color::DarkGray)),
    ]);
    frame.render_widget(Paragraph::new(help_line), inner_chunks[0]);

    // 1: Campo Puerto / Rango
    app.layout_areas.modal_add_port_field_port = inner_chunks[1];
    let is_port_active = app.add_port_active_field == 0;
    let port_border_style = if is_port_active {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let port_cursor = if is_port_active { "█" } else { "" };
    let port_text = if app.add_port_input_port.is_empty() && !is_port_active {
        Span::styled("Ej: 8080 o rango 8000-8080", Style::default().fg(Color::DarkGray))
    } else {
        Span::styled(format!("{}{}", app.add_port_input_port, port_cursor), Style::default().fg(Color::White).add_modifier(Modifier::BOLD))
    };
    let port_widget = Paragraph::new(Line::from(vec![
        Span::styled(" Puerto(s): ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        port_text,
    ]))
    .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded).border_style(port_border_style));
    frame.render_widget(port_widget, inner_chunks[1]);

    // 2: Campo Protocolo (0: TCP, 1: UDP, 2: TCP+UDP)
    app.layout_areas.modal_add_port_field_proto = inner_chunks[2];
    let is_proto_active = app.add_port_active_field == 1;
    let proto_prefix = if is_proto_active { "▶ Protocolo: " } else { "  Protocolo: " };
    let proto_style = if is_proto_active { Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD) } else { Style::default().fg(Color::Gray) };

    let opt_tcp = if app.add_port_input_protocol == 0 { "(●) TCP" } else { "( ) TCP" };
    let opt_udp = if app.add_port_input_protocol == 1 { "(●) UDP" } else { "( ) UDP" };
    let opt_any = if app.add_port_input_protocol == 2 { "(●) AMBOS (TCP+UDP)" } else { "( ) AMBOS" };

    let proto_line = Line::from(vec![
        Span::styled(proto_prefix, proto_style),
        Span::styled(opt_tcp, if app.add_port_input_protocol == 0 { Style::default().fg(Color::Green).add_modifier(Modifier::BOLD) } else { Style::default().fg(Color::DarkGray) }),
        Span::raw("   "),
        Span::styled(opt_udp, if app.add_port_input_protocol == 1 { Style::default().fg(Color::Green).add_modifier(Modifier::BOLD) } else { Style::default().fg(Color::DarkGray) }),
        Span::raw("   "),
        Span::styled(opt_any, if app.add_port_input_protocol == 2 { Style::default().fg(Color::Green).add_modifier(Modifier::BOLD) } else { Style::default().fg(Color::DarkGray) }),
    ]);
    frame.render_widget(Paragraph::new(proto_line), inner_chunks[2]);

    // 3: Campo Dirección (0: Salida, 1: Entrada, 2: Ambas)
    app.layout_areas.modal_add_port_field_dir = inner_chunks[3];
    let is_dir_active = app.add_port_active_field == 2;
    let dir_prefix = if is_dir_active { "▶ Dirección: " } else { "  Dirección: " };
    let dir_style = if is_dir_active { Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD) } else { Style::default().fg(Color::Gray) };

    let opt_out = if app.add_port_input_direction == 0 { "(●) Salida (Outbound)" } else { "( ) Salida" };
    let opt_in = if app.add_port_input_direction == 1 { "(●) Entrada (Inbound)" } else { "( ) Entrada" };
    let opt_both = if app.add_port_input_direction == 2 { "(●) Ambas (Bidireccional)" } else { "( ) Ambas" };

    let dir_line = Line::from(vec![
        Span::styled(dir_prefix, dir_style),
        Span::styled(opt_out, if app.add_port_input_direction == 0 { Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD) } else { Style::default().fg(Color::DarkGray) }),
        Span::raw("   "),
        Span::styled(opt_in, if app.add_port_input_direction == 1 { Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD) } else { Style::default().fg(Color::DarkGray) }),
        Span::raw("   "),
        Span::styled(opt_both, if app.add_port_input_direction == 2 { Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD) } else { Style::default().fg(Color::DarkGray) }),
    ]);
    frame.render_widget(Paragraph::new(dir_line), inner_chunks[3]);

    // 4: Campo Acción (0: Bloquear, 1: Permitir)
    app.layout_areas.modal_add_port_field_act = inner_chunks[4];
    let is_act_active = app.add_port_active_field == 3;
    let act_prefix = if is_act_active { "▶ Acción:    " } else { "  Acción:    " };
    let act_style = if is_act_active { Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD) } else { Style::default().fg(Color::Gray) };

    let opt_block = if app.add_port_input_action == 0 { "[●] 🛑 BLOQUEAR (Descarte WFP)" } else { "[ ] 🛑 BLOQUEAR" };
    let opt_allow = if app.add_port_input_action == 1 { "[●] 🛡️ PERMITIR (Bypass WFP)" } else { "[ ] 🛡️ PERMITIR" };

    let act_line = Line::from(vec![
        Span::styled(act_prefix, act_style),
        Span::styled(opt_block, if app.add_port_input_action == 0 { Style::default().fg(Color::Red).add_modifier(Modifier::BOLD) } else { Style::default().fg(Color::DarkGray) }),
        Span::raw("   "),
        Span::styled(opt_allow, if app.add_port_input_action == 1 { Style::default().fg(Color::Green).add_modifier(Modifier::BOLD) } else { Style::default().fg(Color::DarkGray) }),
    ]);
    frame.render_widget(Paragraph::new(act_line), inner_chunks[4]);

    // 5: Campo Descripción
    app.layout_areas.modal_add_port_field_desc = inner_chunks[5];
    let is_desc_active = app.add_port_active_field == 4;
    let desc_border_style = if is_desc_active {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let desc_cursor = if is_desc_active { "█" } else { "" };
    let desc_text = if app.add_port_input_desc.is_empty() && !is_desc_active {
        Span::styled("Descripción opcional...", Style::default().fg(Color::DarkGray))
    } else {
        Span::styled(format!("{}{}", app.add_port_input_desc, desc_cursor), Style::default().fg(Color::White))
    };
    let desc_widget = Paragraph::new(Line::from(vec![
        Span::styled(" Nota: ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        desc_text,
    ]))
    .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded).border_style(desc_border_style));
    frame.render_widget(desc_widget, inner_chunks[5]);

    // 6: Botones Guardar / Cancelar
    let btn_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(50),
            Constraint::Percentage(50),
        ])
        .split(inner_chunks[6]);

    app.layout_areas.modal_add_port_save_btn = btn_chunks[0];
    app.layout_areas.modal_add_port_cancel_btn = btn_chunks[1];

    let is_save_focused = app.add_port_active_field == 5;
    let save_btn = Paragraph::new("[ GUARDAR REGLA (ENTER) ]")
        .alignment(Alignment::Center)
        .style(if is_save_focused {
            Style::default().fg(Color::Black).bg(Color::Green).add_modifier(Modifier::BOLD | Modifier::REVERSED)
        } else {
            Style::default().fg(Color::Black).bg(Color::Green).add_modifier(Modifier::BOLD)
        })
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(save_btn, btn_chunks[0]);

    let cancel_btn = Paragraph::new("[ CANCELAR (ESC) ]")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::White).bg(Color::DarkGray))
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
    frame.render_widget(cancel_btn, btn_chunks[1]);
}
