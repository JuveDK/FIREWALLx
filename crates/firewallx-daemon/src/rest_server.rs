use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, oneshot};
use tracing::{info, warn, error};
use chrono::Utc;

use firewallx_core::CoreEngine;
use firewallx_sniffer::PacketSniffer;
use firewallx_ipc::{
    ApiScope, ApiTicket, ApiTicketRequest, IpcNotification, RuleAction
};

/// Canal de respuesta del usuario a una solicitud de ticket: `Some((aprobado, duración_segundos))`.
pub type TicketDecisionSender = oneshot::Sender<Option<(bool, Option<u64>)>>;

pub struct RestServerState {
    pub engine: Arc<CoreEngine>,
    pub sniffer: Arc<PacketSniffer>,
    pub notif_tx: broadcast::Sender<IpcNotification>,
    pub pending_requests: Mutex<HashMap<String, TicketDecisionSender>>,
    pub pending_ticket_prompts: Mutex<Vec<ApiTicketRequest>>,
}

pub async fn start_rest_server(
    bind_addr: &str,
    state_arc: Arc<RestServerState>,
) {
    let listener = match TcpListener::bind(bind_addr).await {
        Ok(l) => {
            info!("[*] Servidor REST de FIREWALLx activo en http://{}", bind_addr);
            l
        }
        Err(e) => {
            error!("No se pudo enlazar el servidor REST en {}: {}", bind_addr, e);
            return;
        }
    };

    loop {
        match listener.accept().await {
            Ok((mut socket, _remote_addr)) => {
                let state = Arc::clone(&state_arc);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(4096);
                    let mut temp = [0u8; 2048];
                    let mut content_len: Option<usize> = None;
                    let mut body_start: Option<usize> = None;

                    let read_timeout = Duration::from_secs(5);
                    let read_result = tokio::time::timeout(read_timeout, async {
                        loop {
                            let n = match socket.read(&mut temp).await {
                                Ok(n) if n > 0 => n,
                                _ => break,
                            };
                            buf.extend_from_slice(&temp[..n]);

                            if buf.len() > 65536 {
                                break; // Protección contra payload excesivo
                            }

                            if body_start.is_none() {
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    body_start = Some(pos + 4);
                                } else if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
                                    body_start = Some(pos + 2);
                                }

                                if let Some(start) = body_start {
                                    let header_str = String::from_utf8_lossy(&buf[..start]);
                                    for line in header_str.lines() {
                                        if line.get(..15).is_some_and(|p| p.eq_ignore_ascii_case("content-length:")) {
                                            if let Ok(cl) = line[15..].trim().parse::<usize>() {
                                                content_len = Some(cl);
                                            }
                                        }
                                    }
                                }
                            }

                            if let Some(start) = body_start {
                                let required_len = start + content_len.unwrap_or(0);
                                if buf.len() >= required_len {
                                    break;
                                }
                            }
                        }
                    }).await;

                    if read_result.is_err() || buf.is_empty() {
                        return;
                    }

                    let req_str = String::from_utf8_lossy(&buf);
                    let resp = handle_http_request(&req_str, &state).await;

                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.flush().await;
                });
            }
            Err(e) => {
                warn!("Error aceptando conexión HTTP: {}", e);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_http_request(raw_req: &str, state: &RestServerState) -> String {
    let mut lines = raw_req.lines();
    let request_line = match lines.next() {
        Some(line) => line,
        None => return build_response(400, "Bad Request", r#"{"error": "Petición vacía"}"#),
    };

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return build_response(400, "Bad Request", r#"{"error": "Línea HTTP inválida"}"#);
    }

    let method = parts[0];
    let path = parts[1];

    if method == "OPTIONS" {
        return build_cors_response();
    }

    // Extraer headers y body sin corromper con newlines extras
    let (headers_part, body_part) = if let Some(idx) = raw_req.find("\r\n\r\n") {
        (&raw_req[..idx], &raw_req[idx + 4..])
    } else if let Some(idx) = raw_req.find("\n\n") {
        (&raw_req[..idx], &raw_req[idx + 2..])
    } else {
        (raw_req, "")
    };

    let mut auth_token: Option<&str> = None;
    for line in headers_part.lines().skip(1) {
        if line.get(..14).is_some_and(|p| p.eq_ignore_ascii_case("authorization:")) {
            let val = line[14..].trim();
            if val.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("bearer ")) {
                auth_token = Some(val[7..].trim());
            } else {
                auth_token = Some(val);
            }
        }
    }

    let body = body_part.trim();

    let clean_path = path.split('?').next().unwrap_or(path);

    match (method, clean_path) {
        // 1. Solicitud de Ticket
        ("POST", "/api/v1/auth/request-ticket") => {
            handle_request_ticket(body, state).await
        }

        // 2. Revocación de Ticket propio
        ("POST", "/api/v1/auth/revoke") => {
            let token = match auth_token {
                Some(t) => t,
                None => return build_response(401, "Unauthorized", r#"{"error": "Token de ticket requerido en Authorization: Bearer <ticket>"}"#),
            };
            if state.engine.api_tickets.revoke_ticket(token) {
                build_response(200, "OK", r#"{"status": "revoked", "message": "Ticket revocado con éxito"}"#)
            } else {
                build_response(404, "Not Found", r#"{"error": "Ticket no encontrado"}"#)
            }
        }

        // 3. Métricas y Estadísticas (Requiere ReadOnly o superior)
        ("GET", "/api/v1/stats") | ("GET", "/api/v1/status") => {
            if let Err(resp) = verify_auth(auth_token, Some(ApiScope::ReadOnly), state) {
                return resp;
            }
            let stats = state.engine.get_stats();
            let mode = state.engine.mode.read().to_string();
            let profile = state.engine.telemetry.read().profile.to_string();
            let active_tickets = state.engine.api_tickets.active_tickets_count();

            let resp_json = serde_json::json!({
                "status": "ok",
                "mode": mode,
                "telemetry_profile": profile,
                "sniffer_active": state.sniffer.is_active(),
                "stats": {
                    "total_packets_inspected": stats.total_packets_inspected,
                    "total_allowed": stats.total_allowed,
                    "total_blocked": stats.total_blocked,
                    "telemetry_blocked": stats.telemetry_blocked,
                    "active_connections_count": stats.active_connections_count,
                    "kill_switch_active": stats.kill_switch_active,
                    "silent_mode_active": stats.silent_mode_active,
                    "wfp_active": stats.wfp_active,
                },
                "active_api_tickets": active_tickets,
            });
            build_response(200, "OK", &resp_json.to_string())
        }

        // 4. Reglas del Firewall (Requiere ReadOnly)
        ("GET", "/api/v1/rules") => {
            if let Err(resp) = verify_auth(auth_token, Some(ApiScope::ReadOnly), state) {
                return resp;
            }
            let (app_rules, port_rules, ip_rules, service_rules) = state.engine.rules.read().get_all_rules();
            let resp_json = serde_json::json!({
                "app_rules": app_rules,
                "port_rules": port_rules,
                "ip_rules": ip_rules,
                "service_rules": service_rules,
            });
            build_response(200, "OK", &resp_json.to_string())
        }

        // 5. Bloquear IP Remotamente (Requiere RuleManagement)
        ("POST", "/api/v1/rules/block-ip") => {
            if let Err(resp) = verify_auth(auth_token, Some(ApiScope::RuleManagement), state) {
                return resp;
            }
            #[derive(serde::Deserialize)]
            struct BlockIpReq { ip: String }
            if let Ok(data) = serde_json::from_str::<BlockIpReq>(body) {
                let fid = state.engine.wfp.add_ip_or_cidr_block_filter(&data.ip, firewallx_ipc::RuleDirection::Both).ok().filter(|&id| id > 0);
                let killed = firewallx_core::NetMonitor::terminate_connections_for_remote_ip(&data.ip);
                let id = state.engine.rules.write().add_ip_rule(firewallx_ipc::IpRule {
                    id: 0,
                    target: data.ip.clone(),
                    action: RuleAction::Block,
                    description: format!("Bloqueo por API: {}", data.ip),
                    enabled: true,
                    hit_count: 0,
                    wfp_filter_id: fid,
                });
                let resp_json = serde_json::json!({
                    "status": "ok",
                    "rule_id": id,
                    "blocked_ip": data.ip,
                    "sockets_terminated": killed
                });
                build_response(200, "OK", &resp_json.to_string())
            } else {
                build_response(400, "Bad Request", r#"{"error": "JSON inválido, se requiere {\"ip\": \"...\"}"}"#)
            }
        }

        // 6. Alternar Kill Switch (Requiere FullControl)
        ("POST", "/api/v1/killswitch") => {
            if let Err(resp) = verify_auth(auth_token, Some(ApiScope::FullControl), state) {
                return resp;
            }
            #[derive(serde::Deserialize)]
            struct KillSwitchReq { enable: bool }
            if let Ok(data) = serde_json::from_str::<KillSwitchReq>(body) {
                let _ = state.engine.set_kill_switch(data.enable);
                let resp_json = serde_json::json!({ "status": "ok", "kill_switch_active": data.enable });
                build_response(200, "OK", &resp_json.to_string())
            } else {
                build_response(400, "Bad Request", r#"{"error": "JSON inválido, se requiere {\"enable\": true/false}"}"#)
            }
        }

        // 7. Lista de Tickets (Requiere FullControl)
        ("GET", "/api/v1/tickets") => {
            if let Err(resp) = verify_auth(auth_token, Some(ApiScope::FullControl), state) {
                return resp;
            }
            let tickets = state.engine.api_tickets.list_tickets();
            let resp_json = serde_json::json!({ "status": "ok", "tickets": tickets });
            build_response(200, "OK", &resp_json.to_string())
        }

        _ => build_response(404, "Not Found", r#"{"error": "Ruta no encontrada en la API de FIREWALLx"}"#),
    }
}

async fn handle_request_ticket(body: &str, state: &RestServerState) -> String {
    #[derive(serde::Deserialize)]
    struct RequestTicketPayload {
        #[serde(alias = "app_name", alias = "name")]
        client_name: String,
        #[serde(alias = "pid")]
        client_pid: Option<u32>,
        #[serde(alias = "path", alias = "exe_path")]
        client_path: Option<String>,
        #[serde(alias = "requested_scope")]
        scope: Option<String>,
    }

    let payload: RequestTicketPayload = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => {
            return build_response(400, "Bad Request", &format!(r#"{{"error": "Payload JSON inválido: {}"}}"#, e));
        }
    };

    let client_name = payload.client_name;
    let client_pid = payload.client_pid.unwrap_or(0);
    let client_path = payload.client_path.unwrap_or_else(|| "Cliente Externo API".to_string());
    let scope = match payload.scope.as_deref() {
        Some("FullControl") | Some("full") | Some("admin") => ApiScope::FullControl,
        Some("RuleManagement") | Some("rules") => ApiScope::RuleManagement,
        _ => ApiScope::ReadOnly,
    };

    let request_id = format!("req_{:x}", Utc::now().timestamp_nanos_opt().unwrap_or(0));
    let (tx, rx) = oneshot::channel();

    // Registrar petición pendiente
    state.pending_requests.lock().insert(request_id.clone(), tx);

    // Emitir alerta a la TUI y persistir en cola para clientes que se abran después
    let prompt = ApiTicketRequest {
        request_id: request_id.clone(),
        client_name: client_name.clone(),
        client_pid,
        client_path: client_path.clone(),
        scope,
        timestamp: Utc::now(),
    };
    state.pending_ticket_prompts.lock().push(prompt.clone());
    let _ = state.notif_tx.send(IpcNotification::ApiTicketPrompt(prompt));
    info!("[*] Solicitud de Ticket emitida para la TUI: {} (PID: {})", client_name, client_pid);

    // Esperar respuesta interactiva del usuario con timeout de 120 segundos
    match tokio::time::timeout(Duration::from_secs(120), rx).await {
        Ok(Ok(Some((approved, duration_seconds)))) => {
            state.pending_ticket_prompts.lock().retain(|r| r.request_id != request_id);
            if approved {
                let ticket = state.engine.api_tickets.issue_ticket(
                    &client_name,
                    client_pid,
                    &client_path,
                    scope,
                    duration_seconds,
                );
                let resp_json = serde_json::json!({
                    "status": "approved",
                    "ticket": ticket.ticket_id,
                    "scope": format!("{:?}", ticket.scope),
                    "created_at": ticket.created_at,
                    "expires_at": ticket.expires_at,
                    "duration_seconds": duration_seconds,
                });
                build_response(200, "OK", &resp_json.to_string())
            } else {
                build_response(403, "Forbidden", r#"{"status": "denied", "error": "El usuario rechazó la solicitud de ticket en la TUI"}"#)
            }
        }
        Ok(Ok(None)) | Err(_) => {
            // Limpiar
            state.pending_requests.lock().remove(&request_id);
            state.pending_ticket_prompts.lock().retain(|r| r.request_id != request_id);
            let _ = state.notif_tx.send(IpcNotification::ApiTicketResolved { request_id: request_id.clone() });
            build_response(408, "Request Timeout", r#"{"status": "timeout", "error": "Tiempo de espera agotado sin autorización del usuario"}"#)
        }
        Ok(Err(_)) => {
            state.pending_requests.lock().remove(&request_id);
            state.pending_ticket_prompts.lock().retain(|r| r.request_id != request_id);
            let _ = state.notif_tx.send(IpcNotification::ApiTicketResolved { request_id: request_id.clone() });
            build_response(500, "Internal Server Error", r#"{"status": "error", "error": "Canal de autorización cancelado"}"#)
        }
    }
}

fn verify_auth(
    token: Option<&str>,
    req_scope: Option<ApiScope>,
    state: &RestServerState,
) -> Result<ApiTicket, String> {
    let t = match token {
        Some(t) => t,
        None => {
            return Err(build_response(
                401,
                "Unauthorized",
                r#"{"error": "Autorización requerida. Presente su ticket en el encabezado 'Authorization: Bearer <ticket>'"}"#,
            ));
        }
    };

    match state.engine.api_tickets.validate_ticket(t, req_scope) {
        Ok(ticket) => Ok(ticket),
        Err(e) => Err(build_response(
            401,
            "Unauthorized",
            &format!(r#"{{"error": "{}"}}"#, e),
        )),
    }
}

fn build_response(status_code: u16, reason: &str, json_body: &str) -> String {
    format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Headers: Authorization, Content-Type\r\n\
         Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
         Connection: close\r\n\r\n\
         {}",
        status_code,
        reason,
        json_body.len(),
        json_body
    )
}

fn build_cors_response() -> String {
    "HTTP/1.1 204 No Content\r\n\
     Access-Control-Allow-Origin: *\r\n\
     Access-Control-Allow-Headers: Authorization, Content-Type\r\n\
     Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
     Connection: close\r\n\r\n".to_string()
}
