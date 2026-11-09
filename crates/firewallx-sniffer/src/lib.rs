pub mod dns_parser;
pub mod tls_parser;
pub mod quic_parser;
pub mod hex_dump;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast;
use chrono::Utc;
use tracing::info;
use firewallx_ipc::CapturedPacket;
use firewallx_telemetry::TelemetryShield;

pub use dns_parser::DnsParser;
pub use tls_parser::TlsSniParser;
pub use quic_parser::Http3QuicParser;
pub use hex_dump::format_hex_dump;

pub struct PacketSniffer {
    is_active: Arc<AtomicBool>,
    packet_counter: AtomicU64,
    tx: broadcast::Sender<CapturedPacket>,
    telemetry: Arc<parking_lot::RwLock<TelemetryShield>>,
}

impl PacketSniffer {
    pub fn new(telemetry: Arc<parking_lot::RwLock<TelemetryShield>>) -> Self {
        let (tx, _) = broadcast::channel(1024);
        Self {
            is_active: Arc::new(AtomicBool::new(false)),
            packet_counter: AtomicU64::new(1),
            tx,
            telemetry,
        }
    }

    pub fn is_active(&self) -> bool {
        self.is_active.load(Ordering::SeqCst)
    }

    pub fn set_active(&self, active: bool) {
        self.is_active.store(active, Ordering::SeqCst);
        if active {
            info!("[+] Verificador e Inspector Profundo de Paquetes ACTIVADO (Bajo Demanda)");
        } else {
            info!("[-] Verificador e Inspector Profundo de Paquetes EN REPOSO (0% CPU)");
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CapturedPacket> {
        self.tx.subscribe()
    }

    pub fn emit_packet(&self, packet: CapturedPacket) {
        if self.is_active() {
            let _ = self.tx.send(packet);
        }
    }

    pub fn process_raw_ip_packet(&self, raw: &[u8], proc_info: Option<(u32, String, String)>) -> Option<CapturedPacket> {
        if !self.is_active() {
            return None;
        }

        if raw.len() < 20 {
            return None;
        }

        let version = raw[0] >> 4;
        let (protocol_name, src_ip, dst_ip, l4_payload, src_port, dst_port) = match version {
            4 => {
                let ihl = ((raw[0] & 0x0F) * 4) as usize;
                if raw.len() < ihl { return None; }
                let proto = raw[9];
                let src = format!("{}.{}.{}.{}", raw[12], raw[13], raw[14], raw[15]);
                let dst = format!("{}.{}.{}.{}", raw[16], raw[17], raw[18], raw[19]);
                let payload = &raw[ihl..];

                match proto {
                    6 => { // TCP
                        if payload.len() < 20 { return None; }
                        let s_port = u16::from_be_bytes([payload[0], payload[1]]);
                        let d_port = u16::from_be_bytes([payload[2], payload[3]]);
                        let tcp_header_len = ((payload[12] >> 4) * 4) as usize;
                        let tcp_payload = if payload.len() >= tcp_header_len { &payload[tcp_header_len..] } else { &[] };
                        ("TCP", src, dst, tcp_payload, Some(s_port), Some(d_port))
                    }
                    17 => { // UDP
                        if payload.len() < 8 { return None; }
                        let s_port = u16::from_be_bytes([payload[0], payload[1]]);
                        let d_port = u16::from_be_bytes([payload[2], payload[3]]);
                        let udp_payload = &payload[8..];
                        let proto_label = if (d_port == 443 || s_port == 443) && Http3QuicParser::is_quic_packet(udp_payload) {
                            "HTTP/3 (QUIC)"
                        } else {
                            "UDP"
                        };
                        (proto_label, src, dst, udp_payload, Some(s_port), Some(d_port))
                    }
                    1 => ("ICMP", src, dst, payload, None, None),
                    _ => ("IP", src, dst, payload, None, None),
                }
            }
            _ => return None,
        };

        // Análisis L7: Dominio por DNS, SNI por TLS (HTTPS / HTTP/2) o SNI por QUIC (HTTP/3)
        let mut domain_name = None;
        if dst_port == Some(53) || src_port == Some(53) {
            domain_name = DnsParser::extract_domain(l4_payload);
        } else if protocol_name == "HTTP/3 (QUIC)" {
            domain_name = Http3QuicParser::extract_http3_sni(l4_payload);
        } else if dst_port == Some(443) || src_port == Some(443) {
            domain_name = TlsSniParser::extract_sni(l4_payload);
        }

        // Comprobación de telemetría de Windows 11
        let mut is_telemetry = false;
        let mut telemetry_desc = None;

        if let Ok(ip) = dst_ip.parse() {
            let tel_lock = self.telemetry.read();
            if let Some((desc, cat)) = tel_lock.is_ip_blocked(&ip) {
                is_telemetry = true;
                telemetry_desc = Some(format!("{} [{}]", desc, cat));
            }
        }

        if !is_telemetry {
            if let Some(dom) = &domain_name {
                let tel_lock = self.telemetry.read();
                if let Some((desc, cat)) = tel_lock.is_domain_blocked(dom) {
                    is_telemetry = true;
                    telemetry_desc = Some(format!("{} [{}]", desc, cat));
                }
            }
        }

        let hex_preview = if !l4_payload.is_empty() {
            Some(format_hex_dump(&l4_payload[..l4_payload.len().min(128)]))
        } else {
            None
        };

        let (pid, proc_name, proc_path) = match proc_info {
            Some((p, n, path)) => (Some(p), Some(n), Some(path)),
            None => (None, None, None),
        };

        if !is_telemetry {
            if let Some(name) = &proc_name {
                let svc_candidate = if let Some(start) = name.find('[') {
                    if let Some(end) = name.find(']') {
                        &name[start + 1..end]
                    } else {
                        name.as_str()
                    }
                } else {
                    name.as_str()
                };

                let tel_lock = self.telemetry.read();
                if let Some(svc_info) = tel_lock.is_service_blocked(svc_candidate) {
                    is_telemetry = true;
                    telemetry_desc = Some(format!("{} [{}]", svc_info.description, svc_info.category));
                }
            }
        }

        let action_taken = if is_telemetry {
            if let Some(desc) = &telemetry_desc {
                format!("DETECTADO ({})", desc)
            } else {
                "DETECTADO (Telemetría Win11)".to_string()
            }
        } else {
            "ANALIZADO".to_string()
        };

        let packet = CapturedPacket {
            id: self.packet_counter.fetch_add(1, Ordering::Relaxed),
            timestamp: Utc::now(),
            protocol: protocol_name.to_string(),
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            process_id: pid,
            process_name: proc_name,
            process_path: proc_path,
            domain_name,
            is_telemetry,
            telemetry_desc,
            payload_preview: hex_preview,
            length: raw.len(),
            action_taken,
        };

        self.emit_packet(packet.clone());
        Some(packet)
    }
}
