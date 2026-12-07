//! Parser L7 para QUIC / HTTP/3 (RFC 9000, RFC 9114)
//! Permite interceptar e inspeccionar conexiones HTTP/3 sobre UDP (puerto 443),
//! neutralizando cualquier intento de telemetría de Windows 11 de fugarse mediante QUIC.

pub struct Http3QuicParser;

impl Http3QuicParser {
    /// Detecta si un paquete UDP corresponde a una cabecera de conexión QUIC (HTTP/3)
    pub fn is_quic_packet(payload: &[u8]) -> bool {
        if payload.len() < 12 {
            return false;
        }
        // Bit 7 (0x80) indica Long Header en QUIC v1 / v2
        let first_byte = payload[0];
        let is_long_header = (first_byte & 0x80) != 0;
        let fixed_bit = (first_byte & 0x40) != 0;

        is_long_header && fixed_bit
    }

    /// Extrae el nombre de dominio (SNI) dentro de los paquetes iniciales de HTTP/3 (QUIC Initial)
    pub fn extract_http3_sni(payload: &[u8]) -> Option<String> {
        if payload.len() < 20 {
            return None;
        }

        // En QUIC Initial (HTTP/3), el ClientHello de TLS 1.3 viene encapsulado en un marco CRYPTO.
        // Buscamos la firma del handshake TLS 1.3 ClientHello (0x01) y la extensión Server Name (0x0000).
        crate::tls_parser::TlsSniParser::extract_sni(payload).or_else(|| {
            Self::scan_for_sni_pattern(payload)
        })
    }

    fn scan_for_sni_pattern(payload: &[u8]) -> Option<String> {
        // Escaneo heurístico en el payload de QUIC para encontrar la extensión SNI
        let len = payload.len();
        if len < 30 {
            return None;
        }

        let mut found_domain: Option<&str> = None;
        for i in 0..(len.saturating_sub(10)) {
            // Extensión SNI en TLS: 0x00, 0x00 seguido por longitud de extensión
            if payload[i] == 0x00 && payload[i + 1] == 0x00 {
                let ext_len = ((payload[i + 2] as usize) << 8) | (payload[i + 3] as usize);
                if ext_len > 3 && ext_len < 256 && i + 4 + ext_len <= len {
                    let list_len = ((payload[i + 4] as usize) << 8) | (payload[i + 5] as usize);
                    if list_len + 2 == ext_len && payload[i + 6] == 0x00 { // Type 0 = Host Name
                        let name_len = ((payload[i + 7] as usize) << 8) | (payload[i + 8] as usize);
                        let name_start = i + 9;
                        let name_end = name_start + name_len;
                        if name_end <= len {
                            if let Ok(domain) = std::str::from_utf8(&payload[name_start..name_end]) {
                                if domain.contains('.') && domain.chars().all(|c| c.is_alphanumeric() || c == '.' || c == '-') {
                                    found_domain = Some(domain);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        found_domain.map(str::to_owned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quic_detection() {
        // Paquete con Long Header bit y Fixed bit (0xc0)
        let sample = [0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert!(Http3QuicParser::is_quic_packet(&sample));
    }

    #[test]
    fn test_http3_sni_scan() {
        let domain = "telemetry.microsoft.com";
        let mut packet = vec![0xc0, 0x00, 0x00, 0x01]; // QUIC header
        packet.extend_from_slice(&[0xaa; 16]); // padding
        // SNI extension block
        packet.extend_from_slice(&[0x00, 0x00]); // SNI type
        let ext_len = (domain.len() + 5) as u16;
        packet.extend_from_slice(&ext_len.to_be_bytes());
        let list_len = (domain.len() + 3) as u16;
        packet.extend_from_slice(&list_len.to_be_bytes());
        packet.push(0x00); // HostName type
        let name_len = domain.len() as u16;
        packet.extend_from_slice(&name_len.to_be_bytes());
        packet.extend_from_slice(domain.as_bytes());

        let extracted = Http3QuicParser::extract_http3_sni(&packet);
        assert_eq!(extracted.as_deref(), Some(domain));
    }
}
