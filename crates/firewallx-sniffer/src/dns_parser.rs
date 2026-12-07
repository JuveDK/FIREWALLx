pub struct DnsParser;

impl DnsParser {
    pub fn extract_domain(payload: &[u8]) -> Option<String> {
        // Un paquete DNS básico tiene al menos 12 bytes de encabezado
        if payload.len() < 12 {
            return None;
        }

        let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
        if qdcount == 0 {
            return None;
        }

        let mut pos = 12;
        let mut domain_parts = Vec::new();

        while pos < payload.len() {
            let len = payload[pos] as usize;
            if len == 0 {
                break;
            }
            // Si tiene puntero de compresión DNS (0xC0), no es una query estándar simple
            if (len & 0xC0) == 0xC0 {
                break;
            }
            pos += 1;
            let next_pos = pos.checked_add(len)?;
            if next_pos > payload.len() {
                return None;
            }
            if let Ok(part) = std::str::from_utf8(&payload[pos..next_pos]) {
                domain_parts.push(part);
            } else {
                return None;
            }
            pos = next_pos;
        }

        if domain_parts.is_empty() {
            None
        } else {
            Some(domain_parts.join("."))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_query_parsing() {
        // Paquete sintético de consulta DNS estándar para "v10.events.data.microsoft.com"
        let mut dns_packet = vec![
            0x12, 0x34, // Transaction ID
            0x01, 0x00, // Flags (Standard query)
            0x00, 0x01, // Questions: 1
            0x00, 0x00, // Answer RRs: 0
            0x00, 0x00, // Authority RRs: 0
            0x00, 0x00, // Additional RRs: 0
        ];

        // QNAME: 3v10 6events 4data 9microsoft 3com 0
        dns_packet.extend_from_slice(&[3, b'v', b'1', b'0']);
        dns_packet.extend_from_slice(&[6, b'e', b'v', b'e', b'n', b't', b's']);
        dns_packet.extend_from_slice(&[4, b'd', b'a', b't', b'a']);
        dns_packet.extend_from_slice(&[9, b'm', b'i', b'c', b'r', b'o', b's', b'o', b'f', b't']);
        dns_packet.extend_from_slice(&[3, b'c', b'o', b'm']);
        dns_packet.push(0); // Terminador
        dns_packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // Type A, Class IN

        let domain = DnsParser::extract_domain(&dns_packet);
        assert_eq!(domain, Some("v10.events.data.microsoft.com".to_string()));
    }
}
