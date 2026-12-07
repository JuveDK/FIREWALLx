pub struct TlsSniParser;

impl TlsSniParser {
    pub fn extract_sni(payload: &[u8]) -> Option<String> {
        // Mínimo para cabecera TLS Record + Handshake ClientHello
        if payload.len() < 43 {
            return None;
        }

        // 1. Verificar ContentType == 22 (Handshake)
        if payload[0] != 22 {
            return None;
        }

        // 2. Verificar Handshake Type == 1 (ClientHello)
        if payload[5] != 1 {
            return None;
        }

        let mut pos = 9; // Inicio de ClientHello body

        // Skip client_version (2) + random (32)
        pos += 34;
        if pos >= payload.len() { return None; }

        // Skip session_id
        let session_id_len = payload[pos] as usize;
        pos = pos.checked_add(1)?.checked_add(session_id_len)?;
        if pos.checked_add(2)? > payload.len() { return None; }

        // Skip cipher_suites
        let cipher_suites_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
        pos = pos.checked_add(2)?.checked_add(cipher_suites_len)?;
        if pos.checked_add(1)? > payload.len() { return None; }

        // Skip compression_methods
        let compression_len = payload[pos] as usize;
        pos = pos.checked_add(1)?.checked_add(compression_len)?;
        if pos.checked_add(2)? > payload.len() { return None; }

        // Extensions
        let extensions_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
        pos = pos.checked_add(2)?;
        let extensions_end = pos.saturating_add(extensions_len).min(payload.len());

        let mut found_host: Option<&str> = None;
        while pos.saturating_add(4) <= extensions_end {
            let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
            let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
            pos += 4;

            if ext_type == 0 { // server_name extension (SNI)
                if pos.saturating_add(5) <= extensions_end {
                    // ServerNameList length (2 bytes) + ServerNameType (1 byte: 0 = host_name)
                    let name_type = payload[pos + 2];
                    if name_type == 0 {
                        let name_len = u16::from_be_bytes([payload[pos + 3], payload[pos + 4]]) as usize;
                        let name_start = pos + 5;
                        if let Some(name_end) = name_start.checked_add(name_len) {
                            if name_end <= extensions_end {
                                if let Ok(host) = std::str::from_utf8(&payload[name_start..name_end]) {
                                    found_host = Some(host);
                                }
                            }
                        }
                    }
                }
                break;
            }

            pos = pos.saturating_add(ext_len);
        }

        found_host.map(str::to_owned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tls_sni_extraction() {
        let domain = "telemetry.microsoft.com";
        let domain_bytes = domain.as_bytes();

        let mut packet = vec![
            22,         // Handshake
            0x03, 0x03, // TLS 1.2
            0x00, 0x00, // Longitud total (se llenará)
            1,          // ClientHello
            0x00, 0x00, 0x00, // Longitud handshake (se llenará)
            0x03, 0x03, // Client Version
        ];

        // 32 bytes de random
        packet.extend_from_slice(&[0u8; 32]);
        // session_id_len = 0
        packet.push(0);
        // cipher_suites: len 2, 0x002f
        packet.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
        // compression: len 1, 0x00
        packet.extend_from_slice(&[0x01, 0x00]);

        // Extension SNI
        let mut sni_ext = Vec::new();
        // ServerNameList length
        let list_len = (domain_bytes.len() + 3) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0); // Type: host_name
        let name_len = domain_bytes.len() as u16;
        sni_ext.extend_from_slice(&name_len.to_be_bytes());
        sni_ext.extend_from_slice(domain_bytes);

        // Extensions block
        let mut ext_block = Vec::new();
        ext_block.extend_from_slice(&[0x00, 0x00]); // Ext type 0 (server_name)
        let ext_len = sni_ext.len() as u16;
        ext_block.extend_from_slice(&ext_len.to_be_bytes());
        ext_block.extend_from_slice(&sni_ext);

        let total_ext_len = ext_block.len() as u16;
        packet.extend_from_slice(&total_ext_len.to_be_bytes());
        packet.extend_from_slice(&ext_block);

        let parsed_sni = TlsSniParser::extract_sni(&packet);
        assert_eq!(parsed_sni, Some("telemetry.microsoft.com".to_string()));
    }

    #[test]
    fn test_adversarial_tls_corrupted_payloads() {
        // 1. Buffer menor al mínimo
        assert_eq!(TlsSniParser::extract_sni(&[22, 3, 3]), None);

        // 2. Longitud de sesión maliciosa que apunta fuera de rango
        let mut malformed = vec![22, 3, 3, 0, 50, 1, 0, 0, 46, 3, 3];
        malformed.extend_from_slice(&[0u8; 32]); // random
        malformed.push(255); // session_id = 255 (buffer solo tiene 43 bytes)
        assert_eq!(TlsSniParser::extract_sni(&malformed), None);

        // 3. Overflow en cipher suites
        let mut malformed2 = vec![22, 3, 3, 0, 50, 1, 0, 0, 46, 3, 3];
        malformed2.extend_from_slice(&[0u8; 32]);
        malformed2.push(0); // session_id = 0
        malformed2.extend_from_slice(&[0xFF, 0xFF]); // cipher_suites = 65535
        assert_eq!(TlsSniParser::extract_sni(&malformed2), None);

        // 4. Extensión SNI truncada abruptamente
        let mut malformed3 = vec![22, 3, 3, 0, 60, 1, 0, 0, 56, 3, 3];
        malformed3.extend_from_slice(&[0u8; 32]);
        malformed3.push(0);
        malformed3.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
        malformed3.extend_from_slice(&[0x01, 0x00]);
        malformed3.extend_from_slice(&[0x00, 0x10]); // extensions len = 16
        malformed3.extend_from_slice(&[0x00, 0x00, 0x00, 0x0A]); // SNI ext len = 10, pero cortado aquí
        assert_eq!(TlsSniParser::extract_sni(&malformed3), None);
    }
}
