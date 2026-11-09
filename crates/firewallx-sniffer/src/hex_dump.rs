pub fn format_hex_dump(data: &[u8]) -> String {
    let mut out = String::new();
    let chunk_size = 16;

    for (i, chunk) in data.chunks(chunk_size).enumerate() {
        // Offset
        out.push_str(&format!("{:04x}  ", i * chunk_size));

        // Hex bytes
        for (j, byte) in chunk.iter().enumerate() {
            out.push_str(&format!("{:02x} ", byte));
            if j == 7 {
                out.push(' ');
            }
        }

        // Padding si el chunk es menor de 16
        if chunk.len() < chunk_size {
            for j in chunk.len()..chunk_size {
                out.push_str("   ");
                if j == 7 {
                    out.push(' ');
                }
            }
        }

        out.push_str(" |");

        // ASCII representation
        for byte in chunk {
            if byte.is_ascii_graphic() || *byte == b' ' {
                out.push(*byte as char);
            } else {
                out.push('.');
            }
        }

        out.push_str("|\n");
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_hex_dump() {
        let sample = b"Hello, FIREWALLx Security!";
        let dump = format_hex_dump(sample);
        assert!(dump.contains("48 65 6c 6c 6f"));
        assert!(dump.contains("|Hello, FIREWALLx|"));
    }
}
