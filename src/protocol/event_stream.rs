//! AWS event-stream (`application/vnd.amazon.eventstream`) framing.
//!
//! One message is a prelude (total length, headers length, prelude CRC32), the
//! headers, the payload and a trailing message CRC32 over everything before it.

/// CRC32 (IEEE 802.3, reflected polynomial 0xEDB88320), table-free.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Frames one event-stream message. Header values are strings (type byte 7).
pub fn encode(headers: &[(&str, &str)], payload: &[u8]) -> Vec<u8> {
    let mut header_bytes = Vec::new();
    for (name, value) in headers {
        let name_bytes = name.as_bytes();
        let value_bytes = value.as_bytes();
        header_bytes.push(name_bytes.len() as u8);
        header_bytes.extend_from_slice(name_bytes);
        header_bytes.push(7);
        header_bytes.extend_from_slice(&(value_bytes.len() as u16).to_be_bytes());
        header_bytes.extend_from_slice(value_bytes);
    }

    let total_len = 4 + 4 + 4 + header_bytes.len() + payload.len() + 4;
    let mut message = Vec::with_capacity(total_len);
    message.extend_from_slice(&(total_len as u32).to_be_bytes());
    message.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    let prelude_crc = crc32(&message);
    message.extend_from_slice(&prelude_crc.to_be_bytes());
    message.extend_from_slice(&header_bytes);
    message.extend_from_slice(payload);
    let message_crc = crc32(&message);
    message.extend_from_slice(&message_crc.to_be_bytes());
    message
}

#[cfg(test)]
pub(crate) mod test_decoder {
    use super::crc32;

    #[derive(Debug)]
    pub(crate) struct Frame {
        pub headers: Vec<(String, String)>,
        pub payload: Vec<u8>,
    }

    fn read_u32(bytes: &[u8], at: usize) -> u32 {
        u32::from_be_bytes([
            bytes[at],
            bytes[at + 1],
            bytes[at + 2],
            bytes[at + 3],
        ])
    }

    /// Decodes every frame in `bytes`, asserting the lengths and both CRCs.
    pub(crate) fn decode(bytes: &[u8]) -> Vec<Frame> {
        let mut frames = Vec::new();
        let mut offset = 0usize;
        while offset < bytes.len() {
            let total = read_u32(bytes, offset) as usize;
            let headers_len = read_u32(bytes, offset + 4) as usize;
            let prelude_crc = read_u32(bytes, offset + 8);
            assert_eq!(
                crc32(&bytes[offset..offset + 8]),
                prelude_crc,
                "prelude CRC mismatch at offset {offset}"
            );
            let headers_start = offset + 12;
            let headers_end = headers_start + headers_len;
            let mut pos = headers_start;
            let mut headers = Vec::new();
            while pos < headers_end {
                let name_len = bytes[pos] as usize;
                pos += 1;
                let name = String::from_utf8(bytes[pos..pos + name_len].to_vec()).unwrap();
                pos += name_len;
                let value_type = bytes[pos];
                assert_eq!(value_type, 7, "unsupported header value type");
                pos += 1;
                let value_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
                pos += 2;
                let value = String::from_utf8(bytes[pos..pos + value_len].to_vec()).unwrap();
                pos += value_len;
                headers.push((name, value));
            }
            let message_crc = read_u32(bytes, offset + total - 4);
            assert_eq!(
                crc32(&bytes[offset..offset + total - 4]),
                message_crc,
                "message CRC mismatch at offset {offset}"
            );
            frames.push(Frame {
                headers,
                payload: bytes[headers_end..offset + total - 4].to_vec(),
            });
            offset += total;
        }
        frames
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_the_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn frame_round_trips_headers_and_payload() {
        let headers = [
            (":message-type", "event"),
            (":event-type", "messageStart"),
            (":content-type", "application/json"),
        ];
        let payload = br#"{"role":"assistant"}"#;
        let bytes = encode(&headers, payload);
        let frames = test_decoder::decode(&bytes);
        assert_eq!(frames.len(), 1);
        assert_eq!(
            frames[0].headers,
            vec![
                (":message-type".to_owned(), "event".to_owned()),
                (":event-type".to_owned(), "messageStart".to_owned()),
                (":content-type".to_owned(), "application/json".to_owned()),
            ]
        );
        assert_eq!(frames[0].payload, payload.to_vec());
    }

    #[test]
    fn frames_concatenate() {
        let first = encode(&[(":event-type", "messageStart")], b"{}");
        let second = encode(&[(":event-type", "messageStop")], b"{}");
        let mut both = first;
        both.extend_from_slice(&second);
        let frames = test_decoder::decode(&both);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[1].headers[0].1, "messageStop");
    }

    #[test]
    #[should_panic(expected = "message CRC mismatch")]
    fn corrupt_payload_is_refused() {
        let mut bytes = encode(&[(":event-type", "x")], b"{\"a\":1}");
        let at = bytes.len() - 6;
        bytes[at] ^= 0xFF;
        test_decoder::decode(&bytes);
    }
}
