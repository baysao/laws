//! Smithy RPC v2 CBOR, the binary protocol that newer SDKs use for CloudWatch.
//!
//! Source: <https://smithy.io/2.0/additional-specs/protocols/smithy-rpc-v2.html>
//!
//! Requests become JSON values, so services keep one set of operations.
//! Members whose name ends in `Timestamp` are written as CBOR times (tag 1).

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Number, Value};

use crate::error::LawsError;

const MAX_DEPTH: usize = 64;

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

pub fn ok(body: &Value) -> Response {
    response(StatusCode::OK, body)
}

pub fn error_response(err: &LawsError) -> Response {
    let body = serde_json::json!({
        "__type": err.error_code(),
        "message": err.to_string(),
    });
    response(super::status_for_error(err), &body)
}

fn response(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [
            ("content-type", "application/cbor"),
            ("smithy-protocol", "rpc-v2-cbor"),
        ],
        encode(body),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write(&mut out, value, false);
    out
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let major = major << 5;
    if n < 24 {
        out.push(major | n as u8);
    } else if n <= u64::from(u8::MAX) {
        out.extend([major | 24, n as u8]);
    } else if n <= u64::from(u16::MAX) {
        out.push(major | 25);
        out.extend((n as u16).to_be_bytes());
    } else if n <= u64::from(u32::MAX) {
        out.push(major | 26);
        out.extend((n as u32).to_be_bytes());
    } else {
        out.push(major | 27);
        out.extend(n.to_be_bytes());
    }
}

fn write(out: &mut Vec<u8>, value: &Value, is_time: bool) {
    match value {
        Value::Null => out.push(0xf6),
        Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        Value::Number(n) => {
            if is_time {
                head(out, 6, 1);
            }
            if let Some(n) = n.as_u64() {
                head(out, 0, n);
            } else if let Some(n) = n.as_i64() {
                head(out, 1, !n as u64);
            } else {
                out.push(0xfb);
                out.extend(n.as_f64().unwrap_or_default().to_be_bytes());
            }
        }
        Value::String(s) => {
            head(out, 3, s.len() as u64);
            out.extend(s.as_bytes());
        }
        Value::Array(items) => {
            head(out, 4, items.len() as u64);
            for item in items {
                write(out, item, is_time);
            }
        }
        Value::Object(map) => {
            head(out, 5, map.len() as u64);
            for (key, item) in map {
                write(out, &Value::String(key.clone()), false);
                write(out, item, key.ends_with("Timestamp"));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

/// Decodes one CBOR item. An empty body is an empty object.
pub fn decode(data: &[u8]) -> Result<Value, LawsError> {
    if data.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let mut reader = Reader { data, at: 0 };
    let value = reader.item(0)?;
    if reader.at != data.len() {
        return Err(malformed("data after the end"));
    }
    Ok(value)
}

fn malformed(what: &str) -> LawsError {
    LawsError::Service {
        code: "SerializationException",
        status: 400,
        message: format!("Malformed CBOR body: {what}"),
    }
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: u64) -> Result<&'a [u8], LawsError> {
        let end = usize::try_from(n)
            .ok()
            .and_then(|n| self.at.checked_add(n))
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| malformed("it ends too early"))?;
        let bytes = &self.data[self.at..end];
        self.at = end;
        Ok(bytes)
    }

    /// The argument of an item head, or `None` for an indefinite length.
    fn argument(&mut self, info: u8) -> Result<Option<u64>, LawsError> {
        let size = match info {
            0..=23 => return Ok(Some(u64::from(info))),
            24..=27 => 1u64 << (info - 24),
            31 => return Ok(None),
            _ => return Err(malformed("reserved length")),
        };
        let bytes = self.take(size)?;
        Ok(Some(bytes.iter().fold(0, |n, b| (n << 8) | u64::from(*b))))
    }

    /// True, and moves on, when the next byte ends an indefinite item.
    fn at_break(&mut self) -> bool {
        let found = self.data.get(self.at) == Some(&0xff);
        if found {
            self.at += 1;
        }
        found
    }

    fn bytes(&mut self, major: u8, length: Option<u64>) -> Result<Vec<u8>, LawsError> {
        if let Some(n) = length {
            return Ok(self.take(n)?.to_vec());
        }
        let mut all = Vec::new();
        while !self.at_break() {
            let first = self.take(1)?[0];
            let part = self.argument(first & 0x1f)?;
            match part {
                Some(n) if first >> 5 == major => all.extend(self.take(n)?),
                _ => return Err(malformed("wrong string part")),
            }
        }
        Ok(all)
    }

    fn item(&mut self, depth: usize) -> Result<Value, LawsError> {
        if depth > MAX_DEPTH {
            return Err(malformed("nested too deeply"));
        }
        let first = self.take(1)?[0];
        let (major, info) = (first >> 5, first & 0x1f);
        if major == 7 {
            return self.simple(info);
        }
        let argument = self.argument(info)?;
        match (major, argument) {
            (0, Some(n)) => Ok(Value::from(n)),
            (1, Some(n)) => i64::try_from(n)
                .map(|n| Value::from(!n))
                .map_err(|_| malformed("number out of range")),
            // Blobs do not occur in the operations that laws supports
            (2 | 3, length) => String::from_utf8(self.bytes(major, length)?)
                .map(Value::String)
                .map_err(|_| malformed("text is not UTF-8")),
            (4, length) => {
                let mut items = Vec::new();
                while !self.done(length, items.len()) {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            (5, length) => {
                let mut map = Map::new();
                let mut count = 0;
                while !self.done(length, count) {
                    let Value::String(key) = self.item(depth + 1)? else {
                        return Err(malformed("a key is not text"));
                    };
                    map.insert(key, self.item(depth + 1)?);
                    count += 1;
                }
                Ok(Value::Object(map))
            }
            (6, Some(_)) => self.item(depth + 1),
            _ => Err(malformed("indefinite length is not allowed here")),
        }
    }

    fn done(&mut self, length: Option<u64>, count: usize) -> bool {
        match length {
            Some(n) => count as u64 >= n,
            None => self.at_break(),
        }
    }

    fn simple(&mut self, info: u8) -> Result<Value, LawsError> {
        let number = match info {
            20 => return Ok(Value::Bool(false)),
            21 => return Ok(Value::Bool(true)),
            22 | 23 => return Ok(Value::Null),
            25 => half(self.argument(info)?.unwrap_or_default() as u16),
            26 => f64::from(f32::from_bits(
                self.argument(info)?.unwrap_or_default() as u32
            )),
            27 => f64::from_bits(self.argument(info)?.unwrap_or_default()),
            _ => return Err(malformed("unknown simple value")),
        };
        Number::from_f64(number)
            .map(Value::Number)
            .ok_or_else(|| malformed("not a finite number"))
    }
}

/// Half-precision float, from RFC 8949 appendix D.
fn half(bits: u16) -> f64 {
    let exponent = i32::from((bits >> 10) & 0x1f);
    let mantissa = f64::from(bits & 0x3ff);
    let size = match exponent {
        0 => mantissa * 2f64.powi(-24),
        31 if mantissa == 0.0 => f64::INFINITY,
        31 => f64::NAN,
        _ => (mantissa + 1024.0) * 2f64.powi(exponent - 25),
    };
    if bits & 0x8000 == 0 {
        size
    } else {
        -size
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn values_survive_a_round_trip() {
        let value = json!({
            "Name": "a", "Period": 3600, "Negative": -500, "Threshold": 1.5,
            "On": true, "None": null, "List": ["x", {"Big": 5_000_000_000u64}],
        });
        assert_eq!(decode(&encode(&value)).unwrap(), value);
    }

    #[test]
    fn indefinite_lengths_and_half_floats_are_read() {
        // {_ "a": [_ 1, 1.5(half)], "b": (_ "x", "y")}
        let body = [
            0xbf, 0x61, b'a', 0x9f, 0x01, 0xf9, 0x3e, 0x00, 0xff, 0x61, b'b', 0x7f, 0x61, b'x',
            0x61, b'y', 0xff, 0xff,
        ];
        assert_eq!(decode(&body).unwrap(), json!({"a": [1, 1.5], "b": "xy"}));
    }

    #[test]
    fn times_are_tagged() {
        let body = encode(&json!({"StateUpdatedTimestamp": 1}));
        assert_eq!(body[body.len() - 2..], [0xc1, 0x01]);
    }

    #[test]
    fn broken_bodies_are_refused() {
        assert!(decode(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(decode(&[0x81].repeat(500)).is_err());
        assert!(decode(&[0x01, 0x01]).is_err());
    }
}
