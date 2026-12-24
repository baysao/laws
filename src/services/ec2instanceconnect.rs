//! EC2 Instance Connect (`X-Amz-Target: AWSEC2InstanceConnectService.*`).
//!
//! `SendSSHPublicKey` validates the request against the service model and the instance's
//! state, then accepts the key. laws keeps no active-key store: floci's copy is only read
//! back through IMDS (`InstanceConnectKeys`), a data-plane surface laws does not emulate.
//! The serial console operation is refused once the instance is found, matching floci.

use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};

use crate::error::LawsError;
use crate::services::ec2::Ec2State;

const KEY_TYPES: [&str; 5] = [
    "ssh-rsa",
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
];

const MIN_RSA_BITS: usize = 2048;

/// The availability zone `ec2::instance_to_xml` reports for every instance.
const REPORTED_ZONE: &str = "us-east-1a";

/// Absolute ceiling on one length-prefixed blob field, so a declared length is never
/// allocated before its bytes are known to be present.
const MAX_FIELD_LENGTH: usize = 64 * 1024;

fn invalid(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "InvalidArgsException",
        status: 400,
        message: message.into(),
    }
}

fn service_error(code: &'static str, message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code,
        status: 400,
        message: message.into(),
    }
}

/// Entry point for the `x-amz-target` dispatch arm.
pub fn handle_request(state: &Ec2State, target: &str, payload: &Value) -> Response {
    let action = target.rsplit('.').next().unwrap_or(target);
    match action {
        "SendSSHPublicKey" => send_ssh_public_key(state, payload),
        "SendSerialConsoleSSHPublicKey" => send_serial_console_ssh_public_key(state, payload),
        other => service_error(
            "UnknownOperationException",
            format!("Operation {other} is not supported."),
        )
        .into_response(),
    }
}

fn send_ssh_public_key(state: &Ec2State, request: &Value) -> Response {
    let (instance_id, os_user, public_key, zone) = match validate_send_request(request) {
        Ok(parts) => parts,
        Err(error) => return error.into_response(),
    };

    let instance = match state.instances.get(&instance_id) {
        Some(instance) => instance.clone(),
        None => {
            return service_error(
                "EC2InstanceNotFoundException",
                format!("Instance not found: {instance_id}"),
            )
            .into_response()
        }
    };

    if let Some(zone) = zone.as_deref() {
        if zone != REPORTED_ZONE {
            return service_error(
                "EC2InstanceNotFoundException",
                format!("Instance not found in availability zone {zone}: {instance_id}"),
            )
            .into_response();
        }
    }

    if instance.state != "running" {
        return service_error(
            "EC2InstanceStateInvalidException",
            format!(
                "Instance {instance_id} is not in a valid state for this operation: {}",
                instance.state
            ),
        )
        .into_response();
    }

    // The key is accepted and dropped: no IMDS surface serves it back.
    let _ = (&os_user, &public_key);

    axum::Json(json!({
        "RequestId": uuid::Uuid::new_v4().to_string(),
        "Success": true,
    }))
    .into_response()
}

fn send_serial_console_ssh_public_key(state: &Ec2State, request: &Value) -> Response {
    let instance_id = match required_str(request, "InstanceId") {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    match state.instances.get(&instance_id) {
        Some(_) => service_error(
            "SerialConsoleSessionUnsupportedException",
            format!("The EC2 serial console is not supported for instance {instance_id}."),
        )
        .into_response(),
        None => service_error(
            "EC2InstanceNotFoundException",
            format!("Instance not found: {instance_id}"),
        )
        .into_response(),
    }
}

/// Validates in floci's order and returns the four request members.
fn validate_send_request(request: &Value) -> Result<(String, String, String, Option<String>), LawsError> {
    let instance_id = required_str(request, "InstanceId")?;
    let os_user = required_str(request, "InstanceOSUser")?;
    let public_key = required_str(request, "SSHPublicKey")?;
    let zone = optional_str(request, "AvailabilityZone");

    if !is_valid_instance_id(&instance_id) {
        return Err(invalid(format!("Invalid instance ID: {instance_id}")));
    }
    if !is_valid_os_user(&os_user) {
        return Err(invalid(format!("Invalid InstanceOSUser: {os_user}")));
    }
    if public_key.chars().count() < 80 || public_key.chars().count() > 4096 {
        return Err(invalid(
            "SSHPublicKey must be between 80 and 4096 characters long.",
        ));
    }
    if public_key.trim().chars().any(|c| c.is_control()) {
        return Err(invalid(
            "SSHPublicKey must be a single line without control characters.",
        ));
    }
    validate_public_key(public_key.trim())?;
    if let Some(zone) = zone.as_deref() {
        if !is_valid_availability_zone(zone) {
            return Err(invalid(format!("Invalid AvailabilityZone: {zone}")));
        }
    }
    Ok((instance_id, os_user, public_key, zone))
}

fn required_str(request: &Value, field: &str) -> Result<String, LawsError> {
    match request.get(field) {
        Some(Value::String(value)) if !value.is_empty() => Ok(value.clone()),
        _ => Err(invalid(format!("{field} is required."))),
    }
}

fn optional_str(request: &Value, field: &str) -> Option<String> {
    match request.get(field) {
        Some(Value::String(value)) => Some(value.clone()),
        _ => None,
    }
}

fn is_valid_instance_id(value: &str) -> bool {
    let len = value.len();
    (10..=32).contains(&len)
        && value
            .strip_prefix("i-")
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()))
}

/// `(^[A-Za-z_][A-Za-z0-9@._-]{0,30}[A-Za-z0-9$_-]?$)|(^(?=.{2,32}$)[0-9]{1,32}[A-Za-z@._-][A-Za-z0-9@._-]*[A-Za-z0-9$_-]?$)`
fn is_valid_os_user(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    let len = chars.len();
    if len > 32 {
        return false;
    }
    if len == 0 {
        return false;
    }
    let wide = |c: char| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-');
    let narrow = |c: char| c.is_ascii_alphanumeric() || matches!(c, '$' | '_' | '-');
    let head = chars[0];

    // First branch: leading letter or underscore, up to two more runs.
    if head.is_ascii_alphabetic() || head == '_' {
        // Drop an optional narrow last character, then the middle must be wide and <= 30.
        let mut middle = &chars[1..];
        if let Some(last) = middle.last() {
            if narrow(*last) {
                middle = &middle[..middle.len() - 1];
            }
        }
        return middle.len() <= 30 && middle.iter().all(|c| wide(*c));
    }

    // Second branch: leading digits, then a required marker, then wide characters.
    if !head.is_ascii_digit() || len < 2 {
        return false;
    }
    let digits = chars.iter().take_while(|c| c.is_ascii_digit()).count();
    if digits >= len {
        return false;
    }
    let marker = chars[digits];
    if !(marker.is_ascii_alphabetic() || matches!(marker, '@' | '.' | '_' | '-')) {
        return false;
    }
    let mut rest = &chars[digits + 1..];
    if let Some(last) = rest.last() {
        if narrow(*last) {
            rest = &rest[..rest.len() - 1];
        }
    }
    rest.iter().all(|c| wide(*c))
}

/// `^(\w+-){2,3}\d+\w+$`, plus floci's 6..=32 character bound.
fn is_valid_availability_zone(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    let len = chars.len();
    if !(6..=32).contains(&len) {
        return false;
    }
    // Scan "<word>-" groups (2 or 3), then digits, then trailing word characters.
    let mut index = 0usize;
    let mut groups = 0usize;
    loop {
        let start = index;
        while index < len && (chars[index].is_alphanumeric() || chars[index] == '_') {
            index += 1;
        }
        if index == start || index >= len || chars[index] != '-' {
            return false;
        }
        index += 1;
        groups += 1;
        if groups == 3 {
            break;
        }
        // Stop repeating when the next run is not word characters followed by '-'.
        let lookahead = chars[index..].iter().position(|c| *c == '-');
        match lookahead {
            Some(offset) if offset > 0 => {
                let run_ok = chars[index..index + offset]
                    .iter()
                    .all(|c| c.is_alphanumeric() || *c == '_');
                if !run_ok {
                    break;
                }
            }
            _ => break,
        }
    }
    if !(2..=3).contains(&groups) {
        return false;
    }
    let digit_start = index;
    while index < len && chars[index].is_ascii_digit() {
        index += 1;
    }
    if index == digit_start || index >= len {
        return false;
    }
    chars[index..].iter().all(|c| c.is_alphanumeric() || *c == '_')
}

/// One OpenSSH public key line: a supported type, its base64 blob carrying the same type,
/// RSA of 2048 bits or more.
fn validate_public_key(line: &str) -> Result<(), LawsError> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 2 || !KEY_TYPES.contains(&fields[0]) {
        return Err(invalid(
            "Unsupported or malformed SSH public key. Supported types: RSA, ED25519 and ECDSA.",
        ));
    }
    let blob = decode_blob(fields[1]).ok_or_else(|| invalid("Malformed SSH public key."))?;
    if !carries_a_key(&blob) {
        return Err(invalid("Malformed SSH public key."));
    }
    if key_type(&blob).as_deref() != Some(fields[0]) {
        return Err(invalid(
            "The SSH public key's type does not match its encoded data.",
        ));
    }
    if fields[0] == "ssh-rsa" && rsa_modulus_bits(&blob).map_or(true, |bits| bits < MIN_RSA_BITS) {
        return Err(invalid(format!(
            "RSA keys must be at least {MIN_RSA_BITS} bits long."
        )));
    }
    Ok(())
}

fn decode_blob(field: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(field).ok()
}

/// Length-prefixed field reader over an OpenSSH blob.
struct FieldReader<'a> {
    blob: &'a [u8],
    offset: usize,
}

impl<'a> FieldReader<'a> {
    fn new(blob: &'a [u8]) -> Self {
        Self { blob, offset: 0 }
    }

    fn read_field(&mut self) -> Option<&'a [u8]> {
        let remaining = self.blob.len().checked_sub(self.offset)?;
        if remaining < 4 {
            return None;
        }
        let length = u32::from_be_bytes([
            self.blob[self.offset],
            self.blob[self.offset + 1],
            self.blob[self.offset + 2],
            self.blob[self.offset + 3],
        ]) as usize;
        if length > MAX_FIELD_LENGTH || length > remaining - 4 {
            return None;
        }
        let start = self.offset + 4;
        let end = start + length;
        self.offset = end;
        Some(&self.blob[start..end])
    }

    fn at_end(&self) -> bool {
        self.offset == self.blob.len()
    }
}

fn carries_a_key(blob: &[u8]) -> bool {
    let mut reader = FieldReader::new(blob);
    let Some(type_bytes) = reader.read_field() else {
        return false;
    };
    let Ok(declared) = std::str::from_utf8(type_bytes) else {
        return false;
    };
    let key_fields = match declared {
        "ssh-rsa" => rsa_fields_ok(&mut reader),
        "ssh-ed25519" => reader.read_field().is_some_and(|key| key.len() == 32),
        "ecdsa-sha2-nistp256" => point_on_curve(&mut reader, "nistp256", 32),
        "ecdsa-sha2-nistp384" => point_on_curve(&mut reader, "nistp384", 48),
        "ecdsa-sha2-nistp521" => point_on_curve(&mut reader, "nistp521", 66),
        _ => false,
    };
    key_fields && reader.at_end()
}

fn rsa_fields_ok(reader: &mut FieldReader<'_>) -> bool {
    let Some(exponent) = reader.read_field() else {
        return false;
    };
    let Some(modulus) = reader.read_field() else {
        return false;
    };
    positive_odd_big(&exponent) && positive_odd_big(&modulus)
}

/// Two's-complement big-endian read, positive and greater than one.
fn positive_odd_big(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes[0] & 0x80 != 0 {
        return false;
    }
    let mut significant = bytes;
    while significant.len() > 1 && significant[0] == 0 {
        significant = &significant[1..];
    }
    if significant.iter().all(|b| *b == 0) {
        return false;
    }
    // Odd means the last bit is set.
    significant[significant.len() - 1] & 1 == 1
}

fn point_on_curve(reader: &mut FieldReader<'_>, curve: &str, coordinate_length: usize) -> bool {
    let Some(name) = reader.read_field() else {
        return false;
    };
    if name != curve.as_bytes() {
        return false;
    }
    reader
        .read_field()
        .is_some_and(|point| point.len() == 1 + 2 * coordinate_length && point[0] == 4)
}

fn key_type(blob: &[u8]) -> Option<String> {
    let mut reader = FieldReader::new(blob);
    let field = reader.read_field()?;
    std::str::from_utf8(field).ok().map(|value| value.to_string())
}

fn rsa_modulus_bits(blob: &[u8]) -> Option<usize> {
    let mut reader = FieldReader::new(blob);
    let _type = reader.read_field()?;
    let _exponent = reader.read_field()?;
    let modulus = reader.read_field()?;
    let mut significant = modulus;
    while significant.len() > 1 && significant[0] == 0 {
        significant = &significant[1..];
    }
    let leading = *significant.first()?;
    let leading_bits = 8 - leading.leading_zeros() as usize;
    Some((significant.len() - 1) * 8 + leading_bits)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with(instances: &[(&str, &str)]) -> Ec2State {
        let state = Ec2State::new("000000000000".into(), "us-east-1".into(), &None);
        for (id, instance_state) in instances {
            let mut instance = sample_instance(id);
            instance.state = (*instance_state).to_string();
            state.instances.insert(id.to_string(), instance);
        }
        state
    }

    fn sample_instance(id: &str) -> crate::services::ec2::Ec2Instance {
        crate::services::ec2::Ec2Instance {
            instance_id: id.to_string(),
            image_id: "ami-12345678".into(),
            instance_type: "t2.micro".into(),
            state: "running".into(),
            launch_time: "2026-01-01T00:00:00Z".into(),
            reservation_id: "r-12345678".into(),
            private_ip_address: "10.0.0.4".into(),
            private_dns_name: "ip-10-0-0-4.ec2.internal".into(),
            public_dns_name: String::new(),
            vpc_id: "vpc-12345678".into(),
            subnet_id: "subnet-12345678".into(),
            key_name: String::new(),
            ami_launch_index: 0,
            architecture: "x86_64".into(),
            root_device_type: "ebs".into(),
            root_device_name: "/dev/xvda".into(),
            virtualization_type: "hvm".into(),
            hypervisor: "xen".into(),
            ebs_optimized: false,
            source_dest_check: true,
            security_group_id: "sg-12345678".into(),
            security_group_name: "default".into(),
        }
    }

    /// A 2048-bit RSA public key line.
    fn rsa_line() -> String {
        // Modulus with the top bit of a 2048-bit number set.
        let mut modulus = vec![0x00u8];
        modulus.push(0xC5);
        modulus.extend(std::iter::repeat(0xA3).take(254));
        modulus.push(0x5B); // odd
        let exponent = vec![0x01, 0x00, 0x01];
        ssh_line("ssh-rsa", &[("ssh-rsa", b"ssh-rsa".to_vec()), ("e", exponent), ("n", modulus)])
    }

    fn short_rsa_line() -> String {
        // Same shape, 1024 bits: a leading zero keeps the value positive.
        let mut modulus = vec![0x00u8, 0xC5];
        modulus.extend(std::iter::repeat(0xA3).take(126));
        modulus.push(0x5B);
        let exponent = vec![0x01, 0x00, 0x01];
        ssh_line("ssh-rsa", &[("ssh-rsa", b"ssh-rsa".to_vec()), ("e", exponent), ("n", modulus)])
    }

    fn ed25519_line() -> String {
        let key: Vec<u8> = (0u8..32).collect();
        ssh_line(
            "ssh-ed25519",
            &[("ssh-ed25519", b"ssh-ed25519".to_vec()), ("key", key)],
        )
    }

    fn ecdsa_line(curve: &str, coordinate_length: usize) -> String {
        let mut point = vec![0x04u8];
        point.extend(std::iter::repeat(0x11u8).take(2 * coordinate_length));
        ssh_line(
            &format!("ecdsa-sha2-{curve}"),
            &[
                ("type", format!("ecdsa-sha2-{curve}").into_bytes()),
                ("curve", curve.as_bytes().to_vec()),
                ("point", point),
            ],
        )
    }

    fn ssh_line(declared: &str, fields: &[(&str, Vec<u8>)]) -> String {
        use base64::Engine;
        let mut blob = Vec::new();
        for (_, bytes) in fields {
            blob.extend((bytes.len() as u32).to_be_bytes());
            blob.extend(bytes);
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(&blob);
        // Pad to the minimum accepted length with a comment.
        let mut line = format!("{declared} {encoded}");
        while line.chars().count() < 80 {
            line.push('x');
        }
        line
    }

    fn body(instance_id: &str, user: &str, key: &str) -> Value {
        json!({
            "InstanceId": instance_id,
            "InstanceOSUser": user,
            "SSHPublicKey": key,
        })
    }

    fn body_with_zone(instance_id: &str, user: &str, key: &str, zone: &str) -> Value {
        json!({
            "InstanceId": instance_id,
            "InstanceOSUser": user,
            "SSHPublicKey": key,
            "AvailabilityZone": zone,
        })
    }

    fn status_of(response: &Response) -> u16 {
        response.status().as_u16()
    }

    async fn body_of(response: Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        serde_json::from_slice(&bytes).expect("json")
    }

    #[test]
    fn instance_id_rules() {
        assert!(is_valid_instance_id("i-0123456789abcdef0"));
        assert!(is_valid_instance_id("i-deadbeef00"));
        assert!(!is_valid_instance_id("i-xyz"));
        assert!(!is_valid_instance_id("i-DEADBEEF00"));
        assert!(!is_valid_instance_id("i-abc"));
        assert!(!is_valid_instance_id(&format!("i-{}", "a".repeat(40))));
        assert!(!is_valid_instance_id("0123456789"));
    }

    #[test]
    fn os_user_rules() {
        assert!(is_valid_os_user("ubuntu"));
        assert!(is_valid_os_user("ec2-user"));
        assert!(is_valid_os_user("_svc"));
        assert!(is_valid_os_user("root"));
        assert!(is_valid_os_user("0user"));
        assert!(!is_valid_os_user(""));
        assert!(!is_valid_os_user("1"));
        assert!(!is_valid_os_user("u ser"));
        assert!(!is_valid_os_user(&"u".repeat(33)));
    }

    #[test]
    fn availability_zone_rules() {
        assert!(is_valid_availability_zone("us-east-1a"));
        assert!(is_valid_availability_zone("us-west-2a"));
        assert!(is_valid_availability_zone("eu-central-1b"));
        assert!(!is_valid_availability_zone("bad"));
        assert!(!is_valid_availability_zone("useast1a"));
        assert!(!is_valid_availability_zone("us-east-a"));
    }

    #[test]
    fn public_key_rules() {
        validate_public_key(&rsa_line()).expect("2048-bit rsa");
        validate_public_key(&ed25519_line()).expect("ed25519");
        validate_public_key(&ecdsa_line("nistp256", 32)).expect("p256");
        validate_public_key(&ecdsa_line("nistp384", 48)).expect("p384");
        validate_public_key(&ecdsa_line("nistp521", 66)).expect("p521");

        let short = validate_public_key(&short_rsa_line()).unwrap_err();
        assert_eq!(short.error_code(), "InvalidArgsException");
        assert!(short.to_string().contains("at least 2048 bits"));

        let unsupported = validate_public_key(&format!(
            "ssh-dss {}",
            "A".repeat(80)
        ))
        .unwrap_err();
        assert!(unsupported.to_string().contains("Unsupported or malformed"));
    }

    #[test]
    fn key_type_mismatch_is_rejected() {
        use base64::Engine;
        let mut blob = Vec::new();
        let type_bytes = b"ssh-ed25519";
        blob.extend((type_bytes.len() as u32).to_be_bytes());
        blob.extend(type_bytes);
        blob.extend(32u32.to_be_bytes());
        blob.extend(std::iter::repeat(0x11u8).take(32));
        let encoded = base64::engine::general_purpose::STANDARD.encode(&blob);
        let line = format!("ssh-rsa {encoded} {}", "x".repeat(40));
        let error = validate_public_key(&line).unwrap_err();
        assert!(error
            .to_string()
            .contains("does not match its encoded data"));
    }

    #[test]
    fn malformed_blob_is_rejected() {
        // Truncated: declares 32 bytes but carries fewer.
        use base64::Engine;
        let mut blob = Vec::new();
        let type_bytes = b"ssh-ed25519";
        blob.extend((type_bytes.len() as u32).to_be_bytes());
        blob.extend(type_bytes);
        blob.extend(32u32.to_be_bytes());
        blob.extend(std::iter::repeat(0x11u8).take(10));
        let encoded = base64::engine::general_purpose::STANDARD.encode(&blob);
        let line = format!("ssh-ed25519 {encoded} {}", "x".repeat(40));
        assert_eq!(
            validate_public_key(&line).unwrap_err().to_string(),
            "Malformed SSH public key."
        );
    }

    #[tokio::test]
    async fn send_ssh_public_key_succeeds_on_running_instance() {
        let state = state_with(&[("i-0123456789abcdef0", "running")]);
        let first = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSSHPublicKey",
            &body("i-0123456789abcdef0", "ubuntu", &ed25519_line()),
        );
        assert_eq!(status_of(&first), 200);
        let first_body = body_of(first).await;
        assert_eq!(first_body["Success"], json!(true));
        assert!(first_body["RequestId"].as_str().unwrap().len() >= 32);

        let second = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSSHPublicKey",
            &body("i-0123456789abcdef0", "ubuntu", &ed25519_line()),
        );
        let second_body = body_of(second).await;
        assert_ne!(first_body["RequestId"], second_body["RequestId"]);
    }

    #[tokio::test]
    async fn send_ssh_public_key_reports_missing_instance() {
        let state = state_with(&[]);
        let response = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSSHPublicKey",
            &body("i-deadbeef00", "ubuntu", &ed25519_line()),
        );
        assert_eq!(status_of(&response), 400);
        let value = body_of(response).await;
        assert_eq!(value["__type"], json!("EC2InstanceNotFoundException"));
        assert_eq!(value["message"], json!("Instance not found: i-deadbeef00"));
    }

    #[tokio::test]
    async fn send_ssh_public_key_rejects_non_running_instance() {
        let state = state_with(&[("i-0123456789abcdef0", "stopped")]);
        let response = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSSHPublicKey",
            &body("i-0123456789abcdef0", "ubuntu", &ed25519_line()),
        );
        assert_eq!(status_of(&response), 400);
        let value = body_of(response).await;
        assert_eq!(value["__type"], json!("EC2InstanceStateInvalidException"));
        assert_eq!(
            value["message"],
            json!(
                "Instance i-0123456789abcdef0 is not in a valid state for this operation: stopped"
            )
        );
    }

    #[tokio::test]
    async fn availability_zone_is_compared_against_the_reported_zone() {
        let state = state_with(&[("i-0123456789abcdef0", "running")]);

        let matching = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSSHPublicKey",
            &body_with_zone("i-0123456789abcdef0", "ubuntu", &ed25519_line(), "us-east-1a"),
        );
        assert_eq!(status_of(&matching), 200);

        let different = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSSHPublicKey",
            &body_with_zone("i-0123456789abcdef0", "ubuntu", &ed25519_line(), "us-west-2a"),
        );
        assert_eq!(status_of(&different), 400);
        let value = body_of(different).await;
        assert_eq!(value["__type"], json!("EC2InstanceNotFoundException"));
        assert_eq!(
            value["message"],
            json!("Instance not found in availability zone us-west-2a: i-0123456789abcdef0")
        );

        let malformed = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSSHPublicKey",
            &body_with_zone("i-0123456789abcdef0", "ubuntu", &ed25519_line(), "bad"),
        );
        let value = body_of(malformed).await;
        assert_eq!(value["__type"], json!("InvalidArgsException"));
        assert_eq!(value["message"], json!("Invalid AvailabilityZone: bad"));
    }

    #[tokio::test]
    async fn required_members_are_validated_in_order() {
        let state = state_with(&[("i-0123456789abcdef0", "running")]);

        let empty = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSSHPublicKey",
            &json!({}),
        );
        let value = body_of(empty).await;
        assert_eq!(value["message"], json!("InstanceId is required."));

        let no_key = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSSHPublicKey",
            &json!({"InstanceId": "i-0123456789abcdef0", "InstanceOSUser": "ubuntu"}),
        );
        let value = body_of(no_key).await;
        assert_eq!(value["message"], json!("SSHPublicKey is required."));

        let bad_user = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSSHPublicKey",
            &body("i-0123456789abcdef0", "u ser", &ed25519_line()),
        );
        let value = body_of(bad_user).await;
        assert_eq!(value["message"], json!("Invalid InstanceOSUser: u ser"));

        let short_key = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSSHPublicKey",
            &body("i-0123456789abcdef0", "ubuntu", "ssh-rsa AAAA"),
        );
        let value = body_of(short_key).await;
        assert_eq!(
            value["message"],
            json!("SSHPublicKey must be between 80 and 4096 characters long.")
        );
    }

    #[tokio::test]
    async fn control_characters_in_key_are_rejected() {
        let state = state_with(&[("i-0123456789abcdef0", "running")]);
        let mut key = ed25519_line();
        key.push('\n');
        key.push_str("ssh-ed25519 AAAA");
        let response = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSSHPublicKey",
            &body("i-0123456789abcdef0", "ubuntu", &key),
        );
        let value = body_of(response).await;
        assert_eq!(
            value["message"],
            json!("SSHPublicKey must be a single line without control characters.")
        );
    }

    #[tokio::test]
    async fn serial_console_requires_instance_then_refuses() {
        let state = state_with(&[("i-0123456789abcdef0", "running")]);

        let missing = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSerialConsoleSSHPublicKey",
            &json!({}),
        );
        let value = body_of(missing).await;
        assert_eq!(value["message"], json!("InstanceId is required."));

        let unknown = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSerialConsoleSSHPublicKey",
            &json!({"InstanceId": "i-deadbeef00"}),
        );
        let value = body_of(unknown).await;
        assert_eq!(value["__type"], json!("EC2InstanceNotFoundException"));

        let refused = handle_request(
            &state,
            "AWSEC2InstanceConnectService.SendSerialConsoleSSHPublicKey",
            &json!({"InstanceId": "i-0123456789abcdef0"}),
        );
        assert_eq!(status_of(&refused), 400);
        let value = body_of(refused).await;
        assert_eq!(
            value["__type"],
            json!("SerialConsoleSessionUnsupportedException")
        );
        assert_eq!(
            value["message"],
            json!("The EC2 serial console is not supported for instance i-0123456789abcdef0.")
        );
    }

    #[tokio::test]
    async fn unknown_operation_is_reported() {
        let state = state_with(&[]);
        let response = handle_request(
            &state,
            "AWSEC2InstanceConnectService.Bogus",
            &json!({}),
        );
        assert_eq!(status_of(&response), 400);
        let value = body_of(response).await;
        assert_eq!(value["__type"], json!("UnknownOperationException"));
        assert_eq!(
            value["message"],
            json!("Operation Bogus is not supported.")
        );
    }
}
