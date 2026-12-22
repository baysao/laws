//! Evaluates the `Deny` statements of an S3 bucket policy.
//!
//! laws does not know who is calling, so it can only apply statements for
//! everyone (`"Principal": "*"`). `Allow` statements, statements for a named
//! principal, and conditions on keys or operators that laws does not know are
//! stored but not enforced. The last two are logged as warnings, so a missing
//! refusal is not mistaken for a pass.
//!
//! Source: <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html>

use std::collections::HashMap;

use serde_json::Value;
use tracing::warn;

/// Values of the condition keys for one request. Key names are lower case.
/// `None` means that laws knows the key and the request does not carry it.
pub type Context = HashMap<&'static str, Option<String>>;

/// True if a `Deny` statement of `policy` refuses `action` on `resource`.
pub fn denies(policy: &str, action: &str, resource: &str, ctx: &Context) -> bool {
    let Ok(doc) = serde_json::from_str::<Value>(policy) else {
        return false;
    };
    list(&doc["Statement"])
        .into_iter()
        .any(|s| s["Effect"] == "Deny" && statement_matches(s, action, resource, ctx))
}

fn statement_matches(s: &Value, action: &str, resource: &str, ctx: &Context) -> bool {
    let action = action.to_ascii_lowercase();
    let action_hit = if s["NotAction"].is_null() {
        strings(&s["Action"])
            .iter()
            .any(|p| glob(&p.to_ascii_lowercase(), &action))
    } else {
        !strings(&s["NotAction"])
            .iter()
            .any(|p| glob(&p.to_ascii_lowercase(), &action))
    };
    let resource_hit = if s["NotResource"].is_null() {
        strings(&s["Resource"]).iter().any(|p| glob(p, resource))
    } else {
        !strings(&s["NotResource"]).iter().any(|p| glob(p, resource))
    };
    if !action_hit || !resource_hit {
        return false;
    }

    let sid = s["Sid"].as_str().unwrap_or("(no Sid)");
    let everyone =
        s["Principal"] == "*" || strings(&s["Principal"]["AWS"]).iter().any(|p| *p == "*");
    if !everyone {
        warn!("S3 policy statement {sid} not enforced: laws only knows Principal \"*\"");
        return false;
    }

    let Some(conditions) = s["Condition"].as_object() else {
        return true;
    };
    for (operator, keys) in conditions {
        for (key, wanted) in keys.as_object().into_iter().flatten() {
            let Some(actual) = ctx.get(key.to_ascii_lowercase().as_str()) else {
                warn!("S3 policy statement {sid} not enforced: unknown condition key {key}");
                return false;
            };
            match condition_met(operator, actual.as_deref(), &strings(wanted)) {
                Some(true) => {}
                Some(false) => return false,
                None => {
                    warn!("S3 policy statement {sid} not enforced: unknown operator {operator}");
                    return false;
                }
            }
        }
    }
    true
}

/// `None` for an operator that laws does not support.
fn condition_met(operator: &str, actual: Option<&str>, wanted: &[String]) -> Option<bool> {
    let (operator, if_exists) = match operator.strip_suffix("IfExists") {
        Some(base) => (base, true),
        None => (operator, false),
    };
    if operator == "Null" {
        return Some(
            wanted
                .iter()
                .any(|w| (w.eq_ignore_ascii_case("true")) == actual.is_none()),
        );
    }

    type Test = fn(&str, &str) -> bool;
    // The second value is true for negated operators, which match a missing key
    let (test, negated): (Test, bool) = match operator {
        "StringEquals" => (|a, w| a == w, false),
        "StringNotEquals" => (|a, w| a == w, true),
        "StringEqualsIgnoreCase" => (|a, w| a.eq_ignore_ascii_case(w), false),
        "StringNotEqualsIgnoreCase" => (|a, w| a.eq_ignore_ascii_case(w), true),
        "StringLike" | "ArnLike" | "ArnEquals" => (|a, w| glob(w, a), false),
        "StringNotLike" | "ArnNotLike" | "ArnNotEquals" => (|a, w| glob(w, a), true),
        "Bool" => (|a, w| a.eq_ignore_ascii_case(w), false),
        "NumericEquals" => (|a, w| numbers(a, w, |x, y| x == y), false),
        "NumericNotEquals" => (|a, w| numbers(a, w, |x, y| x == y), true),
        "NumericLessThan" => (|a, w| numbers(a, w, |x, y| x < y), false),
        "NumericLessThanEquals" => (|a, w| numbers(a, w, |x, y| x <= y), false),
        "NumericGreaterThan" => (|a, w| numbers(a, w, |x, y| x > y), false),
        "NumericGreaterThanEquals" => (|a, w| numbers(a, w, |x, y| x >= y), false),
        _ => return None,
    };
    let Some(actual) = actual else {
        return Some(negated || if_exists);
    };
    Some(wanted.iter().any(|w| test(actual, w)) != negated)
}

fn numbers(a: &str, b: &str, test: fn(f64, f64) -> bool) -> bool {
    matches!((a.parse(), b.parse()), (Ok(a), Ok(b)) if test(a, b))
}

/// Policy elements may hold one item or a list.
fn list(v: &Value) -> Vec<&Value> {
    match v {
        Value::Array(items) => items.iter().collect(),
        Value::Null => Vec::new(),
        one => vec![one],
    }
}

fn strings(v: &Value) -> Vec<String> {
    list(v)
        .into_iter()
        .map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .collect()
}

/// Matches `*` (any characters) and `?` (one character).
fn glob(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if p.get(pi) == Some(&'*') {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(principal: &str, condition: &str) -> String {
        format!(
            r#"{{"Statement":[{{"Effect":"Deny","Principal":{principal},"Action":"s3:Put*",
            "Resource":"arn:aws:s3:::b/*","Condition":{condition}}}]}}"#
        )
    }

    fn refused(policy: &str, mode: Option<&str>) -> bool {
        let ctx = Context::from([("s3:object-lock-mode", mode.map(String::from))]);
        denies(policy, "s3:PutObject", "arn:aws:s3:::b/k", &ctx)
    }

    #[test]
    fn negated_operator_matches_a_missing_key() {
        let p = policy(
            r#""*""#,
            r#"{"StringNotEquals":{"s3:object-lock-mode":["COMPLIANCE"]}}"#,
        );
        assert!(refused(&p, None));
        assert!(refused(&p, Some("GOVERNANCE")));
        assert!(!refused(&p, Some("COMPLIANCE")));
    }

    #[test]
    fn numbers_and_missing_keys() {
        let test = |v| condition_met("NumericGreaterThan", v, &["10".into()]);
        assert_eq!(test(Some("11")), Some(true));
        assert_eq!(test(Some("10")), Some(false));
        assert_eq!(test(None), Some(false));
        assert_eq!(condition_met("IpAddress", None, &[]), None);
    }

    #[test]
    fn what_laws_does_not_know_is_not_enforced() {
        assert!(refused(&policy(r#"{"AWS":"*"}"#, "null"), None));
        let named = policy(r#"{"AWS":"arn:aws:iam::1:root"}"#, "null");
        assert!(!refused(&named, None));
        let key = policy(r#""*""#, r#"{"StringEquals":{"aws:PrincipalArn":"x"}}"#);
        assert!(!refused(&key, None));
    }

    #[test]
    fn wildcards() {
        assert!(glob("arn:aws:s3:::b/*", "arn:aws:s3:::b/a/b"));
        assert!(glob("a*c?", "abcbcd"));
        assert!(!glob("arn:aws:s3:::b/*", "arn:aws:s3:::b"));
    }
}
