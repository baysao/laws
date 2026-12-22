//! AWS Account Management: only the Regions that an account has switched on.
//!
//! A change takes effect at once. On AWS it can take minutes to hours.
//! Source: <https://docs.aws.amazon.com/accounts/latest/reference/API_GetRegionOptStatus.html>

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use serde_json::{json, Value};

use crate::config::account_id;
use crate::error::LawsError;
use crate::persistence::PersistedDashMap;
use crate::protocol::rest_json;

/// Regions that are on in every account and cannot be switched off.
/// Source: <https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-regions.html>
const ALWAYS_ON: [&str; 17] = [
    "ap-northeast-1",
    "ap-northeast-2",
    "ap-northeast-3",
    "ap-south-1",
    "ap-southeast-1",
    "ap-southeast-2",
    "ca-central-1",
    "eu-central-1",
    "eu-north-1",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "sa-east-1",
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
];

#[derive(Default)]
pub struct AccountState {
    /// Opt-in Regions that are on, by `account/region`.
    pub regions: PersistedDashMap<bool>,
}

impl AccountState {
    pub fn new(db: &Option<Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            regions: PersistedDashMap::new("account_regions", db),
        }
    }
}

pub fn router(state: Arc<AccountState>) -> Router {
    Router::new()
        .route("/getRegionOptStatus", post(get_status))
        .route("/enableRegion", post(enable))
        .route("/disableRegion", post(disable))
        .with_state(state)
}

async fn get_status(State(state): State<Arc<AccountState>>, body: Bytes) -> Response {
    reply(target(&body).map(|(account, region)| {
        json!({ "RegionName": region, "RegionOptStatus": status(&state, &account, &region) })
    }))
}

async fn enable(State(state): State<Arc<AccountState>>, body: Bytes) -> Response {
    reply(set(&state, &body, true))
}

async fn disable(State(state): State<Arc<AccountState>>, body: Bytes) -> Response {
    reply(set(&state, &body, false))
}

fn reply(result: Result<Value, LawsError>) -> Response {
    match result {
        Ok(body) => rest_json::ok(body),
        Err(e) => rest_json::error_response(&e),
    }
}

fn target(body: &[u8]) -> Result<(String, String), LawsError> {
    let invalid = |message: &str| LawsError::Service {
        code: "ValidationException",
        status: 400,
        message: message.to_string(),
    };
    let body: Value = serde_json::from_slice(body).map_err(|_| invalid("Malformed JSON"))?;
    let region = body["RegionName"]
        .as_str()
        .ok_or_else(|| invalid("Missing RegionName"))?;
    let account = body["AccountId"].as_str().unwrap_or(account_id());
    Ok((account.to_string(), region.to_string()))
}

fn status(state: &AccountState, account: &str, region: &str) -> &'static str {
    if ALWAYS_ON.contains(&region) {
        "ENABLED_BY_DEFAULT"
    } else if state.regions.contains_key(&format!("{account}/{region}")) {
        "ENABLED"
    } else {
        "DISABLED"
    }
}

fn set(state: &AccountState, body: &[u8], on: bool) -> Result<Value, LawsError> {
    let (account, region) = target(body)?;
    if ALWAYS_ON.contains(&region.as_str()) {
        return Err(LawsError::Service {
            code: "ValidationException",
            status: 400,
            message: format!("{region} is enabled by default and cannot be changed"),
        });
    }
    let key = format!("{account}/{region}");
    if on {
        state.regions.insert(key, true);
    } else {
        state.regions.remove(&key);
    }
    Ok(json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_region_is_switched_on_for_one_account_only() {
        let state = AccountState::default();
        let body = br#"{"AccountId": "111111111111", "RegionName": "ap-southeast-7"}"#;
        assert_eq!(status(&state, "111111111111", "ap-southeast-7"), "DISABLED");
        set(&state, body, true).unwrap();
        assert_eq!(status(&state, "111111111111", "ap-southeast-7"), "ENABLED");
        assert_eq!(status(&state, "222222222222", "ap-southeast-7"), "DISABLED");
        assert!(set(&state, br#"{"RegionName": "us-east-1"}"#, false).is_err());
    }
}
