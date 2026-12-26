//! CloudWatch Observability Admin (rest-json, API version 2018-05-10): the
//! resource-tags-for-telemetry feature.
//!
//! Three operations on literal paths (`/StartTelemetryEnrichment`,
//! `/StopTelemetryEnrichment`, `/GetTelemetryEnrichmentStatus`). None takes an
//! input shape, so a request body is ignored. State is one record per region:
//! whether the feature runs, and the Resource Explorer managed view its first
//! start created.

use std::sync::Arc;

use axum::extract::State;
use axum::response::Response;
use axum::routing::post;
use serde_json::{json, Value};

use crate::config::{account_id, region};
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::rest_json;

const STATUS_RUNNING: &str = "Running";
const STATUS_STOPPED: &str = "Stopped";

/// The managed view's name. AWS documents the view but not its name, so this
/// mirrors the emulator this repo chases, in the form of `AWSManagedViewForSSM`.
pub(crate) const MANAGED_VIEW_NAME: &str = "AWSManagedViewForResourceTagsForTelemetry";

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

/// The feature in one region: whether it runs, and the managed view its first
/// start created, which a later start reads again.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct TelemetryEnrichment {
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_view_arn: Option<String>,
}

pub struct ObservabilityAdminState {
    enrichments: PersistedDashMap<TelemetryEnrichment>,
}

impl ObservabilityAdminState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            enrichments: PersistedDashMap::new("observabilityadmin_enrichments", db),
        }
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<ObservabilityAdminState>) -> axum::Router {
    axum::Router::new()
        .route("/StartTelemetryEnrichment", post(start_h))
        .route("/StopTelemetryEnrichment", post(stop_h))
        .route("/GetTelemetryEnrichmentStatus", post(get_h))
        .with_state(state)
}

async fn start_h(State(state): State<Arc<ObservabilityAdminState>>) -> Response {
    reply(start(&state, region()))
}

async fn stop_h(State(state): State<Arc<ObservabilityAdminState>>) -> Response {
    reply(stop(&state, region()))
}

async fn get_h(State(state): State<Arc<ObservabilityAdminState>>) -> Response {
    reply(get(&state, region()))
}

fn reply(result: Result<(axum::http::StatusCode, Value), crate::error::LawsError>) -> Response {
    match result {
        Ok((status, body)) => rest_json::json_response(status, body),
        Err(err) => rest_json::error_response(&err),
    }
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// Starts the feature, creating its managed view the first time. Starting a
/// running feature re-reads the same view and changes nothing else, which is
/// what `202 Accepted` on both calls means.
fn start(
    state: &ObservabilityAdminState,
    region: &str,
) -> Result<(axum::http::StatusCode, Value), crate::error::LawsError> {
    let arn = match state.enrichments.get(region) {
        Some(current) => current
            .managed_view_arn
            .clone()
            .unwrap_or_else(|| managed_view_arn(region)),
        None => managed_view_arn(region),
    };
    state.enrichments.insert(
        region.to_string(),
        TelemetryEnrichment {
            running: true,
            managed_view_arn: Some(arn.clone()),
        },
    );
    Ok((
        axum::http::StatusCode::ACCEPTED,
        json!({ "Status": STATUS_RUNNING, "AwsResourceExplorerManagedViewArn": arn }),
    ))
}

/// Stops the feature. Stopping one that is stopped, or was never started, changes
/// nothing and answers `Stopped`; a never-started region still reads as never
/// started. The ARN is omitted, as AWS omits it while the feature is not running.
fn stop(
    state: &ObservabilityAdminState,
    region: &str,
) -> Result<(axum::http::StatusCode, Value), crate::error::LawsError> {
    // The read guard must die before the insert below: holding it across a
    // write to the same shard deadlocks.
    let Some(managed_view_arn) = state
        .enrichments
        .get(region)
        .map(|current| current.managed_view_arn.clone())
    else {
        return Ok((
            axum::http::StatusCode::ACCEPTED,
            json!({ "Status": STATUS_STOPPED }),
        ));
    };
    state.enrichments.insert(
        region.to_string(),
        TelemetryEnrichment {
            running: false,
            managed_view_arn,
        },
    );
    Ok((
        axum::http::StatusCode::ACCEPTED,
        json!({ "Status": STATUS_STOPPED }),
    ))
}

/// The feature in this region. One never started is `ResourceNotFoundException`,
/// the operation's modeled 404.
fn get(
    state: &ObservabilityAdminState,
    region: &str,
) -> Result<(axum::http::StatusCode, Value), crate::error::LawsError> {
    let Some(current) = state.enrichments.get(region) else {
        return Err(crate::error::LawsError::Service {
            code: "ResourceNotFoundException",
            status: 404,
            message: "The resource tags for telemetry feature has not been started in this \
                      account and Region."
                .to_string(),
        });
    };
    let mut body = json!({
        "Status": if current.running { STATUS_RUNNING } else { STATUS_STOPPED },
    });
    if current.running {
        if let Some(arn) = current.managed_view_arn.as_deref() {
            body["AwsResourceExplorerManagedViewArn"] = json!(arn);
        }
    }
    Ok((axum::http::StatusCode::OK, body))
}

/// The view's ARN, in the shape Resource Explorer gives a managed view.
pub(crate) fn managed_view_arn(region: &str) -> String {
    format!(
        "arn:aws:resource-explorer-2:{region}:{}:view/{MANAGED_VIEW_NAME}/{}",
        account_id(),
        managed_view_id(region)
    )
}

/// A stable per-region view id. Real managed views get a generated UUID; this
/// derives one so a restart reads the same ARN back.
fn managed_view_id(region: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in region.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let hex = format!("{hash:016x}");
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[0..4],
        &hex[4..16]
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const REGION: &str = "us-east-1";

    fn state() -> ObservabilityAdminState {
        ObservabilityAdminState::new(&None)
    }

    #[test]
    fn get_before_start_is_resource_not_found() {
        let err = get(&state(), REGION).unwrap_err();
        match err {
            crate::error::LawsError::Service { code, status, .. } => {
                assert_eq!(code, "ResourceNotFoundException");
                assert_eq!(status, 404);
            }
            other => panic!("expected a service error, got {other:?}"),
        }
    }

    #[test]
    fn start_answers_accepted_running_and_the_managed_view() {
        let (status, body) = start(&state(), REGION).unwrap();
        assert_eq!(status, axum::http::StatusCode::ACCEPTED);
        assert_eq!(body["Status"], STATUS_RUNNING);
        let arn = body["AwsResourceExplorerManagedViewArn"]
            .as_str()
            .expect("the start response carries the view's ARN");
        assert!(arn.starts_with("arn:aws:resource-explorer-2:us-east-1:"));
        assert!(arn.contains(MANAGED_VIEW_NAME));
    }

    #[test]
    fn starting_twice_keeps_one_view() {
        let state = state();
        let (_, first) = start(&state, REGION).unwrap();
        let (_, second) = start(&state, REGION).unwrap();
        assert_eq!(
            first["AwsResourceExplorerManagedViewArn"],
            second["AwsResourceExplorerManagedViewArn"]
        );
    }

    #[test]
    fn get_after_start_is_running_with_the_view() {
        let state = state();
        let (_, started) = start(&state, REGION).unwrap();
        let (status, body) = get(&state, REGION).unwrap();
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(body["Status"], STATUS_RUNNING);
        assert_eq!(
            body["AwsResourceExplorerManagedViewArn"],
            started["AwsResourceExplorerManagedViewArn"]
        );
    }

    #[test]
    fn stop_answers_accepted_stopped_without_the_view() {
        let state = state();
        start(&state, REGION).unwrap();
        let (status, body) = stop(&state, REGION).unwrap();
        assert_eq!(status, axum::http::StatusCode::ACCEPTED);
        assert_eq!(body["Status"], STATUS_STOPPED);
        assert!(body.get("AwsResourceExplorerManagedViewArn").is_none());
    }

    #[test]
    fn get_after_stop_is_stopped() {
        let state = state();
        start(&state, REGION).unwrap();
        stop(&state, REGION).unwrap();
        let (_, body) = get(&state, REGION).unwrap();
        assert_eq!(body["Status"], STATUS_STOPPED);
        assert!(body.get("AwsResourceExplorerManagedViewArn").is_none());
    }

    #[test]
    fn stopping_never_started_is_stopped_and_not_found_after() {
        let state = state();
        let (status, body) = stop(&state, REGION).unwrap();
        assert_eq!(status, axum::http::StatusCode::ACCEPTED);
        assert_eq!(body["Status"], STATUS_STOPPED);
        assert!(get(&state, REGION).is_err());
    }

    #[test]
    fn restarting_after_stop_reads_the_same_view_back() {
        let state = state();
        let (_, first) = start(&state, REGION).unwrap();
        stop(&state, REGION).unwrap();
        let (_, second) = start(&state, REGION).unwrap();
        assert_eq!(
            first["AwsResourceExplorerManagedViewArn"],
            second["AwsResourceExplorerManagedViewArn"]
        );
    }

    #[test]
    fn each_region_has_its_own_feature() {
        let state = state();
        start(&state, "us-east-1").unwrap();
        assert!(get(&state, "eu-west-1").is_err());
        let (_, body) = get(&state, "us-east-1").unwrap();
        assert_eq!(body["Status"], STATUS_RUNNING);
    }

    #[test]
    fn managed_view_id_is_stable_and_region_specific() {
        assert_eq!(managed_view_id(REGION), managed_view_id(REGION));
        assert_ne!(managed_view_id("us-east-1"), managed_view_id("eu-west-1"));
        let id = managed_view_id(REGION);
        assert_eq!(id.len(), 8 + 1 + 4 + 1 + 4 + 1 + 4 + 1 + 12);
    }
}
