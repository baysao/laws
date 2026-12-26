use std::{collections::HashSet, sync::Arc};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, Uri},
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use serde_json::Value;

use super::{rds::RdsState, secretsmanager::SecretsManagerState};
use crate::{error::LawsError, protocol::signed_route::credential_scope};

const ROUTES: [&str; 6] = [
    "/Execute",
    "/ExecuteSql",
    "/BeginTransaction",
    "/BatchExecute",
    "/CommitTransaction",
    "/RollbackTransaction",
];

type Stores = (Arc<RdsState>, Arc<SecretsManagerState>);

pub fn router(rds: Arc<RdsState>, secrets: Arc<SecretsManagerState>) -> Router {
    let mut router = Router::new();
    for path in ROUTES {
        router = router.route(path, post(handle));
    }
    router.with_state((rds, secrets))
}

async fn handle(
    State((rds, secrets)): State<Stores>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region = credential_scope(&headers, uri.query())
        .map(|scope| scope.region)
        .filter(|region| !region.is_empty())
        .unwrap_or_else(|| secrets.region.clone());
    let error = validate(uri.path(), &body, &region, &rds, &secrets);
    let code = error.error_code().to_owned();
    let mut response = error.into_response();
    let fault = if response.status().is_server_error() {
        "Receiver"
    } else {
        "Sender"
    };
    response
        .headers_mut()
        .insert("x-amzn-errortype", HeaderValue::from_str(&code).unwrap());
    response.headers_mut().insert(
        "x-amzn-query-error",
        HeaderValue::from_str(&format!("{code};{fault}")).unwrap(),
    );
    response
}

fn error(code: &'static str, status: u16, message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code,
        status,
        message: message.into(),
    }
}

fn bad(message: impl Into<String>) -> LawsError {
    error("BadRequestException", 400, message)
}

fn text(value: &Value) -> Option<std::borrow::Cow<'_, str>> {
    use std::borrow::Cow;
    match value {
        Value::String(s) => Some(Cow::Borrowed(s)),
        Value::Bool(_) | Value::Number(_) => Some(Cow::Owned(value.to_string())),
        _ => None,
    }
}

fn required<'a>(request: &'a Value, field: &str) -> Result<std::borrow::Cow<'a, str>, LawsError> {
    text(&request[field])
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| bad(format!("{field} is required.")))
}

fn parameters(value: &Value, field: &str) -> Result<(), LawsError> {
    if value.is_null() {
        return Ok(());
    }
    let values = value
        .as_array()
        .ok_or_else(|| bad(format!("{field} must be an array of SqlParameter values.")))?;
    let mut names = HashSet::new();
    for parameter in values {
        if !parameter.is_object() {
            return Err(bad("Each parameter must be a SqlParameter object."));
        }
        let name =
            required(parameter, "name").map_err(|_| bad("Each SqlParameter requires a name."))?;
        if !names.insert(name.clone()) {
            return Err(bad(format!(
                "Duplicate parameter name :{name} in the parameter set."
            )));
        }
    }
    Ok(())
}

fn transaction_not_found(id: &str) -> LawsError {
    error(
        "TransactionNotFoundException",
        404,
        format!("Transaction {id} was not found."),
    )
}

fn validate(
    path: &str,
    body: &[u8],
    region: &str,
    rds: &RdsState,
    secrets: &SecretsManagerState,
) -> LawsError {
    validate_request(path, body, region, rds, secrets).unwrap_err()
}

fn validate_request(
    path: &str,
    body: &[u8],
    region: &str,
    rds: &RdsState,
    secrets: &SecretsManagerState,
) -> Result<(), LawsError> {
    if path == "/ExecuteSql" {
        return Err(bad(
            "ExecuteSql is not supported by this local RDS Data API implementation.",
        ));
    }
    let request: Value = if std::str::from_utf8(body).is_ok_and(|s| s.trim().is_empty()) {
        Value::Null
    } else {
        serde_json::from_slice(body).map_err(|_| bad("Malformed JSON request body."))?
    };
    if matches!(path, "/CommitTransaction" | "/RollbackTransaction") {
        let id = required(&request, "transactionId")?;
        required(&request, "resourceArn")?;
        required(&request, "secretArn")?;
        return Err(transaction_not_found(&id));
    }
    if text(&request["database"]).is_some_and(|s| s.encode_utf16().count() > 64) {
        return Err(bad("database must be at most 64 characters."));
    }
    if path == "/Execute" {
        if text(&request["formatRecordsAs"])
            .is_some_and(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("NONE"))
        {
            return Err(bad(
                "formattedRecords is not supported by this local RDS Data API implementation.",
            ));
        }
        let options = &request["resultSetOptions"];
        if !options.is_null() && !options.as_object().is_some_and(|o| o.is_empty()) {
            return Err(bad(
                "resultSetOptions is not supported by this local RDS Data API implementation.",
            ));
        }
        required(&request, "sql")?;
        parameters(&request["parameters"], "parameters")?;
    } else if path == "/BatchExecute" {
        required(&request, "sql")?;
        let sets = &request["parameterSets"];
        if !sets.is_null() {
            for set in sets
                .as_array()
                .ok_or_else(|| bad("parameterSets must be an array of SqlParameter arrays."))?
            {
                parameters(set, "each entry in parameterSets")?;
            }
        }
    }
    let resource = required(&request, "resourceArn")?;
    let secret_id = required(&request, "secretArn")?;
    if path != "/BeginTransaction" {
        if let Some(id) = text(&request["transactionId"]).filter(|s| !s.trim().is_empty()) {
            return Err(transaction_not_found(&id));
        }
    }
    let resource = resource.as_ref();
    let found = match resource.splitn(7, ':').collect::<Vec<_>>().as_slice() {
        ["arn", _, "rds", arn_region, _, "cluster", id] if *arn_region == region => rds
            .clusters
            .get(*id)
            .is_some_and(|item| item.arn == resource),
        ["arn", _, "rds", arn_region, _, "db", id] if *arn_region == region => rds
            .instances
            .get(*id)
            .is_some_and(|item| item.arn == resource),
        _ => false,
    };
    if !found {
        return Err(bad(format!(
            "resourceArn does not resolve to a local RDS resource: {resource}"
        )));
    }
    let secret = secrets
        .secrets
        .get(&secret_id)
        .or_else(|| {
            secrets
                .secrets
                .list()
                .into_iter()
                .map(|(_, secret)| secret)
                .find(|secret| secret.arn == secret_id)
        })
        .filter(|secret| secret.arn.split(':').nth(3) == Some(region))
        .ok_or_else(|| {
            error(
                "SecretsErrorException",
                400,
                format!("Secret '{secret_id}' not found"),
            )
        })?;
    let invalid = || {
        error(
            "InvalidSecretException",
            400,
            "The secret must contain username and password fields.",
        )
    };
    if secret.secret_string.trim().is_empty() {
        return Err(invalid());
    }
    let credentials: Value = serde_json::from_str(&secret.secret_string).map_err(|_| {
        error(
            "InvalidSecretException",
            400,
            "The secret must contain valid JSON credentials.",
        )
    })?;
    if text(&credentials["username"])
        .or_else(|| text(&credentials["user"]))
        .is_none()
        || text(&credentials["password"]).is_none()
    {
        return Err(invalid());
    }
    Err(error(
        "InternalServerErrorException",
        500,
        "No SQL backend is available in laws.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::StatusCode};
    use serde_json::json;

    #[tokio::test]
    async fn no_execution_path_returns_success() {
        let rds = Arc::new(RdsState::default());
        let secrets = Arc::new(SecretsManagerState::default());
        let resource = "arn:aws:rds:us-east-1:000000000000:cluster:test";
        rds.clusters.insert(
            "test".into(),
            crate::services::rds::DbCluster {
                db_cluster_identifier: "test".into(),
                engine: "aurora-postgresql".into(),
                status: "available".into(),
                arn: resource.into(),
                endpoint: String::new(),
            },
        );
        let secret = "arn:aws:secretsmanager:us-east-1:000000000000:secret:test";
        secrets.secrets.insert(
            "test".into(),
            crate::services::secretsmanager::Secret {
                name: "test".into(),
                arn: secret.into(),
                secret_string: json!({"user":"test","password":"fixture"}).to_string(),
                version_id: String::new(),
                created_date: 0.0,
                last_changed_date: 0.0,
                description: None,
            },
        );
        for path in ROUTES {
            let body = json!({"resourceArn":resource,"secretArn":secret,"sql":"SELECT 1","database":"test"});
            let mut body = body;
            if matches!(path, "/CommitTransaction" | "/RollbackTransaction") {
                body["transactionId"] = json!("never-issued");
            }
            let response = handle(
                State((rds.clone(), secrets.clone())),
                HeaderMap::new(),
                path.parse().unwrap(),
                Bytes::from(body.to_string()),
            )
            .await;
            let (status, code, message) = match path {
                "/ExecuteSql" => (
                    StatusCode::BAD_REQUEST,
                    "BadRequestException",
                    "ExecuteSql is not supported by this local RDS Data API implementation.",
                ),
                "/CommitTransaction" | "/RollbackTransaction" => (
                    StatusCode::NOT_FOUND,
                    "TransactionNotFoundException",
                    "Transaction never-issued was not found.",
                ),
                _ => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerErrorException",
                    "No SQL backend is available in laws.",
                ),
            };
            assert_eq!(response.status(), status, "{path}");
            assert_eq!(response.headers()["x-amzn-errortype"], code);
            let body: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap())
                    .unwrap();
            assert_eq!(body, json!({"__type": code, "message": message}));
        }
    }

    #[test]
    fn request_validation_order() {
        let rds = RdsState::default();
        let secrets = SecretsManagerState::default();
        for (path, body, message) in [
            ("/Execute", "{}", "sql is required."),
            (
                "/Execute",
                r#"{"sql":"SELECT 1"}"#,
                "resourceArn is required.",
            ),
            (
                "/Execute",
                r#"{"sql":"SELECT 1","resourceArn":"unknown"}"#,
                "secretArn is required.",
            ),
            (
                "/Execute",
                r#"{"sql":"SELECT 1","resourceArn":"unknown","secretArn":"missing"}"#,
                "resourceArn does not resolve to a local RDS resource: unknown",
            ),
            (
                "/Execute",
                r#"{"sql":"SELECT 1","parameters":[{"name":"x"},{"name":"x"}]}"#,
                "Duplicate parameter name :x in the parameter set.",
            ),
            (
                "/BatchExecute",
                r#"{"sql":"SELECT 1","parameterSets":{}}"#,
                "parameterSets must be an array of SqlParameter arrays.",
            ),
            ("/BeginTransaction", "{", "Malformed JSON request body."),
        ] {
            let err = validate(path, body.as_bytes(), "us-east-1", &rds, &secrets);
            assert_eq!(err.error_code(), "BadRequestException");
            assert_eq!(err.to_string(), message);
        }
    }
}
