//! `/admin` and `/members`, which Macie, GuardDuty and Security Hub share. The
//! signing scope tells them apart, and `protocol::signed_route` keeps requests
//! signed for S3 away from here.
//!
//! laws has no operation that enables Macie or Security Hub for an account, so
//! members can be created without enabling the service first.

use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, Uri};
use axum::response::Response;
use axum::routing::get;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::persistence::{take_turn, PersistedDashMap, SqliteStore};
use crate::protocol::rest_json;
use crate::protocol::signed_route::credential_scope;
use crate::protocol::tags::{self, Tags};

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Member {
    pub account_id: String,
    pub email: Option<String>,
    pub status: String,
    /// Security Hub members have none.
    #[serde(default)]
    pub tags: Tags,
    pub updated_at: String,
}

#[derive(Default)]
pub struct SecurityAdminState {
    macie: PersistedDashMap<Member>,
    security_hub: PersistedDashMap<Member>,
    turn: Mutex<()>,
}

impl SecurityAdminState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            macie: PersistedDashMap::new("securityadmin_macie_members", db),
            security_hub: PersistedDashMap::new("securityadmin_securityhub_members", db),
            turn: Mutex::default(),
        }
    }
}

type App = State<Arc<SecurityAdminState>>;
type Params = Vec<(String, String)>;
type Reply = Result<Value, LawsError>;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<SecurityAdminState>) -> axum::Router {
    axum::Router::new()
        .route("/_securityadmin/admin", get(admin_h))
        .route(
            "/_securityadmin/members",
            get(list_members_h).post(create_members_h),
        )
        .with_state(state)
}

async fn admin_h(headers: HeaderMap, uri: Uri) -> Response {
    let service = service(&headers, &uri);
    reply(match service.as_str() {
        // No operation makes an account the administrator, so there is none.
        "macie2" | "guardduty" | "" => Ok(json!({ "adminAccounts": [] })),
        _ => Err(unsupported(&Method::GET, "/admin", &service)),
    })
}

async fn create_members_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let service = service(&headers, &uri);
    reply(match service.as_str() {
        "securityhub" => parse(&body).and_then(|request| create_hub_members(&state, &request)),
        "macie2" | "" => parse(&body).and_then(|request| create_macie_member(&state, &request)),
        _ => Err(unsupported(&Method::POST, "/members", &service)),
    })
}

async fn list_members_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<Params>,
) -> Response {
    let service = service(&headers, &uri);
    reply(match service.as_str() {
        "securityhub" => list_hub_members(&state, &params),
        "macie2" | "" => list_macie_members(&state, &params),
        _ => Err(unsupported(&Method::GET, "/members", &service)),
    })
}

/// The service a request is signed for, or an empty string.
fn service(headers: &HeaderMap, uri: &Uri) -> String {
    credential_scope(headers, uri.query()).map_or(String::new(), |scope| scope.service)
}

fn reply(result: Reply) -> Response {
    match result {
        Ok(body) => rest_json::ok(body),
        Err(error) => rest_json::error_response(&error),
    }
}

fn parse(body: &Bytes) -> Reply {
    if body.trim_ascii().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(body).map_err(|_| {
        error(
            "SerializationException",
            400,
            "The request could not be parsed as valid JSON.",
        )
    })
}

fn error(code: &'static str, status: u16, message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code,
        status,
        message: message.into(),
    }
}

fn unsupported(method: &Method, path: &str, service: &str) -> LawsError {
    error(
        "UnknownOperationException",
        400,
        format!("{method} {path} is not supported for {service}."),
    )
}

/// Macie's error.
fn validation(message: &str) -> LawsError {
    error("ValidationException", 400, message)
}

/// Security Hub's error.
fn invalid(message: &str) -> LawsError {
    error("InvalidInputException", 400, message)
}

// ---------------------------------------------------------------------------
// Macie
// ---------------------------------------------------------------------------

fn create_macie_member(state: &SecurityAdminState, request: &Value) -> Reply {
    let account = &request["account"];
    if !account.is_object() {
        return Err(validation("account is required."));
    }
    let given_tags = &request["tags"];
    if !given_tags.is_null() && !given_tags.is_object() {
        return Err(validation("tags must be an object."));
    }
    let id = account["accountId"]
        .as_str()
        .filter(|id| is_account_id(id))
        .ok_or_else(|| validation("accountId must be a 12 digit account ID."))?;
    if id == account_id() {
        return Err(validation(
            "accountId must identify a different AWS account.",
        ));
    }
    let email = account["email"]
        .as_str()
        .filter(|email| {
            !email.trim().is_empty()
                && email.chars().count() <= 320
                && email.find('@').is_some_and(|at| at > 0)
                && !email.ends_with('@')
        })
        .ok_or_else(|| validation("email must be a valid email address."))?;
    check_tags(given_tags)?;

    let _turn = take_turn(&state.turn);
    let key = key(id);
    if state.macie.contains_key(&key) {
        return Err(error(
            "ConflictException",
            409,
            "The account is already associated with this Macie administrator account.",
        ));
    }
    state.macie.insert(
        key,
        Member {
            account_id: id.to_string(),
            email: Some(email.to_string()),
            status: "Created".to_string(),
            tags: tags::from_map(given_tags),
            updated_at: now(),
        },
    );
    Ok(json!({ "arn": macie_arn(id) }))
}

fn check_tags(given: &Value) -> Result<(), LawsError> {
    let Some(given) = given.as_object() else {
        return Ok(());
    };
    if given.len() > 50 {
        return Err(validation("A member can have at most 50 tags."));
    }
    let fits = |text: &str, max: usize| text.chars().count() <= max;
    let valid = given
        .iter()
        .all(|(key, value)| fits(key, 128) && value.as_str().is_some_and(|value| fits(value, 256)));
    if valid {
        Ok(())
    } else {
        Err(validation(
            "Tag keys can be at most 128 characters and values at most 256 characters.",
        ))
    }
}

fn list_macie_members(state: &SecurityAdminState, params: &Params) -> Reply {
    let limit = match param(params, "maxResults") {
        None => 25,
        Some(value) => value
            .parse()
            .ok()
            .filter(|n| (1..=25).contains(n))
            .ok_or_else(|| validation("maxResults must be between 1 and 25."))?,
    };
    let associated = flag(params, "onlyAssociated")
        .ok_or_else(|| validation("onlyAssociated must be true or false."))?;
    let mut members = sorted(&state.macie);
    if associated {
        members.retain(|member| matches!(member.status.as_str(), "Enabled" | "Paused"));
    }
    let start = match param(params, "nextToken") {
        None => 0,
        Some(token) => decode(&URL_SAFE_NO_PAD, token.trim_end_matches('='))
            .and_then(|offset| offset.parse::<usize>().ok())
            .filter(|offset| *offset <= members.len())
            .ok_or_else(|| validation("nextToken is invalid."))?,
    };
    let end = members.len().min(start + limit);
    let page: Vec<Value> = members[start..end].iter().map(macie_json).collect();
    let mut response = json!({ "members": page });
    if end < members.len() {
        response["nextToken"] = json!(URL_SAFE_NO_PAD.encode(end.to_string()));
    }
    Ok(response)
}

fn macie_json(member: &Member) -> Value {
    json!({
        "accountId": member.account_id,
        "administratorAccountId": account_id(),
        "masterAccountId": account_id(),
        "arn": macie_arn(&member.account_id),
        "email": member.email,
        "relationshipStatus": member.status,
        "tags": member.tags,
        "updatedAt": member.updated_at,
    })
}

fn macie_arn(id: &str) -> String {
    format!("arn:aws:macie2:{}:{}:member/{id}", region(), account_id())
}

// ---------------------------------------------------------------------------
// Security Hub
// ---------------------------------------------------------------------------

fn create_hub_members(state: &SecurityAdminState, request: &Value) -> Reply {
    let details = request["AccountDetails"]
        .as_array()
        .filter(|details| (1..=50).contains(&details.len()))
        .ok_or_else(|| invalid("AccountDetails must hold 1 to 50 accounts."))?;
    // Every entry is checked before any is stored, so a malformed one does not
    // leave a half-applied batch.
    let mut accounts = Vec::new();
    for detail in details {
        let id = detail["AccountId"]
            .as_str()
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| invalid("AccountId is required."))?;
        let email = detail["Email"].as_str();
        if email.is_some_and(|email| email.trim().is_empty()) {
            return Err(invalid("Email must contain a non-whitespace character."));
        }
        accounts.push((id, email));
    }

    let _turn = take_turn(&state.turn);
    let mut unprocessed = Vec::new();
    for (id, email) in accounts {
        let problem = if !is_account_id(id) {
            Some("Invalid account ID.")
        } else if id == account_id() {
            Some("The administrator account cannot be added as a member account.")
        } else {
            None
        };
        if let Some(problem) = problem {
            unprocessed.push(json!({ "AccountId": id, "ProcessingResult": problem }));
            continue;
        }
        let key = key(id);
        if !state.security_hub.contains_key(&key) {
            state.security_hub.insert(
                key,
                Member {
                    account_id: id.to_string(),
                    email: email.map(String::from),
                    status: "Created".to_string(),
                    tags: Tags::new(),
                    updated_at: now(),
                },
            );
        }
    }
    Ok(json!({ "UnprocessedAccounts": unprocessed }))
}

fn list_hub_members(state: &SecurityAdminState, params: &Params) -> Reply {
    let associated = flag(params, "OnlyAssociated")
        .ok_or_else(|| invalid("OnlyAssociated must be true or false."))?;
    let limit = match param(params, "MaxResults").filter(|value| !value.trim().is_empty()) {
        None => 50,
        Some(value) => {
            let number: i32 = value
                .parse()
                .map_err(|_| invalid("maxResults must be an integer."))?;
            usize::try_from(number)
                .ok()
                .filter(|n| (1..=50).contains(n))
                .ok_or_else(|| invalid("MaxResults must be between 1 and 50."))?
        }
    };
    let mut members = sorted(&state.security_hub);
    if associated {
        members.retain(|member| member.status == "Enabled");
    }
    // The token names the last account of the page before.
    if let Some(token) = param(params, "NextToken").filter(|token| !token.is_empty()) {
        let after = decode(&STANDARD, token).ok_or_else(|| invalid("Invalid NextToken."))?;
        members.retain(|member| member.account_id > after);
    }
    let more = members.len() > limit;
    members.truncate(limit);
    let mut response = json!({ "Members": members.iter().map(hub_json).collect::<Vec<_>>() });
    if let Some(last) = members.last().filter(|_| more) {
        response["NextToken"] = json!(STANDARD.encode(&last.account_id));
    }
    Ok(response)
}

fn hub_json(member: &Member) -> Value {
    let mut node = json!({
        "AccountId": member.account_id,
        "MasterId": account_id(),
        "AdministratorId": account_id(),
        "MemberStatus": member.status,
        "UpdatedAt": member.updated_at,
    });
    if let Some(email) = &member.email {
        node["Email"] = json!(email);
    }
    node
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn key(id: &str) -> String {
    format!("{}::{id}", region())
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn is_account_id(id: &str) -> bool {
    id.len() == 12 && id.bytes().all(|b| b.is_ascii_digit())
}

fn sorted(store: &PersistedDashMap<Member>) -> Vec<Member> {
    let mut members: Vec<Member> = store.iter().map(|entry| entry.value().clone()).collect();
    members.sort_by(|a, b| a.account_id.cmp(&b.account_id));
    members
}

fn param<'a>(params: &'a Params, name: &str) -> Option<&'a str> {
    let found = params.iter().find(|(key, _)| key == name);
    found.map(|(_, value)| value.as_str())
}

/// A true or false parameter that defaults to true. `None` when it is neither.
fn flag(params: &Params, name: &str) -> Option<bool> {
    param(params, name).map_or(Some(true), |value| value.to_ascii_lowercase().parse().ok())
}

fn decode(engine: &impl Engine, token: &str) -> Option<String> {
    String::from_utf8(engine.decode(token).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OTHER: &str = "111122223333";

    fn params(pairs: &[(&str, &str)]) -> Params {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    fn macie_request(id: &str) -> Value {
        json!({ "account": { "accountId": id, "email": "a@example.com" }, "tags": { "k": "v" } })
    }

    #[track_caller]
    fn refused(result: Reply, code: &str, message: &str) {
        let error = result.unwrap_err();
        assert_eq!(
            (error.error_code(), error.to_string().as_str()),
            (code, message)
        );
    }

    #[test]
    fn macie_member_is_created_once_and_listed() {
        let state = SecurityAdminState::default();
        let created = create_macie_member(&state, &macie_request(OTHER)).unwrap();
        refused(
            create_macie_member(&state, &macie_request(OTHER)),
            "ConflictException",
            "The account is already associated with this Macie administrator account.",
        );
        // A member that has not accepted yet is not associated.
        let listed = list_macie_members(&state, &params(&[])).unwrap();
        assert_eq!(listed["members"], json!([]));
        let listed = list_macie_members(&state, &params(&[("onlyAssociated", "false")])).unwrap();
        assert_eq!(listed["members"][0]["arn"], created["arn"]);
        assert_eq!(listed["members"][0]["relationshipStatus"], "Created");
        assert_eq!(listed["members"][0]["tags"], json!({ "k": "v" }));
    }

    #[test]
    fn macie_member_is_validated() {
        let state = SecurityAdminState::default();
        let cases = [
            (json!({}), "account is required."),
            (
                macie_request("12"),
                "accountId must be a 12 digit account ID.",
            ),
            (
                macie_request(account_id()),
                "accountId must identify a different AWS account.",
            ),
            (
                json!({ "account": { "accountId": OTHER, "email": "@" } }),
                "email must be a valid email address.",
            ),
            (
                json!({ "account": { "accountId": OTHER, "email": "a@b" }, "tags": [] }),
                "tags must be an object.",
            ),
        ];
        for (request, message) in cases {
            refused(
                create_macie_member(&state, &request),
                "ValidationException",
                message,
            );
        }
        assert!(state.macie.is_empty());
    }

    #[test]
    fn macie_members_are_paged() {
        let state = SecurityAdminState::default();
        for id in ["111111111111", "222222222222", "333333333333"] {
            create_macie_member(&state, &macie_request(id)).unwrap();
        }
        let all = ("onlyAssociated", "false");
        let first = list_macie_members(&state, &params(&[all, ("maxResults", "2")])).unwrap();
        assert_eq!(first["members"].as_array().unwrap().len(), 2);
        let token = first["nextToken"].as_str().unwrap();
        let second = list_macie_members(&state, &params(&[all, ("nextToken", token)])).unwrap();
        assert_eq!(second["members"][0]["accountId"], "333333333333");
        assert!(second.get("nextToken").is_none());
        refused(
            list_macie_members(&state, &params(&[("nextToken", "OTk")])),
            "ValidationException",
            "nextToken is invalid.",
        );
    }

    #[test]
    fn hub_reports_the_accounts_it_cannot_add() {
        let state = SecurityAdminState::default();
        let created = create_hub_members(
            &state,
            &json!({ "AccountDetails": [
                { "AccountId": OTHER, "Email": "a@example.com" },
                { "AccountId": "12" },
                { "AccountId": account_id() },
            ]}),
        )
        .unwrap();
        assert_eq!(
            created["UnprocessedAccounts"],
            json!([
                { "AccountId": "12", "ProcessingResult": "Invalid account ID." },
                { "AccountId": account_id(),
                  "ProcessingResult":
                      "The administrator account cannot be added as a member account." },
            ])
        );
        let listed = list_hub_members(&state, &params(&[("OnlyAssociated", "false")])).unwrap();
        assert_eq!(listed["Members"].as_array().unwrap().len(), 1);
        assert_eq!(listed["Members"][0]["MemberStatus"], "Created");
        assert_eq!(
            list_hub_members(&state, &params(&[])).unwrap()["Members"],
            json!([])
        );
    }

    #[test]
    fn hub_checks_the_whole_batch_before_storing_any() {
        let state = SecurityAdminState::default();
        refused(
            create_hub_members(
                &state,
                &json!({ "AccountDetails": [{ "AccountId": OTHER }, { "Email": "a@b" }] }),
            ),
            "InvalidInputException",
            "AccountId is required.",
        );
        assert!(state.security_hub.is_empty());
        refused(
            create_hub_members(&state, &json!({ "AccountDetails": [] })),
            "InvalidInputException",
            "AccountDetails must hold 1 to 50 accounts.",
        );
    }

    #[tokio::test]
    async fn scope_picks_the_service() {
        use crate::protocol::signed_route;
        let ask = |service: Option<&'static str>| async move {
            let app = axum::Router::new()
                .fallback_service(router(Arc::default()))
                .layer(axum::middleware::from_fn(signed_route::rewrite));
            signed_route::send(app, "GET", "/members", service, "").await
        };
        assert_eq!(
            ask(Some("securityhub")).await,
            (200, r#"{"Members":[]}"#.to_string())
        );
        for service in [Some("macie2"), None] {
            assert_eq!(ask(service).await, (200, r#"{"members":[]}"#.to_string()));
        }
        let (status, body) = ask(Some("ec2")).await;
        assert_eq!(status, 400);
        assert!(body.contains("UnknownOperationException"), "{body}");
        assert!(
            body.contains("GET /members is not supported for ec2."),
            "{body}"
        );
    }
}
