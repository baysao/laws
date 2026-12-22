//! AWS Budgets settings. Spending is always zero and no notification is sent.

use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use chrono::{Datelike, TimeZone, Utc};
use http::StatusCode;
use serde_json::{json, Value};

use crate::config::account_id;
use crate::error::LawsError;
use crate::persistence::PersistedDashMap;
use crate::protocol::tags::{self, Tags};

/// 2087-06-15, the end date AWS uses for a budget without one.
const NO_END: i64 = 3_706_473_600;

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub struct Budget {
    /// The budget as it was sent, plus the defaults.
    pub budget: Value,
    pub notifications: Vec<Notification>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Notification {
    pub notification: Value,
    pub subscribers: Vec<Value>,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct BudgetsState {
    pub budgets: PersistedDashMap<Budget>,
    /// Tags by budget ARN.
    pub tags: PersistedDashMap<Tags>,
}

impl BudgetsState {
    pub fn new(db: &Option<Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            budgets: PersistedDashMap::new("budgets_definitions", db),
            tags: PersistedDashMap::new("budgets_tags", db),
        }
    }
}

// ---------------------------------------------------------------------------
// Request handler
// ---------------------------------------------------------------------------

pub async fn handle_request(state: &BudgetsState, target: &str, payload: &Value) -> Response {
    let action = target
        .strip_prefix("AWSBudgetServiceGateway.")
        .unwrap_or(target);
    match dispatch(state, action, payload) {
        Ok(body) => (
            StatusCode::OK,
            [("Content-Type", "application/x-amz-json-1.1")],
            body.to_string(),
        )
            .into_response(),
        Err(e) => e
            .named(
                ("NotFoundException", 400),
                ("DuplicateRecordException", 400),
            )
            .into_response(),
    }
}

/// Changes read a record, edit a copy, and store it, so they take turns.
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn dispatch(state: &BudgetsState, action: &str, payload: &Value) -> Result<Value, LawsError> {
    let _turn = crate::persistence::take_turn(&TURN);
    match action {
        "CreateBudget" => create_budget(state, payload),
        "UpdateBudget" => update_budget(state, payload),
        "DeleteBudget" => {
            let name = budget_name(payload)?;
            find(state, name)?;
            state.budgets.remove(name);
            state.tags.remove(&arn(name));
            Ok(json!({}))
        }
        "DescribeBudget" => {
            let budget = find(state, budget_name(payload)?)?;
            Ok(json!({ "Budget": budget.budget }))
        }
        "DescribeBudgets" => {
            let budgets: Vec<Value> = state.budgets.iter().map(|e| e.budget.clone()).collect();
            Ok(json!({ "Budgets": budgets }))
        }
        "CreateNotification" => create_notification(state, payload),
        "DeleteNotification" => {
            let (mut budget, at) = notification(state, payload)?;
            budget.notifications.remove(at);
            save(state, payload, budget)
        }
        "DescribeNotificationsForBudget" => {
            let budget = find(state, budget_name(payload)?)?;
            let list: Vec<&Value> = budget
                .notifications
                .iter()
                .map(|n| &n.notification)
                .collect();
            Ok(json!({ "Notifications": list }))
        }
        "DescribeSubscribersForNotification" => {
            let (budget, at) = notification(state, payload)?;
            Ok(json!({ "Subscribers": budget.notifications[at].subscribers }))
        }
        "CreateSubscriber" => {
            let (mut budget, at) = notification(state, payload)?;
            budget.notifications[at]
                .subscribers
                .push(payload["Subscriber"].clone());
            save(state, payload, budget)
        }
        "DeleteSubscriber" => {
            let (mut budget, at) = notification(state, payload)?;
            budget.notifications[at]
                .subscribers
                .retain(|s| *s != payload["Subscriber"]);
            save(state, payload, budget)
        }
        "TagResource" => {
            let new = tags::from_list(&payload["ResourceTags"]);
            tags::add(&state.tags, text(payload, "ResourceARN")?, new);
            Ok(json!({}))
        }
        "UntagResource" => {
            let keys = tags::names(&payload["ResourceTagKeys"]);
            tags::remove(&state.tags, text(payload, "ResourceARN")?, &keys);
            Ok(json!({}))
        }
        "ListTagsForResource" => {
            let found = tags::get(&state.tags, text(payload, "ResourceARN")?);
            Ok(json!({ "ResourceTags": tags::to_list(&found) }))
        }
        _ => Err(LawsError::InvalidRequest(format!(
            "Unknown action: {action}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn text<'a>(payload: &'a Value, name: &str) -> Result<&'a str, LawsError> {
    payload[name]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest(format!("{name} is required")))
}

fn budget_name(payload: &Value) -> Result<&str, LawsError> {
    text(payload, "BudgetName")
}

fn arn(name: &str) -> String {
    format!("arn:aws:budgets::{}:budget/{name}", account_id())
}

fn find(state: &BudgetsState, name: &str) -> Result<Budget, LawsError> {
    state
        .budgets
        .get(name)
        .map(|b| b.value().clone())
        .ok_or_else(|| LawsError::NotFound(format!("Unable to get budget: {name}")))
}

fn save(state: &BudgetsState, payload: &Value, budget: Budget) -> Result<Value, LawsError> {
    state
        .budgets
        .insert(budget_name(payload)?.to_string(), budget);
    Ok(json!({}))
}

/// Notifications have no ID. These members together tell them apart.
fn same(a: &Value, b: &Value) -> bool {
    let kind = |n: &Value| {
        n["ThresholdType"]
            .as_str()
            .unwrap_or("PERCENTAGE")
            .to_string()
    };
    a["NotificationType"] == b["NotificationType"]
        && a["ComparisonOperator"] == b["ComparisonOperator"]
        && a["Threshold"].as_f64() == b["Threshold"].as_f64()
        && kind(a) == kind(b)
}

/// The budget, and the position of the notification that the request names.
fn notification(state: &BudgetsState, payload: &Value) -> Result<(Budget, usize), LawsError> {
    let budget = find(state, budget_name(payload)?)?;
    let at = budget
        .notifications
        .iter()
        .position(|n| same(&n.notification, &payload["Notification"]))
        .ok_or_else(|| LawsError::NotFound("Unable to get notification".to_string()))?;
    Ok((budget, at))
}

fn with_defaults(mut budget: Value) -> Value {
    let now = Utc::now();
    if budget["TimePeriod"]["Start"].is_null() {
        let month = Utc.with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0);
        budget["TimePeriod"]["Start"] = json!(month.single().unwrap_or(now).timestamp());
    }
    if budget["TimePeriod"]["End"].is_null() {
        budget["TimePeriod"]["End"] = json!(NO_END);
    }
    let unit = budget["BudgetLimit"]["Unit"].as_str().unwrap_or("USD");
    budget["CalculatedSpend"] = json!({ "ActualSpend": { "Amount": "0", "Unit": unit } });
    budget["LastUpdatedTime"] = json!(now.timestamp());
    budget
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn create_budget(state: &BudgetsState, payload: &Value) -> Result<Value, LawsError> {
    let name = budget_name(&payload["Budget"])?;
    if state.budgets.contains_key(name) {
        return Err(LawsError::AlreadyExists(format!(
            "The budget {name} already exists"
        )));
    }
    let notifications = payload["NotificationsWithSubscribers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(to_notification)
        .collect();
    state.budgets.insert(
        name.to_string(),
        Budget {
            budget: with_defaults(payload["Budget"].clone()),
            notifications,
        },
    );
    let new = tags::from_list(&payload["ResourceTags"]);
    tags::add(&state.tags, &arn(name), new);
    Ok(json!({}))
}

fn update_budget(state: &BudgetsState, payload: &Value) -> Result<Value, LawsError> {
    let name = budget_name(&payload["NewBudget"])?;
    let mut budget = find(state, name)?;
    budget.budget = with_defaults(payload["NewBudget"].clone());
    state.budgets.insert(name.to_string(), budget);
    Ok(json!({}))
}

fn to_notification(sent: &Value) -> Notification {
    Notification {
        notification: sent["Notification"].clone(),
        subscribers: sent["Subscribers"].as_array().cloned().unwrap_or_default(),
    }
}

fn create_notification(state: &BudgetsState, payload: &Value) -> Result<Value, LawsError> {
    let mut budget = find(state, budget_name(payload)?)?;
    let new = to_notification(payload);
    if budget
        .notifications
        .iter()
        .any(|n| same(&n.notification, &new.notification))
    {
        return Err(LawsError::AlreadyExists(
            "The notification already exists".to_string(),
        ));
    }
    budget.notifications.push(new);
    save(state, payload, budget)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscribers_belong_to_one_notification() {
        let state = BudgetsState::default();
        dispatch(
            &state,
            "CreateBudget",
            &json!({"Budget": {"BudgetName": "b", "BudgetType": "COST"}}),
        )
        .unwrap();
        let notify = |threshold: f64| {
            json!({"BudgetName": "b",
                   "Notification": {"NotificationType": "ACTUAL", "Threshold": threshold,
                                    "ComparisonOperator": "GREATER_THAN"},
                   "Subscribers": [{"SubscriptionType": "EMAIL", "Address": format!("{threshold}@example.com")}]})
        };
        for threshold in [50.0, 80.0] {
            dispatch(&state, "CreateNotification", &notify(threshold)).unwrap();
        }
        assert!(dispatch(&state, "CreateNotification", &notify(80.0)).is_err());
        let found = dispatch(&state, "DescribeSubscribersForNotification", &notify(80.0)).unwrap();
        assert_eq!(found["Subscribers"][0]["Address"], "80@example.com");
    }
}
