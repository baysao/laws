//! SNS topics and subscriptions. Messages are accepted but not delivered, so
//! an email subscription stays "pending confirmation".

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Uri};
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use quick_xml::escape::escape;

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::persistence::PersistedDashMap;
use crate::protocol::query::{parse_query_request, xml_error_response, xml_response};
use crate::protocol::tags::{self, Tags};
use crate::storage::mem::MemoryStore;

type Params = HashMap<String, String>;
type Attributes = BTreeMap<String, String>;

// ---------------------------------------------------------------------------
// Domain types
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct SnsTopic {
    pub arn: String,
    pub name: String,
    #[serde(default)]
    pub attributes: Attributes,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct SnsSubscription {
    pub arn: String,
    pub topic_arn: String,
    pub protocol: String,
    pub endpoint: String,
    #[serde(default)]
    pub attributes: Attributes,
}

impl SnsSubscription {
    /// These endpoints must confirm first, and laws cannot reach them.
    fn is_pending(&self) -> bool {
        matches!(
            self.protocol.as_str(),
            "email" | "email-json" | "http" | "https"
        )
    }
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct SnsState {
    pub topics: MemoryStore<SnsTopic>,
    pub subscriptions: MemoryStore<SnsSubscription>,
    /// Tags by topic ARN.
    pub tags: Arc<PersistedDashMap<Tags>>,
}

impl SnsState {
    pub fn new(db: &Option<std::sync::Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            topics: MemoryStore::new_with_db("sns_topics", db),
            subscriptions: MemoryStore::new_with_db("sns_subscriptions", db),
            tags: Arc::new(PersistedDashMap::new("sns_tags", db)),
        }
    }

    fn topic(&self, arn: &str) -> Result<SnsTopic, LawsError> {
        self.topics
            .get(arn)
            .ok_or_else(|| LawsError::NotFound(format!("Topic {arn} not found")))
    }

    fn subscription(&self, arn: &str) -> Result<SnsSubscription, LawsError> {
        self.subscriptions
            .get(arn)
            .ok_or_else(|| LawsError::NotFound(format!("Subscription {arn} not found")))
    }

    fn subscriptions_of(&self, topic_arn: &str) -> Vec<SnsSubscription> {
        let mut subs = self.subscriptions.list_values();
        subs.retain(|s| s.topic_arn == topic_arn);
        subs
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<SnsState>) -> Router {
    Router::new().route("/", post(handle_sns)).with_state(state)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn topic_arn(name: &str) -> String {
    format!("arn:aws:sns:{}:{}:{name}", region(), account_id())
}

fn subscription_arn(topic_name: &str, id: &str) -> String {
    format!(
        "arn:aws:sns:{}:{}:{topic_name}:{id}",
        region(),
        account_id()
    )
}

fn required<'a>(params: &'a Params, name: &str) -> Result<&'a str, LawsError> {
    params
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| LawsError::Service {
            code: "InvalidParameter",
            status: 400,
            message: format!("Missing {name}"),
        })
}

/// Reads `Attributes.entry.N.key` and `.value`.
fn attributes(params: &Params) -> Attributes {
    (1..)
        .map_while(|n| {
            let key = params.get(&format!("Attributes.entry.{n}.key"))?;
            let value = params.get(&format!("Attributes.entry.{n}.value"));
            Some((key.clone(), value.cloned().unwrap_or_default()))
        })
        .filter(|(_, value)| !value.is_empty())
        .collect()
}

/// An empty value sets an attribute back to its default.
fn set_attribute(attributes: &mut Attributes, params: &Params) -> Result<(), LawsError> {
    let name = required(params, "AttributeName")?;
    match params.get("AttributeValue").filter(|v| !v.is_empty()) {
        Some(value) => attributes.insert(name.to_string(), value.clone()),
        None => attributes.remove(name),
    };
    Ok(())
}

fn attributes_xml(attributes: &Attributes) -> String {
    let entries: String = attributes
        .iter()
        .map(|(key, value)| {
            format!(
                "<entry><key>{}</key><value>{}</value></entry>",
                escape(key.as_str()),
                escape(value.as_str())
            )
        })
        .collect();
    format!("<Attributes>{entries}</Attributes>")
}

/// The policy that a topic has until its owner sets another one.
fn default_policy(topic: &SnsTopic) -> String {
    serde_json::json!({
        "Version": "2008-10-17",
        "Id": "__default_policy_ID",
        "Statement": [{
            "Sid": "__default_statement_ID",
            "Effect": "Allow",
            "Principal": { "AWS": "*" },
            "Action": [
                "SNS:GetTopicAttributes",
                "SNS:SetTopicAttributes",
                "SNS:AddPermission",
                "SNS:RemovePermission",
                "SNS:DeleteTopic",
                "SNS:Subscribe",
                "SNS:ListSubscriptionsByTopic",
                "SNS:Publish"
            ],
            "Resource": topic.arn,
            "Condition": { "StringEquals": { "AWS:SourceOwner": account_id() } }
        }]
    })
    .to_string()
}

fn subscriptions_xml(subs: &[SnsSubscription]) -> String {
    let members: String = subs
        .iter()
        .map(|sub| {
            let arn = if sub.is_pending() {
                "PendingConfirmation"
            } else {
                sub.arn.as_str()
            };
            format!(
                "<member><SubscriptionArn>{}</SubscriptionArn><TopicArn>{}</TopicArn>\
                 <Protocol>{}</Protocol><Endpoint>{}</Endpoint><Owner>{}</Owner></member>",
                escape(arn),
                escape(sub.topic_arn.as_str()),
                escape(sub.protocol.as_str()),
                escape(sub.endpoint.as_str()),
                account_id()
            )
        })
        .collect();
    format!("<Subscriptions>{members}</Subscriptions>")
}

// ---------------------------------------------------------------------------
// Dispatch handler
// ---------------------------------------------------------------------------

pub fn handle_request(state: &SnsState, headers: &HeaderMap, body: &Bytes, uri: &Uri) -> Response {
    let result = parse_query_request(uri, headers, body).and_then(|req| {
        dispatch(state, &req.action, &req.params).map(|inner| xml_response(&req.action, &inner))
    });
    result.unwrap_or_else(|e| {
        xml_error_response(&e.named(("NotFound", 404), ("InvalidParameter", 400)))
    })
}

async fn handle_sns(
    State(state): State<Arc<SnsState>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_request(&state, &headers, &body, &uri)
}

/// Changes read a record, edit a copy, and store it, so they take turns.
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Returns the content of the result element.
fn dispatch(state: &SnsState, action: &str, params: &Params) -> Result<String, LawsError> {
    let _turn = crate::persistence::take_turn(&TURN);
    match action {
        "CreateTopic" => create_topic(state, params),
        "DeleteTopic" => delete_topic(state, params),
        "ListTopics" => Ok(list_topics(state)),
        "GetTopicAttributes" => get_topic_attributes(state, params),
        "SetTopicAttributes" => {
            let mut topic = state.topic(required(params, "TopicArn")?)?;
            set_attribute(&mut topic.attributes, params)?;
            state.topics.insert(topic.arn.clone(), topic);
            Ok(String::new())
        }
        "Subscribe" => subscribe(state, params),
        "Unsubscribe" => {
            let arn = required(params, "SubscriptionArn")?;
            state.subscription(arn)?;
            state.subscriptions.remove(arn);
            Ok(String::new())
        }
        "ListSubscriptions" => Ok(subscriptions_xml(&state.subscriptions.list_values())),
        "ListSubscriptionsByTopic" => {
            let topic = state.topic(required(params, "TopicArn")?)?;
            Ok(subscriptions_xml(&state.subscriptions_of(&topic.arn)))
        }
        "GetSubscriptionAttributes" => get_subscription_attributes(state, params),
        "SetSubscriptionAttributes" => {
            let mut sub = state.subscription(required(params, "SubscriptionArn")?)?;
            set_attribute(&mut sub.attributes, params)?;
            state.subscriptions.insert(sub.arn.clone(), sub);
            Ok(String::new())
        }
        "Publish" => publish(state, params),
        "TagResource" => {
            let topic = state.topic(required(params, "ResourceArn")?)?;
            tags::add(&state.tags, &topic.arn, tags::from_params(params));
            Ok(String::new())
        }
        "UntagResource" => {
            let topic = state.topic(required(params, "ResourceArn")?)?;
            let keys: Vec<String> = (1..)
                .map_while(|n| params.get(&format!("TagKeys.member.{n}")).cloned())
                .collect();
            tags::remove(&state.tags, &topic.arn, &keys);
            Ok(String::new())
        }
        "ListTagsForResource" => {
            let topic = state.topic(required(params, "ResourceArn")?)?;
            let members: String = tags::get(&state.tags, &topic.arn)
                .iter()
                .map(|(key, value)| {
                    format!(
                        "<member><Key>{}</Key><Value>{}</Value></member>",
                        escape(key.as_str()),
                        escape(value.as_str())
                    )
                })
                .collect();
            Ok(format!("<Tags>{members}</Tags>"))
        }
        _ => Err(LawsError::InvalidRequest(format!(
            "Unknown action: {action}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn create_topic(state: &SnsState, params: &Params) -> Result<String, LawsError> {
    let name = required(params, "Name")?;
    let arn = topic_arn(name);

    // CreateTopic is idempotent in AWS
    if !state.topics.contains(&arn) {
        let topic = SnsTopic {
            arn: arn.clone(),
            name: name.to_string(),
            attributes: attributes(params),
        };
        state.topics.insert(arn.clone(), topic);
        tags::add(&state.tags, &arn, tags::from_params(params));
    }
    Ok(format!("<TopicArn>{}</TopicArn>", escape(arn.as_str())))
}

/// Deleting a topic that does not exist is not an error in AWS.
fn delete_topic(state: &SnsState, params: &Params) -> Result<String, LawsError> {
    let arn = required(params, "TopicArn")?;
    state.topics.remove(arn);
    state.tags.remove(arn);
    for sub in state.subscriptions_of(arn) {
        state.subscriptions.remove(&sub.arn);
    }
    Ok(String::new())
}

fn list_topics(state: &SnsState) -> String {
    let members: String = state
        .topics
        .list_values()
        .iter()
        .map(|topic| {
            format!(
                "<member><TopicArn>{}</TopicArn></member>",
                escape(topic.arn.as_str())
            )
        })
        .collect();
    format!("<Topics>{members}</Topics>")
}

fn get_topic_attributes(state: &SnsState, params: &Params) -> Result<String, LawsError> {
    let topic = state.topic(required(params, "TopicArn")?)?;
    let subs = state.subscriptions_of(&topic.arn);
    let pending = subs.iter().filter(|s| s.is_pending()).count();

    let mut all = Attributes::from([
        ("Policy".to_string(), default_policy(&topic)),
        ("DisplayName".to_string(), String::new()),
    ]);
    all.extend(topic.attributes);
    for (name, value) in [
        ("TopicArn", topic.arn),
        ("Owner", account_id().to_string()),
        ("SubscriptionsConfirmed", (subs.len() - pending).to_string()),
        ("SubscriptionsPending", pending.to_string()),
        ("SubscriptionsDeleted", "0".to_string()),
    ] {
        all.insert(name.to_string(), value);
    }
    Ok(attributes_xml(&all))
}

fn subscribe(state: &SnsState, params: &Params) -> Result<String, LawsError> {
    let topic = state.topic(required(params, "TopicArn")?)?;
    let protocol = required(params, "Protocol")?;
    let endpoint = required(params, "Endpoint")?;

    let existing = state
        .subscriptions_of(&topic.arn)
        .into_iter()
        .find(|s| s.protocol == protocol && s.endpoint == endpoint);
    let sub = existing.unwrap_or_else(|| {
        let sub = SnsSubscription {
            arn: subscription_arn(&topic.name, &uuid::Uuid::new_v4().to_string()),
            topic_arn: topic.arn.clone(),
            protocol: protocol.to_string(),
            endpoint: endpoint.to_string(),
            attributes: attributes(params),
        };
        state.subscriptions.insert(sub.arn.clone(), sub.clone());
        sub
    });

    let wants_arn = params
        .get("ReturnSubscriptionArn")
        .is_some_and(|v| v == "true");
    let shown = if sub.is_pending() && !wants_arn {
        "pending confirmation"
    } else {
        sub.arn.as_str()
    };
    Ok(format!(
        "<SubscriptionArn>{}</SubscriptionArn>",
        escape(shown)
    ))
}

fn get_subscription_attributes(state: &SnsState, params: &Params) -> Result<String, LawsError> {
    let sub = state.subscription(required(params, "SubscriptionArn")?)?;
    let pending = sub.is_pending();
    let mut all = Attributes::from([("RawMessageDelivery".to_string(), "false".to_string())]);
    all.extend(sub.attributes);
    for (name, value) in [
        ("SubscriptionArn", sub.arn),
        ("TopicArn", sub.topic_arn),
        ("Protocol", sub.protocol),
        ("Endpoint", sub.endpoint),
        ("Owner", account_id().to_string()),
        ("PendingConfirmation", pending.to_string()),
        ("ConfirmationWasAuthenticated", (!pending).to_string()),
    ] {
        all.insert(name.to_string(), value);
    }
    Ok(attributes_xml(&all))
}

fn publish(state: &SnsState, params: &Params) -> Result<String, LawsError> {
    // A message can also go to a phone number or a device
    if let Some(arn) = params.get("TopicArn") {
        state.topic(arn)?;
    }
    required(params, "Message")?;
    Ok(format!("<MessageId>{}</MessageId>", uuid::Uuid::new_v4()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(list: &[(&str, &str)]) -> Params {
        list.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn topic_arn_format() {
        let arn = topic_arn("my-topic");
        assert_eq!(arn, "arn:aws:sns:us-east-1:000000000000:my-topic");
    }

    #[test]
    fn subscription_arn_format() {
        let arn = subscription_arn("my-topic", "abc-123");
        assert_eq!(arn, "arn:aws:sns:us-east-1:000000000000:my-topic:abc-123");
    }

    #[test]
    fn an_email_subscription_waits_for_confirmation() {
        let state = SnsState::new(&None);
        dispatch(&state, "CreateTopic", &params(&[("Name", "t")])).unwrap();
        let arn = topic_arn("t");
        let sent = dispatch(
            &state,
            "Subscribe",
            &params(&[
                ("TopicArn", &arn),
                ("Protocol", "email"),
                ("Endpoint", "a@example.com"),
            ]),
        )
        .unwrap();
        assert!(sent.contains("pending confirmation"));
        let shown = dispatch(&state, "GetTopicAttributes", &params(&[("TopicArn", &arn)]));
        assert!(shown
            .unwrap()
            .contains("<key>SubscriptionsPending</key><value>1</value>"));
    }
}
