//! S3 with versions, Object Lock, bucket settings and `Deny` bucket policies.
//!
//! Not supported, and refused with `NotImplemented` instead of being treated
//! as another request: multipart uploads, server-side copies and rarely used
//! settings.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::Router;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use md5::{Digest, Md5};
use quick_xml::escape::{escape, unescape};

use super::s3_policy::{self, Context};
use crate::protocol::tags::Tags;
use crate::storage::mem::MemoryStore;

const XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>"#;
const NS: &str = r#"xmlns="http://s3.amazonaws.com/doc/2006-03-01/""#;
const ENABLED: &str = "Enabled";
const COMPLIANCE: &str = "COMPLIANCE";
const GOVERNANCE: &str = "GOVERNANCE";

type Params = HashMap<String, String>;
type Reply = Result<Response, S3Error>;

// ---------------------------------------------------------------------------
// Domain types
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Default)]
pub struct S3Bucket {
    pub name: String,
    pub creation_date: String,
    #[serde(default)]
    pub region: String,
    /// "Enabled", "Suspended", or `None` if versioning was never set.
    #[serde(default)]
    pub versioning: Option<String>,
    #[serde(default)]
    pub object_lock: bool,
    /// Other settings by query parameter name, stored as they were sent.
    #[serde(default)]
    pub settings: HashMap<String, String>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Default)]
pub struct S3Object {
    pub key: String,
    pub body: Vec<u8>,
    pub content_type: String,
    pub etag: String,
    pub last_modified: String,
    pub size: usize,
    /// `None` is the "null" version of a bucket without versioning.
    #[serde(default)]
    pub version_id: Option<String>,
    #[serde(default)]
    pub delete_marker: bool,
    #[serde(default)]
    pub lock_mode: Option<String>,
    #[serde(default)]
    pub retain_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub legal_hold: bool,
    #[serde(default)]
    pub tagging: Option<String>,
    /// Response headers: user metadata, checksums, encryption.
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

impl S3Object {
    fn version(&self) -> &str {
        self.version_id.as_deref().unwrap_or("null")
    }

    fn retained(&self) -> bool {
        self.retain_until.is_some_and(|t| t > Utc::now())
    }

    /// Why this version cannot be deleted, if it cannot.
    fn protection(&self, bypass_governance: bool) -> Option<&'static str> {
        if self.legal_hold {
            Some("a legal hold")
        } else if !self.retained() {
            None
        } else if self.lock_mode.as_deref() == Some(GOVERNANCE) {
            (!bypass_governance).then_some("a governance lock")
        } else {
            Some("a compliance lock")
        }
    }
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct S3State {
    pub buckets: MemoryStore<S3Bucket>,
    /// All versions of each "bucket/key", oldest first.
    versions: MemoryStore<Vec<S3Object>>,
    /// Held while a request checks and then changes a bucket or an object.
    changes: Arc<Mutex<()>>,
}

impl S3State {
    pub fn new(db: &Option<Arc<crate::persistence::SqliteStore>>) -> Self {
        let versions = MemoryStore::new_with_db("s3_object_versions", db);
        // Databases from before versions were supported
        let old: MemoryStore<S3Object> = MemoryStore::new_with_db("s3_objects", db);
        for (key, object) in old.list() {
            if !versions.contains(&key) {
                versions.insert(key.clone(), vec![object]);
            }
            old.remove(&key);
        }
        Self {
            buckets: MemoryStore::new_with_db("s3_buckets", db),
            versions,
            changes: Arc::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, ()> {
        self.changes.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn bucket(&self, name: &str) -> Result<S3Bucket, S3Error> {
        self.buckets.get(name).ok_or_else(|| {
            S3Error::new(
                404,
                "NoSuchBucket",
                format!("The specified bucket does not exist: {name}"),
            )
        })
    }

    fn versions_of(&self, bucket: &str, key: &str) -> Vec<S3Object> {
        self.versions
            .get(&store_key(bucket, key))
            .unwrap_or_default()
    }

    fn save(&self, bucket: &str, key: &str, versions: Vec<S3Object>) {
        let id = store_key(bucket, key);
        if versions.is_empty() {
            self.versions.remove(&id);
        } else {
            self.versions.insert(id, versions);
        }
    }

    /// The requested version, or the current one. Delete markers are errors.
    fn object(&self, bucket: &str, key: &str, params: &Params) -> Result<S3Object, S3Error> {
        let versions = self.versions_of(bucket, key);
        let found = match params.get("versionId") {
            Some(id) => versions
                .into_iter()
                .find(|v| v.version() == id)
                .ok_or_else(|| S3Error::new(404, "NoSuchVersion", "Version not found"))?,
            None => versions
                .into_iter()
                .next_back()
                .filter(|v| !v.delete_marker)
                .ok_or_else(|| {
                    S3Error::new(404, "NoSuchKey", "The specified key does not exist.")
                })?,
        };
        if found.delete_marker {
            return Err(S3Error::new(
                405,
                "MethodNotAllowed",
                "This version is a delete marker",
            ));
        }
        Ok(found)
    }

    /// Every key in a bucket with its versions, sorted by key.
    fn keys(&self, bucket: &str, prefix: &str) -> Vec<(String, Vec<S3Object>)> {
        let start = store_key(bucket, "");
        let mut found: Vec<_> = self
            .versions
            .list()
            .into_iter()
            .filter_map(|(id, v)| Some((id.strip_prefix(&start)?.to_string(), v)))
            .filter(|(key, _)| key.starts_with(prefix))
            .collect();
        found.sort_by(|a, b| a.0.cmp(&b.0));
        found
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<S3State>) -> Router {
    Router::new()
        .route("/", get(list_buckets))
        // S3 Control, which newer SDKs use for the tags of a bucket
        .route(
            "/v20180820/tags/{*arn}",
            get(control_list_tags)
                .post(control_add_tags)
                .delete(control_remove_tags),
        )
        .route(
            "/{bucket}",
            put(put_bucket)
                .get(get_bucket)
                .delete(delete_bucket)
                .post(post_bucket),
        )
        .route(
            "/{bucket}/{*key}",
            put(put_key)
                .get(get_key)
                .delete(delete_key)
                .post(|| async { not_implemented("multipart uploads").into_response() }),
        )
        .layer(DefaultBodyLimit::disable())
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Errors and small helpers
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct S3Error {
    status: u16,
    code: &'static str,
    message: String,
}

impl S3Error {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

impl IntoResponse for S3Error {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        xml_response(
            status,
            format!(
                "{XML}\n<Error><Code>{}</Code><Message>{}</Message><RequestId>{}</RequestId></Error>",
                self.code,
                escape(&self.message),
                uuid::Uuid::new_v4()
            ),
        )
    }
}

fn not_implemented(what: &str) -> S3Error {
    S3Error::new(
        501,
        "NotImplemented",
        format!("laws does not support {what}"),
    )
}

fn denied(message: impl Into<String>) -> S3Error {
    S3Error::new(403, "AccessDenied", message)
}

fn invalid(code: &'static str, message: impl Into<String>) -> S3Error {
    S3Error::new(400, code, message)
}

fn xml_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [("content-type", "application/xml; charset=utf-8")],
        body,
    )
        .into_response()
}

fn ok_xml(body: String) -> Reply {
    Ok(xml_response(StatusCode::OK, format!("{XML}\n{body}")))
}

fn set_header(response: &mut Response, name: &str, value: &str) {
    if let (Ok(name), Ok(value)) = (
        HeaderName::try_from(name),
        HeaderValue::from_bytes(value.as_bytes()),
    ) {
        response.headers_mut().insert(name, value);
    }
}

fn header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(String::from)
}

fn store_key(bucket: &str, key: &str) -> String {
    format!("{bucket}/{key}")
}

fn bucket_arn(bucket: &str) -> String {
    format!("arn:aws:s3:::{bucket}")
}

fn object_arn(bucket: &str, key: &str) -> String {
    format!("arn:aws:s3:::{bucket}/{key}")
}

fn iso(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn parse_date(text: &str) -> Result<DateTime<Utc>, S3Error> {
    DateTime::parse_from_rfc3339(text)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| invalid("InvalidArgument", format!("Invalid date: {text}")))
}

fn compute_etag(data: &[u8]) -> String {
    format!("\"{}\"", hex::encode(Md5::digest(data)))
}

/// Text of the first `<name>` element. Enough for the small, flat documents
/// that AWS SDKs send.
fn element(xml: &str, name: &str) -> Option<String> {
    let start = xml.find(&format!("<{name}>"))? + name.len() + 2;
    let end = start + xml[start..].find(&format!("</{name}>"))?;
    let text = xml[start..end].trim();
    Some(unescape(text).map_or_else(|_| text.to_string(), |t| t.into_owned()))
}

fn body_text(headers: &HeaderMap, body: &Bytes) -> Result<String, S3Error> {
    String::from_utf8(decode_body(headers, body)?)
        .map_err(|_| invalid("MalformedXML", "The body is not UTF-8"))
}

fn read_tags(xml: &str) -> Tags {
    xml.split("<Tag>")
        .skip(1)
        .filter_map(|tag| Some((element(tag, "Key")?, element(tag, "Value")?)))
        .collect()
}

fn tag_set(tags: &Tags) -> String {
    tags.iter()
        .map(|(key, value)| {
            format!(
                "<Tag><Key>{}</Key><Value>{}</Value></Tag>",
                escape(key.as_str()),
                escape(value.as_str())
            )
        })
        .collect()
}

/// Reads the tags of the bucket that an ARN names, and saves what `change`
/// makes of them.
fn control_tags(
    state: &S3State,
    arn: &str,
    change: Option<&dyn Fn(&mut Tags)>,
) -> Result<Tags, S3Error> {
    let name = arn
        .strip_prefix("arn:aws:s3:::")
        .ok_or_else(|| not_implemented("tags on this kind of resource"))?;
    let _guard = state.lock();
    let mut bucket = state.bucket(name)?;
    let mut tags = bucket
        .settings
        .get("tagging")
        .map(|xml| read_tags(xml))
        .unwrap_or_default();
    if let Some(change) = change {
        change(&mut tags);
        if tags.is_empty() {
            bucket.settings.remove("tagging");
        } else {
            let xml = format!(
                "<Tagging {NS}><TagSet>{}</TagSet></Tagging>",
                tag_set(&tags)
            );
            bucket.settings.insert("tagging".to_string(), xml);
        }
        state.buckets.insert(name.to_string(), bucket);
    }
    Ok(tags)
}

async fn control_list_tags(State(state): State<Arc<S3State>>, Path(arn): Path<String>) -> Reply {
    let tags = control_tags(&state, &arn, None)?;
    ok_xml(format!(
        "{XML}\n<ListTagsForResourceResult xmlns=\"http://awss3control.amazonaws.com/doc/2018-08-20/\">\
         <Tags>{}</Tags></ListTagsForResourceResult>",
        tag_set(&tags)
    ))
}

/// Changes read a record, edit a copy, and store it, so they take turns.
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

async fn control_add_tags(
    State(state): State<Arc<S3State>>,
    Path(arn): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    let _turn = crate::persistence::take_turn(&TURN);
    let new = read_tags(&body_text(&headers, &body)?);
    control_tags(&state, &arn, Some(&|tags| tags.extend(new.clone())))?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn control_remove_tags(
    State(state): State<Arc<S3State>>,
    Path(arn): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
) -> Reply {
    let _turn = crate::persistence::take_turn(&TURN);
    let gone = |key: &String| query.iter().any(|(n, v)| n == "tagKeys" && v == key);
    control_tags(&state, &arn, Some(&|tags| tags.retain(|key, _| !gone(key))))?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Removes the `aws-chunked` framing that some SDKs put around the data.
/// Source: <https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-streaming.html>
fn decode_body(headers: &HeaderMap, body: &Bytes) -> Result<Vec<u8>, S3Error> {
    let streaming = header(headers, "x-amz-content-sha256")
        .is_some_and(|v| v.starts_with("STREAMING-"))
        || header(headers, "content-encoding").is_some_and(|v| v.contains("aws-chunked"));
    if !streaming {
        return Ok(body.to_vec());
    }
    let bad = || invalid("IncompleteBody", "Invalid aws-chunked body");
    let mut data = Vec::new();
    let mut rest: &[u8] = body;
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n").ok_or_else(bad)?;
        let line = std::str::from_utf8(&rest[..line_end]).map_err(|_| bad())?;
        let size = line.split(';').next().unwrap_or_default();
        let size = usize::from_str_radix(size, 16).map_err(|_| bad())?;
        if size == 0 {
            return Ok(data); // Checksum trailers may follow
        }
        rest = &rest[line_end + 2..];
        let end = size.checked_add(2).ok_or_else(bad)?;
        if rest.len() < end || &rest[size..end] != b"\r\n" {
            return Err(bad());
        }
        data.extend_from_slice(&rest[..size]);
        rest = &rest[end..];
    }
}

// ---------------------------------------------------------------------------
// Bucket policy
// ---------------------------------------------------------------------------

/// The lock that a request asks for. The bucket default is not part of it.
#[derive(Default)]
struct LockRequest {
    mode: Option<String>,
    until: Option<DateTime<Utc>>,
    hold: Option<String>,
}

fn context(headers: &HeaderMap, params: &Params, lock: &LockRequest) -> Context {
    // Whole days, rounded up. AWS does not document its rounding.
    let days = lock.until.map(|t| {
        let seconds = (t - Utc::now()).num_seconds().max(0);
        ((seconds + 86_399) / 86_400).to_string()
    });
    Context::from([
        // laws has no TLS. Policies are judged as if the caller used TLS 1.3.
        ("aws:securetransport", Some("true".to_string())),
        ("s3:tlsversion", Some("1.3".to_string())),
        ("s3:object-lock-mode", lock.mode.clone()),
        ("s3:object-lock-retain-until-date", lock.until.map(iso)),
        ("s3:object-lock-remaining-retention-days", days),
        ("s3:object-lock-legal-hold", lock.hold.clone()),
        (
            "s3:x-amz-server-side-encryption",
            header(headers, "x-amz-server-side-encryption"),
        ),
        (
            "s3:x-amz-server-side-encryption-aws-kms-key-id",
            header(headers, "x-amz-server-side-encryption-aws-kms-key-id"),
        ),
        ("s3:if-none-match", header(headers, "if-none-match")),
        ("s3:prefix", params.get("prefix").cloned()),
        ("s3:versionid", params.get("versionId").cloned()),
    ])
}

fn check_policy(
    bucket: &S3Bucket,
    action: &str,
    resource: &str,
    ctx: &Context,
) -> Result<(), S3Error> {
    match bucket.settings.get("policy") {
        Some(policy) if s3_policy::denies(policy, action, resource, ctx) => Err(denied(format!(
            "{action} on {resource} is refused by an explicit deny in the bucket policy"
        ))),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Bucket settings
// ---------------------------------------------------------------------------

/// Settings kept as sent: query name, what GET answers when nothing is set
/// (a document, or an error code), and the permissions to read and change it.
struct Setting {
    name: &'static str,
    unset: Result<&'static str, &'static str>,
    read: &'static str,
    write: &'static str,
}

const fn setting(
    name: &'static str,
    unset: Result<&'static str, &'static str>,
    read: &'static str,
    write: &'static str,
) -> Setting {
    Setting {
        name,
        unset,
        read,
        write,
    }
}

const SETTINGS: &[Setting] = &[
    setting(
        "policy",
        Err("NoSuchBucketPolicy"),
        "s3:GetBucketPolicy",
        "s3:PutBucketPolicy",
    ),
    setting(
        "encryption",
        Ok("<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>false</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>"),
        "s3:GetEncryptionConfiguration",
        "s3:PutEncryptionConfiguration",
    ),
    setting(
        "lifecycle",
        Err("NoSuchLifecycleConfiguration"),
        "s3:GetLifecycleConfiguration",
        "s3:PutLifecycleConfiguration",
    ),
    setting(
        "publicAccessBlock",
        Err("NoSuchPublicAccessBlockConfiguration"),
        "s3:GetBucketPublicAccessBlock",
        "s3:PutBucketPublicAccessBlock",
    ),
    setting(
        "ownershipControls",
        Err("OwnershipControlsNotFoundError"),
        "s3:GetBucketOwnershipControls",
        "s3:PutBucketOwnershipControls",
    ),
    setting(
        "tagging",
        Err("NoSuchTagSet"),
        "s3:GetBucketTagging",
        "s3:PutBucketTagging",
    ),
    setting(
        "cors",
        Err("NoSuchCORSConfiguration"),
        "s3:GetBucketCORS",
        "s3:PutBucketCORS",
    ),
    setting(
        "website",
        Err("NoSuchWebsiteConfiguration"),
        "s3:GetBucketWebsite",
        "s3:PutBucketWebsite",
    ),
    setting(
        "replication",
        Err("ReplicationConfigurationNotFoundError"),
        "s3:GetReplicationConfiguration",
        "s3:PutReplicationConfiguration",
    ),
    setting(
        "logging",
        Ok("<BucketLoggingStatus/>"),
        "s3:GetBucketLogging",
        "s3:PutBucketLogging",
    ),
    setting(
        "notification",
        Ok("<NotificationConfiguration/>"),
        "s3:GetBucketNotification",
        "s3:PutBucketNotification",
    ),
    setting(
        "accelerate",
        Ok("<AccelerateConfiguration/>"),
        "s3:GetAccelerateConfiguration",
        "s3:PutAccelerateConfiguration",
    ),
    setting(
        "requestPayment",
        Ok("<RequestPaymentConfiguration><Payer>BucketOwner</Payer></RequestPaymentConfiguration>"),
        "s3:GetBucketRequestPayment",
        "s3:PutBucketRequestPayment",
    ),
    setting(
        "acl",
        Ok(r#"<AccessControlPolicy><Owner><ID>laws</ID></Owner><AccessControlList><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>laws</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant></AccessControlList></AccessControlPolicy>"#),
        "s3:GetBucketAcl",
        "s3:PutBucketAcl",
    ),
];

const TRANSITION_SIZE: &str = "x-amz-transition-default-minimum-object-size";
const DEFAULT_TRANSITION_SIZE: &str = "all_storage_classes_128K";

/// Query parameters that belong to a normal request and select no setting.
const PLAIN_PARAMS: &[&str] = &[
    "x-id",
    "list-type",
    "prefix",
    "delimiter",
    "max-keys",
    "marker",
    "start-after",
    "continuation-token",
    "encoding-type",
    "fetch-owner",
    "versionId",
    "key-marker",
    "version-id-marker",
];

/// The setting or operation that the query string selects, if any.
fn selector(params: &Params) -> Option<&str> {
    params
        .keys()
        .map(String::as_str)
        .find(|k| !PLAIN_PARAMS.contains(k) && !k.to_ascii_lowercase().starts_with("x-amz-"))
}

fn find_setting(name: &str) -> Result<&'static Setting, S3Error> {
    SETTINGS
        .iter()
        .find(|s| s.name == name)
        .ok_or_else(|| not_implemented(&format!("the bucket operation ?{name}")))
}

// ---------------------------------------------------------------------------
// Bucket handlers
// ---------------------------------------------------------------------------

async fn list_buckets(State(state): State<Arc<S3State>>) -> Response {
    let mut buckets = state.buckets.list_values();
    buckets.sort_by(|a, b| a.name.cmp(&b.name));
    let items: String = buckets
        .iter()
        .map(|b| {
            format!(
                "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>",
                escape(&b.name),
                b.creation_date
            )
        })
        .collect();
    xml_response(
        StatusCode::OK,
        format!(
            "{XML}\n<ListAllMyBucketsResult {NS}><Owner><ID>laws</ID><DisplayName>laws</DisplayName></Owner><Buckets>{items}</Buckets></ListAllMyBucketsResult>"
        ),
    )
}

async fn put_bucket(
    State(state): State<Arc<S3State>>,
    Path(name): Path<String>,
    Query(params): Query<Params>,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    let _turn = crate::persistence::take_turn(&TURN);
    let text = body_text(&headers, &body)?;
    let _guard = state.lock();

    let Some(what) = selector(&params) else {
        return create_bucket(&state, name, &headers, &text);
    };

    let mut bucket = state.bucket(&name)?;
    let ctx = context(&headers, &params, &LockRequest::default());
    let arn = bucket_arn(&name);
    match what {
        "versioning" => {
            check_policy(&bucket, "s3:PutBucketVersioning", &arn, &ctx)?;
            let status = element(&text, "Status")
                .filter(|s| s == ENABLED || s == "Suspended")
                .ok_or_else(|| invalid("MalformedXML", "Status must be Enabled or Suspended"))?;
            if bucket.object_lock && status != ENABLED {
                return Err(S3Error::new(
                    409,
                    "InvalidBucketState",
                    "Versioning cannot be suspended on a bucket with Object Lock",
                ));
            }
            bucket.versioning = Some(status);
        }
        "object-lock" => {
            check_policy(&bucket, "s3:PutBucketObjectLockConfiguration", &arn, &ctx)?;
            if bucket.versioning.as_deref() != Some(ENABLED) {
                return Err(S3Error::new(
                    409,
                    "InvalidBucketState",
                    "Versioning must be 'Enabled' on the bucket to apply a Object Lock configuration",
                ));
            }
            default_retention(&text)?;
            bucket.object_lock = true;
            bucket.settings.insert(what.to_string(), text);
        }
        _ => {
            let setting = find_setting(what)?;
            check_policy(&bucket, setting.write, &arn, &ctx)?;
            if what == "policy" && serde_json::from_str::<serde_json::Value>(&text).is_err() {
                return Err(invalid("MalformedPolicy", "Policies must be valid JSON"));
            }
            // An ACL may also arrive in headers, without a body
            if !text.is_empty() {
                bucket.settings.insert(what.to_string(), text);
            }
            if what == "lifecycle" {
                let size = header(&headers, TRANSITION_SIZE)
                    .unwrap_or_else(|| DEFAULT_TRANSITION_SIZE.to_string());
                bucket.settings.insert(TRANSITION_SIZE.to_string(), size);
            }
        }
    }
    let mut response = StatusCode::OK.into_response();
    if what == "lifecycle" {
        set_transition_size(&mut response, &bucket);
    }
    state.buckets.insert(name, bucket);
    Ok(response)
}

fn create_bucket(state: &S3State, name: String, headers: &HeaderMap, text: &str) -> Reply {
    if state.buckets.contains(&name) {
        return Err(S3Error::new(
            409,
            "BucketAlreadyOwnedByYou",
            "You already own this bucket",
        ));
    }
    let object_lock = header(headers, "x-amz-bucket-object-lock-enabled")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let mut bucket = S3Bucket {
        name: name.clone(),
        creation_date: iso(Utc::now()),
        region: element(text, "LocationConstraint").unwrap_or_else(|| "us-east-1".to_string()),
        versioning: object_lock.then(|| ENABLED.to_string()),
        object_lock,
        settings: HashMap::new(),
    };
    // AWS sets both on every new bucket
    bucket.settings.insert(
        "publicAccessBlock".to_string(),
        "<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>".to_string(),
    );
    bucket.settings.insert(
        "ownershipControls".to_string(),
        "<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>".to_string(),
    );
    if let Some(at) = text.find("<Tags>") {
        let tags = text[at + 6..].split("</Tags>").next().unwrap_or_default();
        bucket.settings.insert(
            "tagging".to_string(),
            format!("<Tagging><TagSet>{tags}</TagSet></Tagging>"),
        );
    }
    state.buckets.insert(name.clone(), bucket);
    Ok((StatusCode::OK, [("location", format!("/{name}"))]).into_response())
}

/// Also answers HeadBucket: axum sends HEAD requests here and drops the body.
async fn get_bucket(
    State(state): State<Arc<S3State>>,
    Path(name): Path<String>,
    Query(params): Query<Params>,
    headers: HeaderMap,
) -> Reply {
    let bucket = state.bucket(&name)?;
    let ctx = context(&headers, &params, &LockRequest::default());
    let arn = bucket_arn(&name);

    let mut response = match selector(&params) {
        None => {
            check_policy(&bucket, "s3:ListBucket", &arn, &ctx)?;
            list_objects(&state, &name, &params)?
        }
        Some("versions") => {
            check_policy(&bucket, "s3:ListBucketVersions", &arn, &ctx)?;
            list_versions(&state, &name, &params)?
        }
        Some("location") => {
            check_policy(&bucket, "s3:GetBucketLocation", &arn, &ctx)?;
            let region = if bucket.region == "us-east-1" {
                ""
            } else {
                &bucket.region
            };
            ok_xml(format!(
                "<LocationConstraint {NS}>{}</LocationConstraint>",
                escape(region)
            ))?
        }
        Some("versioning") => {
            check_policy(&bucket, "s3:GetBucketVersioning", &arn, &ctx)?;
            let status = bucket
                .versioning
                .as_ref()
                .map(|s| format!("<Status>{s}</Status>"))
                .unwrap_or_default();
            ok_xml(format!(
                "<VersioningConfiguration {NS}>{status}</VersioningConfiguration>"
            ))?
        }
        Some("object-lock") => {
            check_policy(&bucket, "s3:GetBucketObjectLockConfiguration", &arn, &ctx)?;
            if !bucket.object_lock {
                return Err(S3Error::new(
                    404,
                    "ObjectLockConfigurationNotFoundError",
                    "Object Lock configuration does not exist for this bucket",
                ));
            }
            let enabled = "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>";
            stored(bucket.settings.get("object-lock").map_or(enabled, |s| s))
        }
        Some(what) => {
            let setting = find_setting(what)?;
            check_policy(&bucket, setting.read, &arn, &ctx)?;
            match (bucket.settings.get(what), setting.unset) {
                (Some(policy), _) if what == "policy" => (
                    StatusCode::OK,
                    [("content-type", "application/json")],
                    policy.clone(),
                )
                    .into_response(),
                (Some(value), _) => stored(value),
                (None, Ok(default)) => stored(default),
                (None, Err(code)) => {
                    return Err(S3Error::new(404, code, format!("{what} is not set")))
                }
            }
        }
    };
    set_header(&mut response, "x-amz-bucket-region", &bucket.region);
    if selector(&params) == Some("lifecycle") {
        set_transition_size(&mut response, &bucket);
    }
    Ok(response)
}

/// OpenTofu waits until this header has the value that it sent.
fn set_transition_size(response: &mut Response, bucket: &S3Bucket) {
    let size = bucket.settings.get(TRANSITION_SIZE);
    let size = size.map_or(DEFAULT_TRANSITION_SIZE, |s| s);
    set_header(response, TRANSITION_SIZE, size);
}

/// A setting as it was sent, which may already have an XML declaration.
fn stored(xml: &str) -> Response {
    let xml = if xml.trim_start().starts_with("<?xml") {
        xml.to_string()
    } else {
        format!("{XML}\n{xml}")
    };
    xml_response(StatusCode::OK, xml)
}

async fn delete_bucket(
    State(state): State<Arc<S3State>>,
    Path(name): Path<String>,
    Query(params): Query<Params>,
    headers: HeaderMap,
) -> Reply {
    let _turn = crate::persistence::take_turn(&TURN);
    let _guard = state.lock();
    let mut bucket = state.bucket(&name)?;
    let ctx = context(&headers, &params, &LockRequest::default());
    let arn = bucket_arn(&name);
    match selector(&params) {
        Some(what) => {
            let setting = find_setting(what)?;
            let action = if what == "policy" {
                "s3:DeleteBucketPolicy"
            } else {
                setting.write
            };
            check_policy(&bucket, action, &arn, &ctx)?;
            bucket.settings.remove(what);
            state.buckets.insert(name, bucket);
        }
        None => {
            check_policy(&bucket, "s3:DeleteBucket", &arn, &ctx)?;
            if !state.keys(&name, "").is_empty() {
                return Err(S3Error::new(
                    409,
                    "BucketNotEmpty",
                    "The bucket you tried to delete is not empty",
                ));
            }
            state.buckets.remove(&name);
        }
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// DeleteObjects.
async fn post_bucket(
    State(state): State<Arc<S3State>>,
    Path(name): Path<String>,
    Query(params): Query<Params>,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    let _turn = crate::persistence::take_turn(&TURN);
    if !params.contains_key("delete") {
        return Err(not_implemented("this POST request"));
    }
    let text = body_text(&headers, &body)?;
    let _guard = state.lock();
    let bucket = state.bucket(&name)?;
    let quiet = element(&text, "Quiet").as_deref() == Some("true");
    let mut out = String::new();
    for item in text.split("<Object>").skip(1) {
        let key =
            element(item, "Key").ok_or_else(|| invalid("MalformedXML", "An object has no Key"))?;
        let mut one = Params::new();
        if let Some(version) = element(item, "VersionId") {
            one.insert("versionId".to_string(), version);
        }
        let version = one
            .get("versionId")
            .map(|v| format!("<VersionId>{}</VersionId>", escape(v)))
            .unwrap_or_default();
        let key_xml = format!("<Key>{}</Key>{version}", escape(&key));
        match delete_object(&state, &bucket, &key, &one, &headers) {
            Ok(_) if quiet => {}
            Ok(marker) => {
                let marker = marker
                    .map(|id| format!("<DeleteMarker>true</DeleteMarker><DeleteMarkerVersionId>{id}</DeleteMarkerVersionId>"))
                    .unwrap_or_default();
                out.push_str(&format!("<Deleted>{key_xml}{marker}</Deleted>"));
            }
            Err(e) => out.push_str(&format!(
                "<Error>{key_xml}<Code>{}</Code><Message>{}</Message></Error>",
                e.code,
                escape(&e.message)
            )),
        }
    }
    ok_xml(format!("<DeleteResult {NS}>{out}</DeleteResult>"))
}

fn list_objects(state: &S3State, bucket: &str, params: &Params) -> Reply {
    let text = |name: &str| params.get(name).cloned().unwrap_or_default();
    let (prefix, delimiter) = (text("prefix"), text("delimiter"));
    let v2 = text("list-type") == "2";
    let max_keys = match params.get("max-keys") {
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| invalid("InvalidArgument", "max-keys must be a number"))?
            .min(1000),
        None => 1000,
    };
    // The token is the last key or common prefix of the page before
    let after = if !v2 {
        text("marker")
    } else if let Some(token) = params.get("continuation-token") {
        token.clone()
    } else {
        text("start-after")
    };

    let mut contents = String::new();
    let mut prefixes = BTreeSet::new();
    let (mut count, mut last, mut truncated) = (0, String::new(), false);
    for (key, versions) in state.keys(bucket, &prefix) {
        let Some(object) = versions.last().filter(|v| !v.delete_marker) else {
            continue;
        };
        let group = (!delimiter.is_empty())
            .then(|| key[prefix.len()..].find(&delimiter))
            .flatten()
            .map(|at| key[..prefix.len() + at + delimiter.len()].to_string());
        let name = group.as_ref().unwrap_or(&key);
        if (!after.is_empty() && *name <= after) || prefixes.contains(name) {
            continue;
        }
        if count == max_keys {
            truncated = max_keys > 0;
            break;
        }
        count += 1;
        last.clone_from(name);
        if let Some(group) = group {
            prefixes.insert(group);
            continue;
        }
        contents.push_str(&format!(
            "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
            escape(&key),
            object.last_modified,
            escape(&object.etag),
            object.size
        ));
    }

    let groups: String = prefixes
        .iter()
        .map(|p| {
            format!(
                "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                escape(p)
            )
        })
        .collect();
    let mut extra = String::new();
    if v2 {
        extra.push_str(&format!("<KeyCount>{count}</KeyCount>"));
    }
    if !delimiter.is_empty() {
        extra.push_str(&format!("<Delimiter>{}</Delimiter>", escape(&delimiter)));
    }
    if truncated {
        let tag = if v2 {
            "NextContinuationToken"
        } else {
            "NextMarker"
        };
        extra.push_str(&format!("<{tag}>{}</{tag}>", escape(&last)));
    }
    ok_xml(format!(
        "<ListBucketResult {NS}><Name>{}</Name><Prefix>{}</Prefix><MaxKeys>{max_keys}</MaxKeys><IsTruncated>{truncated}</IsTruncated>{extra}{contents}{groups}</ListBucketResult>",
        escape(bucket),
        escape(&prefix),
    ))
}

/// Returns all versions in one page.
fn list_versions(state: &S3State, bucket: &str, params: &Params) -> Reply {
    if params.contains_key("delimiter") {
        return Err(not_implemented("a delimiter in ListObjectVersions"));
    }
    let prefix = params.get("prefix").cloned().unwrap_or_default();
    let mut out = String::new();
    for (key, versions) in state.keys(bucket, &prefix) {
        for (i, v) in versions.iter().rev().enumerate() {
            let common = format!(
                "<Key>{}</Key><VersionId>{}</VersionId><IsLatest>{}</IsLatest><LastModified>{}</LastModified>",
                escape(&key),
                v.version(),
                i == 0,
                v.last_modified
            );
            if v.delete_marker {
                out.push_str(&format!("<DeleteMarker>{common}</DeleteMarker>"));
            } else {
                out.push_str(&format!(
                    "<Version>{common}<ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Version>",
                    escape(&v.etag),
                    v.size
                ));
            }
        }
    }
    ok_xml(format!(
        "<ListVersionsResult {NS}><Name>{}</Name><Prefix>{}</Prefix><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>{out}</ListVersionsResult>",
        escape(bucket),
        escape(&prefix)
    ))
}

// ---------------------------------------------------------------------------
// Object Lock
// Source: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
// ---------------------------------------------------------------------------

/// Mode and days of the default retention in an Object Lock configuration.
fn default_retention(xml: &str) -> Result<Option<(String, i64)>, S3Error> {
    let malformed = |message: &str| invalid("MalformedXML", message);
    if element(xml, "ObjectLockEnabled").as_deref() != Some(ENABLED) {
        return Err(malformed("ObjectLockEnabled must be Enabled"));
    }
    let Some(rule) = element(xml, "DefaultRetention") else {
        return Ok(None);
    };
    let mode = element(&rule, "Mode").ok_or_else(|| malformed("Mode is missing"))?;
    check_mode(&mode)?;
    let number = |name| element(&rule, name).map(|v| v.parse::<i64>());
    // 365 days for each year. AWS does not document how it counts leap years.
    let days = match (number("Days"), number("Years")) {
        (Some(Ok(days)), None) if (1..=36_500).contains(&days) => days,
        (None, Some(Ok(years))) if (1..=100).contains(&years) => years * 365,
        _ => return Err(malformed("Set either Days or Years, up to 100 years")),
    };
    Ok(Some((mode, days)))
}

fn check_mode(mode: &str) -> Result<(), S3Error> {
    if mode == COMPLIANCE || mode == GOVERNANCE {
        Ok(())
    } else {
        Err(invalid(
            "InvalidArgument",
            format!("Unknown WORM mode: {mode}"),
        ))
    }
}

/// Reads and checks the lock headers of an upload.
fn lock_headers(bucket: &S3Bucket, headers: &HeaderMap) -> Result<LockRequest, S3Error> {
    let lock = LockRequest {
        mode: header(headers, "x-amz-object-lock-mode"),
        until: header(headers, "x-amz-object-lock-retain-until-date")
            .map(|d| parse_date(&d))
            .transpose()?,
        hold: header(headers, "x-amz-object-lock-legal-hold"),
    };
    let any = lock.mode.is_some() || lock.until.is_some() || lock.hold.is_some();
    if any && !bucket.object_lock {
        return Err(no_lock_configuration());
    }
    match (&lock.mode, lock.until) {
        (Some(mode), Some(until)) => {
            check_mode(mode)?;
            in_the_future(until)?;
        }
        (None, None) => {}
        _ => {
            return Err(invalid(
                "InvalidArgument",
                "The lock mode and the retain until date must both be supplied",
            ))
        }
    }
    Ok(lock)
}

fn no_lock_configuration() -> S3Error {
    invalid(
        "InvalidRequest",
        "Bucket is missing Object Lock Configuration",
    )
}

fn in_the_future(until: DateTime<Utc>) -> Result<(), S3Error> {
    if until > Utc::now() {
        Ok(())
    } else {
        Err(invalid(
            "InvalidArgument",
            "The retain until date must be in the future!",
        ))
    }
}

/// Applies PutObjectRetention to one version. `new` is `None` to remove it.
fn change_retention(
    object: &mut S3Object,
    new: Option<(String, DateTime<Utc>)>,
    bypass_governance: bool,
) -> Result<(), S3Error> {
    if object.retained() {
        let shorter = match (&new, object.retain_until) {
            (Some((_, until)), Some(old)) => *until < old,
            _ => true,
        };
        let allowed = if object.lock_mode.as_deref() == Some(GOVERNANCE) {
            !shorter || bypass_governance
        } else {
            !shorter && matches!(&new, Some((mode, _)) if mode == COMPLIANCE)
        };
        if !allowed {
            return Err(denied(
                "Access Denied because object protected by object lock.",
            ));
        }
    }
    (object.lock_mode, object.retain_until) = new.unzip();
    Ok(())
}

fn bypass_header(headers: &HeaderMap) -> bool {
    header(headers, "x-amz-bypass-governance-retention")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

// ---------------------------------------------------------------------------
// Object handlers
// ---------------------------------------------------------------------------

async fn put_key(
    State(state): State<Arc<S3State>>,
    Path((name, key)): Path<(String, String)>,
    Query(params): Query<Params>,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    let _turn = crate::persistence::take_turn(&TURN);
    let data = decode_body(&headers, &body)?;
    let _guard = state.lock();
    let bucket = state.bucket(&name)?;
    match selector(&params) {
        None if headers.contains_key("x-amz-copy-source") => {
            Err(not_implemented("server-side copies"))
        }
        None => put_object(&state, &bucket, &key, &params, &headers, data),
        Some(what) => {
            let text = String::from_utf8(data)
                .map_err(|_| invalid("MalformedXML", "The body is not UTF-8"))?;
            put_object_setting(&state, &bucket, &key, what, &params, &headers, &text)
        }
    }
}

fn put_object(
    state: &S3State,
    bucket: &S3Bucket,
    key: &str,
    params: &Params,
    headers: &HeaderMap,
    data: Vec<u8>,
) -> Reply {
    let mut lock = lock_headers(bucket, headers)?;
    let arn = object_arn(&bucket.name, key);
    let ctx = context(headers, params, &lock);
    check_policy(bucket, "s3:PutObject", &arn, &ctx)?;
    if lock.mode.is_some() {
        check_policy(bucket, "s3:PutObjectRetention", &arn, &ctx)?;
    }
    if lock.hold.is_some() {
        check_policy(bucket, "s3:PutObjectLegalHold", &arn, &ctx)?;
    }

    let mut versions = state.versions_of(&bucket.name, key);
    let current = versions.last().filter(|v| !v.delete_marker);
    let failed = match (
        header(headers, "if-none-match"),
        header(headers, "if-match"),
    ) {
        (Some(v), _) if v == "*" => current.is_some(),
        (Some(_), _) => return Err(not_implemented("If-None-Match with an ETag")),
        (None, Some(etag)) => {
            current.is_none_or(|c| c.etag.trim_matches('"') != etag.trim_matches('"'))
        }
        (None, None) => false,
    };
    if failed {
        return Err(S3Error::new(
            412,
            "PreconditionFailed",
            "At least one of the pre-conditions you specified did not hold",
        ));
    }

    if lock.mode.is_none() {
        if let Some(config) = bucket.settings.get("object-lock") {
            if let Some((mode, days)) = default_retention(config)? {
                lock.mode = Some(mode);
                lock.until = Some(Utc::now() + Duration::days(days));
            }
        }
    }

    let mut kept = encryption_headers(bucket, headers);
    for (header_name, value) in headers {
        let n = header_name.as_str();
        if n.starts_with("x-amz-meta-")
            || (n.starts_with("x-amz-checksum-") && n != "x-amz-checksum-algorithm")
            || n == "cache-control"
        {
            kept.insert(
                n.to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            );
        }
    }
    let encoding = header(headers, "content-encoding").unwrap_or_default();
    let encoding: Vec<&str> = encoding
        .split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty() && *e != "aws-chunked")
        .collect();
    if !encoding.is_empty() {
        kept.insert("content-encoding".to_string(), encoding.join(","));
    }

    let object = S3Object {
        key: key.to_string(),
        etag: compute_etag(&data),
        size: data.len(),
        body: data,
        content_type: header(headers, "content-type")
            .unwrap_or_else(|| "application/octet-stream".to_string()),
        last_modified: iso(Utc::now()),
        version_id: new_version_id(bucket),
        delete_marker: false,
        lock_mode: lock.mode,
        retain_until: lock.until,
        legal_hold: lock.hold.as_deref() == Some("ON"),
        tagging: None,
        headers: kept,
    };

    let mut response = StatusCode::OK.into_response();
    set_header(&mut response, "etag", &object.etag);
    for (name, value) in &object.headers {
        if name.starts_with("x-amz-server-side-") || name.starts_with("x-amz-checksum-") {
            set_header(&mut response, name, value);
        }
    }
    if bucket.versioning.is_some() {
        set_header(&mut response, "x-amz-version-id", object.version());
    }
    add_version(&mut versions, object);
    state.save(&bucket.name, key, versions);
    Ok(response)
}

fn new_version_id(bucket: &S3Bucket) -> Option<String> {
    (bucket.versioning.as_deref() == Some(ENABLED))
        .then(|| uuid::Uuid::new_v4().simple().to_string())
}

/// Adds the newest version. A new "null" version replaces the old one.
fn add_version(versions: &mut Vec<S3Object>, new: S3Object) {
    if new.version_id.is_none() {
        versions.retain(|v| v.version_id.is_some());
    }
    versions.push(new);
}

/// Encryption asked for in the request, or else the bucket default.
fn encryption_headers(bucket: &S3Bucket, headers: &HeaderMap) -> HashMap<String, String> {
    const ALGORITHM: &str = "x-amz-server-side-encryption";
    const KEY: &str = "x-amz-server-side-encryption-aws-kms-key-id";
    let default = bucket
        .settings
        .get("encryption")
        .map(String::as_str)
        .unwrap_or_default();
    let (algorithm, key) = match header(headers, ALGORITHM) {
        Some(asked) => (Some(asked), header(headers, KEY)),
        None => (
            element(default, "SSEAlgorithm"),
            element(default, "KMSMasterKeyID"),
        ),
    };
    let algorithm = algorithm.unwrap_or_else(|| "AES256".to_string());
    let mut out = HashMap::from([(ALGORITHM.to_string(), algorithm)]);
    if let Some(key) = key {
        out.insert(KEY.to_string(), key);
    }
    out
}

/// `?retention`, `?legal-hold` and `?tagging`.
fn put_object_setting(
    state: &S3State,
    bucket: &S3Bucket,
    key: &str,
    what: &str,
    params: &Params,
    headers: &HeaderMap,
    text: &str,
) -> Reply {
    let version = state
        .object(&bucket.name, key, params)?
        .version()
        .to_string();
    let mut versions = state.versions_of(&bucket.name, key);
    let object = versions
        .iter_mut()
        .find(|v| v.version() == version)
        .ok_or_else(|| S3Error::new(404, "NoSuchVersion", "Version not found"))?;
    let arn = object_arn(&bucket.name, key);

    match what {
        "retention" => {
            if !bucket.object_lock {
                return Err(no_lock_configuration());
            }
            let until = element(text, "RetainUntilDate")
                .map(|d| parse_date(&d))
                .transpose()?;
            let new = match (element(text, "Mode"), until) {
                (Some(mode), Some(until)) => {
                    check_mode(&mode)?;
                    in_the_future(until)?;
                    Some((mode, until))
                }
                (None, None) => None,
                _ => {
                    return Err(invalid(
                        "MalformedXML",
                        "Mode and RetainUntilDate must both be supplied",
                    ))
                }
            };
            let bypass = bypass_header(headers);
            let ctx = context(
                headers,
                params,
                &LockRequest {
                    mode: new.as_ref().map(|n| n.0.clone()),
                    until,
                    hold: None,
                },
            );
            check_policy(bucket, "s3:PutObjectRetention", &arn, &ctx)?;
            if bypass {
                check_policy(bucket, "s3:BypassGovernanceRetention", &arn, &ctx)?;
            }
            change_retention(object, new, bypass)?;
        }
        "legal-hold" => {
            if !bucket.object_lock {
                return Err(no_lock_configuration());
            }
            let status = element(text, "Status")
                .filter(|s| s == "ON" || s == "OFF")
                .ok_or_else(|| invalid("MalformedXML", "Status must be ON or OFF"))?;
            object.legal_hold = status == "ON";
            let hold = LockRequest {
                hold: Some(status),
                ..Default::default()
            };
            let ctx = context(headers, params, &hold);
            check_policy(bucket, "s3:PutObjectLegalHold", &arn, &ctx)?;
        }
        "tagging" => {
            let ctx = context(headers, params, &LockRequest::default());
            check_policy(bucket, "s3:PutObjectTagging", &arn, &ctx)?;
            object.tagging = Some(text.to_string());
        }
        other => {
            return Err(not_implemented(&format!(
                "the object operation ?{other} (or multipart uploads)"
            )))
        }
    }
    state.save(&bucket.name, key, versions);
    Ok(StatusCode::OK.into_response())
}

/// Also answers HeadObject: axum sends HEAD requests here and drops the body.
async fn get_key(
    State(state): State<Arc<S3State>>,
    Path((name, key)): Path<(String, String)>,
    Query(params): Query<Params>,
    headers: HeaderMap,
) -> Reply {
    let bucket = state.bucket(&name)?;
    let what = selector(&params);
    let action = match what {
        None if params.contains_key("versionId") => "s3:GetObjectVersion",
        None => "s3:GetObject",
        Some("retention") => "s3:GetObjectRetention",
        Some("legal-hold") => "s3:GetObjectLegalHold",
        Some("tagging") => "s3:GetObjectTagging",
        Some(other) => {
            return Err(not_implemented(&format!("the object operation ?{other}")));
        }
    };
    let ctx = context(&headers, &params, &LockRequest::default());
    check_policy(&bucket, action, &object_arn(&name, &key), &ctx)?;
    let object = state.object(&name, &key, &params)?;

    let not_set = |what: &str| {
        S3Error::new(
            404,
            "NoSuchObjectLockConfiguration",
            format!("The object has no {what}"),
        )
    };
    match what {
        Some("tagging") => {
            let empty = "<Tagging><TagSet/></Tagging>";
            return Ok(stored(object.tagging.as_deref().unwrap_or(empty)));
        }
        Some(_) if !bucket.object_lock => return Err(no_lock_configuration()),
        Some("retention") => {
            let (Some(mode), Some(until)) = (&object.lock_mode, object.retain_until) else {
                return Err(not_set("retention"));
            };
            return ok_xml(format!(
                "<Retention {NS}><Mode>{mode}</Mode><RetainUntilDate>{}</RetainUntilDate></Retention>",
                iso(until)
            ));
        }
        Some(_) => {
            let status = if object.legal_hold { "ON" } else { "OFF" };
            return ok_xml(format!(
                "<LegalHold {NS}><Status>{status}</Status></LegalHold>"
            ));
        }
        None => {}
    }

    let range = header(&headers, "range")
        .and_then(|r| parse_range(&r, object.size))
        .transpose()?;
    let mut response = StatusCode::OK.into_response();
    let mut set = |name: &str, value: &str| set_header(&mut response, name, value);
    for (name, value) in &object.headers {
        // A checksum covers the whole object, not a part of it
        if range.is_none() || !name.starts_with("x-amz-checksum-") {
            set(name, value);
        }
    }
    set("content-type", &object.content_type);
    set("etag", &object.etag);
    set("accept-ranges", "bytes");
    if let Ok(time) = DateTime::parse_from_rfc3339(&object.last_modified) {
        let http_date = time
            .with_timezone(&Utc)
            .format("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        set("last-modified", &http_date);
    }
    if bucket.versioning.is_some() {
        set("x-amz-version-id", object.version());
    }
    if let (Some(mode), Some(until)) = (&object.lock_mode, object.retain_until) {
        set("x-amz-object-lock-mode", mode);
        set("x-amz-object-lock-retain-until-date", &iso(until));
    }
    if object.legal_hold {
        set("x-amz-object-lock-legal-hold", "ON");
    }
    let data = match range {
        Some((start, end)) => {
            let span = format!("bytes {start}-{end}/{}", object.size);
            set("content-range", &span);
            object.body[start..=end].to_vec()
        }
        None => object.body,
    };
    set("content-length", &data.len().to_string());
    if range.is_some() {
        *response.status_mut() = StatusCode::PARTIAL_CONTENT;
    }
    *response.body_mut() = data.into();
    Ok(response)
}

/// First and last byte of a single range. `None` if the header is not a valid
/// single range, which HTTP says to ignore.
fn parse_range(value: &str, size: usize) -> Option<Result<(usize, usize), S3Error>> {
    let (first, last) = value.strip_prefix("bytes=")?.split_once('-')?;
    let (start, end) = if first.is_empty() {
        let count: usize = last.parse().ok()?;
        if count == 0 {
            (size, size)
        } else {
            (size.saturating_sub(count), size.saturating_sub(1))
        }
    } else {
        let end = if last.is_empty() {
            usize::MAX
        } else {
            last.parse().ok()?
        };
        (first.parse().ok()?, end.min(size.saturating_sub(1)))
    };
    Some(if start < size && start <= end {
        Ok((start, end))
    } else {
        Err(S3Error::new(
            416,
            "InvalidRange",
            "The requested range is not satisfiable",
        ))
    })
}

async fn delete_key(
    State(state): State<Arc<S3State>>,
    Path((name, key)): Path<(String, String)>,
    Query(params): Query<Params>,
    headers: HeaderMap,
) -> Reply {
    let _turn = crate::persistence::take_turn(&TURN);
    if let Some(what) = selector(&params) {
        return Err(not_implemented(&format!("DELETE ?{what} on an object")));
    }
    let _guard = state.lock();
    let bucket = state.bucket(&name)?;
    let marker = delete_object(&state, &bucket, &key, &params, &headers)?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Some(id) = &marker {
        set_header(&mut response, "x-amz-delete-marker", "true");
        set_header(&mut response, "x-amz-version-id", id);
    } else if let Some(id) = params.get("versionId") {
        set_header(&mut response, "x-amz-version-id", id);
    }
    Ok(response)
}

/// Deletes one version, or hides the object behind a delete marker and returns
/// the marker's version. Deleting something that does not exist succeeds.
fn delete_object(
    state: &S3State,
    bucket: &S3Bucket,
    key: &str,
    params: &Params,
    headers: &HeaderMap,
) -> Result<Option<String>, S3Error> {
    let arn = object_arn(&bucket.name, key);
    let ctx = context(headers, params, &LockRequest::default());
    let mut versions = state.versions_of(&bucket.name, key);

    let marker = if let Some(id) = params.get("versionId") {
        check_policy(bucket, "s3:DeleteObjectVersion", &arn, &ctx)?;
        let bypass = bypass_header(headers);
        if bypass {
            check_policy(bucket, "s3:BypassGovernanceRetention", &arn, &ctx)?;
        }
        let found = versions.iter().find(|v| v.version() == id);
        if let Some(why) = found.and_then(|v| v.protection(bypass)) {
            return Err(denied(format!(
                "Access Denied because object protected by object lock ({why})."
            )));
        }
        versions.retain(|v| v.version() != id);
        None
    } else {
        check_policy(bucket, "s3:DeleteObject", &arn, &ctx)?;
        if bucket.versioning.is_none() {
            versions.clear();
            None
        } else {
            let marker = S3Object {
                key: key.to_string(),
                last_modified: iso(Utc::now()),
                version_id: new_version_id(bucket),
                delete_marker: true,
                ..Default::default()
            };
            let id = marker.version().to_string();
            add_version(&mut versions, marker);
            Some(id)
        }
    };
    state.save(&bucket.name, key, versions);
    Ok(marker)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locked(mode: &str, days: i64) -> S3Object {
        S3Object {
            lock_mode: Some(mode.to_string()),
            retain_until: Some(Utc::now() + Duration::days(days)),
            ..Default::default()
        }
    }

    fn state(object_lock: bool) -> (S3State, S3Bucket) {
        let state = S3State::new(&None);
        let mut headers = HeaderMap::new();
        if object_lock {
            headers.insert(
                "x-amz-bucket-object-lock-enabled",
                HeaderValue::from_static("true"),
            );
        }
        create_bucket(&state, "b".to_string(), &headers, "").unwrap();
        let bucket = state.bucket("b").unwrap();
        (state, bucket)
    }

    fn upload(state: &S3State, bucket: &S3Bucket, data: &str) -> Result<S3Object, S3Error> {
        let none = (Params::new(), HeaderMap::new());
        put_object(state, bucket, "k", &none.0, &none.1, data.into())?;
        state.object("b", "k", &none.0)
    }

    #[test]
    fn etag_computation() {
        let etag = compute_etag(b"hello");
        // MD5 of "hello" = 5d41402abc4b2a76b9719d911017c592
        assert_eq!(etag, "\"5d41402abc4b2a76b9719d911017c592\"");
    }

    #[test]
    fn protection_by_mode() {
        assert!(locked(COMPLIANCE, 1).protection(true).is_some());
        assert!(locked(GOVERNANCE, 1).protection(false).is_some());
        assert!(locked(GOVERNANCE, 1).protection(true).is_none());
        assert!(locked(COMPLIANCE, -1).protection(false).is_none());
        let mut held = locked(GOVERNANCE, -1);
        held.legal_hold = true;
        assert!(held.protection(true).is_some());
    }

    #[test]
    fn retention_changes() {
        let to = |mode: &str, days| Some((mode.to_string(), Utc::now() + Duration::days(days)));
        let change = |mode, new, bypass| change_retention(&mut locked(mode, 5), new, bypass);
        assert!(change(COMPLIANCE, to(COMPLIANCE, 6), false).is_ok());
        assert!(change(COMPLIANCE, to(COMPLIANCE, 4), true).is_err());
        assert!(change(COMPLIANCE, to(GOVERNANCE, 6), true).is_err());
        assert!(change(COMPLIANCE, None, true).is_err());
        assert!(change(GOVERNANCE, to(GOVERNANCE, 4), false).is_err());
        assert!(change(GOVERNANCE, to(GOVERNANCE, 4), true).is_ok());
        assert!(change(GOVERNANCE, to(COMPLIANCE, 6), false).is_ok());
    }

    #[test]
    fn locked_bucket_keeps_versions() {
        let (state, mut bucket) = state(true);
        bucket.settings.insert(
            "object-lock".to_string(),
            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>".to_string(),
        );
        let first = upload(&state, &bucket, "1").unwrap();
        assert!(first.retained());
        upload(&state, &bucket, "2").unwrap();

        let headers = HeaderMap::new();
        let version = Params::from([("versionId".to_string(), first.version().to_string())]);
        let refused = delete_object(&state, &bucket, "k", &version, &headers).unwrap_err();
        assert_eq!(refused.code, "AccessDenied");
        assert_eq!(state.object("b", "k", &version).unwrap().body, b"1");

        let marker = delete_object(&state, &bucket, "k", &Params::new(), &headers).unwrap();
        assert!(marker.is_some());
        assert_eq!(state.versions_of("b", "k").len(), 3);
        let gone = state.object("b", "k", &Params::new()).unwrap_err();
        assert_eq!(gone.code, "NoSuchKey");
    }

    #[test]
    fn bucket_without_versioning_overwrites() {
        let (state, bucket) = state(false);
        upload(&state, &bucket, "1").unwrap();
        assert_eq!(upload(&state, &bucket, "2").unwrap().body, b"2");
        assert_eq!(state.versions_of("b", "k").len(), 1);
        delete_object(&state, &bucket, "k", &Params::new(), &HeaderMap::new()).unwrap();
        assert!(state.versions_of("b", "k").is_empty());
    }

    #[test]
    fn chunked_bodies() {
        let mut headers = HeaderMap::new();
        headers.insert("content-encoding", HeaderValue::from_static("aws-chunked"));
        let body = Bytes::from(
            "3;chunk-signature=x\r\nabc\r\n2\r\nde\r\n0\r\nx-amz-checksum-crc32:a\r\n\r\n",
        );
        assert_eq!(decode_body(&headers, &body).unwrap(), b"abcde");
        assert!(decode_body(&headers, &Bytes::from("5\r\nabc")).is_err());
    }

    #[test]
    fn ranges() {
        let ok = |r| parse_range(r, 10).unwrap().unwrap();
        assert_eq!(ok("bytes=2-4"), (2, 4));
        assert_eq!(ok("bytes=8-"), (8, 9));
        assert_eq!(ok("bytes=-3"), (7, 9));
        assert!(parse_range("bytes=10-", 10).unwrap().is_err());
        assert!(parse_range("lines=1-2", 10).is_none());
    }
}
