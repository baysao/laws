//! Amazon S3 Vectors: vector buckets, vector indexes, and vectors.
//!
//! The control plane is real; the data plane is an in-memory similarity search.
//! `QueryVectors` computes cosine or euclidean distance over the stored float32
//! vectors and returns the `topK` nearest. Nothing is persisted to disk and no
//! ANN index is built, so this is exact search over every vector in the index.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use axum::routing::post;
use serde_json::{json, Map, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::rest_json;
use crate::protocol::tags::{self, Tags};

const NO_SUCH_BUCKET: &str = "The specified vector bucket could not be found";
const NO_SUCH_INDEX: &str = "The specified vector index could not be found";
const BUCKET_EXISTS: &str = "The vector bucket already exists";
const INDEX_EXISTS: &str = "The vector index already exists";

const MAX_TAGS: usize = 50;
const MAX_DIMENSION: usize = 4096;
const MAX_NON_FILTERABLE: usize = 10;
const DEFAULT_TOP_K: usize = 10;

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct VectorBucket {
    pub name: String,
    pub arn: String,
    pub creation_time: f64,
    pub tags: Tags,
    pub policy: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct VectorIndex {
    pub bucket_name: String,
    pub name: String,
    pub arn: String,
    pub creation_time: f64,
    pub data_type: String,
    pub dimension: usize,
    pub distance_metric: String,
    pub non_filterable_metadata_keys: Vec<String>,
    pub tags: Tags,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct StoredVector {
    pub key: String,
    pub data: Vec<f32>,
    pub metadata: Map<String, Value>,
}

#[derive(Default)]
pub struct S3VectorsState {
    pub buckets: PersistedDashMap<VectorBucket>,
    pub indexes: PersistedDashMap<VectorIndex>,
    // Indexed by `<bucket>/<index>`, since vector keys are only unique per index.
    pub vectors: PersistedDashMap<Vec<StoredVector>>,
}

impl S3VectorsState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            buckets: PersistedDashMap::new("s3vectors_buckets", db),
            indexes: PersistedDashMap::new("s3vectors_indexes", db),
            vectors: PersistedDashMap::new("s3vectors_vectors", db),
        }
    }
}

type App = State<Arc<S3VectorsState>>;
type Reply = Result<Value, LawsError>;

// ---------------------------------------------------------------------------
// Router. Every operation is a root-path POST with the operation name as the
// path, which is how the S3 Vectors REST model is wired in the SDKs.
// ---------------------------------------------------------------------------

pub fn router(state: Arc<S3VectorsState>) -> axum::Router {
    axum::Router::new()
        .route("/CreateVectorBucket", post(create_vector_bucket_h))
        .route("/GetVectorBucket", post(get_vector_bucket_h))
        .route("/ListVectorBuckets", post(list_vector_buckets_h))
        .route("/DeleteVectorBucket", post(delete_vector_bucket_h))
        .route("/PutVectorBucketPolicy", post(put_vector_bucket_policy_h))
        .route("/GetVectorBucketPolicy", post(get_vector_bucket_policy_h))
        .route(
            "/DeleteVectorBucketPolicy",
            post(delete_vector_bucket_policy_h),
        )
        .route("/CreateIndex", post(create_index_h))
        .route("/GetIndex", post(get_index_h))
        .route("/ListIndexes", post(list_indexes_h))
        .route("/DeleteIndex", post(delete_index_h))
        .route("/PutVectors", post(put_vectors_h))
        .route("/GetVectors", post(get_vectors_h))
        .route("/ListVectors", post(list_vectors_h))
        .route("/DeleteVectors", post(delete_vectors_h))
        .route("/QueryVectors", post(query_vectors_h))
        .route("/TagResource", post(tag_resource_h))
        .route("/UntagResource", post(untag_resource_h))
        .route("/ListTagsForResource", post(list_tags_for_resource_h))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn validation(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ValidationException".into(),
        status: 400,
        message: message.into(),
    }
}

fn not_found(code: &'static str, message: &str) -> LawsError {
    LawsError::Service {
        code: code.into(),
        status: 404,
        message: message.into(),
    }
}

fn already_exists(code: &'static str, message: &str) -> LawsError {
    LawsError::Service {
        code: code.into(),
        status: 409,
        message: message.into(),
    }
}

fn parse(body: &Bytes) -> Result<Value, LawsError> {
    serde_json::from_slice(body).map_err(|_| validation("The request body is not valid JSON."))
}

fn str_field(value: &Value, name: &str) -> Option<String> {
    value.get(name).and_then(|v| v.as_str()).map(String::from)
}

/// S3 Vectors names: lowercase alphanumerics, hyphens, and dots; 3-63 chars, no
/// IPv4 literal, none of the reserved S3 prefixes or suffixes.
fn validate_name(name: &str, kind: &str) -> Result<(), LawsError> {
    if name.len() < 3 || name.len() > 63 {
        return Err(validation(format!(
            "{kind} name must be between 3 and 63 characters long."
        )));
    }
    let valid = name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.');
    if !valid || !name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit()) {
        return Err(validation(format!(
            "{kind} name must start with a letter or digit and contain only lowercase letters, digits, hyphens, and dots."
        )));
    }
    if name.parse::<std::net::Ipv4Addr>().is_ok() {
        return Err(validation(format!(
            "{kind} name must not be formatted as an IP address."
        )));
    }
    if name.starts_with("sthree-")
        || name.ends_with("-s3alias")
        || name.ends_with("--x-s3")
        || name.starts_with("amzn-s3-demo-")
    {
        return Err(validation(format!(
            "{kind} name must not begin with a reserved prefix or end with a reserved suffix."
        )));
    }
    Ok(())
}

fn validate_tags(tags: &Tags) -> Result<(), LawsError> {
    if tags.len() > MAX_TAGS {
        return Err(validation(format!(
            "A resource may have at most {MAX_TAGS} tags."
        )));
    }
    for key in tags.keys() {
        if key.is_empty() || key.len() > 128 {
            return Err(validation("Tag keys must be between 1 and 128 characters long."));
        }
        if key.to_ascii_lowercase().starts_with("aws:") {
            return Err(validation("Tag keys must not use the reserved 'aws:' prefix."));
        }
        let value = tags.get(key).map(String::as_str).unwrap_or("");
        if value.len() > 256 {
            return Err(validation(
                "Tag values must be at most 256 characters long.",
            ));
        }
    }
    Ok(())
}

fn bucket_arn(name: &str) -> String {
    format!(
        "arn:aws:s3vectors:{}:{}:bucket/{}",
        region(),
        account_id(),
        name
    )
}

fn index_arn(bucket_arn: &str, name: &str) -> String {
    format!("{bucket_arn}/index/{name}")
}

/// Resolves a bucket from either `vectorBucketName` or `vectorBucketArn`, which
/// is how every request addresses a bucket. Supplying both is an error.
fn resolve_bucket(state: &S3VectorsState, body: &Value) -> Result<VectorBucket, LawsError> {
    let name = str_field(body, "vectorBucketName");
    let arn = str_field(body, "vectorBucketArn");
    match (name, arn) {
        (Some(n), None) => state
            .buckets
            .get(&n)
            .map(|b| b.value().clone())
            .ok_or_else(|| not_found("NotFoundException", NO_SUCH_BUCKET)),
        (None, Some(a)) => state
            .buckets
            .iter()
            .find(|entry| entry.value().arn == a)
            .map(|entry| entry.value().clone())
            .ok_or_else(|| not_found("NotFoundException", NO_SUCH_BUCKET)),
        (Some(_), Some(_)) => Err(validation(
            "Specify either vectorBucketName or vectorBucketArn, but not both.",
        )),
        (None, None) => Err(validation(
            "Specify either vectorBucketName or vectorBucketArn.",
        )),
    }
}

/// Resolves an index from `indexName` or `indexArn` within an already resolved
/// bucket. The ARN must belong to that bucket.
fn resolve_index(
    state: &S3VectorsState,
    bucket: &VectorBucket,
    body: &Value,
) -> Result<VectorIndex, LawsError> {
    let name = str_field(body, "indexName");
    let arn = str_field(body, "indexArn");
    let key = match (name, arn) {
        (Some(n), None) => n,
        (None, Some(a)) => a.rsplit('/').next().unwrap_or("").to_string(),
        (Some(_), Some(_)) => {
            return Err(validation(
                "Specify either indexName or indexArn, but not both.",
            ))
        }
        (None, None) => return Err(validation("Specify either indexName or indexArn.")),
    };
    state
        .indexes
        .get(&format!("{}/{}", bucket.name, key))
        .map(|i| i.value().clone())
        .ok_or_else(|| not_found("NotFoundException", NO_SUCH_INDEX))
}

fn vector_key(bucket: &str, index: &str) -> String {
    format!("{bucket}/{index}")
}

fn load_vectors(state: &S3VectorsState, bucket: &str, index: &str) -> Vec<StoredVector> {
    state
        .vectors
        .get(&vector_key(bucket, index))
        .map(|v| v.value().clone())
        .unwrap_or_default()
}

fn store_vectors(
    state: &S3VectorsState,
    bucket: &str,
    index: &str,
    vectors: Vec<StoredVector>,
) {
    state.vectors.insert(vector_key(bucket, index), vectors);
}

/// Decodes a base64 `nextToken` into an offset. Tokens are opaque to callers.
fn decode_token(token: &str) -> Result<usize, LawsError> {
    base64_decode(token)
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|text| text.parse::<usize>().ok())
        .ok_or_else(|| {
            LawsError::Service {
                code: "InvalidNextTokenException".into(),
                status: 400,
                message: "The next token is not valid.".into(),
            }
        })
}

fn encode_token(offset: usize) -> String {
    base64_encode(offset.to_string().as_bytes())
}

// Small base64 (standard alphabet, padded) so the token format matches what the
// SDKs see without pulling a dependency for it.
fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn value(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| *b != b'=').collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, byte) in chunk.iter().enumerate() {
            n |= (value(*byte)? as u32) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

fn paginate<T: Clone>(items: &[T], body: &Value) -> Result<(Vec<T>, Option<String>), LawsError> {
    let start = match body.get("nextToken").and_then(|v| v.as_str()) {
        Some(token) if !token.is_empty() => decode_token(token)?,
        _ => 0,
    };
    let max = body
        .get("maxResults")
        .and_then(|v| v.as_u64())
        .map(|v| v as usize)
        .unwrap_or(100)
        .clamp(1, 500);
    let end = (start + max).min(items.len());
    let page = if start >= items.len() {
        Vec::new()
    } else {
        items[start..end].to_vec()
    };
    let token = if end < items.len() {
        Some(encode_token(end))
    } else {
        None
    };
    Ok((page, token))
}

// ---------------------------------------------------------------------------
// Metadata filter DSL
// ---------------------------------------------------------------------------

enum Node {
    All(Vec<Node>),
    Any(Vec<Node>),
    /// `$eq` requires the field to be present and match.
    Eq(String, Value),
    /// `$ne` matches when the field is absent, per S3 Vectors semantics.
    Ne(String, Value),
    Ordered(String, Order, f64),
    /// `$in` / `$nin` over a candidate list.
    Membership(String, Vec<Value>, bool),
    Exists(String, bool),
}

#[derive(Clone, Copy)]
enum Order {
    Gt,
    Gte,
    Lt,
    Lte,
}

impl Node {
    fn matches(&self, metadata: &Map<String, Value>) -> bool {
        match self {
            Node::All(nodes) => nodes.iter().all(|n| n.matches(metadata)),
            Node::Any(nodes) => nodes.iter().any(|n| n.matches(metadata)),
            Node::Eq(field, expected) => metadata
                .get(field)
                .map(|actual| value_matches(actual, expected))
                .unwrap_or(false),
            Node::Ne(field, expected) => metadata
                .get(field)
                .map(|actual| !value_matches(actual, expected))
                .unwrap_or(true),
            Node::Ordered(field, order, expected) => metadata
                .get(field)
                .and_then(|v| v.as_f64())
                .map(|actual| match order {
                    Order::Gt => actual > *expected,
                    Order::Gte => actual >= *expected,
                    Order::Lt => actual < *expected,
                    Order::Lte => actual <= *expected,
                })
                .unwrap_or(false),
            Node::Membership(field, candidates, include) => {
                let found = metadata.get(field).map(|actual| {
                    candidates
                        .iter()
                        .any(|candidate| value_matches(actual, candidate))
                });
                match found {
                    Some(matched) => matched == *include,
                    // `$nin` matches a missing field, `$in` does not.
                    None => !*include,
                }
            }
            Node::Exists(field, expected) => metadata.contains_key(field) == *expected,
        }
    }
}

/// A list-valued metadata field matches when any element matches, which is how
/// S3 Vectors treats multi-valued tags.
fn value_matches(actual: &Value, expected: &Value) -> bool {
    match actual {
        Value::Array(items) => items.iter().any(|item| scalar_matches(item, expected)),
        _ => scalar_matches(actual, expected),
    }
}

fn scalar_matches(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Number(a), Value::Number(b)) => {
            matches!((a.as_f64(), b.as_f64()), (Some(a), Some(b)) if a == b)
        }
        (Value::String(a), Value::String(b)) => a == b,
        (Value::Bool(a), Value::Bool(b)) => a == b,
        _ => false,
    }
}

fn compile_filter(filter: &Value) -> Result<Node, LawsError> {
    let clauses = match filter {
        Value::Null => return Ok(Node::All(Vec::new())),
        Value::Object(map) if !map.is_empty() => map,
        _ => return Err(validation("A metadata filter must be a non-empty object.")),
    };

    let mut nodes = Vec::new();
    for (key, operand) in clauses {
        match key.as_str() {
            "$and" | "$or" => {
                let array = operand.as_array().ok_or_else(|| {
                    validation(format!("{key} requires a non-empty array of filters."))
                })?;
                if array.is_empty() {
                    return Err(validation(format!(
                        "{key} requires a non-empty array of filters."
                    )));
                }
                let mut children = Vec::new();
                for child in array {
                    children.push(compile_filter(child)?);
                }
                nodes.push(if key == "$and" {
                    Node::All(children)
                } else {
                    Node::Any(children)
                });
            }
            other if other.starts_with('$') => {
                return Err(validation(format!(
                    "Unsupported metadata filter operator: {other}"
                )))
            }
            field => nodes.push(compile_field(field, operand)?),
        }
    }
    Ok(Node::All(nodes))
}

fn compile_field(field: &str, predicate: &Value) -> Result<Node, LawsError> {
    let operators = match predicate {
        Value::Object(map) if !map.is_empty() => map,
        Value::Object(_) => {
            return Err(validation(format!(
                "The predicate for metadata field {field} must not be empty."
            )))
        }
        // A bare scalar is shorthand for `$eq`.
        scalar => return Ok(Node::Eq(field.to_string(), scalar.clone())),
    };

    let mut nodes = Vec::new();
    for (op, operand) in operators {
        nodes.push(match op.as_str() {
            "$eq" => Node::Eq(field.to_string(), compile_scalar(op, operand)?),
            "$ne" => Node::Ne(field.to_string(), compile_scalar(op, operand)?),
            "$gt" => Node::Ordered(field.to_string(), Order::Gt, compile_number(op, operand)?),
            "$gte" => Node::Ordered(field.to_string(), Order::Gte, compile_number(op, operand)?),
            "$lt" => Node::Ordered(field.to_string(), Order::Lt, compile_number(op, operand)?),
            "$lte" => Node::Ordered(field.to_string(), Order::Lte, compile_number(op, operand)?),
            "$in" => Node::Membership(field.to_string(), compile_list(op, operand)?, true),
            "$nin" => Node::Membership(field.to_string(), compile_list(op, operand)?, false),
            "$exists" => Node::Exists(
                field.to_string(),
                operand
                    .as_bool()
                    .ok_or_else(|| validation("$exists requires a boolean operand."))?,
            ),
            other => {
                return Err(validation(format!(
                    "Unsupported metadata filter operator: {other}"
                )))
            }
        });
    }
    Ok(Node::All(nodes))
}

fn compile_scalar(op: &str, operand: &Value) -> Result<Value, LawsError> {
    match operand {
        Value::String(_) | Value::Number(_) | Value::Bool(_) => Ok(operand.clone()),
        _ => Err(validation(format!(
            "{op} requires a string, number, or boolean operand."
        ))),
    }
}

fn compile_number(op: &str, operand: &Value) -> Result<f64, LawsError> {
    operand
        .as_f64()
        .ok_or_else(|| validation(format!("{op} requires a numeric operand.")))
}

fn compile_list(op: &str, operand: &Value) -> Result<Vec<Value>, LawsError> {
    let array = operand.as_array().ok_or_else(|| {
        validation(format!(
            "{op} requires a non-empty array of primitive values."
        ))
    })?;
    if array.is_empty() {
        return Err(validation(format!(
            "{op} requires a non-empty array of primitive values."
        )));
    }
    array
        .iter()
        .map(|candidate| compile_scalar(op, candidate))
        .collect()
}

// ---------------------------------------------------------------------------
// Distance
// ---------------------------------------------------------------------------

fn distance(metric: &str, a: &[f32], b: &[f32]) -> f64 {
    if metric == "cosine" {
        let mut dot = 0.0f64;
        let mut na = 0.0f64;
        let mut nb = 0.0f64;
        for (x, y) in a.iter().zip(b.iter()) {
            dot += (*x as f64) * (*y as f64);
            na += (*x as f64) * (*x as f64);
            nb += (*y as f64) * (*y as f64);
        }
        if na == 0.0 || nb == 0.0 {
            return 1.0;
        }
        let similarity = dot / (na.sqrt() * nb.sqrt());
        (1.0 - similarity).clamp(0.0, 2.0)
    } else {
        a.iter()
            .zip(b.iter())
            .map(|(x, y)| {
                let d = (*x as f64) - (*y as f64);
                d * d
            })
            .sum::<f64>()
            .sqrt()
    }
}

// ---------------------------------------------------------------------------
// Bucket operations
// ---------------------------------------------------------------------------

fn create_vector_bucket(state: &S3VectorsState, body: Value) -> Reply {
    let name = str_field(&body, "vectorBucketName")
        .ok_or_else(|| validation("vectorBucketName is required."))?;
    validate_name(&name, "Vector bucket")?;
    if state.buckets.contains_key(&name) {
        return Err(already_exists("ConflictException", BUCKET_EXISTS));
    }
    let tags = body
        .get("tags")
        .cloned()
        .map(|v| tags::from_map(&v))
        .unwrap_or_default();
    validate_tags(&tags)?;

    let arn = bucket_arn(&name);
    state.buckets.insert(
        name.clone(),
        VectorBucket {
            name,
            arn: arn.clone(),
            creation_time: now(),
            tags,
            policy: None,
        },
    );
    Ok(json!({ "vectorBucketArn": arn }))
}

fn get_vector_bucket(state: &S3VectorsState, body: Value) -> Reply {
    let bucket = resolve_bucket(state, &body)?;
    let mut rep = json!({
        "vectorBucketName": bucket.name,
        "vectorBucketArn": bucket.arn,
        "creationTime": bucket.creation_time,
    });
    if let Some(config) = body.get("encryptionConfiguration") {
        rep["encryptionConfiguration"] = config.clone();
    }
    Ok(json!({ "vectorBucket": rep }))
}

fn list_vector_buckets(state: &S3VectorsState, body: Value) -> Reply {
    let prefix = str_field(&body, "prefix").unwrap_or_default();
    let mut buckets: Vec<VectorBucket> = state
        .buckets
        .iter()
        .filter(|entry| entry.value().name.starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .collect();
    buckets.sort_by(|a, b| a.name.cmp(&b.name));

    let (page, next) = paginate(&buckets, &body)?;
    let summaries: Vec<Value> = page
        .iter()
        .map(|b| {
            json!({
                "vectorBucketName": b.name,
                "vectorBucketArn": b.arn,
                "creationTime": b.creation_time,
            })
        })
        .collect();
    let mut out = json!({ "vectorBuckets": summaries });
    if let Some(token) = next {
        out["nextToken"] = json!(token);
    }
    Ok(out)
}

fn delete_vector_bucket(state: &S3VectorsState, body: Value) -> Reply {
    let bucket = resolve_bucket(state, &body)?;
    // A bucket with indexes cannot be deleted; the caller must empty it first.
    let has_indexes = state
        .indexes
        .iter()
        .any(|entry| entry.value().bucket_name == bucket.name);
    if has_indexes {
        return Err(validation(
            "The vector bucket is not empty. Delete all indexes before deleting the bucket.",
        ));
    }
    state.buckets.remove(&bucket.name);
    Ok(json!({}))
}

fn put_vector_bucket_policy(state: &S3VectorsState, body: Value) -> Reply {
    let bucket = resolve_bucket(state, &body)?;
    let raw = str_field(&body, "policy")
        .ok_or_else(|| validation("policy is required."))?;
    let parsed: Value = serde_json::from_str(&raw).map_err(|_| {
        validation("The policy document must be a valid JSON object.")
    })?;
    if !parsed.is_object() {
        return Err(validation("The policy document must be a valid JSON object."));
    }
    let mut updated = bucket.clone();
    updated.policy = Some(raw);
    state.buckets.insert(bucket.name, updated);
    Ok(json!({}))
}

fn get_vector_bucket_policy(state: &S3VectorsState, body: Value) -> Reply {
    let bucket = resolve_bucket(state, &body)?;
    let policy = bucket.policy.ok_or_else(|| {
        LawsError::Service {
            code: "NotFoundException".into(),
            status: 404,
            message: "The vector bucket policy does not exist".into(),
        }
    })?;
    Ok(json!({ "policy": policy }))
}

fn delete_vector_bucket_policy(state: &S3VectorsState, body: Value) -> Reply {
    let bucket = resolve_bucket(state, &body)?;
    let mut updated = bucket.clone();
    updated.policy = None;
    state.buckets.insert(bucket.name, updated);
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Index operations
// ---------------------------------------------------------------------------

fn create_index(state: &S3VectorsState, body: Value) -> Reply {
    let bucket = resolve_bucket(state, &body)?;
    let name = str_field(&body, "indexName").ok_or_else(|| validation("indexName is required."))?;
    validate_name(&name, "Vector index")?;

    let key = format!("{}/{}", bucket.name, name);
    if state.indexes.contains_key(&key) {
        return Err(already_exists("ConflictException", INDEX_EXISTS));
    }

    let data_type = str_field(&body, "dataType").unwrap_or_else(|| "float32".into());
    if data_type != "float32" {
        return Err(validation("dataType must be float32."));
    }

    let dimension = body
        .get("dimension")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| validation("dimension is required."))? as usize;
    if dimension == 0 || dimension > MAX_DIMENSION {
        return Err(validation(format!(
            "dimension must be between 1 and {MAX_DIMENSION}."
        )));
    }

    let distance_metric = str_field(&body, "distanceMetric").unwrap_or_else(|| "cosine".into());
    if distance_metric != "cosine" && distance_metric != "euclidean" {
        return Err(validation(
            "distanceMetric must be either cosine or euclidean.",
        ));
    }

    let non_filterable: Vec<String> = body
        .get("metadataConfiguration")
        .and_then(|c| c.get("nonFilterableMetadataKeys"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if non_filterable.len() > MAX_NON_FILTERABLE {
        return Err(validation(format!(
            "At most {MAX_NON_FILTERABLE} non-filterable metadata keys are allowed."
        )));
    }

    let tags = body
        .get("tags")
        .cloned()
        .map(|v| tags::from_map(&v))
        .unwrap_or_default();
    validate_tags(&tags)?;

    let arn = index_arn(&bucket.arn, &name);
    state.indexes.insert(
        key,
        VectorIndex {
            bucket_name: bucket.name,
            name,
            arn: arn.clone(),
            creation_time: now(),
            data_type,
            dimension,
            distance_metric,
            non_filterable_metadata_keys: non_filterable,
            tags,
        },
    );
    Ok(json!({ "indexArn": arn }))
}

fn get_index(state: &S3VectorsState, body: Value) -> Reply {
    let bucket = resolve_bucket(state, &body)?;
    let index = resolve_index(state, &bucket, &body)?;
    let mut rep = json!({
        "creationTime": index.creation_time,
        "vectorBucketName": index.bucket_name,
        "indexName": index.name,
        "indexArn": index.arn,
        "dataType": index.data_type,
        "dimension": index.dimension,
        "distanceMetric": index.distance_metric,
    });
    if !index.non_filterable_metadata_keys.is_empty() {
        rep["metadataConfiguration"] = json!({
            "nonFilterableMetadataKeys": index.non_filterable_metadata_keys,
        });
    }
    Ok(json!({ "index": rep }))
}

fn list_indexes(state: &S3VectorsState, body: Value) -> Reply {
    let bucket = resolve_bucket(state, &body)?;
    let prefix = str_field(&body, "prefix").unwrap_or_default();
    let mut indexes: Vec<VectorIndex> = state
        .indexes
        .iter()
        .filter(|entry| {
            entry.value().bucket_name == bucket.name && entry.value().name.starts_with(&prefix)
        })
        .map(|entry| entry.value().clone())
        .collect();
    indexes.sort_by(|a, b| a.name.cmp(&b.name));

    let (page, next) = paginate(&indexes, &body)?;
    let summaries: Vec<Value> = page
        .iter()
        .map(|i| {
            json!({
                "creationTime": i.creation_time,
                "vectorBucketName": i.bucket_name,
                "indexName": i.name,
                "indexArn": i.arn,
            })
        })
        .collect();
    let mut out = json!({ "indexes": summaries });
    if let Some(token) = next {
        out["nextToken"] = json!(token);
    }
    Ok(out)
}

fn delete_index(state: &S3VectorsState, body: Value) -> Reply {
    let bucket = resolve_bucket(state, &body)?;
    let index = resolve_index(state, &bucket, &body)?;
    state.indexes.remove(&format!("{}/{}", bucket.name, index.name));
    state.vectors.remove(&vector_key(&bucket.name, &index.name));
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Vector operations
// ---------------------------------------------------------------------------

fn parse_vector(value: &Value) -> Result<(String, Vec<f32>, Map<String, Value>), LawsError> {
    let key = str_field(value, "key")
        .ok_or_else(|| validation("Each vector requires a key."))?;
    let floats = value
        .get("data")
        .and_then(|d| d.get("float32"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| validation("Each vector requires data.float32."))?;
    let data: Vec<f32> = floats
        .iter()
        .map(|v| {
            v.as_f64()
                .map(|f| f as f32)
                .ok_or_else(|| validation("data.float32 must contain only numbers."))
        })
        .collect::<Result<_, _>>()?;
    let metadata = value
        .get("metadata")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    Ok((key, data, metadata))
}

fn put_vectors(state: &S3VectorsState, body: Value) -> Reply {
    let bucket = resolve_bucket(state, &body)?;
    let index = resolve_index(state, &bucket, &body)?;
    let incoming = body
        .get("vectors")
        .and_then(|v| v.as_array())
        .ok_or_else(|| validation("vectors is required."))?;
    if incoming.is_empty() {
        return Err(validation("vectors must not be empty."));
    }

    let mut parsed = Vec::with_capacity(incoming.len());
    for value in incoming {
        let (key, data, metadata) = parse_vector(value)?;
        if data.len() != index.dimension {
            return Err(validation(format!(
                "Vector {key} has dimension {}, expected {}.",
                data.len(),
                index.dimension
            )));
        }
        parsed.push(StoredVector {
            key,
            data,
            metadata,
        });
    }

    // Writes are upserts keyed by vector key.
    let mut existing = load_vectors(state, &bucket.name, &index.name);
    for vector in parsed {
        match existing
            .iter_mut()
            .find(|stored| stored.key == vector.key)
        {
            Some(slot) => *slot = vector,
            None => existing.push(vector),
        }
    }
    store_vectors(state, &bucket.name, &index.name, existing);
    Ok(json!({}))
}

fn get_vectors(state: &S3VectorsState, body: Value) -> Reply {
    let bucket = resolve_bucket(state, &body)?;
    let index = resolve_index(state, &bucket, &body)?;
    let keys: Vec<String> = body
        .get("keys")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    // Both flags default to true; the caller opts out explicitly.
    let return_data = body
        .get("returnData")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let return_metadata = body
        .get("returnMetadata")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let stored = load_vectors(state, &bucket.name, &index.name);
    let vectors: Vec<Value> = keys
        .iter()
        .filter_map(|key| stored.iter().find(|v| &v.key == key))
        .map(|v| {
            let mut rep = json!({ "key": v.key });
            if return_data {
                rep["data"] = json!({ "float32": v.data });
            }
            if return_metadata {
                rep["metadata"] = json!(v.metadata);
            }
            rep
        })
        .collect();
    Ok(json!({ "vectors": vectors }))
}

fn list_vectors(state: &S3VectorsState, body: Value) -> Reply {
    let bucket = resolve_bucket(state, &body)?;
    let index = resolve_index(state, &bucket, &body)?;
    let return_data = body
        .get("returnData")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let return_metadata = body
        .get("returnMetadata")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let stored = load_vectors(state, &bucket.name, &index.name);
    let (page, next) = paginate(&stored, &body)?;
    let vectors: Vec<Value> = page
        .iter()
        .map(|v| {
            let mut rep = json!({ "key": v.key });
            if return_data {
                rep["data"] = json!({ "float32": v.data });
            }
            if return_metadata {
                rep["metadata"] = json!(v.metadata);
            }
            rep
        })
        .collect();
    let mut out = json!({ "vectors": vectors });
    if let Some(token) = next {
        out["nextToken"] = json!(token);
    }
    Ok(out)
}

fn delete_vectors(state: &S3VectorsState, body: Value) -> Reply {
    let bucket = resolve_bucket(state, &body)?;
    let index = resolve_index(state, &bucket, &body)?;
    let keys: Vec<String> = body
        .get("keys")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if keys.is_empty() {
        return Err(validation("keys must not be empty."));
    }

    let mut stored = load_vectors(state, &bucket.name, &index.name);
    stored.retain(|v| !keys.contains(&v.key));
    store_vectors(state, &bucket.name, &index.name, stored);
    Ok(json!({}))
}

fn query_vectors(state: &S3VectorsState, body: Value) -> Reply {
    let bucket = resolve_bucket(state, &body)?;
    let index = resolve_index(state, &bucket, &body)?;

    let query = body
        .get("queryVector")
        .and_then(|q| q.get("float32"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| validation("queryVector.float32 is required."))?;
    let query: Vec<f32> = query
        .iter()
        .map(|v| {
            v.as_f64()
                .map(|f| f as f32)
                .ok_or_else(|| validation("queryVector.float32 must contain only numbers."))
        })
        .collect::<Result<_, _>>()?;
    if query.len() != index.dimension {
        return Err(validation(format!(
            "queryVector has dimension {}, expected {}.",
            query.len(),
            index.dimension
        )));
    }

    let filter_node = match body.get("filter") {
        Some(filter) => compile_filter(filter)?,
        None => Node::All(Vec::new()),
    };
    let top_k = body
        .get("topK")
        .and_then(|v| v.as_u64())
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_TOP_K)
        .max(1);
    let return_metadata = body
        .get("returnMetadata")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let return_distance = body
        .get("returnDistance")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let stored = load_vectors(state, &bucket.name, &index.name);
    let mut hits: Vec<(f64, &StoredVector)> = stored
        .iter()
        .filter(|v| filter_node.matches(&v.metadata))
        .map(|v| (distance(&index.distance_metric, &v.data, &query), v))
        .collect();
    hits.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    hits.truncate(top_k);

    let vectors: Vec<Value> = hits
        .into_iter()
        .map(|(dist, v)| {
            let mut rep = json!({ "key": v.key });
            if return_distance {
                rep["distance"] = json!(dist);
            }
            if return_metadata {
                rep["metadata"] = json!(v.metadata);
            }
            rep
        })
        .collect();
    Ok(json!({
        "vectors": vectors,
        "distanceMetric": index.distance_metric,
    }))
}

// ---------------------------------------------------------------------------
// Tagging. Both buckets and indexes are addressable by resource ARN.
// ---------------------------------------------------------------------------

fn resolve_tag_target(
    state: &S3VectorsState,
    arn: &str,
) -> Result<TagTarget, LawsError> {
    match arn.split_once("/index/") {
        Some((bucket_arn, index_name)) => state
            .indexes
            .iter()
            .find(|entry| {
                let index = entry.value();
                index.bucket_name == bucket_arn.rsplit('/').next().unwrap_or("")
                    && index.name == index_name
            })
            .map(|entry| TagTarget::Index(entry.value().clone())),
        None => state
            .buckets
            .iter()
            .find(|entry| entry.value().arn == arn)
            .map(|entry| TagTarget::Bucket(entry.value().clone())),
    }
    .ok_or_else(|| {
        not_found(
            "NotFoundException",
            "The specified resource could not be found",
        )
    })
}

enum TagTarget {
    Bucket(VectorBucket),
    Index(VectorIndex),
}

fn tag_resource(state: &S3VectorsState, body: Value) -> Reply {
    let arn = str_field(&body, "resourceArn")
        .ok_or_else(|| validation("resourceArn is required."))?;
    let incoming = body
        .get("tags")
        .map(|v| tags::from_map(v))
        .unwrap_or_default();
    if incoming.is_empty() {
        return Err(validation("tags must not be empty."));
    }

    match resolve_tag_target(state, &arn)? {
        TagTarget::Bucket(bucket) => {
            let mut merged = bucket.tags.clone();
            for (key, value) in incoming {
                merged.insert(key, value);
            }
            validate_tags(&merged)?;
            let mut updated = bucket.clone();
            updated.tags = merged;
            state.buckets.insert(bucket.name, updated);
        }
        TagTarget::Index(index) => {
            let mut merged = index.tags.clone();
            for (key, value) in incoming {
                merged.insert(key, value);
            }
            validate_tags(&merged)?;
            let mut updated = index.clone();
            updated.tags = merged;
            state
                .indexes
                .insert(format!("{}/{}", index.bucket_name, index.name), updated);
        }
    }
    Ok(json!({}))
}

fn untag_resource(state: &S3VectorsState, body: Value) -> Reply {
    let arn = str_field(&body, "resourceArn")
        .ok_or_else(|| validation("resourceArn is required."))?;
    let keys: Vec<String> = body
        .get("tagKeys")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if keys.is_empty() {
        return Err(validation("tagKeys must not be empty."));
    }

    match resolve_tag_target(state, &arn)? {
        TagTarget::Bucket(bucket) => {
            let mut updated = bucket.clone();
            updated.tags.retain(|key, _| !keys.contains(key));
            state.buckets.insert(bucket.name, updated);
        }
        TagTarget::Index(index) => {
            let mut updated = index.clone();
            updated.tags.retain(|key, _| !keys.contains(key));
            state
                .indexes
                .insert(format!("{}/{}", index.bucket_name, index.name), updated);
        }
    }
    Ok(json!({}))
}

fn list_tags_for_resource(state: &S3VectorsState, body: Value) -> Reply {
    let arn = str_field(&body, "resourceArn")
        .ok_or_else(|| validation("resourceArn is required."))?;
    let tags = match resolve_tag_target(state, &arn)? {
        TagTarget::Bucket(bucket) => bucket.tags,
        TagTarget::Index(index) => index.tags,
    };
    Ok(json!({ "tags": tags }))
}

// ---------------------------------------------------------------------------
// Handlers. Every operation shares the same shape: parse, act, reply.
// ---------------------------------------------------------------------------

macro_rules! handler {
    ($name:ident, $fn:ident) => {
        async fn $name(State(state): App, body: Bytes) -> Response {
            match parse(&body).and_then(|value| $fn(&state, value)) {
                Ok(value) => rest_json::ok(value),
                Err(err) => rest_json::error_response(&err),
            }
        }
    };
}

handler!(create_vector_bucket_h, create_vector_bucket);
handler!(get_vector_bucket_h, get_vector_bucket);
handler!(list_vector_buckets_h, list_vector_buckets);
handler!(delete_vector_bucket_h, delete_vector_bucket);
handler!(put_vector_bucket_policy_h, put_vector_bucket_policy);
handler!(get_vector_bucket_policy_h, get_vector_bucket_policy);
handler!(delete_vector_bucket_policy_h, delete_vector_bucket_policy);
handler!(create_index_h, create_index);
handler!(get_index_h, get_index);
handler!(list_indexes_h, list_indexes);
handler!(delete_index_h, delete_index);
handler!(put_vectors_h, put_vectors);
handler!(get_vectors_h, get_vectors);
handler!(list_vectors_h, list_vectors);
handler!(delete_vectors_h, delete_vectors);
handler!(query_vectors_h, query_vectors);
handler!(tag_resource_h, tag_resource);
handler!(untag_resource_h, untag_resource);
handler!(list_tags_for_resource_h, list_tags_for_resource);

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Arc<S3VectorsState> {
        Arc::new(S3VectorsState::new(&None))
    }

    fn bucket_ready(state: &S3VectorsState) {
        create_vector_bucket(state, json!({ "vectorBucketName": "vectors" })).unwrap();
        create_index(
            state,
            json!({
                "vectorBucketName": "vectors",
                "indexName": "idx",
                "dimension": 3,
                "distanceMetric": "cosine",
            }),
        )
        .unwrap();
    }

    #[test]
    fn create_bucket_returns_arn() {
        let state = state();
        let out = create_vector_bucket(&state, json!({ "vectorBucketName": "vectors" })).unwrap();
        let arn = out["vectorBucketArn"].as_str().unwrap();
        assert!(arn.starts_with("arn:aws:s3vectors:"));
        assert!(arn.ends_with(":bucket/vectors"));
    }

    #[test]
    fn duplicate_bucket_is_conflict() {
        let state = state();
        create_vector_bucket(&state, json!({ "vectorBucketName": "vectors" })).unwrap();
        let err = create_vector_bucket(&state, json!({ "vectorBucketName": "vectors" })).unwrap_err();
        assert!(matches!(err, LawsError::Service { ref code, .. } if *code == "ConflictException"));
    }

    #[test]
    fn rejects_reserved_name() {
        let state = state();
        for name in ["sthree-bucket", "bucket-s3alias", "1.2.3.4", "AB"] {
            assert!(create_vector_bucket(&state, json!({ "vectorBucketName": name })).is_err());
        }
    }

    #[test]
    fn bucket_and_index_lists_paginate() {
        let state = state();
        for name in ["a-bucket", "b-bucket", "c-bucket"] {
            create_vector_bucket(&state, json!({ "vectorBucketName": name })).unwrap();
        }
        let first = list_vector_buckets(&state, json!({ "maxResults": 2 })).unwrap();
        assert_eq!(first["vectorBuckets"].as_array().unwrap().len(), 2);
        let token = first["nextToken"].as_str().unwrap().to_string();

        let second =
            list_vector_buckets(&state, json!({ "maxResults": 2, "nextToken": token })).unwrap();
        assert_eq!(second["vectorBuckets"].as_array().unwrap().len(), 1);
        assert!(second.get("nextToken").is_none());
    }

    #[test]
    fn delete_bucket_with_index_is_rejected() {
        let state = state();
        bucket_ready(&state);
        assert!(delete_vector_bucket(&state, json!({ "vectorBucketName": "vectors" })).is_err());
        delete_index(
            &state,
            json!({ "vectorBucketName": "vectors", "indexName": "idx" }),
        )
        .unwrap();
        delete_vector_bucket(&state, json!({ "vectorBucketName": "vectors" })).unwrap();
    }

    #[test]
    fn put_vectors_upserts_by_key() {
        let state = state();
        bucket_ready(&state);
        let body = json!({
            "vectorBucketName": "vectors",
            "indexName": "idx",
            "vectors": [{ "key": "a", "data": { "float32": [1.0, 0.0, 0.0] } }],
        });
        put_vectors(&state, body.clone()).unwrap();
        put_vectors(&state, body).unwrap();
        let listed = list_vectors(
            &state,
            json!({ "vectorBucketName": "vectors", "indexName": "idx", "returnData": true }),
        )
        .unwrap();
        assert_eq!(listed["vectors"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn put_vectors_rejects_wrong_dimension() {
        let state = state();
        bucket_ready(&state);
        let err = put_vectors(
            &state,
            json!({
                "vectorBucketName": "vectors",
                "indexName": "idx",
                "vectors": [{ "key": "a", "data": { "float32": [1.0] } }],
            }),
        )
        .unwrap_err();
        assert!(matches!(err, LawsError::Service { ref code, .. } if *code == "ValidationException"));
    }

    #[test]
    fn query_ranks_by_cosine_distance() {
        let state = state();
        bucket_ready(&state);
        put_vectors(
            &state,
            json!({
                "vectorBucketName": "vectors",
                "indexName": "idx",
                "vectors": [
                    { "key": "same", "data": { "float32": [1.0, 0.0, 0.0] } },
                    { "key": "side", "data": { "float32": [0.0, 1.0, 0.0] } },
                    { "key": "opposite", "data": { "float32": [-1.0, 0.0, 0.0] } }
                ],
            }),
        )
        .unwrap();

        let out = query_vectors(
            &state,
            json!({
                "vectorBucketName": "vectors",
                "indexName": "idx",
                "queryVector": { "float32": [1.0, 0.0, 0.0] },
                "topK": 2,
                "returnDistance": true,
            }),
        )
        .unwrap();
        let keys: Vec<&str> = out["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["key"].as_str().unwrap())
            .collect();
        assert_eq!(keys, vec!["same", "side"]);
        assert_eq!(out["distanceMetric"], "cosine");
        assert!(out["vectors"][0]["distance"].as_f64().unwrap() < 0.001);
    }

    #[test]
    fn query_applies_metadata_filter() {
        let state = state();
        bucket_ready(&state);
        put_vectors(
            &state,
            json!({
                "vectorBucketName": "vectors",
                "indexName": "idx",
                "vectors": [
                    { "key": "a", "data": { "float32": [1.0, 0.0, 0.0] }, "metadata": { "lang": "en", "score": 5 } },
                    { "key": "b", "data": { "float32": [1.0, 0.0, 0.0] }, "metadata": { "lang": "fr", "score": 1 } }
                ],
            }),
        )
        .unwrap();

        let filtered = |filter: Value| -> Vec<String> {
            let out = query_vectors(
                &state,
                json!({
                    "vectorBucketName": "vectors",
                    "indexName": "idx",
                    "queryVector": { "float32": [1.0, 0.0, 0.0] },
                    "filter": filter,
                }),
            )
            .unwrap();
            out["vectors"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v["key"].as_str().unwrap().to_string())
                .collect()
        };

        assert_eq!(filtered(json!({ "lang": "fr" })), vec!["b"]);
        assert_eq!(filtered(json!({ "score": { "$gt": 2 } })), vec!["a"]);
        assert_eq!(filtered(json!({ "lang": { "$in": ["en", "de"] } })), vec!["a"]);
        assert_eq!(filtered(json!({ "lang": { "$ne": "en" } })), vec!["b"]);
        assert_eq!(
            filtered(json!({ "$and": [{ "lang": "en" }, { "score": { "$gte": 5 } }] })),
            vec!["a"]
        );
        assert_eq!(
            filtered(json!({ "$or": [{ "lang": "fr" }, { "score": { "$lt": 0 } }] })),
            vec!["b"]
        );
    }

    #[test]
    fn query_rejects_unsupported_operator() {
        let state = state();
        bucket_ready(&state);
        let err = query_vectors(
            &state,
            json!({
                "vectorBucketName": "vectors",
                "indexName": "idx",
                "queryVector": { "float32": [1.0, 0.0, 0.0] },
                "filter": { "$regex": ".*" },
            }),
        )
        .unwrap_err();
        assert!(matches!(err, LawsError::Service { ref code, .. } if *code == "ValidationException"));
    }

    #[test]
    fn bucket_policy_roundtrip() {
        let state = state();
        bucket_ready(&state);
        let policy = json!({ "Version": "2012-10-17", "Statement": [] }).to_string();
        put_vector_bucket_policy(
            &state,
            json!({ "vectorBucketName": "vectors", "policy": policy }),
        )
        .unwrap();
        let out = get_vector_bucket_policy(&state, json!({ "vectorBucketName": "vectors" })).unwrap();
        assert_eq!(out["policy"].as_str().unwrap(), policy);

        delete_vector_bucket_policy(&state, json!({ "vectorBucketName": "vectors" })).unwrap();
        assert!(get_vector_bucket_policy(&state, json!({ "vectorBucketName": "vectors" })).is_err());
    }

    #[test]
    fn tags_apply_to_buckets_and_indexes() {
        let state = state();
        bucket_ready(&state);
        let index_arn =
            get_index(&state, json!({ "vectorBucketName": "vectors", "indexName": "idx" })).unwrap()
                ["index"]["indexArn"]
                .as_str()
                .unwrap()
                .to_string();

        tag_resource(
            &state,
            json!({ "resourceArn": index_arn, "tags": { "team": "search" } }),
        )
        .unwrap();
        let out = list_tags_for_resource(&state, json!({ "resourceArn": index_arn })).unwrap();
        assert_eq!(out["tags"]["team"], "search");

        untag_resource(
            &state,
            json!({ "resourceArn": index_arn, "tagKeys": ["team"] }),
        )
        .unwrap();
        let out = list_tags_for_resource(&state, json!({ "resourceArn": index_arn })).unwrap();
        assert_eq!(out["tags"].as_object().unwrap().len(), 0);
    }

    #[test]
    fn base64_tokens_roundtrip() {
        for n in [0usize, 1, 42, 12_345] {
            assert_eq!(decode_token(&encode_token(n)).unwrap(), n);
        }
        assert!(decode_token("not-base64!!").is_err());
    }
}
