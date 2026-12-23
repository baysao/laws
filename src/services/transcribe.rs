//! Amazon Transcribe (JSON 1.1), control plane only. Jobs finish instantly and
//! vocabularies go straight to `READY`; no audio is read. Mirrors the emulator
//! this repo is chasing, so the shapes and error codes are the ones its SDK
//! clients already see.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde_json::{json, Value};

use crate::error::LawsError;
use crate::persistence::PersistedDashMap;
use crate::protocol::tags::{self, Tags};

const JOB_RESOURCE: &str = "transcription-job";
const VOCABULARY_RESOURCE: &str = "vocabulary";
const MAX_TAGS_PER_RESOURCE: usize = 50;
const MAX_TAG_KEY_LENGTH: usize = 128;
const MAX_TAG_VALUE_LENGTH: usize = 256;
const RESERVED_TAG_PREFIX: &str = "aws:";
const MAX_RESULTS_CAP: usize = 100;

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct TranscriptionJob {
    pub name: String,
    pub status: String,
    pub language_code: String,
    pub media_format: String,
    pub media_sample_rate_hertz: i64,
    pub media_file_uri: String,
    pub transcript_file_uri: String,
    pub creation_time: i64,
    pub start_time: i64,
    pub completion_time: i64,
    pub tags: Tags,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Vocabulary {
    pub name: String,
    pub language_code: String,
    pub state: String,
    pub last_modified_time: i64,
    pub tags: Tags,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct TranscribeState {
    pub jobs: PersistedDashMap<TranscriptionJob>,
    pub vocabularies: PersistedDashMap<Vocabulary>,
}

impl TranscribeState {
    pub fn new(db: &Option<std::sync::Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            jobs: PersistedDashMap::new("transcribe_jobs", db),
            vocabularies: PersistedDashMap::new("transcribe_vocabularies", db),
        }
    }
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub async fn handle_request(
    state: &TranscribeState,
    target: &str,
    payload: &Value,
) -> Response {
    let action = target.strip_prefix("Transcribe.").unwrap_or(target);

    let result = match action {
        "StartTranscriptionJob" => start_transcription_job(state, payload),
        "GetTranscriptionJob" => get_transcription_job(state, payload),
        "ListTranscriptionJobs" => list_transcription_jobs(state, payload),
        "DeleteTranscriptionJob" => delete_transcription_job(state, payload),
        "CreateVocabulary" => create_vocabulary(state, payload),
        "GetVocabulary" => get_vocabulary(state, payload),
        "ListVocabularies" => list_vocabularies(state, payload),
        "DeleteVocabulary" => delete_vocabulary(state, payload),
        "TagResource" => tag_resource(state, payload),
        "UntagResource" => untag_resource(state, payload),
        "ListTagsForResource" => list_tags_for_resource(state, payload),
        other => Err(service_error(
            "UnknownOperationException",
            format!("Unknown operation: Transcribe.{other}"),
        )),
    };

    match result {
        Ok(body) => json_response(body),
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------

fn start_transcription_job(
    state: &TranscribeState,
    payload: &Value,
) -> Result<Value, LawsError> {
    let name = require_str(payload, "TranscriptionJobName")?.to_string();
    let media_file_uri = payload
        .get("Media")
        .and_then(|media| media.get("MediaFileUri"))
        .and_then(Value::as_str)
        .filter(|uri| !uri.trim().is_empty())
        .ok_or_else(|| {
            bad_request(
                "1 validation error detected: Value null at 'Media.MediaFileUri' failed to \
                 satisfy constraint: Member must not be null",
            )
        })?
        .to_string();
    let tags = parse_tag_list(payload.get("Tags"))?;
    validate_tags(&tags)?;

    let key = scoped_key(&name);
    if state.jobs.contains_key(&key) {
        return Err(service_error(
            "ConflictException",
            "The requested job name already exists. Use a different job name.",
        ));
    }

    let now = epoch_seconds();
    let job = TranscriptionJob {
        status: "COMPLETED".to_string(),
        language_code: optional_str(payload, "LanguageCode").unwrap_or("en-US").to_string(),
        media_format: optional_str(payload, "MediaFormat").unwrap_or("mp4").to_string(),
        media_sample_rate_hertz: 48_000,
        transcript_file_uri: format!("s3://laws-transcribe-output/{name}.json"),
        media_file_uri,
        creation_time: now,
        start_time: now,
        completion_time: now,
        tags,
        name,
    };
    state.jobs.insert(key, job.clone());

    Ok(json!({ "TranscriptionJob": job_json(&job) }))
}

fn get_transcription_job(state: &TranscribeState, payload: &Value) -> Result<Value, LawsError> {
    let name = require_str(payload, "TranscriptionJobName")?;
    let job = state
        .jobs
        .get(&scoped_key(name))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| {
            service_error(
                "NotFoundException",
                "The requested job couldn't be found. Check the job name and try your request again.",
            )
        })?;

    Ok(json!({ "TranscriptionJob": job_json(&job) }))
}

fn list_transcription_jobs(
    state: &TranscribeState,
    payload: &Value,
) -> Result<Value, LawsError> {
    let status_filter = optional_str(payload, "Status");
    let name_contains = optional_str(payload, "JobNameContains");
    let next_token = optional_str(payload, "NextToken");
    let limit = page_limit(payload);

    let prefix = scope_prefix();
    let mut jobs: Vec<TranscriptionJob> = state
        .jobs
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .filter(|job| status_filter.is_none_or(|want| want == job.status))
        .filter(|job| name_contains.is_none_or(|part| job.name.contains(part)))
        .collect();
    jobs.sort_by(|a, b| a.name.cmp(&b.name));

    let (page, next) = page_by_name(jobs, |job| job.name.as_str(), next_token, limit);

    let mut body = json!({
        "TranscriptionJobSummaries": page.iter().map(job_summary_json).collect::<Vec<_>>(),
    });
    if let Some(status) = status_filter {
        body["Status"] = json!(status);
    }
    if let Some(token) = next {
        body["NextToken"] = json!(token);
    }
    Ok(body)
}

fn delete_transcription_job(
    state: &TranscribeState,
    payload: &Value,
) -> Result<Value, LawsError> {
    let name = require_str(payload, "TranscriptionJobName")?;
    if state.jobs.remove(&scoped_key(name)).is_none() {
        return Err(bad_request(
            "The requested job couldn't be found. Check the job name and try your request again.",
        ));
    }
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Vocabularies
// ---------------------------------------------------------------------------

fn create_vocabulary(state: &TranscribeState, payload: &Value) -> Result<Value, LawsError> {
    let name = require_str(payload, "VocabularyName")?.to_string();
    let language_code = require_str(payload, "LanguageCode")?.to_string();
    let tags = parse_tag_list(payload.get("Tags"))?;
    validate_tags(&tags)?;

    let key = scoped_key(&name);
    if state.vocabularies.contains_key(&key) {
        return Err(service_error(
            "ConflictException",
            "The requested vocabulary name already exists. Use a different vocabulary name.",
        ));
    }

    let vocabulary = Vocabulary {
        state: "READY".to_string(),
        last_modified_time: epoch_seconds(),
        language_code,
        tags,
        name,
    };
    state.vocabularies.insert(key, vocabulary.clone());

    Ok(vocabulary_json(&vocabulary))
}

fn get_vocabulary(state: &TranscribeState, payload: &Value) -> Result<Value, LawsError> {
    let name = require_str(payload, "VocabularyName")?;
    let vocabulary = state
        .vocabularies
        .get(&scoped_key(name))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| {
            service_error(
                "NotFoundException",
                "The requested vocabulary couldn't be found. Check the vocabulary name and try \
                 your request again.",
            )
        })?;

    Ok(vocabulary_json(&vocabulary))
}

fn list_vocabularies(state: &TranscribeState, payload: &Value) -> Result<Value, LawsError> {
    let state_filter = optional_str(payload, "StateEquals");
    let name_contains = optional_str(payload, "NameContains");
    let next_token = optional_str(payload, "NextToken");
    let limit = page_limit(payload);

    let prefix = scope_prefix();
    let mut vocabularies: Vec<Vocabulary> = state
        .vocabularies
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .filter(|vocabulary| state_filter.is_none_or(|want| want == vocabulary.state))
        .filter(|vocabulary| name_contains.is_none_or(|part| vocabulary.name.contains(part)))
        .collect();
    vocabularies.sort_by(|a, b| a.name.cmp(&b.name));

    let (page, next) = page_by_name(
        vocabularies,
        |vocabulary| vocabulary.name.as_str(),
        next_token,
        limit,
    );

    let mut body = json!({
        "Vocabularies": page.iter().map(vocabulary_json).collect::<Vec<_>>(),
    });
    if let Some(state_filter) = state_filter {
        body["StateEquals"] = json!(state_filter);
    }
    if let Some(token) = next {
        body["NextToken"] = json!(token);
    }
    Ok(body)
}

fn delete_vocabulary(state: &TranscribeState, payload: &Value) -> Result<Value, LawsError> {
    let name = require_str(payload, "VocabularyName")?;
    if state.vocabularies.remove(&scoped_key(name)).is_none() {
        return Err(service_error(
            "NotFoundException",
            "The requested vocabulary couldn't be found. Check the vocabulary name and try your \
             request again.",
        ));
    }
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Tags
// ---------------------------------------------------------------------------

fn tag_resource(state: &TranscribeState, payload: &Value) -> Result<Value, LawsError> {
    let arn = require_str(payload, "ResourceArn")?;
    let incoming = parse_tag_list(payload.get("Tags"))?;
    if incoming.is_empty() {
        return Err(bad_request(
            "1 validation error detected: Value null at 'Tags' failed to satisfy constraint: \
             Member must not be null",
        ));
    }
    validate_tags(&incoming)?;

    let target = resolve_target(state, arn)?;
    let mut merged = read_tags(state, &target);
    merged.extend(incoming);
    if merged.len() > MAX_TAGS_PER_RESOURCE {
        return Err(service_error(
            "LimitExceededException",
            format!("A resource can have at most {MAX_TAGS_PER_RESOURCE} tags."),
        ));
    }
    write_tags(state, &target, merged);

    Ok(json!({}))
}

fn untag_resource(state: &TranscribeState, payload: &Value) -> Result<Value, LawsError> {
    let arn = require_str(payload, "ResourceArn")?;
    let keys = parse_tag_keys(payload.get("TagKeys"))?;
    if keys.is_empty() {
        return Err(bad_request(
            "1 validation error detected: Value null at 'TagKeys' failed to satisfy constraint: \
             Member must not be null",
        ));
    }

    let target = resolve_target(state, arn)?;
    let mut remaining = read_tags(state, &target);
    remaining.retain(|key, _| !keys.contains(key));
    write_tags(state, &target, remaining);

    Ok(json!({}))
}

fn list_tags_for_resource(
    state: &TranscribeState,
    payload: &Value,
) -> Result<Value, LawsError> {
    let arn = require_str(payload, "ResourceArn")?;
    let target = resolve_target(state, arn)?;
    let tags = read_tags(state, &target);

    Ok(json!({
        "ResourceArn": arn,
        "Tags": tags::to_list(&tags),
    }))
}

/// Where a resource ARN points, once it is confirmed to exist.
struct Target {
    kind: &'static str,
    name: String,
}

fn resolve_target(state: &TranscribeState, arn: &str) -> Result<Target, LawsError> {
    let (kind, name) = parse_arn(arn)?;
    let key = scoped_key(&name);
    let exists = match kind {
        JOB_RESOURCE => state.jobs.contains_key(&key),
        VOCABULARY_RESOURCE => state.vocabularies.contains_key(&key),
        _ => false,
    };
    if !exists {
        return Err(service_error(
            "NotFoundException",
            "The requested resource couldn't be found. Check the resource ARN and try your \
             request again.",
        ));
    }
    Ok(Target { kind, name })
}

fn parse_arn(arn: &str) -> Result<(&'static str, String), LawsError> {
    let invalid = || {
        service_error(
            "BadRequestException",
            "The specified resource ARN isn't valid. Check the ARN and try your request again.",
        )
    };

    let mut parts = arn.splitn(6, ':');
    let (Some("arn"), Some(partition), Some("transcribe"), Some(region), Some(account), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(invalid());
    };

    let (kind, name) = resource.split_once('/').ok_or_else(invalid)?;
    if name.is_empty() || partition != partition_for(region) {
        return Err(invalid());
    }
    if region != crate::config::region() || account != crate::config::account_id() {
        return Err(service_error(
            "NotFoundException",
            "The requested resource couldn't be found. Check the resource ARN and try your \
             request again.",
        ));
    }

    let kind = match kind {
        JOB_RESOURCE => JOB_RESOURCE,
        VOCABULARY_RESOURCE => VOCABULARY_RESOURCE,
        other => {
            return Err(service_error(
                "NotFoundException",
                format!(
                    "The requested resource couldn't be found. Resource type '{other}' is not \
                     taggable."
                ),
            ))
        }
    };

    Ok((kind, name.to_string()))
}

fn partition_for(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "aws-cn"
    } else if region.starts_with("us-gov-") {
        "aws-us-gov"
    } else if region.starts_with("us-isob-") {
        "aws-iso-b"
    } else if region.starts_with("us-iso-") {
        "aws-iso"
    } else {
        "aws"
    }
}

fn read_tags(state: &TranscribeState, target: &Target) -> Tags {
    let key = scoped_key(&target.name);
    match target.kind {
        JOB_RESOURCE => state
            .jobs
            .get(&key)
            .map(|entry| entry.value().tags.clone())
            .unwrap_or_default(),
        _ => state
            .vocabularies
            .get(&key)
            .map(|entry| entry.value().tags.clone())
            .unwrap_or_default(),
    }
}

fn write_tags(state: &TranscribeState, target: &Target, tags: Tags) {
    let key = scoped_key(&target.name);
    match target.kind {
        JOB_RESOURCE => {
            if let Some(mut job) = state.jobs.get(&key).map(|entry| entry.value().clone()) {
                job.tags = tags;
                state.jobs.insert(key, job);
            }
        }
        _ => {
            if let Some(mut vocabulary) =
                state.vocabularies.get(&key).map(|entry| entry.value().clone())
            {
                vocabulary.tags = tags;
                state.vocabularies.insert(key, vocabulary);
            }
        }
    }
}

fn parse_tag_list(value: Option<&Value>) -> Result<Tags, LawsError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(Tags::new());
    };
    let list = value
        .as_array()
        .ok_or_else(|| bad_request("Tags must be a list of Key and Value pairs."))?;

    let mut tags = Tags::new();
    for (index, tag) in list.iter().enumerate() {
        let position = index + 1;
        let key = tag
            .get("Key")
            .and_then(Value::as_str)
            .filter(|key| !key.is_empty())
            .ok_or_else(|| {
                bad_request(format!(
                    "1 validation error detected: Value null at 'Tags.{position}.member.Key' \
                     failed to satisfy constraint: Member must not be null"
                ))
            })?;
        let value = tag.get("Value").and_then(Value::as_str).ok_or_else(|| {
            bad_request(format!(
                "1 validation error detected: Value null at 'Tags.{position}.member.Value' \
                 failed to satisfy constraint: Member must not be null"
            ))
        })?;
        tags.insert(key.to_string(), value.to_string());
    }
    Ok(tags)
}

fn parse_tag_keys(value: Option<&Value>) -> Result<Vec<String>, LawsError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    let list = value
        .as_array()
        .ok_or_else(|| bad_request("TagKeys must be a list of tag keys."))?;

    list.iter()
        .enumerate()
        .map(|(index, key)| {
            let position = index + 1;
            key.as_str()
                .filter(|key| !key.is_empty())
                .map(String::from)
                .ok_or_else(|| {
                    bad_request(format!(
                        "1 validation error detected: Value null at 'TagKeys.{position}.member' \
                         failed to satisfy constraint: Member must not be null"
                    ))
                })
        })
        .collect()
}

fn validate_tags(tags: &Tags) -> Result<(), LawsError> {
    if tags.len() > MAX_TAGS_PER_RESOURCE {
        return Err(service_error(
            "LimitExceededException",
            format!("A resource can have at most {MAX_TAGS_PER_RESOURCE} tags."),
        ));
    }
    for (key, value) in tags {
        if key.len() > MAX_TAG_KEY_LENGTH {
            return Err(bad_request(format!(
                "1 validation error detected: Value '{}' at 'Tags.Key' failed to satisfy \
                 constraint: Member must have length less than or equal to {}",
                key.chars().take(40).collect::<String>(),
                MAX_TAG_KEY_LENGTH
            )));
        }
        if value.len() > MAX_TAG_VALUE_LENGTH {
            return Err(bad_request(format!(
                "1 validation error detected: Value at 'Tags.Value' failed to satisfy \
                 constraint: Member must have length less than or equal to {}",
                MAX_TAG_VALUE_LENGTH
            )));
        }
        if key.len() >= RESERVED_TAG_PREFIX.len()
            && key[..RESERVED_TAG_PREFIX.len()].eq_ignore_ascii_case(RESERVED_TAG_PREFIX)
        {
            return Err(bad_request(format!(
                "Tag keys can't begin with the reserved prefix '{RESERVED_TAG_PREFIX}'."
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pagination
// ---------------------------------------------------------------------------

fn page_limit(payload: &Value) -> usize {
    payload
        .get("MaxResults")
        .and_then(Value::as_i64)
        .map(|requested| (requested.max(1) as usize).min(MAX_RESULTS_CAP))
        .unwrap_or(MAX_RESULTS_CAP)
}

/// Keyset paging: the token is the last name returned, so inserts between pages
/// cannot hide or duplicate a row.
fn page_by_name<T>(
    items: Vec<T>,
    name: impl Fn(&T) -> &str,
    next_token: Option<&str>,
    limit: usize,
) -> (Vec<T>, Option<String>) {
    let total = items.len();
    let start = match next_token {
        Some(token) => items
            .iter()
            .position(|item| name(item) > token)
            .unwrap_or(total),
        None => 0,
    };
    let end = (start + limit).min(total);
    let page: Vec<T> = items.into_iter().skip(start).take(end - start).collect();
    let next = (end < total && page.len() == limit)
        .then(|| page.last().map(|item| name(item).to_string()))
        .flatten();
    (page, next)
}

// ---------------------------------------------------------------------------
// Shapes
// ---------------------------------------------------------------------------

fn job_json(job: &TranscriptionJob) -> Value {
    let mut body = json!({
        "TranscriptionJobName": job.name,
        "TranscriptionJobStatus": job.status,
        "LanguageCode": job.language_code,
        "MediaFormat": job.media_format,
        "MediaSampleRateHertz": job.media_sample_rate_hertz,
        "Media": { "MediaFileUri": job.media_file_uri },
        "Transcript": { "TranscriptFileUri": job.transcript_file_uri },
        "CreationTime": job.creation_time,
        "StartTime": job.start_time,
        "CompletionTime": job.completion_time,
    });
    if !job.tags.is_empty() {
        body["Tags"] = tags::to_list(&job.tags);
    }
    body
}

fn job_summary_json(job: &TranscriptionJob) -> Value {
    json!({
        "TranscriptionJobName": job.name,
        "TranscriptionJobStatus": job.status,
        "LanguageCode": job.language_code,
        "CreationTime": job.creation_time,
        "StartTime": job.start_time,
        "CompletionTime": job.completion_time,
    })
}

fn vocabulary_json(vocabulary: &Vocabulary) -> Value {
    json!({
        "VocabularyName": vocabulary.name,
        "LanguageCode": vocabulary.language_code,
        "VocabularyState": vocabulary.state,
        "LastModifiedTime": vocabulary.last_modified_time,
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn json_response(body: Value) -> Response {
    (
        StatusCode::OK,
        [("Content-Type", "application/x-amz-json-1.1")],
        serde_json::to_string(&body).unwrap_or_default(),
    )
        .into_response()
}

fn bad_request(message: impl Into<String>) -> LawsError {
    service_error("BadRequestException", message)
}

fn service_error(code: &'static str, message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code,
        status: 400,
        message: message.into(),
    }
}

fn require_str<'a>(payload: &'a Value, field: &str) -> Result<&'a str, LawsError> {
    payload
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            bad_request(format!(
                "1 validation error detected: Value null at '{field}' failed to satisfy \
                 constraint: Member must not be null"
            ))
        })
}

fn optional_str<'a>(payload: &'a Value, field: &str) -> Option<&'a str> {
    payload.get(field).and_then(Value::as_str)
}

fn scope_prefix() -> String {
    format!("{}/", crate::config::region())
}

fn scoped_key(name: &str) -> String {
    format!("{}{}", scope_prefix(), name)
}

fn epoch_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> TranscribeState {
        TranscribeState::default()
    }

    fn start(state: &TranscribeState, name: &str) {
        start_transcription_job(
            state,
            &json!({
                "TranscriptionJobName": name,
                "Media": { "MediaFileUri": format!("s3://bucket/{name}.mp4") },
            }),
        )
        .expect("job starts");
    }

    #[test]
    fn start_applies_documented_defaults() {
        let state = state();
        start(&state, "alpha");

        let job = state
            .jobs
            .get(&scoped_key("alpha"))
            .map(|entry| entry.value().clone())
            .expect("job stored");
        assert_eq!(job.status, "COMPLETED");
        assert_eq!(job.language_code, "en-US");
        assert_eq!(job.media_format, "mp4");
        assert_eq!(job.media_sample_rate_hertz, 48_000);
        assert_eq!(
            job.transcript_file_uri,
            "s3://laws-transcribe-output/alpha.json"
        );
    }

    #[test]
    fn duplicate_job_name_conflicts() {
        let state = state();
        start(&state, "alpha");
        let err = start_transcription_job(
            &state,
            &json!({
                "TranscriptionJobName": "alpha",
                "Media": { "MediaFileUri": "s3://bucket/a.mp4" },
            }),
        )
        .expect_err("duplicate rejected");
        assert_eq!(err.error_code(), "ConflictException");
    }

    #[test]
    fn missing_media_uri_is_rejected() {
        let state = state();
        let err = start_transcription_job(&state, &json!({ "TranscriptionJobName": "alpha" }))
            .expect_err("missing media rejected");
        assert_eq!(err.error_code(), "BadRequestException");
    }

    #[test]
    fn name_contains_filters_and_sorts() {
        let state = state();
        start(&state, "beta");
        start(&state, "alpha");
        start(&state, "gamma");

        let body = list_transcription_jobs(&state, &json!({ "JobNameContains": "a" }))
            .expect("list works");
        let names: Vec<&str> = body["TranscriptionJobSummaries"]
            .as_array()
            .expect("summaries")
            .iter()
            .map(|summary| summary["TranscriptionJobName"].as_str().expect("name"))
            .collect();
        assert_eq!(names, vec!["alpha", "beta", "gamma"]);
    }

    #[test]
    fn pagination_walks_without_overlap() {
        let state = state();
        for name in ["a1", "a2", "a3"] {
            start(&state, name);
        }

        let first =
            list_transcription_jobs(&state, &json!({ "MaxResults": 1 })).expect("page one");
        assert_eq!(first["TranscriptionJobSummaries"].as_array().unwrap().len(), 1);
        let token = first["NextToken"].as_str().expect("token");

        let second = list_transcription_jobs(&state, &json!({ "MaxResults": 1, "NextToken": token }))
            .expect("page two");
        let name = second["TranscriptionJobSummaries"][0]["TranscriptionJobName"]
            .as_str()
            .expect("name");
        assert_ne!(name, "a1");
        assert_eq!(name, "a2");
    }

    #[test]
    fn last_page_has_no_token() {
        let state = state();
        start(&state, "only");

        let body = list_transcription_jobs(&state, &json!({})).expect("list");
        assert!(body.get("NextToken").is_none());
    }

    #[test]
    fn vocabulary_lifecycle() {
        let state = state();
        let created = create_vocabulary(
            &state,
            &json!({ "VocabularyName": "phrases", "LanguageCode": "en-US" }),
        )
        .expect("vocabulary created");
        assert_eq!(created["VocabularyState"], "READY");
        assert!(created.get("Tags").is_none());

        let fetched = get_vocabulary(&state, &json!({ "VocabularyName": "phrases" }))
            .expect("vocabulary fetched");
        assert_eq!(fetched["VocabularyName"], "phrases");

        let listed = list_vocabularies(&state, &json!({ "NameContains": "phr" })).expect("list");
        assert_eq!(listed["Vocabularies"].as_array().unwrap().len(), 1);

        delete_vocabulary(&state, &json!({ "VocabularyName": "phrases" })).expect("deleted");
        assert!(state.vocabularies.is_empty());
    }

    #[test]
    fn tag_round_trip_on_job() {
        let state = state();
        start(&state, "alpha");
        let arn = format!(
            "arn:aws:transcribe:{}:{}:transcription-job/alpha",
            crate::config::region(),
            crate::config::account_id()
        );

        tag_resource(
            &state,
            &json!({ "ResourceArn": arn, "Tags": [{ "Key": "team", "Value": "speech" }] }),
        )
        .expect("tagged");

        let listed =
            list_tags_for_resource(&state, &json!({ "ResourceArn": arn })).expect("listed");
        assert_eq!(
            listed["Tags"],
            json!([{ "Key": "team", "Value": "speech" }])
        );

        untag_resource(&state, &json!({ "ResourceArn": arn, "TagKeys": ["team"] }))
            .expect("untagged");
        let listed =
            list_tags_for_resource(&state, &json!({ "ResourceArn": arn })).expect("listed");
        assert_eq!(listed["Tags"], json!([]));
    }

    #[test]
    fn reserved_tag_prefix_is_rejected() {
        let state = state();
        start(&state, "alpha");
        let arn = format!(
            "arn:aws:transcribe:{}:{}:transcription-job/alpha",
            crate::config::region(),
            crate::config::account_id()
        );

        let err = tag_resource(
            &state,
            &json!({ "ResourceArn": arn, "Tags": [{ "Key": "AWS:owner", "Value": "x" }] }),
        )
        .expect_err("reserved prefix rejected");
        assert_eq!(err.error_code(), "BadRequestException");
    }

    #[test]
    fn unknown_arn_is_not_found() {
        let state = state();
        let arn = format!(
            "arn:aws:transcribe:{}:{}:vocabulary/absent",
            crate::config::region(),
            crate::config::account_id()
        );

        let err = list_tags_for_resource(&state, &json!({ "ResourceArn": arn }))
            .expect_err("missing resource rejected");
        assert_eq!(err.error_code(), "NotFoundException");
    }

    #[test]
    fn malformed_arn_is_bad_request() {
        let state = state();
        let err = list_tags_for_resource(&state, &json!({ "ResourceArn": "not-an-arn" }))
            .expect_err("malformed rejected");
        assert_eq!(err.error_code(), "BadRequestException");
    }

    #[test]
    fn tag_parsing_rejects_wrong_shape() {
        let err = parse_tag_list(Some(&json!("nope"))).expect_err("string rejected");
        assert_eq!(err.error_code(), "BadRequestException");

        let err = parse_tag_list(Some(&json!([{ "Key": "k" }]))).expect_err("missing value");
        assert_eq!(err.error_code(), "BadRequestException");
    }

    #[test]
    fn tag_limit_is_enforced() {
        let mut tags = Tags::new();
        for index in 0..=MAX_TAGS_PER_RESOURCE {
            tags.insert(format!("k{index}"), "v".to_string());
        }
        let err = validate_tags(&tags).expect_err("too many tags");
        assert_eq!(err.error_code(), "LimitExceededException");
    }
}
