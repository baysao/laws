---
description: "Phase 1 — close the service gap against floci at control-plane parity"
type: PhaseContext
about: "laws"
phase: 1
---

# Phase 1 Context: API Parity with floci

## Background

`~/project/vietjet/vendor/floci` is the Java reference implementation: 143 service
packages, 3860 Java files, 134 handlers, 5637 tests.

laws in comparison: 187 service modules, ~56.5k lines, 6 protocol codecs
(JSON, Query, REST-JSON, REST-XML, CBOR) in `src/protocol/`.

Most of the apparent gap is naming. After mapping floci's directory names to laws'
filenames, **~34 services are genuinely absent**, not 59.

### Already covered under a different filename (do not re-implement)

| floci | laws |
|---|---|
| amazonmq | `src/services/mq.rs` |
| applicationautoscaling | `src/services/application_autoscaling.rs` |
| aps | `src/services/amp.rs` |
| ce | `src/services/costexplorer.rs` |
| cloudhsmv2 | `src/services/cloudhsm.rs` |
| codegurureviewer | `src/services/codeguru.rs` |
| configservice | `src/services/config_service.rs` |
| docdb | `src/services/documentdb.rs` |
| emrserverless | `src/services/emr_serverless.rs` |
| scheduler | `src/services/eventbridge_scheduler.rs` |
| servicecatalog | `src/services/service_catalog.rs` |
| servicequotas | `src/services/service_quotas.rs` |
| macie2 | `src/services/macie.rs` |
| inspector2 | `src/services/inspector.rs` |
| networkfirewall | `src/services/network_firewall.rs` |

## Goals

1. Implement the missing services at **control-plane parity**: every operation floci
   exposes for that service, with matching request and response shapes.
2. Each new service is registered in `src/services/mod.rs` and routed from `src/main.rs`
   so real AWS SDKs reach it without special-casing.
3. Errors use AWS-shaped error codes and HTTP statuses, not ad-hoc strings.
4. Tagging works through the shared tag helper in `src/protocol/tags.rs` rather than
   per-service one-offs.
5. Nothing regresses: existing 187 services keep compiling and behaving.

## The parity bar

**Control-plane parity.** For each ported service:

- Every control-plane operation floci implements (create, describe, list, delete,
  update, tag, untag, put/get policy) exists in laws.
- Request parsing accepts the same input shape floci accepts.
- Response documents carry the same field names and types.
- List operations return the resources that were actually created, with real pagination
  where floci has it.
- Not-found, already-exists, and validation failures return AWS-shaped errors.

**Not required in this phase:** real backing infrastructure. No real Kafka broker for
MSK, no real PostgreSQL for RDS/Aurora DSQL, no real MongoDB for DocumentDB, no real
InfluxDB for Timestream. Those services already exist in laws as control-plane
emulations and stay that way.

## In-scope services

Grouped by protocol. Counts are floci Java files, as a proxy for effort.

### JSON protocol

| Service | floci files | Notes |
|---|---|---|
| ssoadmin | 26 | Permission sets, assignments, instance metadata |
| ssooidc | 7 | OIDC token flows |
| ssoportal | 5 | Portal session handling |
| signin | 8 | Sign-in control plane |
| resourceexplorer2 | 19 | Indexes, views, search |
| resourcegroups | 6 | Group CRUD, group resources |
| resourcegroupstagging | 3 | Tagging facade over all services |
| securityadmin | 1 | Small; may fold into ssoadmin |
| controlcatalog | 3 | Control metadata listing |
| appintegrations | ~8 | Application and data-integration associations |
| paymentcryptography | ~20 | Keys, aliases, tagging (metadata only, no HSM) |
| bedrockruntime | ~10 | Converse / InvokeModel surface |
| bedrockagentcore | ~8 | Agent runtime control plane |
| bedrockagentcorecontrol | ~10 | Agent control plane |
| s3tables | ~12 | Table bucket and table metadata |
| s3vectors | ~12 | Vector buckets, indexes, vector CRUD, similarity query |
| marketplace | ~10 | Catalog and agreement metadata |
| bcmdataexports | ~6 | Data export definitions |
| bcmpricingcalculator | ~6 | Pricing calc metadata |
| oam | ~8 | Sink, link, policy, tagging |

### REST-JSON / REST-XML

| Service | floci files | Notes |
|---|---|---|
| wafv2 | ~25 | Web ACLs, rule groups, IPSets, logging config |
| signer | ~8 | Signing profiles, jobs metadata |
| transcribe | ~10 | Transcription job metadata |
| cognitoidentity | ~10 | Identity pools, credentials |
| rdsdata | ~6 | Data API surface (metadata; no real SQL execution) |
| redshiftdata | ~6 | Data API surface |
| redshiftserverless | ~10 | Namespaces, workgroups metadata |
| emrcontainers | ~8 | Virtual clusters, job runs |
| eventbridgev2 | ~10 | Event buses, subscribers, webhook sources |
| timestreaminfluxdb | ~8 | DB instance metadata only |
| ec2instanceconnect | ~4 | Send SSH public key (metadata) |
| kinesisanalytics | ~6 | Application metadata |
| kinesisvideo | ~6 | Stream lifecycle control plane |
| dsql | ~6 | Cluster metadata only |
| s3 / s3vectors overlap | see above | |

### Excluded from this phase

| Service | Why |
|---|---|
| macie2, inspector2, guardduty-family depth | Existing `macie.rs` / `inspector.rs` are shallow but present; depth is a later phase |
| lambdamicrovms, lambdaweb | Require a real container runtime; conflicts with the single-binary constraint |
| floci, common, ssmmessages | Internal floci plumbing, not AWS services |
| Any service needing a live external engine | amazonmq (RabbitMQ), docdb (MongoDB), dsql (PostgreSQL), timestreaminfluxdb (InfluxDB) — control-plane metadata only, no engine startup |

## Approach

- **One file per service** in `src/services/`, matching the existing naming convention
  (`sso_admin.rs`, `wafv2.rs`, `payment_cryptography.rs`).
- **Read the floci handler first** — `src/main/java/io/floci/aws/services/<name>/` — and
  port the operation set, not the Java structure. No translated class hierarchies.
- **Use the existing protocol codecs.** Do not write a new parser when `json.rs`,
  `rest_json.rs`, `rest_xml.rs`, `query.rs`, or `cbor.rs` already handles the framing.
- **Reuse `src/protocol/tags.rs`** for tag operations rather than re-implementing.
- **Batch by protocol.** Services sharing a codec get ported together so the parsing
  pattern is written once and applied, rather than relearned 20 times.
- **Verify per service.** `cargo check` after each batch, and one runnable check that
  exercises the create/list/delete cycle for the batch's services.

## Constraints

- Must stay a single Rust binary — no new external runtime dependencies.
- Must stay dependency-light: no new crates unless a protocol genuinely cannot be served
  with what is already in `Cargo.toml`.
- Wire compatibility with real AWS SDKs is the bar, not "looks right in curl".
- Do not break the 187 existing services.

## Open questions for planning

1. Should `securityadmin` be its own service or folded into `ssoadmin`? floci has one
   file; check what operations it actually exposes before deciding.
2. `bedrockruntime` Converse needs a model response generator. Does floci fake model
   output, or proxy somewhere? Read its handler before planning.
3. `s3vectors` similarity query needs an in-memory vector index. Reuse an existing
   crate feature or hand-roll cosine similarity?
4. `resourcegroupstagging` is a facade that queries every other service's tags. Does the
   registry expose a way to enumerate resources across services, or does this need a new
   cross-service hook in `src/services/mod.rs`?
5. `rdsdata` / `redshiftdata` without a real engine: return canned results, or error with
   an AWS-shaped "no database" response?

## Session state at handoff

- Commit `a1dd1ce` on `main`: 22 files, +6260/−1442. `cargo check` green, 146 crates.
- Working tree clean except `.paul/`.
- No tests directory in laws (`tests/` does not exist); per-service checks will need to be
  inline `#[cfg(test)]` modules or a new `tests/` harness — decide during planning.

---
*Created: 2026-12-22 · Phase 1 discussion*
