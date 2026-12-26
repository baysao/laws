//! Routes a path that S3 (or another service) also claims, by the service the
//! request is signed for.
//!
//! The contested service registers its routes under an internal prefix such as
//! `/_resource-groups`. A request that belongs to it is moved onto that prefix
//! before routing; every other request keeps its path. Only the credential scope
//! is read. The signature itself is never verified.

use axum::extract::Request;
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// The region and lower-cased service a request is signed for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    /// Empty for SigV4A, whose scope names no region.
    pub region: String,
    pub service: String,
}

/// Reads the scope from `Authorization`, or else from `X-Amz-Credential` on a
/// presigned request.
pub fn credential_scope(headers: &HeaderMap, query: Option<&str>) -> Option<Scope> {
    let from_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once("Credential="))
        .and_then(|(_, rest)| rest.split([',', ' ', '\t']).next())
        .and_then(parse_credential);
    from_header.or_else(|| {
        form_urlencoded::parse(query?.as_bytes())
            .find(|(key, _)| key == "X-Amz-Credential")
            .and_then(|(_, value)| parse_credential(&value))
    })
}

/// `key/date/region/service/aws4_request`, or SigV4A's `key/date/service/aws4_request`.
/// Read from the right, because an access key id may contain a slash.
fn parse_credential(credential: &str) -> Option<Scope> {
    let is_date = |part: &str| part.len() == 8 && part.bytes().all(|b| b.is_ascii_digit());
    let mut parts = credential.rsplit('/');
    if parts.next()? != "aws4_request" {
        return None;
    }
    let service = parts.next()?;
    let third = parts.next()?;
    let region = if is_date(third) {
        ""
    } else if is_date(parts.next()?) {
        third
    } else {
        return None;
    };
    let has_key = parts.next().is_some_and(|key| !key.is_empty());
    (has_key && !service.is_empty()).then(|| Scope {
        region: region.to_string(),
        service: service.to_ascii_lowercase(),
    })
}

enum Rule {
    /// Only requests signed for this service are moved.
    SignedFor(&'static str),
    /// Every request is moved except those signed for this service. For routes
    /// that clients also call unsigned.
    UnlessSignedFor(&'static str),
}

struct Contested {
    prefix: &'static str,
    rule: Rule,
    owns: fn(&Method, &str) -> bool,
}

const CONTESTED: &[Contested] = &[
    Contested {
        prefix: "/_resource-groups",
        rule: Rule::SignedFor("resource-groups"),
        owns: |_, path| {
            matches!(
                path,
                "/groups"
                    | "/groups-list"
                    | "/get-group"
                    | "/get-group-query"
                    | "/delete-group"
                    | "/group-resources"
                    | "/list-group-resources"
            )
        },
    },
    // Macie, GuardDuty and Security Hub share these; the handlers tell them apart.
    Contested {
        prefix: "/_securityadmin",
        rule: Rule::UnlessSignedFor("s3"),
        owns: |method, path| {
            matches!(
                (method.as_str(), path),
                ("GET", "/admin") | ("GET" | "POST", "/members")
            )
        },
    },
    Contested {
        prefix: "/_signer",
        rule: Rule::SignedFor("signer"),
        owns: |_, path| {
            matches!(
                path.split('/').nth(1),
                Some("signing-profiles" | "signing-jobs" | "signing-platforms" | "revocations")
            )
        },
    },
    Contested {
        prefix: "/_controlcatalog",
        rule: Rule::SignedFor("controlcatalog"),
        owns: |_, path| matches!(path, "/get-control" | "/list-controls"),
    },
    // Resource Explorer 2 posts `/{OperationName}`; some names collide with
    // S3 Vectors and the rest are reached through the same signed prefix.
    Contested {
        prefix: "/_resourceexplorer2",
        rule: Rule::SignedFor("resource-explorer-2"),
        owns: |method, path| {
            method == Method::POST
                && matches!(
                    path,
                    "/ListResources"
                        | "/Search"
                        | "/ListSupportedResourceTypes"
                        | "/CreateIndex"
                        | "/GetIndex"
                        | "/DeleteIndex"
                        | "/ListIndexes"
                        | "/UpdateIndexType"
                        | "/CreateView"
                        | "/GetView"
                        | "/DeleteView"
                        | "/UpdateView"
                        | "/ListViews"
                        | "/BatchGetView"
                        | "/AssociateDefaultView"
                        | "/DisassociateDefaultView"
                        | "/GetDefaultView"
                        | "/GetAccountLevelServiceConfiguration"
                        | "/ListIndexesForMembers"
                        | "/ListManagedViews"
                        | "/GetManagedView"
                        | "/ListServiceViews"
                        | "/GetServiceView"
                        | "/ListServiceIndexes"
                        | "/GetServiceIndex"
                        | "/ListStreamingAccessForServices"
                        | "/CreateResourceExplorerSetup"
                        | "/DeleteResourceExplorerSetup"
                        | "/GetResourceExplorerSetup"
                )
        },
    },
    // AgentCore's REST paths share their root with S3 bucket names; only requests
    // signed for bedrock-agentcore are moved, including its /tags/{arn} route.
    Contested {
        prefix: "/_bedrock-agentcore",
        rule: Rule::SignedFor("bedrock-agentcore"),
        owns: |_, path| {
            path == "/runtimes"
                || path.starts_with("/runtimes/")
                || path == "/gateways"
                || path.starts_with("/gateways/")
                || path == "/tags"
                || path.starts_with("/tags/")
                || path == "/identities"
                || path.starts_with("/identities/")
                || path == "/memories"
                || path.starts_with("/memories/")
                || path == "/harnesses"
                || path.starts_with("/harnesses/")
                || path == "/browsers"
                || path.starts_with("/browsers/")
                || path == "/code-interpreters"
                || path.starts_with("/code-interpreters/")
                || path == "/browser-profiles"
                || path.starts_with("/browser-profiles/")
                || path == "/resourcepolicy"
                || path.starts_with("/resourcepolicy/")
        },
    },
    // S3 Tables paths are valid S3 bucket names; only requests signed for
    // s3tables are moved, keeping the percent-encoded ARN segments intact.
    Contested {
        prefix: "/_s3tables",
        rule: Rule::SignedFor("s3tables"),
        owns: |_, path| {
            path == "/buckets"
                || path.starts_with("/buckets/")
                || path == "/namespaces"
                || path.starts_with("/namespaces/")
                || path == "/tables"
                || path.starts_with("/tables/")
                || path == "/get-table"
                || path == "/tag"
                || path.starts_with("/tag/")
        },
    },
    // AWS Marketplace Catalog operations share TagResource/UntagResource/
    // ListTagsForResource with S3 Vectors, and its Discovery, Deployment and
    // Reporting paths are root paths; only aws-marketplace requests move.
    Contested {
        prefix: "/_marketplace",
        rule: Rule::SignedFor("aws-marketplace"),
        owns: |_, path| {
            matches!(
                path,
                "/BatchDescribeEntities"
                    | "/CancelChangeSet"
                    | "/DeleteResourcePolicy"
                    | "/DescribeAssessment"
                    | "/DescribeChangeSet"
                    | "/DescribeEntity"
                    | "/GetResourcePolicy"
                    | "/ListAssessments"
                    | "/ListChangeSets"
                    | "/ListEntities"
                    | "/ListTagsForResource"
                    | "/PutResourcePolicy"
                    | "/StartChangeSet"
                    | "/TagResource"
                    | "/UntagResource"
                    | "/getBuyerDashboard"
            ) || path.starts_with("/2026-02-05/")
                || path.starts_with("/catalogs/")
                || path == "/tags"
                || path.starts_with("/tags/")
        },
    },
    // EMR on EKS roots are valid S3 bucket names; only requests signed for
    // emr-containers are moved, its /tags/{arn} route with them.
    Contested {
        prefix: "/_emrcontainers",
        rule: Rule::SignedFor("emr-containers"),
        owns: |_, path| {
            path == "/virtualclusters"
                || path.starts_with("/virtualclusters/")
                || path == "/jobtemplates"
                || path.starts_with("/jobtemplates/")
                || path == "/securityconfigurations"
                || path.starts_with("/securityconfigurations/")
                || path == "/tags"
                || path.starts_with("/tags/")
        },
    },
    // Browsers and SSO clients call these unsigned.
    Contested {
        prefix: "/_sso-oidc",
        rule: Rule::UnlessSignedFor("s3"),
        owns: |method, path| {
            matches!(
                (method.as_str(), path),
                (
                    "POST",
                    "/client/register" | "/device_authorization" | "/token"
                ) | ("GET", "/device" | "/authorize")
            )
        },
    },
    // Aurora DSQL's REST paths share their root with EKS (`/clusters/{name}`)
    // and its tag path with backup and oam; only requests signed for dsql move.
    Contested {
        prefix: "/_dsql",
        rule: Rule::SignedFor("dsql"),
        owns: |_, path| {
            path == "/cluster"
                || path.starts_with("/cluster/")
                || path.starts_with("/clusters/") && path.ends_with("/vpc-endpoint-service-name")
                || path == "/tags"
                || path.starts_with("/tags/")
        },
    },
];

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Keep,
    Move(&'static str),
    Refuse(&'static str),
}

fn decide(method: &Method, path: &str, service: Option<&str>) -> Decision {
    for entry in CONTESTED {
        let direct = path
            .strip_prefix(entry.prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
        if direct {
            return match entry.rule {
                Rule::SignedFor(own) if service == Some(own) => Decision::Keep,
                _ => Decision::Refuse(entry.prefix),
            };
        }
        let signed = match entry.rule {
            Rule::SignedFor(own) => service == Some(own),
            Rule::UnlessSignedFor(other) => service != Some(other),
        };
        if signed && (entry.owns)(method, path) {
            return Decision::Move(entry.prefix);
        }
    }
    Decision::Keep
}

/// Middleware. It must wrap the finished router as a fallback service, because
/// `Router::layer` on the router that holds the routes runs after routing.
pub async fn rewrite(mut req: Request, next: Next) -> Response {
    let scope = credential_scope(req.headers(), req.uri().query());
    let service = scope.as_ref().map(|scope| scope.service.as_str());
    match decide(req.method(), req.uri().path(), service) {
        Decision::Keep => {}
        Decision::Refuse(prefix) => return invalid_bucket_name(prefix),
        Decision::Move(prefix) => match prefixed(req.uri(), prefix) {
            Some(uri) => *req.uri_mut() = uri,
            None => return invalid_bucket_name(prefix),
        },
    }
    next.run(req).await
}

/// Puts `prefix` before the path and leaves its escapes and the query as sent.
fn prefixed(uri: &Uri, prefix: &str) -> Option<Uri> {
    let mut parts = uri.clone().into_parts();
    let rest = parts.path_and_query.as_ref()?.as_str();
    parts.path_and_query = Some(format!("{prefix}{rest}").parse().ok()?);
    Uri::from_parts(parts).ok()
}

/// What S3 answers for the internal prefix, which is no valid bucket name.
fn invalid_bucket_name(prefix: &str) -> Response {
    let bucket = &prefix[1..];
    (
        StatusCode::BAD_REQUEST,
        [(header::CONTENT_TYPE, "application/xml")],
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>InvalidBucketName</Code>\
             <Message>The specified bucket is not valid.</Message>\
             <BucketName>{bucket}</BucketName></Error>"
        ),
    )
        .into_response()
}

/// Sends one request to `app` over a real socket, signed for `service`.
#[cfg(test)]
pub async fn send(
    app: axum::Router,
    method: &str,
    uri: &str,
    service: Option<&str>,
    body: &str,
) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let signature = service.map_or(String::new(), |service| {
        format!(
            "Authorization: AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/{service}/\
             aws4_request, SignedHeaders=host, Signature=00\r\n"
        )
    });
    let request = format!(
        "{method} {uri} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n{signature}\r\n{body}",
        body.len()
    );
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    server.abort();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, value.parse().unwrap());
        headers
    }

    fn scope(region: &str, service: &str) -> Option<Scope> {
        Some(Scope {
            region: region.to_string(),
            service: service.to_string(),
        })
    }

    #[test]
    fn scope_comes_from_the_authorization_header() {
        let headers = signed(
            "AWS4-HMAC-SHA256 Credential=AK/ID/20260101/eu-west-1/Resource-Groups/aws4_request, \
             SignedHeaders=host, Signature=00",
        );
        assert_eq!(
            credential_scope(&headers, None),
            scope("eu-west-1", "resource-groups")
        );
        let v4a = signed("AWS4-ECDSA-P256-SHA256 Credential=AKID/20260101/s3/aws4_request");
        assert_eq!(credential_scope(&v4a, None), scope("", "s3"));
    }

    #[test]
    fn scope_comes_from_a_presigned_query() {
        let query = "a=b&X-Amz-Credential=AKID%2F20260101%2Fus-east-1%2Fs3%2Faws4_request";
        assert_eq!(
            credential_scope(&HeaderMap::new(), Some(query)),
            scope("us-east-1", "s3")
        );
    }

    #[test]
    fn missing_or_malformed_credentials_have_no_scope() {
        assert_eq!(credential_scope(&HeaderMap::new(), None), None);
        for value in [
            "Bearer abc",
            "AWS4-HMAC-SHA256 Credential=AKID",
            "AWS4-HMAC-SHA256 Credential=AKID/2026/us-east-1/s3/aws4_request",
            "AWS4-HMAC-SHA256 Credential=/20260101/us-east-1/s3/aws4_request",
            "AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/s3/other",
        ] {
            assert_eq!(credential_scope(&signed(value), None), None, "{value}");
        }
    }

    #[test]
    fn unsigned_routes_are_moved_only_for_their_own_methods() {
        let moved = Decision::Move("/_securityadmin");
        for service in [None, Some("macie2"), Some("ec2")] {
            assert_eq!(decide(&Method::GET, "/members", service), moved);
        }
        assert_eq!(decide(&Method::GET, "/admin", Some("s3")), Decision::Keep);
        assert_eq!(decide(&Method::PUT, "/admin", None), Decision::Keep);
        assert_eq!(decide(&Method::GET, "/admin/key", None), Decision::Keep);
    }

    #[test]
    fn internal_prefix_is_closed() {
        let refused = Decision::Refuse("/_resource-groups");
        for service in [None, Some("s3")] {
            assert_eq!(
                decide(&Method::POST, "/_resource-groups/groups", service),
                refused
            );
        }
        assert_eq!(
            decide(&Method::GET, "/_securityadmin/admin", Some("macie2")),
            Decision::Refuse("/_securityadmin")
        );
        assert_eq!(
            decide(&Method::GET, "/_resource-groups-x", None),
            Decision::Keep
        );
    }

    #[test]
    fn prefixing_keeps_escapes_and_query() {
        let uri: Uri = "/groups%2Fa?x=%20y".parse().unwrap();
        assert_eq!(
            prefixed(&uri, "/_p").unwrap().to_string(),
            "/_p/groups%2Fa?x=%20y"
        );
    }
}
