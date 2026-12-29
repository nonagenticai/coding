//! What a non-success answer from GitHub means: "it does not exist", "come back later" or "no".

use std::time::Duration;

use reqwest::StatusCode;
use serde_json::Value;

/// GitHub is throttling or down: repeating the request later can succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Outage {
    /// The status this service answers with.
    pub(crate) status: StatusCode,
    /// GitHub's `Retry-After` in seconds, when it sent one.
    pub(crate) retry_after: Option<u64>,
}

impl Outage {
    /// No usable answer arrived at all.
    pub(crate) const TRANSPORT: Self = Self {
        status: StatusCode::BAD_GATEWAY,
        retry_after: None,
    };
}

/// Most of an error body read to classify a refusal. The body itself never reaches a caller.
const MAX_REFUSAL_BODY_BYTES: usize = 16 * 1024;
/// How long reading that body may take; past it the refusal is classified by status and headers.
const REFUSAL_BODY_TIMEOUT: Duration = Duration::from_secs(10);

/// A non-success answer from GitHub, reduced to what decides its meaning.
pub(crate) struct Refusal {
    pub(crate) status: StatusCode,
    /// `Retry-After` in seconds, when GitHub sent one.
    retry_after: Option<u64>,
    /// GitHub is throttling: a 429, or a 403 its headers or message name as a rate limit.
    rate_limited: bool,
    body: Value,
}

impl Refusal {
    pub(crate) async fn read(mut response: reqwest::Response) -> Self {
        let status = response.status();
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(|value| value.trim().to_owned())
        };
        let retry_after = header("retry-after");
        let exhausted = header("x-ratelimit-remaining").as_deref() == Some("0");
        let mut raw: Vec<u8> = Vec::new();
        // A body that cannot be read leaves the status and headers to decide.
        let _ = tokio::time::timeout(REFUSAL_BODY_TIMEOUT, async {
            while raw.len() < MAX_REFUSAL_BODY_BYTES {
                let Ok(Some(chunk)) = response.chunk().await else {
                    break;
                };
                let take = chunk.len().min(MAX_REFUSAL_BODY_BYTES - raw.len());
                raw.extend_from_slice(&chunk[..take]);
            }
        })
        .await;
        let body = serde_json::from_slice(&raw)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&raw).into_owned()));
        let rate_limited = status == StatusCode::TOO_MANY_REQUESTS
            || (status == StatusCode::FORBIDDEN
                && (exhausted
                    || retry_after.is_some()
                    || crate::github_gateway::indicates_rate_limit(&body)));
        Self {
            status,
            retry_after: retry_after.and_then(|value| value.parse().ok()),
            rate_limited,
            body,
        }
    }

    /// Whether a commit lookup's answer says the repository or ref does not exist. GitHub answers
    /// 404 for an unknown repository and 422 `No commit found for SHA: <ref>` for an unknown ref;
    /// it also uses 422 for a request it refused as spam, which says nothing about the ref.
    pub(crate) fn names_a_missing_ref(&self) -> bool {
        self.status == StatusCode::NOT_FOUND
            || (self.status == StatusCode::UNPROCESSABLE_ENTITY && no_commit_found(&self.body))
    }

    /// Whether GitHub is throttling or down, so that the refusal says nothing about the request.
    pub(crate) fn outage(&self) -> Option<Outage> {
        // The same split as the GitHub gateway: a 429 stays a 429, a throttling 403 is a 503.
        let status = if self.status == StatusCode::TOO_MANY_REQUESTS {
            StatusCode::TOO_MANY_REQUESTS
        } else if self.rate_limited {
            StatusCode::SERVICE_UNAVAILABLE
        } else if self.status.is_server_error() {
            StatusCode::BAD_GATEWAY
        } else {
            return None;
        };
        Some(Outage {
            status,
            retry_after: self.retry_after,
        })
    }
}

/// Whether a GitHub 422 body is its "unknown ref" answer to a commit lookup.
pub(crate) fn no_commit_found(body: &Value) -> bool {
    body["message"]
        .as_str()
        .is_some_and(|message| message.starts_with("No commit found"))
}
