//! Configuration and the thin coding HTTP client used by the MCP adapter.
//!
//! The adapter speaks only the existing static-POST coding API. It never persists the tenant
//! token or repository content; the token is read from `CODING_TOKEN` and sent as a bearer
//! header on each request.

use std::time::Duration;

use serde_json::Value;

use super::error::AdapterError;
use super::journal::Journal;

/// Runtime configuration from the process environment.
#[derive(Debug, Clone)]
pub(crate) struct Config {
    pub(crate) base_url: Option<String>,
    pub(crate) tenant: String,
    pub(crate) token: Option<String>,
    pub(crate) journal: Journal,
    pub(crate) poll_interval: Duration,
}

impl Config {
    pub(crate) fn from_env() -> Self {
        let base_url = env_nonempty("CODING_URL").map(|url| url.trim_end_matches('/').to_owned());
        let tenant = env_nonempty("CODING_TENANT").unwrap_or_else(|| "local".to_owned());
        let token = env_nonempty("CODING_TOKEN");
        let journal = Journal::new(Journal::default_path());
        let poll_interval = env_nonempty("CODING_MCP_POLL_MS")
            .and_then(|value| value.parse::<u64>().ok())
            .map_or_else(
                || Duration::from_millis(500),
                |millis| Duration::from_millis(millis.clamp(10, 5_000)),
            );
        Self {
            base_url,
            tenant,
            token,
            journal,
            poll_interval,
        }
    }
}

fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// The HTTP client over the coding service.
#[derive(Debug, Clone)]
pub(crate) struct CodingHttp {
    client: reqwest::Client,
    base_url: Option<String>,
    tenant: String,
    token: Option<String>,
}

impl CodingHttp {
    pub(crate) fn from_config(config: &Config) -> Result<Self, AdapterError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|error| {
                AdapterError::infra_transient(format!("cannot build the http client: {error}"))
                    .with_retryable(false)
            })?;
        Ok(Self {
            client,
            base_url: config.base_url.clone(),
            tenant: config.tenant.clone(),
            token: config.token.clone(),
        })
    }

    fn base_url(&self) -> Result<&str, AdapterError> {
        let base = self.base_url.as_deref().ok_or_else(|| {
            AdapterError::invalid_argument(
                "CODING_URL is not set; point it at the coding service, e.g. http://127.0.0.1:8687",
            )
        })?;
        if !(base.starts_with("http://") || base.starts_with("https://")) {
            return Err(AdapterError::invalid_argument(
                "CODING_URL must start with http:// or https://",
            ));
        }
        Ok(base)
    }

    /// `POST` a JSON body to a coding route and return the parsed JSON response.
    pub(crate) async fn post(
        &self,
        path: &str,
        body: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<Value, AdapterError> {
        let url = format!("{}{path}", self.base_url()?);
        let mut request = self
            .client
            .post(url)
            .header("x-tenant-id", &self.tenant)
            .json(body);
        if let Some(token) = &self.token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        if let Some(key) = idempotency_key {
            request = request.header("idempotency-key", key);
        }
        let response = request.send().await.map_err(|error| {
            AdapterError::infra_transient(format!("coding API request failed: {error}"))
                .with_retryable(true)
        })?;
        decode_response(response).await
    }

    /// `POST` a raw gzip archive to a coding route (for `POST /api/sources`) and return the
    /// parsed JSON response.
    pub(crate) async fn post_archive(
        &self,
        path: &str,
        blob: Vec<u8>,
    ) -> Result<Value, AdapterError> {
        let url = format!("{}{path}", self.base_url()?);
        let mut request = self
            .client
            .post(url)
            .header("x-tenant-id", &self.tenant)
            .header("content-type", "application/gzip")
            .timeout(Duration::from_secs(300))
            .body(blob);
        if let Some(token) = &self.token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let response = request.send().await.map_err(|error| {
            AdapterError::infra_transient(format!("coding API request failed: {error}"))
                .with_retryable(true)
        })?;
        decode_response(response).await
    }
}

async fn decode_response(response: reqwest::Response) -> Result<Value, AdapterError> {
    let status = response.status().as_u16();
    let text = response.text().await.map_err(|error| {
        AdapterError::infra_transient(format!("coding API response body failed: {error}"))
            .with_retryable(true)
    })?;
    let parsed = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str::<Value>(&text).unwrap_or(Value::Null)
    };
    if (200..=299).contains(&status) {
        if parsed.is_null() && !text.trim().is_empty() {
            return Err(AdapterError::infra_transient(
                "coding API answered a non-JSON success body",
            )
            .with_retryable(true));
        }
        Ok(parsed)
    } else {
        Err(AdapterError::from_http(status, &parsed, &text))
    }
}
