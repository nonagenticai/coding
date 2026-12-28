//! Configuration and the thin coding HTTP client used by the MCP adapter.
//!
//! The adapter speaks only the existing static-POST coding API. It never persists the tenant
//! token or repository content; the token is read from `CODING_TOKEN` and sent as a bearer
//! header on each request.

use std::time::Duration;

use serde_json::Value;

use super::error::AdapterError;
use super::journal::Journal;

/// Default adapter task TTL: 7 days in milliseconds.
pub(crate) const DEFAULT_TASK_TTL_MS: u64 = 604_800_000;
/// Minimum accepted adapter task TTL: 60 seconds in milliseconds.
pub(crate) const MIN_TASK_TTL_MS: u64 = 60_000;
/// Maximum accepted adapter task TTL: 365 days in milliseconds.
pub(crate) const MAX_TASK_TTL_MS: u64 = 31_536_000_000;

/// Clamp a requested task TTL into the adapter's accepted range.
#[must_use]
pub(crate) fn clamp_task_ttl_ms(ttl_ms: u64) -> u64 {
    ttl_ms.clamp(MIN_TASK_TTL_MS, MAX_TASK_TTL_MS)
}

/// Runtime configuration from the process environment.
#[derive(Debug, Clone)]
pub(crate) struct Config {
    pub(crate) base_url: Option<String>,
    pub(crate) tenant: String,
    pub(crate) token: Option<String>,
    pub(crate) journal: Journal,
    pub(crate) poll_interval: Duration,
    pub(crate) tasks_enabled: bool,
    pub(crate) task_ttl_ms: u64,
}

impl Config {
    pub(crate) fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Testable core of [`Config::from_env`]. Empty values count as unset.
    pub(crate) fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let value = |key: &str| {
            lookup(key)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let base_url = value("CODING_URL").map(|url| url.trim_end_matches('/').to_owned());
        let tenant = value("CODING_TENANT").unwrap_or_else(|| "local".to_owned());
        let token = value("CODING_TOKEN");
        let journal = Journal::new(Journal::default_path());
        let poll_interval = parse_poll_interval(value("CODING_MCP_POLL_MS").as_deref());
        let tasks_enabled = parse_tasks_enabled(value("CODING_MCP_TASKS").as_deref());
        let task_ttl_ms = parse_task_ttl(value("CODING_MCP_TASK_TTL_MS").as_deref());
        Self {
            base_url,
            tenant,
            token,
            journal,
            poll_interval,
            tasks_enabled,
            task_ttl_ms,
        }
    }
}

fn truthy(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Parse `CODING_MCP_POLL_MS`: default 500 ms, clamped to 10..=5000 ms.
pub(crate) fn parse_poll_interval(value: Option<&str>) -> Duration {
    value
        .and_then(|text| text.trim().parse::<u64>().ok())
        .map_or_else(
            || Duration::from_millis(500),
            |millis| Duration::from_millis(millis.clamp(10, 5_000)),
        )
}

/// Parse a boolean flag (`CODING_MCP_TASKS`, `CODING_MCP_HTTP`): default off.
pub(crate) fn parse_tasks_enabled(value: Option<&str>) -> bool {
    value.is_some_and(|text| truthy(text.trim()))
}

/// Parse `CODING_MCP_TASK_TTL_MS`: default 7 days, clamped to 60 s..=365 days.
pub(crate) fn parse_task_ttl(value: Option<&str>) -> u64 {
    value
        .and_then(|text| text.trim().parse::<u64>().ok())
        .map_or(DEFAULT_TASK_TTL_MS, clamp_task_ttl_ms)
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
    /// Client for the in-service HTTP MCP transport: loops back to the service's own listener
    /// with only the inbound tenant header, never a bearer token.
    #[must_use]
    pub(crate) fn for_http(client: reqwest::Client, base_url: &str, tenant: &str) -> Self {
        Self {
            client,
            base_url: Some(base_url.trim_end_matches('/').to_owned()),
            tenant: tenant.to_owned(),
            token: None,
        }
    }

    pub(crate) fn from_config(config: &Config) -> Result<Self, AdapterError> {
        // One request may legitimately run long: `session.exec` up to its 300 s cap, a service
        // start up to its 120 s readiness wait (`session.open` is asynchronous and answers at
        // once). 330 s leaves headroom above the 300 s exec cap and stays below the
        // /coding/mcp route timeout (360 s). A 30 s client timeout failed those with
        // `infra_transient: error sending request` (measured live 2026-12-24).
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(330))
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
            .timeout(Duration::from_secs(1500))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_ttl_clamps_into_the_accepted_range() {
        assert_eq!(clamp_task_ttl_ms(0), MIN_TASK_TTL_MS);
        assert_eq!(clamp_task_ttl_ms(MIN_TASK_TTL_MS - 1), MIN_TASK_TTL_MS);
        assert_eq!(clamp_task_ttl_ms(MIN_TASK_TTL_MS), MIN_TASK_TTL_MS);
        assert_eq!(clamp_task_ttl_ms(DEFAULT_TASK_TTL_MS), DEFAULT_TASK_TTL_MS);
        assert_eq!(clamp_task_ttl_ms(MAX_TASK_TTL_MS), MAX_TASK_TTL_MS);
        assert_eq!(clamp_task_ttl_ms(MAX_TASK_TTL_MS + 1), MAX_TASK_TTL_MS);
        assert_eq!(clamp_task_ttl_ms(u64::MAX), MAX_TASK_TTL_MS);
    }

    #[test]
    fn task_ttl_env_defaults_and_clamps() {
        assert_eq!(parse_task_ttl(None), DEFAULT_TASK_TTL_MS);
        assert_eq!(parse_task_ttl(Some("not-a-number")), DEFAULT_TASK_TTL_MS);
        assert_eq!(parse_task_ttl(Some("1000")), MIN_TASK_TTL_MS);
        assert_eq!(parse_task_ttl(Some(" 120000 ")), 120_000);
        assert_eq!(parse_task_ttl(Some("99999999999999")), MAX_TASK_TTL_MS);
    }

    #[test]
    fn tasks_flag_accepts_only_truthy_spellings() {
        for value in ["1", "true", "TRUE", "True", "yes", "YES", "on", "On"] {
            assert!(truthy(value), "{value:?}");
        }
        for value in ["", "0", "false", "no", "off", "enabled", "2"] {
            assert!(!truthy(value), "{value:?}");
        }
    }

    #[test]
    fn from_lookup_reads_adapter_settings_with_clamps_and_defaults() {
        let get = |key: &str| match key {
            "CODING_URL" => Some("http://127.0.0.1:8687/".to_owned()),
            "CODING_TENANT" => Some(" tenant-a ".to_owned()),
            "CODING_MCP_POLL_MS" => Some("5".to_owned()),
            "CODING_MCP_TASKS" => Some("on".to_owned()),
            "CODING_MCP_TASK_TTL_MS" => Some("120000".to_owned()),
            _ => None,
        };
        let config = Config::from_lookup(get);
        assert_eq!(config.base_url.as_deref(), Some("http://127.0.0.1:8687"));
        assert_eq!(config.tenant, "tenant-a");
        assert_eq!(config.poll_interval, Duration::from_millis(10));
        assert!(config.tasks_enabled);
        assert_eq!(config.task_ttl_ms, 120_000);

        let defaults = Config::from_lookup(|_| None);
        assert_eq!(defaults.base_url, None);
        assert_eq!(defaults.tenant, "local");
        assert_eq!(defaults.poll_interval, Duration::from_millis(500));
        assert!(!defaults.tasks_enabled);
        assert_eq!(defaults.task_ttl_ms, DEFAULT_TASK_TTL_MS);
        assert_eq!(
            parse_poll_interval(Some("99999")),
            Duration::from_millis(5_000)
        );
    }
}
