//! The storage-only signing proxy that runs beside a runner in the job Pod.
//!
//! The runner keeps sccache in its own container with **no storage credential**: it uses the
//! anonymous S3 mode against `127.0.0.1:4227`. The separate `cache-proxy` native sidecar holds
//! the job's short-lived session credential, validates every request against a fixed bucket and
//! worker-fixed read/write prefixes, buffers and hashes request bodies in its own private temporary
//! volume, signs an AWS `SigV4` request for the configured backend with that session credential
//! (including the session token header), and never runs job code.
//!
//! The proxy is deliberately small and closed:
//!
//! * only `GET`, `HEAD` and `PUT` on one exact bucket and the configured prefixes, plus an
//!   internal `GET /healthz` liveness endpoint;
//! * no query strings, no list/delete/copy/multipart operations, and no client `x-amz-*` or
//!   non-allowlisted headers;
//! * path segments are single-decoded, canonical and restricted to unreserved characters, so
//!   traversal and double-encoding tricks are refused;
//! * a branch job reads its own prefix first and falls back to the repository main prefix on
//!   `404`, while every write goes only to its own write prefix;
//! * error bodies are generic and never carry credentials or backend configuration.

use std::collections::BTreeSet;
use std::future::poll_fn;
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::header::{CONTENT_LENGTH, HOST, HeaderValue};
use axum::http::{HeaderMap, Method, Request, StatusCode, Uri};
use axum::response::Response;
use http_body::{Body as HttpBody, Frame, SizeHint};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt as _;
use tokio::sync::{Semaphore, mpsc};

/// The loopback port the cache proxy listens on inside the job Pod.
pub const CACHE_PROXY_PORT: u16 = 4227;
/// The loopback URL the runner's anonymous sccache points at.
pub const CACHE_PROXY_URL: &str = "http://127.0.0.1:4227";
/// Default listen address of the cache proxy.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:4227";
/// Default maximum object size the proxy buffers or forwards (64 MiB).
pub const DEFAULT_MAX_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
/// Hard ceiling for the configured maximum object size (128 MiB): two concurrent buffered PUT
/// bodies fit in the sidecar's 256 MiB private temporary volume.
pub const MAX_ALLOWED_OBJECT_BYTES: u64 = 128 * 1024 * 1024;
/// Concurrent PUT bodies that may hold a temp file at once; `2 * MAX_ALLOWED_OBJECT_BYTES` equals
/// the sidecar temp volume cap.
const PUT_BUFFER_SLOTS: usize = 2;
/// The largest decoded object key the proxy accepts.
const MAX_KEY_BYTES: usize = 2048;
/// The largest single decoded path segment the proxy accepts.
const MAX_SEGMENT_BYTES: usize = 1024;

/// The proxy's listen-address environment variable.
pub const ENV_LISTEN: &str = "CODING_CACHE_PROXY_LISTEN";
/// The exact `Host` header value the proxy accepts.
pub const ENV_HOST: &str = "CODING_CACHE_PROXY_HOST";
/// The backend S3-compatible endpoint the proxy signs requests for.
pub const ENV_ENDPOINT: &str = "CODING_CACHE_PROXY_ENDPOINT";
/// The single backend bucket the proxy may address.
pub const ENV_BUCKET: &str = "CODING_CACHE_PROXY_BUCKET";
/// The `SigV4` region for the backend endpoint.
pub const ENV_REGION: &str = "CODING_CACHE_PROXY_REGION";
/// Comma-separated ordered read prefixes (the first is the job's own write prefix).
pub const ENV_READ_PREFIXES: &str = "CODING_CACHE_PROXY_READ_PREFIXES";
/// The single prefix the proxy may write to.
pub const ENV_WRITE_PREFIX: &str = "CODING_CACHE_PROXY_WRITE_PREFIX";
/// The maximum object size in bytes.
pub const ENV_MAX_OBJECT_BYTES: &str = "CODING_CACHE_PROXY_MAX_OBJECT_BYTES";
/// The per-job session access key id (set as a literal value on the proxy sidecar only).
pub const ENV_ACCESS_KEY_ID: &str = "CODING_CACHE_PROXY_ACCESS_KEY_ID";
/// The per-job session secret access key (set as a literal value on the proxy sidecar only).
pub const ENV_SECRET_ACCESS_KEY: &str = "CODING_CACHE_PROXY_SECRET_ACCESS_KEY";
/// The per-job session token returned by the storage STS assume-role call.
pub const ENV_SESSION_TOKEN: &str = "CODING_CACHE_PROXY_SESSION_TOKEN";
/// The private writable directory for body buffering.
pub const ENV_TMP_DIR: &str = "CODING_CACHE_PROXY_TMP_DIR";

pub(crate) const EMPTY_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const ALLOWED_HEADERS: &[&str] = &[
    "host",
    "accept",
    "user-agent",
    "content-length",
    "content-type",
];
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// The per-job temporary session credential the proxy signs with. Never formatted or logged.
#[derive(Clone)]
pub struct Credentials {
    access_key: String,
    secret_key: String,
    session_token: String,
}

/// The runtime configuration of one cache proxy. Every value is fixed by the worker at Pod
/// creation and comes from the proxy container's own environment.
#[derive(Clone)]
pub struct ProxyConfig {
    /// The loopback address the proxy binds.
    pub listen: SocketAddr,
    /// The exact `Host` header the proxy accepts.
    pub expected_host: String,
    /// The backend endpoint, without a trailing slash.
    pub endpoint: String,
    /// The backend host header used for `SigV4` signing.
    pub host_header: String,
    /// The single bucket the proxy may address.
    pub bucket: String,
    /// The `SigV4` region.
    pub region: String,
    /// Ordered read prefix allowlist (own prefix first, then any read fallback).
    pub read_prefixes: Vec<String>,
    /// The single write prefix.
    pub write_prefix: String,
    /// The maximum object size in bytes.
    pub max_object_bytes: u64,
    /// The session credential, when all three session fields were present.
    pub credentials: Option<Credentials>,
    /// The private directory body buffering uses.
    pub tmp_dir: PathBuf,
}

impl ProxyConfig {
    /// Read the proxy configuration from the process environment.
    ///
    /// # Errors
    ///
    /// A reason string when a required variable is missing or a value is invalid. The message
    /// never includes a credential value.
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Build a configuration from a lookup pair so every validation rule is testable.
    ///
    /// # Errors
    ///
    /// A reason string when a required variable is missing or a value is invalid.
    #[allow(clippy::too_many_lines)] // reason: one linear validation list over the proxy env.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let get = |name: &str| {
            get(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };

        let listen_raw = get(ENV_LISTEN).unwrap_or_else(|| DEFAULT_LISTEN.to_owned());
        let listen: SocketAddr = listen_raw
            .parse()
            .map_err(|_| "listen address is invalid".to_owned())?;
        if !listen.ip().is_loopback() {
            return Err("listen address must be loopback".to_owned());
        }
        let expected_host = get(ENV_HOST).unwrap_or_else(|| listen.to_string());
        if expected_host.is_empty()
            || expected_host.len() > 255
            || expected_host.bytes().any(|byte| {
                !(0x21..=0x7e).contains(&byte) || matches!(byte, b'/' | b'\\' | b'@' | b'?' | b'#')
            })
        {
            return Err("expected host is invalid".to_owned());
        }

        let endpoint_raw =
            get(ENV_ENDPOINT).ok_or_else(|| "backend endpoint is missing".to_owned())?;
        let url = reqwest::Url::parse(&endpoint_raw)
            .map_err(|_| "backend endpoint is not a URL".to_owned())?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err("backend endpoint scheme is invalid".to_owned());
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !matches!(url.path(), "" | "/")
        {
            return Err("backend endpoint must be an origin".to_owned());
        }
        let host = url
            .host_str()
            .ok_or_else(|| "backend endpoint has no host".to_owned())?;
        let host_header = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        if host_header.is_empty()
            || host_header
                .bytes()
                .any(|byte| !(0x21..=0x7e).contains(&byte))
        {
            return Err("backend host is invalid".to_owned());
        }
        let endpoint = endpoint_raw.trim_end_matches('/').to_owned();

        let bucket = get(ENV_BUCKET).ok_or_else(|| "bucket is missing".to_owned())?;
        if !valid_bucket(&bucket) {
            return Err("bucket is invalid".to_owned());
        }
        let region = get(ENV_REGION).unwrap_or_else(|| "us-east-1".to_owned());
        if region.is_empty()
            || region.len() > 64
            || !region
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("region is invalid".to_owned());
        }

        let read_raw =
            get(ENV_READ_PREFIXES).ok_or_else(|| "read prefixes are missing".to_owned())?;
        let mut read_prefixes: Vec<String> = Vec::new();
        for token in read_raw.split(',') {
            let prefix = token.trim();
            if !valid_prefix(prefix) {
                return Err("read prefix is invalid".to_owned());
            }
            if !read_prefixes
                .iter()
                .any(|existing| existing.as_str() == prefix)
            {
                read_prefixes.push(prefix.to_owned());
            }
        }
        if read_prefixes.is_empty() {
            return Err("read prefixes are missing".to_owned());
        }
        let write_prefix =
            get(ENV_WRITE_PREFIX).ok_or_else(|| "write prefix is missing".to_owned())?;
        if !valid_prefix(&write_prefix) || !read_prefixes.iter().any(|p| p == &write_prefix) {
            return Err("write prefix is invalid".to_owned());
        }

        let max_object_bytes = match get(ENV_MAX_OBJECT_BYTES) {
            Some(raw) => raw
                .parse::<u64>()
                .ok()
                .filter(|value| *value > 0 && *value <= MAX_ALLOWED_OBJECT_BYTES)
                .ok_or_else(|| "max object bytes is out of range".to_owned())?,
            None => DEFAULT_MAX_OBJECT_BYTES,
        };

        let access_key = get(ENV_ACCESS_KEY_ID);
        let secret_key = get(ENV_SECRET_ACCESS_KEY);
        let session_token = get(ENV_SESSION_TOKEN);
        let credentials = match (access_key, secret_key, session_token) {
            (Some(access_key), Some(secret_key), Some(session_token)) => Some(Credentials {
                access_key,
                secret_key,
                session_token,
            }),
            (None, None, None) => None,
            _ => return Err("proxy session credential is incomplete".to_owned()),
        };

        let tmp_dir = get(ENV_TMP_DIR).map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
        if !tmp_dir.is_absolute() {
            return Err("tmp dir must be absolute".to_owned());
        }

        Ok(Self {
            listen,
            expected_host,
            endpoint,
            host_header,
            bucket,
            region,
            read_prefixes,
            write_prefix,
            max_object_bytes,
            credentials,
            tmp_dir,
        })
    }
}

pub(crate) fn valid_bucket(bucket: &str) -> bool {
    if bucket.is_empty() || bucket.len() > 63 || bucket.contains("..") {
        return false;
    }
    let bytes = bucket.as_bytes();
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !last.is_ascii_alphanumeric() || !first.is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
}

pub(crate) fn valid_prefix(prefix: &str) -> bool {
    if prefix.is_empty() || prefix.len() > 512 || !prefix.ends_with('/') || prefix.starts_with('/')
    {
        return false;
    }
    let body = prefix.strip_suffix('/').unwrap_or(prefix);
    if body.is_empty() {
        return false;
    }
    let mut count = 0_usize;
    for segment in body.split('/') {
        count += 1;
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.len() > MAX_SEGMENT_BYTES
            || !segment.bytes().all(is_unreserved)
        {
            return false;
        }
    }
    count > 0 && count <= 64
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Build the router that serves one configured cache proxy.
///
/// # Panics
///
/// Panics only if the process cannot build its HTTP client for the fixed backend.
pub fn router(config: ProxyConfig) -> Router {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
        .timeout(UPSTREAM_TIMEOUT)
        .build()
        .expect("cache proxy HTTP client builds");
    Router::new().fallback(handle).with_state(Arc::new(Proxy {
        config,
        client,
        put_slots: Semaphore::new(PUT_BUFFER_SLOTS),
    }))
}

struct Proxy {
    config: ProxyConfig,
    client: reqwest::Client,
    put_slots: Semaphore,
}

#[derive(Clone, Copy, Debug)]
struct ProxyError {
    status: StatusCode,
    message: &'static str,
}

impl ProxyError {
    fn new(status: StatusCode, message: &'static str) -> Self {
        Self { status, message }
    }
}

fn bad_request() -> ProxyError {
    ProxyError::new(StatusCode::BAD_REQUEST, "bad request")
}

fn forbidden() -> ProxyError {
    ProxyError::new(StatusCode::FORBIDDEN, "forbidden")
}

fn method_not_allowed() -> ProxyError {
    ProxyError::new(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
}

fn payload_too_large() -> ProxyError {
    ProxyError::new(StatusCode::PAYLOAD_TOO_LARGE, "payload too large")
}

fn not_found() -> ProxyError {
    ProxyError::new(StatusCode::NOT_FOUND, "not found")
}

fn service_unavailable() -> ProxyError {
    ProxyError::new(StatusCode::SERVICE_UNAVAILABLE, "service unavailable")
}

fn bad_gateway() -> ProxyError {
    ProxyError::new(StatusCode::BAD_GATEWAY, "bad gateway")
}

fn internal_error() -> ProxyError {
    ProxyError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

fn text_response(status: StatusCode, text: &'static str) -> Response {
    let mut response = Response::new(Body::from(text));
    *response.status_mut() = status;
    response
}

fn empty_response(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

async fn handle(State(proxy): State<Arc<Proxy>>, request: Request<Body>) -> Response {
    match dispatch(&proxy, request).await {
        Ok(response) => response,
        Err(error) => text_response(error.status, error.message),
    }
}

#[allow(clippy::too_many_lines)] // reason: one linear validation and dispatch path for the closed proxy policy.
async fn dispatch(proxy: &Proxy, request: Request<Body>) -> Result<Response, ProxyError> {
    let (parts, body) = request.into_parts();
    let method = parts.method;
    let uri: Uri = parts.uri;
    let headers = &parts.headers;

    if uri.scheme().is_some() || uri.authority().is_some() {
        return Err(bad_request());
    }
    let raw_path = uri.path();
    if uri.query().is_some() || raw_path.contains('?') {
        return Err(bad_request());
    }
    validate_host(headers, &proxy.config.expected_host)?;

    if raw_path == "/healthz" {
        if method != Method::GET {
            return Err(method_not_allowed());
        }
        return Ok(if proxy.config.credentials.is_some() {
            text_response(StatusCode::OK, "ok")
        } else {
            text_response(StatusCode::SERVICE_UNAVAILABLE, "unavailable")
        });
    }

    if method != Method::GET && method != Method::HEAD && method != Method::PUT {
        return Err(method_not_allowed());
    }
    let declared_length = validate_headers(
        headers,
        &proxy.config.expected_host,
        &method,
        proxy.config.max_object_bytes,
    )?;
    let key = parse_key(raw_path, &proxy.config.bucket)?;
    let Some(credentials) = proxy.config.credentials.as_ref() else {
        return Err(service_unavailable());
    };

    if method == Method::PUT {
        if !in_prefix(&key, &proxy.config.write_prefix) {
            return Err(forbidden());
        }
        let length = declared_length.ok_or_else(bad_request)?;
        // Bound concurrent temp files to the private volume's capacity; the permit is held until
        // the upload finishes and the guarded temp file is removed.
        let _slot = proxy
            .put_slots
            .acquire()
            .await
            .map_err(|_| service_unavailable())?;
        let (temp, payload_hash) = buffer_body(body, &proxy.config, length).await?;
        let file = std::fs::File::open(&temp.path).map_err(|_| internal_error())?;
        let file_body = reqwest::Body::wrap(FileBody {
            file: Mutex::new(file),
            remaining: length,
        });
        let response = send_upstream(
            proxy,
            credentials,
            UpstreamRequest {
                method: &method,
                key: &key,
                payload_hash: &payload_hash,
                body: Some((file_body, length)),
            },
        )
        .await?;
        if !response.status().is_success() {
            return Err(bad_gateway());
        }
        Ok(empty_response(StatusCode::OK))
    } else if method == Method::GET || method == Method::HEAD {
        if !proxy
            .config
            .read_prefixes
            .iter()
            .any(|prefix| in_prefix(&key, prefix))
        {
            return Err(forbidden());
        }
        let candidates = read_candidates(&proxy.config, &key);
        for candidate in candidates {
            let response = send_upstream(
                proxy,
                credentials,
                UpstreamRequest {
                    method: &method,
                    key: &candidate,
                    payload_hash: EMPTY_SHA256,
                    body: None,
                },
            )
            .await?;
            let status = response.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                continue;
            }
            if !status.is_success() {
                return Err(bad_gateway());
            }
            return build_read_response(&proxy.config, &method, response);
        }
        Err(not_found())
    } else {
        Err(method_not_allowed())
    }
}

fn validate_host(headers: &HeaderMap, expected: &str) -> Result<(), ProxyError> {
    let mut values = headers.get_all(HOST).iter();
    let Some(value) = values.next() else {
        return Err(bad_request());
    };
    if values.next().is_some() {
        return Err(bad_request());
    }
    let text = value.to_str().map_err(|_| bad_request())?;
    if !text.eq_ignore_ascii_case(expected) {
        return Err(bad_request());
    }
    Ok(())
}

fn validate_headers(
    headers: &HeaderMap,
    expected_host: &str,
    method: &Method,
    max_object_bytes: u64,
) -> Result<Option<u64>, ProxyError> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut content_length = None;
    let mut host_seen = false;
    for (name, value) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if lower.starts_with("x-amz-") || !ALLOWED_HEADERS.contains(&lower.as_str()) {
            return Err(bad_request());
        }
        if !seen.insert(lower.clone()) {
            return Err(bad_request());
        }
        let text = value.to_str().map_err(|_| bad_request())?;
        match lower.as_str() {
            "host" => {
                if !text.eq_ignore_ascii_case(expected_host) {
                    return Err(bad_request());
                }
                host_seen = true;
            }
            "content-length" => {
                if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(bad_request());
                }
                content_length = Some(text.parse::<u64>().map_err(|_| bad_request())?);
            }
            _ => {}
        }
    }
    if !host_seen {
        return Err(bad_request());
    }
    if *method == Method::PUT {
        let length = content_length.ok_or_else(bad_request)?;
        if length > max_object_bytes {
            return Err(payload_too_large());
        }
    } else if (*method == Method::GET || *method == Method::HEAD)
        && content_length.is_some_and(|length| length != 0)
    {
        return Err(bad_request());
    }
    Ok(content_length)
}

fn in_prefix(key: &str, prefix: &str) -> bool {
    key.starts_with(prefix) && key.len() > prefix.len()
}

fn read_candidates(config: &ProxyConfig, key: &str) -> Vec<String> {
    let mut candidates = vec![key.to_owned()];
    if in_prefix(key, &config.write_prefix) {
        let relative = &key[config.write_prefix.len()..];
        for prefix in &config.read_prefixes {
            if prefix != &config.write_prefix {
                candidates.push(format!("{prefix}{relative}"));
            }
        }
    }
    candidates
}

fn parse_key(raw_path: &str, bucket: &str) -> Result<String, ProxyError> {
    let Some(rest) = raw_path.strip_prefix('/') else {
        return Err(bad_request());
    };
    if rest.is_empty() {
        return Err(bad_request());
    }
    let raw_segments: Vec<&str> = rest.split('/').collect();
    if raw_segments.iter().any(|segment| segment.is_empty()) {
        return Err(bad_request());
    }
    let mut decoded = Vec::with_capacity(raw_segments.len());
    for segment in raw_segments {
        decoded.push(decode_segment(segment)?);
    }
    if decoded[0] != bucket {
        return Err(forbidden());
    }
    if decoded.len() < 2 {
        return Err(bad_request());
    }
    let key = decoded[1..].join("/");
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return Err(bad_request());
    }
    Ok(key)
}

fn decode_segment(raw: &str) -> Result<String, ProxyError> {
    if raw.is_empty() || raw.len() > MAX_SEGMENT_BYTES {
        return Err(bad_request());
    }
    let lower = raw.to_ascii_lowercase();
    for forbidden in ["%2e", "%2f", "%5c", "%25"] {
        if lower.contains(forbidden) {
            return Err(bad_request());
        }
    }
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0_usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if index + 2 >= bytes.len() {
                return Err(bad_request());
            }
            let high = hex_value(bytes[index + 1]).ok_or_else(bad_request)?;
            let low = hex_value(bytes[index + 2]).ok_or_else(bad_request)?;
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(byte);
            index += 1;
        }
    }
    let text = String::from_utf8(decoded).map_err(|_| bad_request())?;
    if text.is_empty()
        || text == "."
        || text == ".."
        || text.len() > MAX_SEGMENT_BYTES
        || !text.bytes().all(is_unreserved)
    {
        return Err(bad_request());
    }
    Ok(text)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

struct TempFile {
    path: PathBuf,
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn create_private_file(path: &Path) -> Result<std::fs::File, ProxyError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path).map_err(|_| internal_error())
}

async fn buffer_body(
    mut body: Body,
    config: &ProxyConfig,
    declared_length: u64,
) -> Result<(TempFile, String), ProxyError> {
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let path = config.tmp_dir.join(format!("cache-proxy-{pid}-{sequence}"));
    let file = create_private_file(&path)?;
    let guard = TempFile { path: path.clone() };
    let mut file = tokio::fs::File::from_std(file);
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    loop {
        let frame = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
        let Some(frame) = frame else {
            break;
        };
        let frame = frame.map_err(|_| bad_request())?;
        let data = frame.into_data().map_err(|_| bad_request())?;
        let chunk_len = u64::try_from(data.len()).map_err(|_| payload_too_large())?;
        total = total.checked_add(chunk_len).ok_or_else(payload_too_large)?;
        if total > config.max_object_bytes {
            return Err(payload_too_large());
        }
        hasher.update(&data);
        file.write_all(&data).await.map_err(|_| internal_error())?;
    }
    if total != declared_length {
        return Err(bad_request());
    }
    file.flush().await.map_err(|_| internal_error())?;
    drop(file);
    let digest = hex(hasher.finalize().as_slice());
    Ok((guard, digest))
}

struct UpstreamRequest<'a> {
    method: &'a Method,
    key: &'a str,
    payload_hash: &'a str,
    body: Option<(reqwest::Body, u64)>,
}

async fn send_upstream(
    proxy: &Proxy,
    credentials: &Credentials,
    request: UpstreamRequest<'_>,
) -> Result<reqwest::Response, ProxyError> {
    let path = format!("/{}/{}", proxy.config.bucket, request.key);
    let canonical_uri = uri_encode_path(&path);
    let url = format!("{}{}", proxy.config.endpoint, canonical_uri);
    let (amz_date, datestamp) = utc_stamp();
    let authorization = authorization_header(&SignInput {
        access_key: &credentials.access_key,
        secret_key: &credentials.secret_key,
        session_token: &credentials.session_token,
        region: &proxy.config.region,
        method: request.method.as_str(),
        host: &proxy.config.host_header,
        canonical_uri: &canonical_uri,
        payload_hash: request.payload_hash,
        amz_date: &amz_date,
        datestamp: &datestamp,
    });
    let mut builder = if *request.method == Method::GET {
        proxy.client.get(&url)
    } else if *request.method == Method::HEAD {
        proxy.client.head(&url)
    } else if *request.method == Method::PUT {
        proxy.client.put(&url)
    } else {
        return Err(method_not_allowed());
    };
    builder = builder
        .header("x-amz-content-sha256", request.payload_hash)
        .header("x-amz-date", &amz_date)
        .header("x-amz-security-token", &credentials.session_token)
        .header("authorization", &authorization);
    if let Some((body, length)) = request.body {
        builder = builder
            .header(CONTENT_LENGTH, length.to_string())
            .body(body);
    }
    builder.send().await.map_err(|_| bad_gateway())
}

fn build_read_response(
    config: &ProxyConfig,
    method: &Method,
    upstream: reqwest::Response,
) -> Result<Response, ProxyError> {
    let content_length = upstream
        .headers()
        .get(CONTENT_LENGTH)
        .map(|value| {
            let text = value.to_str().map_err(|_| bad_gateway())?;
            let length = text.trim().parse::<u64>().map_err(|_| bad_gateway())?;
            if length > config.max_object_bytes {
                return Err(payload_too_large());
            }
            Ok(length)
        })
        .transpose()?;
    if *method == Method::HEAD {
        let mut response = empty_response(StatusCode::OK);
        if let Some(length) = content_length {
            response
                .headers_mut()
                .insert(CONTENT_LENGTH, HeaderValue::from(length));
        }
        return Ok(response);
    }
    let cap = config.max_object_bytes;
    let (sender, receiver) = mpsc::channel::<std::io::Result<Bytes>>(4);
    tokio::spawn(async move {
        let mut upstream = upstream;
        let mut sent = 0_u64;
        loop {
            match upstream.chunk().await {
                Ok(Some(chunk)) => {
                    let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                    sent = sent.saturating_add(chunk_len);
                    if sent > cap {
                        let _ = sender
                            .send(Err(std::io::Error::other("response too large")))
                            .await;
                        break;
                    }
                    if sender.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    let _ = sender
                        .send(Err(std::io::Error::other("upstream read failed")))
                        .await;
                    break;
                }
            }
        }
    });
    let mut response = Response::new(Body::new(ChannelBody { receiver }));
    *response.status_mut() = StatusCode::OK;
    if let Some(length) = content_length {
        response
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from(length));
    }
    Ok(response)
}

struct FileBody {
    file: Mutex<std::fs::File>,
    remaining: u64,
}

impl HttpBody for FileBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let mut buffer = vec![0_u8; 64 * 1024];
        let Ok(mut file) = this.file.lock() else {
            return Poll::Ready(Some(Err(std::io::Error::other("file lock failed"))));
        };
        match file.read(&mut buffer) {
            Ok(0) => Poll::Ready(None),
            Ok(read) => {
                let read_u64 = u64::try_from(read).unwrap_or(0);
                this.remaining = this.remaining.saturating_sub(read_u64);
                buffer.truncate(read);
                Poll::Ready(Some(Ok(Frame::data(Bytes::from(buffer)))))
            }
            Err(error) => Poll::Ready(Some(Err(error))),
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

struct ChannelBody {
    receiver: mpsc::Receiver<std::io::Result<Bytes>>,
}

impl HttpBody for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut().receiver.poll_recv(cx) {
            Poll::Ready(Some(Ok(bytes))) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(error))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

struct SignInput<'a> {
    access_key: &'a str,
    secret_key: &'a str,
    session_token: &'a str,
    region: &'a str,
    method: &'a str,
    host: &'a str,
    canonical_uri: &'a str,
    payload_hash: &'a str,
    amz_date: &'a str,
    datestamp: &'a str,
}

fn authorization_header(input: &SignInput<'_>) -> String {
    let canonical_headers = format!(
        "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\nx-amz-security-token:{}\n",
        input.host, input.payload_hash, input.amz_date, input.session_token
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date;x-amz-security-token";
    let canonical_request = format!(
        "{}\n{}\n\n{}\n{}\n{}",
        input.method, input.canonical_uri, canonical_headers, signed_headers, input.payload_hash
    );
    let scope = format!("{}/{}/s3/aws4_request", input.datestamp, input.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        input.amz_date,
        scope,
        sha256_hex(canonical_request.as_bytes())
    );
    let key = signing_key(input.secret_key, input.datestamp, input.region, "s3");
    let signature = hex(&hmac_sha256(&key, string_to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={signed_headers}, Signature={signature}",
        input.access_key, scope,
    )
}

pub(crate) fn signing_key(secret: &str, datestamp: &str, region: &str, service: &str) -> Vec<u8> {
    let prefix = format!("AWS4{secret}");
    let date_key = hmac_sha256(prefix.as_bytes(), datestamp.as_bytes());
    let region_key = hmac_sha256(&date_key, region.as_bytes());
    let service_key = hmac_sha256(&region_key, service.as_bytes());
    hmac_sha256(&service_key, b"aws4_request")
}

pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&hmac_key, data).as_ref().to_vec()
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(Sha256::digest(bytes).as_slice())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn uri_encode_path(path: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(path.len());
    for &byte in path.as_bytes() {
        if byte == b'/' || is_unreserved(byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

pub(crate) fn utc_stamp() -> (String, String) {
    utc_stamp_from(SystemTime::now())
}

pub(crate) fn utc_stamp_from(time: SystemTime) -> (String, String) {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let remaining = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = remaining / 3600;
    let minute = (remaining % 3600) / 60;
    let second = remaining % 60;
    let datestamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{datestamp}T{hour:02}{minute:02}{second:02}Z");
    (amz_date, datestamp)
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = year + i64::from(month <= 2);
    (
        year,
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::{ACCEPT, CONTENT_TYPE, EXPECT};

    fn base_env() -> Vec<(&'static str, &'static str)> {
        vec![
            (ENV_LISTEN, "127.0.0.1:4227"),
            (ENV_ENDPOINT, "http://127.0.0.1:9000"),
            (ENV_BUCKET, "test-bucket"),
            (ENV_REGION, "us-east-1"),
            (
                ENV_READ_PREFIXES,
                "coding/tenant/repo/branches/abc/,coding/tenant/repo/main/",
            ),
            (ENV_WRITE_PREFIX, "coding/tenant/repo/branches/abc/"),
            (ENV_ACCESS_KEY_ID, "test-access"),
            (ENV_SECRET_ACCESS_KEY, "test-secret"),
            (ENV_SESSION_TOKEN, "test-session-token"),
        ]
    }

    fn config_from(pairs: &[(&str, &str)]) -> Result<ProxyConfig, String> {
        ProxyConfig::from_lookup(|key| {
            pairs
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
        })
    }

    fn sample_config() -> ProxyConfig {
        config_from(&base_env()).expect("valid base config")
    }

    #[test]
    fn config_defaults_and_rejects_incomplete_or_unsafe_values() {
        let config = sample_config();
        assert_eq!(config.bucket, "test-bucket");
        assert_eq!(config.max_object_bytes, DEFAULT_MAX_OBJECT_BYTES);
        assert_eq!(config.tmp_dir, PathBuf::from("/tmp"));
        assert!(config.credentials.is_some());

        let mut pairs = base_env();
        pairs.retain(|(name, _)| {
            *name != ENV_ACCESS_KEY_ID
                && *name != ENV_SECRET_ACCESS_KEY
                && *name != ENV_SESSION_TOKEN
        });
        let no_credentials = config_from(&pairs).expect("credentials are optional for liveness");
        assert!(no_credentials.credentials.is_none());

        pairs.push((ENV_ACCESS_KEY_ID, "only-one"));
        assert!(config_from(&pairs).is_err(), "half a credential is refused");

        let mut missing_token = base_env();
        missing_token.retain(|(name, _)| *name != ENV_SESSION_TOKEN);
        assert!(
            config_from(&missing_token).is_err(),
            "static keys without a session token are refused"
        );

        let mut wrong_write = base_env();
        wrong_write
            .iter_mut()
            .find(|(name, _)| *name == ENV_WRITE_PREFIX)
            .expect("write")
            .1 = "coding/other/";
        assert!(config_from(&wrong_write).is_err(), "write must be readable");

        let mut traversal = base_env();
        traversal
            .iter_mut()
            .find(|(name, _)| *name == ENV_WRITE_PREFIX)
            .expect("write")
            .1 = "coding/../main/";
        assert!(config_from(&traversal).is_err(), "traversal prefix");

        let mut non_loopback = base_env();
        non_loopback
            .iter_mut()
            .find(|(name, _)| *name == ENV_LISTEN)
            .expect("listen")
            .1 = "0.0.0.0:4227";
        assert!(config_from(&non_loopback).is_err(), "bind must be loopback");

        let mut oversized = base_env();
        assert_eq!(MAX_ALLOWED_OBJECT_BYTES, 134_217_728);
        assert_eq!(PUT_BUFFER_SLOTS, 2);
        assert!(
            MAX_ALLOWED_OBJECT_BYTES * u64::try_from(PUT_BUFFER_SLOTS).unwrap_or(u64::MAX)
                <= 256 * 1024 * 1024,
            "concurrent PUT buffers must fit the sidecar tmp volume"
        );
        oversized.push((ENV_MAX_OBJECT_BYTES, "134217729"));
        assert!(config_from(&oversized).is_err());
    }

    #[test]
    fn path_decoding_is_single_pass_and_rejects_tricks() {
        assert!(parse_key("/test-bucket/coding/tenant/repo/main/obj", "test-bucket").is_ok());
        assert_eq!(
            parse_key("/test-bucket/coding/tenant/%41", "test-bucket").expect("single decode"),
            "coding/tenant/A"
        );
        let rejected = [
            "/other-bucket/coding/tenant/repo/main/obj",
            "/test-bucket/../secret",
            "/test-bucket/%2e%2e/secret",
            "/test-bucket/%252e%252e/secret",
            "/test-bucket/a%2fb",
            "/test-bucket/a%5cb",
            "/test-bucket/a%25b",
            "/test-bucket/a\\b",
            "/test-bucket/a//b",
            "/test-bucket/a/",
            "/test-bucket",
            "/test-bucket/",
            "test-bucket/coding/tenant/repo/main/obj",
            "/test-bucket/.",
            "/test-bucket/./x",
            "/test-bucket/a b",
            "/test-bucket/a%00b",
            "/test-bucket/a%zzb",
        ];
        for path in rejected {
            assert!(
                parse_key(path, "test-bucket").is_err(),
                "{path:?} must be rejected"
            );
        }
    }

    #[test]
    fn prefix_matching_enforces_segment_boundaries() {
        assert!(in_prefix(
            "coding/tenant/repo/main/obj",
            "coding/tenant/repo/main/"
        ));
        assert!(!in_prefix(
            "coding/tenant/repo/main2/obj",
            "coding/tenant/repo/main/"
        ));
        assert!(!in_prefix(
            "coding/tenant/repo/main/",
            "coding/tenant/repo/main/"
        ));
        let config = sample_config();
        let own = "coding/tenant/repo/branches/abc/hash";
        let candidates = read_candidates(&config, own);
        assert_eq!(
            candidates,
            vec![own.to_owned(), "coding/tenant/repo/main/hash".to_owned()]
        );
        let main_key = "coding/tenant/repo/main/hash";
        assert_eq!(
            read_candidates(&config, main_key),
            vec![main_key.to_owned()]
        );
    }

    #[test]
    fn header_validation_allows_only_the_fixed_allowlist() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("127.0.0.1:4227"));
        headers.insert(ACCEPT, HeaderValue::from_static("*/*"));
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        assert!(validate_headers(&headers, "127.0.0.1:4227", &Method::PUT, 10).is_err());
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("4"));
        assert_eq!(
            validate_headers(&headers, "127.0.0.1:4227", &Method::PUT, 10).expect("allowed"),
            Some(4)
        );
        assert!(validate_headers(&headers, "127.0.0.1:4227", &Method::PUT, 3).is_err());
        assert!(validate_headers(&headers, "127.0.0.1:4227", &Method::GET, 10).is_err());

        let mut copy = HeaderMap::new();
        copy.insert(HOST, HeaderValue::from_static("127.0.0.1:4227"));
        copy.insert(
            "x-amz-copy-source",
            HeaderValue::from_static("/bucket/main/key"),
        );
        assert!(validate_headers(&copy, "127.0.0.1:4227", &Method::PUT, 10).is_err());

        let mut expectation = HeaderMap::new();
        expectation.insert(HOST, HeaderValue::from_static("127.0.0.1:4227"));
        expectation.insert(EXPECT, HeaderValue::from_static("100-continue"));
        assert!(validate_headers(&expectation, "127.0.0.1:4227", &Method::PUT, 10).is_err());

        let mut wrong_host = HeaderMap::new();
        wrong_host.insert(HOST, HeaderValue::from_static("evil:4227"));
        assert!(validate_headers(&wrong_host, "127.0.0.1:4227", &Method::GET, 10).is_err());
    }

    #[test]
    fn signing_key_matches_the_published_example() {
        let key = signing_key(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20150830",
            "us-east-1",
            "iam",
        );
        assert_eq!(
            hex(&key),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
        );
    }

    #[test]
    #[allow(clippy::duration_suboptimal_units)] // reason: epoch-seconds test vector for a known date.
    fn utc_stamp_formats_known_instants() {
        assert_eq!(
            utc_stamp_from(UNIX_EPOCH),
            ("19700101T000000Z".to_owned(), "19700101".to_owned())
        );
        assert_eq!(
            utc_stamp_from(UNIX_EPOCH + Duration::from_secs(946_684_800)),
            ("20000101T000000Z".to_owned(), "20000101".to_owned())
        );
    }

    #[test]
    fn authorization_header_is_well_formed_and_input_sensitive() {
        let input = SignInput {
            access_key: "test-access",
            secret_key: "test-secret",
            session_token: "test-session-token",
            region: "us-east-1",
            method: "GET",
            host: "127.0.0.1:9000",
            canonical_uri: "/test-bucket/coding/tenant/main/obj",
            payload_hash: EMPTY_SHA256,
            amz_date: "20270101T000000Z",
            datestamp: "20270101",
        };
        let header = authorization_header(&input);
        assert!(header.starts_with(
            "AWS4-HMAC-SHA256 Credential=test-access/20270101/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature="
        ));
        let signature = header.rsplit("Signature=").next().expect("signature");
        assert_eq!(signature.len(), 64);
        assert!(signature.bytes().all(|byte| byte.is_ascii_hexdigit()));
        // Fixed reference vector computed independently (Python hashlib/hmac over the same
        // SigV4 canonical request with the session-token header).
        assert_eq!(
            signature,
            "94fb1759999e3adaf4a859ca8ed40a694207f3163ab790697f74b13127398921"
        );

        let other_payload = authorization_header(&SignInput {
            payload_hash: "00",
            ..input
        });
        assert_ne!(header, other_payload);
        let other_token = authorization_header(&SignInput {
            session_token: "another-token",
            ..input
        });
        assert_ne!(header, other_token, "the session token is signed");
        assert!(
            other_token.contains(
                "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
            ),
            "the token header is in the signed headers"
        );
    }
}
