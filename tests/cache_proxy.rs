//! Integration tests for the storage-only cache proxy: path/method/header validation, size caps,
//! `SigV4` signing and the branch-read/main-fallback/write-own prefix policy against a local mock
//! storage backend.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::CONTENT_LENGTH;
use axum::http::{HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use coding::cache_proxy::{
    ENV_ACCESS_KEY_ID, ENV_BUCKET, ENV_ENDPOINT, ENV_HOST, ENV_LISTEN, ENV_MAX_OBJECT_BYTES,
    ENV_READ_PREFIXES, ENV_REGION, ENV_SECRET_ACCESS_KEY, ENV_SESSION_TOKEN, ENV_TMP_DIR,
    ENV_WRITE_PREFIX, ProxyConfig,
};

const BUCKET: &str = "test-bucket";
const ACCESS_KEY: &str = "test-access-key";
const SECRET_KEY: &str = "test-secret-key-sentinel";
const SESSION_TOKEN: &str = "test-session-token-sentinel";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("coding-cache-proxy-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("scratch dir");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct Recorded {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Clone, Default)]
struct UpstreamState {
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    requests: Arc<Mutex<Vec<Recorded>>>,
    fail: Arc<Mutex<Option<u16>>>,
}

async fn upstream_handler(State(state): State<UpstreamState>, request: Request<Body>) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let headers: Vec<(String, String)> = request
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                value.to_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    let body = axum::body::to_bytes(request.into_body(), 1_048_576)
        .await
        .unwrap_or_default()
        .to_vec();
    state
        .requests
        .lock()
        .expect("requests lock")
        .push(Recorded {
            method: method.as_str().to_owned(),
            path: path.clone(),
            headers,
            body: body.clone(),
        });
    if let Some(status) = *state.fail.lock().expect("fail lock") {
        let mut response = Response::new(Body::from("upstream failure"));
        *response.status_mut() =
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return response;
    }
    if method == Method::PUT {
        state
            .objects
            .lock()
            .expect("objects lock")
            .insert(path, body);
        StatusCode::OK.into_response()
    } else if method == Method::GET || method == Method::HEAD {
        let object = state
            .objects
            .lock()
            .expect("objects lock")
            .get(&path)
            .cloned();
        match object {
            Some(data) => {
                let length = u64::try_from(data.len()).unwrap_or(0);
                let mut response = Response::new(if method == Method::HEAD {
                    Body::empty()
                } else {
                    Body::from(data)
                });
                response
                    .headers_mut()
                    .insert(CONTENT_LENGTH, HeaderValue::from(length));
                response
            }
            None => (StatusCode::NOT_FOUND, "not found").into_response(),
        }
    } else {
        StatusCode::METHOD_NOT_ALLOWED.into_response()
    }
}

async fn start_upstream() -> (String, UpstreamState) {
    let state = UpstreamState::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let address = listener.local_addr().expect("upstream address");
    let app = Router::new()
        .fallback(upstream_handler)
        .with_state(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}"), state)
}

struct Proxy {
    base_url: String,
    address: SocketAddr,
}

fn proxy_config(
    endpoint: &str,
    address: SocketAddr,
    read_prefixes: &str,
    write_prefix: &str,
    max: u64,
    tmp_dir: &std::path::Path,
    credentials: bool,
) -> ProxyConfig {
    let mut pairs: Vec<(&str, String)> = vec![
        (ENV_LISTEN, address.to_string()),
        (ENV_HOST, address.to_string()),
        (ENV_ENDPOINT, endpoint.to_owned()),
        (ENV_BUCKET, BUCKET.to_owned()),
        (ENV_REGION, "us-east-1".to_owned()),
        (ENV_READ_PREFIXES, read_prefixes.to_owned()),
        (ENV_WRITE_PREFIX, write_prefix.to_owned()),
        (ENV_MAX_OBJECT_BYTES, max.to_string()),
        (ENV_TMP_DIR, tmp_dir.display().to_string()),
    ];
    if credentials {
        pairs.push((ENV_ACCESS_KEY_ID, ACCESS_KEY.to_owned()));
        pairs.push((ENV_SECRET_ACCESS_KEY, SECRET_KEY.to_owned()));
        pairs.push((ENV_SESSION_TOKEN, SESSION_TOKEN.to_owned()));
    }
    ProxyConfig::from_lookup(|name| {
        pairs
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.clone())
    })
    .expect("valid proxy config")
}

async fn proxy_with_policy(
    name: &str,
    read_prefixes: &str,
    write_prefix: &str,
    max: u64,
    credentials: bool,
) -> (Proxy, UpstreamState, Scratch) {
    let scratch = Scratch::new(name);
    let (endpoint, upstream) = start_upstream().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind proxy");
    let address = listener.local_addr().expect("proxy address");
    let config = proxy_config(
        &endpoint,
        address,
        read_prefixes,
        write_prefix,
        max,
        &scratch.0,
        credentials,
    );
    let app = coding::cache_proxy::router(config);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (
        Proxy {
            base_url: format!("http://{address}"),
            address,
        },
        upstream,
        scratch,
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::new();
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

async fn raw_response(address: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(address).await.expect("connect proxy");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    stream.flush().await.expect("flush");
    let mut buffer = vec![0_u8; 8192];
    let mut collected = Vec::new();
    for _ in 0..4 {
        match tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buffer)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(read)) => {
                collected.extend_from_slice(&buffer[..read]);
                if collected.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&collected).into_owned()
}

fn status_of(response: &str) -> u16 {
    response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("no status line in {response:?}"))
}

async fn raw_status(address: SocketAddr, request: &str) -> u16 {
    status_of(&raw_response(address, request).await)
}

fn get_request(target: &str, host: &str, extra: &str) -> String {
    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n")
}

fn put_request(target: &str, host: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "PUT {target} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n{extra}\r\n",
        body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

async fn raw_bytes_status(address: SocketAddr, request: &[u8]) -> u16 {
    let mut stream = TcpStream::connect(address).await.expect("connect proxy");
    stream.write_all(request).await.expect("write request");
    stream.flush().await.expect("flush");
    let mut buffer = vec![0_u8; 4096];
    let read = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buffer))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
    status_of(&String::from_utf8_lossy(&buffer[..read]))
}

fn header_value<'a>(record: &'a Recorded, name: &str) -> Option<&'a str> {
    record
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// @verify=U1.2: allowed GET/HEAD/PUT requests are signed and forwarded; client credential
/// headers are never copied; generic errors carry no backend config or credential.
#[tokio::test]
async fn proxy_signs_and_forwards_allowed_requests() {
    let prefix = "coding/tenant-a/repo/main/";
    let (proxy, upstream, _scratch) = proxy_with_policy("sign", prefix, prefix, 4096, true).await;
    let client = reqwest::Client::new();
    let url = format!("{}/{BUCKET}/{prefix}key1", proxy.base_url);

    let put = client
        .put(&url)
        .body("hello")
        .send()
        .await
        .expect("put response");
    assert_eq!(put.status(), StatusCode::OK);
    {
        let requests = upstream.requests.lock().expect("requests lock");
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.method, "PUT");
        assert_eq!(request.path, format!("/{BUCKET}/{prefix}key1"));
        assert_eq!(request.body.as_slice(), &b"hello"[..]);
        let authorization = header_value(request, "authorization").expect("authorization");
        assert!(
            authorization.starts_with(&format!("AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/")),
            "{authorization}"
        );
        assert!(
            authorization.contains(
                "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
            )
        );
        assert_eq!(
            header_value(request, "x-amz-security-token"),
            Some(SESSION_TOKEN),
            "the proxy signs with the session credential and sends the session token"
        );
        assert!(
            !authorization.contains(SESSION_TOKEN),
            "the session token travels in its own header, not in Authorization"
        );
        let expected_hash = sha256_hex(b"hello");
        assert_eq!(
            header_value(request, "x-amz-content-sha256"),
            Some(expected_hash.as_str())
        );
        assert!(header_value(request, "x-amz-date").is_some());
        assert!(header_value(request, "x-amz-copy-source").is_none());
        for (name, value) in &request.headers {
            assert!(
                !value.contains(SECRET_KEY),
                "{name} leaked the storage secret"
            );
            if name != "x-amz-security-token" {
                assert!(
                    !value.contains(SESSION_TOKEN),
                    "{name} leaked the session token"
                );
            }
        }
    }

    let get = client.get(&url).send().await.expect("get response");
    assert_eq!(get.status(), StatusCode::OK);
    assert_eq!(get.text().await.expect("body"), "hello");
    let head = client.head(&url).send().await.expect("head response");
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(
        head.headers()
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()),
        Some("5")
    );
    assert!(head.bytes().await.expect("head body").is_empty());

    // Missing object is a generic 404.
    let missing = client
        .get(format!("{}/{BUCKET}/{prefix}missing", proxy.base_url))
        .send()
        .await
        .expect("missing response");
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(missing.text().await.expect("body"), "not found");

    // Upstream failure becomes a generic 502 with no backend configuration in the body.
    *upstream.fail.lock().expect("fail lock") = Some(500);
    let failed = client.get(&url).send().await.expect("failed response");
    assert_eq!(failed.status(), StatusCode::BAD_GATEWAY);
    let body = failed.text().await.expect("failure body");
    assert_eq!(body, "bad gateway");
    assert!(!body.contains(SECRET_KEY));
    assert!(!body.contains("127.0.0.1"));
}

/// @verify=U1.3: a branch reads its own prefix first then the repository main prefix, writes only
/// its own prefix, and cannot write main; main and uploads scopes stay separated.
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one complete fixture with its assertions.
async fn branch_reads_own_then_main_and_writes_own_only() {
    let main_prefix = "coding/tenant-a/repo/main/";
    let branch_prefix = "coding/tenant-a/repo/branches/b1/";
    let read_prefixes = format!("{branch_prefix},{main_prefix}");
    let (proxy, upstream, _scratch) =
        proxy_with_policy("branch", &read_prefixes, branch_prefix, 4096, true).await;
    upstream.objects.lock().expect("objects lock").insert(
        format!("/{BUCKET}/{main_prefix}shared"),
        b"main-data".to_vec(),
    );
    let client = reqwest::Client::new();
    let branch_url = format!("{}/{BUCKET}/{branch_prefix}shared", proxy.base_url);
    let main_url = format!("{}/{BUCKET}/{main_prefix}shared", proxy.base_url);

    let get = client.get(&branch_url).send().await.expect("get response");
    assert_eq!(get.status(), StatusCode::OK);
    assert_eq!(get.text().await.expect("body"), "main-data");
    {
        let requests = upstream.requests.lock().expect("requests lock");
        assert_eq!(requests.len(), 2, "own prefix then main fallback");
        assert_eq!(requests[0].path, format!("/{BUCKET}/{branch_prefix}shared"));
        assert_eq!(requests[1].path, format!("/{BUCKET}/{main_prefix}shared"));
    }

    // A branch write lands only under its own prefix and wins over the main fallback.
    let put = client
        .put(&branch_url)
        .body("branch-data")
        .send()
        .await
        .expect("put response");
    assert_eq!(put.status(), StatusCode::OK);
    let own_get = client.get(&branch_url).send().await.expect("own get");
    assert_eq!(own_get.status(), StatusCode::OK);
    assert_eq!(own_get.text().await.expect("own body"), "branch-data");

    // A branch cannot write the main prefix: refused without contacting storage.
    let before = upstream.requests.lock().expect("requests lock").len();
    let main_put = client
        .put(&main_url)
        .body("poison")
        .send()
        .await
        .expect("main put response");
    assert_eq!(main_put.status(), StatusCode::FORBIDDEN);
    let boundary_put = client
        .put(format!(
            "{}/{BUCKET}/coding/tenant-a/repo/branches/b1x/x",
            proxy.base_url
        ))
        .body("poison")
        .send()
        .await
        .expect("boundary put response");
    assert_eq!(boundary_put.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        upstream.requests.lock().expect("requests lock").len(),
        before,
        "a refused write never contacts storage"
    );
    assert_eq!(
        upstream
            .objects
            .lock()
            .expect("objects lock")
            .get(&format!("/{BUCKET}/{main_prefix}shared"))
            .map(Vec::as_slice),
        Some(b"main-data".as_slice()),
        "the main object is untouched"
    );

    // Direct read of the main prefix is allowed for this branch's read scope.
    let direct_main = client.get(&main_url).send().await.expect("main get");
    assert_eq!(direct_main.status(), StatusCode::OK);
    assert_eq!(direct_main.text().await.expect("main body"), "main-data");

    // A main job reads and writes main.
    let (main_proxy, main_upstream, _main_scratch) =
        proxy_with_policy("main", main_prefix, main_prefix, 4096, true).await;
    let main_job_url = format!("{}/{BUCKET}/{main_prefix}obj", main_proxy.base_url);
    let main_job_put = client
        .put(&main_job_url)
        .body("main-write")
        .send()
        .await
        .expect("main job put");
    assert_eq!(main_job_put.status(), StatusCode::OK);
    let main_job_get = client
        .get(&main_job_url)
        .send()
        .await
        .expect("main job get");
    assert_eq!(main_job_get.text().await.expect("body"), "main-write");
    assert_eq!(
        main_upstream.requests.lock().expect("requests lock").len(),
        2
    );

    // An isolated uploads job cannot read or write main.
    let upload_prefix = "coding/tenant-a/uploads/job-1/";
    let (upload_proxy, upload_upstream, _upload_scratch) =
        proxy_with_policy("uploads", upload_prefix, upload_prefix, 4096, true).await;
    let upload_main_get = client
        .get(format!(
            "{}/{BUCKET}/{main_prefix}shared",
            upload_proxy.base_url
        ))
        .send()
        .await
        .expect("upload main get");
    assert_eq!(upload_main_get.status(), StatusCode::FORBIDDEN);
    let upload_main_put = client
        .put(format!(
            "{}/{BUCKET}/{main_prefix}shared",
            upload_proxy.base_url
        ))
        .body("x")
        .send()
        .await
        .expect("upload main put");
    assert_eq!(upload_main_put.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        upload_upstream
            .requests
            .lock()
            .expect("requests lock")
            .len(),
        0
    );
    let upload_own = format!("{}/{BUCKET}/{upload_prefix}obj", upload_proxy.base_url);
    assert_eq!(
        client
            .put(&upload_own)
            .body("upload")
            .send()
            .await
            .expect("upload put")
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(&upload_own)
            .send()
            .await
            .expect("upload get")
            .text()
            .await
            .expect("upload body"),
        "upload"
    );
}

/// @verify=U1.2: traversal/double-encoding/absolute-URL/other-Host/extra-header/query/list/
/// delete/copy/multipart/oversize requests are refused before storage is ever contacted.
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one exhaustive raw request matrix for the proxy policy.
async fn proxy_rejects_path_tricks_methods_headers_and_oversize() {
    let prefix = "coding/tenant-a/repo/main/";
    let (proxy, upstream, _scratch) = proxy_with_policy("matrix", prefix, prefix, 64, true).await;
    let address = proxy.address;
    let host = address.to_string();
    let valid_target = format!("/{BUCKET}/{prefix}key");
    let client = reqwest::Client::new();

    // Allowed raw request first: the allowlisted headers are accepted.
    let allowed = get_request(&valid_target, &host, "Accept: */*\r\nUser-Agent: test\r\n");
    let allowed_response = raw_response(address, &allowed).await;
    assert_eq!(status_of(&allowed_response), 404);
    let before = upstream.requests.lock().expect("requests lock").len();

    let rejected_get: Vec<(String, u16)> = vec![
        (
            format!("DELETE {valid_target} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
            405,
        ),
        (
            format!("POST {valid_target} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n"),
            405,
        ),
        (
            format!("OPTIONS {valid_target} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
            405,
        ),
        (
            get_request(&format!("{valid_target}?list-type=2"), &host, ""),
            400,
        ),
        (
            get_request(&format!("{valid_target}?uploads"), &host, ""),
            400,
        ),
        (
            format!(
                "PUT {valid_target}?partNumber=1&uploadId=abc HTTP/1.1\r\nHost: {host}\r\nContent-Length: 1\r\n\r\nx"
            ),
            400,
        ),
        (
            format!(
                "PUT {valid_target}?uploads HTTP/1.1\r\nHost: {host}\r\nContent-Length: 1\r\n\r\nx"
            ),
            400,
        ),
        (
            format!("GET http://{host}{valid_target} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
            400,
        ),
        (
            format!("GET http://evil.invalid{valid_target} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
            400,
        ),
        (get_request(&valid_target, "evil-host", ""), 400),
        (format!("GET {valid_target} HTTP/1.1\r\n\r\n"), 400),
        (
            get_request(&format!("/{BUCKET}/{prefix}../secret"), &host, ""),
            400,
        ),
        (
            get_request(&format!("/{BUCKET}/%2e%2e/secret"), &host, ""),
            400,
        ),
        (
            get_request(&format!("/{BUCKET}/%252e%252e/secret"), &host, ""),
            400,
        ),
        (
            get_request(&format!("/{BUCKET}/{prefix}a%2fb"), &host, ""),
            400,
        ),
        (
            get_request(&format!("/{BUCKET}/{prefix}a%5cb"), &host, ""),
            400,
        ),
        (
            get_request(&format!("/{BUCKET}/{prefix}a%25b"), &host, ""),
            400,
        ),
        (
            get_request(&format!("/{BUCKET}/{prefix}a\\b"), &host, ""),
            400,
        ),
        (
            get_request(&format!("/{BUCKET}/{prefix}a//b"), &host, ""),
            400,
        ),
        (
            get_request(&format!("/{BUCKET}/{prefix}a/"), &host, ""),
            400,
        ),
        (get_request(&format!("/{BUCKET}"), &host, ""), 400),
        (get_request(&format!("/{BUCKET}/"), &host, ""), 400),
        (get_request("/", &host, ""), 400),
        (
            get_request("/other-bucket/coding/tenant-a/repo/main/key", &host, ""),
            403,
        ),
        (
            get_request("/test-bucket2/coding/tenant-a/repo/main/key", &host, ""),
            403,
        ),
        (
            get_request("/test-bucket/coding/tenant-a/repo/main2/key", &host, ""),
            403,
        ),
        (get_request("/test-bucket/coding/other/key", &host, ""), 403),
        (
            get_request(
                &valid_target,
                &host,
                "x-amz-copy-source: /test-bucket/coding/tenant-a/repo/main/source\r\n",
            ),
            400,
        ),
        (
            get_request(&valid_target, &host, "x-amz-meta-extra: yes\r\n"),
            400,
        ),
        (
            get_request(
                &valid_target,
                &host,
                "x-amz-security-token: client-token\r\n",
            ),
            400,
        ),
        (
            get_request(
                &valid_target,
                &host,
                "Authorization: AWS4-HMAC-SHA256 Credential=client\r\n",
            ),
            400,
        ),
        (
            get_request(&valid_target, &host, "Range: bytes=0-1\r\n"),
            400,
        ),
        (
            get_request(&valid_target, &host, "Transfer-Encoding: chunked\r\n"),
            400,
        ),
    ];
    for (request, expected) in &rejected_get {
        let status = raw_status(address, request).await;
        assert_eq!(
            status, *expected,
            "request {request:?} returned {status}, expected {expected}"
        );
    }

    // Oversize declared length is rejected before reading/buffering the body.
    let oversize_head =
        format!("PUT {valid_target} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 65\r\n\r\n");
    assert_eq!(raw_status(address, &oversize_head).await, 413);
    let oversized_body = vec![b'x'; 65];
    let oversize_request = put_request(&valid_target, &host, "", &oversized_body);
    assert_eq!(raw_bytes_status(address, &oversize_request).await, 413);
    // Declared oversize under the cap works (also proves raw PUT is accepted).
    let small_body = vec![b'x'; 10];
    let small_request = put_request(&valid_target, &host, "", &small_body);
    assert_eq!(raw_bytes_status(address, &small_request).await, 200);
    assert_eq!(
        upstream.requests.lock().expect("requests lock").len(),
        before + 1,
        "only the allowed PUT reached storage"
    );

    // GET response over the cap is refused.
    upstream
        .objects
        .lock()
        .expect("objects lock")
        .insert(format!("/{BUCKET}/{prefix}big"), vec![b'y'; 65]);
    let big = client
        .get(format!("{}/{BUCKET}/{prefix}big", proxy.base_url))
        .send()
        .await
        .expect("big response");
    assert_eq!(big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Error bodies never contain the credential or backend configuration.
    let denied = raw_response(address, &get_request("/other-bucket/x", &host, "")).await;
    assert!(denied.contains("403"), "{denied}");
    let lower = denied.to_ascii_lowercase();
    assert!(!lower.contains("test-secret-key"));
    assert!(!lower.contains("test-access-key"));
    assert!(!lower.contains("test-session-token"));
    assert!(!lower.contains("127.0.0.1"));
}

/// @verify=U1.2 / U1.6: health is internal and credential-gated; a proxy without its secret
/// answers unavailable and never contacts storage.
#[tokio::test]
async fn proxy_health_and_missing_credentials() {
    let prefix = "coding/tenant-a/repo/main/";
    let (proxy, upstream, _scratch) = proxy_with_policy("health", prefix, prefix, 64, false).await;
    let host = proxy.address.to_string();
    let health = get_request("/healthz", &host, "");
    assert_eq!(raw_status(proxy.address, &health).await, 503);
    let get = get_request(&format!("/{BUCKET}/{prefix}key"), &host, "");
    assert_eq!(raw_status(proxy.address, &get).await, 503);
    let put = put_request(&format!("/{BUCKET}/{prefix}key"), &host, "", b"x");
    assert_eq!(raw_bytes_status(proxy.address, &put).await, 503);
    assert_eq!(upstream.requests.lock().expect("requests lock").len(), 0);

    let (proxy, upstream, _scratch) =
        proxy_with_policy("health-ok", prefix, prefix, 64, true).await;
    let host = proxy.address.to_string();
    assert_eq!(
        raw_status(proxy.address, &get_request("/healthz", &host, "")).await,
        200
    );
    assert_eq!(
        raw_status(
            proxy.address,
            &format!("POST /healthz HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n")
        )
        .await,
        405
    );
    assert_eq!(
        raw_status(proxy.address, &get_request("/healthz?x=1", &host, "")).await,
        400
    );
    assert_eq!(
        raw_status(proxy.address, &get_request("/healthz", "other-host", "")).await,
        400
    );
    assert_eq!(upstream.requests.lock().expect("requests lock").len(), 0);
}
