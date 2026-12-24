//! Minimal Kubernetes API stand-in for the dev-container lifecycle tests (U10).
//!
//! Speaks the Pod create/get/delete calls and the `v5.channel.k8s.io` WebSocket exec exchange
//! over raw HTTP/1.1 on a local port. It records every created manifest, every stdin payload
//! (checkout materialisation) and every delete, and answers exec calls from a scripted queue so
//! sync reads can be driven with a real gzip tar.

#![allow(dead_code, clippy::too_many_lines, clippy::similar_names)] // reason: one compact HTTP/WS test server; not every test uses every control.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// One scripted answer for the next exec call.
#[derive(Clone, Debug)]
pub struct ExecReply {
    pub stdout: String,
    pub stderr: String,
    pub status: Option<String>,
}

impl ExecReply {
    /// A successful exec with the given stdout.
    #[must_use]
    pub fn success(stdout: impl Into<String>) -> Self {
        Self {
            stdout: stdout.into(),
            stderr: String::new(),
            status: Some(r#"{"status":"Success"}"#.to_owned()),
        }
    }
}

#[derive(Default)]
struct State {
    pods: HashMap<String, Value>,
    manifests: Vec<Value>,
    deleted: Vec<String>,
    stdins: Vec<Vec<u8>>,
    exec_requests: Vec<String>,
    exec_queue: VecDeque<ExecReply>,
    phase: String,
}

/// A running mock Kubernetes API server.
#[derive(Clone)]
pub struct MockKube {
    state: Arc<Mutex<State>>,
}

impl MockKube {
    /// Spawn the server on a free loopback port, returning it and its base URL.
    pub async fn spawn() -> (Self, String) {
        let state = Arc::new(Mutex::new(State::default()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock kube");
        let address = listener.local_addr().expect("mock kube address");
        let serve_state = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&serve_state);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, state).await;
                });
            }
        });
        (Self { state }, format!("http://{address}"))
    }

    /// Set the phase every created/looked-up Pod reports.
    pub fn set_phase(&self, phase: &str) {
        self.state.lock().expect("mock state lock").phase = phase.to_owned();
    }

    /// Queue one exec answer.
    pub fn push_exec(&self, reply: ExecReply) {
        self.state
            .lock()
            .expect("mock state lock")
            .exec_queue
            .push_back(reply);
    }

    /// Every Pod manifest created so far.
    pub fn manifests(&self) -> Vec<Value> {
        self.state
            .lock()
            .expect("mock state lock")
            .manifests
            .clone()
    }

    /// Every stdin archive delivered to a Pod.
    pub fn stdins(&self) -> Vec<Vec<u8>> {
        self.state.lock().expect("mock state lock").stdins.clone()
    }

    /// Names of every Pod deleted.
    pub fn deleted(&self) -> Vec<String> {
        self.state.lock().expect("mock state lock").deleted.clone()
    }

    /// Whether a Pod with this name still exists.
    pub fn pod_exists(&self, name: &str) -> bool {
        self.state
            .lock()
            .expect("mock state lock")
            .pods
            .contains_key(name)
    }

    /// Number of exec requests received.
    pub fn exec_count(&self) -> usize {
        self.state
            .lock()
            .expect("mock state lock")
            .exec_requests
            .len()
    }

    /// Clear recorded manifests, stdins, deletes and exec requests.
    pub fn clear_logs(&self) {
        let mut state = self.state.lock().expect("mock state lock");
        state.manifests.clear();
        state.stdins.clear();
        state.deleted.clear();
        state.exec_requests.clear();
    }
}

struct ParsedRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl ParsedRequest {
    fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }

    fn query(&self) -> &str {
        self.target.split_once('?').map_or("", |(_, query)| query)
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

async fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<State>>) -> io::Result<()> {
    let mut buffer: Vec<u8> = Vec::new();
    loop {
        let Some(request) = read_request(&mut stream, &mut buffer).await? else {
            return Ok(());
        };
        if dispatch(&mut stream, &state, &request).await? {
            return Ok(());
        }
    }
}

async fn read_request(
    stream: &mut TcpStream,
    buffer: &mut Vec<u8>,
) -> io::Result<Option<ParsedRequest>> {
    let header_end = loop {
        if let Some(position) = find_bytes(buffer, b"\r\n\r\n") {
            break position;
        }
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let target = parts.next().unwrap_or_default().to_owned();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let content_length = headers
        .get("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let body_start = header_end + 4;
    while buffer.len() < body_start + content_length {
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let body = buffer[body_start..body_start + content_length].to_vec();
    buffer.drain(..body_start + content_length);
    Ok(Some(ParsedRequest {
        method,
        target,
        headers,
        body,
    }))
}

/// Handle one request; returns `true` when the connection was upgraded to WebSocket.
async fn dispatch(
    stream: &mut TcpStream,
    state: &Arc<Mutex<State>>,
    request: &ParsedRequest,
) -> io::Result<bool> {
    let path = request.path().to_owned();
    if request.method == "POST" && path.ends_with("/exec") {
        return exec(stream, state, request, &path).await;
    }
    let response = if request.method == "POST" && path.ends_with("/pods") {
        create_pod(state, &request.body)
    } else if request.method == "GET" && path.contains("/pods/") {
        let name = path.rsplit('/').next().unwrap_or_default();
        get_pod(state, name)
    } else if request.method == "DELETE" && path.contains("/pods/") {
        let name = path.rsplit('/').next().unwrap_or_default();
        delete_pod(state, name)
    } else if request.method == "GET" && path.ends_with("/pods") {
        list_pods(state)
    } else {
        http_response(
            404,
            "Not Found",
            "application/json",
            r#"{"message":"not found"}"#,
        )
    };
    stream.write_all(&response).await?;
    stream.flush().await?;
    Ok(false)
}

fn create_pod(state: &Arc<Mutex<State>>, body: &[u8]) -> Vec<u8> {
    let manifest: Value = match serde_json::from_slice(body) {
        Ok(value) => value,
        Err(_) => {
            return http_response(
                400,
                "Bad Request",
                "application/json",
                r#"{"message":"bad manifest"}"#,
            );
        }
    };
    let name = manifest["metadata"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let mut inner = state.lock().expect("mock state lock");
    let phase = if inner.phase.is_empty() {
        "Running".to_owned()
    } else {
        inner.phase.clone()
    };
    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": manifest["metadata"],
        "status": { "phase": phase },
    });
    inner.pods.insert(name.clone(), pod);
    inner.manifests.push(manifest);
    json_response(201, &json!({ "metadata": { "name": name } }))
}

fn get_pod(state: &Arc<Mutex<State>>, name: &str) -> Vec<u8> {
    let mut inner = state.lock().expect("mock state lock");
    let Some(mut pod) = inner.pods.get(name).cloned() else {
        return json_response(404, &json!({ "message": "not found" }));
    };
    let phase = if inner.phase.is_empty() {
        "Running".to_owned()
    } else {
        inner.phase.clone()
    };
    pod["status"]["phase"] = json!(phase);
    json_response(200, &pod)
}

fn delete_pod(state: &Arc<Mutex<State>>, name: &str) -> Vec<u8> {
    let mut inner = state.lock().expect("mock state lock");
    if inner.pods.remove(name).is_some() {
        inner.deleted.push(name.to_owned());
        json_response(200, &json!({ "status": "Success" }))
    } else {
        json_response(404, &json!({ "message": "not found" }))
    }
}

fn list_pods(state: &Arc<Mutex<State>>) -> Vec<u8> {
    let inner = state.lock().expect("mock state lock");
    let items: Vec<Value> = inner.pods.values().cloned().collect();
    json_response(200, &json!({ "items": items }))
}

async fn exec(
    stream: &mut TcpStream,
    state: &Arc<Mutex<State>>,
    request: &ParsedRequest,
    path: &str,
) -> io::Result<bool> {
    state
        .lock()
        .expect("mock state lock")
        .exec_requests
        .push(path.to_owned());
    let Some(key) = request.header("sec-websocket-key") else {
        stream
            .write_all(&http_response(
                400,
                "Bad Request",
                "text/plain",
                "websocket required",
            ))
            .await?;
        stream.flush().await?;
        return Ok(false);
    };
    let protocol = request
        .header("sec-websocket-protocol")
        .unwrap_or("v5.channel.k8s.io");
    let accept = websocket_accept(key);
    stream
        .write_all(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {protocol}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
    stream.flush().await?;
    if request.query().contains("stdin=true") {
        let mut stdin = Vec::new();
        loop {
            let (_fin, opcode, payload) = read_client_frame(stream).await?;
            if opcode == 0x8 {
                break;
            }
            if matches!(opcode, 0x0 | 0x2) && payload.first() == Some(&0) {
                let data = &payload[1..];
                if data.is_empty() {
                    break;
                }
                stdin.extend_from_slice(data);
            }
        }
        if !stdin.is_empty() {
            state.lock().expect("mock state lock").stdins.push(stdin);
        }
    }
    let reply = state
        .lock()
        .expect("mock state lock")
        .exec_queue
        .pop_front()
        .unwrap_or_else(|| ExecReply::success(String::new()));
    if !reply.stdout.is_empty() {
        write_server_frame(stream, 0x2, &channel_payload(1, reply.stdout.as_bytes())).await?;
    }
    if !reply.stderr.is_empty() {
        write_server_frame(stream, 0x2, &channel_payload(2, reply.stderr.as_bytes())).await?;
    }
    if let Some(status) = reply.status {
        write_server_frame(stream, 0x2, &channel_payload(3, status.as_bytes())).await?;
    }
    write_server_frame(stream, 0x8, &[]).await?;
    Ok(true)
}

fn channel_payload(channel: u8, data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + data.len());
    payload.push(channel);
    payload.extend_from_slice(data);
    payload
}

async fn read_client_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> io::Result<(bool, u8, Vec<u8>)> {
    let mut header = [0u8; 2];
    reader.read_exact(&mut header).await?;
    let fin = header[0] & 0x80 != 0;
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    let short_len = header[1] & 0x7f;
    let len: usize = match short_len {
        126 => {
            let mut bytes = [0u8; 2];
            reader.read_exact(&mut bytes).await?;
            usize::from(u16::from_be_bytes(bytes))
        }
        127 => {
            let mut bytes = [0u8; 8];
            reader.read_exact(&mut bytes).await?;
            usize::try_from(u64::from_be_bytes(bytes)).unwrap_or(usize::MAX)
        }
        other => usize::from(other),
    };
    let mut mask = [0u8; 4];
    if masked {
        reader.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    if masked {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Ok((fin, opcode, payload))
}

async fn write_server_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut encoded = Vec::with_capacity(10 + payload.len());
    encoded.push(0x80 | opcode);
    let len = payload.len();
    if len < 126 {
        encoded.push(u8::try_from(len).unwrap_or(0));
    } else if let Ok(short) = u16::try_from(len) {
        encoded.push(126);
        encoded.extend_from_slice(&short.to_be_bytes());
    } else {
        encoded.push(127);
        encoded.extend_from_slice(&u64::try_from(len).unwrap_or(u64::MAX).to_be_bytes());
    }
    encoded.extend_from_slice(payload);
    writer.write_all(&encoded).await?;
    writer.flush().await
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn websocket_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = hasher.finalize();
    coding::workspace::base64_encode(&digest[..])
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Status",
    }
}

fn http_response(status: u16, reason: &str, content_type: &str, body: &str) -> Vec<u8> {
    let len = body.len();
    format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {len}\r\nconnection: keep-alive\r\n\r\n{body}"
    )
    .into_bytes()
}

fn json_response(status: u16, body: &Value) -> Vec<u8> {
    http_response(
        status,
        reason_phrase(status),
        "application/json",
        &body.to_string(),
    )
}
