//! Test doubles for the U16 dev-env build pipeline: a minimal Registry v2 HTTP server and a
//! fake Kubernetes API whose builder Pod simulates the `coding-builder` contract (fetch the
//! capability-source context, assemble an OCI layout, finalize it against the declared base
//! digest, upload it with the per-job `x-build-token`, and write a `coding_result` line).

#![allow(dead_code, clippy::too_many_lines, clippy::similar_names)] // reason: compact test servers; not every test uses every control.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use coding::dev_env_build::{finalize_oci_archive, parse_oci_archive};
use coding::source_archive;
use coding::workspace::base64_encode;

// ─────────────────────────────────────────────────────────────────────────────
// Mock Registry v2
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct RegistryRequest {
    pub method: String,
    pub path: String,
    pub authorized: bool,
}

#[derive(Default)]
struct RegistryState {
    username: Option<String>,
    password: Option<String>,
    blobs: HashMap<(String, String), Vec<u8>>,
    manifests: HashMap<(String, String), (String, Vec<u8>)>,
    tags: HashMap<(String, String), String>,
    uploads: HashMap<String, String>,
    upload_seq: u64,
    requests: Vec<RegistryRequest>,
}

#[derive(Clone)]
pub struct MockRegistry {
    state: Arc<Mutex<RegistryState>>,
}

impl MockRegistry {
    /// Spawn the registry with the given Basic-auth credential. An empty username disables auth.
    pub async fn spawn(username: &str, password: &str) -> (Self, String) {
        let state = Arc::new(Mutex::new(RegistryState {
            username: (!username.is_empty()).then(|| username.to_owned()),
            password: (!password.is_empty()).then(|| password.to_owned()),
            ..RegistryState::default()
        }));
        let registry = Self {
            state: Arc::clone(&state),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock registry");
        let address = listener.local_addr().expect("mock registry address");
        let app = Router::new()
            .route("/v2/{*path}", axum::routing::any(handle_registry))
            .with_state(registry.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (registry, format!("http://{address}"))
    }

    /// Register a tag reference returning `digest` on HEAD/GET manifest.
    pub fn set_tag(&self, repository: &str, tag: &str, digest: &str) {
        self.state
            .lock()
            .expect("registry lock")
            .tags
            .insert((repository.to_owned(), tag.to_owned()), digest.to_owned());
    }

    /// Every request received so far.
    pub fn requests(&self) -> Vec<RegistryRequest> {
        self.state.lock().expect("registry lock").requests.clone()
    }

    /// One stored manifest by `(repository, digest)`.
    pub fn manifest(&self, repository: &str, digest: &str) -> Option<(String, Vec<u8>)> {
        self.state
            .lock()
            .expect("registry lock")
            .manifests
            .get(&(repository.to_owned(), digest.to_owned()))
            .cloned()
    }

    /// One stored blob by `(repository, digest)`.
    pub fn blob(&self, repository: &str, digest: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .expect("registry lock")
            .blobs
            .get(&(repository.to_owned(), digest.to_owned()))
            .cloned()
    }

    /// Count requests matching a method and path substring.
    pub fn count(&self, method: &str, path_contains: &str) -> usize {
        self.state
            .lock()
            .expect("registry lock")
            .requests
            .iter()
            .filter(|request| request.method == method && request.path.contains(path_contains))
            .count()
    }
}

enum RegistryAction {
    StartUpload(String),
    UploadBlob {
        repository: String,
        id: String,
    },
    Blob {
        repository: String,
        digest: String,
    },
    Manifest {
        repository: String,
        reference: String,
    },
}

fn parse_registry_action(rest: &str) -> Option<RegistryAction> {
    if let Some((repository, tail)) = rest.split_once("/blobs/uploads/") {
        let id = tail.trim_end_matches('/').to_owned();
        if id.is_empty() {
            return Some(RegistryAction::StartUpload(repository.to_owned()));
        }
        return Some(RegistryAction::UploadBlob {
            repository: repository.to_owned(),
            id,
        });
    }
    if let Some((repository, tail)) = rest.rsplit_once("/blobs/") {
        return Some(RegistryAction::Blob {
            repository: repository.to_owned(),
            digest: tail.to_owned(),
        });
    }
    if let Some((repository, reference)) = rest.rsplit_once("/manifests/") {
        return Some(RegistryAction::Manifest {
            repository: repository.to_owned(),
            reference: reference.to_owned(),
        });
    }
    None
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_digest(query: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == "digest").then(|| percent_decode(value))
    })
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

async fn handle_registry(
    State(registry): State<MockRegistry>,
    request: axum::extract::Request,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or_default().to_owned();
    let headers = request.headers().clone();
    let body = axum::body::to_bytes(request.into_body(), 64 * 1024 * 1024)
        .await
        .map_or_else(|_| Vec::new(), |bytes| bytes.to_vec());
    let rest = path.strip_prefix("/v2/").unwrap_or_default().to_owned();
    let mut state = registry.state.lock().expect("registry lock");
    let authorized = match (&state.username, &state.password) {
        (Some(user), Some(password)) => {
            let expected = format!(
                "Basic {}",
                base64_encode(format!("{user}:{password}").as_bytes())
            );
            headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value == expected)
        }
        _ => true,
    };
    state.requests.push(RegistryRequest {
        method: method.as_str().to_owned(),
        path: path.clone(),
        authorized,
    });
    if !authorized {
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("www-authenticate", "Basic realm=\"registry\"")
            .body(axum::body::Body::from("unauthorized"))
            .expect("unauthorized response");
    }
    let Some(action) = parse_registry_action(&rest) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"errors": [{"code": "NAME_UNKNOWN"}]})),
        )
            .into_response();
    };
    match action {
        RegistryAction::StartUpload(repository) => {
            state.upload_seq += 1;
            let id = format!("upload-{}", state.upload_seq);
            state.uploads.insert(id.clone(), repository.clone());
            Response::builder()
                .status(StatusCode::ACCEPTED)
                .header("location", format!("/v2/{repository}/blobs/uploads/{id}"))
                .header("docker-upload-uuid", id)
                .body(axum::body::Body::empty())
                .expect("upload response")
        }
        RegistryAction::UploadBlob { repository, id } => {
            if method != Method::PUT {
                return (StatusCode::METHOD_NOT_ALLOWED, "expected PUT").into_response();
            }
            let Some(expected) = query_digest(&query) else {
                return (StatusCode::BAD_REQUEST, "missing digest").into_response();
            };
            if !state.uploads.contains_key(&id) {
                return (StatusCode::NOT_FOUND, "unknown upload").into_response();
            }
            let actual = format!("sha256:{}", sha256_hex(&body));
            if actual != expected {
                return (StatusCode::BAD_REQUEST, "digest mismatch").into_response();
            }
            state.blobs.insert((repository, actual.clone()), body);
            Response::builder()
                .status(StatusCode::CREATED)
                .header("docker-content-digest", actual)
                .body(axum::body::Body::empty())
                .expect("blob response")
        }
        RegistryAction::Blob { repository, digest } => {
            let Some(blob) = state.blobs.get(&(repository, digest.clone())) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            if method == Method::HEAD {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("docker-content-digest", digest)
                    .header("content-length", blob.len().to_string())
                    .body(axum::body::Body::empty())
                    .expect("blob head response")
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("docker-content-digest", digest)
                    .body(axum::body::Body::from(blob.clone()))
                    .expect("blob get response")
            }
        }
        RegistryAction::Manifest {
            repository,
            reference,
        } => {
            if method == Method::PUT {
                let media_type = headers
                    .get("content-type")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("application/vnd.oci.image.manifest.v1+json")
                    .to_owned();
                let digest = format!("sha256:{}", sha256_hex(&body));
                state
                    .manifests
                    .insert((repository.clone(), digest.clone()), (media_type, body));
                if !reference.starts_with("sha256:") {
                    state.tags.insert((repository, reference), digest.clone());
                }
                Response::builder()
                    .status(StatusCode::CREATED)
                    .header("docker-content-digest", digest)
                    .body(axum::body::Body::empty())
                    .expect("manifest put response")
            } else if method == Method::HEAD || method == Method::GET {
                let digest = if reference.starts_with("sha256:") {
                    Some(reference.clone())
                } else {
                    state
                        .tags
                        .get(&(repository.clone(), reference.clone()))
                        .cloned()
                };
                let Some(digest) = digest else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                let manifest = state.manifests.get(&(repository, digest.clone())).cloned();
                if method == Method::HEAD && manifest.is_none() {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header("docker-content-digest", digest)
                        .header("content-length", "0")
                        .body(axum::body::Body::empty())
                        .expect("tag head response");
                }
                let Some((media_type, bytes)) = manifest else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                let builder = Response::builder()
                    .status(StatusCode::OK)
                    .header("docker-content-digest", digest)
                    .header("content-type", media_type)
                    .header("content-length", bytes.len().to_string());
                if method == Method::HEAD {
                    builder
                        .body(axum::body::Body::empty())
                        .expect("manifest head response")
                } else {
                    builder
                        .body(axum::body::Body::from(bytes))
                        .expect("manifest get response")
                }
            } else {
                StatusCode::METHOD_NOT_ALLOWED.into_response()
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Builder Pod simulation (fake Kubernetes API)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub enum BuilderMode {
    /// Simulate the builder contract successfully.
    Success,
    /// Simulate a builder that fails before uploading.
    Fail(String),
}

#[derive(Clone, Debug, Default)]
pub struct BuilderSimulation {
    pub pod_spec: Value,
    pub source_url: String,
    pub source_files: Vec<String>,
    pub upload_status: u16,
    pub upload_body: String,
    pub archive: Vec<u8>,
    pub archive_sha256: String,
    pub simulated_error: Option<String>,
}

#[derive(Clone)]
pub struct BuilderKube {
    state: Arc<Mutex<KubeState>>,
}

struct KubeState {
    mode: BuilderMode,
    manifests: Vec<Value>,
    phase: String,
    log: String,
    deleted: Vec<String>,
    simulation: Option<BuilderSimulation>,
}

impl BuilderKube {
    pub async fn spawn(mode: BuilderMode) -> (Self, String) {
        let kube = Self {
            state: Arc::new(Mutex::new(KubeState {
                mode,
                manifests: Vec::new(),
                phase: "Pending".to_owned(),
                log: String::new(),
                deleted: Vec::new(),
                simulation: None,
            })),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind builder kube");
        let address = listener.local_addr().expect("builder kube address");
        let app = Router::new()
            .route(
                "/api/v1/namespaces/{namespace}/pods",
                post(create_pod).get(list_pods),
            )
            .route(
                "/api/v1/namespaces/{namespace}/pods/{name}",
                get(get_pod).delete(delete_pod),
            )
            .route(
                "/api/v1/namespaces/{namespace}/pods/{name}/log",
                get(get_log),
            )
            .with_state(kube.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (kube, format!("http://{address}"))
    }

    pub fn manifest(&self) -> Option<Value> {
        self.state
            .lock()
            .expect("kube lock")
            .manifests
            .last()
            .cloned()
    }

    pub fn created_count(&self) -> usize {
        self.state.lock().expect("kube lock").manifests.len()
    }

    pub fn simulation(&self) -> Option<BuilderSimulation> {
        self.state.lock().expect("kube lock").simulation.clone()
    }

    pub fn deleted(&self) -> Vec<String> {
        self.state.lock().expect("kube lock").deleted.clone()
    }

    pub fn phase(&self) -> String {
        self.state.lock().expect("kube lock").phase.clone()
    }

    /// Wait until the simulated builder reached a terminal phase, up to `timeout`.
    pub async fn wait_terminal(&self, timeout: Duration) -> bool {
        let started = tokio::time::Instant::now();
        while started.elapsed() < timeout {
            let phase = self.phase();
            if phase == "Succeeded" || phase == "Failed" {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }
}

async fn create_pod(State(kube): State<BuilderKube>, Json(manifest): Json<Value>) -> Response {
    let name = manifest["metadata"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let mode = {
        let mut state = kube.state.lock().expect("kube lock");
        state.manifests.push(manifest.clone());
        state.phase = "Pending".to_owned();
        state.mode.clone()
    };
    let simulation_kube = kube.clone();
    tokio::spawn(async move {
        match mode {
            BuilderMode::Fail(message) => {
                let mut state = simulation_kube.state.lock().expect("kube lock");
                state.log = format!("{message}\n");
                state.phase = "Failed".to_owned();
            }
            BuilderMode::Success => {
                let simulation = simulate_builder(&manifest).await;
                let mut state = simulation_kube.state.lock().expect("kube lock");
                state.simulation = Some(simulation.clone());
                if let Some(error) = &simulation.simulated_error {
                    state.log = format!("{error}\n");
                    state.phase = "Failed".to_owned();
                } else {
                    state.log = format!(
                        "builder finished\n{}\n",
                        json!({
                            "coding_result": {
                                "status": "succeeded",
                                "summary": "simulated builder",
                                "archive_sha256": simulation.archive_sha256,
                                "archive_bytes": simulation.archive.len(),
                            }
                        })
                    );
                    state.phase = "Succeeded".to_owned();
                }
            }
        }
    });
    (
        StatusCode::CREATED,
        Json(json!({ "metadata": { "name": name } })),
    )
        .into_response()
}

async fn list_pods(State(kube): State<BuilderKube>) -> Response {
    let phase = kube.phase();
    let pod = json!({ "status": { "phase": phase } });
    (StatusCode::OK, Json(json!({ "items": [pod] }))).into_response()
}

async fn get_pod(
    State(kube): State<BuilderKube>,
    Path((_namespace, _name)): Path<(String, String)>,
) -> Response {
    let phase = kube.phase();
    let status = match phase.as_str() {
        "Succeeded" => json!({
            "phase": "Succeeded",
            "containerStatuses": [{ "state": { "terminated": { "reason": "Completed", "exitCode": 0 } } }]
        }),
        "Failed" => json!({
            "phase": "Failed",
            "containerStatuses": [{ "state": { "terminated": { "reason": "Error", "exitCode": 1 } } }]
        }),
        other => json!({ "phase": other }),
    };
    (StatusCode::OK, Json(json!({ "status": status }))).into_response()
}

async fn get_log(
    State(kube): State<BuilderKube>,
    Path((_namespace, _name)): Path<(String, String)>,
) -> Response {
    let log = kube.state.lock().expect("kube lock").log.clone();
    (StatusCode::OK, log).into_response()
}

async fn delete_pod(
    State(kube): State<BuilderKube>,
    Path((_namespace, name)): Path<(String, String)>,
) -> Response {
    kube.state.lock().expect("kube lock").deleted.push(name);
    StatusCode::OK.into_response()
}

async fn simulate_builder(manifest: &Value) -> BuilderSimulation {
    let mut simulation = BuilderSimulation::default();
    let env = manifest["spec"]["containers"][0]["env"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let spec_text = env
        .iter()
        .find(|entry| entry["name"] == "CODING_JOB_SPEC")
        .and_then(|entry| entry["value"].as_str())
        .unwrap_or_default()
        .to_owned();
    let spec: Value = serde_json::from_str(&spec_text).unwrap_or_default();
    simulation.pod_spec = spec.clone();
    let source = &spec["input"]["source"];
    let source_url = source["url"].as_str().unwrap_or_default().to_owned();
    let source_token = source["token"].as_str().unwrap_or_default().to_owned();
    let source_sha = source["sha256"].as_str().unwrap_or_default().to_owned();
    simulation.source_url = source_url.clone();
    let upload = &spec["build_upload"];
    let upload_url = upload["url"].as_str().unwrap_or_default().to_owned();
    let upload_token = upload["token"].as_str().unwrap_or_default().to_owned();
    let build = &spec["input"]["dev_env_build"];
    let base_image = build["base_image"].as_str().unwrap_or_default().to_owned();
    let Some((_, base_digest)) = base_image.rsplit_once('@') else {
        simulation.simulated_error = Some("base_image is not digest-pinned".to_owned());
        return simulation;
    };
    let client = reqwest::Client::new();
    let source_response = match client
        .get(&source_url)
        .header("x-source-token", &source_token)
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => {
            simulation.simulated_error = Some(format!("source fetch failed: {error}"));
            return simulation;
        }
    };
    if !source_response.status().is_success() {
        simulation.simulated_error = Some(format!(
            "source fetch answered {}",
            source_response.status()
        ));
        return simulation;
    }
    let source_bytes = match source_response.bytes().await {
        Ok(bytes) => bytes.to_vec(),
        Err(error) => {
            simulation.simulated_error = Some(format!("source body failed: {error}"));
            return simulation;
        }
    };
    if source_archive::sha256_hex(&source_bytes) != source_sha {
        simulation.simulated_error = Some("source archive sha256 mismatch".to_owned());
        return simulation;
    }
    let entries = match source_archive::read_entries(&source_bytes) {
        Ok(entries) => entries,
        Err(error) => {
            simulation.simulated_error = Some(format!("source archive invalid: {error}"));
            return simulation;
        }
    };
    simulation.source_files = entries.iter().map(|file| file.path.clone()).collect();
    let Some(added) = entries.iter().find(|file| {
        file.path
            .strip_prefix("context/")
            .is_some_and(|path| !path.is_empty())
    }) else {
        simulation.simulated_error = Some("context archive carried no context file".to_owned());
        return simulation;
    };
    let added_name = added
        .path
        .strip_prefix("context/")
        .unwrap_or(&added.path)
        .to_owned();
    let raw_layout = match build_raw_oci_layout(&added_name, &added.data) {
        Ok(raw) => raw,
        Err(error) => {
            simulation.simulated_error = Some(format!("raw OCI layout failed: {error}"));
            return simulation;
        }
    };
    let archive = match finalize_oci_archive(&raw_layout, &base_image, base_digest) {
        Ok(archive) => archive,
        Err(error) => {
            simulation.simulated_error = Some(format!("finalize failed: {error}"));
            return simulation;
        }
    };
    if let Err(error) = parse_oci_archive(&archive, Some(base_digest)) {
        simulation.simulated_error = Some(format!("final archive invalid: {error}"));
        return simulation;
    }
    simulation.archive_sha256 = source_archive::sha256_hex(&archive);
    simulation.archive = archive.clone();
    let upload_response = match client
        .post(&upload_url)
        .header("x-build-token", &upload_token)
        .header("content-type", "application/octet-stream")
        .body(archive)
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => {
            simulation.simulated_error = Some(format!("upload failed: {error}"));
            return simulation;
        }
    };
    simulation.upload_status = upload_response.status().as_u16();
    simulation.upload_body = upload_response.text().await.unwrap_or_default();
    if simulation.upload_status >= 300 {
        simulation.simulated_error = Some(format!(
            "upload refused ({}): {}",
            simulation.upload_status, simulation.upload_body
        ));
    }
    simulation
}

/// Build a minimal OCI image layout tar (unfinalized: no base digest annotations yet) with one
/// uncompressed layer holding `added_name` and a matching config/manifest/index.
pub fn build_raw_oci_layout(added_name: &str, added_data: &[u8]) -> Result<Vec<u8>, String> {
    let mut layer_builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(u64::try_from(added_data.len()).map_err(|error| error.to_string())?);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    layer_builder
        .append_data(&mut header, added_name, added_data)
        .map_err(|error| format!("layer tar: {error}"))?;
    let layer = layer_builder
        .into_inner()
        .map_err(|error| format!("layer finish: {error}"))?;
    let layer_hex = sha256_hex(&layer);
    let config = json!({
        "architecture": "amd64",
        "os": "linux",
        "rootfs": {
            "type": "layers",
            "diff_ids": [format!("sha256:{layer_hex}")],
        },
        "config": {},
    });
    let config_bytes = serde_json::to_vec(&config).map_err(|error| error.to_string())?;
    let config_hex = sha256_hex(&config_bytes);
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{config_hex}"),
            "size": config_bytes.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": format!("sha256:{layer_hex}"),
            "size": layer.len(),
        }],
    });
    let manifest_bytes = serde_json::to_vec(&manifest).map_err(|error| error.to_string())?;
    let manifest_hex = sha256_hex(&manifest_bytes);
    let index = json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{manifest_hex}"),
            "size": manifest_bytes.len(),
        }],
    });
    let index_bytes = serde_json::to_vec(&index).map_err(|error| error.to_string())?;
    let layout = b"{\"imageLayoutVersion\":\"1.0.0\"}".to_vec();
    let entries = vec![
        ("oci-layout".to_owned(), layout),
        ("index.json".to_owned(), index_bytes),
        (format!("blobs/sha256/{config_hex}"), config_bytes),
        (format!("blobs/sha256/{layer_hex}"), layer),
        (format!("blobs/sha256/{manifest_hex}"), manifest_bytes),
    ];
    pack_raw_layout(&entries)
}

fn pack_raw_layout(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(u64::try_from(data.len()).map_err(|error| error.to_string())?);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        builder
            .append_data(&mut header, path.as_str(), data.as_slice())
            .map_err(|error| format!("layout tar: {error}"))?;
    }
    builder
        .into_inner()
        .map_err(|error| format!("layout finish: {error}"))
}
