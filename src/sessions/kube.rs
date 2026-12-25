//! Kubernetes client for long-lived session Pods.
//!
//! The job sandbox (`crate::sandbox`) creates one short-lived Pod per job. A session needs a Pod
//! that stays alive across HTTP calls, commands executed through the Kubernetes `exec`
//! subresource, and a delete that can be verified. This module reuses the same cluster API
//! address/token/CA configuration ([`crate::sandbox::SandboxConfig`]) and REST mechanism for
//! Pod create/get/delete, and adds a bounded WebSocket (`v5.channel.k8s.io`) exec client —
//! `reqwest` gives an upgraded stream, so no extra crate is needed.
//!
//! Everything that can be decided without a cluster (Pod name/manifest, Pod phase parsing, exec
//! query planning, WebSocket frame encoding/decoding, status parsing) is a pure function tested
//! in this module.

use std::collections::hash_map::RandomState;
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use utoipa::ToSchema;

use crate::sandbox::{self, SandboxConfig};

/// Pod label carrying the session id; a 409 reattach only accepts a Pod with this label.
pub const SESSION_LABEL: &str = "coding.io/session";
/// Pod annotation with the session tenant.
pub const TENANT_ANNOTATION: &str = "coding.io/tenant";
/// Pod annotation with the workspace id.
pub const WORKSPACE_ANNOTATION: &str = "coding.io/workspace";
/// Pod annotation with the pinned workspace revision.
pub const REVISION_ANNOTATION: &str = "coding.io/revision";
/// Pod annotation with the Unix-seconds reap deadline.
pub const REAP_AT_ANNOTATION: &str = "coding.io/reap-at";
/// Pod annotation with the Unix-seconds creation time.
pub const CREATED_AT_ANNOTATION: &str = "coding.io/created-at";
/// Pod annotation naming the Pod kind (`session`).
pub const KIND_ANNOTATION: &str = "coding.io/kind";
/// WebSocket subprotocol channel set used by the Kubernetes exec API.
pub const WS_SUBPROTOCOL: &str = "v5.channel.k8s.io";
/// The stdin stream's channel byte (v5 channel protocol: 0 stdin, 1 stdout, 2 stderr, 3 status).
const STDIN_CHANNEL: u8 = 0;
/// The v5 stream-close signal: a binary frame `[255, channel]` half-closes that stream. An empty
/// stdin data frame (`[0]`) is a no-op, not EOF — `tar -xzf -` never finishes without this and
/// `session.open` hangs in materialisation until the timeout (measured live 2026-12-24).
const STREAM_CLOSE: u8 = 255;
/// The workspace emptyDir cap inside a session Pod.
pub const SESSION_WORKSPACE_SIZE_LIMIT: &str = "8Gi";
/// The scratch (`/tmp`) emptyDir cap inside a session Pod.
pub const SESSION_SCRATCH_SIZE_LIMIT: &str = "4Gi";
/// Largest single WebSocket frame accepted from the API server.
pub const MAX_WS_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// How long the asynchronous open waits for a session Pod to reach `Running`.
///
/// Covers a cold pull of the runner image: a first pull on a kata node took 3m23s on mf1
/// (measured 2026-12-24, k3s v1.37.4) and the current digest took 3m37s when no node had it
/// cached. The open no longer holds an HTTP request for this wait (it answers `opening`
/// immediately and a background task finishes the start), so this bound only decides when an
/// abandoned pull is recorded failed; it is well above the slowest measured cold pull.
pub const SESSION_READY_TIMEOUT: Duration = Duration::from_secs(480);
/// Poll interval while waiting for a session Pod to become running.
const READY_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Cap on an API error body kept in an error message.
const ERROR_BODY_CAP: usize = 500;

/// Fixed keep-alive command run as the session container's main process.
pub const KEEPALIVE_SCRIPT: &str =
    "trap 'exit 0' TERM INT; while true; do sleep 3600 & wait $!; done";

static MASK_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Why a session Kubernetes call failed.
#[derive(Debug, thiserror::Error)]
pub enum SessionKubeError {
    /// The session runtime environment is unset or unusable.
    #[error("session kubernetes runtime is not configured: {0}")]
    Config(String),
    /// The request did not reach the API server or its body could not be read.
    #[error("kubernetes API: {0}")]
    Transport(String),
    /// The API answered a non-success status.
    #[error("kubernetes API returned {status}: {body}")]
    Api {
        /// HTTP status code.
        status: u16,
        /// Bounded response body.
        body: String,
    },
    /// The named Pod does not exist.
    #[error("pod {0:?} does not exist")]
    NotFound(String),
    /// The manifest is unusable (bad name, invalid state).
    #[error("manifest: {0}")]
    Manifest(String),
    /// An existing Pod with the deterministic name belongs to another session.
    #[error("pod {name:?} carries {SESSION_LABEL}={found:?}, not {expected:?}")]
    ForeignPod {
        /// Pod name.
        name: String,
        /// Expected session id.
        expected: String,
        /// Label value found on the existing Pod.
        found: Option<String>,
    },
    /// The exec WebSocket exchange was malformed or ended unexpectedly.
    #[error("exec protocol: {0}")]
    Protocol(String),
}

/// Outcome of one absence check after a delete request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PodAbsence {
    /// The Pod is gone (404).
    Gone,
    /// Still present with a `deletionTimestamp`: the API accepted the delete and the kubelet is
    /// terminating the Pod (the session manifest's `terminationGracePeriodSeconds` is 10, and a
    /// kata VM takes a few more seconds to tear down).
    Terminating,
    /// Still present with no `deletionTimestamp`: the delete has not taken effect.
    Present,
}

/// Observed phase of a session Pod.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PodPhase {
    /// Accepted, not yet running.
    Pending,
    /// The session container is running.
    Running,
    /// The container exited successfully (unexpected for a keep-alive session).
    Succeeded,
    /// The Pod or container failed, or cannot start (image pull, scheduling).
    Failed,
    /// The Pod does not exist.
    Gone,
    /// The API returned no usable phase.
    Unknown,
}

impl PodPhase {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Gone => "gone",
            Self::Unknown => "unknown",
        }
    }

    /// Parse the phase from a Pod object.
    #[must_use]
    pub fn from_pod(pod: &Value) -> Self {
        let status = &pod["status"];
        match status["phase"].as_str() {
            Some("Running") => Self::Running,
            Some("Succeeded") => Self::Succeeded,
            Some("Failed") => Self::Failed,
            Some("Pending") => {
                if waiting_fatal_reason(status).is_some() {
                    Self::Failed
                } else {
                    Self::Pending
                }
            }
            _ => {
                if waiting_fatal_reason(status).is_some() {
                    Self::Failed
                } else {
                    Self::Unknown
                }
            }
        }
    }
}

fn waiting_fatal_reason(status: &Value) -> Option<String> {
    if let Some(containers) = status["containerStatuses"].as_array() {
        for container in containers {
            let reason = container["state"]["waiting"]["reason"].as_str();
            if let Some(reason) = reason
                && matches!(
                    reason,
                    "ErrImagePull"
                        | "ImagePullBackOff"
                        | "InvalidImageName"
                        | "CreateContainerConfigError"
                        | "CreateContainerError"
                        | "RunContainerError"
                        | "CrashLoopBackOff"
                )
            {
                return Some(reason.to_owned());
            }
        }
    }
    if let Some(conditions) = status["conditions"].as_array() {
        for condition in conditions {
            if condition["type"].as_str() == Some("PodScheduled")
                && condition["status"].as_str() == Some("False")
                && condition["reason"].as_str() == Some("Unschedulable")
            {
                return Some("Unschedulable".to_owned());
            }
        }
    }
    None
}

/// Configuration needed to create/exec/delete session Pods. Built from the same environment as
/// the job sandbox (`CODING_RUNS_NAMESPACE`, `CODING_RUNNER_IMAGE`, `SANDBOX_API_URL`,
/// `SANDBOX_TOKEN`, `SANDBOX_CA_PATH`, `CODING_KATA_RUNTIME_CLASS`, `CODING_RUNS_PULL_SECRET`).
#[derive(Debug, Clone)]
pub struct SessionKubeConfig {
    /// Namespace session Pods live in.
    pub namespace: String,
    /// Digest-pinned runner image used as the session container base.
    pub runner_image: String,
    /// Kata `RuntimeClass` for the session Pod.
    pub runtime_class: String,
    /// Kubernetes API base URL.
    pub api_url: String,
    /// Bearer token.
    pub token: String,
    /// Cluster CA PEM for an `https://` API.
    pub ca_pem: Option<Vec<u8>>,
    /// Image pull secret name.
    pub pull_secret: Option<String>,
}

impl SessionKubeConfig {
    /// Build from the job sandbox environment variables, fail-closed exactly like
    /// [`SandboxConfig::from_env`].
    ///
    /// # Errors
    ///
    /// [`SessionKubeError::Config`] when a required environment variable is missing/invalid or
    /// the service-account credential cannot be read.
    pub fn from_env() -> Result<Self, SessionKubeError> {
        let config = SandboxConfig::from_env()
            .map_err(|error| SessionKubeError::Config(error.to_string()))?;
        Ok(Self::from_sandbox_config(&config))
    }

    /// Build a client bound to the dev namespace (`CODING_DEV_NAMESPACE`, falling back to
    /// `CODING_RUNS_NAMESPACE`) for workspace dev-container Pods.
    ///
    /// # Errors
    ///
    /// [`SessionKubeError::Config`] when a required environment variable is missing/invalid or
    /// the service-account credential cannot be read.
    pub fn from_env_dev() -> Result<Self, SessionKubeError> {
        let config = SandboxConfig::from_env()
            .map_err(|error| SessionKubeError::Config(error.to_string()))?;
        let mut kube = Self::from_sandbox_config(&config);
        kube.namespace.clone_from(&config.dev_namespace);
        Ok(kube)
    }

    /// Extract only the fields sessions need from a full sandbox configuration.
    #[must_use]
    pub fn from_sandbox_config(config: &SandboxConfig) -> Self {
        Self {
            namespace: config.namespace.clone(),
            runner_image: config.runner_image.clone(),
            runtime_class: config.runtime_class.clone(),
            api_url: config.api_url.clone(),
            token: config.token.clone(),
            ca_pem: config.ca_pem.clone(),
            pull_secret: config.pull_secret.clone(),
        }
    }
}

/// One bounded exec result from a session Pod.
#[allow(clippy::struct_excessive_bools)] // reason: wire-shaped exec outcome flags, each independently reported by the API
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ExecOutcome {
    /// Exit code when the API reported one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// True only when the command exited with status `Success`.
    pub success: bool,
    /// True when the client's timeout stopped the exchange.
    pub timed_out: bool,
    /// Captured stdout, bounded.
    pub stdout: String,
    /// Captured stderr, bounded.
    pub stderr: String,
    /// Whether stdout hit the cap.
    pub stdout_truncated: bool,
    /// Whether stderr hit the cap.
    pub stderr_truncated: bool,
    /// Failure reason from the exec status channel or the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
}

/// A configured Kubernetes client for session Pod lifecycle and exec.
#[derive(Clone, Debug)]
pub struct SessionKube {
    config: SessionKubeConfig,
    client: Client,
    /// Client for WebSocket exec calls: no total request timeout, because the exec helper
    /// enforces its own deadline per step and dev-container commands may legitimately run for
    /// minutes (up to the 86 400 s dev-container ceiling).
    exec_client: Client,
}

fn capped_body(body: String) -> String {
    if body.len() <= ERROR_BODY_CAP {
        return body;
    }
    let mut end = ERROR_BODY_CAP;
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &body[..end])
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn is_label_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
}

impl SessionKube {
    /// Build a client from explicit configuration.
    ///
    /// # Errors
    ///
    /// [`SessionKubeError::Config`] when the CA PEM cannot be parsed and
    /// [`SessionKubeError::Transport`] when the HTTP client cannot be built.
    pub fn new(config: SessionKubeConfig) -> Result<Self, SessionKubeError> {
        let mut builder = Client::builder().timeout(sandbox::REQUEST_TIMEOUT);
        let mut exec_builder = Client::builder();
        if let Some(pem) = config.ca_pem.as_deref() {
            let certificate = reqwest::Certificate::from_pem(pem)
                .map_err(|error| SessionKubeError::Config(format!("CA PEM: {error}")))?;
            builder = builder.tls_certs_only([certificate.clone()]);
            exec_builder = exec_builder.tls_certs_only([certificate]);
        }
        let client = builder
            .build()
            .map_err(|error| SessionKubeError::Transport(error.to_string()))?;
        let exec_client = exec_builder
            .build()
            .map_err(|error| SessionKubeError::Transport(error.to_string()))?;
        Ok(Self {
            config,
            client,
            exec_client,
        })
    }

    /// Build from the process environment.
    ///
    /// # Errors
    ///
    /// [`SessionKubeConfig::from_env`] errors plus [`SessionKube::new`] errors.
    pub fn from_env() -> Result<Self, SessionKubeError> {
        Self::new(SessionKubeConfig::from_env()?)
    }

    /// Build from the process environment bound to the dev namespace (`CODING_DEV_NAMESPACE`)
    /// for workspace dev-container Pods.
    ///
    /// # Errors
    ///
    /// [`SessionKubeConfig::from_env_dev`] errors plus [`SessionKube::new`] errors.
    pub fn from_env_dev() -> Result<Self, SessionKubeError> {
        Self::new(SessionKubeConfig::from_env_dev()?)
    }

    /// The namespace session Pods are created in.
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.config.namespace
    }

    /// The kata `RuntimeClass` Pods are created with.
    #[must_use]
    pub fn runtime_class(&self) -> &str {
        &self.config.runtime_class
    }

    /// The image pull secret placed on Pods, when configured.
    #[must_use]
    pub fn pull_secret(&self) -> Option<&str> {
        self.config.pull_secret.as_deref()
    }

    /// Deterministic Pod name for one session id (`coding-session-<id>`), at most 63 characters.
    #[must_use]
    pub fn pod_name(session_id: &str) -> String {
        let mut slug = String::with_capacity(session_id.len());
        for character in session_id.chars() {
            if character.is_ascii_alphanumeric() {
                slug.push(character.to_ascii_lowercase());
            } else {
                slug.push('-');
            }
        }
        let slug = slug.trim_matches('-');
        let name = if slug.is_empty() {
            format!("coding-session-{:08x}", fnv1a(session_id.as_bytes()))
        } else {
            format!("coding-session-{slug}")
        };
        if name.len() <= 63 {
            return name;
        }
        let hash = fnv1a(name.as_bytes()) & 0xffff_ffff;
        let head: String = name.chars().take(48).collect();
        format!("{}-{hash:08x}", head.trim_end_matches('-'))
    }

    /// The Pod manifest for one session. Public so tests can assert the Restricted-PSS fields,
    /// labels and reap deadline without a cluster.
    ///
    /// # Errors
    ///
    /// [`SessionKubeError::Manifest`] when the session id is not a valid Kubernetes label value.
    pub fn pod_manifest(
        &self,
        session_id: &str,
        tenant: &str,
        workspace_id: &str,
        revision: i64,
        expires_at_epoch: i64,
    ) -> Result<Value, SessionKubeError> {
        if !is_label_value(session_id) {
            return Err(SessionKubeError::Manifest(format!(
                "session id {session_id:?} is not a valid Kubernetes label value"
            )));
        }
        let created_at = unix_now();
        let reap_at = u64::try_from(expires_at_epoch).unwrap_or(created_at);
        let name = Self::pod_name(session_id);
        let pull_secrets = match self.config.pull_secret.as_deref() {
            Some(secret) => json!([{ "name": secret }]),
            None => json!([]),
        };
        Ok(json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": name,
                "namespace": self.config.namespace,
                "labels": {
                    SESSION_LABEL: session_id,
                    "coding.io/role": "session",
                },
                "annotations": {
                    CREATED_AT_ANNOTATION: created_at.to_string(),
                    REAP_AT_ANNOTATION: reap_at.to_string(),
                    TENANT_ANNOTATION: tenant,
                    KIND_ANNOTATION: "session",
                    WORKSPACE_ANNOTATION: workspace_id,
                    REVISION_ANNOTATION: revision.to_string(),
                },
            },
            "spec": {
                "runtimeClassName": self.config.runtime_class,
                "restartPolicy": "Never",
                "terminationGracePeriodSeconds": 10,
                "automountServiceAccountToken": false,
                "enableServiceLinks": false,
                "imagePullSecrets": pull_secrets,
                "securityContext": {
                    "runAsNonRoot": true,
                    "runAsUser": sandbox::RUN_AS_ID,
                    "runAsGroup": sandbox::RUN_AS_ID,
                    "fsGroup": sandbox::RUN_AS_ID,
                    "seccompProfile": { "type": "RuntimeDefault" },
                },
                "containers": [{
                    "name": "session",
                    "image": self.config.runner_image,
                    "command": ["/bin/sh", "-c", KEEPALIVE_SCRIPT],
                    "workingDir": "/workspace",
                    "env": [
                        { "name": "HOME", "value": "/tmp" },
                        { "name": "CODING_SESSION_ID", "value": session_id },
                        { "name": "CODING_WORKSPACE_ROOT", "value": "/workspace" },
                    ],
                    "resources": session_resources(),
                    "securityContext": {
                        "runAsNonRoot": true,
                        "runAsUser": sandbox::RUN_AS_ID,
                        "runAsGroup": sandbox::RUN_AS_ID,
                        "allowPrivilegeEscalation": false,
                        "readOnlyRootFilesystem": true,
                        "capabilities": { "drop": ["ALL"] },
                        "seccompProfile": { "type": "RuntimeDefault" },
                    },
                    "volumeMounts": [
                        { "name": "workspace", "mountPath": "/workspace" },
                        { "name": "scratch", "mountPath": "/tmp" },
                    ],
                }],
                "volumes": [
                    { "name": "workspace", "emptyDir": { "sizeLimit": SESSION_WORKSPACE_SIZE_LIMIT } },
                    { "name": "scratch", "emptyDir": { "sizeLimit": SESSION_SCRATCH_SIZE_LIMIT } },
                ],
            },
        }))
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.config.api_url.trim_end_matches('/'), path)
    }

    /// Create the session Pod. A `409 AlreadyExists` is accepted only when the existing Pod
    /// carries this session's label.
    ///
    /// # Errors
    ///
    /// [`SessionKubeError::Transport`], [`SessionKubeError::Api`],
    /// [`SessionKubeError::ForeignPod`] or [`SessionKubeError::Manifest`].
    pub async fn create_pod(
        &self,
        session_id: &str,
        manifest: &Value,
    ) -> Result<String, SessionKubeError> {
        let path = format!("/api/v1/namespaces/{}/pods", self.config.namespace);
        let response = self
            .client
            .post(self.url(&path))
            .bearer_auth(&self.config.token)
            .json(manifest)
            .send()
            .await
            .map_err(|error| SessionKubeError::Transport(error.to_string()))?;
        let status = response.status();
        if status == StatusCode::CONFLICT {
            return self.reattach(session_id, &Self::pod_name(session_id)).await;
        }
        if !status.is_success() {
            return Err(SessionKubeError::Api {
                status: status.as_u16(),
                body: capped_body(response.text().await.unwrap_or_default()),
            });
        }
        let expected = Self::pod_name(session_id);
        if let Ok(body) = response.json::<Value>().await
            && let Some(returned) = body["metadata"]["name"].as_str()
            && returned != expected
        {
            return Err(SessionKubeError::Manifest(format!(
                "API returned pod {returned:?} for session {session_id:?}"
            )));
        }
        Ok(expected)
    }

    /// Create a Pod identified by an arbitrary label key/value (the dev container uses
    /// `coding.io/dev-env`). A `409 AlreadyExists` is accepted only when the existing Pod
    /// carries the same label value; anything else is refused as [`SessionKubeError::ForeignPod`].
    ///
    /// # Errors
    ///
    /// [`SessionKubeError::Transport`], [`SessionKubeError::Api`],
    /// [`SessionKubeError::ForeignPod`] or [`SessionKubeError::Manifest`].
    pub async fn create_labelled_pod(
        &self,
        label_key: &str,
        label_value: &str,
        manifest: &Value,
    ) -> Result<String, SessionKubeError> {
        let expected = manifest["metadata"]["name"]
            .as_str()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| {
                SessionKubeError::Manifest("pod manifest carries no metadata.name".to_owned())
            })?
            .to_owned();
        let path = format!("/api/v1/namespaces/{}/pods", self.config.namespace);
        let response = self
            .client
            .post(self.url(&path))
            .bearer_auth(&self.config.token)
            .json(manifest)
            .send()
            .await
            .map_err(|error| SessionKubeError::Transport(error.to_string()))?;
        let status = response.status();
        if status == StatusCode::CONFLICT {
            let pod = self.get_pod(&expected).await?;
            let found = pod["metadata"]["labels"][label_key]
                .as_str()
                .map(str::to_owned);
            if found.as_deref() != Some(label_value) {
                return Err(SessionKubeError::ForeignPod {
                    name: expected,
                    expected: label_value.to_owned(),
                    found,
                });
            }
            return Ok(expected);
        }
        if !status.is_success() {
            return Err(SessionKubeError::Api {
                status: status.as_u16(),
                body: capped_body(response.text().await.unwrap_or_default()),
            });
        }
        if let Ok(body) = response.json::<Value>().await
            && let Some(returned) = body["metadata"]["name"].as_str()
            && returned != expected
        {
            return Err(SessionKubeError::Manifest(format!(
                "API returned pod {returned:?}, not {expected:?}"
            )));
        }
        Ok(expected)
    }

    async fn reattach(&self, session_id: &str, name: &str) -> Result<String, SessionKubeError> {
        let pod = self.get_pod(name).await?;
        let found = pod["metadata"]["labels"][SESSION_LABEL]
            .as_str()
            .map(str::to_owned);
        if found.as_deref() != Some(session_id) {
            return Err(SessionKubeError::ForeignPod {
                name: name.to_owned(),
                expected: session_id.to_owned(),
                found,
            });
        }
        Ok(name.to_owned())
    }

    async fn get_pod(&self, pod_name: &str) -> Result<Value, SessionKubeError> {
        let path = format!(
            "/api/v1/namespaces/{}/pods/{pod_name}",
            self.config.namespace
        );
        let response = self
            .client
            .get(self.url(&path))
            .bearer_auth(&self.config.token)
            .send()
            .await
            .map_err(|error| SessionKubeError::Transport(error.to_string()))?;
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Err(SessionKubeError::NotFound(pod_name.to_owned()));
        }
        if !status.is_success() {
            return Err(SessionKubeError::Api {
                status: status.as_u16(),
                body: capped_body(response.text().await.unwrap_or_default()),
            });
        }
        response
            .json::<Value>()
            .await
            .map_err(|error| SessionKubeError::Transport(error.to_string()))
    }

    /// Read one Pod's phase.
    ///
    /// # Errors
    ///
    /// [`SessionKubeError::Transport`] or [`SessionKubeError::Api`] (never `NotFound`: a missing
    /// Pod is [`PodPhase::Gone`]).
    pub async fn phase(&self, pod_name: &str) -> Result<PodPhase, SessionKubeError> {
        match self.get_pod(pod_name).await {
            Ok(pod) => Ok(PodPhase::from_pod(&pod)),
            Err(SessionKubeError::NotFound(_)) => Ok(PodPhase::Gone),
            Err(error) => Err(error),
        }
    }

    /// Delete a Pod. Returns `true` when the API accepted the delete and `false` for a `404`.
    ///
    /// # Errors
    ///
    /// [`SessionKubeError::Transport`] or [`SessionKubeError::Api`].
    pub async fn delete_pod(&self, pod_name: &str) -> Result<bool, SessionKubeError> {
        let path = format!(
            "/api/v1/namespaces/{}/pods/{pod_name}",
            self.config.namespace
        );
        let response = self
            .client
            .delete(self.url(&path))
            .bearer_auth(&self.config.token)
            .send()
            .await
            .map_err(|error| SessionKubeError::Transport(error.to_string()))?;
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if !status.is_success() {
            return Err(SessionKubeError::Api {
                status: status.as_u16(),
                body: capped_body(response.text().await.unwrap_or_default()),
            });
        }
        Ok(true)
    }

    /// Verify a Pod is absent with one follow-up read.
    ///
    /// # Errors
    ///
    /// [`SessionKubeError::Transport`] or [`SessionKubeError::Api`] when the read fails.
    pub async fn verify_absent(&self, pod_name: &str) -> Result<PodAbsence, SessionKubeError> {
        match self.get_pod(pod_name).await {
            Ok(pod) => {
                if pod["metadata"]["deletionTimestamp"].is_string() {
                    Ok(PodAbsence::Terminating)
                } else {
                    Ok(PodAbsence::Present)
                }
            }
            Err(SessionKubeError::NotFound(_)) => Ok(PodAbsence::Gone),
            Err(error) => Err(error),
        }
    }

    /// Wait until the Pod is `Running`, `Succeeded`, `Failed` or `Gone`, bounded by `timeout`.
    /// Returns the last observed phase on timeout.
    ///
    /// # Errors
    ///
    /// [`SessionKubeError::Transport`] or [`SessionKubeError::Api`].
    pub async fn wait_running(
        &self,
        pod_name: &str,
        timeout: Duration,
    ) -> Result<PodPhase, SessionKubeError> {
        let deadline = Instant::now() + timeout;
        loop {
            let phase = self.phase(pod_name).await?;
            // A freshly created Pod can answer before its status block exists (`Unknown`);
            // keep polling it like `Pending` until the deadline rather than failing the open.
            if !matches!(phase, PodPhase::Pending | PodPhase::Unknown) {
                return Ok(phase);
            }
            if Instant::now() >= deadline {
                return Ok(phase);
            }
            tokio::time::sleep(READY_POLL_INTERVAL).await;
        }
    }

    /// Execute one fixed argv inside a running session Pod over the Kubernetes WebSocket exec
    /// protocol, bounded by `timeout` and output caps.
    ///
    /// # Errors
    ///
    /// [`SessionKubeError::NotFound`] when the Pod is gone, [`SessionKubeError::Api`] for a
    /// refused upgrade, and [`SessionKubeError::Transport`]/[`SessionKubeError::Protocol`] when
    /// the stream cannot be established or read.
    /// Execute one fixed argv inside a running Pod, bounded by `timeout` and the session
    /// stdout/stderr caps.
    ///
    /// # Errors
    ///
    /// The same errors as [`Self::exec_with_cap`].
    pub async fn exec(
        &self,
        pod_name: &str,
        argv: &[String],
        stdin: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<ExecOutcome, SessionKubeError> {
        self.exec_with_cap(
            pod_name,
            argv,
            stdin,
            timeout,
            super::model::MAX_EXEC_STDOUT_BYTES,
            super::model::MAX_EXEC_STDERR_BYTES,
        )
        .await
    }

    /// Execute one fixed argv inside a running Pod over the Kubernetes WebSocket exec protocol
    /// with explicit stdout/stderr byte caps, bounded by `timeout`.
    ///
    /// # Errors
    ///
    /// [`SessionKubeError::NotFound`] when the Pod is gone, [`SessionKubeError::Api`] for a
    /// refused upgrade, and [`SessionKubeError::Transport`]/[`SessionKubeError::Protocol`] when
    /// the stream cannot be established or read.
    #[allow(clippy::too_many_lines)] // reason: handshake, optional stdin, bounded frame loop, status parse.
    pub async fn exec_with_cap(
        &self,
        pod_name: &str,
        argv: &[String],
        stdin: Option<&[u8]>,
        timeout: Duration,
        stdout_cap: usize,
        stderr_cap: usize,
    ) -> Result<ExecOutcome, SessionKubeError> {
        let started = Instant::now();
        let deadline = tokio::time::Instant::now() + timeout;
        let query = exec_query(argv, stdin.is_some());
        let path = format!(
            "/api/v1/namespaces/{}/pods/{pod_name}/exec?{query}",
            self.config.namespace
        );
        let key = workspace_key();
        // WebSocket exec is a GET with an Upgrade handshake (client-go's
        // `NewWebSocketExecutor(config, "GET", url)` does the same). Measured 2026-12-24 on k3s
        // v1.37.4: a POST carrying the WebSocket upgrade headers is answered 405 `bad method`,
        // while GET reaches the connect handler and is authorised by the `get` verb on
        // `pods/exec`.
        let request = self
            .exec_client
            .get(self.url(&path))
            .bearer_auth(&self.config.token)
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", key)
            .header("sec-websocket-protocol", WS_SUBPROTOCOL)
            .version(reqwest::Version::HTTP_11);
        let response = match tokio::time::timeout_at(deadline, request.send()).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => return Err(SessionKubeError::Transport(error.to_string())),
            Err(_) => {
                return Ok(timeout_outcome(
                    started,
                    String::new(),
                    String::new(),
                    false,
                    false,
                ));
            }
        };
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Err(SessionKubeError::NotFound(pod_name.to_owned()));
        }
        if status != StatusCode::SWITCHING_PROTOCOLS {
            let body = capped_body(response.text().await.unwrap_or_default());
            return Err(SessionKubeError::Api {
                status: status.as_u16(),
                body,
            });
        }
        if let Some(protocol) = response.headers().get("sec-websocket-protocol")
            && protocol.to_str().ok() != Some(WS_SUBPROTOCOL)
        {
            return Err(SessionKubeError::Protocol(
                "API server did not accept the v5.channel.k8s.io subprotocol".to_owned(),
            ));
        }
        let mut upgraded = match tokio::time::timeout_at(deadline, response.upgrade()).await {
            Ok(Ok(upgraded)) => upgraded,
            Ok(Err(error)) => return Err(SessionKubeError::Transport(error.to_string())),
            Err(_) => {
                return Ok(timeout_outcome(
                    started,
                    String::new(),
                    String::new(),
                    false,
                    false,
                ));
            }
        };

        if let Some(data) = stdin {
            for chunk in data.chunks(16 * 1024) {
                let mut payload = Vec::with_capacity(chunk.len() + 1);
                payload.push(STDIN_CHANNEL);
                payload.extend_from_slice(chunk);
                if !write_frame_with_deadline(&mut upgraded, 0x2, &payload, deadline).await? {
                    return Ok(timeout_outcome(
                        started,
                        String::new(),
                        String::new(),
                        false,
                        false,
                    ));
                }
            }
            // Half-close stdin with the v5 stream-close signal so the command sees EOF.
            if !write_frame_with_deadline(
                &mut upgraded,
                0x2,
                &[STREAM_CLOSE, STDIN_CHANNEL],
                deadline,
            )
            .await?
            {
                return Ok(timeout_outcome(
                    started,
                    String::new(),
                    String::new(),
                    false,
                    false,
                ));
            }
        }

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut stdout_truncated = false;
        let mut stderr_truncated = false;
        let mut status_json: Option<String> = None;
        let mut fragment: Option<Vec<u8>> = None;
        let mut timed_out = false;
        let mut protocol_error: Option<SessionKubeError> = None;

        loop {
            let frame = match tokio::time::timeout_at(deadline, read_ws_frame(&mut upgraded)).await
            {
                Ok(Ok(frame)) => frame,
                Ok(Err(error)) => {
                    // A clean connection close after the status frame is normal.
                    if status_json.is_some() {
                        break;
                    }
                    protocol_error = Some(SessionKubeError::Transport(error.to_string()));
                    break;
                }
                Err(_) => {
                    timed_out = true;
                    break;
                }
            };
            match frame.opcode {
                0x8 => break,
                0x9 => {
                    let _ = write_frame_with_deadline(&mut upgraded, 0xA, &frame.payload, deadline)
                        .await;
                }
                0x0 => {
                    if let Some(buffer) = fragment.as_mut() {
                        buffer.extend_from_slice(&frame.payload);
                        if frame.fin {
                            let payload = fragment.take().unwrap_or_default();
                            process_channel_payload(
                                &payload,
                                &mut stdout,
                                &mut stderr,
                                &mut stdout_truncated,
                                &mut stderr_truncated,
                                &mut status_json,
                                stdout_cap,
                                stderr_cap,
                            );
                        }
                    }
                }
                0x1 | 0x2 => {
                    if frame.fin {
                        process_channel_payload(
                            &frame.payload,
                            &mut stdout,
                            &mut stderr,
                            &mut stdout_truncated,
                            &mut stderr_truncated,
                            &mut status_json,
                            stdout_cap,
                            stderr_cap,
                        );
                    } else {
                        fragment = Some(frame.payload);
                    }
                }
                _ => {}
            }
        }

        if timed_out {
            return Ok(ExecOutcome {
                exit_code: None,
                success: false,
                timed_out: true,
                stdout: String::from_utf8_lossy(&stdout).into_owned(),
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
                stdout_truncated,
                stderr_truncated,
                reason: Some("timeout".to_owned()),
                duration_ms: elapsed_ms(started),
            });
        }
        if let Some(error) = protocol_error {
            return Err(error);
        }
        let (exit_code, success, reason) = match status_json.as_deref() {
            Some(raw) => parse_exec_status(raw),
            None => (
                None,
                false,
                Some("exec stream ended without a status frame".to_owned()),
            ),
        };
        Ok(ExecOutcome {
            exit_code,
            success,
            timed_out: false,
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            stdout_truncated,
            stderr_truncated,
            reason,
            duration_ms: elapsed_ms(started),
        })
    }
}

/// Per-container resources for a session Pod: inside the `coding-runs` `LimitRange` (6 CPU / 12Gi).
#[must_use]
pub fn session_resources() -> Value {
    json!({
        "requests": { "cpu": "500m", "memory": "1Gi" },
        "limits": { "cpu": "2", "memory": "4Gi" },
    })
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn timeout_outcome(
    started: Instant,
    stdout: String,
    stderr: String,
    stdout_truncated: bool,
    stderr_truncated: bool,
) -> ExecOutcome {
    ExecOutcome {
        exit_code: None,
        success: false,
        timed_out: true,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        reason: Some("timeout".to_owned()),
        duration_ms: elapsed_ms(started),
    }
}

#[allow(clippy::too_many_arguments)] // reason: one channel-stream accumulator plus its two caps.
fn process_channel_payload(
    payload: &[u8],
    stdout: &mut Vec<u8>,
    stderr: &mut Vec<u8>,
    stdout_truncated: &mut bool,
    stderr_truncated: &mut bool,
    status_json: &mut Option<String>,
    stdout_cap: usize,
    stderr_cap: usize,
) {
    let Some((channel, data)) = payload.split_first() else {
        return;
    };
    match channel {
        1 => append_capped(stdout, data, stdout_cap, stdout_truncated),
        2 => append_capped(stderr, data, stderr_cap, stderr_truncated),
        3 => {
            let text = String::from_utf8_lossy(data).into_owned();
            if !text.trim().is_empty() {
                *status_json = Some(text);
            }
        }
        _ => {}
    }
}

fn append_capped(buffer: &mut Vec<u8>, data: &[u8], cap: usize, truncated: &mut bool) {
    if buffer.len() >= cap {
        if !data.is_empty() {
            *truncated = true;
        }
        return;
    }
    let room = cap - buffer.len();
    if data.len() > room {
        buffer.extend_from_slice(&data[..room]);
        *truncated = true;
    } else {
        buffer.extend_from_slice(data);
    }
}

/// Build the Kubernetes exec query string (`command=` repeated, stdout/stderr/stdin/tty flags).
#[must_use]
pub fn exec_query(argv: &[String], with_stdin: bool) -> String {
    let mut parts: Vec<String> = argv
        .iter()
        .map(|arg| format!("command={}", percent_encode(arg)))
        .collect();
    parts.push("stdout=true".to_owned());
    parts.push("stderr=true".to_owned());
    parts.push(format!(
        "stdin={}",
        if with_stdin { "true" } else { "false" }
    ));
    parts.push("tty=false".to_owned());
    parts.join("&")
}

/// Percent-encode one query value (RFC 3986 unreserved bytes kept; everything else `%HH`).
#[must_use]
pub fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Parse the JSON status frame the API server sends on channel 3.
#[must_use]
pub fn parse_exec_status(raw: &str) -> (Option<i32>, bool, Option<String>) {
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return (
            None,
            false,
            Some("unparseable exec status frame".to_owned()),
        );
    };
    let status = value["status"].as_str().unwrap_or_default();
    let reason = value["reason"]
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    if status == "Success" {
        return (Some(0), true, None);
    }
    let exit_code = value["exitCode"]
        .as_i64()
        .and_then(|code| i32::try_from(code).ok())
        .or_else(|| {
            value["details"]["causes"].as_array().and_then(|causes| {
                causes.iter().find_map(|cause| {
                    if cause["reason"].as_str() == Some("ExitCode") {
                        cause["message"]
                            .as_str()
                            .and_then(|message| message.trim().parse::<i32>().ok())
                    } else {
                        None
                    }
                })
            })
        })
        .or_else(|| {
            let message = value["message"].as_str()?;
            let index = message.rfind("exit code ")?;
            message[index + "exit code ".len()..]
                .split(|character: char| !character.is_ascii_digit() && character != '-')
                .next()
                .and_then(|digits| digits.parse::<i32>().ok())
        });
    let message = value["message"]
        .as_str()
        .filter(|message| !message.is_empty())
        .map(str::to_owned);
    let reason = reason
        .or(message)
        .or_else(|| Some("command failed".to_owned()));
    (exit_code, false, reason)
}

/// One WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFrame {
    /// Final-fragment flag.
    pub fin: bool,
    /// Opcode (0x1 text, 0x2 binary, 0x8 close, 0x9 ping, 0xA pong).
    pub opcode: u8,
    /// Unmasked payload.
    pub payload: Vec<u8>,
}

/// Encode one masked client WebSocket frame.
#[must_use]
pub fn encode_client_frame(opcode: u8, fin: bool, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(if fin { 0x80 | opcode } else { opcode });
    let len = payload.len();
    if len < 126 {
        out.push(0x80 | u8::try_from(len).unwrap_or(0));
    } else if u16::try_from(len).is_ok() {
        out.push(0x80 | 0x7e);
        out.extend_from_slice(&u16::try_from(len).unwrap_or(0).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&u64::try_from(len).unwrap_or(0).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (index, byte) in payload.iter().enumerate() {
        out.push(byte ^ mask[index % 4]);
    }
    out
}

async fn write_frame_with_deadline<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
    deadline: tokio::time::Instant,
) -> Result<bool, SessionKubeError> {
    let encoded = encode_client_frame(opcode, true, payload, mask_key());
    match tokio::time::timeout_at(deadline, writer.write_all(&encoded)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(SessionKubeError::Transport(error.to_string())),
        Err(_) => return Ok(false),
    }
    match tokio::time::timeout_at(deadline, writer.flush()).await {
        Ok(Ok(())) => Ok(true),
        Ok(Err(error)) => Err(SessionKubeError::Transport(error.to_string())),
        Err(_) => Ok(false),
    }
}

async fn read_ws_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<WsFrame, std::io::Error> {
    let mut header = [0u8; 2];
    reader.read_exact(&mut header).await?;
    let fin = header[0] & 0x80 != 0;
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    let short_len = header[1] & 0x7f;
    let len: u64 = match short_len {
        126 => {
            let mut bytes = [0u8; 2];
            reader.read_exact(&mut bytes).await?;
            u64::from(u16::from_be_bytes(bytes))
        }
        127 => {
            let mut bytes = [0u8; 8];
            reader.read_exact(&mut bytes).await?;
            u64::from_be_bytes(bytes)
        }
        other => u64::from(other),
    };
    let len = usize::try_from(len).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "frame length overflow")
    })?;
    if len > MAX_WS_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame over cap",
        ));
    }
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
    Ok(WsFrame {
        fin,
        opcode,
        payload,
    })
}

fn mask_key() -> [u8; 4] {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
        });
    let sequence = MASK_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let state = RandomState::new();
    let mut hasher = state.build_hasher();
    hasher.write_u64(time);
    hasher.write_u64(sequence);
    hasher.write_u32(std::process::id());
    let value = hasher.finish();
    let bytes = value.to_le_bytes();
    [bytes[0], bytes[1], bytes[2], bytes[3]]
}

fn workspace_key() -> String {
    let state = RandomState::new();
    let mut hasher = state.build_hasher();
    hasher.write_u64(unix_now());
    hasher.write_u64(MASK_SEQUENCE.fetch_add(1, Ordering::Relaxed));
    let first = hasher.finish();
    let mut hasher = state.build_hasher();
    hasher.write_u64(first);
    let second = hasher.finish();
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&first.to_le_bytes());
    bytes[8..].copy_from_slice(&second.to_le_bytes());
    crate::workspace::base64_encode(&bytes)
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> SessionKubeConfig {
        SessionKubeConfig {
            namespace: "coding-runs".to_owned(),
            runner_image:
                "example.com/coding/runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
            runtime_class: "coding-kata".to_owned(),
            api_url: "http://127.0.0.1:1".to_owned(),
            token: "token".to_owned(),
            ca_pem: None,
            pull_secret: Some("registry-pull-secret".to_owned()),
        }
    }

    #[test]
    fn pod_name_is_deterministic_bounded_and_label_safe() {
        let id = "11111111-1111-4111-8111-111111111111";
        let name = SessionKube::pod_name(id);
        assert_eq!(name, "coding-session-11111111-1111-4111-8111-111111111111");
        assert!(name.len() <= 63);
        assert_eq!(name, SessionKube::pod_name(id));
        let long = SessionKube::pod_name(&"a".repeat(90));
        assert!(long.len() <= 63);
    }

    #[test]
    fn manifest_sets_restricted_pss_labels_annotations_and_ttl() {
        let kube = SessionKube::new(config()).expect("client");
        let manifest = kube
            .pod_manifest(
                "11111111-1111-4111-8111-111111111111",
                "tenant-a",
                "22222222-2222-4222-8222-222222222222",
                7,
                1_800_000_000,
            )
            .expect("manifest");
        assert_eq!(manifest["kind"], "Pod");
        assert_eq!(
            manifest["metadata"]["labels"][SESSION_LABEL],
            "11111111-1111-4111-8111-111111111111"
        );
        assert_eq!(
            manifest["metadata"]["annotations"][REAP_AT_ANNOTATION],
            "1800000000"
        );
        assert_eq!(
            manifest["metadata"]["annotations"][TENANT_ANNOTATION],
            "tenant-a"
        );
        assert_eq!(
            manifest["metadata"]["annotations"][WORKSPACE_ANNOTATION],
            "22222222-2222-4222-8222-222222222222"
        );
        assert_eq!(
            manifest["metadata"]["annotations"][REVISION_ANNOTATION],
            "7"
        );
        let spec = &manifest["spec"];
        assert_eq!(spec["runtimeClassName"], "coding-kata");
        assert_eq!(spec["restartPolicy"], "Never");
        assert_eq!(spec["automountServiceAccountToken"], false);
        assert_eq!(spec["securityContext"]["runAsNonRoot"], true);
        let container = &spec["containers"][0];
        assert_eq!(container["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(
            container["securityContext"]["allowPrivilegeEscalation"],
            false
        );
        assert_eq!(
            container["securityContext"]["capabilities"]["drop"],
            json!(["ALL"])
        );
        assert_eq!(
            container["securityContext"]["seccompProfile"]["type"],
            "RuntimeDefault"
        );
        assert!(
            container["command"][2]
                .as_str()
                .expect("script")
                .contains("trap")
        );
        assert_eq!(spec["volumes"].as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn invalid_label_is_refused_as_manifest_error() {
        let kube = SessionKube::new(config()).expect("client");
        assert!(matches!(
            kube.pod_manifest("bad/id", "t", "w", 1, 2),
            Err(SessionKubeError::Manifest(_))
        ));
    }

    #[test]
    fn pod_phase_parses_all_phases_and_fatal_waiting_reasons() {
        assert_eq!(
            PodPhase::from_pod(&json!({"status": {"phase": "Running"}})),
            PodPhase::Running
        );
        assert_eq!(
            PodPhase::from_pod(&json!({"status": {"phase": "Pending"}})),
            PodPhase::Pending
        );
        assert_eq!(
            PodPhase::from_pod(&json!({
                "status": {
                    "phase": "Pending",
                    "containerStatuses": [{"state": {"waiting": {"reason": "ImagePullBackOff"}}}]
                }
            })),
            PodPhase::Failed
        );
        assert_eq!(
            PodPhase::from_pod(&json!({"status": {"phase": "Succeeded"}})),
            PodPhase::Succeeded
        );
        assert_eq!(
            PodPhase::from_pod(&json!({"status": {"phase": "Failed"}})),
            PodPhase::Failed
        );
        assert_eq!(PodPhase::from_pod(&json!({})), PodPhase::Unknown);
        assert_eq!(PodPhase::Gone.as_str(), "gone");
    }

    #[test]
    fn exec_query_encodes_each_argv_word_without_a_shell() {
        let query = exec_query(&["cargo".to_owned(), "test --all".to_owned()], false);
        assert_eq!(
            query,
            "command=cargo&command=test%20--all&stdout=true&stderr=true&stdin=false&tty=false"
        );
        let with_stdin = exec_query(&["tar".to_owned(), "-xzf".to_owned(), "-".to_owned()], true);
        assert!(with_stdin.contains("stdin=true"));
        assert_eq!(percent_encode("a/b?c=d&e"), "a%2Fb%3Fc%3Dd%26e");
    }

    #[test]
    fn exec_status_parser_reads_success_failure_and_exit_code() {
        assert_eq!(
            parse_exec_status(r#"{"status":"Success"}"#),
            (Some(0), true, None)
        );
        let (code, success, reason) = parse_exec_status(
            r#"{"status":"Failure","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"7"}]}}"#,
        );
        assert_eq!(
            (code, success, reason.as_deref()),
            (Some(7), false, Some("NonZeroExitCode"))
        );
        let (code, success, _) = parse_exec_status(
            r#"{"status":"Failure","message":"command terminated with exit code 3"}"#,
        );
        assert_eq!((code, success), (Some(3), false));
        assert!(!parse_exec_status("not json").1);
    }

    #[test]
    fn websocket_frames_round_trip_with_masking_and_bounds() {
        let mask = [1u8, 2, 3, 4];
        for payload in [b"hi".as_slice(), &[7u8; 200]] {
            let encoded = encode_client_frame(0x2, true, payload, mask);
            assert_eq!(encoded[0], 0x82);
            assert!(encoded[1] & 0x80 != 0);
            let decoded = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(async {
                    let mut cursor = std::io::Cursor::new(encoded);
                    read_ws_frame(&mut cursor).await.expect("frame")
                });
            assert_eq!(decoded.opcode, 0x2);
            assert!(decoded.fin);
            assert_eq!(decoded.payload, payload);
        }
    }

    #[test]
    fn ws_frame_reader_refuses_oversize_frames() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        // Length 127 with a value above MAX_WS_FRAME_BYTES.
        let mut raw = vec![0x82, 127];
        let oversize = u64::try_from(MAX_WS_FRAME_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        raw.extend_from_slice(&oversize.to_be_bytes());
        let result = runtime.block_on(async {
            let mut cursor = std::io::Cursor::new(raw);
            read_ws_frame(&mut cursor).await
        });
        assert!(result.is_err());
    }
}
