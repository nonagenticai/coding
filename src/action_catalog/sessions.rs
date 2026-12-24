//! Catalog entries for interactive workspace sessions (`/api/sessions/*`).
//!
//! Every entry binds one [`SessionAction`] (or a static session route for sync/reap), describes
//! the request struct's fields with their real bounds, and builds the request body from the
//! typed route structs.

use serde::Serialize;
use serde_json::Value;

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, Endpoint, ExecutionTarget,
    FieldDescriptor, SessionAction,
};
use crate::routes::sessions::{
    ExecSessionRequest, OpenSessionRequest, ProbeServiceRequest, ReapSessionsRequest,
    SessionIdRequest, StartServiceRequest, StopServiceRequest, SyncSessionRequest,
};
use crate::workspace::EditOp;

const ENDPOINT_OPEN: Endpoint = Endpoint {
    method: "POST",
    path: "/api/sessions/open",
};
const ENDPOINT_STATUS: Endpoint = Endpoint {
    method: "POST",
    path: "/api/sessions/status",
};
const ENDPOINT_EXEC: Endpoint = Endpoint {
    method: "POST",
    path: "/api/sessions/exec",
};
const ENDPOINT_SERVICES_LIST: Endpoint = Endpoint {
    method: "POST",
    path: "/api/sessions/services/list",
};
const ENDPOINT_SERVICES_START: Endpoint = Endpoint {
    method: "POST",
    path: "/api/sessions/services/start",
};
const ENDPOINT_SERVICES_STOP: Endpoint = Endpoint {
    method: "POST",
    path: "/api/sessions/services/stop",
};
const ENDPOINT_SERVICES_PROBE: Endpoint = Endpoint {
    method: "POST",
    path: "/api/sessions/services/probe",
};
const ENDPOINT_CLOSE: Endpoint = Endpoint {
    method: "POST",
    path: "/api/sessions/close",
};
const ENDPOINT_SYNC: Endpoint = Endpoint {
    method: "POST",
    path: "/api/sessions/sync",
};
const ENDPOINT_REAP: Endpoint = Endpoint {
    method: "POST",
    path: "/api/sessions/reap",
};

fn to_request<T: Serialize>(endpoint: Endpoint, value: T) -> Result<ActionRequest, ActionError> {
    let body = serde_json::to_value(value)
        .map_err(|error| ActionError::new(format!("serialize session request: {error}")))?;
    Ok(ActionRequest {
        method: endpoint.method,
        path: endpoint.path,
        body,
    })
}

fn id_field() -> FieldDescriptor {
    FieldDescriptor::string("id", "Session", "Session id returned by session open.").required()
}

fn argv_field() -> FieldDescriptor {
    FieldDescriptor::list(
        "argv",
        "Command",
        "Program and arguments validated against the compiled-in allowlist; never a shell string.",
    )
    .required()
}

fn build_open(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_OPEN,
        OpenSessionRequest {
            workspace_id: build::required_string(values, "workspace_id")?,
            revision: build::i64_field(values, "revision")?,
            ttl_seconds: build::u32_field(values, "ttl_seconds")?,
            opt_in: build::boolean(values, "opt_in").unwrap_or(false),
            created_by: build::string(values, "created_by"),
        },
    )
}

fn build_status(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_STATUS,
        SessionIdRequest {
            id: build::required_string(values, "id")?,
        },
    )
}

fn build_exec(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_EXEC,
        ExecSessionRequest {
            id: build::required_string(values, "id")?,
            argv: build::string_list(values, "argv"),
            cwd: build::string(values, "cwd"),
            timeout_seconds: build::u32_field(values, "timeout_seconds")?,
        },
    )
}

fn build_services_list(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_SERVICES_LIST,
        SessionIdRequest {
            id: build::required_string(values, "id")?,
        },
    )
}

fn build_service_start(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    let port = u16::try_from(build::u32_field(values, "port")?.unwrap_or(0))
        .map_err(|_| ActionError::field("port", "must be between 1024 and 65535"))?;
    to_request(
        ENDPOINT_SERVICES_START,
        StartServiceRequest {
            id: build::required_string(values, "id")?,
            argv: build::string_list(values, "argv"),
            port,
            workdir: build::string(values, "workdir"),
            name: build::string(values, "name"),
            readiness_path: build::string(values, "readiness_path"),
            ready_timeout_seconds: build::u32_field(values, "ready_timeout_seconds")?,
            max_lifetime_seconds: build::u32_field(values, "max_lifetime_seconds")?,
        },
    )
}

fn build_service_stop(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_SERVICES_STOP,
        StopServiceRequest {
            id: build::required_string(values, "id")?,
            service_id: build::required_string(values, "service_id")?,
        },
    )
}

fn build_service_probe(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    let port = build::u32_field(values, "port")?
        .map(|value| {
            u16::try_from(value)
                .map_err(|_| ActionError::field("port", "must be between 1024 and 65535"))
        })
        .transpose()?;
    to_request(
        ENDPOINT_SERVICES_PROBE,
        ProbeServiceRequest {
            id: build::required_string(values, "id")?,
            service_id: build::string(values, "service_id"),
            port,
            path: build::string(values, "path"),
            timeout_seconds: build::u32_field(values, "timeout_seconds")?,
        },
    )
}

fn build_close(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_CLOSE,
        SessionIdRequest {
            id: build::required_string(values, "id")?,
        },
    )
}

fn build_sync(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let changes: Vec<EditOp> = build::typed_list(values, "changes")?;
    to_request(
        ENDPOINT_SYNC,
        SyncSessionRequest {
            id: build::required_string(values, "id")?,
            expected_revision: build::i64_field(values, "expected_revision")?,
            changes,
        },
    )
}

fn build_reap(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_REAP,
        ReapSessionsRequest {
            limit: build::u32_field(values, "limit")?,
        },
    )
}

fn entry(
    id: &str,
    title: &str,
    description: &str,
    binding: ActionBinding,
    endpoint: Endpoint,
    fields: Vec<FieldDescriptor>,
    builder: ActionBuilder,
) -> ActionEntry {
    ActionEntry::new(
        id,
        ActionGroup::Sessions,
        title,
        description,
        ExecutionTarget::Session,
        binding,
        endpoint,
        builder,
    )
    .fields(fields)
    .requires_repo()
}

/// Session entries.
#[allow(clippy::too_many_lines)] // reason: declarative catalog table of action entries; splitting it would scatter the registry
#[must_use]
pub fn entries() -> Vec<ActionEntry> {
    vec![
        entry(
            "session.open",
            "Open workspace session",
            "Opt-in TTL-bounded sandbox Pod holding a pinned workspace revision. Returns immediately with status `opening`: the Pod starts and the workspace is materialised in the background (a cold runner-image pull can take minutes). Poll session.status until it reads `open` or `failed` before exec/services/sync.",
            ActionBinding::Session(SessionAction::Open),
            ENDPOINT_OPEN,
            vec![
                FieldDescriptor::string(
                    "workspace_id",
                    "Workspace",
                    "Workspace id returned by workspace create/list; tenant-scoped.",
                )
                .required(),
                FieldDescriptor::integer(
                    "revision",
                    "Revision pin",
                    "Refuse with revision_conflict when the workspace moved past this revision.",
                    0,
                    i64::MAX,
                ),
                FieldDescriptor::integer(
                    "ttl_seconds",
                    "TTL seconds",
                    "Requested session lifetime in seconds; default 900, clamped to 3600.",
                    30,
                    86_400,
                ),
                FieldDescriptor::boolean(
                    "opt_in",
                    "Opt in",
                    "Must be true: sessions never start implicitly.",
                )
                .required(),
                FieldDescriptor::string(
                    "created_by",
                    "Created by",
                    "Optional caller label (at most 128 bytes).",
                )
                .limits(build::string_limits(128)),
            ],
            build_open,
        )
        .destructive(),
        entry(
            "session.status",
            "Session status",
            "Remaining TTL, logical status and observed Pod phase; an expired session is reported expired and lazily torn down.",
            ActionBinding::Session(SessionAction::Status),
            ENDPOINT_STATUS,
            vec![id_field()],
            build_status,
        ),
        entry(
            "session.exec",
            "Exec in session",
            "Run one bounded allowlisted argv inside the session Pod (no shell interpolation), with bounded timeout and output.",
            ActionBinding::Session(SessionAction::Exec),
            ENDPOINT_EXEC,
            vec![
                id_field(),
                argv_field(),
                FieldDescriptor::path("cwd", "Work directory", "Relative directory inside the workspace; omitted means the root.")
                    .limits(build::string_limits(512)),
                FieldDescriptor::integer(
                    "timeout_seconds",
                    "Timeout seconds",
                    "Command timeout in seconds; default 60, at most 300.",
                    1,
                    300,
                ),
            ],
            build_exec,
        )
        .destructive(),
        entry(
            "session.services_list",
            "List session services",
            "List long-running services registered in the session (id, argv, port, pid, state).",
            ActionBinding::Session(SessionAction::ServicesList),
            ENDPOINT_SERVICES_LIST,
            vec![id_field()],
            build_services_list,
        ),
        entry(
            "session.service_start",
            "Start session service",
            "Start a long-running allowlisted process in the session Pod, track its pid/port and wait for a loopback readiness probe.",
            ActionBinding::Session(SessionAction::ServiceStart),
            ENDPOINT_SERVICES_START,
            vec![
                id_field(),
                argv_field(),
                FieldDescriptor::integer(
                    "port",
                    "Port",
                    "Loopback port (1024..=65535, never 8000).",
                    1024,
                    65_535,
                )
                .required(),
                FieldDescriptor::path("workdir", "Work directory", "Relative work directory inside the workspace; omitted means the root.")
                    .limits(build::string_limits(512)),
                FieldDescriptor::string(
                    "name",
                    "Name",
                    "Optional service label ([A-Za-z0-9._-], at most 64 characters).",
                )
                .limits(build::string_limits(64)),
                FieldDescriptor::string(
                    "readiness_path",
                    "Readiness path",
                    "HTTP path for the readiness probe (default /).",
                )
                .limits(build::string_limits(512)),
                FieldDescriptor::integer(
                    "ready_timeout_seconds",
                    "Ready timeout",
                    "Seconds to wait for readiness; default 30, at most 120.",
                    1,
                    120,
                ),
                FieldDescriptor::integer(
                    "max_lifetime_seconds",
                    "Max lifetime",
                    "Service lifetime ceiling; default 3600, at most 14400.",
                    1,
                    14_400,
                ),
            ],
            build_service_start,
        )
        .destructive(),
        entry(
            "session.service_stop",
            "Stop session service",
            "Stop a registered service process group inside the session Pod.",
            ActionBinding::Session(SessionAction::ServiceStop),
            ENDPOINT_SERVICES_STOP,
            vec![
                id_field(),
                FieldDescriptor::string("service_id", "Service", "Service id returned by services/start.")
                    .required()
                    .limits(build::string_limits(64)),
            ],
            build_service_stop,
        )
        .destructive(),
        entry(
            "session.service_probe",
            "Probe session service",
            "Probe a loopback HTTP port inside the session Pod (by registered service id or explicit port).",
            ActionBinding::Session(SessionAction::ServiceProbe),
            ENDPOINT_SERVICES_PROBE,
            vec![
                id_field(),
                FieldDescriptor::string("service_id", "Service", "Registered service id to probe.")
                    .limits(build::string_limits(64)),
                FieldDescriptor::integer(
                    "port",
                    "Port",
                    "Explicit loopback port to probe (1024..=65535, never 8000).",
                    1024,
                    65_535,
                ),
                FieldDescriptor::string("path", "Path", "HTTP path to request (default /).")
                    .limits(build::string_limits(512)),
                FieldDescriptor::integer(
                    "timeout_seconds",
                    "Timeout seconds",
                    "Probe timeout in seconds; default 10, at most 60.",
                    1,
                    60,
                ),
            ],
            build_service_probe,
        ),
        entry(
            "session.close",
            "Close session",
            "Delete the session Pod and verify its absence; an unverified deletion is reported, never hidden.",
            ActionBinding::Session(SessionAction::Close),
            ENDPOINT_CLOSE,
            vec![id_field()],
            build_close,
        )
        .destructive(),
        entry(
            "session.sync",
            "Sync session changes",
            "Apply explicit edit operations back into the workspace as a new revision, refusing a moved workspace with revision_conflict.",
            ActionBinding::Route {
                method: "POST",
                path: "/api/sessions/sync",
            },
            ENDPOINT_SYNC,
            vec![
                id_field(),
                FieldDescriptor::integer(
                    "expected_revision",
                    "Expected revision",
                    "Workspace revision the changes are based on; omitted uses the session's last synced revision.",
                    0,
                    i64::MAX,
                ),
                FieldDescriptor::new(
                    "changes",
                    "Changes",
                    "Workspace edit operations applied atomically through the workspace store.",
                    crate::action_catalog::FieldKind::Edits,
                )
                .required(),
            ],
            build_sync,
        )
        .destructive(),
        entry(
            "session.reap",
            "Reap expired sessions",
            "Delete expired session Pods for this tenant and verify absence; failed teardowns stay queued and are reported.",
            ActionBinding::Route {
                method: "POST",
                path: "/api/sessions/reap",
            },
            ENDPOINT_REAP,
            vec![FieldDescriptor::integer(
                "limit",
                "Limit",
                "Maximum sessions processed by this call; default 50, at most 100.",
                1,
                100,
            )],
            build_reap,
        )
        .destructive(),
    ]
}
