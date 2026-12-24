//! Catalog entries for the workspace-bound persistent dev container (`/api/dev-envs/*`).
//!
//! Every entry binds a static-path `POST` route and builds the request body from the typed
//! route structs: `open`, `status`, `close`, `reopen`, `sync` and `reap`.

use serde::Serialize;
use serde_json::Value;

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, Endpoint, ExecutionTarget,
    FieldDescriptor,
};
use crate::routes::dev_containers::{
    DevContainerRefRequest, OpenDevContainerRequest, ReapDevContainersRequest,
    ReopenDevContainerRequest, SyncDevContainerRequest,
};

const ENDPOINT_OPEN: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/open",
};
const ENDPOINT_STATUS: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/status",
};
const ENDPOINT_CLOSE: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/close",
};
const ENDPOINT_REOPEN: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/reopen",
};
const ENDPOINT_SYNC: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/sync",
};
const ENDPOINT_REAP: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/reap",
};

fn to_request<T: Serialize>(endpoint: Endpoint, value: T) -> Result<ActionRequest, ActionError> {
    let body = serde_json::to_value(value)
        .map_err(|error| ActionError::new(format!("serialize dev container request: {error}")))?;
    Ok(ActionRequest {
        method: endpoint.method,
        path: endpoint.path,
        body,
    })
}

fn build_open(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_OPEN,
        OpenDevContainerRequest {
            workspace_id: build::required_string(values, "workspace_id")?,
            expected_revision: build::i64_field(values, "expected_revision")?,
        },
    )
}

fn build_status(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let ref_request = DevContainerRefRequest {
        id: build::string(values, "id"),
        workspace_id: build::string(values, "workspace_id"),
    };
    to_request(ENDPOINT_STATUS, ref_request)
}

fn build_close(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let ref_request = DevContainerRefRequest {
        id: build::string(values, "id"),
        workspace_id: build::string(values, "workspace_id"),
    };
    to_request(ENDPOINT_CLOSE, ref_request)
}

fn build_reopen(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_REOPEN,
        ReopenDevContainerRequest {
            id: build::string(values, "id"),
            workspace_id: build::string(values, "workspace_id"),
            expected_revision: build::i64_field(values, "expected_revision")?,
        },
    )
}

fn build_sync(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_SYNC,
        SyncDevContainerRequest {
            id: build::string(values, "id"),
            workspace_id: build::string(values, "workspace_id"),
            expected_revision: build::i64_field(values, "expected_revision")?,
            apply: build::boolean(values, "apply").unwrap_or(false),
        },
    )
}

fn build_reap(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_REAP,
        ReapDevContainersRequest {
            limit: build::u32_field(values, "limit")?,
        },
    )
}

fn target_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::string(
            "id",
            "Dev environment",
            "Dev-environment record id from dev-env resolve or open; tenant-scoped.",
        )
        .limits(build::string_limits(64)),
        FieldDescriptor::string(
            "workspace_id",
            "Workspace",
            "Workspace id, as an alternative to the dev-environment id; tenant-scoped.",
        )
        .limits(build::string_limits(64)),
    ]
}

fn expected_revision_field() -> FieldDescriptor {
    FieldDescriptor::integer(
        "expected_revision",
        "Expected revision",
        "Refuse with revision_conflict when the workspace is not at this revision.",
        0,
        i64::MAX,
    )
}

fn entry(
    id: &str,
    title: &str,
    description: &str,
    endpoint: Endpoint,
    fields: Vec<FieldDescriptor>,
    builder: ActionBuilder,
) -> ActionEntry {
    ActionEntry::new(
        id,
        ActionGroup::DevEnv,
        title,
        description,
        ExecutionTarget::Workspace,
        ActionBinding::Route {
            method: endpoint.method,
            path: endpoint.path,
        },
        endpoint,
        builder,
    )
    .fields(fields)
    .requires_repo()
}

/// Dev-container catalog entries.
#[allow(clippy::too_many_lines)] // reason: declarative catalog table of action entries; splitting it would scatter the registry.
#[must_use]
pub fn entries() -> Vec<ActionEntry> {
    vec![
        entry(
            "dev_env.open",
            "Open dev container",
            "Create or reuse the workspace's persistent dev container from the resolved \
             coding.dev_env_spec/1 at the current revision. One active container per workspace \
             (24 h idle / 7 days maximum); resources above the deployment ceiling are refused 422 \
             before any Pod exists.",
            ENDPOINT_OPEN,
            vec![
                FieldDescriptor::string(
                    "workspace_id",
                    "Workspace",
                    "Tenant-owned workspace id to open the dev container for.",
                )
                .required()
                .limits(build::string_limits(64)),
                expected_revision_field(),
            ],
            build_open,
        )
        .destructive(),
        entry(
            "dev_env.status",
            "Dev container status",
            "Lifecycle state, image digest, Pod reference/phase and remaining idle/max lifetime.",
            ENDPOINT_STATUS,
            target_fields(),
            build_status,
        ),
        entry(
            "dev_env.close",
            "Close dev container",
            "Delete the dev container Pod and verify its absence; a later open reconstructs from \
             the workspace tree and reports lost in-memory state.",
            ENDPOINT_CLOSE,
            target_fields(),
            build_close,
        )
        .destructive(),
        entry(
            "dev_env.reopen",
            "Reopen dev container",
            "Reconstruct the dev container from the current workspace tree and resolved spec, \
             deleting any previous Pod and reporting lost in-memory state.",
            ENDPOINT_REOPEN,
            vec![
                FieldDescriptor::string(
                    "id",
                    "Dev environment",
                    "Dev-environment record id from dev-env resolve or open.",
                )
                .limits(build::string_limits(64)),
                FieldDescriptor::string(
                    "workspace_id",
                    "Workspace",
                    "Workspace id, as an alternative to the dev-environment id.",
                )
                .limits(build::string_limits(64)),
                expected_revision_field(),
            ],
            build_reopen,
        )
        .destructive(),
        entry(
            "dev_env.sync",
            "Sync dev container",
            "Return the checkout's changed/added/deleted files in the gzip+base64 transport and \
             optionally apply them as one workspace revision with expected_revision. A moved \
             workspace refuses 409; read-only roots are never returned or applied.",
            ENDPOINT_SYNC,
            vec![
                FieldDescriptor::string(
                    "id",
                    "Dev environment",
                    "Dev-environment record id from dev-env resolve or open.",
                )
                .limits(build::string_limits(64)),
                FieldDescriptor::string(
                    "workspace_id",
                    "Workspace",
                    "Workspace id, as an alternative to the dev-environment id.",
                )
                .limits(build::string_limits(64)),
                expected_revision_field(),
                FieldDescriptor::boolean(
                    "apply",
                    "Apply",
                    "Apply the changed files as one workspace revision (atomic; false returns them only).",
                ),
            ],
            build_sync,
        )
        .destructive(),
        entry(
            "dev_env.reap",
            "Reap dev containers",
            "Tear down dev containers past the 24 h idle or 7 days maximum bound and verify Pod \
             absence; failed teardowns stay queued for retry.",
            ENDPOINT_REAP,
            vec![FieldDescriptor::integer(
                "limit",
                "Limit",
                "Maximum containers this call processes (default 50, at most 100).",
                1,
                100,
            )],
            build_reap,
        )
        .destructive(),
    ]
}
