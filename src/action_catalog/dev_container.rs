//! Catalog entries for the workspace-bound persistent dev container (`/api/dev-envs/*`).
//!
//! Every entry binds a static-path `POST` route and builds the request body from the typed
//! route structs: `open`, `status`, `close`, `reopen`, `sync`, `reap`, `exec`, `exec/cancel`,
//! background commands and loopback services.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, Endpoint, ExecutionTarget,
    FieldDescriptor,
};
use crate::routes::dev_containers::{
    CancelDevExecRequest, DevCommandLogRequest, DevCommandStopRequest, DevContainerRefRequest,
    DevServiceLogRequest, DevServiceStopRequest, ExecDevContainerRequest, ExecServicesRequest,
    OpenDevContainerRequest, ProbeDevServiceRequest, ReapDevContainersRequest,
    ReopenDevContainerRequest, StartDevCommandRequest, StartDevServicesRequest,
    SyncDevContainerRequest,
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
const ENDPOINT_EXEC: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/exec",
};
const ENDPOINT_EXEC_CANCEL: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/exec/cancel",
};
const ENDPOINT_COMMAND_START: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/commands",
};
const ENDPOINT_COMMAND_LIST: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/commands/list",
};
const ENDPOINT_COMMAND_LOG: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/commands/log",
};
const ENDPOINT_COMMAND_STOP: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/commands/stop",
};
const ENDPOINT_SERVICE_START: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/services",
};
const ENDPOINT_SERVICE_LIST: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/services/list",
};
const ENDPOINT_SERVICE_LOG: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/services/log",
};
const ENDPOINT_SERVICE_STOP: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/services/stop",
};
const ENDPOINT_SERVICE_PROBE: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/services/probe",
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

fn retry_field() -> FieldDescriptor {
    FieldDescriptor::boolean(
        "retry",
        "Retry build",
        "Explicitly retry a failed Containerfile image build for this content, bypassing the \
         automatic retry cap and cooldown for one fresh attempt.",
    )
}

fn build_open(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_OPEN,
        OpenDevContainerRequest {
            workspace_id: build::required_string(values, "workspace_id")?,
            expected_revision: build::i64_field(values, "expected_revision")?,
            retry: build::boolean(values, "retry").unwrap_or(false),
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
            retry: build::boolean(values, "retry").unwrap_or(false),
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

fn env_field(
    values: &serde_json::Map<String, Value>,
) -> Result<Option<BTreeMap<String, String>>, ActionError> {
    let Some(raw) = build::string(values, "env") else {
        return Ok(None);
    };
    serde_json::from_str::<BTreeMap<String, String>>(&raw)
        .map(Some)
        .map_err(|error| {
            ActionError::field(
                "env",
                format!("must be a JSON object of string values: {error}"),
            )
        })
}

fn services_field(
    values: &serde_json::Map<String, Value>,
) -> Result<Option<ExecServicesRequest>, ActionError> {
    let Some(raw) = build::string(values, "services") else {
        return Ok(None);
    };
    serde_json::from_str::<ExecServicesRequest>(&raw)
        .map(Some)
        .map_err(|error| {
            ActionError::field(
                "services",
                format!("must be a JSON object {{\"postgres\": bool, \"redis\": bool}}: {error}"),
            )
        })
}

fn port_field(
    values: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<u16>, ActionError> {
    let Some(raw) = build::u32_field(values, key)? else {
        return Ok(None);
    };
    u16::try_from(raw)
        .map(Some)
        .map_err(|_| ActionError::field(key, "must be between 0 and 65535"))
}

fn optional_string_list(values: &serde_json::Map<String, Value>, key: &str) -> Option<Vec<String>> {
    values.get(key).map(|_| build::string_list(values, key))
}

fn build_exec(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_EXEC,
        ExecDevContainerRequest {
            id: build::string(values, "id"),
            workspace_id: build::string(values, "workspace_id"),
            command: build::string(values, "command"),
            argv: optional_string_list(values, "argv"),
            cwd: build::string(values, "cwd"),
            env: env_field(values)?,
            timeout_seconds: build::u32_field(values, "timeout_seconds")?,
            exec_id: build::string(values, "exec_id"),
            services: services_field(values)?,
        },
    )
}

fn build_exec_cancel(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_EXEC_CANCEL,
        CancelDevExecRequest {
            id: build::string(values, "id"),
            workspace_id: build::string(values, "workspace_id"),
            exec_id: build::required_string(values, "exec_id")?,
        },
    )
}

fn build_command_start(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_COMMAND_START,
        StartDevCommandRequest {
            id: build::string(values, "id"),
            workspace_id: build::string(values, "workspace_id"),
            command: build::string(values, "command"),
            argv: optional_string_list(values, "argv"),
            cwd: build::string(values, "cwd"),
            env: env_field(values)?,
            services: services_field(values)?,
        },
    )
}

fn build_ref(
    values: &serde_json::Map<String, Value>,
    endpoint: Endpoint,
) -> Result<ActionRequest, ActionError> {
    to_request(
        endpoint,
        DevContainerRefRequest {
            id: build::string(values, "id"),
            workspace_id: build::string(values, "workspace_id"),
        },
    )
}

fn build_command_list(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    build_ref(values, ENDPOINT_COMMAND_LIST)
}

fn build_service_list(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    build_ref(values, ENDPOINT_SERVICE_LIST)
}

fn build_command_log(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_COMMAND_LOG,
        DevCommandLogRequest {
            id: build::string(values, "id"),
            workspace_id: build::string(values, "workspace_id"),
            command_id: build::required_string(values, "command_id")?,
            tail_bytes: build::u32_field(values, "tail_bytes")?,
        },
    )
}

fn build_command_stop(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_COMMAND_STOP,
        DevCommandStopRequest {
            id: build::string(values, "id"),
            workspace_id: build::string(values, "workspace_id"),
            command_id: build::required_string(values, "command_id")?,
        },
    )
}

fn build_service_start(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_SERVICE_START,
        StartDevServicesRequest {
            id: build::string(values, "id"),
            workspace_id: build::string(values, "workspace_id"),
            names: optional_string_list(values, "names"),
            ready_timeout_seconds: build::u32_field(values, "ready_timeout_seconds")?,
            max_lifetime_seconds: build::u32_field(values, "max_lifetime_seconds")?,
        },
    )
}

fn build_service_log(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_SERVICE_LOG,
        DevServiceLogRequest {
            id: build::string(values, "id"),
            workspace_id: build::string(values, "workspace_id"),
            name: build::required_string(values, "name")?,
            tail_bytes: build::u32_field(values, "tail_bytes")?,
        },
    )
}

fn build_service_stop(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_SERVICE_STOP,
        DevServiceStopRequest {
            id: build::string(values, "id"),
            workspace_id: build::string(values, "workspace_id"),
            name: build::required_string(values, "name")?,
        },
    )
}

fn build_service_probe(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_SERVICE_PROBE,
        ProbeDevServiceRequest {
            id: build::string(values, "id"),
            workspace_id: build::string(values, "workspace_id"),
            name: build::string(values, "name"),
            port: port_field(values, "port")?,
            path: build::string(values, "path"),
            timeout_seconds: build::u32_field(values, "timeout_seconds")?,
        },
    )
}

fn command_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::text(
            "command",
            "Shell command",
            "Shell command run as /bin/bash -lc <command> inside the dev container; mutually exclusive with argv.",
        )
        .limits(build::string_limits(65_536)),
        FieldDescriptor::list(
            "argv",
            "Direct argv",
            "Direct argv run without a shell inside the dev container; mutually exclusive with command.",
        ),
        FieldDescriptor::string(
            "cwd",
            "Working directory",
            "Relative directory inside the workspace; omitted means the spec workdir.",
        )
        .limits(build::string_limits(512)),
        FieldDescriptor::text(
            "env",
            "Env additions",
            "JSON object of bounded non-secret env additions ({KEY: value}); secret-shaped names are refused.",
        ),
        FieldDescriptor::text(
            "services",
            "Built-in services",
            "JSON object {\"postgres\": bool, \"redis\": bool}; DSNs are exported to the child only.",
        ),
    ]
}

fn command_id_field() -> FieldDescriptor {
    FieldDescriptor::string(
        "command_id",
        "Command",
        "Background command id (cmd-1, ...).",
    )
    .required()
    .limits(build::string_limits(64))
}

fn service_name_field(required: bool) -> FieldDescriptor {
    let field =
        FieldDescriptor::string("name", "Service", "Service name (built-in or spec label).")
            .limits(build::string_limits(64));
    if required { field.required() } else { field }
}

fn tail_bytes_field() -> FieldDescriptor {
    FieldDescriptor::integer(
        "tail_bytes",
        "Tail bytes",
        "Bounded log tail size in bytes (default 32768, at most 65536).",
        1,
        65_536,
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
                retry_field(),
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
                retry_field(),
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
        entry(
            "dev_env.exec",
            "Execute in dev container",
            "Run a shell command (/bin/bash -lc) or direct argv inside the workspace dev container \
             with cwd, bounded non-secret env, timeout and optional built-in postgres/redis DSNs; \
             returns coding.dev_exec/1 with exit code, signal, duration and bounded output tails.",
            ENDPOINT_EXEC,
            {
                let mut fields = target_fields();
                fields.extend(command_fields());
                fields.push(FieldDescriptor::integer(
                    "timeout_seconds",
                    "Timeout",
                    "Timeout in seconds (default 120, at most 86400).",
                    1,
                    86_400,
                ));
                fields.push(
                    FieldDescriptor::string(
                        "exec_id",
                        "Execution id",
                        "Caller-chosen cancellation token ([A-Za-z0-9._-]{1,64}); generated when omitted.",
                    )
                    .limits(build::string_limits(64)),
                );
                fields
            },
            build_exec,
        )
        .destructive(),
        entry(
            "dev_env.exec_cancel",
            "Cancel dev-container exec",
            "Cancel a running foreground exec by execution id: kills its process group without \
             destroying the dev container.",
            ENDPOINT_EXEC_CANCEL,
            {
                let mut fields = target_fields();
                fields.push(
                    FieldDescriptor::string("exec_id", "Execution id", "Execution id of the running command.")
                        .required()
                        .limits(build::string_limits(64)),
                );
                fields
            },
            build_exec_cancel,
        )
        .destructive(),
        entry(
            "dev_env.command_start",
            "Start background command",
            "Start a shell command or direct argv in the background inside the dev container; \
             logs stay readable after exit and the process group is stopped by stop or container close.",
            ENDPOINT_COMMAND_START,
            {
                let mut fields = target_fields();
                fields.extend(command_fields());
                fields
            },
            build_command_start,
        )
        .destructive(),
        entry(
            "dev_env.command_list",
            "List background commands",
            "List background commands started in the dev container with refreshed state.",
            ENDPOINT_COMMAND_LIST,
            target_fields(),
            build_command_list,
        ),
        entry(
            "dev_env.command_log",
            "Background command log tail",
            "Read a bounded tail of one background command's combined log; readable after exit.",
            ENDPOINT_COMMAND_LOG,
            {
                let mut fields = target_fields();
                fields.push(command_id_field());
                fields.push(tail_bytes_field());
                fields
            },
            build_command_log,
        ),
        entry(
            "dev_env.command_stop",
            "Stop background command",
            "Stop one background command's process group and report whether the group ended.",
            ENDPOINT_COMMAND_STOP,
            {
                let mut fields = target_fields();
                fields.push(command_id_field());
                fields
            },
            build_command_stop,
        )
        .destructive(),
        entry(
            "dev_env.service_start",
            "Start dev-container services",
            "Start the resolved spec's loopback services (at most 8; ports 1024-65535, never 8000); \
             a service bound beyond loopback is reported not_loopback and stopped.",
            ENDPOINT_SERVICE_START,
            {
                let mut fields = target_fields();
                fields.push(FieldDescriptor::list(
                    "names",
                    "Service names",
                    "Service names to start; omitted starts every custom service declared in the spec.",
                ));
                fields.push(FieldDescriptor::integer(
                    "ready_timeout_seconds",
                    "Ready timeout",
                    "Readiness timeout in seconds (default 30, at most 120).",
                    1,
                    120,
                ));
                fields.push(FieldDescriptor::integer(
                    "max_lifetime_seconds",
                    "Max lifetime",
                    "Lifetime ceiling override in seconds (default from the spec, at most 14400).",
                    1,
                    14_400,
                ));
                fields
            },
            build_service_start,
        )
        .destructive(),
        entry(
            "dev_env.service_list",
            "List dev-container services",
            "List services managed in the dev container, refreshing active runs and enforcing lifetimes.",
            ENDPOINT_SERVICE_LIST,
            target_fields(),
            build_service_list,
        ),
        entry(
            "dev_env.service_log",
            "Service log tail",
            "Read a bounded tail of one service's combined log.",
            ENDPOINT_SERVICE_LOG,
            {
                let mut fields = target_fields();
                fields.push(service_name_field(true));
                fields.push(tail_bytes_field());
                fields
            },
            build_service_log,
        ),
        entry(
            "dev_env.service_stop",
            "Stop dev-container service",
            "Stop one service's process group and report whether the group ended.",
            ENDPOINT_SERVICE_STOP,
            {
                let mut fields = target_fields();
                fields.push(service_name_field(true));
                fields
            },
            build_service_stop,
        )
        .destructive(),
        entry(
            "dev_env.service_probe",
            "Probe dev-container service",
            "HTTP GET a loopback port inside the dev container and return the bounded body.",
            ENDPOINT_SERVICE_PROBE,
            {
                let mut fields = target_fields();
                fields.push(service_name_field(false));
                fields.push(FieldDescriptor::integer(
                    "port",
                    "Port",
                    "Explicit loopback port (1024..=65535, never 8000).",
                    1024,
                    65_535,
                ));
                fields.push(
                    FieldDescriptor::string("path", "Path", "HTTP path to request (default /).")
                        .limits(build::string_limits(512)),
                );
                fields.push(FieldDescriptor::integer(
                    "timeout_seconds",
                    "Timeout",
                    "Probe timeout in seconds (default 10, at most 60).",
                    1,
                    60,
                ));
                fields
            },
            build_service_probe,
        ),
    ]
}
