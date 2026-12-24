//! Catalog entries for the CI bridge and fast-gate recipes (U13).
//!
//! `dev_env.gates` runs the repository-declared `gates.fast[]` recipes inside the workspace dev
//! container and returns an advisory `coding.gate_run/1` document (`fast: true`, never the CI
//! verdict). CI facts themselves stay on the existing `github.gateway.*` and `job.ci_wait`
//! entries.

use serde_json::Value;

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionEntry, ActionGroup, Endpoint, ExecutionTarget, FieldDescriptor,
};
use crate::ci_bridge::RunGatesRequest;
use crate::dev_env::MAX_GATE_NAME_BYTES;

const ENDPOINT_GATES: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dev-envs/gates",
};

fn build_run_gates(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = RunGatesRequest {
        id: build::string(values, "id"),
        workspace_id: build::string(values, "workspace_id"),
        name: build::string(values, "name"),
    };
    let body = serde_json::to_value(request)
        .map_err(|error| ActionError::new(format!("serialize gate run request: {error}")))?;
    Ok(ActionRequest {
        method: ENDPOINT_GATES.method,
        path: ENDPOINT_GATES.path,
        body,
    })
}

/// CI-bridge catalog entries.
#[must_use]
pub fn entries() -> Vec<ActionEntry> {
    vec![
        ActionEntry::new(
            "dev_env.gates",
            ActionGroup::DevEnv,
            "Run fast gates",
            "Run one or all repository-declared gates.fast[] recipes inside the workspace dev \
             container and return an advisory coding.gate_run/1 document (fast: true). These are \
             feedback, never the GitHub CI verdict; read CI facts through github.gateway.* and \
             job.ci_wait.",
            ExecutionTarget::Workspace,
            ActionBinding::Route {
                method: ENDPOINT_GATES.method,
                path: ENDPOINT_GATES.path,
            },
            ENDPOINT_GATES,
            build_run_gates,
        )
        .fields(vec![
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
            FieldDescriptor::string(
                "name",
                "Gate name",
                "Run only the recipe with this name; omitted runs every declared fast gate.",
            )
            .limits(build::string_limits(MAX_GATE_NAME_BYTES)),
        ])
        .requires_repo(),
    ]
}
