//! Catalog entries for dev-environment definition and resolution (`/api/dev-envs/resolve`).
//!
//! The resolve entry declares the bounded spec fields (`image`, `build`, `toolchains`, `setup`,
//! `services`, `env`, `resources`, `workdir`, `ports`) and the `override`/`reason` pair; its
//! builder emits the flat request body the route accepts.

use serde_json::{Map, Value, json};

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionEntry, ActionGroup, Endpoint, ExecutionTarget, FieldDescriptor, FieldKind,
    FieldLimits,
};
use crate::dev_env::{
    MAX_IMAGE_BYTES, MAX_MANIFEST_BYTES, MAX_OVERRIDE_REASON_BYTES, MAX_PORT, MAX_PORTS,
    MAX_TOOLCHAIN_BYTES, MAX_TOOLCHAINS, MIN_PORT,
};

fn endpoint() -> Endpoint {
    Endpoint {
        method: "POST",
        path: "/api/dev-envs/resolve",
    }
}

fn parse_json_field(values: &Map<String, Value>, key: &str) -> Result<Option<Value>, ActionError> {
    let Some(raw) = build::string(values, key) else {
        return Ok(None);
    };
    let parsed: Value = serde_json::from_str(&raw)
        .map_err(|error| ActionError::field(key, format!("must be valid JSON: {error}")))?;
    Ok(Some(parsed))
}

fn build_resolve(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "workspace_id".to_owned(),
        Value::String(build::required_string(values, "workspace_id")?),
    );
    if let Some(revision) = build::i64_field(values, "revision")? {
        body.insert("revision".to_owned(), json!(revision));
    }
    if let Some(image) = build::string(values, "image") {
        body.insert("image".to_owned(), Value::String(image));
    }
    for key in ["build", "setup", "services", "env", "resources", "gates"] {
        if let Some(parsed) = parse_json_field(values, key)? {
            body.insert(key.to_owned(), parsed);
        }
    }
    if let Some(workdir) = build::string(values, "workdir") {
        body.insert("workdir".to_owned(), Value::String(workdir));
    }
    let toolchains = build::string_list(values, "toolchains");
    if !toolchains.is_empty() {
        body.insert("toolchains".to_owned(), json!(toolchains));
    }
    let ports = build::typed_list::<u16>(values, "ports")?;
    if !ports.is_empty() {
        body.insert("ports".to_owned(), json!(ports));
    }
    if let Some(override_enabled) = build::boolean(values, "override") {
        body.insert("override".to_owned(), Value::Bool(override_enabled));
    }
    if let Some(reason) = build::string(values, "reason") {
        body.insert("reason".to_owned(), Value::String(reason));
    }
    if let Some(retry) = build::boolean(values, "retry") {
        body.insert("retry".to_owned(), Value::Bool(retry));
    }
    Ok(ActionRequest {
        method: "POST",
        path: "/api/dev-envs/resolve",
        body: Value::Object(body),
    })
}

fn resolve_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::string(
            "workspace_id",
            "Workspace",
            "Tenant-owned workspace id to resolve the dev environment for.",
        )
        .required()
        .limits(build::string_limits(64)),
        FieldDescriptor::integer(
            "revision",
            "Revision pin",
            "Optional workspace revision to resolve at; omitted reads the current revision.",
            0,
            i64::MAX,
        ),
        FieldDescriptor::string(
            "image",
            "Image",
            "Allowlisted image reference pinned by digest (name@sha256:<64 hex>); with build, the allowlisted base image.",
        )
        .limits(build::string_limits(MAX_IMAGE_BYTES)),
        FieldDescriptor::text(
            "build",
            "Build",
            "Optional Containerfile build as a JSON object {containerfile, context?, args?[]}.",
        )
        .limits(build::string_limits(MAX_MANIFEST_BYTES)),
        FieldDescriptor::list(
            "toolchains",
            "Toolchains",
            "Toolchain names declared for doctor/display.",
        )
        .limits(FieldLimits {
            max_items: Some(MAX_TOOLCHAINS),
            max_length: Some(MAX_TOOLCHAIN_BYTES),
            ..FieldLimits::default()
        }),
        FieldDescriptor::text(
            "setup",
            "Setup commands",
            "Setup commands as a JSON array [{argv, cwd?, timeout?}]; at most 20 commands.",
        )
        .limits(build::string_limits(MAX_MANIFEST_BYTES)),
        FieldDescriptor::text(
            "services",
            "Services",
            "Loopback services as a JSON array [{name, argv, port?, ready_path?, env_names?, max_lifetime?}]; at most 8.",
        )
        .limits(build::string_limits(MAX_MANIFEST_BYTES)),
        FieldDescriptor::text(
            "gates",
            "Fast gates",
            "Repository-declared fast-gate recipes as a JSON object {fast: [{name, argv, cwd?, timeout?}]}; at most 16; advisory, never the CI verdict.",
        )
        .limits(build::string_limits(MAX_MANIFEST_BYTES)),
        FieldDescriptor::text(
            "env",
            "Environment",
            "Non-secret environment entries as a JSON array [{name, value}]; at most 32; secret-shaped names are refused.",
        )
        .limits(build::string_limits(MAX_MANIFEST_BYTES)),
        FieldDescriptor::text(
            "resources",
            "Resources",
            "Resource bounds as a JSON object {cpu, memory_mi, disk_gi} within deployment bounds.",
        )
        .limits(build::string_limits(MAX_MANIFEST_BYTES)),
        FieldDescriptor::path(
            "workdir",
            "Work directory",
            "Workspace-relative working directory; omitted or \".\" means the root.",
        )
        .limits(build::string_limits(512)),
        FieldDescriptor::new(
            "ports",
            "Ports",
            "Exposed loopback ports (1024..=65535, never 8000); at most 8.",
            FieldKind::List,
        )
        .item_kind(FieldKind::Integer)
        .limits(FieldLimits {
            min: Some(i64::from(MIN_PORT)),
            max: Some(i64::from(MAX_PORT)),
            max_items: Some(MAX_PORTS),
            ..FieldLimits::default()
        }),
        FieldDescriptor::boolean(
            "override",
            "Override manifest",
            "Replace a repository .coding/dev-env.json manifest with this caller definition; requires reason.",
        ),
        FieldDescriptor::string(
            "reason",
            "Override reason",
            "Why the caller definition replaces the repository manifest (at most 1000 bytes).",
        )
        .limits(build::string_limits(MAX_OVERRIDE_REASON_BYTES)),
        FieldDescriptor::boolean(
            "retry",
            "Retry build",
            "Explicitly retry a failed Containerfile image build for this content, bypassing the \
             automatic retry cap and cooldown for one fresh attempt.",
        ),
    ]
}

/// Dev-environment catalog entries.
#[must_use]
pub fn entries() -> Vec<ActionEntry> {
    let entry = ActionEntry::new(
        "dev_env.resolve",
        ActionGroup::DevEnv,
        "Resolve dev environment",
        "Resolve coding.dev_env_spec/1 for a workspace from the repository .coding/dev-env.json \
         manifest, a caller-supplied definition, or ecosystem detection. Invalid, over-cap, \
         unallowlisted or undefined input is refused before any builder Pod or dev container \
         exists.",
        ExecutionTarget::Workspace,
        ActionBinding::Route {
            method: "POST",
            path: "/api/dev-envs/resolve",
        },
        endpoint(),
        build_resolve,
    )
    .fields(resolve_fields())
    .requires_repo();
    vec![entry]
}
