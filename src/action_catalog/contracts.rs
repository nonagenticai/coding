//! Catalog entries for contract scanning: one `contract` job entry per mode, plus the typed
//! `POST /api/contracts/scan` route entry and the `POST /api/contracts/capabilities` meta entry.

use serde_json::{Map, Value, json};

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionEntry, ActionGroup, Endpoint, ExecutionTarget, FieldDescriptor, FieldKind,
    FieldLimits,
};
use crate::contracts::{ContractMode, ContractSpec, validate_spec};
use crate::domain::JobKind;

const JOB_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/jobs",
};
const MODES: &[&str] = &["check", "dead_surface", "flow", "graphql"];

fn source() -> FieldDescriptor {
    FieldDescriptor::source(
        "source",
        "Source",
        "Where the code comes from: a workspace {kind:\"workspace\", id}, an uploaded archive \
         {kind:\"upload\", id}, a git clone {kind:\"git\", url, ref} or inline files.",
    )
    .required()
}

fn mode_field(mode: ContractMode) -> FieldDescriptor {
    FieldDescriptor::choice(
        "mode",
        "Mode",
        "Which contract family to evaluate: check, dead_surface, flow or graphql.",
        MODES,
    )
    .default_value(json!(mode.as_str()))
}

fn paths_field() -> FieldDescriptor {
    FieldDescriptor::list(
        "paths",
        "Paths",
        "Relative source paths the contract covers; empty means the whole tree (at most 100).",
    )
    .item_kind(FieldKind::Path)
    .limits(FieldLimits {
        max_items: Some(100),
        max_length: Some(512),
        ..FieldLimits::default()
    })
}

fn timeout_seconds() -> FieldDescriptor {
    FieldDescriptor::integer(
        "timeout_seconds",
        "Timeout (seconds)",
        "Job timeout in seconds, 1..=86400.",
        1,
        86_400,
    )
    .default_value(json!(900))
}

fn idempotency_key() -> FieldDescriptor {
    FieldDescriptor::string(
        "idempotency_key",
        "Idempotency key",
        "Replay with the same key returns the original job for this tenant.",
    )
}

fn fields(mode: ContractMode) -> Vec<FieldDescriptor> {
    vec![
        source(),
        mode_field(mode),
        paths_field(),
        timeout_seconds(),
        idempotency_key(),
    ]
}

fn build_mode(
    mode: ContractMode,
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    if let Some(requested) = build::string(values, "mode")
        && requested != mode.as_str()
    {
        return Err(ActionError::field("mode", {
            let mode = mode.as_str();
            format!("must match action contract.{mode}")
        }));
    }
    let paths = build::string_list(values, "paths");
    validate_spec(&ContractSpec {
        mode,
        paths: paths.clone(),
    })
    .map_err(|message| ActionError::field("paths", message))?;
    build::job_request(JobKind::Contract, values, |input| {
        input.contract = Some(ContractSpec { mode, paths });
        Ok(())
    })
}

fn build_check(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_mode(ContractMode::Check, values)
}

fn build_dead_surface(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_mode(ContractMode::DeadSurface, values)
}

fn build_flow(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_mode(ContractMode::Flow, values)
}

fn build_graphql(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_mode(ContractMode::Graphql, values)
}

fn entry(
    mode: ContractMode,
    title: &str,
    description: &str,
    builder: fn(&Map<String, Value>) -> Result<ActionRequest, ActionError>,
) -> ActionEntry {
    ActionEntry::new(
        {
            let mode = mode.as_str();
            format!("contract.{mode}")
        },
        ActionGroup::Contracts,
        title,
        description,
        ExecutionTarget::Job,
        ActionBinding::Job(JobKind::Contract),
        JOB_ENDPOINT,
        builder,
    )
    .fields(fields(mode))
    .requires_source()
}

const SCAN_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/contracts/scan",
};
const CAPABILITIES_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/contracts/capabilities",
};

fn build_scan(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let raw_mode = build::required_string(values, "mode")?;
    let mode = ContractMode::from_str_value(&raw_mode).ok_or_else(|| {
        ActionError::field("mode", "must be check, dead_surface, flow or graphql")
    })?;
    let paths = build::string_list(values, "paths");
    validate_spec(&ContractSpec {
        mode,
        paths: paths.clone(),
    })
    .map_err(|message| ActionError::field("paths", message))?;
    let mut body = Map::new();
    if let Some(source) = build::source_field(values, "source")? {
        body.insert(
            "source".to_owned(),
            serde_json::to_value(source)
                .map_err(|error| ActionError::field("source", error.to_string()))?,
        );
    }
    body.insert("mode".to_owned(), json!(mode.as_str()));
    if !paths.is_empty() {
        body.insert("paths".to_owned(), json!(paths));
    }
    if let Some(timeout) = build::u32_field(values, "timeout_seconds")? {
        body.insert("timeout_seconds".to_owned(), json!(timeout));
    }
    if let Some(key) = build::string(values, "idempotency_key") {
        body.insert("idempotency_key".to_owned(), json!(key));
    }
    Ok(ActionRequest {
        method: SCAN_ENDPOINT.method,
        path: SCAN_ENDPOINT.path,
        body: Value::Object(body),
    })
}

#[allow(clippy::unnecessary_wraps)] // reason: ActionBuilder entries share a fallible signature.
fn build_capabilities(_values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    Ok(ActionRequest {
        method: CAPABILITIES_ENDPOINT.method,
        path: CAPABILITIES_ENDPOINT.path,
        body: json!({}),
    })
}

fn route_entry(
    id: &str,
    title: &str,
    description: &str,
    target: ExecutionTarget,
    endpoint: Endpoint,
    fields: Vec<FieldDescriptor>,
    builder: fn(&Map<String, Value>) -> Result<ActionRequest, ActionError>,
) -> ActionEntry {
    ActionEntry::new(
        id,
        ActionGroup::Contracts,
        title,
        description,
        target,
        ActionBinding::Route {
            method: endpoint.method,
            path: endpoint.path,
        },
        endpoint,
        builder,
    )
    .fields(fields)
}

/// Contract-scanning entries: one per [`ContractMode`] plus the typed scan and capabilities
/// routes.
#[must_use]
pub fn entries() -> Vec<ActionEntry> {
    vec![
        entry(
            ContractMode::Check,
            "API contract check",
            "Compares Python and TS/JS/Svelte client calls against FastAPI routes, Pydantic \
             models and OpenAPI specs: route path, method, request fields, response fields, \
             query parameters and status codes. Dynamic paths and parse errors are reported \
             honestly, never read as a clean pass. Output schema coding.contracts/1.",
            build_check,
        ),
        entry(
            ContractMode::DeadSurface,
            "Dead surface scan",
            "Reconciles declared routes (manifests, OpenAPI specs or FastAPI markers) against \
             Python, frontend and GraphQL-resolver consumers and the provenance-only supergraph. \
             Reports consumed, allowlisted, dead and supergraph-only routes, enforces allowlist \
             reasons and compares a non-mutating ratchet against the committed baseline.",
            build_dead_surface,
        ),
        entry(
            ContractMode::Flow,
            "Data-flow contract check",
            "Checks declared producer/consumer model edges (contracts/flow.json) for missing \
             fields, dropped required fields and incompatible type annotations. Output schema \
             coding.contracts/1.",
            build_flow,
        ),
        entry(
            ContractMode::Graphql,
            "GraphQL contract check",
            "Parses GraphQL operation documents (gql tagged templates and .graphql files) and \
             validates them against the SDL schema or federated supergraph: unknown fields and \
             arguments, missing required arguments, variable type positions and parse errors. \
             Output schema coding.contracts/1.",
            build_graphql,
        ),
        route_entry(
            "contract.scan",
            "Contract scan job",
            "Submit a contract job through POST /api/contracts/scan with the mode, source, \
             paths, timeout and optional idempotency key; returns the queued job id and status. \
             The job result carries the coding.contracts/1 report.",
            ExecutionTarget::Job,
            SCAN_ENDPOINT,
            vec![
                source(),
                FieldDescriptor::choice(
                    "mode",
                    "Mode",
                    "Which contract family to evaluate: check, dead_surface, flow or graphql.",
                    MODES,
                )
                .required(),
                paths_field(),
                timeout_seconds(),
                idempotency_key(),
            ],
            build_scan,
        )
        .requires_source(),
        route_entry(
            "contract.capabilities",
            "Contract scan capabilities",
            "Report the supported contract modes (check, dead_surface, flow, graphql), the \
             coding.contracts/1 output schema and the input expectations of \
             POST /api/contracts/scan.",
            ExecutionTarget::Workspace,
            CAPABILITIES_ENDPOINT,
            Vec::new(),
            build_capabilities,
        ),
    ]
}
