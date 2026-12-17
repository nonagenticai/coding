//! Catalog entries for quality scoring, history and trends.

use serde_json::{Map, Value, json};

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, Endpoint, ExecutionTarget,
    FieldDescriptor,
};

fn endpoint(path: &'static str) -> Endpoint {
    Endpoint {
        method: "POST",
        path,
    }
}

fn entry(
    id: &str,
    title: &str,
    description: &str,
    path: &'static str,
    fields: Vec<FieldDescriptor>,
    builder: ActionBuilder,
) -> ActionEntry {
    ActionEntry::new(
        id,
        ActionGroup::Quality,
        title,
        description,
        ExecutionTarget::Workspace,
        ActionBinding::Route {
            method: "POST",
            path,
        },
        endpoint(path),
        builder,
    )
    .fields(fields)
    .requires_repo()
}

fn required_string(values: &Map<String, Value>, key: &str) -> Result<String, ActionError> {
    build::required_string(values, key)
}

fn insert_opt_str(out: &mut Map<String, Value>, values: &Map<String, Value>, key: &str) {
    if let Some(value) = build::string(values, key) {
        out.insert(key.to_owned(), Value::String(value));
    }
}

fn insert_opt_i64(
    out: &mut Map<String, Value>,
    values: &Map<String, Value>,
    key: &str,
) -> Result<(), ActionError> {
    if let Some(value) = build::i64_field(values, key)? {
        out.insert(key.to_owned(), json!(value));
    }
    Ok(())
}

fn finish(path: &'static str, body: Map<String, Value>) -> ActionRequest {
    ActionRequest {
        method: "POST",
        path,
        body: Value::Object(body),
    }
}

fn build_check(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "workspace_id".to_owned(),
        Value::String(required_string(values, "workspace_id")?),
    );
    for key in [
        "weight_lint",
        "weight_complexity",
        "weight_duplication",
        "weight_coverage",
    ] {
        insert_opt_i64(&mut body, values, key)?;
    }
    for key in ["analyze_job_id", "lint_job_id", "coverage_job_id"] {
        insert_opt_str(&mut body, values, key);
    }
    Ok(finish("/api/quality/check", body))
}

fn history_body(values: &Map<String, Value>) -> Result<Map<String, Value>, ActionError> {
    let mut body = Map::new();
    body.insert(
        "workspace_id".to_owned(),
        Value::String(required_string(values, "workspace_id")?),
    );
    if let Some(limit) = build::u32_field(values, "limit")? {
        body.insert("limit".to_owned(), json!(limit));
    }
    Ok(body)
}

fn build_history(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let body = history_body(values)?;
    Ok(finish("/api/quality/history", body))
}

fn build_trends(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let body = history_body(values)?;
    Ok(finish("/api/quality/trends", body))
}

fn weight_field(name: &'static str, title: &'static str, default: i64) -> FieldDescriptor {
    FieldDescriptor::integer(name, title, "Relative integer weight 0..=1000.", 0, 1_000)
        .default_value(json!(default))
}

/// Quality entries.
#[must_use]
pub fn entries() -> Vec<ActionEntry> {
    vec![
        entry(
            "quality.check",
            "Quality check",
            "Evaluate weighted lint/complexity/duplication/coverage signals, persist the score and return its trend; missing signals are excluded and reported.",
            "/api/quality/check",
            vec![
                FieldDescriptor::string("workspace_id", "Workspace id", "Workspace UUID.")
                    .required(),
                weight_field("weight_lint", "Lint weight", 30),
                weight_field("weight_complexity", "Complexity weight", 25),
                weight_field("weight_duplication", "Duplication weight", 25),
                weight_field("weight_coverage", "Coverage weight", 20),
                FieldDescriptor::string(
                    "analyze_job_id",
                    "Analyze job id",
                    "Pin analyze job for lint signal.",
                ),
                FieldDescriptor::string(
                    "lint_job_id",
                    "Lint job id",
                    "Pin lint job for lint signal.",
                ),
                FieldDescriptor::string(
                    "coverage_job_id",
                    "Coverage job id",
                    "Pin test job for coverage signal.",
                ),
            ],
            build_check,
        ),
        entry(
            "quality.history",
            "Quality history",
            "List persisted quality scores newest first.",
            "/api/quality/history",
            vec![
                FieldDescriptor::string("workspace_id", "Workspace id", "Workspace UUID.")
                    .required(),
                FieldDescriptor::integer("limit", "Limit", "Max scores 1..=200.", 1, 200)
                    .default_value(json!(50)),
            ],
            build_history,
        ),
        entry(
            "quality.trends",
            "Quality trends",
            "Return chronological quality score points and the first-to-last direction.",
            "/api/quality/trends",
            vec![
                FieldDescriptor::string("workspace_id", "Workspace id", "Workspace UUID.")
                    .required(),
                FieldDescriptor::integer("limit", "Limit", "Max points 1..=200.", 1, 200)
                    .default_value(json!(50)),
            ],
            build_trends,
        ),
    ]
}
