//! Catalog entries for test discovery, execution, suites, history, selection, parsing and
//! recommendations.

use serde_json::{Map, Value, json};

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, Endpoint, ExecutionTarget,
    FieldDescriptor, FieldKind, FieldLimits,
};
use crate::domain::JobKind;
use crate::routes::testing::engine::history::RecordCase;

const MAX_BATCH_FILTERS: usize = 16;
const MAX_RECORD_CASES: usize = 500;
const MAX_SUITE_NAME_BYTES: usize = 200;
const MAX_LABEL_BYTES: usize = 200;
const MAX_CASE_NAME_BYTES: usize = 500;
const MAX_CASE_DURATION_MS: i64 = 604_800_000;

const PROFILES: &[&str] = &["rust", "python", "js", "go", "c", "java", "csharp"];
const STEP_KINDS: &[&str] = &["test", "check", "lint", "build"];
const REPORT_FORMATS: &[&str] = &["junit", "trx", "go_test_json"];
const COVERAGE_FORMATS: &[&str] = &[
    "lcov",
    "pytest_json",
    "llvm_cov_json",
    "go_coverprofile",
    "istanbul_json",
    "jacoco",
    "cobertura",
    "gcovr",
];

fn endpoint(path: &'static str) -> Endpoint {
    Endpoint {
        method: "POST",
        path,
    }
}

fn route_entry(
    id: &str,
    title: &str,
    description: &str,
    path: &'static str,
    fields: Vec<FieldDescriptor>,
    builder: ActionBuilder,
) -> ActionEntry {
    ActionEntry::new(
        id,
        ActionGroup::Testing,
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

#[allow(clippy::too_many_lines)] // reason: one closed field table for the three test job routes.
fn test_job_fields(force: Option<&str>) -> Vec<FieldDescriptor> {
    let mut fields = vec![
        FieldDescriptor::source(
            "source",
            "Source",
            "Where the code comes from: a workspace {kind:\"workspace\", id}, uploaded archive, git clone or inline files.",
        )
        .required(),
        FieldDescriptor::choice(
            "profile",
            "Profile",
            "Toolchain family; omitted detects from the source tree.",
            PROFILES,
        )
        .default_value(json!("rust")),
        FieldDescriptor::integer(
            "timeout_seconds",
            "Timeout (seconds)",
            "Job timeout in seconds, 1..=86400.",
            1,
            86_400,
        )
        .default_value(json!(900)),
        FieldDescriptor::string(
            "idempotency_key",
            "Idempotency key",
            "Replay with the same key returns the original job for this tenant.",
        ),
        FieldDescriptor::boolean(
            "skip_doc_tests",
            "Skip doc tests",
            "Rust test only: omit the doctest step.",
        ),
    ];
    match force {
        Some("coverage") => {
            fields.push(
                FieldDescriptor::boolean(
                    "coverage",
                    "Coverage",
                    "Forced on by this route: compute a coverage report into result.coverage.",
                )
                .default_value(json!(true)),
            );
            fields.push(FieldDescriptor::string(
                "test_filter",
                "Test filter",
                "Restrict test to matching tests (nextest -E, pytest -k, ...).",
            ));
            fields.push(FieldDescriptor::boolean(
                "race",
                "Race detector",
                "Go test only: run go test with -race.",
            ));
            fields.push(FieldDescriptor::list(
                "build_args",
                "Build args",
                "Extra allowlisted build-tool arguments.",
            ));
            fields.extend(build::test_run_fields(false));
            fields.extend(build::build_selection_fields(true));
        }
        Some("list_tests") => {
            fields.push(FieldDescriptor::boolean(
                "list_tests",
                "List tests",
                "Forced on by this route: list test names into result.list_tests instead of running them.",
            )
            .default_value(json!(true)));
            fields.extend(build::build_selection_fields(true));
        }
        _ => {
            fields.push(FieldDescriptor::string(
                "test_filter",
                "Test filter",
                "Restrict test to matching tests (nextest -E, pytest -k, bun -t, npm -- filter).",
            )
            .limits(build::string_limits(512)));
            fields.push(FieldDescriptor::boolean(
                "coverage",
                "Coverage",
                "Test only: compute a coverage report into result.coverage.",
            ));
            fields.push(FieldDescriptor::boolean(
                "list_tests",
                "List tests",
                "Test only: list test names into result.list_tests.",
            ));
            fields.push(FieldDescriptor::boolean(
                "race",
                "Race detector",
                "Go test only: run go test with -race.",
            ));
            fields.push(FieldDescriptor::boolean(
                "integration",
                "Integration tests",
                "Java/go/csharp: run the integration-test plan.",
            ));
            fields.push(FieldDescriptor::list(
                "build_args",
                "Build args",
                "Extra allowlisted build-tool arguments for java/csharp/go.",
            ));
            fields.extend(build::test_run_fields(true));
            fields.extend(build::build_selection_fields(true));
        }
    }
    fields
}

fn test_request(
    path: &'static str,
    kind_force: Option<&str>,
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    let mut request = build::job_request(JobKind::Test, values, |input| {
        match kind_force {
            Some("coverage") => input.options.coverage = true,
            Some("list_tests") => input.options.list_tests = true,
            _ => {}
        }
        Ok(())
    })?;
    request.path = path;
    Ok(request)
}

fn build_run_test(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    test_request("/api/testing/tests/run", None, values)
}

fn build_run_coverage(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    test_request("/api/testing/coverage/run", Some("coverage"), values)
}

fn build_run_list_tests(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    test_request("/api/testing/tests/list", Some("list_tests"), values)
}

fn job_entry(
    id: &str,
    title: &str,
    description: &str,
    path: &'static str,
    force: Option<&str>,
    builder: ActionBuilder,
) -> ActionEntry {
    ActionEntry::new(
        id,
        ActionGroup::Testing,
        title,
        description,
        ExecutionTarget::Job,
        ActionBinding::Job(JobKind::Test),
        endpoint(path),
        builder,
    )
    .fields(test_job_fields(force))
    .requires_source()
}

fn required_string(values: &Map<String, Value>, key: &str) -> Result<String, ActionError> {
    build::required_string(values, key)
}

fn insert_opt_str(out: &mut Map<String, Value>, values: &Map<String, Value>, key: &str) {
    if let Some(value) = build::string(values, key) {
        out.insert(key.to_owned(), Value::String(value));
    }
}

fn insert_opt_u32(
    out: &mut Map<String, Value>,
    values: &Map<String, Value>,
    key: &str,
) -> Result<(), ActionError> {
    if let Some(value) = build::u32_field(values, key)? {
        out.insert(key.to_owned(), json!(value));
    }
    Ok(())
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

fn build_discover(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "workspace_id".to_owned(),
        Value::String(required_string(values, "workspace_id")?),
    );
    insert_opt_str(&mut body, values, "path_prefix");
    Ok(finish("/api/testing/discover", body))
}

fn build_batch(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let source = build::source_field(values, "source")?
        .ok_or_else(|| ActionError::field("source", "is required"))?;
    let mut body = Map::new();
    body.insert(
        "source".to_owned(),
        serde_json::to_value(source)
            .map_err(|error| ActionError::new(format!("serialize source: {error}")))?,
    );
    insert_opt_str(&mut body, values, "profile");
    body.insert(
        "filters".to_owned(),
        json!(build::string_list(values, "filters")),
    );
    for flag in ["integration", "race", "skip_doc_tests"] {
        if let Some(value) = build::boolean(values, flag) {
            body.insert(flag.to_owned(), Value::Bool(value));
        }
    }
    insert_opt_u32(&mut body, values, "timeout_seconds")?;
    Ok(finish("/api/testing/tests/batch", body))
}

fn build_suite_create(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "name".to_owned(),
        Value::String(required_string(values, "name")?),
    );
    insert_opt_str(&mut body, values, "description");
    insert_opt_str(&mut body, values, "workspace_id");
    Ok(finish("/api/testing/suites/create", body))
}

fn build_suite_update(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "id".to_owned(),
        Value::String(required_string(values, "id")?),
    );
    insert_opt_str(&mut body, values, "name");
    insert_opt_str(&mut body, values, "description");
    insert_opt_str(&mut body, values, "workspace_id");
    Ok(finish("/api/testing/suites/update", body))
}

fn build_plain_id(
    path: &'static str,
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "id".to_owned(),
        Value::String(required_string(values, "id")?),
    );
    Ok(finish(path, body))
}

fn build_suite_list(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    insert_opt_u32(&mut body, values, "limit")?;
    Ok(finish("/api/testing/suites/list", body))
}

fn build_step(
    values: &Map<String, Value>,
    path: &'static str,
) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    for key in ["suite_id", "id", "kind"] {
        body.insert(key.to_owned(), Value::String(required_string(values, key)?));
    }
    for key in ["workspace_id", "profile", "test_filter"] {
        insert_opt_str(&mut body, values, key);
    }
    for key in ["depends_on", "build_args"] {
        if values.get(key).is_some() {
            body.insert(key.to_owned(), json!(build::string_list(values, key)));
        } else {
            body.insert(key.to_owned(), json!([]));
        }
    }
    for key in ["coverage", "integration", "race", "skip_doc_tests"] {
        body.insert(
            key.to_owned(),
            Value::Bool(build::boolean(values, key).unwrap_or(false)),
        );
    }
    insert_opt_u32(&mut body, values, "timeout_seconds")?;
    Ok(finish(path, body))
}

fn build_step_add(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_step(values, "/api/testing/suites/steps/add")
}

fn build_step_update(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_step(values, "/api/testing/suites/steps/update")
}

fn build_step_remove(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    for key in ["suite_id", "id"] {
        body.insert(key.to_owned(), Value::String(required_string(values, key)?));
    }
    Ok(finish("/api/testing/suites/steps/remove", body))
}

fn build_run_id_body(values: &Map<String, Value>) -> Result<Map<String, Value>, ActionError> {
    let mut body = Map::new();
    body.insert(
        "run_id".to_owned(),
        Value::String(required_string(values, "run_id")?),
    );
    Ok(body)
}

fn build_run_get(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let body = build_run_id_body(values)?;
    Ok(finish("/api/testing/suites/runs/get", body))
}

fn build_run_advance(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let body = build_run_id_body(values)?;
    Ok(finish("/api/testing/suites/runs/advance", body))
}

fn build_suite_history(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    insert_opt_str(&mut body, values, "suite_id");
    insert_opt_u32(&mut body, values, "limit")?;
    Ok(finish("/api/testing/suites/history", body))
}

fn build_suite_metrics(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "suite_id".to_owned(),
        Value::String(required_string(values, "suite_id")?),
    );
    insert_opt_u32(&mut body, values, "limit")?;
    Ok(finish("/api/testing/suites/metrics", body))
}

fn validate_history_cases(values: &Map<String, Value>) -> Result<Vec<Value>, ActionError> {
    let raw = build::typed_list::<Value>(values, "cases")?;
    if raw.is_empty() || raw.len() > MAX_RECORD_CASES {
        return Err(ActionError::field(
            "cases",
            format!("must have 1..={MAX_RECORD_CASES} items"),
        ));
    }
    let mut names = std::collections::BTreeSet::new();
    for (index, item) in raw.iter().enumerate() {
        let position = index + 1;
        let case: RecordCase = serde_json::from_value(item.clone()).map_err(|error| {
            ActionError::field("cases", format!("item {position} is invalid: {error}"))
        })?;
        let name = case.name.trim();
        if name.is_empty() || name.len() > MAX_CASE_NAME_BYTES {
            return Err(ActionError::field(
                "cases",
                format!("item {position} name must be 1..={MAX_CASE_NAME_BYTES} bytes"),
            ));
        }
        if !names.insert(name.to_owned()) {
            return Err(ActionError::field(
                "cases",
                format!("item {position} duplicates case name {name:?}"),
            ));
        }
        if !matches!(case.status.as_str(), "passed" | "failed" | "skipped") {
            return Err(ActionError::field(
                "cases",
                format!("item {position} status must be one of passed, failed, skipped"),
            ));
        }
        if let Some(duration) = case.duration_ms
            && !(0..=MAX_CASE_DURATION_MS).contains(&duration)
        {
            return Err(ActionError::field(
                "cases",
                format!("item {position} duration_ms must be 0..={MAX_CASE_DURATION_MS}"),
            ));
        }
    }
    Ok(raw)
}

fn build_history_record(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "workspace_id".to_owned(),
        Value::String(required_string(values, "workspace_id")?),
    );
    for key in ["job_id", "label", "status"] {
        insert_opt_str(&mut body, values, key);
    }
    insert_opt_i64(&mut body, values, "duration_ms")?;
    insert_opt_i64(&mut body, values, "coverage_percent")?;
    // The cases field is a typed list of {name, status, duration_ms?, message?} objects.
    let cases = validate_history_cases(values)?;
    body.insert("cases".to_owned(), Value::Array(cases));
    Ok(finish("/api/testing/history/record", body))
}

fn build_history_ingest(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    for key in ["workspace_id", "job_id"] {
        body.insert(key.to_owned(), Value::String(required_string(values, key)?));
    }
    insert_opt_str(&mut body, values, "label");
    Ok(finish("/api/testing/history/ingest", body))
}

fn build_history_list(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    insert_opt_str(&mut body, values, "workspace_id");
    insert_opt_u32(&mut body, values, "limit")?;
    Ok(finish("/api/testing/history/list", body))
}

fn build_history_get(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "run_id".to_owned(),
        Value::String(required_string(values, "run_id")?),
    );
    Ok(finish("/api/testing/history/get", body))
}

fn build_metrics_body(values: &Map<String, Value>) -> Result<Map<String, Value>, ActionError> {
    let mut body = Map::new();
    insert_opt_str(&mut body, values, "workspace_id");
    insert_opt_u32(&mut body, values, "limit")?;
    Ok(body)
}

fn build_metrics(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let body = build_metrics_body(values)?;
    Ok(finish("/api/testing/metrics", body))
}

fn build_trends(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let body = build_metrics_body(values)?;
    Ok(finish("/api/testing/trends", body))
}

fn build_select(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "workspace_id".to_owned(),
        Value::String(required_string(values, "workspace_id")?),
    );
    body.insert(
        "changed_files".to_owned(),
        json!(build::string_list(values, "changed_files")),
    );
    insert_opt_u32(&mut body, values, "limit")?;
    insert_opt_str(&mut body, values, "path_prefix");
    for key in ["include", "exclude", "languages"] {
        if values.get(key).is_some() {
            body.insert(key.to_owned(), json!(build::string_list(values, key)));
        }
    }
    Ok(finish("/api/testing/select", body))
}

fn build_impact(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "workspace_id".to_owned(),
        Value::String(required_string(values, "workspace_id")?),
    );
    body.insert(
        "changed_files".to_owned(),
        json!(build::string_list(values, "changed_files")),
    );
    insert_opt_str(&mut body, values, "path_prefix");
    for key in ["include", "exclude", "languages"] {
        if values.get(key).is_some() {
            body.insert(key.to_owned(), json!(build::string_list(values, key)));
        }
    }
    Ok(finish("/api/testing/impact", body))
}

fn build_flaky(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "workspace_id".to_owned(),
        Value::String(required_string(values, "workspace_id")?),
    );
    insert_opt_u32(&mut body, values, "min_runs")?;
    insert_opt_u32(&mut body, values, "limit")?;
    Ok(finish("/api/testing/flaky", body))
}

fn build_recommendations(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "workspace_id".to_owned(),
        Value::String(required_string(values, "workspace_id")?),
    );
    insert_opt_u32(&mut body, values, "limit")?;
    Ok(finish("/api/testing/recommendations", body))
}

fn build_parse_failures(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "log".to_owned(),
        Value::String(required_string(values, "log")?),
    );
    insert_opt_u32(&mut body, values, "limit")?;
    Ok(finish("/api/testing/parse/failures", body))
}

fn build_parse_junit(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    insert_opt_str(&mut body, values, "format");
    body.insert(
        "report".to_owned(),
        Value::String(required_string(values, "report")?),
    );
    for key in ["source", "check"] {
        insert_opt_str(&mut body, values, key);
    }
    Ok(finish("/api/testing/parse/junit", body))
}

fn build_parse_coverage(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "format".to_owned(),
        Value::String(required_string(values, "format")?),
    );
    body.insert(
        "report".to_owned(),
        Value::String(required_string(values, "report")?),
    );
    Ok(finish("/api/testing/parse/coverage", body))
}

fn step_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::string("suite_id", "Suite id", "Suite UUID.").required(),
        FieldDescriptor::string("id", "Step id", "Unique step id (1..=64 chars).").required(),
        FieldDescriptor::choice("kind", "Kind", "Step job kind.", STEP_KINDS).required(),
        FieldDescriptor::string(
            "workspace_id",
            "Workspace id",
            "Workspace override for this step.",
        ),
        FieldDescriptor::choice("profile", "Profile", "Toolchain profile.", PROFILES),
        FieldDescriptor::list(
            "depends_on",
            "Depends on",
            "Step ids that must succeed first.",
        ),
        FieldDescriptor::string("test_filter", "Test filter", "Test filter expression."),
        FieldDescriptor::boolean("coverage", "Coverage", "Request coverage (test step)."),
        FieldDescriptor::boolean("integration", "Integration", "Request integration tests."),
        FieldDescriptor::boolean("race", "Race", "Go race detector."),
        FieldDescriptor::boolean("skip_doc_tests", "Skip doc tests", "Skip Rust doctests."),
        FieldDescriptor::list(
            "build_args",
            "Build args",
            "Extra allowlisted build-tool args.",
        ),
        FieldDescriptor::integer(
            "timeout_seconds",
            "Timeout",
            "Step job timeout 1..=86400.",
            1,
            86_400,
        ),
    ]
}

fn select_fields(include_limit: bool) -> Vec<FieldDescriptor> {
    let mut fields = vec![
        FieldDescriptor::string("workspace_id", "Workspace id", "Workspace UUID.").required(),
        FieldDescriptor::list(
            "changed_files",
            "Changed files",
            "Relative paths changed by the edit.",
        )
        .required(),
    ];
    if include_limit {
        fields.push(
            FieldDescriptor::integer("limit", "Limit", "Max selected tests 1..=500.", 1, 500)
                .default_value(json!(50)),
        );
    }
    fields.push(FieldDescriptor::path(
        "path_prefix",
        "Path prefix",
        "Limit graph scope.",
    ));
    fields.push(FieldDescriptor::list(
        "include",
        "Include globs",
        "Keep paths matching globs.",
    ));
    fields.push(FieldDescriptor::list(
        "exclude",
        "Exclude globs",
        "Skip paths matching globs.",
    ));
    fields.push(FieldDescriptor::list(
        "languages",
        "Languages",
        "Restrict graph languages.",
    ));
    fields
}

/// Testing entries.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one closed catalog table for every testing capability.
pub fn entries() -> Vec<ActionEntry> {
    let entries = vec![
        route_entry(
            "testing.discover",
            "Discover test setup",
            "Statically detect toolchains, languages and test types from a workspace snapshot; no toolchain runs.",
            "/api/testing/discover",
            vec![
                FieldDescriptor::string("workspace_id", "Workspace id", "Workspace UUID.")
                    .required(),
                FieldDescriptor::path(
                    "path_prefix",
                    "Path prefix",
                    "Limit inspection to a directory.",
                ),
            ],
            build_discover,
        ),
        job_entry(
            "testing.run",
            "Run tests",
            "Submit a test job for a workspace or other source through the shared job store.",
            "/api/testing/tests/run",
            None,
            build_run_test,
        ),
        job_entry(
            "testing.coverage",
            "Run tests with coverage",
            "Submit a test job with coverage forced on; the job result carries result.coverage.",
            "/api/testing/coverage/run",
            Some("coverage"),
            build_run_coverage,
        ),
        job_entry(
            "testing.list_tests",
            "List tests",
            "Submit a test job with list_tests forced on; the job result carries result.list_tests.",
            "/api/testing/tests/list",
            Some("list_tests"),
            build_run_list_tests,
        ),
        ActionEntry::new(
            "testing.batch",
            ActionGroup::Testing,
            "Batch test runs",
            "Create one test job per filter (1..=16) against the same source.",
            ExecutionTarget::Job,
            ActionBinding::Route {
                method: "POST",
                path: "/api/testing/tests/batch",
            },
            endpoint("/api/testing/tests/batch"),
            build_batch,
        )
        .fields(vec![
            FieldDescriptor::source("source", "Source", "Where the code comes from.").required(),
            FieldDescriptor::choice("profile", "Profile", "Toolchain profile.", PROFILES)
                .default_value(json!("rust")),
            FieldDescriptor::list(
                "filters",
                "Filters",
                "One test filter per job (1..=16 entries).",
            )
            .required()
            .limits(FieldLimits {
                min_items: Some(1),
                max_items: Some(MAX_BATCH_FILTERS),
                ..FieldLimits::default()
            }),
            FieldDescriptor::boolean("integration", "Integration", "Run integration plan."),
            FieldDescriptor::boolean("race", "Race", "Go race detector."),
            FieldDescriptor::boolean("skip_doc_tests", "Skip doc tests", "Skip Rust doctests."),
            FieldDescriptor::integer(
                "timeout_seconds",
                "Timeout",
                "Job timeout 1..=86400.",
                1,
                86_400,
            )
            .default_value(json!(900)),
        ])
        .requires_source(),
        route_entry(
            "testing.suites_create",
            "Create suite",
            "Create an empty durable test suite (add steps next).",
            "/api/testing/suites/create",
            vec![
                FieldDescriptor::string("name", "Name", "Suite name 1..=200 bytes.")
                    .required()
                    .limits(build::string_limits(MAX_SUITE_NAME_BYTES)),
                FieldDescriptor::string("description", "Description", "Optional description."),
                FieldDescriptor::string("workspace_id", "Workspace id", "Default workspace id."),
            ],
            build_suite_create,
        ),
        route_entry(
            "testing.suites_update",
            "Update suite",
            "Update suite metadata.",
            "/api/testing/suites/update",
            vec![
                FieldDescriptor::string("id", "Suite id", "Suite UUID.").required(),
                FieldDescriptor::string("name", "Name", "Suite name 1..=200 bytes.")
                    .limits(build::string_limits(MAX_SUITE_NAME_BYTES)),
                FieldDescriptor::string("description", "Description", "Optional description."),
                FieldDescriptor::string("workspace_id", "Workspace id", "Default workspace id."),
            ],
            build_suite_update,
        ),
        route_entry(
            "testing.suites_get",
            "Get suite",
            "Read one suite with its bounded step DAG.",
            "/api/testing/suites/get",
            vec![FieldDescriptor::string("id", "Suite id", "Suite UUID.").required()],
            |values| build_plain_id("/api/testing/suites/get", values),
        ),
        route_entry(
            "testing.suites_list",
            "List suites",
            "List the tenant's suites newest first.",
            "/api/testing/suites/list",
            vec![
                FieldDescriptor::integer("limit", "Limit", "Max suites 1..=200.", 1, 200)
                    .default_value(json!(50)),
            ],
            build_suite_list,
        ),
        route_entry(
            "testing.suites_delete",
            "Delete suite",
            "Delete a suite and its run history (linked jobs are not cancelled).",
            "/api/testing/suites/delete",
            vec![FieldDescriptor::string("id", "Suite id", "Suite UUID.").required()],
            |values| build_plain_id("/api/testing/suites/delete", values),
        ),
        route_entry(
            "testing.suites_step_add",
            "Add suite step",
            "Add one job step to a suite DAG (max 32 steps, depth 8, cycles refused).",
            "/api/testing/suites/steps/add",
            step_fields(),
            build_step_add,
        ),
        route_entry(
            "testing.suites_step_update",
            "Update suite step",
            "Replace one suite step by id and revalidate the bounded DAG.",
            "/api/testing/suites/steps/update",
            step_fields(),
            build_step_update,
        ),
        route_entry(
            "testing.suites_step_remove",
            "Remove suite step",
            "Remove a suite step when no other step depends on it.",
            "/api/testing/suites/steps/remove",
            vec![
                FieldDescriptor::string("suite_id", "Suite id", "Suite UUID.").required(),
                FieldDescriptor::string("id", "Step id", "Step id.").required(),
            ],
            build_step_remove,
        ),
        route_entry(
            "testing.suites_execute",
            "Execute suite",
            "Snapshot a suite into a run and enqueue its ready root step jobs.",
            "/api/testing/suites/execute",
            vec![FieldDescriptor::string("id", "Suite id", "Suite UUID.").required()],
            |values| build_plain_id("/api/testing/suites/execute", values),
        ),
        route_entry(
            "testing.suites_run_get",
            "Get suite run",
            "Read one suite run and its step job links.",
            "/api/testing/suites/runs/get",
            vec![FieldDescriptor::string("run_id", "Run id", "Suite run UUID.").required()],
            build_run_get,
        ),
        route_entry(
            "testing.suites_run_advance",
            "Advance suite run",
            "Poll live step jobs, enqueue ready steps, block dependents and finalize the run.",
            "/api/testing/suites/runs/advance",
            vec![FieldDescriptor::string("run_id", "Run id", "Suite run UUID.").required()],
            build_run_advance,
        ),
        route_entry(
            "testing.suites_history",
            "Suite run history",
            "List suite runs newest first, optionally filtered by suite.",
            "/api/testing/suites/history",
            vec![
                FieldDescriptor::string("suite_id", "Suite id", "Optional suite UUID."),
                FieldDescriptor::integer("limit", "Limit", "Max runs 1..=200.", 1, 200)
                    .default_value(json!(50)),
            ],
            build_suite_history,
        ),
        route_entry(
            "testing.suites_metrics",
            "Suite metrics",
            "Aggregate status and duration metrics over a suite's latest runs.",
            "/api/testing/suites/metrics",
            vec![
                FieldDescriptor::string("suite_id", "Suite id", "Suite UUID.").required(),
                FieldDescriptor::integer("limit", "Limit", "Max runs 1..=200.", 1, 200)
                    .default_value(json!(50)),
            ],
            build_suite_metrics,
        ),
        route_entry(
            "testing.history_record",
            "Record test run",
            "Record an explicit test run with named case outcomes for history, metrics and flaky detection.",
            "/api/testing/history/record",
            vec![
                FieldDescriptor::string("workspace_id", "Workspace id", "Workspace UUID.")
                    .required(),
                FieldDescriptor::string("job_id", "Job id", "Optional linked job UUID."),
                FieldDescriptor::string("label", "Label", "Optional label (max 200 bytes).")
                    .limits(build::string_limits(MAX_LABEL_BYTES)),
                FieldDescriptor::choice(
                    "status",
                    "Status",
                    "Run status; omitted derives from cases.",
                    &["passed", "failed", "cancelled"],
                ),
                FieldDescriptor::integer(
                    "duration_ms",
                    "Duration ms",
                    "Run duration 0..=604800000.",
                    0,
                    604_800_000,
                ),
                FieldDescriptor::integer(
                    "coverage_percent",
                    "Coverage percent",
                    "Optional coverage percentage 0..=100.",
                    0,
                    100,
                ),
                FieldDescriptor::new(
                    "cases",
                    "Cases",
                    "List of {name, status, duration_ms?, message?} objects (1..=500).",
                    FieldKind::TestCases,
                )
                .required()
                .limits(FieldLimits {
                    min_items: Some(1),
                    max_items: Some(MAX_RECORD_CASES),
                    ..FieldLimits::default()
                }),
            ],
            build_history_record,
        ),
        route_entry(
            "testing.history_ingest",
            "Ingest job result",
            "Persist a terminal test/check job's result.tests and coverage into test history.",
            "/api/testing/history/ingest",
            vec![
                FieldDescriptor::string("workspace_id", "Workspace id", "Workspace UUID.")
                    .required(),
                FieldDescriptor::string("job_id", "Job id", "Terminal test/check job UUID.")
                    .required(),
                FieldDescriptor::string("label", "Label", "Optional label."),
            ],
            build_history_ingest,
        ),
        route_entry(
            "testing.history_list",
            "List test history",
            "List recorded/ingested test runs newest first.",
            "/api/testing/history/list",
            vec![
                FieldDescriptor::string("workspace_id", "Workspace id", "Optional workspace UUID."),
                FieldDescriptor::integer("limit", "Limit", "Max runs 1..=200.", 1, 200)
                    .default_value(json!(50)),
            ],
            build_history_list,
        ),
        route_entry(
            "testing.history_get",
            "Get test run",
            "Read one test run and its case rows.",
            "/api/testing/history/get",
            vec![FieldDescriptor::string("run_id", "Run id", "Test run UUID.").required()],
            build_history_get,
        ),
        route_entry(
            "testing.metrics",
            "Test metrics",
            "Aggregate pass rates, case counts, durations and coverage over latest runs.",
            "/api/testing/metrics",
            vec![
                FieldDescriptor::string("workspace_id", "Workspace id", "Optional workspace UUID."),
                FieldDescriptor::integer("limit", "Limit", "Max runs 1..=200.", 1, 200)
                    .default_value(json!(50)),
            ],
            build_metrics,
        ),
        route_entry(
            "testing.trends",
            "Test trends",
            "Chronological pass-rate and coverage trend points over latest runs.",
            "/api/testing/trends",
            vec![
                FieldDescriptor::string("workspace_id", "Workspace id", "Optional workspace UUID."),
                FieldDescriptor::integer("limit", "Limit", "Max runs 1..=200.", 1, 200)
                    .default_value(json!(50)),
            ],
            build_trends,
        ),
        route_entry(
            "testing.select",
            "Select tests",
            "Deterministically select and prioritize tests from changed files, graph impact and recorded history.",
            "/api/testing/select",
            select_fields(true),
            build_select,
        ),
        route_entry(
            "testing.impact",
            "Testing impact",
            "Compute graph impact for changed files and list impacted tests.",
            "/api/testing/impact",
            select_fields(false),
            build_impact,
        ),
        route_entry(
            "testing.flaky",
            "Detect flaky tests",
            "Detect tests with both passes and failures across recorded runs, with evidence and bounded thresholds.",
            "/api/testing/flaky",
            vec![
                FieldDescriptor::string("workspace_id", "Workspace id", "Workspace UUID.")
                    .required(),
                FieldDescriptor::integer(
                    "min_runs",
                    "Min runs",
                    "Minimum recorded runs 2..=50.",
                    2,
                    50,
                )
                .default_value(json!(3)),
                FieldDescriptor::integer("limit", "Limit", "Max candidates 1..=100.", 1, 100)
                    .default_value(json!(50)),
            ],
            build_flaky,
        ),
        route_entry(
            "testing.recommendations",
            "Test recommendations",
            "Rule-based recommendations from bounded test history, flaky detection and metrics.",
            "/api/testing/recommendations",
            vec![
                FieldDescriptor::string("workspace_id", "Workspace id", "Workspace UUID.")
                    .required(),
                FieldDescriptor::integer("limit", "Limit", "Max recommendations 1..=50.", 1, 50)
                    .default_value(json!(20)),
            ],
            build_recommendations,
        ),
        route_entry(
            "testing.parse_failures",
            "Parse failure log",
            "Bound the log and match common test-runner failure lines (Rust, Go, pytest, JS, panics, errors).",
            "/api/testing/parse/failures",
            vec![
                FieldDescriptor::text("log", "Log", "Captured log text (at most 512 KiB).")
                    .required(),
                FieldDescriptor::integer("limit", "Limit", "Max failures 1..=200.", 1, 200)
                    .default_value(json!(50)),
            ],
            build_parse_failures,
        ),
        route_entry(
            "testing.parse_junit",
            "Parse test report",
            "Parse a JUnit, TRX or go test -json report with the runner's own parser.",
            "/api/testing/parse/junit",
            vec![
                FieldDescriptor::choice("format", "Format", "Report format.", REPORT_FORMATS)
                    .default_value(json!("junit")),
                FieldDescriptor::text("report", "Report", "Report text (at most 1 MiB).")
                    .required(),
                FieldDescriptor::string("source", "Source", "Optional named source."),
                FieldDescriptor::string("check", "Check", "Step name (default test)."),
            ],
            build_parse_junit,
        ),
        route_entry(
            "testing.parse_coverage",
            "Parse coverage report",
            "Parse a coverage report with the runner's pure profile-independent parser.",
            "/api/testing/parse/coverage",
            vec![
                FieldDescriptor::choice(
                    "format",
                    "Format",
                    "Coverage report format.",
                    COVERAGE_FORMATS,
                )
                .required(),
                FieldDescriptor::text("report", "Report", "Report text (at most 1 MiB).")
                    .required(),
            ],
            build_parse_coverage,
        ),
    ];
    entries
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::*;

    fn object(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            other => panic!("expected object, got {other}"),
        }
    }

    fn field<'a>(entry: &'a ActionEntry, name: &str) -> &'a FieldDescriptor {
        entry
            .fields
            .iter()
            .find(|field| field.name == name)
            .unwrap_or_else(|| panic!("{} has no field {name}", entry.id))
    }

    #[test]
    fn testing_descriptors_carry_their_real_limits() {
        let batch = crate::action_catalog::find("testing.batch").expect("testing.batch");
        let filters = field(&batch, "filters");
        assert_eq!(
            filters.limits.as_ref().and_then(|limits| limits.min_items),
            Some(1)
        );
        assert_eq!(
            filters.limits.as_ref().and_then(|limits| limits.max_items),
            Some(16)
        );

        let record = crate::action_catalog::find("testing.history_record").expect("record");
        let cases = field(&record, "cases");
        assert_eq!(cases.kind, FieldKind::TestCases);
        assert_eq!(
            cases.limits.as_ref().and_then(|limits| limits.max_items),
            Some(500)
        );
        assert_eq!(
            cases.limits.as_ref().and_then(|limits| limits.min_items),
            Some(1)
        );
        let label = field(&record, "label");
        assert_eq!(
            label.limits.as_ref().and_then(|limits| limits.max_length),
            Some(200)
        );
        let coverage = field(&record, "coverage_percent");
        assert_eq!(coverage.kind, FieldKind::Integer);
        assert!(!coverage.required);
        let limits = coverage.limits.as_ref().expect("coverage limits");
        assert_eq!(limits.min, Some(0));
        assert_eq!(limits.max, Some(100));

        for id in ["testing.suites_create", "testing.suites_update"] {
            let entry = crate::action_catalog::find(id).expect("suite entry");
            let name = field(&entry, "name");
            assert_eq!(
                name.limits.as_ref().and_then(|limits| limits.max_length),
                Some(200),
                "{id}"
            );
        }
    }

    #[test]
    fn suite_name_and_history_label_reject_over_200_bytes() {
        let create = crate::action_catalog::find("testing.suites_create").expect("create");
        let error = create
            .build_request(&object(json!({"name": "x".repeat(201)})))
            .expect_err("overlong suite name must be rejected");
        assert!(error.to_string().contains("at most 200 bytes"), "{error}");

        let record = crate::action_catalog::find("testing.history_record").expect("record");
        let error = record
            .build_request(&object(json!({
                "workspace_id": "ws-1",
                "label": "x".repeat(201),
                "cases": [{"name": "case", "status": "passed"}]
            })))
            .expect_err("overlong label must be rejected");
        assert!(error.to_string().contains("at most 200 bytes"), "{error}");
    }

    #[test]
    fn history_record_accepts_typed_case_objects_and_rejects_invalid_ones() {
        let record = crate::action_catalog::find("testing.history_record").expect("record");
        let built = record
            .build_request(&object(json!({
                "workspace_id": "ws-1",
                "cases": [
                    {"name": "suite::passes", "status": "passed", "duration_ms": 12},
                    {"name": "suite::skipped", "status": "skipped"}
                ]
            })))
            .expect("valid cases");
        assert_eq!(
            built.body,
            json!({
                "workspace_id": "ws-1",
                "cases": [
                    {"name": "suite::passes", "status": "passed", "duration_ms": 12},
                    {"name": "suite::skipped", "status": "skipped"}
                ]
            })
        );
        let error = record
            .build_request(&object(json!({
                "workspace_id": "ws-1",
                "cases": [{"name": "suite::fails", "status": "nope"}]
            })))
            .expect_err("invalid case status must be rejected");
        assert!(
            error.to_string().contains("status must be one of"),
            "{error}"
        );
        let error = record
            .build_request(&object(json!({
                "workspace_id": "ws-1",
                "cases": [{"name": "suite::fails", "status": "passed", "bogus": true}]
            })))
            .expect_err("unknown case field must be rejected");
        assert!(error.to_string().contains("item 1 is invalid"), "{error}");
    }
}
