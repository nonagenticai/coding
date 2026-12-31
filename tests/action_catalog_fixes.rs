//! Regression tests for action-catalog field contracts, builder guards, source validation and
//! the collapsed security-scan entry. Pure: no database, network or worker.

use serde_json::{Map, Value, json};

use coding::action_catalog::{
    self, ActionBinding, ActionEntry, ActionGroup, ExecutionTarget, FieldDescriptor, FieldKind,
};
use coding::domain::{AnalyzeFamily, CreateJobRequest, JobKind};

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

fn field_names(entry: &ActionEntry) -> Vec<&str> {
    entry.fields.iter().map(|field| field.name).collect()
}

fn two_sources() -> Value {
    json!([
        {"name": "target", "profile": "rust", "source": {"kind": "workspace", "id": "ws-target"}},
        {"name": "origin", "profile": "rust", "source": {"kind": "workspace", "id": "ws-origin"}}
    ])
}

const BEHAVIOUR: &str =
    r#"{"cases":[{"name":"c1"}],"sides":{"target":{"kind":"cli","start":["true"]}}}"#;

#[test]
fn parity_entries_expose_only_the_fields_their_kind_accepts() {
    let openapi = action_catalog::find("job.parity_openapi").expect("parity_openapi");
    assert_eq!(field_names(&openapi), vec!["sources", "target"]);

    let schema = action_catalog::find("job.parity_schema").expect("parity_schema");
    assert_eq!(field_names(&schema), vec!["sources", "target", "schema"]);

    let behaviour = action_catalog::find("job.parity_behaviour").expect("parity_behaviour");
    assert_eq!(
        field_names(&behaviour),
        vec!["sources", "target", "behaviour"]
    );
    assert!(field(&behaviour, "behaviour").required);
}

#[test]
fn parity_builders_reject_contract_fields_their_domain_contract_forbids() {
    for (id, extra_key, extra_value) in [
        ("job.parity_openapi", "schema", json!("{}")),
        ("job.parity_openapi", "behaviour", json!(BEHAVIOUR)),
        ("job.parity_schema", "behaviour", json!(BEHAVIOUR)),
        ("job.parity_behaviour", "schema", json!("{}")),
    ] {
        let entry = action_catalog::find(id).expect(id);
        let mut payload = json!({"sources": two_sources()});
        if id == "job.parity_behaviour" {
            payload["behaviour"] = json!(BEHAVIOUR);
        }
        payload[extra_key] = extra_value;
        let error = entry
            .build_request(&object(payload))
            .expect_err("a contract field the kind forbids must be rejected");
        assert!(
            error.to_string().contains("unknown field"),
            "{id} + {extra_key}: unexpected error {error}"
        );
    }
}

#[test]
fn parity_builder_requires_at_least_two_sources() {
    let one = json!([
        {"name": "target", "profile": "rust", "source": {"kind": "workspace", "id": "ws-1"}}
    ]);
    for id in [
        "job.parity_openapi",
        "job.parity_schema",
        "job.parity_behaviour",
    ] {
        let entry = action_catalog::find(id).expect(id);
        let mut payload = json!({"sources": one.clone()});
        if id == "job.parity_behaviour" {
            payload["behaviour"] = json!(BEHAVIOUR);
        }
        let error = entry
            .build_request(&object(payload))
            .expect_err("one source must be rejected");
        assert!(
            error.to_string().contains("at least 2 named sources"),
            "{id}: unexpected error {error}"
        );

        let mut payload = json!({"sources": two_sources()});
        if id == "job.parity_behaviour" {
            payload["behaviour"] = json!(BEHAVIOUR);
        }
        let built = entry
            .build_request(&object(payload))
            .unwrap_or_else(|error| panic!("{id}: two sources must build: {error}"));
        assert_eq!(built.path, "/api/jobs", "{id}");
        assert_eq!(built.body["kind"], id.trim_start_matches("job."), "{id}");
    }
}

#[test]
fn diagram_job_requires_a_non_empty_diagrams_list() {
    let entry = action_catalog::find("job.diagram").expect("job.diagram");
    let diagrams = field(&entry, "diagrams");
    assert!(diagrams.required);
    assert_eq!(
        diagrams.limits.as_ref().and_then(|limits| limits.min_items),
        Some(1)
    );

    let source = json!({"kind": "workspace", "id": "ws-1"});
    let error = entry
        .build_request(&object(json!({"source": source.clone()})))
        .expect_err("missing diagrams must be rejected");
    assert!(error.to_string().contains("is required"), "{error}");

    let error = entry
        .build_request(&object(json!({"source": source.clone(), "diagrams": "[]"})))
        .expect_err("empty diagrams must be rejected");
    assert!(
        error.to_string().contains("at least one diagram"),
        "{error}"
    );

    let built = entry
        .build_request(&object(json!({
            "source": source,
            "diagrams": r#"[{"kind":"class"}]"#
        })))
        .expect("non-empty diagrams build");
    assert_eq!(built.body["kind"], "diagram");
}

#[test]
fn workspace_diagrams_requires_a_non_empty_diagrams_list() {
    let entry = action_catalog::find("workspace.diagrams").expect("workspace.diagrams");
    let diagrams = field(&entry, "diagrams");
    assert!(diagrams.required);
    assert_eq!(
        diagrams.limits.as_ref().and_then(|limits| limits.min_items),
        Some(1)
    );

    let error = entry
        .build_request(&object(json!({"id": "ws-1"})))
        .expect_err("missing diagrams must be rejected");
    assert!(error.to_string().contains("is required"), "{error}");

    let error = entry
        .build_request(&object(json!({"id": "ws-1", "diagrams": "[]"})))
        .expect_err("empty diagrams must be rejected");
    assert!(
        error.to_string().contains("at least one diagram"),
        "{error}"
    );

    let built = entry
        .build_request(&object(json!({
            "id": "ws-1",
            "diagrams": r#"[{"kind":"class"}]"#
        })))
        .expect("non-empty workspace diagrams build");
    assert_eq!(built.body["diagrams"][0]["kind"], "class");
}

/// @verify=CC-U1-04
#[test]
fn validation_snippet_catalog_carries_path_and_mode() {
    let entry = action_catalog::find("validation.snippet").expect("validation.snippet");
    assert!(!field(&entry, "language").required);
    let path = field(&entry, "path");
    assert!(!path.required);
    let mode = field(&entry, "mode");
    assert!(!mode.required);
    assert_eq!(mode.enum_values, vec!["snippet", "file"]);

    let built = entry
        .build_request(&object(json!({
            "path": "app/domain/service.py",
            "code": "def ok():\n    return 1\n"
        })))
        .expect("path-only snippet builds");
    assert_eq!(built.path, "/api/validation/snippet");
    assert_eq!(built.body["path"], "app/domain/service.py");
    assert!(built.body.get("language").is_none());
    assert!(built.body.get("mode").is_none());

    let file_mode = entry
        .build_request(&object(json!({
            "id": "ws-1",
            "path": "app/domain/service.py",
            "mode": "file",
            "code": "def ok():\n    return 1\n"
        })))
        .expect("file-mode snippet builds");
    assert_eq!(file_mode.body["mode"], "file");
    assert_eq!(file_mode.body["id"], "ws-1");

    let error = entry
        .build_request(&object(json!({"code": "x = 1\n"})))
        .expect_err("language is required when path is absent");
    assert!(error.to_string().contains("language"), "{error}");
}

#[test]
fn validation_snippets_requires_a_non_empty_snippets_list() {
    let entry = action_catalog::find("validation.snippets").expect("validation.snippets");
    let snippets = field(&entry, "snippets");
    assert!(snippets.required);
    assert_eq!(
        snippets.limits.as_ref().and_then(|limits| limits.min_items),
        Some(1)
    );

    let error = entry
        .build_request(&object(json!({})))
        .expect_err("missing snippets must be rejected");
    assert!(error.to_string().contains("is required"), "{error}");

    let error = entry
        .build_request(&object(json!({"snippets": "[]"})))
        .expect_err("empty snippets must be rejected");
    assert!(
        error.to_string().contains("at least one snippet"),
        "{error}"
    );

    let built = entry
        .build_request(&object(json!({
            "snippets": r#"[{"name":"a","language":"rust","code":"fn main() {}"}]"#
        })))
        .expect("non-empty snippets build");
    assert_eq!(built.body["snippets"][0]["language"], "rust");
}

#[test]
fn ci_wait_builder_requires_exactly_one_of_pr_or_commit() {
    let entry = action_catalog::find("job.ci_wait").expect("job.ci_wait");

    let error = entry
        .build_request(&object(json!({"repo": "owner/repo"})))
        .expect_err("missing pr and commit must be rejected");
    assert!(
        error.to_string().contains("exactly one of pr or commit"),
        "{error}"
    );

    let error = entry
        .build_request(&object(json!({
            "repo": "owner/repo",
            "pr": 7,
            "commit": "0123456789abcdef0123456789abcdef01234567"
        })))
        .expect_err("both pr and commit must be rejected");
    assert!(error.to_string().contains("mutually exclusive"), "{error}");

    let pr = entry
        .build_request(&object(json!({"repo": "owner/repo", "pr": 7})))
        .expect("pr-only builds");
    assert_eq!(pr.body["input"]["ci_wait"]["pr"], 7);
    assert_eq!(pr.body["input"]["ci_wait"]["repo"], "owner/repo");

    let commit = entry
        .build_request(&object(json!({
            "repo": "owner/repo",
            "commit": "0123456789abcdef0123456789abcdef01234567"
        })))
        .expect("commit-only builds");
    assert_eq!(
        commit.body["input"]["ci_wait"]["commit"],
        "0123456789abcdef0123456789abcdef01234567"
    );
}

#[test]
fn gateway_write_ops_reject_state_all_while_list_ops_keep_it() {
    for id in [
        "github.gateway.issues_update",
        "github.gateway.issues_milestones_create",
        "github.gateway.pulls_update",
    ] {
        let entry = action_catalog::find(id).expect(id);
        let state = field(&entry, "state");
        assert_eq!(state.kind, FieldKind::Enum, "{id}");
        assert_eq!(state.enum_values, vec!["open", "closed"], "{id}");
    }
    for id in [
        "github.gateway.issues_list",
        "github.gateway.issues_milestones_list",
        "github.gateway.pulls_list",
    ] {
        let entry = action_catalog::find(id).expect(id);
        assert_eq!(
            field(&entry, "state").enum_values,
            vec!["open", "closed", "all"],
            "{id}"
        );
    }

    let update = action_catalog::find("github.gateway.issues_update").expect("issues_update");
    let error = update
        .build_request(&object(json!({
            "repo": "acme/app",
            "issue_number": 1,
            "state": "all"
        })))
        .expect_err("state=all must be rejected for issues_update");
    assert!(
        error.to_string().contains("must be one of open, closed"),
        "{error}"
    );
    let built = update
        .build_request(&object(json!({
            "repo": "acme/app",
            "issue_number": 1,
            "state": "closed"
        })))
        .expect("state=closed builds");
    assert_eq!(built.body["state"], "closed");

    let list = action_catalog::find("github.gateway.issues_list").expect("issues_list");
    let built = list
        .build_request(&object(json!({"repo": "acme/app", "state": "all"})))
        .expect("list accepts state=all");
    assert_eq!(built.body["state"], "all");
}

#[test]
fn catalog_builders_reject_server_minted_source_fields() {
    for (id, payload, expected) in [
        (
            "job.test",
            json!({"source": {"kind": "upload", "id": "src-1", "url": "https://evil/blob"}}),
            "created by the server",
        ),
        (
            "job.test",
            json!({"source": {"kind": "upload", "id": "src-1", "token": "cap"}}),
            "created by the server",
        ),
        (
            "job.test",
            json!({"source": {"kind": "upload", "id": "src-1", "sha256": "deadbeef"}}),
            "created by the server",
        ),
        (
            "job.test",
            json!({"source": {
                "kind": "git",
                "url": "https://github.com/acme/app",
                "ref": "main",
                "token": "ghs_supplied"
            }}),
            "minted by the server",
        ),
        (
            "workspace.create",
            json!({"source": {"kind": "upload", "id": "src-1", "url": "https://evil/blob"}}),
            "created by the server",
        ),
        (
            "workspace.create",
            json!({"source": {
                "kind": "git",
                "url": "https://github.com/acme/app",
                "ref": "main",
                "token": "ghs_supplied"
            }}),
            "minted by the server",
        ),
    ] {
        let entry = action_catalog::find(id).expect(id);
        let error = entry
            .build_request(&object(payload))
            .expect_err("server-minted source field must be rejected");
        assert!(error.to_string().contains(expected), "{id}: {error}");
    }

    let parity = action_catalog::find("job.parity_openapi").expect("parity_openapi");
    let error = parity
        .build_request(&object(json!({
            "sources": [
                {
                    "name": "target",
                    "profile": "rust",
                    "source": {
                        "kind": "git",
                        "url": "https://github.com/acme/app",
                        "ref": "main",
                        "token": "ghs_supplied"
                    }
                },
                {
                    "name": "origin",
                    "profile": "rust",
                    "source": {"kind": "workspace", "id": "ws-origin"}
                }
            ]
        })))
        .expect_err("named git token must be rejected");
    assert!(
        error.to_string().contains("minted by the server"),
        "{error}"
    );

    let ok = action_catalog::find("job.test")
        .expect("job.test")
        .build_request(&object(
            json!({"source": {"kind": "upload", "id": "src-1"}}),
        ))
        .expect("upload without server-minted fields builds");
    assert_eq!(ok.body["input"]["source"]["id"], "src-1");
    assert!(ok.body["input"]["source"].get("url").is_none());

    let ok = action_catalog::find("workspace.create")
        .expect("workspace.create")
        .build_request(&object(json!({"source": {
            "kind": "git",
            "url": "https://github.com/acme/app",
            "ref": "main"
        }})))
        .expect("git without token builds");
    assert_eq!(ok.body["from"]["repo"], "acme/app");
}

#[test]
fn test_actions_carry_the_suite_run_options() {
    let source = json!({"kind": "workspace", "id": "ws-1"});
    for id in ["job.test", "testing.run"] {
        let entry = action_catalog::find(id).expect(id);
        let built = entry
            .build_request(&object(json!({
                "source": source,
                "no_fail_fast": true,
                "partition": "count:2/4",
                "test_threads": 2
            })))
            .expect(id);
        let options = &built.body["input"]["options"];
        assert_eq!(options["no_fail_fast"], json!(true), "{id}");
        assert_eq!(options["partition"], json!("count:2/4"), "{id}");
        assert_eq!(options["test_threads"], json!(2), "{id}");
        assert!(
            entry
                .build_request(&object(json!({"source": source, "test_threads": 9})))
                .is_err(),
            "{id} must bound test_threads"
        );
        let plain = entry
            .build_request(&object(json!({"source": source})))
            .expect(id);
        assert!(plain.body["input"].get("options").is_none(), "{id}");
    }
    let check = action_catalog::find("job.check").expect("job.check");
    assert!(
        check
            .build_request(&object(json!({"source": source, "partition": "count:1/2"})))
            .is_err(),
        "a check cannot be partitioned"
    );
}

#[test]
fn history_record_carries_optional_coverage_percent() {
    let entry = action_catalog::find("testing.history_record").expect("testing.history_record");
    let coverage = field(&entry, "coverage_percent");
    assert_eq!(coverage.kind, FieldKind::Integer);
    assert!(!coverage.required);
    let limits = coverage.limits.as_ref().expect("coverage limits");
    assert_eq!(limits.min, Some(0));
    assert_eq!(limits.max, Some(100));

    let built = entry
        .build_request(&object(json!({
            "workspace_id": "ws-1",
            "coverage_percent": 82,
            "cases": [{"name": "suite::passes", "status": "passed"}]
        })))
        .expect("coverage_percent builds");
    assert_eq!(built.body["coverage_percent"], json!(82));

    let built = entry
        .build_request(&object(json!({
            "workspace_id": "ws-1",
            "cases": [{"name": "suite::passes", "status": "passed"}]
        })))
        .expect("omitted coverage_percent builds");
    assert!(built.body.get("coverage_percent").is_none());

    let error = entry
        .build_request(&object(json!({
            "workspace_id": "ws-1",
            "coverage_percent": 101,
            "cases": [{"name": "suite::passes", "status": "passed"}]
        })))
        .expect_err("coverage over 100 must be rejected");
    assert!(error.to_string().contains("at most 100"), "{error}");
}

#[test]
fn scan_is_one_honest_entry_and_every_binding_serializes() {
    let catalog = action_catalog::catalog();
    let scan_ids: Vec<&str> = catalog
        .actions
        .iter()
        .filter(|entry| entry.id.starts_with("scan."))
        .map(|entry| entry.id.as_str())
        .collect();
    assert_eq!(scan_ids, vec!["scan.run"]);
    for old in ["scan.secret", "scan.dependencies", "scan.iac"] {
        assert!(
            action_catalog::find(old).is_none(),
            "obsolete entry {old} must not exist"
        );
    }

    let entry = action_catalog::find("scan.run").expect("scan.run");
    assert_eq!(entry.group, ActionGroup::Security);
    assert_eq!(entry.binding, ActionBinding::Job(JobKind::Scan));
    assert_eq!(entry.target, ExecutionTarget::Job);
    assert!(entry.requires_source);
    let built = entry
        .build_request(&object(json!({
            "source": {"kind": "workspace", "id": "ws-1"}
        })))
        .expect("scan.run builds");
    assert_eq!(built.path, "/api/jobs");
    assert_eq!(built.body["kind"], "scan");
    assert_eq!(
        serde_json::to_value(&entry.binding).expect("serialize scan binding"),
        json!({"surface": "job", "operation": "scan"})
    );

    for action in &catalog.actions {
        serde_json::to_value(&action.binding)
            .unwrap_or_else(|error| panic!("{} binding does not serialize: {error}", action.id));
        let serialized = serde_json::to_value(&action.binding).expect("binding json");
        assert!(
            serialized.get("surface").is_some(),
            "{} binding has no surface",
            action.id
        );
    }
}

// @verify=CC-U9-08
#[test]
#[allow(clippy::too_many_lines)] // reason: one declarative field-table check for the dev-env resolve action.
fn dev_env_catalog_declares_bounded_fields() {
    let entry = action_catalog::find("dev_env.resolve").expect("dev_env.resolve");
    assert_eq!(entry.group, ActionGroup::DevEnv);
    assert_eq!(entry.target, ExecutionTarget::Workspace);
    assert_eq!(entry.endpoint.method, "POST");
    assert_eq!(entry.endpoint.path, "/api/dev-envs/resolve");
    assert_eq!(
        entry.binding,
        ActionBinding::Route {
            method: "POST",
            path: "/api/dev-envs/resolve"
        }
    );

    for name in [
        "image",
        "setup",
        "services",
        "env",
        "resources",
        "workdir",
        "override",
        "reason",
    ] {
        let descriptor = field(&entry, name);
        match name {
            "override" => assert_eq!(descriptor.kind, FieldKind::Boolean),
            "image" => {
                assert_eq!(descriptor.kind, FieldKind::String);
                assert!(
                    descriptor
                        .limits
                        .as_ref()
                        .and_then(|limits| limits.max_length)
                        .is_some(),
                    "image must be bounded"
                );
            }
            "workdir" => {
                assert_eq!(descriptor.kind, FieldKind::Path);
                assert!(
                    descriptor
                        .limits
                        .as_ref()
                        .and_then(|limits| limits.max_length)
                        .is_some(),
                    "workdir must be bounded"
                );
            }
            "reason" => {
                assert_eq!(descriptor.kind, FieldKind::String);
                assert_eq!(
                    descriptor
                        .limits
                        .as_ref()
                        .and_then(|limits| limits.max_length),
                    Some(1000)
                );
            }
            _ => assert!(
                descriptor
                    .limits
                    .as_ref()
                    .and_then(|limits| limits.max_length)
                    .is_some(),
                "{name} must declare a byte bound"
            ),
        }
    }

    let required: Vec<&str> = entry
        .fields
        .iter()
        .filter(|descriptor| descriptor.required)
        .map(|descriptor| descriptor.name)
        .collect();
    assert_eq!(required, vec!["workspace_id"]);

    let image = "ghcr.io/example/dev@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let built = entry
        .build_request(&object(json!({
            "workspace_id": "00000000-0000-4000-8000-000000000001",
            "image": image,
            "setup": r#"[{"argv":["true"]}]"#,
            "services": r#"[{"name":"web","argv":["serve"]}]"#,
            "env": r#"[{"name":"RUST_LOG","value":"info"}]"#,
            "resources": r#"{"cpu":2,"memory_mi":4096,"disk_gi":20}"#,
            "workdir": ".",
            "override": true,
            "reason": "manifest image outdated"
        })))
        .expect("dev_env.resolve builds");
    assert_eq!(built.method, "POST");
    assert_eq!(built.path, "/api/dev-envs/resolve");
    assert_eq!(built.body["image"], image);
    assert_eq!(built.body["setup"], json!([{"argv": ["true"]}]));
    assert_eq!(
        built.body["services"],
        json!([{"name": "web", "argv": ["serve"]}])
    );
    assert_eq!(
        built.body["env"],
        json!([{"name": "RUST_LOG", "value": "info"}])
    );
    assert_eq!(built.body["resources"]["cpu"], 2);
    assert_eq!(built.body["workdir"], ".");
    assert_eq!(built.body["override"], true);
    assert_eq!(built.body["reason"], "manifest image outdated");
}

/// @verify=CC-U22-02
#[test]
#[allow(clippy::too_many_lines)] // reason: one scenario checks catalog fields, builder, MCP schema and result shape.
fn analyze_clean_code_action_serves_summary_contract() {
    let entry = action_catalog::find("analyze.clean_code").expect("analyze.clean_code action");
    let names = field_names(&entry);
    for documented in [
        "source",
        "report",
        "max_files",
        "max_parameters",
        "coverage_pct",
        "threshold_lines_bp",
        "applied",
        "changed_lines",
    ] {
        assert!(
            names.contains(&documented),
            "analyze.clean_code is missing documented field {documented}"
        );
    }
    let built = entry
        .build_request(&object(json!({
            "source": {"kind": "workspace", "id": "ws-1"},
            "report": "artifact",
            "max_files": 50,
            "max_parameters": 6,
            "coverage_pct": 80,
            "threshold_lines_bp": 8000,
            "applied": "[{\"path\":\"migrations/0001.sql\",\"checksum\":\"abc\"}]"
        })))
        .expect("documented clean-code fields are accepted");
    assert_eq!(built.path, "/api/jobs");
    let parsed: CreateJobRequest =
        serde_json::from_value(built.body).expect("clean-code action builds a job body");
    assert_eq!(parsed.kind, JobKind::Analyze);
    let analyze = parsed.input.analyze.expect("analyze spec");
    assert_eq!(
        analyze.families,
        vec![
            AnalyzeFamily::Duplication,
            AnalyzeFamily::Design,
            AnalyzeFamily::Documentation,
            AnalyzeFamily::DataArchitecture,
            AnalyzeFamily::Tests,
        ]
    );
    assert_eq!(
        analyze.duplication.report,
        coding::domain::DuplicationReportMode::Artifact
    );
    assert_eq!(analyze.documentation.max_files, Some(50));
    assert_eq!(analyze.design.max_parameters, Some(6));
    assert_eq!(
        analyze.tests.coverage.as_ref().and_then(|c| c.coverage_pct),
        Some(80)
    );
    assert_eq!(analyze.tests.thresholds.lines_bp, Some(8000));
    assert_eq!(analyze.data_architecture.applied.len(), 1);

    let tools = coding::mcp::catalog_tool_definitions(&coding::mcp::filter::ToolFilter::all());
    let tool = tools
        .iter()
        .find(|tool| tool["name"] == "coding_action_analyze_clean_code")
        .expect("generated MCP tool for analyze.clean_code");
    let properties = tool["inputSchema"]["properties"]
        .as_object()
        .expect("MCP tool properties");
    for field in &entry.fields {
        assert!(
            properties.contains_key(field.name),
            "MCP tool is missing catalog field {}",
            field.name
        );
    }
    assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    assert!(
        entry.description.contains("coding.clean_code/1"),
        "catalog entry names the summary contract"
    );
    assert!(
        entry.description.contains("result.clean_code"),
        "catalog entry names the durable job-result field"
    );

    let summary = coding::runner::clean_code::summarise(&[]);
    assert_eq!(summary.contract, "coding.clean_code/1");
    let value = serde_json::to_value(&summary).expect("summary serialises");
    assert_eq!(value["contract"], "coding.clean_code/1");
    assert_eq!(value["complete"], false);
    let aspects = value["aspects"].as_array().expect("aspects");
    assert_eq!(aspects.len(), 5);
    for aspect in aspects {
        assert_eq!(aspect["status"], "not_run");
        for key in [
            "aspect",
            "status",
            "findings_total",
            "findings_truncated",
            "severity_counts",
            "checks",
            "findings",
        ] {
            assert!(aspect.get(key).is_some(), "summary aspect missing {key}");
        }
    }
    let mut result =
        coding::runner::result::RunnerResult::new(coding::runner::result::Status::Succeeded, "ok");
    result.clean_code = Some(summary);
    let job = serde_json::to_value(&result).expect("job result serialises");
    assert_eq!(job["clean_code"]["contract"], "coding.clean_code/1");
    assert_eq!(job["clean_code"]["aspects"], value["aspects"]);
}

/// Every Rust gate offers the build selection, and it arrives as typed job options.
#[test]
fn ps5_the_gates_offer_packages_features_and_test_targets() {
    for (id, targets) in [
        ("job.test", true),
        ("job.lint", false),
        ("job.check", false),
        ("job.build", false),
        ("testing.run", true),
        ("testing.coverage", true),
        ("testing.list_tests", true),
    ] {
        let entry = action_catalog::find(id).expect(id);
        assert!(
            field(&entry, "packages")
                .description
                .contains("depend on them are not tested"),
            "{id}"
        );
        assert_eq!(
            field_names(&entry).contains(&"test_targets"),
            targets,
            "{id}"
        );
        let mut payload = json!({
            "source": {"kind": "workspace", "id": "0b6f6a52-3c1e-4d0a-9a55-6f1f1f0c2d11"},
            "packages": ["alpha"],
            "features": ["alpha/tls"]
        });
        if targets {
            payload["test_targets"] = json!(["smoke"]);
        }
        let request = entry.build_request(&object(payload)).expect(id);
        let options = &request.body["input"]["options"];
        assert_eq!(options["packages"], json!(["alpha"]), "{id}: {options}");
        assert_eq!(options["features"], json!(["alpha/tls"]), "{id}: {options}");
        let typed: CreateJobRequest = serde_json::from_value(request.body).expect("a job request");
        let validated = typed.input.validate(typed.kind);
        assert!(validated.is_ok(), "{id}: {validated:?}");
    }
}
