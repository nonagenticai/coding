//! Catalog entries for tenant-scoped project routes: a group of workspaces (repositories) with a
//! combined code graph, statistics and architecture collection. Every route is a static-path
//! `POST` carrying the project id in the body, scoped by `X-Tenant-Id`.

use serde_json::{Map, Value, json};

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, Endpoint, ExecutionTarget,
    FieldDescriptor, FieldKind, FieldLimits,
};

const PROJECT_NAME_BYTES: usize = 200;
const PROJECT_ID_BYTES: usize = 64;
const ANALYSES: &[&str] = &["cycles", "coupling", "routes", "dead_code", "boundaries"];

fn endpoint(path: &'static str) -> Endpoint {
    Endpoint {
        method: "POST",
        path,
    }
}

#[allow(clippy::too_many_arguments)] // reason: one route entry mirrors its endpoint contract.
fn route_entry(
    id: &str,
    title: &str,
    description: &str,
    path: &'static str,
    fields: Vec<FieldDescriptor>,
    builder: ActionBuilder,
    destructive: bool,
) -> ActionEntry {
    let entry = ActionEntry::new(
        id,
        ActionGroup::Projects,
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
    .fields(fields);
    if destructive {
        entry.destructive()
    } else {
        entry
    }
}

fn project_id_field() -> FieldDescriptor {
    FieldDescriptor::string("id", "Project id", "Tenant-owned project UUID.")
        .required()
        .limits(build::string_limits(PROJECT_ID_BYTES))
}

fn workspace_id_field() -> FieldDescriptor {
    FieldDescriptor::string(
        "workspace_id",
        "Workspace id",
        "Tenant-owned workspace UUID to attach to or detach from the project.",
    )
    .required()
    .limits(build::string_limits(PROJECT_ID_BYTES))
}

fn project_name_field(required: bool) -> FieldDescriptor {
    let field = FieldDescriptor::string(
        "name",
        "Name",
        "Project or repository name, 1..=200 bytes after trimming.",
    )
    .limits(build::string_limits(PROJECT_NAME_BYTES));
    if required { field.required() } else { field }
}

fn scope_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::list(
            "include",
            "Include globs",
            "Keep only paths matching these globs.",
        ),
        FieldDescriptor::list(
            "exclude",
            "Exclude globs",
            "Skip paths matching these globs.",
        ),
        FieldDescriptor::list(
            "languages",
            "Languages",
            "Restrict analysis to these language names.",
        ),
    ]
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

fn insert_opt_list(out: &mut Map<String, Value>, values: &Map<String, Value>, key: &str) {
    let items = build::string_list(values, key);
    if !items.is_empty() {
        out.insert(key.to_owned(), json!(items));
    }
}

fn finish(path: &'static str, body: Map<String, Value>) -> ActionRequest {
    ActionRequest {
        method: "POST",
        path,
        body: Value::Object(body),
    }
}

fn build_create(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "name".to_owned(),
        Value::String(build::required_string(values, "name")?),
    );
    Ok(finish("/api/projects", body))
}

fn build_list(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    insert_opt_i64(&mut body, values, "limit")?;
    Ok(finish("/api/projects/list", body))
}

fn build_get(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "id".to_owned(),
        Value::String(build::required_string(values, "id")?),
    );
    Ok(finish("/api/projects/get", body))
}

fn build_delete(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "id".to_owned(),
        Value::String(build::required_string(values, "id")?),
    );
    Ok(finish("/api/projects/delete", body))
}

fn build_add_repo(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "id".to_owned(),
        Value::String(build::required_string(values, "id")?),
    );
    body.insert(
        "workspace_id".to_owned(),
        Value::String(build::required_string(values, "workspace_id")?),
    );
    insert_opt_str(&mut body, values, "name");
    Ok(finish("/api/projects/add_repo", body))
}

fn build_remove_repo(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "id".to_owned(),
        Value::String(build::required_string(values, "id")?),
    );
    body.insert(
        "workspace_id".to_owned(),
        Value::String(build::required_string(values, "workspace_id")?),
    );
    Ok(finish("/api/projects/remove_repo", body))
}

fn build_graph(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "id".to_owned(),
        Value::String(build::required_string(values, "id")?),
    );
    for key in ["include", "exclude", "languages", "analyses"] {
        insert_opt_list(&mut body, values, key);
    }
    Ok(finish("/api/projects/graph", body))
}

fn build_scope(
    path: &'static str,
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "id".to_owned(),
        Value::String(build::required_string(values, "id")?),
    );
    for key in ["include", "exclude", "languages"] {
        insert_opt_list(&mut body, values, key);
    }
    Ok(finish(path, body))
}

fn build_stats(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_scope("/api/projects/stats", values)
}

fn build_architecture(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_scope("/api/projects/architecture", values)
}

/// Catalog entries for every tenant-scoped `/api/projects/*` route.
#[allow(clippy::too_many_lines)] // reason: declarative catalog table of action entries; splitting it would scatter the registry
#[must_use]
pub fn entries() -> Vec<ActionEntry> {
    vec![
        route_entry(
            "projects.create",
            "Create project",
            "Create an empty tenant-scoped project grouping. Repositories are attached separately \
             with projects.add_repo.",
            "/api/projects",
            vec![project_name_field(true)],
            build_create,
            true,
        ),
        route_entry(
            "projects.list",
            "List projects",
            "List the tenant's projects newest first, each with its attached repositories.",
            "/api/projects/list",
            vec![
                FieldDescriptor::integer(
                    "limit",
                    "Limit",
                    "Maximum projects returned, 1..=200 (default 50).",
                    1,
                    200,
                )
                .default_value(json!(50)),
            ],
            build_list,
            false,
        ),
        route_entry(
            "projects.get",
            "Get project",
            "Read one project and its attached repositories.",
            "/api/projects/get",
            vec![project_id_field()],
            build_get,
            false,
        ),
        route_entry(
            "projects.delete",
            "Delete project",
            "Delete a project grouping. Its workspaces and their files stay intact.",
            "/api/projects/delete",
            vec![project_id_field()],
            build_delete,
            true,
        ),
        route_entry(
            "projects.add_repo",
            "Add repository to project",
            "Attach an existing tenant workspace to a project as a named repository. Duplicate \
             workspaces or names answer 409.",
            "/api/projects/add_repo",
            vec![
                project_id_field(),
                workspace_id_field(),
                project_name_field(false),
            ],
            build_add_repo,
            true,
        ),
        route_entry(
            "projects.remove_repo",
            "Remove repository from project",
            "Detach a workspace from a project. The workspace itself is untouched.",
            "/api/projects/remove_repo",
            vec![project_id_field(), workspace_id_field()],
            build_remove_repo,
            true,
        ),
        route_entry(
            "projects.graph",
            "Project code graph",
            "Build the combined, repo-namespaced code graph for a project within an optional \
             scope, with per-repository status and errors.",
            "/api/projects/graph",
            {
                let mut fields = vec![project_id_field()];
                fields.extend(scope_fields());
                fields.push(
                    FieldDescriptor::list(
                        "analyses",
                        "Graph analyses",
                        "Optional graph analyses: cycles, coupling, routes, dead_code or boundaries.",
                    )
                    .item_kind(FieldKind::Enum)
                    .enum_values(ANALYSES)
                    .limits(FieldLimits {
                        max_items: Some(ANALYSES.len()),
                        ..FieldLimits::default()
                    }),
                );
                fields
            },
            build_graph,
            false,
        ),
        route_entry(
            "projects.stats",
            "Project statistics",
            "Combined file, language and graph statistics for a project and each repository \
             within an optional scope.",
            "/api/projects/stats",
            {
                let mut fields = vec![project_id_field()];
                fields.extend(scope_fields());
                fields
            },
            build_stats,
            false,
        ),
        route_entry(
            "projects.architecture",
            "Project architecture",
            "Per-repository architecture bundles for a project within an optional scope.",
            "/api/projects/architecture",
            {
                let mut fields = vec![project_id_field()];
                fields.extend(scope_fields());
                fields
            },
            build_architecture,
            false,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::*;

    fn sample(entry: &ActionEntry) -> Map<String, Value> {
        let mut values = Map::new();
        for field in &entry.fields {
            if !field.required {
                continue;
            }
            let value = match field.kind {
                FieldKind::Integer => json!(
                    field
                        .limits
                        .as_ref()
                        .and_then(|limits| limits.min)
                        .unwrap_or(1)
                ),
                FieldKind::List => json!([]),
                _ => json!("example"),
            };
            values.insert(field.name.to_owned(), value);
        }
        values
    }

    #[test]
    fn every_project_entry_builds_its_declared_endpoint_and_valid_request_body() {
        let entries = entries();
        assert_eq!(entries.len(), 9);
        for entry in &entries {
            let built = entry
                .build_request(&sample(entry))
                .unwrap_or_else(|error| panic!("{} builder failed: {error}", entry.id));
            assert_eq!(built.method, "POST", "{}", entry.id);
            assert_eq!(built.path, entry.endpoint.path, "{}", entry.id);
            let body = built.body.as_object().expect("object body");
            let expects_id = !matches!(entry.id.as_str(), "projects.create" | "projects.list");
            assert_eq!(
                body.contains_key("id"),
                expects_id,
                "{} id presence",
                entry.id
            );
            if let ActionBinding::Route { path, .. } = entry.binding {
                assert_eq!(path, entry.endpoint.path, "{}", entry.id);
            }
        }
    }

    #[test]
    fn project_entries_cover_every_registered_route() {
        let spec = crate::openapi();
        let registered: Vec<&str> = spec
            .paths
            .paths
            .iter()
            .filter(|(path, item)| path.starts_with("/api/projects") && item.post.is_some())
            .map(|(path, _)| path.as_str())
            .collect();
        let mut expected = vec![
            "/api/projects",
            "/api/projects/list",
            "/api/projects/get",
            "/api/projects/delete",
            "/api/projects/add_repo",
            "/api/projects/remove_repo",
            "/api/projects/graph",
            "/api/projects/stats",
            "/api/projects/architecture",
        ];
        assert_eq!(
            registered.len(),
            expected.len(),
            "registered: {registered:?}"
        );
        for path in &expected {
            assert!(
                registered.contains(path),
                "POST {path} is not registered in OpenAPI"
            );
        }
        expected.sort_unstable();
        let mut catalog_paths: Vec<&str> =
            entries().iter().map(|entry| entry.endpoint.path).collect();
        catalog_paths.sort_unstable();
        assert_eq!(catalog_paths, expected);
    }

    #[test]
    fn project_entry_fields_validate_before_the_builder() {
        let create = crate::action_catalog::find("projects.create").expect("projects.create");
        assert!(
            create
                .build_request(
                    &json!({"name": "x".repeat(201)})
                        .as_object()
                        .expect("object")
                        .clone()
                )
                .is_err()
        );
        let add_repo = crate::action_catalog::find("projects.add_repo").expect("add_repo");
        let built = add_repo
            .build_request(
                &json!({
                    "id": "00000000-0000-4000-8000-000000000001",
                    "workspace_id": "00000000-0000-4000-8000-000000000002",
                    "name": "billing"
                })
                .as_object()
                .expect("object")
                .clone(),
            )
            .expect("build");
        assert_eq!(
            built.body["id"],
            json!("00000000-0000-4000-8000-000000000001")
        );
        assert_eq!(
            built.body["workspace_id"],
            json!("00000000-0000-4000-8000-000000000002")
        );
        assert_eq!(built.body["name"], json!("billing"));
    }
}
