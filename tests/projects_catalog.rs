//! Catalog completeness tests for the tenant-scoped `/api/projects/*` routes. No database is
//! needed: the catalog is static and route registration is checked through the `OpenAPI` document.

use serde_json::{Map, Value, json};

use coding::action_catalog::{self, ActionBinding, ActionGroup, ExecutionTarget, FieldKind};
use coding::openapi;

const PROJECT_ROUTES: &[(&str, bool)] = &[
    ("/api/projects", true),
    ("/api/projects/list", false),
    ("/api/projects/get", false),
    ("/api/projects/delete", true),
    ("/api/projects/add_repo", true),
    ("/api/projects/remove_repo", true),
    ("/api/projects/graph", false),
    ("/api/projects/stats", false),
    ("/api/projects/architecture", false),
];

#[test]
fn openapi_documents_every_project_route() {
    let spec = serde_json::to_value(openapi()).expect("openapi");
    for (path, _) in PROJECT_ROUTES {
        assert!(
            spec["paths"][path]["post"].is_object(),
            "POST {path} is missing from the OpenAPI document"
        );
    }
}

#[test]
fn catalog_has_one_typed_entry_per_project_route() {
    let catalog = action_catalog::catalog();
    let entries: Vec<_> = catalog
        .actions
        .iter()
        .filter(|entry| entry.group == ActionGroup::Projects)
        .collect();
    assert_eq!(entries.len(), PROJECT_ROUTES.len(), "projects group size");
    let mut ids = std::collections::BTreeSet::new();
    for entry in &entries {
        assert!(ids.insert(entry.id.clone()), "duplicate id {}", entry.id);
    }
    for (path, destructive) in PROJECT_ROUTES {
        let entry = entries
            .iter()
            .find(|entry| entry.endpoint.path == *path)
            .unwrap_or_else(|| panic!("no catalog entry for {path}"));
        assert_eq!(entry.endpoint.method, "POST");
        assert_eq!(
            entry.binding,
            ActionBinding::Route {
                method: "POST",
                path
            }
        );
        assert_eq!(
            entry.target,
            ExecutionTarget::Workspace,
            "{} target",
            entry.id
        );
        assert_eq!(
            entry.destructive, *destructive,
            "{} destructive flag",
            entry.id
        );
        assert!(!entry.fields.is_empty(), "{} has no fields", entry.id);
        for field in &entry.fields {
            if field.kind == FieldKind::Enum {
                assert!(!field.enum_values.is_empty(), "{} {}", entry.id, field.name);
            }
        }
    }
    // Required fields alone must produce a request targeting the declared route.
    for entry in &entries {
        let required: Map<String, Value> = entry
            .fields
            .iter()
            .filter(|field| field.required)
            .map(|field| {
                let value = match field.kind {
                    FieldKind::Enum => {
                        json!(field.enum_values.first().copied().unwrap_or("example"))
                    }
                    _ => json!("example"),
                };
                (field.name.to_owned(), value)
            })
            .collect();
        let built = entry
            .build_request(&required)
            .unwrap_or_else(|error| panic!("{} builder: {error}", entry.id));
        assert_eq!(built.path, entry.endpoint.path, "{}", entry.id);
        assert_eq!(built.method, "POST", "{}", entry.id);
    }
}

#[test]
fn project_builders_emit_the_route_request_shapes() {
    let add = action_catalog::find("projects.add_repo").expect("projects.add_repo");
    let built = add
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
        .expect("build add_repo");
    assert_eq!(built.path, "/api/projects/add_repo");
    let body: coding::routes::projects::AddRepoRequest =
        serde_json::from_value(built.body).expect("AddRepoRequest");
    assert_eq!(body.name.as_deref(), Some("billing"));

    let graph = action_catalog::find("projects.graph").expect("projects.graph");
    let built = graph
        .build_request(
            &json!({
                "id": "project-1",
                "include": ["src/**"],
                "analyses": ["cycles", "dead_code"]
            })
            .as_object()
            .expect("object")
            .clone(),
        )
        .expect("build graph");
    assert_eq!(built.path, "/api/projects/graph");
    let body: coding::routes::projects::ProjectGraphRequest =
        serde_json::from_value(built.body).expect("ProjectGraphRequest");
    assert_eq!(body.include, vec!["src/**"]);
    assert_eq!(body.analyses, vec!["cycles", "dead_code"]);

    let stats = action_catalog::find("projects.stats").expect("projects.stats");
    let built = stats
        .build_request(
            &json!({"id": "project-1", "languages": ["rust"]})
                .as_object()
                .expect("object")
                .clone(),
        )
        .expect("build stats");
    let body: coding::routes::projects::ProjectScopeRequest =
        serde_json::from_value(built.body).expect("ProjectScopeRequest");
    assert_eq!(body.languages, vec!["rust"]);
}

#[test]
fn project_fields_validate_before_the_route() {
    let create = action_catalog::find("projects.create").expect("projects.create");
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
    let get = action_catalog::find("projects.get").expect("projects.get");
    assert!(
        get.build_request(&Map::new()).is_err(),
        "projects.get requires id"
    );
    let graph = action_catalog::find("projects.graph").expect("projects.graph");
    assert!(
        graph
            .build_request(
                &json!({"id": "project-1", "analyses": ["not-an-analysis"]})
                    .as_object()
                    .expect("object")
                    .clone()
            )
            .is_err(),
        "unknown analysis names are rejected"
    );
}
