//! `GET /api/capabilities`: one machine-readable document describing the toolchain profiles,
//! the compiled-in plans and tools each profile supports, the accepted job kinds, and the
//! code-intelligence document schemas. Static: no database and no tenant header (like `/health`).

use axum::Json;
use serde::Serialize;

/// One toolchain profile and what a job may ask it to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileCapability {
    pub name: &'static str,
    pub markers: &'static [&'static str],
    pub job_kinds: &'static [&'static str],
    pub tools: &'static [&'static str],
    pub test_types: &'static [&'static str],
    pub coverage: bool,
    pub test_discovery: bool,
}

/// One accepted job kind and where it executes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobKindCapability {
    pub name: &'static str,
    pub execution: &'static str,
}

/// The capabilities document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Capabilities {
    pub service: &'static str,
    pub profiles: Vec<ProfileCapability>,
    pub job_kinds: Vec<JobKindCapability>,
    pub unsupported_kinds: &'static [&'static str],
    pub schemas: &'static [&'static str],
}

const PROFILES: &[ProfileCapability] = &[
    ProfileCapability {
        name: "rust",
        markers: &["Cargo.toml"],
        job_kinds: &["test", "lint", "build", "check"],
        tools: &[
            "cargo fmt",
            "cargo clippy",
            "cargo build",
            "cargo nextest",
            "cargo test --doc",
        ],
        test_types: &["unit", "doc"],
        coverage: false,
        test_discovery: false,
    },
    ProfileCapability {
        name: "python",
        markers: &["pyproject.toml", "uv.lock"],
        job_kinds: &["test", "lint", "check"],
        tools: &[
            "uv lock",
            "uv sync",
            "ruff check",
            "ruff format",
            "ty check",
            "pytest",
        ],
        test_types: &["unit"],
        coverage: false,
        test_discovery: false,
    },
    ProfileCapability {
        name: "js",
        markers: &["package.json", "tsconfig.json"],
        job_kinds: &["test", "lint", "build", "check"],
        tools: &[
            "bun|npm|pnpm install",
            "<pm> run lint",
            "<pm> test",
            "<pm> run build",
        ],
        test_types: &["unit"],
        coverage: false,
        test_discovery: false,
    },
    ProfileCapability {
        name: "go",
        markers: &["go.mod"],
        job_kinds: &["test", "lint", "build", "check"],
        tools: &["gofmt", "go vet", "go build", "go test -json"],
        test_types: &["unit"],
        coverage: false,
        test_discovery: false,
    },
    ProfileCapability {
        name: "c",
        markers: &["CMakeLists.txt", "Makefile"],
        job_kinds: &["test", "lint", "build", "check"],
        tools: &["clang-format", "cmake", "ctest", "make"],
        test_types: &["unit"],
        coverage: false,
        test_discovery: false,
    },
];

const JOB_KINDS: &[JobKindCapability] = &[
    JobKindCapability {
        name: "test",
        execution: "pod",
    },
    JobKindCapability {
        name: "lint",
        execution: "pod",
    },
    JobKindCapability {
        name: "build",
        execution: "pod",
    },
    JobKindCapability {
        name: "check",
        execution: "pod",
    },
    JobKindCapability {
        name: "command",
        execution: "pod",
    },
    JobKindCapability {
        name: "evaluate",
        execution: "pod",
    },
    JobKindCapability {
        name: "format",
        execution: "pod",
    },
    JobKindCapability {
        name: "lock",
        execution: "pod",
    },
    JobKindCapability {
        name: "analyze",
        execution: "pod",
    },
    JobKindCapability {
        name: "scan",
        execution: "pod",
    },
    JobKindCapability {
        name: "sbom",
        execution: "pod",
    },
    JobKindCapability {
        name: "image_scan",
        execution: "pod",
    },
    JobKindCapability {
        name: "parity_openapi",
        execution: "pod",
    },
    JobKindCapability {
        name: "github_op",
        execution: "worker",
    },
    JobKindCapability {
        name: "github",
        execution: "worker",
    },
    JobKindCapability {
        name: "dependency_upgrade",
        execution: "pod",
    },
    JobKindCapability {
        name: "crate_map",
        execution: "pod",
    },
    JobKindCapability {
        name: "repo_create",
        execution: "worker",
    },
    JobKindCapability {
        name: "repo_tree",
        execution: "worker",
    },
    JobKindCapability {
        name: "repo_file",
        execution: "worker",
    },
    JobKindCapability {
        name: "graph",
        execution: "worker",
    },
    JobKindCapability {
        name: "diagram",
        execution: "worker",
    },
    JobKindCapability {
        name: "architecture",
        execution: "worker",
    },
    JobKindCapability {
        name: "traceability",
        execution: "worker",
    },
    JobKindCapability {
        name: "impact",
        execution: "worker",
    },
];

const UNSUPPORTED_KINDS: &[&str] = &["parity_schema", "parity_behaviour", "parity_perf"];
const SCHEMAS: &[&str] = &[
    "coding.graph/1",
    "coding.analyses/1",
    "coding.architecture/1",
    "coding.diagram/1",
    "coding.traceability/1",
    "coding.impact/1",
];

fn capabilities_doc() -> Capabilities {
    Capabilities {
        service: "coding",
        profiles: PROFILES.to_vec(),
        job_kinds: JOB_KINDS.to_vec(),
        unsupported_kinds: UNSUPPORTED_KINDS,
        schemas: SCHEMAS,
    }
}

/// Static service capabilities: profiles with markers/tools/kinds/test types, accepted job kinds
/// with their execution side, refused kinds, and code-intelligence schema versions.
#[utoipa::path(
    get,
    path = "/api/capabilities",
    tag = "meta",
    responses((status = 200, description = "Static service capability document"))
)]
pub async fn capabilities() -> Json<Capabilities> {
    Json(capabilities_doc())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_lists_profiles_kinds_and_schemas() {
        let doc = capabilities_doc();
        let names: Vec<&str> = doc.profiles.iter().map(|profile| profile.name).collect();
        assert_eq!(names, vec!["rust", "python", "js", "go", "c"]);
        let rust = doc
            .profiles
            .iter()
            .find(|profile| profile.name == "rust")
            .expect("rust profile");
        assert!(rust.tools.contains(&"cargo clippy"));
        assert!(rust.job_kinds.contains(&"check"));
        assert!(
            doc.job_kinds
                .iter()
                .any(|kind| kind.name == "github_op" && kind.execution == "worker")
        );
        assert!(
            doc.job_kinds
                .iter()
                .any(|kind| kind.name == "test" && kind.execution == "pod")
        );
        assert!(
            doc.job_kinds
                .iter()
                .any(|kind| kind.name == "graph" && kind.execution == "worker")
        );
        assert!(
            doc.job_kinds
                .iter()
                .any(|kind| kind.name == "diagram" && kind.execution == "worker")
        );
        assert!(doc.unsupported_kinds.contains(&"parity_schema"));
        assert!(doc.schemas.contains(&"coding.graph/1"));
    }
}
