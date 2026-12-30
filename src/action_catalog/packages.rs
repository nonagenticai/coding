//! Catalog entries for package and system-dependency operations (`/api/packages/*`).
//!
//! Every entry binds a static route, describes the request struct's fields with their real
//! bounds, and builds the request body from the typed route structs.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, Endpoint, ExecutionTarget,
    FieldDescriptor,
};
use crate::routes::packages::{
    Ecosystem, PackageAddRequest, PackageInstallRequest, PackageManager, PackageRemoveRequest,
    PackageReplaceRequest, PackageStatusRequest, PackageUpgradeInRangeRequest,
    PackageUpgradeMajorRequest, SystemGenerateRequest, SystemKnownRequest, SystemScriptRequest,
};

const MANAGERS: &[&str] = &["cargo", "uv", "pip", "poetry", "npm", "pnpm", "yarn", "bun"];
const ECOSYSTEMS: &[&str] = &["rust", "python", "javascript"];
const SYSTEM_MANAGERS: &[&str] = &["apt-get", "apk", "dnf", "yum", "brew", "pacman", "zypper"];
const SCRIPT_FORMATS: &[&str] = &["shell"];

const ENDPOINT_STATUS: Endpoint = Endpoint {
    method: "POST",
    path: "/api/packages/status",
};
const ENDPOINT_INSTALL: Endpoint = Endpoint {
    method: "POST",
    path: "/api/packages/install",
};
const ENDPOINT_UPGRADE_IN_RANGE: Endpoint = Endpoint {
    method: "POST",
    path: "/api/packages/upgrade/in-range",
};
const ENDPOINT_UPGRADE_MAJOR: Endpoint = Endpoint {
    method: "POST",
    path: "/api/packages/upgrade/major",
};
const ENDPOINT_UPGRADE_CVE: Endpoint = Endpoint {
    method: "POST",
    path: "/api/packages/upgrade/cve",
};
const ENDPOINT_ADD: Endpoint = Endpoint {
    method: "POST",
    path: "/api/packages/add",
};
const ENDPOINT_REMOVE: Endpoint = Endpoint {
    method: "POST",
    path: "/api/packages/remove",
};
const ENDPOINT_REPLACE: Endpoint = Endpoint {
    method: "POST",
    path: "/api/packages/replace",
};
const ENDPOINT_SYSTEM_KNOWN: Endpoint = Endpoint {
    method: "POST",
    path: "/api/packages/system/known",
};
const ENDPOINT_SYSTEM_DETECT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/packages/system/detect",
};
const ENDPOINT_SYSTEM_DOCKERFILE: Endpoint = Endpoint {
    method: "POST",
    path: "/api/packages/system/dockerfile",
};
const ENDPOINT_SYSTEM_CI: Endpoint = Endpoint {
    method: "POST",
    path: "/api/packages/system/ci",
};
const ENDPOINT_SYSTEM_SCRIPT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/packages/system/script",
};

fn to_request<T: Serialize>(endpoint: Endpoint, value: T) -> Result<ActionRequest, ActionError> {
    let body = serde_json::to_value(value)
        .map_err(|error| ActionError::new(format!("serialize package request: {error}")))?;
    Ok(ActionRequest {
        method: endpoint.method,
        path: endpoint.path,
        body,
    })
}

fn parse_optional<T: DeserializeOwned>(
    values: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<T>, ActionError> {
    match build::string(values, key) {
        Some(raw) => serde_json::from_value::<T>(Value::String(raw))
            .map(Some)
            .map_err(|error| ActionError::field(key, format!("invalid value: {error}"))),
        None => Ok(None),
    }
}

fn workspace_id_field() -> FieldDescriptor {
    FieldDescriptor::string(
        "workspace_id",
        "Workspace",
        "Workspace id returned by workspace create/list; tenant-scoped.",
    )
    .required()
}

fn expected_revision_field() -> FieldDescriptor {
    FieldDescriptor::integer(
        "expected_revision",
        "Expected revision",
        "Workspace revision these edits are based on; refused with revision_conflict when moved.",
        0,
        i64::MAX,
    )
    .required()
}

fn revision_field() -> FieldDescriptor {
    FieldDescriptor::integer(
        "revision",
        "Revision pin",
        "Optional workspace revision pin; refused with revision_conflict when moved.",
        0,
        i64::MAX,
    )
}

fn ecosystem_field() -> FieldDescriptor {
    FieldDescriptor::choice(
        "ecosystem",
        "Ecosystem",
        "Restrict to one ecosystem when the workspace has several.",
        ECOSYSTEMS,
    )
}

fn manifest_field() -> FieldDescriptor {
    FieldDescriptor::path(
        "manifest",
        "Manifest",
        "Restrict to one manifest path inside the workspace.",
    )
    .limits(build::string_limits(512))
}

fn timeout_field() -> FieldDescriptor {
    FieldDescriptor::integer(
        "timeout_seconds",
        "Timeout seconds",
        "Job timeout in seconds; default 900, between 10 and 1800.",
        10,
        1800,
    )
}

fn package_name_field(
    name: &'static str,
    title: &'static str,
    description: &'static str,
) -> FieldDescriptor {
    FieldDescriptor::string(name, title, description).limits(build::string_limits(128))
}

fn build_status(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_STATUS,
        PackageStatusRequest {
            workspace_id: build::required_string(values, "workspace_id")?,
            revision: build::i64_field(values, "revision")?,
        },
    )
}

fn build_install(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_INSTALL,
        PackageInstallRequest {
            workspace_id: build::required_string(values, "workspace_id")?,
            manager: parse_optional::<PackageManager>(values, "manager")?,
            revision: build::i64_field(values, "revision")?,
            timeout_seconds: build::u32_field(values, "timeout_seconds")?,
        },
    )
}

fn build_upgrade_in_range(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_UPGRADE_IN_RANGE,
        PackageUpgradeInRangeRequest {
            workspace_id: build::required_string(values, "workspace_id")?,
            expected_revision: build::i64_field(values, "expected_revision")?.unwrap_or(0),
            packages: build::string_list(values, "packages"),
            apply: build::boolean(values, "apply").unwrap_or(true),
            ecosystem: parse_optional::<Ecosystem>(values, "ecosystem")?,
            timeout_seconds: build::u32_field(values, "timeout_seconds")?,
        },
    )
}

fn build_upgrade_major(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_UPGRADE_MAJOR,
        PackageUpgradeMajorRequest {
            workspace_id: build::required_string(values, "workspace_id")?,
            expected_revision: build::i64_field(values, "expected_revision")?.unwrap_or(0),
            packages: build::string_list(values, "packages"),
            new_constraint: build::string(values, "new_constraint"),
            target_version: build::string(values, "target_version"),
            ecosystem: parse_optional::<Ecosystem>(values, "ecosystem")?,
            manifest: build::string(values, "manifest"),
        },
    )
}

fn build_upgrade_cve(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_UPGRADE_CVE,
        PackageUpgradeMajorRequest {
            workspace_id: build::required_string(values, "workspace_id")?,
            expected_revision: build::i64_field(values, "expected_revision")?.unwrap_or(0),
            packages: build::string_list(values, "packages"),
            new_constraint: build::string(values, "new_constraint"),
            target_version: build::string(values, "target_version"),
            ecosystem: parse_optional::<Ecosystem>(values, "ecosystem")?,
            manifest: build::string(values, "manifest"),
        },
    )
}

fn build_add(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_ADD,
        PackageAddRequest {
            workspace_id: build::required_string(values, "workspace_id")?,
            expected_revision: build::i64_field(values, "expected_revision")?.unwrap_or(0),
            name: build::required_string(values, "name")?,
            version: build::string(values, "version"),
            constraint: build::string(values, "constraint"),
            ecosystem: parse_optional::<Ecosystem>(values, "ecosystem")?,
            manifest: build::string(values, "manifest"),
            dev: build::boolean(values, "dev").unwrap_or(false),
        },
    )
}

fn build_remove(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_REMOVE,
        PackageRemoveRequest {
            workspace_id: build::required_string(values, "workspace_id")?,
            expected_revision: build::i64_field(values, "expected_revision")?.unwrap_or(0),
            name: build::required_string(values, "name")?,
            ecosystem: parse_optional::<Ecosystem>(values, "ecosystem")?,
            manifest: build::string(values, "manifest"),
        },
    )
}

fn build_replace(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_REPLACE,
        PackageReplaceRequest {
            workspace_id: build::required_string(values, "workspace_id")?,
            expected_revision: build::i64_field(values, "expected_revision")?.unwrap_or(0),
            old_name: build::required_string(values, "old_name")?,
            name: build::required_string(values, "name")?,
            version: build::string(values, "version"),
            constraint: build::string(values, "constraint"),
            ecosystem: parse_optional::<Ecosystem>(values, "ecosystem")?,
            manifest: build::string(values, "manifest"),
            dev: build::boolean(values, "dev").unwrap_or(false),
        },
    )
}

fn build_system_known(
    _values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(ENDPOINT_SYSTEM_KNOWN, SystemKnownRequest {})
}

fn build_system_detect(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_SYSTEM_DETECT,
        PackageStatusRequest {
            workspace_id: build::required_string(values, "workspace_id")?,
            revision: build::i64_field(values, "revision")?,
        },
    )
}

fn build_system_generate(
    endpoint: Endpoint,
) -> impl Fn(&serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    move |values| {
        to_request(
            endpoint,
            SystemGenerateRequest {
                workspace_id: build::string(values, "workspace_id"),
                revision: build::i64_field(values, "revision")?,
                dependencies: values
                    .get("dependencies")
                    .map(|_| build::string_list(values, "dependencies")),
            },
        )
    }
}

fn build_system_dockerfile(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    build_system_generate(ENDPOINT_SYSTEM_DOCKERFILE)(values)
}

fn build_system_ci(values: &serde_json::Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_system_generate(ENDPOINT_SYSTEM_CI)(values)
}

fn build_system_script(
    values: &serde_json::Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    to_request(
        ENDPOINT_SYSTEM_SCRIPT,
        SystemScriptRequest {
            workspace_id: build::string(values, "workspace_id"),
            revision: build::i64_field(values, "revision")?,
            packages: values
                .get("packages")
                .map(|_| build::string_list(values, "packages")),
            manager: build::string(values, "manager"),
            format: build::string(values, "format"),
        },
    )
}

fn entry(
    id: &str,
    title: &str,
    description: &str,
    target: ExecutionTarget,
    endpoint: Endpoint,
    fields: Vec<FieldDescriptor>,
    builder: ActionBuilder,
) -> ActionEntry {
    ActionEntry::new(
        id,
        ActionGroup::Packages,
        title,
        description,
        target,
        ActionBinding::Route {
            method: "POST",
            path: endpoint.path,
        },
        endpoint,
        builder,
    )
    .fields(fields)
    .requires_repo()
}

/// Package entries.
#[allow(clippy::too_many_lines)] // reason: declarative catalog table of action entries; splitting it would scatter the registry
#[must_use]
pub fn entries() -> Vec<ActionEntry> {
    vec![
        entry(
            "packages.status",
            "Package inventory",
            "Deterministic manifest/lockfile inventory; registry freshness and CVE data are not queried.",
            ExecutionTarget::Workspace,
            ENDPOINT_STATUS,
            vec![workspace_id_field(), revision_field()],
            build_status,
        ),
        entry(
            "packages.install",
            "Install dependencies",
            "Submit a bounded allowlisted install command job; submission does not prove packages installed.",
            ExecutionTarget::Job,
            ENDPOINT_INSTALL,
            vec![
                workspace_id_field(),
                FieldDescriptor::choice(
                    "manager",
                    "Manager",
                    "Manager to use; omitted requires exactly one detected manager.",
                    MANAGERS,
                ),
                revision_field(),
                timeout_field(),
            ],
            build_install,
        )
        .destructive(),
        entry(
            "packages.upgrade_in_range",
            "Upgrade dependencies in range",
            "Submit the existing dependency_upgrade job to rewrite Cargo.lock, uv.lock or a JavaScript lockfile (package-lock.json/pnpm-lock.yaml/bun.lock) within manifest constraints.",
            ExecutionTarget::Job,
            ENDPOINT_UPGRADE_IN_RANGE,
            vec![
                workspace_id_field(),
                expected_revision_field(),
                FieldDescriptor::list(
                    "packages",
                    "Packages",
                    "Restrict to these direct package names; empty means every outdated package.",
                ),
                FieldDescriptor::boolean(
                    "apply",
                    "Apply",
                    "Rewrite the lockfile (default true).",
                )
                .default_value(serde_json::json!(true)),
                ecosystem_field(),
                timeout_field(),
            ],
            build_upgrade_in_range,
        )
        .destructive(),
        entry(
            "packages.upgrade_major",
            "Upgrade major versions",
            "Rewrite manifest constraints from explicit new_constraint/target_version; registry lookup is unavailable deterministically.",
            ExecutionTarget::Workspace,
            ENDPOINT_UPGRADE_MAJOR,
            vec![
                workspace_id_field(),
                expected_revision_field(),
                FieldDescriptor::list(
                    "packages",
                    "Packages",
                    "Packages whose manifest constraints should be rewritten.",
                ),
                FieldDescriptor::string(
                    "new_constraint",
                    "New constraint",
                    "New constraint/specifier to write (e.g. >=3,<4 or ^3.0.0).",
                )
                .limits(build::string_limits(128)),
                FieldDescriptor::string(
                    "target_version",
                    "Target version",
                    "Target version; a deterministic constraint is derived when new_constraint is absent.",
                )
                .limits(build::string_limits(64)),
                ecosystem_field(),
                manifest_field(),
            ],
            build_upgrade_major,
        )
        .destructive(),
        entry(
            "packages.upgrade_cve",
            "Upgrade dependencies for CVEs",
            "Apply caller-supplied fix constraints to manifest entries; no advisory database is consulted and no clean CVE verdict is claimed.",
            ExecutionTarget::Workspace,
            ENDPOINT_UPGRADE_CVE,
            vec![
                workspace_id_field(),
                expected_revision_field(),
                FieldDescriptor::list(
                    "packages",
                    "Packages",
                    "Packages whose manifest constraints should be rewritten from caller-supplied fixes.",
                ),
                FieldDescriptor::string(
                    "new_constraint",
                    "Fix constraint",
                    "Caller-supplied fixed constraint to write.",
                )
                .limits(build::string_limits(128)),
                FieldDescriptor::string(
                    "target_version",
                    "Fixed version",
                    "Caller-supplied fixed version.",
                )
                .limits(build::string_limits(64)),
                ecosystem_field(),
                manifest_field(),
            ],
            build_upgrade_cve,
        )
        .destructive(),
        entry(
            "packages.add",
            "Add dependency",
            "Add one dependency entry to a workspace manifest; lockfile is not updated.",
            ExecutionTarget::Workspace,
            ENDPOINT_ADD,
            vec![
                workspace_id_field(),
                expected_revision_field(),
                package_name_field("name", "Package", "Dependency package name.").required(),
                FieldDescriptor::string("version", "Version", "Optional exact version.")
                    .limits(build::string_limits(64)),
                FieldDescriptor::string("constraint", "Constraint", "Optional constraint/specifier.")
                    .limits(build::string_limits(128)),
                ecosystem_field(),
                manifest_field(),
                FieldDescriptor::boolean("dev", "Dev dependency", "Add to dev dependencies."),
            ],
            build_add,
        )
        .destructive(),
        entry(
            "packages.remove",
            "Remove dependency",
            "Remove one dependency entry from a workspace manifest; lockfile is not updated.",
            ExecutionTarget::Workspace,
            ENDPOINT_REMOVE,
            vec![
                workspace_id_field(),
                expected_revision_field(),
                package_name_field("name", "Package", "Dependency package name to remove.")
                    .required(),
                ecosystem_field(),
                manifest_field(),
            ],
            build_remove,
        )
        .destructive(),
        entry(
            "packages.replace",
            "Replace dependency",
            "Atomically remove one dependency entry and add its replacement in a workspace manifest; lockfile is not updated.",
            ExecutionTarget::Workspace,
            ENDPOINT_REPLACE,
            vec![
                workspace_id_field(),
                expected_revision_field(),
                package_name_field("old_name", "Old package", "Existing dependency to remove.")
                    .required(),
                package_name_field("name", "New package", "Replacement dependency to add.")
                    .required(),
                FieldDescriptor::string("version", "Version", "Optional exact version.")
                    .limits(build::string_limits(64)),
                FieldDescriptor::string("constraint", "Constraint", "Optional constraint/specifier.")
                    .limits(build::string_limits(128)),
                ecosystem_field(),
                manifest_field(),
                FieldDescriptor::boolean("dev", "Dev dependency", "Add replacement to dev dependencies."),
            ],
            build_replace,
        )
        .destructive(),
        entry(
            "packages.system_known",
            "Known system dependencies",
            "List the deterministic mapping table of dependency names to apt/yum/brew/apk packages.",
            ExecutionTarget::Workspace,
            ENDPOINT_SYSTEM_KNOWN,
            Vec::new(),
            build_system_known,
        ),
        entry(
            "packages.system_detect",
            "Detect system dependencies",
            "Detect mapped system dependencies from workspace manifests, imports, includes and markers with evidence.",
            ExecutionTarget::Workspace,
            ENDPOINT_SYSTEM_DETECT,
            vec![workspace_id_field(), revision_field()],
            build_system_detect,
        ),
        entry(
            "packages.system_dockerfile",
            "System deps Dockerfile snippet",
            "Generate deterministic Dockerfile apt-get lines from explicit packages or workspace detection; nothing is executed.",
            ExecutionTarget::Workspace,
            ENDPOINT_SYSTEM_DOCKERFILE,
            vec![
                FieldDescriptor::string(
                    "workspace_id",
                    "Workspace",
                    "Workspace id for detection; required when dependencies is omitted.",
                )
                .limits(build::string_limits(64)),
                revision_field(),
                FieldDescriptor::list(
                    "dependencies",
                    "Apt packages",
                    "Explicit apt package names; when present, workspace detection is skipped.",
                ),
            ],
            build_system_dockerfile,
        ),
        entry(
            "packages.system_ci",
            "System deps CI setup",
            "Generate deterministic CI setup script and GitHub Actions step from explicit packages or workspace detection; nothing is executed.",
            ExecutionTarget::Workspace,
            ENDPOINT_SYSTEM_CI,
            vec![
                FieldDescriptor::string(
                    "workspace_id",
                    "Workspace",
                    "Workspace id for detection; required when dependencies is omitted.",
                )
                .limits(build::string_limits(64)),
                revision_field(),
                FieldDescriptor::list(
                    "dependencies",
                    "Apt packages",
                    "Explicit apt package names; when present, workspace detection is skipped.",
                ),
            ],
            build_system_ci,
        ),
        entry(
            "packages.system_script",
            "System deps install script",
            "Generate a deterministic shell install script for explicit packages or workspace detection with a chosen package manager; nothing is executed.",
            ExecutionTarget::Workspace,
            ENDPOINT_SYSTEM_SCRIPT,
            vec![
                FieldDescriptor::string(
                    "workspace_id",
                    "Workspace",
                    "Workspace id for detection; required when packages is omitted.",
                )
                .limits(build::string_limits(64)),
                revision_field(),
                FieldDescriptor::list(
                    "packages",
                    "Packages",
                    "Explicit package names for the target manager; when present, workspace detection is skipped.",
                ),
                FieldDescriptor::choice(
                    "manager",
                    "Manager",
                    "Target package manager; defaults to apt-get.",
                    SYSTEM_MANAGERS,
                ),
                FieldDescriptor::choice(
                    "format",
                    "Format",
                    "Script format; only shell is supported.",
                    SCRIPT_FORMATS,
                )
                .default_value(serde_json::json!("shell")),
            ],
            build_system_script,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::*;

    fn object(value: &Value) -> Map<String, Value> {
        value.as_object().expect("object").clone()
    }

    #[test]
    fn system_script_entry_is_declared_with_typed_fields() {
        let entries = entries();
        assert_eq!(entries.len(), 13);
        let entry = entries
            .iter()
            .find(|entry| entry.id == "packages.system_script")
            .expect("packages.system_script");
        assert_eq!(entry.group, ActionGroup::Packages);
        assert_eq!(entry.target, ExecutionTarget::Workspace);
        assert_eq!(entry.endpoint.method, "POST");
        assert_eq!(entry.endpoint.path, "/api/packages/system/script");
        let names: Vec<&str> = entry.fields.iter().map(|field| field.name).collect();
        assert_eq!(
            names,
            vec!["workspace_id", "revision", "packages", "manager", "format"]
        );
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.id == "packages.system_script")
                .count(),
            1
        );
    }

    #[test]
    fn system_script_builder_emits_typed_request_and_validates_fields() {
        let entry =
            crate::action_catalog::find("packages.system_script").expect("packages.system_script");
        let built = entry
            .build_request(&object(&json!({
                "workspace_id": "ws-1",
                "revision": 3,
                "manager": "apk"
            })))
            .expect("build");
        assert_eq!(built.method, "POST");
        assert_eq!(built.path, "/api/packages/system/script");
        assert_eq!(built.body["workspace_id"], "ws-1");
        assert_eq!(built.body["revision"], 3);
        assert_eq!(built.body["manager"], "apk");
        assert_eq!(built.body["format"], "shell");
        assert!(built.body.get("packages").is_none());

        let explicit = entry
            .build_request(&object(&json!({
                "packages": ["libssl-dev", "pkg-config"],
                "manager": "brew",
                "format": "shell"
            })))
            .expect("explicit build");
        assert_eq!(
            explicit.body["packages"],
            json!(["libssl-dev", "pkg-config"])
        );
        assert_eq!(explicit.body["manager"], "brew");
        assert!(explicit.body.get("workspace_id").is_none());

        let bad_manager = entry
            .build_request(&object(&json!({"manager": "choco"})))
            .expect_err("unsupported manager must fail field validation");
        assert!(bad_manager.to_string().contains("manager"));
        let bad_format = entry
            .build_request(&object(&json!({"format": "powershell"})))
            .expect_err("unsupported format must fail field validation");
        assert!(bad_format.to_string().contains("format"));
    }
}
