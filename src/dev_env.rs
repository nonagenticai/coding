//! Dev-environment definition and resolution (`coding.dev_env_spec/1`, U9).
//!
//! A workspace resolves one closed, bounded dev-environment spec from the first source that
//! exists, recording where it came from:
//!
//! 1. the repository manifest `.coding/dev-env.json` in the workspace tree at the resolved
//!    revision (closed, `deny_unknown_fields`, at most 32 KiB);
//! 2. a caller-supplied definition of the same shape (conveyor or Claude session), accepted when
//!    the repository has no manifest, or replacing a manifest only with `override: true` and a
//!    non-empty reason;
//! 3. ecosystem detection from markers at the workspace root — or, when the request carries a
//!    lone `workdir`, under that directory (`Cargo.toml` + `Cargo.lock`, `pyproject.toml` +
//!    `uv.lock`, `package.json`/`tsconfig.json`, `go.mod`, `CMakeLists.txt`/`Makefile`,
//!    `pom.xml`/`build.gradle(.kts)`, `*.csproj`/`*.sln`), resolving the deployment's built-in
//!    profile image (`CODING_DEV_ENV_IMAGE`, falling back to `CODING_RUNNER_IMAGE` — the
//!    digest-pinned runner image that carries every profile's toolchain) and recording the
//!    inspected directory as the spec `workdir`; a repository that matches nothing, or a
//!    deployment with no built-in image configured, is a typed 400 `dev_env_not_defined`.
//!
//! Validation runs before any record, builder Pod or dev container exists: malformed JSON,
//! unknown fields, over-cap values, escaping paths, disallowed ports, secret-shaped env names
//! and images outside the registry allowlist are typed 400s. The resolved spec and its
//! provenance are recorded in `workspace_dev_envs`; a Containerfile build is content-addressed by
//! hash and cached in `dev_env_image_builds`, so the same content resolves to the same pinned
//! digest without rebuilding. A failed attempt is not a terminal cache entry: a later resolve or
//! open enqueues a fresh builder attempt for that content.

#![allow(clippy::module_name_repetitions)] // reason: the wire contract names these types after the dev-env surface (coding.dev_env_spec/1).

use std::collections::BTreeSet;
use std::path::Path;

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::dev_env_build::{self, BuildRequest, PackedBuildContext, RegistryPolicy};
use crate::domain::Profile;
use crate::error::AppError;
use crate::workspace::{self, Tree, path_under_root, sha256_hex};
use crate::workspace_store;

/// Schema id of the resolved dev-environment spec document.
pub const SPEC_CONTRACT: &str = "coding.dev_env_spec/1";
/// The repository manifest path inside the workspace tree.
pub const MANIFEST_PATH: &str = ".coding/dev-env.json";
/// Largest accepted manifest or caller definition, in bytes.
pub const MAX_MANIFEST_BYTES: usize = 32 * 1024;
/// Most setup commands one spec may carry.
pub const MAX_SETUP_COMMANDS: usize = 20;
/// Most fast-gate recipes one spec may declare (`gates.fast[]`).
pub const MAX_FAST_GATES: usize = 16;
/// Longest fast-gate recipe name, in bytes.
pub const MAX_GATE_NAME_BYTES: usize = 64;
/// Default timeout in seconds for a fast-gate recipe that omits `timeout`.
pub const DEFAULT_GATE_TIMEOUT_SECONDS: u32 = 300;
/// Largest accepted fast-gate timeout, in seconds.
pub const MAX_GATE_TIMEOUT_SECONDS: u32 = 3600;
/// Most services one spec may carry.
pub const MAX_SERVICES: usize = 8;
/// Most non-secret environment entries one spec may carry.
pub const MAX_ENV_ENTRIES: usize = 32;
/// Longest non-secret env value, in bytes.
pub const MAX_ENV_VALUE_BYTES: usize = 4096;
/// Longest env name, in bytes.
pub const MAX_ENV_NAME_BYTES: usize = 128;
/// Most ports one spec may declare.
pub const MAX_PORTS: usize = 8;
/// Most toolchain names one spec may declare.
pub const MAX_TOOLCHAINS: usize = 16;
/// Longest toolchain name, in bytes.
pub const MAX_TOOLCHAIN_BYTES: usize = 64;
/// Most `build.args` entries one manifest may carry.
pub const MAX_BUILD_ARGS: usize = 32;
/// Longest `build.args` value, in bytes.
pub const MAX_BUILD_ARG_VALUE_BYTES: usize = 1024;
/// Most items one argv may carry.
pub const MAX_ARGV_ITEMS: usize = 64;
/// Longest single argv item, in bytes.
pub const MAX_ARGV_ITEM_BYTES: usize = 1024;
/// Longest service name, in bytes.
pub const MAX_SERVICE_NAME_BYTES: usize = 64;
/// Longest readiness path, in bytes.
pub const MAX_READY_PATH_BYTES: usize = 512;
/// Longest override reason, in bytes.
pub const MAX_OVERRIDE_REASON_BYTES: usize = 1000;
/// Longest image reference, in bytes.
pub const MAX_IMAGE_BYTES: usize = 512;
/// Default CPU request when a definition omits `resources.cpu`.
pub const DEFAULT_CPU: u32 = 2;
/// Default memory request (MiB) when a definition omits `resources.memory_mi`.
pub const DEFAULT_MEMORY_MI: u32 = 4096;
/// Default disk request (GiB) when a definition omits `resources.disk_gi`.
pub const DEFAULT_DISK_GI: u32 = 20;
/// Smallest accepted `resources.cpu`.
pub const MIN_CPU: u32 = 1;
/// Largest accepted `resources.cpu`.
pub const MAX_CPU: u32 = 64;
/// Smallest accepted `resources.memory_mi`.
pub const MIN_MEMORY_MI: u32 = 256;
/// Largest accepted `resources.memory_mi`.
pub const MAX_MEMORY_MI: u32 = 262_144;
/// Smallest accepted `resources.disk_gi`.
pub const MIN_DISK_GI: u32 = 1;
/// Largest accepted `resources.disk_gi`.
pub const MAX_DISK_GI: u32 = 1024;
/// Smallest accepted service or declared port.
pub const MIN_PORT: u16 = 1024;
/// Largest accepted service or declared port.
pub const MAX_PORT: u16 = 65_535;
/// Port reserved for the coding service itself; never allowed in a dev-env spec.
pub const FORBIDDEN_PORT: u16 = 8000;
/// `CODING_DEV_ENV_REGISTRIES`: comma- or space-separated registry allowlist. Unset uses
/// [`DEFAULT_ALLOWED_REGISTRIES`].
pub const REGISTRIES_ENV: &str = "CODING_DEV_ENV_REGISTRIES";
/// `CODING_DEV_ENV_IMAGE`: the digest-pinned image ecosystem detection resolves to (the
/// deployment's runner image, whose toolchains cover every profile). Unset falls back to
/// [`crate::sandbox::RUNNER_IMAGE_ENV`]; with neither set detection answers
/// `dev_env_not_defined` instead of naming an image that does not exist.
pub const DEV_ENV_IMAGE_ENV: &str = "CODING_DEV_ENV_IMAGE";
/// Registries a dev-environment image may be pulled from when the allowlist env is unset.
pub const DEFAULT_ALLOWED_REGISTRIES: &[&str] = &[
    "ghcr.io",
    "docker.io",
    "index.docker.io",
    "registry-1.docker.io",
    "public.ecr.aws",
    "mcr.microsoft.com",
    "quay.io",
];
const DEFINITION_FIELDS: &[&str] = &[
    "image",
    "build",
    "toolchains",
    "setup",
    "services",
    "env",
    "resources",
    "workdir",
    "ports",
    "gates",
];
const GATES_FIELDS: &[&str] = &["fast"];
const GATE_FIELDS: &[&str] = &["name", "argv", "cwd", "timeout"];
const BUILD_FIELDS: &[&str] = &["containerfile", "context", "args"];
const BUILD_ARG_FIELDS: &[&str] = &["name", "value"];
const SETUP_FIELDS: &[&str] = &["argv", "cwd", "timeout"];
const SERVICE_FIELDS: &[&str] = &[
    "name",
    "argv",
    "port",
    "ready_path",
    "env_names",
    "max_lifetime",
];
const ENV_FIELDS: &[&str] = &["name", "value"];
const RESOURCE_FIELDS: &[&str] = &["cpu", "memory_mi", "disk_gi"];

/// Where a resolved dev-environment spec came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    /// The repository's `.coding/dev-env.json` manifest.
    Repository,
    /// A caller-supplied definition (conveyor or Claude session), possibly overriding the
    /// repository manifest with a reason.
    Caller,
    /// The built-in profile selected from the repository's root markers.
    Detected,
}

impl Provenance {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Repository => "repository",
            Self::Caller => "caller",
            Self::Detected => "detected",
        }
    }

    /// Parse the stored wire spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "repository" => Some(Self::Repository),
            "caller" => Some(Self::Caller),
            "detected" => Some(Self::Detected),
            _ => None,
        }
    }
}

/// A Containerfile build request inside a dev-environment definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BuildDefinition {
    /// Workspace-relative path of the Containerfile.
    pub containerfile: String,
    /// Workspace-relative build context directory; omitted or `.` means the root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    /// Build arguments; never secrets (env-name validation applies).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<BuildArg>,
}

/// One `build.args` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BuildArg {
    /// Argument name (`[A-Za-z_][A-Za-z0-9_]*`).
    pub name: String,
    /// Argument value (at most 1024 bytes).
    pub value: String,
}

/// One `setup` command run once at first container start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetupCommand {
    /// Program and arguments; never a shell string.
    pub argv: Vec<String>,
    /// Workspace-relative directory; omitted means the workspace root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Timeout in seconds; omitted means the default (120, at most 3600).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
}

/// One repository-declared fast-gate recipe (`gates.fast[]`, U13).
///
/// Recipes are advisory feedback run inside the workspace dev container as `coding.gate_run/1`;
/// they are never the GitHub CI verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GateRecipe {
    /// Gate label (`[A-Za-z0-9._-]`, at most 64 characters); unique within `gates.fast`.
    pub name: String,
    /// Program and arguments; never a shell string.
    pub argv: Vec<String>,
    /// Workspace-relative directory; omitted uses the spec `workdir`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Timeout in seconds; omitted means the default (300, at most 3600).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
}

/// The repository-declared gate recipes carried by a dev-environment spec.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GatesDefinition {
    /// Fast-gate recipes run interactively in the dev container (at most 16).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fast: Vec<GateRecipe>,
}

impl GatesDefinition {
    /// True when no fast-gate recipe is declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fast.is_empty()
    }
}

/// One loopback service declared in a dev-environment definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceDefinition {
    /// Service label (`[A-Za-z0-9._-]`, at most 64 characters).
    pub name: String,
    /// Program and arguments; never a shell string.
    pub argv: Vec<String>,
    /// Loopback port (`1024..=65535`, never 8000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// HTTP path used for the readiness probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_path: Option<String>,
    /// Names of non-secret env entries forwarded to the service.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_names: Vec<String>,
    /// Lifetime ceiling in seconds (`1..=14400`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lifetime: Option<u32>,
}

/// One non-secret environment entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnvVar {
    /// Variable name (`[A-Za-z_][A-Za-z0-9_]*`); secret-shaped names are refused.
    pub name: String,
    /// Variable value (at most 4096 bytes).
    pub value: String,
}

/// Resource inputs as a definition declares them; omitted fields take the defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ResourcesDefinition {
    /// CPU request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<u32>,
    /// Memory request in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mi: Option<u32>,
    /// Disk request in GiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_gi: Option<u32>,
}

/// Resolved resource bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Resources {
    /// CPU request.
    pub cpu: u32,
    /// Memory request in MiB.
    pub memory_mi: u32,
    /// Disk request in GiB.
    pub disk_gi: u32,
}

/// The closed, bounded dev-environment definition: the shape of both `.coding/dev-env.json` and
/// a caller-supplied spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DevEnvDefinition {
    /// Allowlisted image reference pinned by digest (`name@sha256:<64 hex>`); with `build`, the
    /// allowlisted base image.
    pub image: String,
    /// Optional Containerfile build producing the environment image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildDefinition>,
    /// Toolchain names for display and `doctor`; the image is the source of truth.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub toolchains: Vec<String>,
    /// Setup commands run once at first container start.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub setup: Vec<SetupCommand>,
    /// Repository-declared fast-gate recipes (`gates.fast[]`).
    #[serde(default, skip_serializing_if = "GatesDefinition::is_empty")]
    pub gates: GatesDefinition,
    /// Loopback services started with the container or on request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ServiceDefinition>,
    /// Non-secret environment entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<EnvVar>,
    /// Resource bounds; omitted fields take the defaults.
    #[serde(default)]
    pub resources: ResourcesDefinition,
    /// Workspace-relative working directory; omitted or `.` means the root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// Exposed loopback ports (`1024..=65535`, never 8000).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
}

/// One content-addressed Containerfile build recorded on the resolved spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct BuildRecord {
    /// Workspace-relative Containerfile path.
    pub containerfile: String,
    /// Workspace-relative build context (`"."` for the root).
    pub context: String,
    /// Build arguments carried from the definition.
    pub args: Vec<BuildArg>,
    /// Content hash of the base image, Containerfile, context and arguments.
    pub content_hash: String,
    /// Build state: `pending`, `building`, `completed` or `failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Builder job id while the build is queued or running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    /// Typed failure reason when the build failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The resolved `coding.dev_env_spec/1` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DevEnvSpec {
    /// Contract version.
    pub contract: String,
    /// Effective image reference, digest-pinned; absent while a build is pending or failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Effective pinned image digest (`sha256:<64 hex>`); absent while a build is pending or
    /// failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    /// Base image of a Containerfile build, when the spec builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_image: Option<String>,
    /// Content-addressed build record, when the spec builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildRecord>,
    /// Detected ecosystem profile (`rust`, `python`, `js`, `go`, `c`, `java`, `csharp`), when the
    /// spec came from ecosystem detection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Declared toolchain names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub toolchains: Vec<String>,
    /// Setup commands.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub setup: Vec<SetupCommand>,
    /// Repository-declared fast-gate recipes (`gates.fast[]`).
    #[serde(default, skip_serializing_if = "GatesDefinition::is_empty")]
    pub gates: GatesDefinition,
    /// Loopback services.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ServiceDefinition>,
    /// Non-secret environment entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<EnvVar>,
    /// Resolved resource bounds.
    pub resources: Resources,
    /// Working directory inside the workspace.
    pub workdir: String,
    /// Declared exposed ports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
}

/// The recorded dev-environment record returned by resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DevEnvRecord {
    /// Stored record id.
    pub id: String,
    /// Resolved spec contract version.
    pub contract: String,
    /// Workspace the spec resolved for.
    pub workspace_id: String,
    /// Workspace revision the spec resolved at.
    pub revision: i64,
    /// Where the spec came from.
    pub provenance: Provenance,
    /// Repository manifest path, when a manifest participated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_path: Option<String>,
    /// Repository manifest hash (`sha256:<64 hex>`), when a manifest participated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_hash: Option<String>,
    /// Why a caller definition replaced the repository manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_reason: Option<String>,
    /// Effective image reference, digest-pinned; absent while a build is pending or failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Effective pinned image digest; absent while a build is pending or failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    /// Base image of a Containerfile build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_image: Option<String>,
    /// Content-addressed build record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildRecord>,
    /// Detected ecosystem profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Declared toolchain names.
    pub toolchains: Vec<String>,
    /// Setup commands.
    pub setup: Vec<SetupCommand>,
    /// Repository-declared fast-gate recipes (`gates.fast[]`).
    #[serde(default, skip_serializing_if = "GatesDefinition::is_empty")]
    pub gates: GatesDefinition,
    /// Loopback services.
    pub services: Vec<ServiceDefinition>,
    /// Non-secret environment entries.
    pub env: Vec<EnvVar>,
    /// Resolved resource bounds.
    pub resources: Resources,
    /// Working directory inside the workspace.
    pub workdir: String,
    /// Declared exposed ports.
    pub ports: Vec<u16>,
    /// Lifecycle state (`stopped` after U9 resolution).
    pub state: String,
    /// Creation timestamp (UTC ISO-8601).
    pub created_at: String,
    /// Last update timestamp (UTC ISO-8601).
    pub updated_at: String,
}

/// The registry allowlist and policies a resolution runs under.
#[derive(Debug, Clone)]
pub struct DevEnvPolicy {
    allowed_registries: Vec<String>,
    builtin_image: Option<String>,
}

impl DevEnvPolicy {
    /// Build a policy from explicit allowed registry hosts.
    #[must_use]
    pub fn new(allowed_registries: Vec<String>) -> Self {
        Self {
            allowed_registries,
            builtin_image: None,
        }
    }

    /// The built-in registry allowlist ([`DEFAULT_ALLOWED_REGISTRIES`]).
    #[must_use]
    pub fn default_policy() -> Self {
        Self::new(
            DEFAULT_ALLOWED_REGISTRIES
                .iter()
                .map(|registry| (*registry).to_owned())
                .collect(),
        )
    }

    /// Read the allowlist from [`REGISTRIES_ENV`], falling back to the built-in list, and the
    /// built-in profile image from [`DEV_ENV_IMAGE_ENV`], falling back to the runner image.
    #[must_use]
    pub fn from_env() -> Self {
        let mut allowed = match std::env::var(REGISTRIES_ENV) {
            Ok(raw) if !raw.trim().is_empty() => parse_registries(&raw),
            _ => DEFAULT_ALLOWED_REGISTRIES
                .iter()
                .map(|registry| (*registry).to_owned())
                .collect(),
        };
        // The deployment registry (where built dev-env images live, and where tags are resolved)
        // is always allowed; the allowlist governs base/external images.
        if let Some(registry_host) = dev_env_build::configured_registry_host()
            && !allowed
                .iter()
                .any(|entry| entry.eq_ignore_ascii_case(&registry_host))
        {
            allowed.push(registry_host);
        }
        let policy = Self::new(allowed);
        let builtin_image = non_empty_env(DEV_ENV_IMAGE_ENV)
            .or_else(|| non_empty_env(crate::sandbox::RUNNER_IMAGE_ENV));
        policy.with_builtin_image(builtin_image)
    }

    /// Set the digest-pinned image ecosystem detection resolves to (`None` leaves detection
    /// unable to resolve a profile image).
    #[must_use]
    pub fn with_builtin_image(mut self, image: Option<String>) -> Self {
        self.builtin_image = image
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        self
    }

    /// The configured built-in profile image, when one is set.
    #[must_use]
    pub fn builtin_image(&self) -> Option<&str> {
        self.builtin_image.as_deref()
    }

    /// Whether `registry` is on the allowlist (case-insensitive).
    #[must_use]
    pub fn allows(&self, registry: &str) -> bool {
        self.allowed_registries
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(registry))
    }
}

/// One resolution request, independent of the HTTP envelope.
pub struct ResolveInput<'a> {
    /// Tenant-owned workspace id.
    pub workspace_id: &'a str,
    /// Optional workspace revision pin; omitted reads the current revision.
    pub revision: Option<i64>,
    /// Caller-supplied definition object, when the request carries any spec field.
    pub definition: Option<Value>,
    /// Whether a caller definition may replace a repository manifest.
    pub override_enabled: bool,
    /// Why the caller definition replaces a repository manifest.
    pub reason: Option<&'a str>,
    /// Ecosystem-detection working directory hint (`"."` or a validated relative path). Consulted
    /// only when no repository manifest and no caller definition applies; the markers are read
    /// under this directory and the detected spec records it as its `workdir`.
    pub workdir: Option<&'a str>,
}

/// A resolved dev-environment definition before it is written to `workspace_dev_envs`.
#[derive(Debug, Clone)]
pub struct ResolvedEnv {
    /// Workspace revision the definition resolved at.
    pub revision: i64,
    /// The resolved `coding.dev_env_spec/1` document.
    pub spec: DevEnvSpec,
    /// Where the definition came from.
    pub provenance: Provenance,
    /// Repository manifest path, when a manifest participated.
    pub manifest_path: Option<String>,
    /// Repository manifest hash, when a manifest participated.
    pub manifest_hash: Option<String>,
    /// Caller override reason, when a caller definition replaced a manifest.
    pub override_reason: Option<String>,
    /// Caller-supplied definition JSON, when provenance is `caller`.
    pub definition: Option<Value>,
    /// Pending Containerfile build request for this resolution.
    pub(crate) build_request: Option<BuildRequest>,
    /// Packed bounded build context for [`Self::build_request`].
    pub(crate) build_context: Option<PackedBuildContext>,
}

impl ResolvedEnv {
    /// Rebuild the resolved view of an already-stored row (no cache write to replay).
    #[must_use]
    pub fn from_stored(
        revision: i64,
        spec: DevEnvSpec,
        provenance: Provenance,
        manifest_path: Option<String>,
        manifest_hash: Option<String>,
        override_reason: Option<String>,
        definition: Option<Value>,
    ) -> Self {
        Self {
            revision,
            spec,
            provenance,
            manifest_path,
            manifest_hash,
            override_reason,
            definition,
            build_request: None,
            build_context: None,
        }
    }

    /// Serialise the resolved spec for `workspace_dev_envs.spec`.
    ///
    /// # Errors
    ///
    /// `AppError::Unavailable` when the spec cannot be serialised.
    pub fn spec_json(&self) -> Result<Value, AppError> {
        serde_json::to_value(&self.spec).map_err(|error| {
            AppError::Unavailable(format!("dev-env spec could not be serialised: {error}"))
        })
    }

    /// Serialise the resolved resources for `workspace_dev_envs.resource_profile`.
    ///
    /// # Errors
    ///
    /// `AppError::Unavailable` when the resources cannot be serialised.
    pub fn resource_profile_json(&self) -> Result<Value, AppError> {
        serde_json::to_value(self.spec.resources).map_err(|error| {
            AppError::Unavailable(format!(
                "dev-env resources could not be serialised: {error}"
            ))
        })
    }

    /// Stable wire spelling of the provenance for the stored row.
    #[must_use]
    pub fn provenance_str(&self) -> &'static str {
        self.provenance.as_str()
    }
}

/// Names of the spec fields that differ between two resolved specs (empty when equal).
#[must_use]
pub fn changed_spec_fields(old: &DevEnvSpec, new: &DevEnvSpec) -> Vec<&'static str> {
    [
        (
            old.image != new.image || old.image_digest != new.image_digest,
            "image",
        ),
        (
            old.base_image != new.base_image || old.build != new.build,
            "build",
        ),
        (old.profile != new.profile, "profile"),
        (old.toolchains != new.toolchains, "toolchains"),
        (old.setup != new.setup, "setup"),
        (old.gates != new.gates, "gates"),
        (old.services != new.services, "services"),
        (old.env != new.env, "env"),
        (old.resources != new.resources, "resources"),
        (old.workdir != new.workdir, "workdir"),
        (old.ports != new.ports, "ports"),
    ]
    .into_iter()
    .filter_map(|(changed, field)| changed.then_some(field))
    .collect()
}

/// Typed `422 dev_env_build_failed` refusal when a Containerfile build failed.
#[must_use]
pub(crate) fn dev_env_build_failed(content_hash: &str, error: &str) -> AppError {
    AppError::coded(
        StatusCode::UNPROCESSABLE_ENTITY,
        "dev_env_build_failed",
        format!("dev-env image build for content {content_hash} failed: {error}"),
    )
    .with_details(serde_json::json!({"content_hash": content_hash, "error": error}))
}

/// Typed `409 dev_env_spec_changed` refusal when a resolved spec differs from the container's.
#[must_use]
pub fn spec_changed_error(
    old: &DevEnvSpec,
    new: &DevEnvSpec,
    spec_revision: i64,
    container_revision: Option<i64>,
    workspace_revision: i64,
) -> AppError {
    let changed = changed_spec_fields(old, new);
    AppError::coded(
        StatusCode::CONFLICT,
        "dev_env_spec_changed",
        format!(
            "the dev-environment definition changed at workspace revision {workspace_revision} \
             (recorded at revision {spec_revision}); close and open, or reopen, to apply it"
        ),
    )
    .with_details(serde_json::json!({
        "changed": changed,
        "spec_revision": spec_revision,
        "container_revision": container_revision,
        "workspace_revision": workspace_revision,
    }))
}

/// Resolve the dev environment for one workspace without writing any record.
///
/// # Errors
///
/// The same typed refusals as [`resolve`].
pub async fn resolve_preview(
    pool: &PgPool,
    tenant: &str,
    input: ResolveInput<'_>,
    policy: &DevEnvPolicy,
) -> Result<ResolvedEnv, AppError> {
    resolve_definition(pool, tenant, input, policy).await
}

/// Resolve and record the dev environment for one workspace.
///
/// # Errors
///
/// `workspace_not_found`/`revision_not_found` (404); `dev_env_invalid`,
/// `dev_env_not_defined`, `dev_env_ambiguous`, `dev_env_image_not_allowed`,
/// `dev_env_override_required` (400); `dev_env_spec_changed` (409) when a live container's
/// stored spec differs from the resolved one; and database failures.
pub async fn resolve(
    pool: &PgPool,
    tenant: &str,
    input: ResolveInput<'_>,
    policy: &DevEnvPolicy,
    retry: bool,
) -> Result<DevEnvRecord, AppError> {
    let workspace_id = input.workspace_id.to_owned();
    let resolved = resolve_definition(pool, tenant, input, policy).await?;
    persist_resolved(pool, tenant, &workspace_id, &resolved, retry).await
}

/// Ensure the build for a resolved spec is enqueued (a completed build is a cache hit, a failed
/// or job-less build row is retried as a fresh attempt, throttled by the build retry cap and
/// cooldown unless `retry` bypasses them) and apply its status onto the spec.
///
/// # Errors
///
/// Database, job-creation, context-packing and source-storage failures.
pub async fn ensure_resolved_build(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    resolved: &mut ResolvedEnv,
    retry: bool,
) -> Result<(), AppError> {
    if let (Some(request), Some(context)) = (&resolved.build_request, &resolved.build_context) {
        let status = dev_env_build::ensure_build_with_context(
            pool,
            tenant,
            workspace_id,
            request,
            context,
            retry,
        )
        .await?;
        dev_env_build::apply_status(&mut resolved.spec, &status);
    }
    Ok(())
}

/// Write a resolved dev environment onto `workspace_dev_envs` and its build cache.
///
/// Refuses with `dev_env_spec_changed` (409) when the row belongs to a live container whose
/// spec differs from the resolved one — the row and the running Pod must never disagree.
///
/// # Errors
///
/// `dev_env_spec_changed` (409), `AppError::Unavailable` for corrupt stored data and
/// `AppError::Database` on query failures.
pub async fn persist_resolved(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    resolved: &ResolvedEnv,
    retry: bool,
) -> Result<DevEnvRecord, AppError> {
    let mut resolved = resolved.clone();
    ensure_resolved_build(pool, tenant, workspace_id, &mut resolved, retry).await?;
    let existing: Option<(String, Value, i64)> = sqlx::query_as(
        "SELECT state, spec, revision FROM workspace_dev_envs \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, workspace_id))?;
    if let Some((state, spec, spec_revision)) = existing {
        let stored: DevEnvSpec = serde_json::from_value(spec).map_err(|error| {
            AppError::Unavailable(format!("stored dev-env spec is corrupt: {error}"))
        })?;
        if matches!(state.as_str(), "starting" | "running") && stored != resolved.spec {
            return Err(spec_changed_error(
                &stored,
                &resolved.spec,
                spec_revision,
                None,
                resolved.revision,
            ));
        }
    }
    let row = store_record(pool, tenant, workspace_id, &resolved).await?;
    row.into_record(workspace_id)
}

/// Ensure the (completed) build for `resolved` is recorded before a container starts.
///
/// # Errors
///
/// `dev_env_build_failed` (422) when the build failed (including a throttled retry that
/// replays the cached failure), `dev_env_build_pending` (409) when the build is still
/// queued/running, and database/context failures.
pub async fn record_build_cache(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    resolved: &ResolvedEnv,
    retry: bool,
) -> Result<(), AppError> {
    if let (Some(request), Some(context)) = (&resolved.build_request, &resolved.build_context) {
        let status = dev_env_build::ensure_build_with_context(
            pool,
            tenant,
            workspace_id,
            request,
            context,
            retry,
        )
        .await?;
        match status {
            dev_env_build::BuildStatus::Completed { .. } => {}
            dev_env_build::BuildStatus::Failed { error } => {
                return Err(dev_env_build_failed(&request.content_hash, &error));
            }
            dev_env_build::BuildStatus::Pending { .. }
            | dev_env_build::BuildStatus::Building { .. } => {
                return Err(AppError::coded(
                    StatusCode::CONFLICT,
                    "dev_env_build_pending",
                    format!(
                        "dev-env image build for content {} is still in progress",
                        request.content_hash
                    ),
                )
                .with_details(serde_json::json!({
                    "content_hash": request.content_hash,
                })));
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // reason: one linear resolution order over manifest, caller and detection paths.
async fn resolve_definition(
    pool: &PgPool,
    tenant: &str,
    input: ResolveInput<'_>,
    policy: &DevEnvPolicy,
) -> Result<ResolvedEnv, AppError> {
    let ResolveInput {
        workspace_id,
        revision,
        definition,
        override_enabled,
        reason,
        workdir: workdir_hint,
    } = input;
    let (resolved_revision, tree) =
        load_workspace_tree(pool, tenant, workspace_id, revision).await?;
    let reason = normalize_reason(reason)?;
    if let Some(file) = tree.get(MANIFEST_PATH) {
        let manifest_hash = format!("sha256:{}", sha256_hex(&file.data));
        let manifest = parse_manifest_bytes(&file.data, file.symlink)?;
        let Some(definition_value) = definition else {
            return prepare_record(
                pool,
                tenant,
                &tree,
                policy,
                PreparedRecord {
                    revision: resolved_revision,
                    definition: manifest,
                    provenance: Provenance::Repository,
                    manifest_path: Some(MANIFEST_PATH.to_owned()),
                    manifest_hash: Some(manifest_hash),
                    override_reason: None,
                    caller_definition: None,
                },
            )
            .await;
        };
        if !override_enabled {
            return Err(override_required(
                "the repository declares .coding/dev-env.json; pass override: true with a reason to replace it",
            ));
        }
        let Some(reason_text) = reason else {
            return Err(override_required(
                "override: true requires a non-empty reason",
            ));
        };
        let caller = parse_definition_value(definition_value.clone(), "definition")?;
        return prepare_record(
            pool,
            tenant,
            &tree,
            policy,
            PreparedRecord {
                revision: resolved_revision,
                definition: caller,
                provenance: Provenance::Caller,
                manifest_path: Some(MANIFEST_PATH.to_owned()),
                manifest_hash: Some(manifest_hash),
                override_reason: Some(reason_text),
                caller_definition: Some(definition_value),
            },
        )
        .await;
    }
    if let Some(definition_value) = definition {
        let caller = parse_definition_value(definition_value.clone(), "definition")?;
        let override_reason = if override_enabled { reason } else { None };
        return prepare_record(
            pool,
            tenant,
            &tree,
            policy,
            PreparedRecord {
                revision: resolved_revision,
                definition: caller,
                provenance: Provenance::Caller,
                manifest_path: None,
                manifest_hash: None,
                override_reason,
                caller_definition: Some(definition_value),
            },
        )
        .await;
    }
    let workdir = match workdir_hint {
        None => ".".to_owned(),
        Some(raw) => validate_relative_dir(raw, "workdir")?,
    };
    let profiles = detect_profiles(&tree, &workdir);
    let [profile] = profiles.as_slice() else {
        if profiles.is_empty() {
            return Err(not_defined(&workdir));
        }
        let names = profiles
            .iter()
            .map(|profile| profile.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_env_ambiguous",
            format!(
                "multiple ecosystems matched under {workdir:?}: {names}; declare \
                 .coding/dev-env.json"
            ),
        ));
    };
    let mut spec = detected_spec(*profile, policy)?;
    spec.workdir = workdir;
    Ok(ResolvedEnv {
        revision: resolved_revision,
        spec,
        provenance: Provenance::Detected,
        manifest_path: None,
        manifest_hash: None,
        override_reason: None,
        definition: None,
        build_request: None,
        build_context: None,
    })
}

struct PreparedRecord {
    revision: i64,
    definition: DevEnvDefinition,
    provenance: Provenance,
    manifest_path: Option<String>,
    manifest_hash: Option<String>,
    override_reason: Option<String>,
    caller_definition: Option<Value>,
}

async fn prepare_record(
    pool: &PgPool,
    tenant: &str,
    tree: &Tree,
    policy: &DevEnvPolicy,
    prepared: PreparedRecord,
) -> Result<ResolvedEnv, AppError> {
    let PreparedSpec {
        mut spec,
        build_request,
        build_context,
    } = prepare_definition(&prepared.definition, tree, policy).await?;
    if let Some(request) = &build_request
        && let Some(status) =
            dev_env_build::refresh_status(pool, tenant, &request.content_hash).await?
    {
        dev_env_build::apply_status(&mut spec, &status);
    }
    Ok(ResolvedEnv {
        revision: prepared.revision,
        spec,
        provenance: prepared.provenance,
        manifest_path: prepared.manifest_path,
        manifest_hash: prepared.manifest_hash,
        override_reason: prepared.override_reason,
        definition: prepared.caller_definition,
        build_request,
        build_context,
    })
}

struct PreparedSpec {
    spec: DevEnvSpec,
    build_request: Option<BuildRequest>,
    build_context: Option<PackedBuildContext>,
}

struct ResolvedImage {
    image: Option<String>,
    image_digest: Option<String>,
    base_image: Option<String>,
    build: Option<BuildRecord>,
    build_request: Option<BuildRequest>,
    build_context: Option<PackedBuildContext>,
}

struct ImageRef {
    reference: String,
    digest: String,
}

fn invalid(field: impl Into<String>, reason: impl Into<String>) -> AppError {
    let field = field.into();
    let reason = reason.into();
    AppError::coded(
        StatusCode::BAD_REQUEST,
        "dev_env_invalid",
        format!("dev_env field {field}: {reason}"),
    )
    .with_details(serde_json::json!({ "field": field }))
}

fn override_required(message: &str) -> AppError {
    AppError::coded(
        StatusCode::BAD_REQUEST,
        "dev_env_override_required",
        message.to_owned(),
    )
}

fn not_defined(workdir: &str) -> AppError {
    let scope = if workdir == "." {
        "the workspace root".to_owned()
    } else {
        format!("the workspace directory {workdir:?}")
    };
    AppError::coded(
        StatusCode::BAD_REQUEST,
        "dev_env_not_defined",
        format!(
            "no .coding/dev-env.json manifest, caller definition or recognized ecosystem marker \
             at {scope} resolved a dev environment"
        ),
    )
    .with_details(serde_json::json!({ "workdir": workdir }))
}

fn parse_registries(raw: &str) -> Vec<String> {
    raw.split([',', ' '])
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn normalize_reason(reason: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(raw) = reason else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_OVERRIDE_REASON_BYTES {
        return Err(invalid(
            "reason",
            format!("must be at most {MAX_OVERRIDE_REASON_BYTES} bytes"),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(invalid("reason", "must not contain control characters"));
    }
    Ok(Some(trimmed.to_owned()))
}

async fn load_workspace_tree(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    revision: Option<i64>,
) -> Result<(i64, Tree), AppError> {
    if let Some(value) = revision
        && value < 0
    {
        return Err(AppError::BadRequest(
            "revision must be non-negative".to_owned(),
        ));
    }
    let (meta, current_tree) = workspace_store::load_snapshot(pool, tenant, workspace_id).await?;
    match revision {
        None => Ok((meta.revision, current_tree)),
        Some(value) if value == meta.revision => Ok((value, current_tree)),
        Some(value) => {
            let files =
                workspace_store::list_revision_files(pool, tenant, workspace_id, value).await?;
            let shas: BTreeSet<String> = files.iter().map(|file| file.sha256.clone()).collect();
            let blobs = workspace_store::load_blobs(pool, tenant, &shas).await?;
            let tree = workspace_store::tree_from_files(workspace_id, files, blobs)?;
            Ok((value, tree))
        }
    }
}

fn parse_manifest_bytes(data: &[u8], symlink: bool) -> Result<DevEnvDefinition, AppError> {
    if symlink {
        return Err(invalid(
            MANIFEST_PATH,
            "manifest must be a regular file, not a symlink",
        ));
    }
    if data.len() > MAX_MANIFEST_BYTES {
        return Err(invalid(
            MANIFEST_PATH,
            format!("manifest exceeds {MAX_MANIFEST_BYTES} bytes"),
        ));
    }
    let text = std::str::from_utf8(data)
        .map_err(|_| invalid(MANIFEST_PATH, "manifest is not valid UTF-8"))?;
    let value: Value = serde_json::from_str(text)
        .map_err(|error| invalid(MANIFEST_PATH, format!("malformed JSON: {error}")))?;
    parse_definition_value(value, MANIFEST_PATH)
}

fn parse_definition_value(value: Value, root_field: &str) -> Result<DevEnvDefinition, AppError> {
    let serialized = serde_json::to_vec(&value).map_err(|error| {
        invalid(
            root_field,
            format!("could not serialise definition: {error}"),
        )
    })?;
    if serialized.len() > MAX_MANIFEST_BYTES {
        return Err(invalid(
            root_field,
            format!("definition exceeds {MAX_MANIFEST_BYTES} bytes"),
        ));
    }
    let Value::Object(object) = &value else {
        return Err(invalid(root_field, "definition must be a JSON object"));
    };
    check_object_keys(object, DEFINITION_FIELDS, "")?;
    let Some(image) = object.get("image") else {
        return Err(invalid("image", "missing required field"));
    };
    if !image.is_string() {
        return Err(invalid("image", "must be a string"));
    }
    validate_definition_shape(object)?;
    serde_json::from_value::<DevEnvDefinition>(value)
        .map_err(|error| invalid(root_field, format!("invalid definition: {error}")))
}

fn check_object_keys(
    object: &Map<String, Value>,
    allowed: &[&str],
    prefix: &str,
) -> Result<(), AppError> {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            let field = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            return Err(invalid(field, "unknown field"));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // reason: one flat shape check over the closed definition keys.
fn validate_definition_shape(object: &Map<String, Value>) -> Result<(), AppError> {
    if let Some(build) = object.get("build") {
        let Some(build_object) = build.as_object() else {
            return Err(invalid("build", "must be an object"));
        };
        check_object_keys(build_object, BUILD_FIELDS, "build")?;
        if let Some(args) = build_object.get("args") {
            let Some(items) = args.as_array() else {
                return Err(invalid("build.args", "must be a list"));
            };
            for (index, item) in items.iter().enumerate() {
                let field = format!("build.args[{index}]");
                let Some(arg) = item.as_object() else {
                    return Err(invalid(field, "must be an object"));
                };
                check_object_keys(arg, BUILD_ARG_FIELDS, &field)?;
            }
        }
        if let Some(context) = build_object.get("context")
            && !context.is_string()
        {
            return Err(invalid("build.context", "must be a string"));
        }
        if let Some(containerfile) = build_object.get("containerfile")
            && !containerfile.is_string()
        {
            return Err(invalid("build.containerfile", "must be a string"));
        }
    }
    if let Some(toolchains) = object.get("toolchains")
        && !toolchains.is_array()
    {
        return Err(invalid("toolchains", "must be a list"));
    }
    if let Some(setup) = object.get("setup") {
        let Some(items) = setup.as_array() else {
            return Err(invalid("setup", "must be a list"));
        };
        for (index, item) in items.iter().enumerate() {
            let field = format!("setup[{index}]");
            let Some(command) = item.as_object() else {
                return Err(invalid(field, "must be an object"));
            };
            check_object_keys(command, SETUP_FIELDS, &field)?;
        }
    }
    if let Some(services) = object.get("services") {
        let Some(items) = services.as_array() else {
            return Err(invalid("services", "must be a list"));
        };
        for (index, item) in items.iter().enumerate() {
            let field = format!("services[{index}]");
            let Some(service) = item.as_object() else {
                return Err(invalid(field, "must be an object"));
            };
            check_object_keys(service, SERVICE_FIELDS, &field)?;
        }
    }
    if let Some(gates) = object.get("gates") {
        let Some(gates_object) = gates.as_object() else {
            return Err(invalid("gates", "must be an object"));
        };
        check_object_keys(gates_object, GATES_FIELDS, "gates")?;
        if let Some(fast) = gates_object.get("fast") {
            let Some(items) = fast.as_array() else {
                return Err(invalid("gates.fast", "must be a list"));
            };
            for (index, item) in items.iter().enumerate() {
                let field = format!("gates.fast[{index}]");
                let Some(gate) = item.as_object() else {
                    return Err(invalid(field, "must be an object"));
                };
                check_object_keys(gate, GATE_FIELDS, &field)?;
            }
        }
    }
    if let Some(env) = object.get("env") {
        let Some(items) = env.as_array() else {
            return Err(invalid("env", "must be a list"));
        };
        for (index, item) in items.iter().enumerate() {
            let field = format!("env[{index}]");
            let Some(entry) = item.as_object() else {
                return Err(invalid(field, "must be an object"));
            };
            check_object_keys(entry, ENV_FIELDS, &field)?;
        }
    }
    if let Some(resources) = object.get("resources") {
        let Some(resource_object) = resources.as_object() else {
            return Err(invalid("resources", "must be an object"));
        };
        check_object_keys(resource_object, RESOURCE_FIELDS, "resources")?;
    }
    if let Some(workdir) = object.get("workdir")
        && !workdir.is_string()
    {
        return Err(invalid("workdir", "must be a string"));
    }
    if let Some(ports) = object.get("ports")
        && !ports.is_array()
    {
        return Err(invalid("ports", "must be a list"));
    }
    Ok(())
}

async fn prepare_definition(
    definition: &DevEnvDefinition,
    tree: &Tree,
    policy: &DevEnvPolicy,
) -> Result<PreparedSpec, AppError> {
    validate_toolchains(&definition.toolchains)?;
    validate_setup(&definition.setup)?;
    validate_gates(&definition.gates)?;
    validate_services(&definition.services)?;
    validate_env(&definition.env)?;
    let resources = validate_resources(&definition.resources)?;
    let ports = validate_ports(&definition.ports)?;
    let workdir = match &definition.workdir {
        None => ".".to_owned(),
        Some(raw) => validate_relative_dir(raw, "workdir")?,
    };
    let base = resolve_image_ref(&definition.image, policy).await?;
    let resolved = match &definition.build {
        Some(build) => prepare_build(build, &base, tree)?,
        None => ResolvedImage {
            image_digest: Some(base.digest.clone()),
            image: Some(base.reference.clone()),
            base_image: None,
            build: None,
            build_request: None,
            build_context: None,
        },
    };
    Ok(PreparedSpec {
        spec: DevEnvSpec {
            contract: SPEC_CONTRACT.to_owned(),
            image: resolved.image,
            image_digest: resolved.image_digest,
            base_image: resolved.base_image,
            build: resolved.build,
            profile: None,
            toolchains: definition.toolchains.clone(),
            setup: definition.setup.clone(),
            gates: definition.gates.clone(),
            services: definition.services.clone(),
            env: definition.env.clone(),
            resources,
            workdir,
            ports,
        },
        build_request: resolved.build_request,
        build_context: resolved.build_context,
    })
}

fn prepare_build(
    build: &BuildDefinition,
    base: &ImageRef,
    tree: &Tree,
) -> Result<ResolvedImage, AppError> {
    workspace::validate_path(&build.containerfile)
        .map_err(|error| invalid("build.containerfile", error.to_string()))?;
    let Some(containerfile) = tree.get(&build.containerfile) else {
        return Err(invalid(
            "build.containerfile",
            "Containerfile is not present in the workspace tree",
        ));
    };
    if containerfile.symlink {
        return Err(invalid(
            "build.containerfile",
            "Containerfile must be a regular file",
        ));
    }
    if std::str::from_utf8(&containerfile.data).is_err() {
        return Err(invalid(
            "build.containerfile",
            "Containerfile must be UTF-8 text",
        ));
    }
    let context = match &build.context {
        None => ".".to_owned(),
        Some(raw) => validate_relative_dir(raw, "build.context")?,
    };
    if context != "." {
        let prefix = format!("{context}/");
        if !tree.keys().any(|path| path.starts_with(&prefix)) {
            return Err(invalid(
                "build.context",
                "context directory does not exist in the workspace tree",
            ));
        }
    }
    validate_build_args(&build.args)?;
    let content_hash = build_content_hash(
        &base.reference,
        &build.containerfile,
        &containerfile.data,
        &context,
        tree,
        &build.args,
    );
    let record = BuildRecord {
        containerfile: build.containerfile.clone(),
        context: context.clone(),
        args: build.args.clone(),
        content_hash: content_hash.clone(),
        state: None,
        job_id: None,
        error: None,
    };
    let request = BuildRequest {
        content_hash,
        base_image: base.reference.clone(),
        containerfile: build.containerfile.clone(),
        context,
        args: build.args.clone(),
    };
    let build_context = dev_env_build::pack_context_for_request(tree, &request)?;
    Ok(ResolvedImage {
        image: None,
        image_digest: None,
        base_image: Some(base.reference.clone()),
        build: Some(record),
        build_request: Some(request),
        build_context: Some(build_context),
    })
}

/// Validate one `build.args` list from a job input (`dev_env_build`).
///
/// # Errors
///
/// A `String` naming the first broken argument rule.
pub(crate) fn validate_build_args_for_job(args: &[BuildArg]) -> Result<(), String> {
    validate_build_args(args).map_err(|error| error.to_string())
}

fn build_content_hash(
    base_image: &str,
    containerfile_path: &str,
    containerfile_data: &[u8],
    context: &str,
    tree: &Tree,
    args: &[BuildArg],
) -> String {
    let mut material: Vec<u8> = Vec::new();
    material.extend_from_slice(b"coding.dev_env.build/1\n");
    for part in [base_image, containerfile_path, context] {
        material.extend_from_slice(part.as_bytes());
        material.push(b'\n');
    }
    material.extend_from_slice(sha256_hex(containerfile_data).as_bytes());
    material.push(b'\n');
    for (path, file) in tree {
        if context == "." || path_under_root(path, context) {
            material.extend_from_slice(path.as_bytes());
            material.push(0);
            material.extend_from_slice(sha256_hex(&file.data).as_bytes());
            material.push(b'\n');
        }
    }
    for arg in args {
        material.extend_from_slice(arg.name.as_bytes());
        material.push(b'=');
        material.extend_from_slice(arg.value.as_bytes());
        material.push(b'\n');
    }
    sha256_hex(&material)
}

fn validate_build_args(args: &[BuildArg]) -> Result<(), AppError> {
    if args.len() > MAX_BUILD_ARGS {
        return Err(invalid(
            "build.args",
            format!("at most {MAX_BUILD_ARGS} args"),
        ));
    }
    let mut names = BTreeSet::new();
    for (index, arg) in args.iter().enumerate() {
        let name_field = format!("build.args[{index}].name");
        validate_env_name_syntax(&arg.name, &name_field)?;
        if !names.insert(arg.name.as_str()) {
            return Err(invalid(name_field, "duplicate build arg name"));
        }
        let value_field = format!("build.args[{index}].value");
        if arg.value.len() > MAX_BUILD_ARG_VALUE_BYTES || arg.value.contains('\0') {
            return Err(invalid(
                value_field,
                format!("must be at most {MAX_BUILD_ARG_VALUE_BYTES} bytes without NUL"),
            ));
        }
    }
    Ok(())
}

fn validate_toolchains(toolchains: &[String]) -> Result<(), AppError> {
    if toolchains.len() > MAX_TOOLCHAINS {
        return Err(invalid(
            "toolchains",
            format!("at most {MAX_TOOLCHAINS} toolchains"),
        ));
    }
    for (index, name) in toolchains.iter().enumerate() {
        let valid = !name.is_empty()
            && name.len() <= MAX_TOOLCHAIN_BYTES
            && name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'#' | b'-')
            });
        if !valid {
            return Err(invalid(
                format!("toolchains[{index}]"),
                format!(
                    "toolchain name must be 1..={MAX_TOOLCHAIN_BYTES} bytes of [A-Za-z0-9.+_#-]"
                ),
            ));
        }
    }
    Ok(())
}

fn validate_setup(setup: &[SetupCommand]) -> Result<(), AppError> {
    if setup.len() > MAX_SETUP_COMMANDS {
        return Err(invalid(
            "setup",
            format!("at most {MAX_SETUP_COMMANDS} setup commands"),
        ));
    }
    for (index, command) in setup.iter().enumerate() {
        let base = format!("setup[{index}]");
        validate_argv(&command.argv, &format!("{base}.argv"))?;
        if let Some(cwd) = &command.cwd {
            validate_relative_dir(cwd, &format!("{base}.cwd"))?;
        }
        if let Some(timeout) = command.timeout
            && (timeout == 0 || timeout > 3600)
        {
            return Err(invalid(
                format!("{base}.timeout"),
                "must be between 1 and 3600 seconds",
            ));
        }
    }
    Ok(())
}

fn validate_gates(gates: &GatesDefinition) -> Result<(), AppError> {
    if gates.fast.len() > MAX_FAST_GATES {
        return Err(invalid(
            "gates.fast",
            format!("at most {MAX_FAST_GATES} fast gates"),
        ));
    }
    let mut names = BTreeSet::new();
    for (index, gate) in gates.fast.iter().enumerate() {
        let base = format!("gates.fast[{index}]");
        validate_service_name(&gate.name, &format!("{base}.name"))?;
        if !names.insert(gate.name.as_str()) {
            return Err(invalid(format!("{base}.name"), "duplicate gate name"));
        }
        validate_argv(&gate.argv, &format!("{base}.argv"))?;
        if let Some(cwd) = &gate.cwd {
            validate_relative_dir(cwd, &format!("{base}.cwd"))?;
        }
        if let Some(timeout) = gate.timeout
            && (timeout == 0 || timeout > MAX_GATE_TIMEOUT_SECONDS)
        {
            return Err(invalid(
                format!("{base}.timeout"),
                format!("must be between 1 and {MAX_GATE_TIMEOUT_SECONDS} seconds"),
            ));
        }
    }
    Ok(())
}

fn validate_services(services: &[ServiceDefinition]) -> Result<(), AppError> {
    if services.len() > MAX_SERVICES {
        return Err(invalid(
            "services",
            format!("at most {MAX_SERVICES} services"),
        ));
    }
    let mut names = BTreeSet::new();
    for (index, service) in services.iter().enumerate() {
        let base = format!("services[{index}]");
        validate_service_name(&service.name, &format!("{base}.name"))?;
        if !names.insert(service.name.as_str()) {
            return Err(invalid(format!("{base}.name"), "duplicate service name"));
        }
        validate_argv(&service.argv, &format!("{base}.argv"))?;
        if let Some(port) = service.port {
            validate_port(port, &format!("{base}.port"))?;
        }
        if let Some(path) = &service.ready_path {
            validate_ready_path(path, &format!("{base}.ready_path"))?;
        }
        if service.env_names.len() > MAX_ENV_ENTRIES {
            return Err(invalid(
                format!("{base}.env_names"),
                format!("at most {MAX_ENV_ENTRIES} env names"),
            ));
        }
        for (env_index, name) in service.env_names.iter().enumerate() {
            validate_env_name_syntax(name, &format!("{base}.env_names[{env_index}]"))?;
        }
        if let Some(max_lifetime) = service.max_lifetime
            && (max_lifetime == 0 || max_lifetime > 14_400)
        {
            return Err(invalid(
                format!("{base}.max_lifetime"),
                "must be between 1 and 14400 seconds",
            ));
        }
    }
    Ok(())
}

fn validate_env(env: &[EnvVar]) -> Result<(), AppError> {
    if env.len() > MAX_ENV_ENTRIES {
        return Err(invalid(
            "env",
            format!("at most {MAX_ENV_ENTRIES} env entries"),
        ));
    }
    let mut names = BTreeSet::new();
    for (index, entry) in env.iter().enumerate() {
        let base = format!("env[{index}]");
        let name_field = format!("{base}.name");
        validate_env_name_syntax(&entry.name, &name_field)?;
        if is_secret_env_name(&entry.name) {
            return Err(invalid(
                name_field,
                "env name matches a secret pattern; secrets are never allowed in a dev-env spec",
            ));
        }
        if !names.insert(entry.name.as_str()) {
            return Err(invalid(name_field, "duplicate env name"));
        }
        if entry.value.len() > MAX_ENV_VALUE_BYTES || entry.value.contains('\0') {
            return Err(invalid(
                format!("{base}.value"),
                format!("must be at most {MAX_ENV_VALUE_BYTES} bytes without NUL"),
            ));
        }
    }
    Ok(())
}

fn validate_resources(resources: &ResourcesDefinition) -> Result<Resources, AppError> {
    let cpu = resources.cpu.unwrap_or(DEFAULT_CPU);
    if !(MIN_CPU..=MAX_CPU).contains(&cpu) {
        return Err(invalid(
            "resources.cpu",
            format!("must be between {MIN_CPU} and {MAX_CPU}"),
        ));
    }
    let memory_mi = resources.memory_mi.unwrap_or(DEFAULT_MEMORY_MI);
    if !(MIN_MEMORY_MI..=MAX_MEMORY_MI).contains(&memory_mi) {
        return Err(invalid(
            "resources.memory_mi",
            format!("must be between {MIN_MEMORY_MI} and {MAX_MEMORY_MI}"),
        ));
    }
    let disk_gi = resources.disk_gi.unwrap_or(DEFAULT_DISK_GI);
    if !(MIN_DISK_GI..=MAX_DISK_GI).contains(&disk_gi) {
        return Err(invalid(
            "resources.disk_gi",
            format!("must be between {MIN_DISK_GI} and {MAX_DISK_GI}"),
        ));
    }
    Ok(Resources {
        cpu,
        memory_mi,
        disk_gi,
    })
}

fn validate_ports(ports: &[u16]) -> Result<Vec<u16>, AppError> {
    if ports.len() > MAX_PORTS {
        return Err(invalid("ports", format!("at most {MAX_PORTS} ports")));
    }
    let mut seen = BTreeSet::new();
    for (index, port) in ports.iter().enumerate() {
        let field = format!("ports[{index}]");
        validate_port(*port, &field)?;
        if !seen.insert(*port) {
            return Err(invalid(field, "duplicate port"));
        }
    }
    Ok(ports.to_vec())
}

fn validate_port(port: u16, field: &str) -> Result<(), AppError> {
    if !(MIN_PORT..=MAX_PORT).contains(&port) {
        return Err(invalid(
            field,
            format!("port must be between {MIN_PORT} and {MAX_PORT}"),
        ));
    }
    if port == FORBIDDEN_PORT {
        return Err(invalid(
            field,
            format!("port {FORBIDDEN_PORT} is reserved and never allowed"),
        ));
    }
    Ok(())
}

fn validate_argv(argv: &[String], field: &str) -> Result<(), AppError> {
    if argv.is_empty() {
        return Err(invalid(field, "argv must contain at least one program"));
    }
    if argv.len() > MAX_ARGV_ITEMS {
        return Err(invalid(
            field,
            format!("argv must have at most {MAX_ARGV_ITEMS} items"),
        ));
    }
    for (index, item) in argv.iter().enumerate() {
        if item.is_empty() || item.len() > MAX_ARGV_ITEM_BYTES || item.contains('\0') {
            return Err(invalid(
                format!("{field}[{index}]"),
                format!("argv item must be 1..={MAX_ARGV_ITEM_BYTES} bytes without NUL"),
            ));
        }
    }
    Ok(())
}

fn validate_service_name(name: &str, field: &str) -> Result<(), AppError> {
    let valid = !name.is_empty()
        && name.len() <= MAX_SERVICE_NAME_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid {
        return Err(invalid(
            field,
            format!("service name must be 1..={MAX_SERVICE_NAME_BYTES} bytes of [A-Za-z0-9._-]"),
        ));
    }
    Ok(())
}

fn validate_ready_path(path: &str, field: &str) -> Result<(), AppError> {
    let valid = path.starts_with('/')
        && path.len() <= MAX_READY_PATH_BYTES
        && !path
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace());
    if !valid {
        return Err(invalid(
            field,
            format!(
                "ready_path must start with / and be at most {MAX_READY_PATH_BYTES} bytes without whitespace"
            ),
        ));
    }
    Ok(())
}

fn validate_relative_dir(value: &str, field: &str) -> Result<String, AppError> {
    if value == "." {
        return Ok(".".to_owned());
    }
    if value.is_empty() {
        return Err(invalid(
            field,
            "must not be empty; use \".\" for the workspace root",
        ));
    }
    workspace::validate_path(value).map_err(|error| invalid(field, error.to_string()))?;
    Ok(value.to_owned())
}

fn validate_env_name_syntax(name: &str, field: &str) -> Result<(), AppError> {
    if name.is_empty() || name.len() > MAX_ENV_NAME_BYTES {
        return Err(invalid(
            field,
            format!("env name must be 1..={MAX_ENV_NAME_BYTES} characters"),
        ));
    }
    let mut bytes = name.bytes();
    let first = bytes.next().unwrap_or(0);
    let valid = (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    if !valid {
        return Err(invalid(field, "env name must match [A-Za-z_][A-Za-z0-9_]*"));
    }
    Ok(())
}

fn is_secret_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("TOKEN")
        || upper.contains("CREDENTIAL")
        || upper.contains("PASSPHRASE")
    {
        return true;
    }
    upper.split('_').any(|segment| {
        matches!(
            segment,
            "KEY" | "APIKEY" | "PRIVATE" | "AUTH" | "AUTHORIZATION" | "COOKIE"
        )
    })
}

struct ParsedImageRef {
    reference: String,
    name_without_tag: String,
    registry: String,
    repository: String,
    tag: Option<String>,
    digest: Option<String>,
}

fn parse_sha256_digest(value: &str) -> Option<String> {
    let hex = value.strip_prefix("sha256:")?;
    let ok = hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    ok.then(|| format!("sha256:{hex}"))
}

fn parse_image_ref(reference: &str, policy: &DevEnvPolicy) -> Result<ParsedImageRef, AppError> {
    let trimmed = reference.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_IMAGE_BYTES {
        return Err(invalid(
            "image",
            format!("must be 1..={MAX_IMAGE_BYTES} bytes"),
        ));
    }
    if trimmed
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return Err(invalid(
            "image",
            "must not contain whitespace or control characters",
        ));
    }
    let alphabet_ok = trimmed.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':' | b'@' | b'+')
    });
    if !alphabet_ok {
        return Err(invalid(
            "image",
            "contains characters outside the image-reference alphabet",
        ));
    }
    if trimmed.matches('@').count() > 1 {
        return Err(invalid("image", "must carry at most one @digest"));
    }
    let (name_part, digest_part) = match trimmed.split_once('@') {
        Some((name, digest)) => (name, Some(digest)),
        None => (trimmed, None),
    };
    let digest = match digest_part {
        Some(part) => Some(
            parse_sha256_digest(part)
                .ok_or_else(|| invalid("image", "digest must be sha256:<64 lowercase hex>"))?,
        ),
        None => None,
    };
    let segment_start = name_part.rfind('/').map_or(0, |index| index + 1);
    let (name_without_tag, tag) = match name_part[segment_start..].rfind(':') {
        Some(offset) => {
            let colon = segment_start + offset;
            let tag = &name_part[colon + 1..];
            let tag_ok = !tag.is_empty()
                && tag.len() <= 128
                && tag
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
            if !tag_ok {
                return Err(invalid("image", "image tag is malformed"));
            }
            (&name_part[..colon], Some(tag.to_owned()))
        }
        None => (name_part, None),
    };
    let registry = registry_of(name_without_tag);
    if !policy.allows(&registry) {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_env_image_not_allowed",
            format!(
                "dev_env field image: registry {registry:?} is not on the dev-env image allowlist"
            ),
        )
        .with_details(serde_json::json!({ "field": "image", "registry": registry })));
    }
    let repository = repository_of(name_without_tag, &registry);
    let repository_ok = !repository.is_empty()
        && !repository.ends_with('/')
        && !repository.contains("//")
        && !repository.contains("..")
        && repository.split('/').all(|component| {
            !component.is_empty()
                && component
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        });
    if !repository_ok {
        return Err(invalid("image", "image name is malformed"));
    }
    Ok(ParsedImageRef {
        reference: trimmed.to_owned(),
        name_without_tag: name_without_tag.to_owned(),
        registry,
        repository,
        tag,
        digest,
    })
}

async fn resolve_image_ref(reference: &str, policy: &DevEnvPolicy) -> Result<ImageRef, AppError> {
    let parsed = parse_image_ref(reference, policy)?;
    if let Some(digest) = parsed.digest {
        return Ok(ImageRef {
            reference: parsed.reference,
            digest,
        });
    }
    let tag = parsed.tag.unwrap_or_else(|| "latest".to_owned());
    let registry_policy = RegistryPolicy::from_env()?;
    let digest = dev_env_build::resolve_tag_digest(
        &registry_policy,
        &parsed.registry,
        &parsed.repository,
        &tag,
    )
    .await?;
    Ok(ImageRef {
        reference: format!("{}@{digest}", parsed.name_without_tag),
        digest,
    })
}

fn registry_of(name: &str) -> String {
    match name.split_once('/') {
        Some((first, rest))
            if !rest.is_empty()
                && (first.contains('.') || first.contains(':') || first == "localhost") =>
        {
            first.to_ascii_lowercase()
        }
        _ => "docker.io".to_owned(),
    }
}

fn repository_of(name: &str, registry: &str) -> String {
    if registry == "docker.io" {
        return name.to_owned();
    }
    match name.split_once('/') {
        Some((_, rest)) => rest.to_owned(),
        None => String::new(),
    }
}

fn detect_profiles(tree: &Tree, workdir: &str) -> Vec<Profile> {
    let prefix = if workdir == "." {
        String::new()
    } else {
        format!("{workdir}/")
    };
    let has_marker = |name: &str| {
        tree.get(&format!("{prefix}{name}"))
            .is_some_and(|file| !file.symlink)
    };
    let has_rust = has_marker("Cargo.toml") && has_marker("Cargo.lock");
    let has_python = has_marker("pyproject.toml") && has_marker("uv.lock");
    let has_js = has_marker("package.json") || has_marker("tsconfig.json");
    let has_go = has_marker("go.mod");
    let has_c = has_marker("CMakeLists.txt") || has_marker("Makefile");
    let has_java =
        has_marker("pom.xml") || has_marker("build.gradle") || has_marker("build.gradle.kts");
    let has_csharp = tree.iter().any(|(path, file)| {
        !file.symlink
            && path
                .strip_prefix(prefix.as_str())
                .is_some_and(|rest| !rest.contains('/'))
            && Path::new(path).extension().is_some_and(|extension| {
                let extension = extension.to_string_lossy();
                extension.eq_ignore_ascii_case("csproj") || extension.eq_ignore_ascii_case("sln")
            })
    });
    [
        (Profile::Rust, has_rust),
        (Profile::Python, has_python),
        (Profile::Js, has_js),
        (Profile::Go, has_go),
        (Profile::C, has_c),
        (Profile::Java, has_java),
        (Profile::CSharp, has_csharp),
    ]
    .into_iter()
    .filter_map(|(profile, present)| present.then_some(profile))
    .collect()
}

fn default_resources() -> Resources {
    Resources {
        cpu: DEFAULT_CPU,
        memory_mi: DEFAULT_MEMORY_MI,
        disk_gi: DEFAULT_DISK_GI,
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn detected_spec(profile: Profile, policy: &DevEnvPolicy) -> Result<DevEnvSpec, AppError> {
    let Some(reference) = policy.builtin_image() else {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_env_not_defined",
            format!(
                "no built-in profile image is configured for {}: set {DEV_ENV_IMAGE_ENV} or {} or declare .coding/dev-env.json",
                profile.as_str(),
                crate::sandbox::RUNNER_IMAGE_ENV
            ),
        ));
    };
    let image = parse_image_ref(reference, policy)?;
    let Some(digest) = image.digest else {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_env_not_defined",
            format!(
                "the configured built-in profile image {reference:?} is not digest-pinned; set \
                 {DEV_ENV_IMAGE_ENV} or {} to an image@sha256:<digest> reference",
                crate::sandbox::RUNNER_IMAGE_ENV
            ),
        ));
    };
    Ok(DevEnvSpec {
        contract: SPEC_CONTRACT.to_owned(),
        image: Some(image.reference),
        image_digest: Some(digest),
        base_image: None,
        build: None,
        profile: Some(profile.as_str().to_owned()),
        toolchains: vec![profile.as_str().to_owned()],
        setup: Vec::new(),
        gates: GatesDefinition::default(),
        services: Vec::new(),
        env: Vec::new(),
        resources: default_resources(),
        workdir: ".".to_owned(),
        ports: Vec::new(),
    })
}

#[derive(Debug, sqlx::FromRow)]
struct DevEnvRow {
    id: String,
    revision: i64,
    spec: Value,
    provenance: String,
    manifest_path: Option<String>,
    manifest_hash: Option<String>,
    override_reason: Option<String>,
    state: String,
    created_at: String,
    updated_at: String,
}

impl DevEnvRow {
    fn into_record(self, workspace_id: &str) -> Result<DevEnvRecord, AppError> {
        let spec: DevEnvSpec = serde_json::from_value(self.spec).map_err(|error| {
            AppError::Unavailable(format!("stored dev-env spec is corrupt: {error}"))
        })?;
        let provenance = Provenance::parse(&self.provenance).ok_or_else(|| {
            AppError::Unavailable(format!(
                "stored dev-env provenance {:?} is unknown",
                self.provenance
            ))
        })?;
        Ok(DevEnvRecord {
            id: self.id,
            contract: spec.contract,
            workspace_id: workspace_id.to_owned(),
            revision: self.revision,
            provenance,
            manifest_path: self.manifest_path,
            manifest_hash: self.manifest_hash,
            override_reason: self.override_reason,
            image: spec.image,
            image_digest: spec.image_digest,
            base_image: spec.base_image,
            build: spec.build,
            profile: spec.profile,
            toolchains: spec.toolchains,
            setup: spec.setup,
            gates: spec.gates,
            services: spec.services,
            env: spec.env,
            resources: spec.resources,
            workdir: spec.workdir,
            ports: spec.ports,
            state: self.state,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

fn map_uuid(error: sqlx::Error, workspace_id: &str) -> AppError {
    match error {
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
            AppError::BadRequest(format!("invalid workspace id: {workspace_id}"))
        }
        other => AppError::Database(other),
    }
}

async fn store_record(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    record: &ResolvedEnv,
) -> Result<DevEnvRow, AppError> {
    let spec_json = record.spec_json()?;
    let resource_profile = record.resource_profile_json()?;
    let row: DevEnvRow = sqlx::query_as(
        r#"
        INSERT INTO workspace_dev_envs
            (tenant_id, workspace_id, revision, spec, provenance, manifest_path, manifest_hash,
             override_reason, definition, image, image_digest, resource_profile, state)
        VALUES ($1, $2::uuid, $3, $4::jsonb, $5, $6, $7, $8, $9::jsonb, $10, $11, $12::jsonb, 'stopped')
        ON CONFLICT (tenant_id, workspace_id) DO UPDATE SET
            revision = EXCLUDED.revision,
            spec = EXCLUDED.spec,
            provenance = EXCLUDED.provenance,
            manifest_path = EXCLUDED.manifest_path,
            manifest_hash = EXCLUDED.manifest_hash,
            override_reason = EXCLUDED.override_reason,
            definition = EXCLUDED.definition,
            image = EXCLUDED.image,
            image_digest = EXCLUDED.image_digest,
            resource_profile = EXCLUDED.resource_profile,
            setup_state = CASE
                WHEN workspace_dev_envs.state IN ('running', 'starting') THEN workspace_dev_envs.setup_state
                ELSE 'pending'
            END,
            setup_result = CASE
                WHEN workspace_dev_envs.state IN ('running', 'starting') THEN workspace_dev_envs.setup_result
                ELSE NULL
            END,
            state = CASE
                WHEN workspace_dev_envs.state IN ('running', 'starting') THEN workspace_dev_envs.state
                ELSE 'stopped'
            END,
            last_error = NULL,
            updated_at = now()
        RETURNING id::text AS id,
                  revision,
                  spec,
                  provenance,
                  manifest_path,
                  manifest_hash,
                  override_reason,
                  state,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                  to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        "#,
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(record.revision)
    .bind(spec_json)
    .bind(record.provenance_str())
    .bind(record.manifest_path.as_deref())
    .bind(record.manifest_hash.as_deref())
    .bind(record.override_reason.as_deref())
    .bind(record.definition.clone())
    .bind(record.spec.image.as_deref())
    .bind(record.spec.image_digest.as_deref())
    .bind(resource_profile)
    .fetch_one(pool)
    .await
    .map_err(|error| map_uuid(error, workspace_id))?;
    Ok(row)
}
