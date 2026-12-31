//! The resource tier of a job: which worker slots may claim it, and how large its Pod is.
//!
//! The tier is decided once, when the job is created, from its kind and input, and is stored on
//! the job row. The claim, the Pod size and every read use the stored value.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::domain::{InputError, JobKind};

/// Where a job runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum JobTier {
    /// A small Pod (1 CPU, 2 GiB) or a GitHub call of the worker, in a light slot.
    Light,
    /// A compile-sized Pod or a whole-repository analysis, in a general slot under the heavy cap.
    Heavy,
    /// `ci_wait`: a wait without a Pod, in a slot of its own. No caller can ask for it.
    Wait,
}

/// The kinds that are light whatever their input says: Pods with one small tool, and GitHub calls
/// the worker makes itself. The remaining kinds run a heavy Pod (`evaluate` runs a check plan,
/// parity builds two services) or analyse a whole repository inside the worker.
pub const LIGHT_KINDS: &[JobKind] = &[
    JobKind::Format,
    JobKind::Lock,
    JobKind::Scan,
    JobKind::Sbom,
    JobKind::SbomVulns,
    JobKind::ImageScan,
    JobKind::DependencyUpgrade,
    JobKind::CrateMap,
    JobKind::Contract,
    JobKind::GithubOp,
    JobKind::Github,
    JobKind::RepoCreate,
    JobKind::RepoTree,
    JobKind::RepoFile,
];

impl JobTier {
    /// Stable wire/DB spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Heavy => "heavy",
            Self::Wait => "wait",
        }
    }

    /// Parse the DB spelling. A value this build does not know counts as heavy, the tier that is
    /// safe to run anything in.
    #[must_use]
    pub fn from_db(value: Option<&str>) -> Self {
        match value {
            Some("light") => Self::Light,
            Some("wait") => Self::Wait,
            _ => Self::Heavy,
        }
    }

    /// Classify a job from its kind and its input as it is stored. An omitted profile is Rust.
    #[must_use]
    pub fn classify(kind: JobKind, input: &Value) -> Self {
        let light = match kind {
            JobKind::CiWait => return Self::Wait,
            JobKind::Test | JobKind::Lint | JobKind::Check => !uses_rust(input),
            // `cargo` compiles Rust whatever profile the caller names.
            JobKind::Command => !uses_rust(input) && !runs_cargo(input),
            JobKind::Analyze => {
                has_path_scope(input) && !(uses_rust(input) && may_run_clippy(input))
            }
            _ => LIGHT_KINDS.contains(&kind),
        };
        if light { Self::Light } else { Self::Heavy }
    }

    /// The tier a new job gets: its classification, or the heavier one its caller asked for.
    ///
    /// # Errors
    ///
    /// [`InputError`] naming the classified tier when the caller asks for a lighter one, or for
    /// another tier than the one of a `ci_wait` job.
    pub fn resolve(
        kind: JobKind,
        input: &Value,
        requested: Option<Self>,
    ) -> Result<Self, InputError> {
        let classified = Self::classify(kind, input);
        match requested {
            None => Ok(classified),
            Some(tier) if tier == classified => Ok(tier),
            Some(Self::Heavy) if classified == Self::Light => Ok(Self::Heavy),
            Some(tier) => Err(InputError {
                code: "invalid_job_input",
                message: format!(
                    "tier {} is not allowed: this {} job is classified as {}, and a caller may \
                     only ask for a heavier tier than that",
                    tier.as_str(),
                    kind.as_str(),
                    classified.as_str()
                ),
            }),
        }
    }
}

/// Whether any tree of the job runs under the Rust profile.
fn uses_rust(input: &Value) -> bool {
    let is_rust = |owner: &Value| owner["profile"].as_str().is_none_or(|name| name == "rust");
    match input["sources"].as_array() {
        Some(sources) if !sources.is_empty() => sources.iter().any(is_rust),
        _ => is_rust(input),
    }
}

fn runs_cargo(input: &Value) -> bool {
    input["command"]["argv"][0]
        .as_str()
        .is_some_and(|program| program.starts_with("cargo"))
}

/// Only a directory narrows the work for certain: a glob or a language can match a whole tree.
fn has_path_scope(input: &Value) -> bool {
    input["analyze"]["scope"]["path_prefix"]
        .as_str()
        .is_some_and(|prefix| !matches!(prefix.trim_matches('/'), "" | "."))
}

/// `quality` and `hunts` run clippy over the whole workspace, whatever the scope says. No family
/// list means every family.
fn may_run_clippy(input: &Value) -> bool {
    match input["analyze"]["families"].as_array() {
        Some(families) if !families.is_empty() => families
            .iter()
            .any(|family| matches!(family.as_str(), Some("quality" | "hunts"))),
        _ => true,
    }
}
