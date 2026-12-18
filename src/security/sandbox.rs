//! Advisory sandbox recommendations for a language and security level.
//!
//! These settings are a **recommendation only**: this service never applies or enforces them.
//! A consumer that wants isolation must configure its own sandbox runtime; returning
//! `network_access: false` here does not stop running code from reaching the network.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::rules::normalize_language;

/// Schema identifier for the sandbox recommendation document.
pub const SANDBOX_SCHEMA: &str = "coding.security_sandbox/1";

/// Requested isolation level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum SecurityLevel {
    /// Maximum isolation, no external access.
    #[serde(alias = "STRICT", alias = "high", alias = "HIGH")]
    Strict,
    /// Balanced isolation.
    #[default]
    #[serde(alias = "STANDARD", alias = "medium", alias = "MEDIUM")]
    Standard,
    /// Minimal restrictions for trusted code.
    #[serde(alias = "RELAXED", alias = "low", alias = "LOW")]
    Relaxed,
}

impl SecurityLevel {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Standard => "standard",
            Self::Relaxed => "relaxed",
        }
    }

    /// Parse the wire spelling (also accepts the legacy STRICT/STANDARD/RELAXED and high/medium/low).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.trim().to_ascii_lowercase().as_str() {
            "strict" | "high" => Self::Strict,
            "standard" | "medium" => Self::Standard,
            "relaxed" | "low" => Self::Relaxed,
            _ => return None,
        })
    }

    /// Human description of the level.
    #[must_use]
    pub fn description(self) -> &'static str {
        match self {
            Self::Strict => {
                "Maximum isolation: no network, read-only filesystem, tight resource caps."
            }
            Self::Standard => {
                "Balanced isolation: restricted network, writable workspace, moderate caps."
            }
            Self::Relaxed => {
                "Minimal restrictions for trusted code: broader network and resource limits."
            }
        }
    }
}

/// Resource limits recommended for a sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ResourceLimits {
    /// Memory limit string (e.g. `512m`).
    pub memory_limit: String,
    /// CPU limit string (e.g. `1.0`).
    pub cpu_limit: String,
    /// Disk limit string (e.g. `1g`).
    pub disk_limit: String,
    /// Execution timeout in seconds.
    pub execution_timeout: u32,
}

/// Recommended sandbox settings. Advisory only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[allow(clippy::struct_excessive_bools)] // reason: advisory boolean flags mirror the sandbox contract.
pub struct SandboxConfig {
    /// Suggested network mode (`none`, `restricted`, `bridge`).
    pub network: String,
    /// Whether the recommended root filesystem is read-only.
    pub read_only: bool,
    /// Derived convenience flag: `network != "none"`.
    pub network_access: bool,
    /// Derived convenience flag: `!read_only`.
    pub filesystem_access: bool,
    /// Hosts to allow when egress is enabled; empty means none or unrestricted depending on network.
    pub allowed_hosts: Vec<String>,
    /// Suggested seccomp profile.
    pub seccomp_profile: String,
    /// Linux capabilities to drop.
    pub capabilities_drop: Vec<String>,
    /// Whether to run as a non-root user.
    pub run_as_non_root: bool,
    /// Resource limits merged into the settings object.
    pub resource_limits: ResourceLimits,
}

/// One recommendation for a language/security level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SandboxRecommendation {
    /// Language spelling echoed from the request.
    pub language: String,
    /// Canonical language when recognized.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub normalized_language: Option<String>,
    /// Whether the language was recognized by the catalog.
    pub language_recognized: bool,
    /// Requested security level.
    pub security_level: SecurityLevel,
    /// Human description of the level.
    pub description: String,
    /// Advisory settings.
    pub config: SandboxConfig,
    /// Advisory note: this is never enforced by this service.
    pub recommendation_only: bool,
    /// Always false: the service does not enforce the recommendation.
    pub enforced: bool,
    /// Language-specific advice.
    pub language_notes: Vec<String>,
    /// What the recommendation does not prove.
    pub does_not_prove: Vec<String>,
}

fn resource_limits(level: SecurityLevel) -> ResourceLimits {
    match level {
        SecurityLevel::Strict => ResourceLimits {
            memory_limit: "256m".to_owned(),
            cpu_limit: "0.5".to_owned(),
            disk_limit: "512m".to_owned(),
            execution_timeout: 15,
        },
        SecurityLevel::Standard => ResourceLimits {
            memory_limit: "512m".to_owned(),
            cpu_limit: "1.0".to_owned(),
            disk_limit: "1g".to_owned(),
            execution_timeout: 30,
        },
        SecurityLevel::Relaxed => ResourceLimits {
            memory_limit: "2g".to_owned(),
            cpu_limit: "2.0".to_owned(),
            disk_limit: "4g".to_owned(),
            execution_timeout: 120,
        },
    }
}

fn language_notes(language: &str) -> Vec<String> {
    let note = match language {
        "python" => {
            "Use an isolated interpreter/venv and avoid mounting credentials or host sockets."
        }
        "rust" | "c" | "cpp" | "go" => {
            "Run the compiled binary in a read-only root with no compiler toolchain unless needed."
        }
        "javascript" | "typescript" => {
            "Disable package-manager lifecycle scripts and do not expose registry tokens."
        }
        "java" | "csharp" => {
            "Run with a non-root user and disable remote debugging and JIT diagnostics."
        }
        "shell" => {
            "Avoid passing untrusted input into shell commands; run with restricted capabilities."
        }
        "dockerfile" | "yaml" | "terraform" => {
            "This language names configuration files; the recommendation applies to the runtime that consumes them."
        }
        _ => "Language is not recognized; this is a generic recommendation, not a tuned profile.",
    };
    vec![note.to_owned()]
}

/// Build an advisory sandbox recommendation for `language` and `level`.
#[must_use]
pub fn recommend(language: &str, level: SecurityLevel) -> SandboxRecommendation {
    let normalized = normalize_language(language);
    let recognized = normalized.is_some();
    let config = match level {
        SecurityLevel::Strict => SandboxConfig {
            network: "none".to_owned(),
            read_only: true,
            network_access: false,
            filesystem_access: false,
            allowed_hosts: Vec::new(),
            seccomp_profile: "runtime/default".to_owned(),
            capabilities_drop: vec!["ALL".to_owned()],
            run_as_non_root: true,
            resource_limits: resource_limits(level),
        },
        SecurityLevel::Standard => SandboxConfig {
            network: "restricted".to_owned(),
            read_only: false,
            network_access: true,
            filesystem_access: true,
            allowed_hosts: Vec::new(),
            seccomp_profile: "runtime/default".to_owned(),
            capabilities_drop: vec!["ALL".to_owned()],
            run_as_non_root: true,
            resource_limits: resource_limits(level),
        },
        SecurityLevel::Relaxed => SandboxConfig {
            network: "bridge".to_owned(),
            read_only: false,
            network_access: true,
            filesystem_access: true,
            allowed_hosts: vec!["*".to_owned()],
            seccomp_profile: "runtime/default".to_owned(),
            capabilities_drop: vec!["NET_RAW".to_owned()],
            run_as_non_root: false,
            resource_limits: resource_limits(level),
        },
    };
    SandboxRecommendation {
        language: language.to_owned(),
        normalized_language: normalized.map(str::to_owned),
        language_recognized: recognized,
        security_level: level,
        description: level.description().to_owned(),
        config,
        recommendation_only: true,
        enforced: false,
        language_notes: language_notes(normalized.unwrap_or("generic")),
        does_not_prove: vec![
            "This is an advisory recommendation; this service does not enforce or apply it."
                .to_owned(),
            "A consumer must configure its own sandbox runtime for the settings to take effect."
                .to_owned(),
            "The flags describe a recommended profile, not an active security boundary.".to_owned(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_change_isolation_and_limits() {
        let strict = recommend("python", SecurityLevel::Strict);
        assert!(!strict.config.network_access);
        assert!(!strict.config.filesystem_access);
        assert_eq!(strict.config.network, "none");
        assert_eq!(strict.config.resource_limits.execution_timeout, 15);
        assert!(strict.recommendation_only);
        assert!(!strict.enforced);
        let relaxed = recommend("python", SecurityLevel::Relaxed);
        assert!(relaxed.config.network_access);
        assert!(relaxed.config.filesystem_access);
        assert_eq!(relaxed.config.resource_limits.execution_timeout, 120);
        let standard = recommend("rust", SecurityLevel::Standard);
        assert_eq!(standard.normalized_language.as_deref(), Some("rust"));
        assert!(standard.language_recognized);
    }

    #[test]
    fn unknown_language_is_marked_unrecognized_but_still_advisory() {
        let rec = recommend("brainfuck", SecurityLevel::Standard);
        assert!(!rec.language_recognized);
        assert!(rec.normalized_language.is_none());
        assert!(rec.recommendation_only);
        assert!(rec.language_notes[0].contains("not recognized"));
    }

    #[test]
    fn legacy_level_spellings_parse() {
        assert_eq!(SecurityLevel::parse("STRICT"), Some(SecurityLevel::Strict));
        assert_eq!(
            SecurityLevel::parse("medium"),
            Some(SecurityLevel::Standard)
        );
        assert_eq!(SecurityLevel::parse("low"), Some(SecurityLevel::Relaxed));
        assert_eq!(SecurityLevel::parse("unknown"), None);
    }
}
