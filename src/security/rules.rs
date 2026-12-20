//! Deterministic security rule catalog and in-process text validation.
//!
//! The rules are compiled-in regular expressions. They are deterministic and need no external
//! scanner binary, network or database, but they perform **no** data-flow, type or exploitability
//! analysis. A rule match is a candidate finding; a clean result is only the absence of a match
//! for the rules that ran.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::filters;
use super::inline;
use super::sandbox::SecurityLevel;

/// Schema identifier for the rule catalog response.
pub const RULES_SCHEMA: &str = "coding.security_rules/1";
/// The largest snippet (`code`) accepted by `POST /api/security/validate`.
pub const MAX_SNIPPET_BYTES: usize = 256 * 1024;
/// The most findings one file may contribute.
pub const MAX_FINDINGS_PER_FILE: usize = 50;
/// The most findings one scan or validation returns.
pub const MAX_FINDINGS: usize = 500;

/// Severity of a finding, ordered from lowest to highest.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational observation.
    Info,
    /// Low-impact issue.
    Low,
    /// Medium-impact issue.
    Medium,
    /// High-impact issue.
    High,
    /// Critical issue.
    Critical,
}

impl Severity {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parse the wire spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.trim().to_ascii_lowercase().as_str() {
            "info" => Self::Info,
            "low" => Self::Low,
            "medium" => Self::Medium,
            "high" => Self::High,
            "critical" => Self::Critical,
            _ => return None,
        })
    }

    /// Risk weight used for scores and hotspot ranking.
    #[must_use]
    pub fn weight(self) -> u32 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 4,
            Self::High => 10,
            Self::Critical => 25,
        }
    }
}

/// How sure the deterministic rule is about a match.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Pattern may be legitimate in many codebases.
    Low,
    /// Pattern usually indicates the named risk.
    Medium,
    /// Pattern is specific to the named risk.
    High,
}

impl Confidence {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Vulnerability category for a rule.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Code or query injection.
    Injection,
    /// Broken or weak cryptography.
    Cryptography,
    /// Memory-safety risk.
    MemorySafety,
    /// Authentication weakness.
    Authentication,
    /// Missing or weak input validation.
    InputValidation,
    /// Secret or credential material.
    Secrets,
    /// Configuration/misconfiguration.
    Configuration,
    /// Unsafe deserialization.
    Deserialization,
    /// Cross-site scripting.
    Xss,
    /// Path traversal or file access.
    PathTraversal,
    /// OS process execution (Python inline AST rules).
    ProcessExecution,
    /// Dynamic code evaluation/compilation.
    CodeExecution,
    /// Unsafe deserialization (pickle, yaml, marshal, ...).
    InsecureDeserialization,
    /// SQL query built from non-literal parts (inline rules).
    SqlInjection,
    /// Dynamic module import from a computed name.
    DynamicImport,
    /// Dynamic attribute/namespace access (getattr, __dict__, sys.modules).
    DynamicDangerousAccess,
    /// Reverse-shell style socket/stdio redirection.
    ReverseShell,
    /// Native library loading (ctypes).
    NativeCode,
    /// Destructive filesystem or process operation (os.remove, shutil.rmtree).
    DestructiveOsCall,
    /// Hardcoded credential or high-entropy secret.
    HardcodedCredentials,
    /// Informational disclosure / unmapped bandit category.
    InformationDisclosure,
    /// Analysis budget exhausted; result is degraded.
    AnalysisIncomplete,
    /// `Log4Shell` (CVE-2021-44228).
    Log4jRce,
    /// `Spring4Shell` (CVE-2022-22965).
    SpringRce,
    /// LDAP query injection.
    LdapInjection,
    /// XML external entity / injection.
    XmlInjection,
    /// Race condition / TOCTOU.
    RaceCondition,
    /// Cross-site request forgery weakness.
    Csrf,
    /// Timing side channel.
    TimingAttack,
}

impl Category {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Injection => "injection",
            Self::Cryptography => "cryptography",
            Self::MemorySafety => "memory_safety",
            Self::Authentication => "authentication",
            Self::InputValidation => "input_validation",
            Self::Secrets => "secrets",
            Self::Configuration => "configuration",
            Self::Deserialization => "deserialization",
            Self::Xss => "xss",
            Self::PathTraversal => "path_traversal",
            Self::ProcessExecution => "process_execution",
            Self::CodeExecution => "code_execution",
            Self::InsecureDeserialization => "insecure_deserialization",
            Self::SqlInjection => "sql_injection",
            Self::DynamicImport => "dynamic_import",
            Self::DynamicDangerousAccess => "dynamic_dangerous_access",
            Self::ReverseShell => "reverse_shell",
            Self::NativeCode => "native_code",
            Self::DestructiveOsCall => "destructive_os_call",
            Self::HardcodedCredentials => "hardcoded_credentials",
            Self::InformationDisclosure => "information_disclosure",
            Self::AnalysisIncomplete => "analysis_incomplete",
            Self::Log4jRce => "log4j_remote_code_execution",
            Self::SpringRce => "spring_remote_code_execution",
            Self::LdapInjection => "ldap_injection",
            Self::XmlInjection => "xml_injection",
            Self::RaceCondition => "race_condition",
            Self::Csrf => "cross_site_request_forgery",
            Self::TimingAttack => "timing_attack",
        }
    }

    /// Every category in a stable order.
    #[must_use]
    pub fn all() -> Vec<Self> {
        vec![
            Self::Injection,
            Self::Cryptography,
            Self::MemorySafety,
            Self::Authentication,
            Self::InputValidation,
            Self::Secrets,
            Self::Configuration,
            Self::Deserialization,
            Self::Xss,
            Self::PathTraversal,
            Self::ProcessExecution,
            Self::CodeExecution,
            Self::InsecureDeserialization,
            Self::SqlInjection,
            Self::DynamicImport,
            Self::DynamicDangerousAccess,
            Self::ReverseShell,
            Self::NativeCode,
            Self::DestructiveOsCall,
            Self::HardcodedCredentials,
            Self::InformationDisclosure,
            Self::AnalysisIncomplete,
            Self::Log4jRce,
            Self::SpringRce,
            Self::LdapInjection,
            Self::XmlInjection,
            Self::RaceCondition,
            Self::Csrf,
            Self::TimingAttack,
        ]
    }
}

/// Which scan check a rule belongs to.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RuleGroup {
    /// Source-code pattern rules.
    Patterns,
    /// Secret/credential material rules.
    Secrets,
    /// Infrastructure-as-code configuration rules.
    Iac,
}

impl RuleGroup {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Patterns => "patterns",
            Self::Secrets => "secrets",
            Self::Iac => "iac",
        }
    }
}

/// All rule groups.
pub const ALL_GROUPS: &[RuleGroup] = &[RuleGroup::Patterns, RuleGroup::Secrets, RuleGroup::Iac];

/// Languages a rule or scanner-understanding path can target.
pub const SUPPORTED_LANGUAGES: &[&str] = &[
    "rust",
    "python",
    "javascript",
    "typescript",
    "go",
    "java",
    "csharp",
    "c",
    "cpp",
    "ruby",
    "php",
    "shell",
    "yaml",
    "dockerfile",
    "terraform",
];

/// Normalize a caller-supplied language spelling to the catalog's canonical name.
#[must_use]
pub fn normalize_language(raw: &str) -> Option<&'static str> {
    let lowered = raw.trim().to_ascii_lowercase();
    Some(match lowered.as_str() {
        "rust" | "rs" => "rust",
        "python" | "py" => "python",
        "javascript" | "js" | "jsx" | "mjs" | "cjs" => "javascript",
        "typescript" | "ts" | "tsx" => "typescript",
        "go" | "golang" => "go",
        "java" => "java",
        "csharp" | "c#" | "cs" => "csharp",
        "c" | "h" => "c",
        "cpp" | "c++" | "cxx" | "cc" | "hpp" => "cpp",
        "ruby" | "rb" => "ruby",
        "php" => "php",
        "shell" | "sh" | "bash" | "zsh" => "shell",
        "yaml" | "yml" => "yaml",
        "dockerfile" => "dockerfile",
        "terraform" | "hcl" | "tf" => "terraform",
        _ => return None,
    })
}

/// Detect a canonical language from a workspace-relative path.
#[must_use]
pub fn language_for_path(path: &str) -> Option<&'static str> {
    let base = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    if base.starts_with("dockerfile") || base.ends_with(".dockerfile") {
        return Some("dockerfile");
    }
    let extension = base.rsplit_once('.').map(|(_, ext)| ext)?;
    match extension {
        "rs" => Some("rust"),
        "py" | "pyi" => Some("python"),
        "js" | "jsx" | "mjs" | "cjs" => Some("javascript"),
        "ts" | "tsx" | "mts" | "cts" => Some("typescript"),
        "go" => Some("go"),
        "java" => Some("java"),
        "cs" => Some("csharp"),
        "c" | "h" => Some("c"),
        "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" => Some("cpp"),
        "rb" => Some("ruby"),
        "php" => Some("php"),
        "sh" | "bash" | "zsh" => Some("shell"),
        "yaml" | "yml" => Some("yaml"),
        "tf" | "hcl" => Some("terraform"),
        _ => None,
    }
}

/// One declared rule with its compiled-in metadata and regular expression.
#[derive(Debug, Clone, Copy)]
pub struct RuleSpec {
    /// Stable rule identifier.
    pub id: &'static str,
    /// Human name.
    pub name: &'static str,
    /// What the rule looks for.
    pub description: &'static str,
    /// Vulnerability category.
    pub category: Category,
    /// Scan check group.
    pub group: RuleGroup,
    /// Default severity.
    pub severity: Severity,
    /// Default confidence.
    pub confidence: Confidence,
    /// Primary CWE identifier.
    pub cwe: &'static str,
    /// Optional OWASP 2021 mapping.
    pub owasp: Option<&'static str>,
    /// Languages this rule applies to; `["any"]` means every text file.
    pub languages: &'static [&'static str],
    /// Suggested remediation.
    pub remediation: &'static str,
    /// Regular expression source (not exposed in the catalog response).
    pub pattern: &'static str,
}

macro_rules! rule {
    ($id:expr, $name:expr, $desc:expr, $cat:expr, $group:expr, $sev:expr, $conf:expr,
     $cwe:expr, $owasp:expr, $langs:expr, $rem:expr, $pat:expr) => {
        RuleSpec {
            id: $id,
            name: $name,
            description: $desc,
            category: $cat,
            group: $group,
            severity: $sev,
            confidence: $conf,
            cwe: $cwe,
            owasp: $owasp,
            languages: $langs,
            remediation: $rem,
            pattern: $pat,
        }
    };
}

const ANY: &[&str] = &["any"];

/// The compiled-in deterministic rule catalog.
pub const RULES: &[RuleSpec] = &[
    rule!(
        "SEC001",
        "SQL query built from formatted string",
        "A database query is built from an interpolated or concatenated string (Python).",
        Category::Injection,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::High,
        "CWE-89",
        Some("A03:2021-Injection"),
        &["python"],
        "Use parameterized queries (placeholders plus bound arguments) instead of string interpolation.",
        r#"(?i)(?:execute|executemany)\s*\(\s*(?:f["']|["'][^"'\n]*["']\s*(?:\+|%))"#
    ),
    rule!(
        "SEC002",
        "SQL query built from template or concatenation",
        "A database query is built from a template literal or string concatenation (JavaScript/TypeScript).",
        Category::Injection,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::High,
        "CWE-89",
        Some("A03:2021-Injection"),
        &["javascript", "typescript"],
        "Use parameterized queries instead of template literals or concatenation.",
        r#"(?i)(?:\.query|\.execute|\.raw)\s*\(\s*(?:`[^`]*\$\{|["'][^"'\n]*["']\s*\+)"#
    ),
    rule!(
        "SEC003",
        "SQL query built with fmt.Sprintf or concatenation",
        "A database query is built with fmt.Sprintf or string concatenation (Go).",
        Category::Injection,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::High,
        "CWE-89",
        Some("A03:2021-Injection"),
        &["go"],
        "Use parameterized queries with placeholders instead of fmt.Sprintf.",
        r#"(?i)\b(?:db|tx|conn)\.(?:Query|QueryRow|Exec)(?:Context)?\s*\(\s*(?:fmt\.Sprintf\(|["'][^"'\n]*["']\s*\+)"#
    ),
    rule!(
        "SEC004",
        "SQL query built with format!",
        "A database query is built with format! and interpolated parameters (Rust).",
        Category::Injection,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::High,
        "CWE-89",
        Some("A03:2021-Injection"),
        &["rust"],
        "Use a parameterized query and bind parameters instead of format!.",
        r"(?i)(?:sqlx::query(?:_as|_scalar)?|\.execute)\s*\(\s*&?format!"
    ),
    rule!(
        "SEC005",
        "JDBC statement built from concatenation",
        "A JDBC statement is built from string concatenation (Java).",
        Category::Injection,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::High,
        "CWE-89",
        Some("A03:2021-Injection"),
        &["java"],
        "Use PreparedStatement with bound parameters.",
        r#"(?i)(?:executeQuery|executeUpdate|execute)\s*\(\s*(?:["'][^"'\n]*["']\s*\+|[A-Za-z_][A-Za-z0-9_]*\s*\+)"#
    ),
    rule!(
        "SEC006",
        "Subprocess invoked with shell=True",
        "A Python subprocess is invoked with shell=True, allowing shell metacharacter injection.",
        Category::Injection,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::High,
        "CWE-78",
        Some("A03:2021-Injection"),
        &["python"],
        "Pass an argument list with shell=False and avoid untrusted arguments.",
        r"\bshell\s*=\s*True\b"
    ),
    rule!(
        "SEC007",
        "OS command execution via os.system",
        "os.system executes a shell command string.",
        Category::Injection,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::Medium,
        "CWE-78",
        Some("A03:2021-Injection"),
        &["python"],
        "Use subprocess.run with an argument list and shell=False.",
        r"\bos\.system\s*\("
    ),
    rule!(
        "SEC008",
        "Dynamic code evaluation with eval",
        "eval executes a string as code.",
        Category::Injection,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::Medium,
        "CWE-95",
        Some("A03:2021-Injection"),
        &["python", "javascript", "typescript", "php", "ruby"],
        "Avoid eval; parse data with a dedicated format (for example JSON) or a safe expression evaluator.",
        r"\beval\s*\("
    ),
    rule!(
        "SEC009",
        "Dynamic code construction with new Function",
        "new Function compiles a string into a JavaScript function.",
        Category::Injection,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::Medium,
        "CWE-95",
        Some("A03:2021-Injection"),
        &["javascript", "typescript"],
        "Avoid runtime code generation; use static code paths.",
        r"\bnew\s+Function\s*\("
    ),
    rule!(
        "SEC010",
        "child_process.exec invocation",
        "child_process.exec runs a command through a shell.",
        Category::Injection,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::Medium,
        "CWE-78",
        Some("A03:2021-Injection"),
        &["javascript", "typescript"],
        "Use child_process.execFile or spawn with an argument array and no shell.",
        r"\b(?:child_process|cp)\.exec(?:Sync)?\s*\("
    ),
    rule!(
        "SEC011",
        "Hardcoded credential literal",
        "A credential-like key is assigned a string literal.",
        Category::Authentication,
        RuleGroup::Secrets,
        Severity::High,
        Confidence::Medium,
        "CWE-798",
        Some("A07:2021-Identification and Authentication Failures"),
        ANY,
        "Read the credential from a secret store or environment variable and rotate the exposed value.",
        r#"(?i)\b(?:api[_-]?key|secret(?:[_-]?key)?|password|passwd|pwd|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*["'][^"'\n]{8,}["']"#
    ),
    rule!(
        "SEC012",
        "AWS access key id",
        "An AWS access key id pattern was found.",
        Category::Secrets,
        RuleGroup::Secrets,
        Severity::High,
        Confidence::High,
        "CWE-798",
        Some("A07:2021-Identification and Authentication Failures"),
        ANY,
        "Revoke and rotate the key, remove it from history, and load it from a secret manager.",
        r"\bAKIA[0-9A-Z]{16}\b"
    ),
    rule!(
        "SEC013",
        "Private key material",
        "A PEM private key header was found.",
        Category::Secrets,
        RuleGroup::Secrets,
        Severity::Critical,
        Confidence::High,
        "CWE-321",
        Some("A02:2021-Cryptographic Failures"),
        ANY,
        "Revoke the key, remove it from the repository and history, and store keys in a secret manager.",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
    ),
    rule!(
        "SEC014",
        "GitHub access token",
        "A GitHub token prefix pattern was found.",
        Category::Secrets,
        RuleGroup::Secrets,
        Severity::High,
        Confidence::High,
        "CWE-798",
        Some("A07:2021-Identification and Authentication Failures"),
        ANY,
        "Revoke the token, remove it from history, and use short-lived credentials.",
        r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"
    ),
    rule!(
        "SEC015",
        "Hardcoded Bearer token",
        "An authorization header or variable is assigned a Bearer token literal.",
        Category::Secrets,
        RuleGroup::Secrets,
        Severity::High,
        Confidence::Medium,
        "CWE-798",
        Some("A07:2021-Identification and Authentication Failures"),
        ANY,
        "Load tokens at runtime from a secret store and avoid committing them.",
        r#"(?i)\bauthorization\b\s*[:=]\s*["']Bearer\s+[A-Za-z0-9._~+/=-]{20,}["']"#
    ),
    rule!(
        "SEC016",
        "Slack token",
        "A Slack API token pattern was found.",
        Category::Secrets,
        RuleGroup::Secrets,
        Severity::High,
        Confidence::High,
        "CWE-798",
        Some("A07:2021-Identification and Authentication Failures"),
        ANY,
        "Revoke the token and store it in a secret manager.",
        r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
    ),
    rule!(
        "SEC017",
        "Weak hash algorithm (hashlib)",
        "hashlib is invoked with MD5 or SHA-1.",
        Category::Cryptography,
        RuleGroup::Patterns,
        Severity::Medium,
        Confidence::High,
        "CWE-327",
        Some("A02:2021-Cryptographic Failures"),
        &["python"],
        "Use SHA-256 or stronger for non-password hashing; use a password KDF for passwords.",
        r"\bhashlib\.(?:md5|sha1)\s*\("
    ),
    rule!(
        "SEC018",
        "Weak hash algorithm (createHash)",
        "crypto.createHash is called with MD5 or SHA-1.",
        Category::Cryptography,
        RuleGroup::Patterns,
        Severity::Medium,
        Confidence::High,
        "CWE-327",
        Some("A02:2021-Cryptographic Failures"),
        &["javascript", "typescript"],
        "Use a strong hash such as SHA-256 or a password KDF.",
        r#"\bcrypto\.createHash\s*\(\s*["'](?:md5|sha1)["']"#
    ),
    rule!(
        "SEC019",
        "Weak hash algorithm (MessageDigest)",
        "MessageDigest.getInstance is called with MD5 or SHA-1.",
        Category::Cryptography,
        RuleGroup::Patterns,
        Severity::Medium,
        Confidence::High,
        "CWE-327",
        Some("A02:2021-Cryptographic Failures"),
        &["java"],
        "Use SHA-256 or stronger or a password KDF.",
        r#"(?i)MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']"#
    ),
    rule!(
        "SEC020",
        "Weak hash algorithm (Md5/Sha1)",
        "The md5 or sha1 crate constructor is used.",
        Category::Cryptography,
        RuleGroup::Patterns,
        Severity::Medium,
        Confidence::High,
        "CWE-327",
        Some("A02:2021-Cryptographic Failures"),
        &["rust"],
        "Use SHA-256 or stronger for integrity hashing; use Argon2/bcrypt for passwords.",
        r"\b(?:Md5|Sha1)::new\s*\("
    ),
    rule!(
        "SEC021",
        "Math.random for security-sensitive values",
        "Math.random is not a cryptographically secure random source.",
        Category::Cryptography,
        RuleGroup::Patterns,
        Severity::Low,
        Confidence::Low,
        "CWE-338",
        Some("A02:2021-Cryptographic Failures"),
        &["javascript", "typescript"],
        "Use crypto.randomBytes or crypto.getRandomValues for tokens and identifiers.",
        r"\bMath\.random\s*\("
    ),
    rule!(
        "SEC022",
        "TLS certificate verification disabled",
        "A TLS client is configured to skip certificate verification.",
        Category::Cryptography,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::High,
        "CWE-295",
        Some("A02:2021-Cryptographic Failures"),
        ANY,
        "Verify peer certificates and configure a trusted CA bundle.",
        r"(?i)(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|danger_accept_invalid_certs\s*\(\s*true\s*\)|InsecureSkipVerify\s*:\s*true|ssl\._create_unverified_context\s*\()"
    ),
    rule!(
        "SEC023",
        "Unsafe pickle deserialization",
        "pickle/cPickle/dill load functions deserialize arbitrary Python objects.",
        Category::Deserialization,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::High,
        "CWE-502",
        Some("A08:2021-Software and Data Integrity Failures"),
        &["python"],
        "Use a safe serialization format such as JSON or a constrained parser.",
        r"\b(?:pickle|cPickle|dill)\.loads?\s*\("
    ),
    rule!(
        "SEC024",
        "yaml.load without SafeLoader",
        "yaml.load without a safe loader can construct arbitrary Python objects.",
        Category::Deserialization,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::Medium,
        "CWE-502",
        Some("A08:2021-Software and Data Integrity Failures"),
        &["python"],
        "Use yaml.safe_load or pass Loader=yaml.SafeLoader.",
        r"\byaml\.load\s*\("
    ),
    rule!(
        "SEC025",
        "Unsafe Java deserialization",
        "ObjectInputStream reads serialized Java objects and can deserialize untrusted types.",
        Category::Deserialization,
        RuleGroup::Patterns,
        Severity::Medium,
        Confidence::Medium,
        "CWE-502",
        Some("A08:2021-Software and Data Integrity Failures"),
        &["java"],
        "Use a safe data format and an object-input filter if serialization is required.",
        r"\bnew\s+ObjectInputStream\s*\("
    ),
    rule!(
        "SEC026",
        "Unsafe HTML insertion",
        "innerHTML or dangerouslySetInnerHTML writes raw HTML into the DOM.",
        Category::Xss,
        RuleGroup::Patterns,
        Severity::Medium,
        Confidence::Medium,
        "CWE-79",
        Some("A03:2021-Injection"),
        &["javascript", "typescript"],
        "Use textContent or sanitize HTML with a trusted sanitizer.",
        r"(?:\.innerHTML\s*=|dangerouslySetInnerHTML)"
    ),
    rule!(
        "SEC027",
        "User input used as a file path",
        "A file read/open call uses request-controlled input.",
        Category::PathTraversal,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::Medium,
        "CWE-22",
        Some("A01:2021-Broken Access Control"),
        &["python", "javascript", "typescript"],
        "Resolve the path against an allowed root and reject separators/.. in user input.",
        r"(?i)(?:open|read|readFile|readFileSync|send_file|sendFile)\s*\(\s*[^)\n]*(?:req\.|request\.|params|query|body|user_input)"
    ),
    rule!(
        "SEC028",
        "Debug mode enabled",
        "A Python web framework runs or is configured in debug mode.",
        Category::Configuration,
        RuleGroup::Patterns,
        Severity::Medium,
        Confidence::High,
        "CWE-489",
        Some("A05:2021-Security Misconfiguration"),
        &["python"],
        "Disable debug mode outside local development.",
        r"(?i)(?:app\.run\s*\([^)\n]*debug\s*=\s*True|\bDEBUG\s*=\s*True\b)"
    ),
    rule!(
        "SEC029",
        "Dockerfile runs as root",
        "The Dockerfile switches to the root user.",
        Category::Configuration,
        RuleGroup::Iac,
        Severity::Medium,
        Confidence::High,
        "CWE-250",
        Some("A05:2021-Security Misconfiguration"),
        &["dockerfile"],
        "Create and switch to a non-root USER in the image.",
        r"(?m)^\s*USER\s+(?:root|0)\s*$"
    ),
    rule!(
        "SEC030",
        "Dockerfile pipes a download into a shell",
        "A RUN step downloads a script and pipes it directly into sh/bash.",
        Category::Configuration,
        RuleGroup::Iac,
        Severity::High,
        Confidence::Medium,
        "CWE-494",
        Some("A05:2021-Security Misconfiguration"),
        &["dockerfile"],
        "Download with a pinned checksum and verify it before executing.",
        r"(?im)^\s*RUN\s+.*(?:curl|wget)[^\n|]*\|\s*(?:sh|bash)\b"
    ),
    rule!(
        "SEC031",
        "Privileged container",
        "A Kubernetes manifest sets privileged: true.",
        Category::Configuration,
        RuleGroup::Iac,
        Severity::High,
        Confidence::High,
        "CWE-250",
        Some("A05:2021-Security Misconfiguration"),
        &["yaml"],
        "Remove privileged mode and grant only required capabilities.",
        r"(?m)^\s*privileged\s*:\s*true\b"
    ),
    rule!(
        "SEC032",
        "Host namespace access",
        "A Kubernetes pod shares a host namespace (hostNetwork/hostPID/hostIPC).",
        Category::Configuration,
        RuleGroup::Iac,
        Severity::Medium,
        Confidence::Medium,
        "CWE-250",
        Some("A05:2021-Security Misconfiguration"),
        &["yaml"],
        "Avoid host namespaces unless strictly required and documented.",
        r"(?m)^\s*(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b"
    ),
    rule!(
        "SEC033",
        "Terraform ingress open to the world",
        "A Terraform security group allows 0.0.0.0/0.",
        Category::Configuration,
        RuleGroup::Iac,
        Severity::Medium,
        Confidence::Medium,
        "CWE-284",
        Some("A05:2021-Security Misconfiguration"),
        &["terraform"],
        "Restrict cidr_blocks to the required networks.",
        r#"(?m)^\s*cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0""#
    ),
    rule!(
        "SEC034",
        "Unsafe C string function",
        "An unbounded C string function (strcpy, strcat, gets, sprintf) is used.",
        Category::MemorySafety,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::Medium,
        "CWE-120",
        None,
        &["c", "cpp"],
        "Use bounded alternatives (snprintf, strlcpy) or a safe string type.",
        r"\b(?:strcpy|strcat|gets|sprintf|vsprintf)\s*\("
    ),
    rule!(
        "SEC035",
        "Unsafe Rust transmute",
        "std::mem::transmute bypasses the type system.",
        Category::MemorySafety,
        RuleGroup::Patterns,
        Severity::Medium,
        Confidence::Low,
        "CWE-843",
        None,
        &["rust"],
        "Prefer safe conversions such as TryFrom/From or pointer casts with explicit invariants.",
        r"\btransmute\s*(?:::\s*<[^>\n]+>)?\s*\("
    ),
    rule!(
        "SEC036",
        "JWT signature verification disabled",
        "A JWT decode/verify call disables signature verification.",
        Category::Authentication,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::Medium,
        "CWE-347",
        Some("A07:2021-Identification and Authentication Failures"),
        &["python", "javascript", "typescript"],
        "Verify the signature with the expected algorithm and key.",
        r#"(?i)(?:jwt\.decode|jwt\.verify)\s*\([^)\n]*(?:verify\s*=\s*False|verify_signature\s*=\s*False|["']verify["']\s*:\s*False)"#
    ),
    rule!(
        "SEC037",
        "curl TLS verification disabled",
        "curl is invoked with -k, disabling certificate verification.",
        Category::Cryptography,
        RuleGroup::Patterns,
        Severity::Medium,
        Confidence::Medium,
        "CWE-295",
        Some("A02:2021-Cryptographic Failures"),
        &["shell"],
        "Remove -k and configure a trusted CA bundle.",
        r"\bcurl\b[^\n]*\s-k(?:\s|$)"
    ),
    rule!(
        "SEC038",
        "World-writable permissions",
        "chmod 777 grants write access to every user.",
        Category::Configuration,
        RuleGroup::Patterns,
        Severity::Low,
        Confidence::Medium,
        "CWE-732",
        Some("A01:2021-Broken Access Control"),
        ANY,
        "Grant the minimum required file mode (for example 600/644/755).",
        r"\bchmod\s+(?:-R\s+)?0?777\b"
    ),
    rule!(
        "SEC039",
        "ECB cipher mode",
        "ECB mode leaks plaintext patterns.",
        Category::Cryptography,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::Medium,
        "CWE-327",
        Some("A02:2021-Cryptographic Failures"),
        ANY,
        "Use an authenticated mode such as AES-GCM or ChaCha20-Poly1305.",
        r"(?i)(?:AES|DES)\.MODE_ECB|AES/ECB/"
    ),
    rule!(
        "SEC040",
        "Log4Shell (CVE-2021-44228) vulnerable Log4j usage",
        "Java code imports or uses a vulnerable Log4j2 logging path (CVE-2021-44228).",
        Category::Log4jRce,
        RuleGroup::Patterns,
        Severity::Critical,
        Confidence::Medium,
        "CWE-94",
        Some("A06:2021-Vulnerable and Outdated Components"),
        &["java"],
        "Upgrade Log4j2 to 2.17.1 or later and disable JNDI lookups/remote codebases.",
        r"import\s+org\.apache\.logging\.log4j|(?i)log4j.{0,300}2\.(?:[0-9]|1[0-6])(?:\D|$)|LoggerFactory\.getLogger\(.{0,300}\)\s*\.(?:debug|info|warn|error)\s*\("
    ),
    rule!(
        "SEC041",
        "Spring4Shell (CVE-2022-22965) data binding usage",
        "Java code uses Spring data binding / controller patterns affected by CVE-2022-22965.",
        Category::SpringRce,
        RuleGroup::Patterns,
        Severity::Critical,
        Confidence::Low,
        "CWE-94",
        Some("A06:2021-Vulnerable and Outdated Components"),
        &["java"],
        "Upgrade Spring Framework to 5.3.18/5.2.20 or later and restrict data binder fields.",
        r"org\.springframework\.web\.bind|WebDataBinder.{0,300}bindingResult|ModelAttributeMethodProcessor|@Controller|@RestController.{0,300}@RequestMapping"
    ),
    rule!(
        "SEC042",
        "LDAP query injection",
        "An LDAP search/filter is built by string concatenation (Java).",
        Category::LdapInjection,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::Medium,
        "CWE-90",
        Some("A03:2021-Injection"),
        &["java"],
        "Use parameterized LDAP filters and escape filter metacharacters.",
        r"LdapName.{0,300}new.{0,300}\+|DirContext.{0,300}search.{0,300}\+|FilterEncoder|LdapContext.{0,300}search"
    ),
    rule!(
        "SEC043",
        "XML external entity (XXE) / XML injection",
        "An XML parser factory or external-entity construct is used without secure processing (Java).",
        Category::XmlInjection,
        RuleGroup::Patterns,
        Severity::High,
        Confidence::Medium,
        "CWE-611",
        Some("A05:2021-Security Misconfiguration"),
        &["java"],
        "Disable DOCTYPE/external entities and enable FEATURE_SECURE_PROCESSING.",
        r"DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|setFeature.{0,300}XMLConstants\.ACCESS_EXTERNAL|XXE|DOCTYPE.{0,300}ENTITY"
    ),
    rule!(
        "SEC044",
        "Race condition (check-then-use)",
        "A file existence check is followed by a filesystem operation in a separate step (TOCTOU).",
        Category::RaceCondition,
        RuleGroup::Patterns,
        Severity::Medium,
        Confidence::Medium,
        "CWE-367",
        Some("A01:2021-Broken Access Control"),
        &["python"],
        "Perform the operation atomically (open with O_EXCL, or handle errors) instead of checking first.",
        r"(?s)if\s+os\.path\.exists\s*\([^)]*\)\s*:\s*\n\s+[^\n]*(?:open|unlink|remove|mkdir|rmdir|rename)\s*\("
    ),
    rule!(
        "SEC045",
        "CSRF protection disabled",
        "A CSRF exemption or disabled CSRF protection is present.",
        Category::Csrf,
        RuleGroup::Patterns,
        Severity::Medium,
        Confidence::Medium,
        "CWE-352",
        Some("A01:2021-Broken Access Control"),
        &["python", "java", "javascript", "typescript"],
        "Keep CSRF protection enabled and require a CSRF token on state-changing requests.",
        r"(?i)(?:@csrf_exempt\b|csrf_exempt\s*=\s*True|WTF_CSRF_ENABLED\s*\]\s*=\s*False|csrf\.csrf_exempt\b|\.csrf\(\)\.disable\(\))"
    ),
    rule!(
        "SEC046",
        "Timing side channel in secret comparison",
        "A secret-like value is compared with a non-constant-time operator.",
        Category::TimingAttack,
        RuleGroup::Patterns,
        Severity::Medium,
        Confidence::Low,
        "CWE-208",
        Some("A02:2021-Cryptographic Failures"),
        &["python"],
        "Use hmac.compare_digest for comparing secrets, tokens, signatures or digests.",
        r"(?i)\b(?:password|passwd|token|secret|signature|hmac|digest|api_?key)\w*\s*==\s*[A-Za-z_]"
    ),
];

struct CompiledRule {
    spec: &'static RuleSpec,
    regex: Regex,
}

static COMPILED: LazyLock<Vec<CompiledRule>> = LazyLock::new(|| {
    RULES
        .iter()
        .filter_map(|spec| {
            Regex::new(spec.pattern)
                .ok()
                .map(|regex| CompiledRule { spec, regex })
        })
        .collect()
});

/// The number of rule patterns that compiled successfully.
#[must_use]
pub fn compiled_rule_count() -> usize {
    COMPILED.len()
}

/// One rule as published by `POST /api/security/patterns`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RuleInfo {
    /// Stable rule id.
    pub id: String,
    /// Human name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Vulnerability category.
    pub category: String,
    /// Scan group.
    pub group: String,
    /// Default severity.
    pub severity: Severity,
    /// Default confidence.
    pub confidence: Confidence,
    /// Primary CWE.
    pub cwe: String,
    /// Optional OWASP mapping.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owasp: Option<String>,
    /// Languages this rule applies to (`["any"]` for all text files).
    pub supported_languages: Vec<String>,
    /// Suggested remediation.
    pub remediation: String,
    /// Engine that executes the rule.
    pub engine: String,
}

/// Build the public rule catalog.
#[must_use]
pub fn catalog() -> Vec<RuleInfo> {
    RULES
        .iter()
        .map(|rule| RuleInfo {
            id: rule.id.to_owned(),
            name: rule.name.to_owned(),
            description: rule.description.to_owned(),
            category: rule.category.as_str().to_owned(),
            group: rule.group.as_str().to_owned(),
            severity: rule.severity,
            confidence: rule.confidence,
            cwe: rule.cwe.to_owned(),
            owasp: rule.owasp.map(str::to_owned),
            supported_languages: rule
                .languages
                .iter()
                .map(|lang| (*lang).to_owned())
                .collect(),
            remediation: rule.remediation.to_owned(),
            engine: "in-process-regex".to_owned(),
        })
        .collect()
}

/// One finding produced by a rule match. Never contains the matched text, so secret matches are
/// not echoed into results.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct ScanFinding {
    /// Rule id.
    pub rule_id: String,
    /// Rule name.
    pub name: String,
    /// Scan group (`patterns`, `secrets`, `iac`).
    pub group: String,
    /// Vulnerability category.
    pub category: String,
    /// Severity.
    pub severity: Severity,
    /// Confidence.
    pub confidence: Confidence,
    /// Primary CWE id.
    pub cwe: String,
    /// Optional OWASP mapping.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owasp: Option<String>,
    /// Workspace-relative path (or `<snippet>`).
    pub path: String,
    /// 1-based line number.
    pub line: u32,
    /// 1-based column (byte offset within the line).
    pub column: u32,
    /// Short statement (never the matched secret).
    pub message: String,
    /// Suggested remediation.
    pub remediation: String,
    /// Engine that produced the finding.
    pub engine: String,
}

/// Result of scanning one text buffer.
#[derive(Debug, Clone, Default)]
pub struct TextScan {
    /// Findings in rule order.
    pub findings: Vec<ScanFinding>,
    /// True when a per-file or overall match cap cut the result short.
    pub truncated: bool,
    /// Findings dropped or downgraded by the false-positive filters, by reason.
    pub suppressed: BTreeMap<String, u32>,
    /// Degradation reasons (for example the Python AST node budget).
    pub degraded_reasons: Vec<String>,
}

/// One candidate finding before the false-positive filters produce a [`ScanFinding`].
#[derive(Debug, Clone)]
pub struct Candidate {
    /// Rule id.
    pub rule_id: String,
    /// Rule name.
    pub name: String,
    /// Scan group.
    pub group: String,
    /// Vulnerability category.
    pub category: Category,
    /// Severity.
    pub severity: Severity,
    /// Confidence.
    pub confidence: Confidence,
    /// Primary CWE.
    pub cwe: String,
    /// Optional OWASP mapping.
    pub owasp: Option<String>,
    /// Path or `<snippet>`.
    pub path: String,
    /// 1-based line.
    pub line: u32,
    /// 1-based column.
    pub column: u32,
    /// Description (never echoes a secret).
    pub message: String,
    /// Remediation.
    pub remediation: String,
    /// Producing engine.
    pub engine: String,
    /// Matched text (internal only, never serialized).
    pub matched: String,
    /// Secret literal value when known (internal only).
    pub secret_value: Option<String>,
}

impl Candidate {
    fn into_finding(self) -> ScanFinding {
        ScanFinding {
            rule_id: self.rule_id,
            name: self.name,
            group: self.group,
            category: self.category.as_str().to_owned(),
            severity: self.severity,
            confidence: self.confidence,
            cwe: self.cwe,
            owasp: self.owasp,
            path: self.path,
            line: self.line,
            column: self.column,
            message: self.message,
            remediation: self.remediation,
            engine: self.engine,
        }
    }

    fn from_inline(finding: inline::InlineFinding, path: &str) -> Self {
        Self {
            rule_id: finding.rule_id,
            name: finding.name,
            group: finding.group.as_str().to_owned(),
            category: finding.category,
            severity: finding.severity,
            confidence: finding.confidence,
            cwe: finding.cwe.to_owned(),
            owasp: finding.owasp.map(str::to_owned),
            path: path.to_owned(),
            line: finding.line,
            column: finding.column,
            message: finding.message,
            remediation: finding.remediation,
            engine: inline::INLINE_ENGINE.to_owned(),
            matched: finding.matched,
            secret_value: finding.secret_value,
        }
    }
}

/// Python vulnerability-type key used for comment-marker coverage and deduplication.
#[must_use]
pub fn vuln_type_key(rule_id: &str, category: Category) -> &'static str {
    match rule_id {
        "SEC001" | "SEC002" | "SEC003" | "SEC004" | "SEC005" => "sql_injection",
        "SEC006" | "SEC007" | "SEC010" => "command_injection",
        "SEC011"
        | "SEC012"
        | "SEC013"
        | "SEC014"
        | "SEC015"
        | "SEC016"
        | "generic_high_entropy_secret" => "hardcoded_credentials",
        "SEC008" | "SEC009" => "code_execution",
        "SEC017" | "SEC018" | "SEC019" | "SEC020" | "SEC021" => "weak_cryptography",
        "SEC023" | "SEC024" | "SEC025" => "deserialization",
        "SEC040" => "log4j_remote_code_execution",
        "SEC041" => "spring_remote_code_execution",
        "SEC042" => "ldap_injection",
        "SEC043" => "xml_injection",
        "SEC044" => "race_condition",
        "SEC045" => "cross_site_request_forgery",
        "SEC046" => "timing_attack",
        _ => match category {
            Category::Injection => "injection",
            Category::Cryptography => "weak_cryptography",
            Category::Deserialization | Category::InsecureDeserialization => "deserialization",
            Category::Secrets | Category::HardcodedCredentials => "hardcoded_credentials",
            Category::Authentication => "authentication",
            Category::ProcessExecution => "command_injection",
            Category::CodeExecution => "code_execution",
            Category::SqlInjection => "sql_injection",
            Category::DynamicImport => "dynamic_import",
            Category::DynamicDangerousAccess => "dynamic_dangerous_access",
            Category::ReverseShell => "reverse_shell",
            Category::NativeCode => "native_code",
            Category::DestructiveOsCall => "destructive_os_call",
            Category::Log4jRce => "log4j_remote_code_execution",
            Category::SpringRce => "spring_remote_code_execution",
            Category::LdapInjection => "ldap_injection",
            Category::XmlInjection => "xml_injection",
            Category::RaceCondition => "race_condition",
            Category::Csrf => "cross_site_request_forgery",
            Category::TimingAttack => "timing_attack",
            _ => "information_disclosure",
        },
    }
}

/// Deduplication key for inline rules colliding with a regex rule on the same line.
#[must_use]
fn dedup_key(rule_id: &str, category: Category) -> &'static str {
    match rule_id {
        "SEC001" | "SEC002" | "SEC003" | "SEC004" | "SEC005" => "sql_injection",
        "SEC006" | "SEC007" | "SEC010" => "command_injection",
        "SEC008" | "SEC009" => "code_execution",
        "SEC011"
        | "SEC012"
        | "SEC013"
        | "SEC014"
        | "SEC015"
        | "SEC016"
        | "generic_high_entropy_secret" => "hardcoded_credentials",
        "SEC017" | "SEC018" | "SEC019" | "SEC020" | "SEC021" => "weak_cryptography",
        "SEC023" | "SEC024" | "SEC025" => "deserialization",
        _ => category.as_str(),
    }
}

/// Categories that block at MEDIUM and above when HIGH (Python
/// `security_service.BLOCKING_HIGH_CATEGORIES`).
pub const BLOCKING_HIGH_CATEGORIES: &[&str] = &[
    "destructive_os_call",
    "dynamic_import",
    "process_execution",
    "code_execution",
    "insecure_deserialization",
    "dynamic_dangerous_access",
    "native_code",
    "reverse_shell",
    "sql_injection",
];

/// Categories that block at HIGH/CRITICAL at EVERY security level (Python
/// `security_service.ALWAYS_BLOCKING_CATEGORIES`).
pub const ALWAYS_BLOCKING_CATEGORIES: &[&str] =
    &["sql_injection", "reverse_shell", "hardcoded_credentials"];

/// Risk-score ceiling for a security level (Python `_determine_safety`: LOW 80, MEDIUM 50,
/// HIGH 20).
#[must_use]
pub fn risk_threshold(level: SecurityLevel) -> u32 {
    match level {
        SecurityLevel::Relaxed => 80,
        SecurityLevel::Standard => 50,
        SecurityLevel::Strict => 20,
    }
}

/// The blocking category of a finding (Python vulnerability type names).
#[must_use]
pub fn blocking_category(finding: &ScanFinding) -> &str {
    match finding.rule_id.as_str() {
        "SEC001" | "SEC002" | "SEC003" | "SEC004" | "SEC005" => "sql_injection",
        "SEC006" | "SEC007" | "SEC010" => "process_execution",
        "SEC008" | "SEC009" => "code_execution",
        "SEC023" | "SEC024" | "SEC025" => "insecure_deserialization",
        "SEC011"
        | "SEC012"
        | "SEC013"
        | "SEC014"
        | "SEC015"
        | "SEC016"
        | "generic_high_entropy_secret" => "hardcoded_credentials",
        _ => match finding.category.as_str() {
            "secrets" => "hardcoded_credentials",
            other => other,
        },
    }
}

/// Reasons findings block at `level` (Python security-service grading categories).
#[must_use]
pub fn blocking_reasons(
    findings: &[ScanFinding],
    risk_score: u32,
    level: SecurityLevel,
    degraded: bool,
) -> Vec<String> {
    let mut reasons: Vec<String> = Vec::new();
    if findings
        .iter()
        .any(|finding| finding.severity == Severity::Critical)
    {
        push_unique(&mut reasons, "critical_finding".to_owned());
    }
    for finding in findings {
        let category = blocking_category(finding);
        if finding.severity >= Severity::High && ALWAYS_BLOCKING_CATEGORIES.contains(&category) {
            push_unique(&mut reasons, format!("always_blocking_category:{category}"));
        }
        if level != SecurityLevel::Relaxed
            && finding.severity == Severity::High
            && BLOCKING_HIGH_CATEGORIES.contains(&category)
        {
            push_unique(&mut reasons, format!("high_blocking_category:{category}"));
        }
    }
    if risk_score > risk_threshold(level) {
        push_unique(&mut reasons, "risk_score_above_threshold".to_owned());
    }
    if degraded {
        push_unique(&mut reasons, "analysis_degraded".to_owned());
    }
    reasons
}

fn push_unique(reasons: &mut Vec<String>, reason: String) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

fn rule_applies(rule: &RuleSpec, language: Option<&str>) -> bool {
    rule.languages
        .iter()
        .any(|candidate| *candidate == "any" || Some(*candidate) == language)
}

fn line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (index, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(index + 1);
        }
    }
    starts
}

fn line_col(starts: &[usize], offset: usize) -> (u32, u32) {
    let index = starts.partition_point(|start| *start <= offset);
    let line_index = index.saturating_sub(1);
    let line_start = starts.get(line_index).copied().unwrap_or(0);
    let line = u32::try_from(line_index + 1).unwrap_or(u32::MAX);
    let column = u32::try_from(offset.saturating_sub(line_start) + 1).unwrap_or(u32::MAX);
    (line, column)
}

fn line_text<'a>(text: &'a str, starts: &[usize], offset: usize) -> &'a str {
    let index = starts.partition_point(|start| *start <= offset);
    let line_index = index.saturating_sub(1);
    let start = starts.get(line_index).copied().unwrap_or(0);
    let end = starts
        .get(line_index + 1)
        .map_or(text.len(), |next| next.saturating_sub(1));
    text.get(start..end).unwrap_or("")
}

/// Skip obvious placeholder matches for rules prone to documentation/test false positives.
fn is_placeholder(rule_id: &str, line: &str) -> bool {
    let lowered = line.to_ascii_lowercase();
    match rule_id {
        "SEC011" => {
            const ALLOW: &[&str] = &[
                "example",
                "placeholder",
                "changeme",
                "change-me",
                "your_",
                "your-",
                "redacted",
                "dummy",
                "todo",
                "<",
                "${",
                "os.environ",
                "process.env",
                "getenv",
                "env::var",
                "none",
                "null",
                "***",
            ];
            ALLOW.iter().any(|needle| lowered.contains(needle))
        }
        "SEC024" => {
            lowered.contains("safeloader")
                || lowered.contains("loader=")
                || lowered.contains("loader =")
                || lowered.contains("fullloader")
                || lowered.contains("csafeloader")
                || lowered.contains("unsafeloader")
        }
        _ => false,
    }
}

/// Scan one text buffer against the rule catalog.
///
/// `language` is the canonical language (or `None` for an unrecognized file, in which case only
/// `"any"` rules apply). `groups` selects which scan groups to execute. `severity_filter`, when
/// `Some`, keeps only listed severities. `include_low_confidence` keeps low-confidence rules.
/// At most `max_findings` findings are returned and `truncated` is set when more matched.
///
/// False-positive filters (`# nosec`/`# noqa`, credential labels, `ObjectId` values, SQL constant
/// interpolation, test-path downgrade) run on every candidate and are counted in `suppressed`
/// by reason. Python code also runs the bounded inline AST call rules and every buffer runs the
/// generic high-entropy secret rule.
#[allow(clippy::too_many_lines)] // reason: one bounded candidate pipeline shared by regex and inline rules.
#[must_use]
pub fn scan_text(
    path: &str,
    text: &str,
    language: Option<&str>,
    groups: &[RuleGroup],
    severity_filter: Option<&[Severity]>,
    include_low_confidence: bool,
    max_findings: usize,
) -> TextScan {
    let mut outcome = TextScan::default();
    if max_findings == 0 {
        return outcome;
    }
    let starts = line_starts(text);
    let per_file_cap = max_findings.min(MAX_FINDINGS_PER_FILE);
    let context = filters::FilterContext::for_language(path, text, language);
    let mut suppressed: BTreeMap<String, u32> = BTreeMap::new();
    let mut seen: BTreeSet<(u32, &'static str)> = BTreeSet::new();

    'outer: for compiled in &*COMPILED {
        let rule = compiled.spec;
        if !groups.contains(&rule.group) || !rule_applies(rule, language) {
            continue;
        }
        if !include_low_confidence && rule.confidence == Confidence::Low {
            continue;
        }
        if let Some(filter) = severity_filter
            && !filter.contains(&rule.severity)
        {
            continue;
        }
        for matched in compiled.regex.find_iter(text) {
            if outcome.findings.len() >= max_findings {
                outcome.truncated = true;
                break 'outer;
            }
            if outcome.findings.len() >= per_file_cap {
                outcome.truncated = true;
                break;
            }
            let line = line_text(text, &starts, matched.start());
            if is_placeholder(rule.id, line) {
                filters::bump(&mut suppressed, "placeholder");
                continue;
            }
            let (line_no, column) = line_col(&starts, matched.start());
            let secret_value = if matches!(
                rule.id,
                "SEC011" | "SEC012" | "SEC013" | "SEC014" | "SEC015" | "SEC016"
            ) {
                filters::first_quoted_value(matched.as_str())
            } else {
                None
            };
            let candidate = Candidate {
                rule_id: rule.id.to_owned(),
                name: rule.name.to_owned(),
                group: rule.group.as_str().to_owned(),
                category: rule.category,
                severity: rule.severity,
                confidence: rule.confidence,
                cwe: rule.cwe.to_owned(),
                owasp: rule.owasp.map(str::to_owned),
                path: path.to_owned(),
                line: line_no,
                column,
                message: rule.description.to_owned(),
                remediation: rule.remediation.to_owned(),
                engine: "in-process-regex".to_owned(),
                matched: matched.as_str().to_owned(),
                secret_value,
            };
            let Some(candidate) = filters::apply_one(candidate, &context, &mut suppressed) else {
                continue;
            };
            seen.insert((
                candidate.line,
                dedup_key(&candidate.rule_id, candidate.category),
            ));
            outcome.findings.push(candidate.into_finding());
        }
    }

    let mut inline_findings: Vec<inline::InlineFinding> = Vec::new();
    if groups.contains(&RuleGroup::Secrets) {
        let secrets = inline::generic_secret_violations(text);
        inline_findings.extend(secrets.findings);
        outcome.degraded_reasons.extend(secrets.degraded_reasons);
    }
    if language == Some("python") && groups.contains(&RuleGroup::Patterns) {
        let calls = inline::analyze_python_calls(text, path, inline::MAX_AST_NODES);
        inline_findings.extend(calls.findings);
        outcome.degraded_reasons.extend(calls.degraded_reasons);
    }
    for finding in inline_findings {
        if outcome.findings.len() >= max_findings {
            outcome.truncated = true;
            break;
        }
        if outcome.findings.len() >= per_file_cap {
            outcome.truncated = true;
            break;
        }
        if !include_low_confidence && finding.confidence == Confidence::Low {
            continue;
        }
        if let Some(filter) = severity_filter
            && !filter.contains(&finding.severity)
        {
            continue;
        }
        let candidate = Candidate::from_inline(finding, path);
        let Some(candidate) = filters::apply_one(candidate, &context, &mut suppressed) else {
            continue;
        };
        let key = (
            candidate.line,
            dedup_key(&candidate.rule_id, candidate.category),
        );
        if !seen.insert(key) {
            continue;
        }
        outcome.findings.push(candidate.into_finding());
    }
    outcome.suppressed = suppressed;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rule_compiles_and_has_stable_metadata() {
        assert_eq!(
            compiled_rule_count(),
            RULES.len(),
            "every declared rule pattern must compile"
        );
        let mut ids = std::collections::BTreeSet::new();
        for rule in RULES {
            assert!(ids.insert(rule.id), "duplicate rule id {}", rule.id);
            assert!(rule.cwe.starts_with("CWE-"), "{} lacks a CWE id", rule.id);
            assert!(
                !rule.remediation.is_empty(),
                "{} lacks remediation",
                rule.id
            );
            assert!(!rule.languages.is_empty(), "{} lacks languages", rule.id);
        }
        let info = catalog();
        assert_eq!(info.len(), RULES.len());
        assert!(info.iter().all(|entry| entry.engine == "in-process-regex"));
    }

    #[test]
    fn detects_python_sql_injection_and_weak_hash() {
        let code = "cursor.execute(f\"SELECT * FROM u WHERE id = {uid}\")\nimport hashlib\nhashlib.md5(pw)\n";
        let result = scan_text(
            "app.py",
            code,
            Some("python"),
            ALL_GROUPS,
            None,
            true,
            MAX_FINDINGS,
        );
        let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"SEC001"), "{ids:?}");
        assert!(ids.contains(&"SEC017"), "{ids:?}");
        let first = &result.findings[0];
        assert_eq!(first.path, "app.py");
        assert_eq!(first.line, 1);
        assert_eq!(first.group, "patterns");
    }

    #[test]
    fn secrets_are_flagged_without_echoing_the_secret() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let code = format!("aws = \"{secret}\"\n");
        let result = scan_text(
            "config.py",
            &code,
            Some("python"),
            ALL_GROUPS,
            None,
            true,
            MAX_FINDINGS,
        );
        let finding = result
            .findings
            .iter()
            .find(|finding| finding.rule_id == "SEC012")
            .expect("AWS key finding");
        let json = serde_json::to_string(finding).expect("json");
        assert!(!json.contains(secret), "finding leaked the secret: {json}");
        assert_eq!(finding.cwe, "CWE-798");
    }

    #[test]
    fn placeholders_and_safe_yaml_loaders_are_skipped() {
        let placeholder = "password = \"changeme-placeholder\"\n";
        let result = scan_text(
            "settings.py",
            placeholder,
            Some("python"),
            ALL_GROUPS,
            None,
            true,
            MAX_FINDINGS,
        );
        assert!(
            result.findings.iter().all(|f| f.rule_id != "SEC011"),
            "{:?}",
            result.findings
        );
        let safe_yaml = "data = yaml.load(text, Loader=yaml.SafeLoader)\n";
        let result = scan_text(
            "settings.py",
            safe_yaml,
            Some("python"),
            ALL_GROUPS,
            None,
            true,
            MAX_FINDINGS,
        );
        assert!(result.findings.iter().all(|f| f.rule_id != "SEC024"));
    }

    #[test]
    fn language_and_group_filters_apply() {
        let text = "os.system('ls')\nUSER root\n";
        let only_secrets = scan_text(
            "Dockerfile",
            text,
            Some("dockerfile"),
            &[RuleGroup::Secrets],
            None,
            true,
            MAX_FINDINGS,
        );
        assert_eq!(only_secrets.findings.len(), 0);
        let iac = scan_text(
            "Dockerfile",
            text,
            Some("dockerfile"),
            &[RuleGroup::Iac],
            None,
            true,
            MAX_FINDINGS,
        );
        assert_eq!(iac.findings.len(), 1);
        assert_eq!(iac.findings[0].rule_id, "SEC029");
        let python_only = scan_text(
            "x.py",
            "eval(x)\n",
            Some("python"),
            ALL_GROUPS,
            None,
            true,
            MAX_FINDINGS,
        );
        assert!(python_only.findings.iter().any(|f| f.rule_id == "SEC008"));
        let js = scan_text(
            "x.js",
            "new Function(code)\n",
            Some("javascript"),
            ALL_GROUPS,
            None,
            true,
            MAX_FINDINGS,
        );
        assert!(js.findings.iter().any(|f| f.rule_id == "SEC009"));
    }

    #[test]
    fn severity_and_confidence_filters_apply() {
        let text = "Math.random()\nAKIAIOSFODNN7EXAMPLE\n";
        let high_only = scan_text(
            "x.js",
            text,
            Some("javascript"),
            ALL_GROUPS,
            Some(&[Severity::Critical, Severity::High]),
            false,
            MAX_FINDINGS,
        );
        assert!(
            high_only
                .findings
                .iter()
                .all(|f| f.severity >= Severity::High)
        );
        let no_low_conf = scan_text(
            "x.js",
            text,
            Some("javascript"),
            ALL_GROUPS,
            None,
            false,
            MAX_FINDINGS,
        );
        assert!(
            no_low_conf
                .findings
                .iter()
                .all(|f| f.confidence != Confidence::Low)
        );
    }

    #[test]
    fn suppression_counts_and_inline_rules_are_reported_by_scan_text() {
        let code = "import os as o\no.execvp('sh', ['sh', '-c', cmd])\n\
                    db.execute(f\"SELECT * FROM {x}\")\n";
        let result = scan_text(
            "app.py",
            code,
            Some("python"),
            ALL_GROUPS,
            None,
            true,
            MAX_FINDINGS,
        );
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.engine == inline::INLINE_ENGINE && f.category == "process_execution"),
            "{:?}",
            result.findings
        );
        let suppressed_code = "eval(x)  # nosec\n";
        let suppressed = scan_text(
            "app.py",
            suppressed_code,
            Some("python"),
            ALL_GROUPS,
            None,
            true,
            MAX_FINDINGS,
        );
        assert!(suppressed.findings.is_empty(), "{:?}", suppressed.findings);
        assert!(
            suppressed
                .suppressed
                .get(filters::REASON_INLINE)
                .copied()
                .unwrap_or(0)
                >= 1
        );
    }

    #[test]
    fn security_level_thresholds_match_python_grading() {
        assert_eq!(risk_threshold(SecurityLevel::Relaxed), 80);
        assert_eq!(risk_threshold(SecurityLevel::Standard), 50);
        assert_eq!(risk_threshold(SecurityLevel::Strict), 20);
        assert_eq!(
            vuln_type_key("SEC001", Category::Injection),
            "sql_injection"
        );
        assert_eq!(
            vuln_type_key("SEC011", Category::Authentication),
            "hardcoded_credentials"
        );
        assert_eq!(
            vuln_type_key("anything", Category::SqlInjection),
            "sql_injection"
        );
    }

    #[test]
    fn finding_cap_sets_truncated() {
        let text = "AKIAIOSFODNN7EXAMPLE\n".repeat(10);
        let result = scan_text("keys.txt", &text, None, ALL_GROUPS, None, true, 3);
        assert_eq!(result.findings.len(), 3);
        assert!(result.truncated);
    }
}
