//! Configuration from the environment. Nothing has a default port: the deployment sets
//! `BIND_ADDR` explicitly (gitops onboarding picks the port), so the binary never guesses one.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use crate::github_app::TENANT_KEY_ROOT_ENV;
use crate::mcp::filter::{TOOLS_ENV, ToolFilter};
use crate::tenant::{ADMITTED_TENANTS_ENV, AdmittedTenants};

const SANDBOX_BIND_ADDR_ENV: &str = "CODING_SANDBOX_BIND_ADDR";

/// `CODING_SCCACHE_DISABLED_TENANTS`: comma-separated tenant ids whose job Pods get no
/// compilation or dependency cache at all. Unset leaves cache behaviour unchanged; a value that
/// is present but empty, blank, unreadable or contains an invalid token disables the cache for
/// every tenant (fail-safe, never cache-on).
pub const SCCACHE_DISABLED_TENANTS_ENV: &str = "CODING_SCCACHE_DISABLED_TENANTS";

/// Which tenants' job Pods carry no cache credential or cache environment.
///
/// The variable's **presence** is significant: [`Self::Unset`] keeps today's behaviour, while
/// [`Self::All`] is the fail-safe result of a present but unusable value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SccacheDisabledTenants {
    /// `CODING_SCCACHE_DISABLED_TENANTS` is absent: the cache is on for every tenant.
    #[default]
    Unset,
    /// The variable is present but empty, blank, unreadable or malformed: no tenant gets a cache.
    All,
    /// The variable is a valid list: exactly these tenant ids get no cache.
    Listed(BTreeSet<String>),
}

impl SccacheDisabledTenants {
    /// Whether `tenant` must receive no cache environment or credential in its job Pod.
    #[must_use]
    pub fn disables(&self, tenant: &str) -> bool {
        match self {
            Self::Unset => false,
            Self::All => true,
            Self::Listed(tenants) => tenants.contains(tenant),
        }
    }
}

/// Parse `CODING_SCCACHE_DISABLED_TENANTS`.
///
/// `None` means the variable is absent. `Some` of a valid comma-separated list of tenant ids
/// (each trimmed, 1..=128 bytes of ASCII alphanumeric, `-` or `_`, duplicates collapsed) is
/// [`SccacheDisabledTenants::Listed`]. Any other present value — empty, blank, an empty token, a
/// malformed token, or a non-UTF-8 value the caller bridges through an invalid sentinel — is
/// [`SccacheDisabledTenants::All`]: the cache is disabled for every tenant, never cache-on.
#[must_use]
pub fn parse_sccache_disabled_tenants(raw: Option<&str>) -> SccacheDisabledTenants {
    let Some(raw) = raw else {
        return SccacheDisabledTenants::Unset;
    };
    if raw.trim().is_empty() {
        return SccacheDisabledTenants::All;
    }
    let mut tenants = BTreeSet::new();
    for token in raw.split(',') {
        let token = token.trim();
        if !valid_tenant_id_token(token) {
            return SccacheDisabledTenants::All;
        }
        tenants.insert(token.to_owned());
    }
    if tenants.is_empty() {
        SccacheDisabledTenants::All
    } else {
        SccacheDisabledTenants::Listed(tenants)
    }
}

/// The tenant-id grammar the request header and the admission list use: 1..=128 bytes of ASCII
/// alphanumeric, `-` or `_` (ids and UUIDs both fit).
fn valid_tenant_id_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("{0} is not set")]
    Missing(&'static str),
    #[error("{name} is invalid: {reason}")]
    Invalid { name: &'static str, reason: String },
}

#[derive(Debug, Clone)]
pub struct Config {
    /// `DATABASE_URL`: the runtime pool (usually pgbouncer).
    pub database_url: String,
    /// `DATABASE_MIGRATE_URL` (optional): a DIRECT Postgres URL for migrations. sqlx's
    /// migrator takes a session-level advisory lock, which is unsafe through pgbouncer's
    /// transaction pooling. Unset = migrate over `DATABASE_URL`.
    pub database_migrate_url: Option<String>,
    /// `BIND_ADDR`, e.g. `0.0.0.0:<port>`. Required.
    pub bind_addr: SocketAddr,
    /// `CODING_SANDBOX_BIND_ADDR` (optional), e.g. `0.0.0.0:<port>`: a second listener with only
    /// the routes job Pods call ([`crate::sandbox_listener`]). Unset serves no second listener.
    pub sandbox_bind_addr: Option<SocketAddr>,
    /// `CODING_DEFAULT_TENANT` (optional). Used when a request carries no `X-Tenant-Id`.
    /// Only for in-cluster callers with no trusted edge (conveyor). Unset is fail-closed.
    pub default_tenant: Option<String>,
    /// `CODING_MCP_HTTP`: serve the HTTP MCP transport at `POST /mcp`. Default off.
    pub mcp_http: bool,
    /// `CODING_MCP_HTTP_URL` (optional): overrides the loopback base URL derived from `BIND_ADDR`.
    pub mcp_http_url: Option<String>,
    /// `CODING_MCP_POLL_MS`: task poll interval (default 500 ms, clamped 10..=5000 ms).
    pub mcp_poll_interval: Duration,
    /// `CODING_MCP_TASKS`: offer the SEP-2663 tasks extension over HTTP. Default off.
    pub mcp_tasks_enabled: bool,
    /// `CODING_MCP_TASK_TTL_MS`: default task TTL (default 7 days, clamped 60 s..=365 days).
    pub mcp_task_ttl_ms: u64,
    /// `CODING_MCP_TOOLS`: default MCP tool surface — `all` (default), `fixed`, or
    /// `fixed`/action-group tokens. A request's `X-Coding-Mcp-Tools` header overrides it.
    pub mcp_tools: ToolFilter,
    /// `CODING_GITHUB_TENANT_KEY_ROOT` (optional): root directory for per-tenant GitHub App
    /// key files (`<root>/<tenant>/<relative path>`). Unset refuses tenant file key references.
    pub github_key_root: Option<PathBuf>,
    /// `CODING_ADMITTED_TENANTS` (optional): comma-separated tenant ids the API admits. Unset
    /// admits every valid tenant (and logs that at startup); present but empty, blank,
    /// unreadable (non-UTF-8) or malformed admits nobody.
    pub admitted_tenants: AdmittedTenants,
}

impl Config {
    /// Read the served configuration from the process environment.
    ///
    /// # Errors
    ///
    /// `ConfigError::Missing` when `DATABASE_URL` or `BIND_ADDR` is unset or empty, and
    /// `ConfigError::Invalid` when `BIND_ADDR` is not a `host:port` socket address.
    pub fn from_env() -> Result<Self, ConfigError> {
        let admitted_tenants = admitted_from_var(std::env::var(ADMITTED_TENANTS_ENV));
        Self::from_lookup_with(|k| std::env::var(k).ok(), admitted_tenants)
    }

    /// Testable core of [`Config::from_env`]. Empty values count as unset, except
    /// `CODING_ADMITTED_TENANTS`, where a present-but-empty value denies every tenant.
    ///
    /// # Errors
    ///
    /// `ConfigError::Missing` when `DATABASE_URL` or `BIND_ADDR` is unset or empty, and
    /// `ConfigError::Invalid` when `BIND_ADDR` is not a `host:port` socket address.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let admitted_tenants = AdmittedTenants::parse(get(ADMITTED_TENANTS_ENV).as_deref());
        Self::from_lookup_with(get, admitted_tenants)
    }

    fn from_lookup_with(
        get: impl Fn(&str) -> Option<String>,
        admitted_tenants: AdmittedTenants,
    ) -> Result<Self, ConfigError> {
        let get = |k: &str| get(k).filter(|v| !v.trim().is_empty());
        let database_url = get("DATABASE_URL").ok_or(ConfigError::Missing("DATABASE_URL"))?;
        let bind_raw = get("BIND_ADDR").ok_or(ConfigError::Missing("BIND_ADDR"))?;
        let bind_addr = parse_addr("BIND_ADDR", &bind_raw)?;
        let sandbox_bind_addr = get(SANDBOX_BIND_ADDR_ENV)
            .map(|raw| parse_addr(SANDBOX_BIND_ADDR_ENV, &raw))
            .transpose()?;
        if sandbox_bind_addr.is_some_and(|addr| addr.port() == bind_addr.port()) {
            return Err(ConfigError::Invalid {
                name: SANDBOX_BIND_ADDR_ENV,
                reason: "it must use another port than BIND_ADDR".to_owned(),
            });
        }
        let mcp_http = crate::mcp::client::parse_tasks_enabled(get("CODING_MCP_HTTP").as_deref());
        let mcp_http_url = get("CODING_MCP_HTTP_URL")
            .map(|url| url.trim().trim_end_matches('/').to_owned())
            .filter(|url| !url.is_empty());
        let mcp_poll_interval =
            crate::mcp::client::parse_poll_interval(get("CODING_MCP_POLL_MS").as_deref());
        let mcp_tasks_enabled =
            crate::mcp::client::parse_tasks_enabled(get("CODING_MCP_TASKS").as_deref());
        let mcp_task_ttl_ms =
            crate::mcp::client::parse_task_ttl(get("CODING_MCP_TASK_TTL_MS").as_deref());
        let mcp_tools = ToolFilter::parse(get(TOOLS_ENV).as_deref()).map_err(|reason| {
            ConfigError::Invalid {
                name: TOOLS_ENV,
                reason,
            }
        })?;
        let github_key_root = get(TENANT_KEY_ROOT_ENV)
            .map(|value| PathBuf::from(value.trim().to_owned()))
            .filter(|path| !path.as_os_str().is_empty());
        Ok(Self {
            database_url,
            database_migrate_url: get("DATABASE_MIGRATE_URL"),
            bind_addr,
            sandbox_bind_addr,
            default_tenant: get("CODING_DEFAULT_TENANT"),
            mcp_http,
            mcp_http_url,
            mcp_poll_interval,
            mcp_tasks_enabled,
            mcp_task_ttl_ms,
            mcp_tools,
            github_key_root,
            admitted_tenants,
        })
    }
}

/// Map the `CODING_ADMITTED_TENANTS` environment lookup into the admission policy.
///
/// A present value is parsed. A value present but not valid UTF-8 is unreadable, so it admits
/// nobody rather than being mistaken for unset (which would admit everyone).
fn admitted_from_var(result: Result<String, std::env::VarError>) -> AdmittedTenants {
    match result {
        Ok(raw) => AdmittedTenants::parse(Some(&raw)),
        Err(std::env::VarError::NotPresent) => AdmittedTenants::Unrestricted,
        Err(std::env::VarError::NotUnicode(_)) => AdmittedTenants::DenyAll,
    }
}

fn parse_addr(name: &'static str, raw: &str) -> Result<SocketAddr, ConfigError> {
    raw.trim()
        .parse()
        .map_err(|e: std::net::AddrParseError| ConfigError::Invalid {
            name,
            reason: format!("{e} (expected host:port, e.g. 0.0.0.0:9000)"),
        })
}

/// Configuration for `coding worker`: the same database settings, no bind address, and an
/// identity that the lease can name.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub database_url: String,
    /// See [`Config::database_migrate_url`]; the worker migrates on startup just like `serve`.
    pub database_migrate_url: Option<String>,
    /// `WORKER_ID`, default `<hostname>-<pid>`. Written to `jobs.lease_owner`.
    pub worker_id: String,
}

impl WorkerConfig {
    /// Read the worker configuration from the process environment.
    ///
    /// # Errors
    ///
    /// `ConfigError::Missing` when `DATABASE_URL` is unset or empty.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Testable core of [`WorkerConfig::from_env`]. Empty values count as unset.
    ///
    /// # Errors
    ///
    /// `ConfigError::Missing` when `DATABASE_URL` is unset or empty.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let get = |k: &str| get(k).filter(|v| !v.trim().is_empty());
        let database_url = get("DATABASE_URL").ok_or(ConfigError::Missing("DATABASE_URL"))?;
        let worker_id = get("WORKER_ID").unwrap_or_else(|| {
            // In Kubernetes HOSTNAME is the pod name, which is what an operator needs to see
            // when a lease is named after a worker.
            let host = get("HOSTNAME").unwrap_or_else(|| "worker".to_owned());
            format!("{host}-{}", std::process::id())
        });
        Ok(Self {
            database_url,
            database_migrate_url: get("DATABASE_MIGRATE_URL"),
            worker_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn cfg(pairs: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Config::from_lookup(|k| m.get(k).cloned())
    }

    #[test]
    fn requires_database_url_and_bind_addr() {
        assert_eq!(
            cfg(&[("BIND_ADDR", "127.0.0.1:9")]).unwrap_err(),
            ConfigError::Missing("DATABASE_URL")
        );
        assert_eq!(
            cfg(&[("DATABASE_URL", "postgres://x")]).unwrap_err(),
            ConfigError::Missing("BIND_ADDR")
        );
        assert_eq!(
            cfg(&[("DATABASE_URL", "postgres://x"), ("BIND_ADDR", " ")]).unwrap_err(),
            ConfigError::Missing("BIND_ADDR")
        );
    }

    #[test]
    fn parses_the_admitted_tenant_list_fail_closed() {
        let base = [("DATABASE_URL", "postgres://x"), ("BIND_ADDR", "0.0.0.0:9")];
        let unset = cfg(&base).unwrap();
        assert_eq!(unset.admitted_tenants, AdmittedTenants::Unrestricted);

        let listed = cfg(&[
            base[0],
            base[1],
            (ADMITTED_TENANTS_ENV, " tenant-a ,tenant-b "),
        ])
        .unwrap();
        assert!(listed.admitted_tenants.admits("tenant-a"));
        assert!(listed.admitted_tenants.admits("tenant-b"));
        assert!(!listed.admitted_tenants.admits("tenant-c"));

        for raw in ["", "   ", "tenant-a,", "tenant-a tenant-b", "../x"] {
            let policy = cfg(&[base[0], base[1], (ADMITTED_TENANTS_ENV, raw)])
                .unwrap()
                .admitted_tenants;
            assert_eq!(policy, AdmittedTenants::DenyAll, "{raw:?}");
            assert!(!policy.admits("tenant-a"), "{raw:?}");
        }

        assert_eq!(
            admitted_from_var(Err(std::env::VarError::NotPresent)),
            AdmittedTenants::Unrestricted
        );
        assert_eq!(
            admitted_from_var(Err(std::env::VarError::NotUnicode(
                std::ffi::OsString::from("x")
            ))),
            AdmittedTenants::DenyAll
        );
        assert_eq!(
            admitted_from_var(Ok(String::new())),
            AdmittedTenants::DenyAll
        );
    }

    #[test]
    fn worker_id_defaults_to_hostname_and_pid() {
        let lookup = |pairs: &[(&str, &str)]| {
            let m: HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            WorkerConfig::from_lookup(|k| m.get(k).cloned())
        };
        let c = lookup(&[("DATABASE_URL", "postgres://x"), ("HOSTNAME", "pod-7")]).unwrap();
        assert_eq!(c.worker_id, format!("pod-7-{}", std::process::id()));
        let c = lookup(&[("DATABASE_URL", "postgres://x"), ("WORKER_ID", "w1")]).unwrap();
        assert_eq!(c.worker_id, "w1");
        assert_eq!(
            lookup(&[("HOSTNAME", "pod-7")]).unwrap_err(),
            ConfigError::Missing("DATABASE_URL")
        );
    }

    #[test]
    fn parses_bind_addr_and_optional_migrate_url() {
        let c = cfg(&[("DATABASE_URL", "postgres://x"), ("BIND_ADDR", "0.0.0.0:9")]).unwrap();
        assert_eq!(c.bind_addr.port(), 9);
        assert_eq!(c.database_migrate_url, None);
        assert_eq!(c.github_key_root, None);
        let keyed = cfg(&[
            ("DATABASE_URL", "postgres://x"),
            ("BIND_ADDR", "0.0.0.0:9"),
            ("CODING_GITHUB_TENANT_KEY_ROOT", " /keys/tenants "),
        ])
        .unwrap();
        assert_eq!(
            keyed.github_key_root.as_deref(),
            Some(std::path::Path::new("/keys/tenants"))
        );
        assert!(!c.mcp_http);
        assert_eq!(c.mcp_http_url, None);
        assert_eq!(c.mcp_poll_interval, Duration::from_millis(500));
        assert!(!c.mcp_tasks_enabled);
        assert_eq!(c.mcp_task_ttl_ms, 604_800_000);
        assert!(matches!(
            cfg(&[("DATABASE_URL", "postgres://x"), ("BIND_ADDR", "nope")]),
            Err(ConfigError::Invalid { .. })
        ));
    }

    #[test]
    fn the_sandbox_listener_is_optional_and_needs_its_own_port() {
        let with = |sandbox: &str| {
            cfg(&[
                ("DATABASE_URL", "postgres://x"),
                ("BIND_ADDR", "0.0.0.0:9"),
                ("CODING_SANDBOX_BIND_ADDR", sandbox),
            ])
        };
        assert_eq!(with(" ").unwrap().sandbox_bind_addr, None);
        let addr = with("0.0.0.0:10").unwrap().sandbox_bind_addr;
        assert_eq!(addr.map(|addr| addr.port()), Some(10));
        for invalid in ["nope", "127.0.0.1:9"] {
            assert!(
                matches!(
                    with(invalid),
                    Err(ConfigError::Invalid {
                        name: "CODING_SANDBOX_BIND_ADDR",
                        ..
                    })
                ),
                "{invalid}"
            );
        }
    }

    #[test]
    fn parses_the_http_mcp_flag_and_settings() {
        let c = cfg(&[
            ("DATABASE_URL", "postgres://x"),
            ("BIND_ADDR", "0.0.0.0:9"),
            ("CODING_MCP_HTTP", "On"),
            ("CODING_MCP_HTTP_URL", "http://127.0.0.1:7000/"),
            ("CODING_MCP_POLL_MS", "5"),
            ("CODING_MCP_TASKS", "true"),
            ("CODING_MCP_TASK_TTL_MS", "120000"),
        ])
        .unwrap();
        assert!(c.mcp_http);
        assert_eq!(c.mcp_http_url.as_deref(), Some("http://127.0.0.1:7000"));
        assert_eq!(c.mcp_poll_interval, Duration::from_millis(10));
        assert!(c.mcp_tasks_enabled);
        assert_eq!(c.mcp_task_ttl_ms, 120_000);
        let off = cfg(&[
            ("DATABASE_URL", "postgres://x"),
            ("BIND_ADDR", "0.0.0.0:9"),
            ("CODING_MCP_HTTP", "false"),
        ])
        .unwrap();
        assert!(!off.mcp_http);
    }

    #[test]
    fn parses_the_mcp_tool_filter_and_refuses_an_unknown_token() {
        let c = cfg(&[("DATABASE_URL", "postgres://x"), ("BIND_ADDR", "0.0.0.0:9")]).unwrap();
        assert_eq!(c.mcp_tools, ToolFilter::all());

        let narrowed = cfg(&[
            ("DATABASE_URL", "postgres://x"),
            ("BIND_ADDR", "0.0.0.0:9"),
            ("CODING_MCP_TOOLS", "fixed,workspace"),
        ])
        .unwrap();
        assert!(narrowed.mcp_tools.includes_fixed());
        assert!(narrowed.mcp_tools.allows("coding_action_workspace_create"));
        assert!(!narrowed.mcp_tools.allows("coding_action_job_test"));

        let error = cfg(&[
            ("DATABASE_URL", "postgres://x"),
            ("BIND_ADDR", "0.0.0.0:9"),
            ("CODING_MCP_TOOLS", "bogus"),
        ])
        .unwrap_err();
        assert!(
            matches!(
                error,
                ConfigError::Invalid {
                    name: "CODING_MCP_TOOLS",
                    ..
                }
            ),
            "{error}"
        );
    }

    #[test]
    fn sccache_disabled_tenants_unset_keeps_every_tenant_cached() {
        let parsed = parse_sccache_disabled_tenants(None);
        assert_eq!(parsed, SccacheDisabledTenants::Unset);
        assert!(!parsed.disables("tenant-a"));
        assert!(!parsed.disables("11111111-1111-4111-8111-111111111111"));
    }

    #[test]
    fn sccache_disabled_tenants_parses_a_trimmed_comma_list() {
        let parsed = parse_sccache_disabled_tenants(Some(
            " tenant-a , 11111111-1111-4111-8111-111111111111 , tenant-a ",
        ));
        assert_eq!(
            parsed,
            SccacheDisabledTenants::Listed(BTreeSet::from([
                "11111111-1111-4111-8111-111111111111".to_owned(),
                "tenant-a".to_owned(),
            ]))
        );
        assert!(parsed.disables("tenant-a"));
        assert!(parsed.disables("11111111-1111-4111-8111-111111111111"));
        assert!(!parsed.disables("tenant-b"));
        assert!(!parsed.disables("tenant"));
    }

    #[test]
    fn sccache_disabled_tenants_present_but_unusable_disables_everyone() {
        let too_long = "a".repeat(129);
        for raw in [
            "",
            "   ",
            ",",
            "tenant-a,",
            ",tenant-a",
            "tenant-a,,tenant-b",
            "tenant a",
            "tenant/a",
            "tenant.a",
            "\u{0}",
            too_long.as_str(),
        ] {
            let parsed = parse_sccache_disabled_tenants(Some(raw));
            assert_eq!(
                parsed,
                SccacheDisabledTenants::All,
                "{raw:?} must disable the cache for every tenant"
            );
            assert!(parsed.disables("tenant-a"));
            assert!(parsed.disables("anything"));
        }
    }
}
