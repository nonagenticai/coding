//! Per-tenant GitHub App configuration, tenant-scoped allowlists, resolution and access audit
//! (U14, strict rows-only since U21).
//!
//! One multi-tenant coding deployment: the tenant is the trusted `X-Tenant-Id` header
//! ([`crate::tenant`]). Each tenant configures its own GitHub App installation (or a user-scoped
//! token reference) and repository allowlists in `tenant_github_apps` /
//! `tenant_github_allowlists`.
//!
//! Resolution is rows-only and fail-closed: there is no deployment-level environment fallback.
//! The startup bootstrap materialises the deployment's environment App and allowlists as the
//! rows of every tenant named by `CODING_GITHUB_BOOTSTRAP_TENANTS` (default `default`, and never
//! overwrites a row saved through the API). Any tenant with no rows fails closed with
//! `github_app_not_installed` (403) and no App is used; a repository outside the tenant's
//! allowlist is `source_repo_not_allowed` / `output_repo_not_allowed` (403), both decided before
//! any GitHub call or token mint.
//!
//! `admin_repos` distinguishes unset (`None`, inherited from `output_repos` for backward
//! compatibility) from an explicit empty list (`Some([])`, which denies every elevated write).
//!
//! Installation tokens are minted by [`crate::github_app::GitHubApp`] and cached in memory per
//! tenant + installation until shortly before GitHub's `expires_at`; they are never stored in the
//! database, returned in a response or placed in a Pod spec. Every GitHub-facing outcome is
//! recorded in `github_access_audit` (tenant, operation, repository, outcome, typed code; never
//! payloads or secrets) and emitted as a `github_audit` trace event.

use std::path::{Path, PathBuf};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::allowlist::{
    GITHUB_ADMIN_REPOS_ENV, org_allowed, parse_list, repo_allowed, valid_org_pattern,
    valid_repo_pattern,
};
use crate::domain::{JobError, JobInput, JobKind};
use crate::error::AppError;
use crate::github_app::GitHubApp;

/// The tenant bootstrapped from the deployment environment when no list is configured.
pub const DEFAULT_TENANT: &str = "default";
/// `CODING_GITHUB_BOOTSTRAP_TENANTS`: comma/space-separated tenant ids whose GitHub credential
/// configuration and allowlists the startup bootstrap materialises from the deployment environment.
/// Unset or empty bootstraps [`DEFAULT_TENANT`] only.
pub const BOOTSTRAP_TENANTS_ENV: &str = "CODING_GITHUB_BOOTSTRAP_TENANTS";
/// Reserved secret reference for the `default` tenant's bootstrap row: the materialised row
/// selects the deployment environment App/user token built at startup, and is never accepted from
/// the configuration API.
pub const LEGACY_KEY_REF: &str = "legacy:";
/// A tenant App installation that may be used.
pub const STATE_ACTIVE: &str = "active";
/// A tenant App installation that is configured but must fail closed.
pub const STATE_DISABLED: &str = "disabled";
/// Largest number of entries accepted in one allowlist.
const MAX_ALLOWLIST_ENTRIES: usize = 500;
/// Largest repository pattern accepted in an allowlist.
const MAX_REPO_PATTERN_BYTES: usize = 140;
/// Error code for a malformed tenant GitHub App configuration.
pub const CONFIG_INVALID_CODE: &str = "github_app_config_invalid";
/// Error code for a missing or disabled tenant App installation.
pub const APP_NOT_INSTALLED_CODE: &str = "github_app_not_installed";
/// Error code for a source repository outside the tenant allowlist.
pub const SOURCE_REPO_NOT_ALLOWED_CODE: &str = "source_repo_not_allowed";
/// Error code for an output repository outside the tenant allowlist.
pub const OUTPUT_REPO_NOT_ALLOWED_CODE: &str = "output_repo_not_allowed";
/// Error code for an organisation outside the tenant create-org allowlist.
pub const CREATE_ORG_NOT_ALLOWED_CODE: &str = "create_org_not_allowed";

/// One tenant's GitHub credential configuration. The App fields and `user_token_ref` are
/// mutually exclusive; every value is a reference, never key material or a token:
/// - `private_key_ref`: a relative PEM path below the tenant's own key directory
///   (`CODING_GITHUB_TENANT_KEY_ROOT`) or `env:` naming the tenant's own key variable;
/// - `user_token_ref`: the same confinement naming a user-scoped token for a tenant that cannot
///   install an App.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AppConfig {
    /// Numeric GitHub App id.
    pub app_id: Option<String>,
    /// Numeric installation id for the App on the tenant's account.
    pub installation_id: Option<String>,
    /// Reference to the private key (never key material).
    pub private_key_ref: Option<String>,
    /// Reference to a user-scoped token (never plaintext) for a tenant without an App.
    pub user_token_ref: Option<String>,
    /// `active` or `disabled`.
    pub state: String,
}

/// Tenant-scoped repository and organisation allowlists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RepoAllowlists {
    /// Repositories whose contents may be read and imported.
    #[serde(default)]
    pub source_repos: Vec<String>,
    /// Repositories whose branches and pull requests may be written.
    #[serde(default)]
    pub output_repos: Vec<String>,
    /// Repositories where elevated writes (merge, workflow control) are allowed. `None` means
    /// unset (inherits `output_repos`); `Some([])` explicitly denies every elevated write.
    #[serde(default)]
    pub admin_repos: Option<Vec<String>>,
    /// Organisations where repositories may be created.
    #[serde(default)]
    pub create_orgs: Vec<String>,
}

/// Request body of `POST /api/github/config/save`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveConfig {
    /// Numeric GitHub App id (with `installation_id` and `private_key_ref`).
    #[serde(default)]
    pub app_id: Option<String>,
    /// Numeric installation id for the App on the tenant's account.
    #[serde(default)]
    pub installation_id: Option<String>,
    /// Reference to the private key: a relative path below the tenant's key directory, or
    /// `env:` naming the tenant's own key variable. Never key material.
    #[serde(default)]
    pub private_key_ref: Option<String>,
    /// Reference to a user-scoped token for a tenant without an App installation. Never plaintext.
    #[serde(default)]
    pub user_token_ref: Option<String>,
    /// `active` or `disabled`.
    pub state: String,
    /// Repositories whose contents may be read and imported.
    #[serde(default)]
    pub source_repos: Vec<String>,
    /// Repositories whose branches and pull requests may be written.
    #[serde(default)]
    pub output_repos: Vec<String>,
    /// Repositories where elevated writes (merge, workflow control) are allowed. Omit to inherit
    /// `output_repos`; an explicit empty list denies elevated writes.
    #[serde(default)]
    pub admin_repos: Option<Vec<String>>,
    /// Organisations where repositories may be created.
    #[serde(default)]
    pub create_orgs: Vec<String>,
}

/// One tenant's stored GitHub configuration and allowlists, as returned by the API. Key and token
/// material never appear here: only the references are returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ConfigView {
    /// Tenant this configuration belongs to.
    pub tenant_id: String,
    /// Numeric GitHub App id.
    pub app_id: Option<String>,
    /// Numeric installation id.
    pub installation_id: Option<String>,
    /// Reference to the private key (never key material).
    pub private_key_ref: Option<String>,
    /// Reference to a user-scoped token (never plaintext).
    pub user_token_ref: Option<String>,
    /// `active` or `disabled`.
    pub state: String,
    /// Repositories whose contents may be read and imported.
    pub source_repos: Vec<String>,
    /// Repositories whose branches and pull requests may be written.
    pub output_repos: Vec<String>,
    /// Repositories where elevated writes are allowed (`null` inherits output, `[]` denies).
    pub admin_repos: Option<Vec<String>>,
    /// Organisations where repositories may be created.
    pub create_orgs: Vec<String>,
}

/// Deployment-level defaults from the environment or [`crate::AppState`], used only by the
/// bootstrap that materialises the configured tenants' rows.
#[derive(Clone)]
pub struct LegacyTenantDefaults<'a> {
    /// The deployment's configured GitHub App, if any.
    pub github_app: Option<&'a GitHubApp>,
    /// The deployment's environment/state allowlists.
    pub allowlists: RepoAllowlists,
    /// `CODING_GITHUB_TENANT_KEY_ROOT`: root directory for per-tenant key files.
    pub key_root: Option<PathBuf>,
}

/// The resolved GitHub credential for a request: the tenant's own installation or the deployment
/// App selected by a bootstrapped tenant's materialised `legacy:` row.
pub enum ResolvedApp<'a> {
    /// A tenant-bound view sharing the deployment App's identity and token cache.
    Tenant(GitHubApp),
    /// The deployment-level App selected by a bootstrapped tenant's materialised row.
    Legacy(&'a GitHubApp),
    /// No usable installation.
    None,
}

impl ResolvedApp<'_> {
    /// The App view to use, when one is configured and active.
    #[must_use]
    pub fn as_ref(&self) -> Option<&GitHubApp> {
        match self {
            Self::Tenant(app) => Some(app),
            Self::Legacy(app) => Some(app),
            Self::None => None,
        }
    }
}

/// The resolved tenant context for one GitHub-facing operation.
pub struct ResolvedTenant<'a> {
    /// The tenant the operation runs for.
    pub tenant: String,
    /// The allowlists that govern the operation (rows only).
    pub allowlists: RepoAllowlists,
    /// The App view (tenant installation, legacy App selected by a row, or none).
    pub app: ResolvedApp<'a>,
}

impl ResolvedTenant<'_> {
    /// The App view to hand to the GitHub flows, when one is configured and active.
    #[must_use]
    pub fn app(&self) -> Option<&GitHubApp> {
        self.app.as_ref()
    }

    /// The typed refusal for a missing or disabled tenant installation.
    #[must_use]
    pub fn missing_installation_error(&self) -> AppError {
        AppError::coded(
            StatusCode::FORBIDDEN,
            APP_NOT_INSTALLED_CODE,
            format!(
                "tenant {} has no active GitHub App installation",
                self.tenant
            ),
        )
    }

    /// Fail-closed source-access precheck: the installation must be active and the repository on
    /// the tenant's source allowlist before any GitHub call.
    ///
    /// # Errors
    ///
    /// `403 github_app_not_installed` when the tenant has no active installation, and
    /// `403 source_repo_not_allowed` when the repository is outside the tenant's allowlist or
    /// malformed.
    pub fn require_source_repo(&self, repo: &str) -> Result<(), AppError> {
        if self.app().is_none() {
            return Err(self.missing_installation_error());
        }
        if !repo_allowed(&self.allowlists.source_repos, repo) {
            return Err(AppError::coded(
                StatusCode::FORBIDDEN,
                SOURCE_REPO_NOT_ALLOWED_CODE,
                format!(
                    "{repo} is not on the tenant source allowlist; refused before any GitHub call"
                ),
            ));
        }
        Ok(())
    }

    /// Fail-closed output-access precheck.
    ///
    /// # Errors
    ///
    /// `403 github_app_not_installed` or `403 output_repo_not_allowed`.
    pub fn require_output_repo(&self, repo: &str) -> Result<(), AppError> {
        if self.app().is_none() {
            return Err(self.missing_installation_error());
        }
        if !repo_allowed(&self.allowlists.output_repos, repo) {
            return Err(AppError::coded(
                StatusCode::FORBIDDEN,
                OUTPUT_REPO_NOT_ALLOWED_CODE,
                format!(
                    "{repo} is not on the tenant output allowlist; refused before any GitHub call"
                ),
            ));
        }
        Ok(())
    }

    /// Fail-closed create-org precheck.
    ///
    /// # Errors
    ///
    /// `403 github_app_not_installed` or `403 create_org_not_allowed`.
    pub fn require_create_org(&self, org: &str) -> Result<(), AppError> {
        if self.app().is_none() {
            return Err(self.missing_installation_error());
        }
        if !org_allowed(&self.allowlists.create_orgs, org) {
            return Err(AppError::coded(
                StatusCode::FORBIDDEN,
                CREATE_ORG_NOT_ALLOWED_CODE,
                format!(
                    "organisation {org:?} is not on the tenant create-org allowlist; refused \
                     before any GitHub call"
                ),
            ));
        }
        Ok(())
    }
}

/// The outcome recorded in `github_access_audit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    /// The operation was authorised (and, for no-Pod flows, completed).
    Allowed,
    /// The operation was refused (allowlist, installation or upstream permission).
    Denied,
    /// The operation failed for another reason (validation, upstream error, transport).
    Error,
}

impl AuditOutcome {
    /// The stored wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }
}

fn config_invalid(message: impl Into<String>) -> AppError {
    AppError::coded(StatusCode::BAD_REQUEST, CONFIG_INVALID_CODE, message)
}

fn config_not_found(tenant: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "github_app_config_not_found",
        format!("no GitHub App configuration for tenant {tenant}"),
    )
}

struct ValidatedConfig {
    app_id: Option<String>,
    installation_id: Option<String>,
    private_key_ref: Option<String>,
    user_token_ref: Option<String>,
    state: String,
    allowlists: RepoAllowlists,
}

fn numeric_id(field: &str, value: &str) -> Result<(), String> {
    let valid =
        !value.is_empty() && value.len() <= 20 && value.bytes().all(|byte| byte.is_ascii_digit());
    if valid {
        Ok(())
    } else {
        Err(format!("{field} must be 1..=20 ASCII digits"))
    }
}

fn clean_repo_list(field: &str, entries: &[String]) -> Result<Vec<String>, String> {
    if entries.len() > MAX_ALLOWLIST_ENTRIES {
        return Err(format!(
            "{field} carries {} entries, over the {MAX_ALLOWLIST_ENTRIES}-entry cap",
            entries.len()
        ));
    }
    let mut cleaned = Vec::with_capacity(entries.len());
    for raw in entries {
        let entry = raw.trim();
        if entry.is_empty() || entry.len() > MAX_REPO_PATTERN_BYTES || !valid_repo_pattern(entry) {
            return Err(format!(
                "{field} entry {raw:?} is not a valid repository pattern (owner/name, owner/*, * \
                 or */*)"
            ));
        }
        cleaned.push(entry.to_owned());
    }
    Ok(cleaned)
}

fn clean_org_list(field: &str, entries: &[String]) -> Result<Vec<String>, String> {
    if entries.len() > MAX_ALLOWLIST_ENTRIES {
        return Err(format!(
            "{field} carries {} entries, over the {MAX_ALLOWLIST_ENTRIES}-entry cap",
            entries.len()
        ));
    }
    let mut cleaned = Vec::with_capacity(entries.len());
    for raw in entries {
        let entry = raw.trim();
        if entry.is_empty() || entry.len() > 39 || !valid_org_pattern(entry) {
            return Err(format!(
                "{field} entry {raw:?} is not a valid organisation login or `*`"
            ));
        }
        cleaned.push(entry.to_owned());
    }
    Ok(cleaned)
}

fn clean_reference(label: &str, value: &str) -> Result<String, String> {
    let value = value.trim().to_owned();
    if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
        return Err(format!("{label} must be 1..=512 non-control characters"));
    }
    if value == LEGACY_KEY_REF {
        return Err(format!(
            "{label} {LEGACY_KEY_REF:?} is reserved for the deployment bootstrap"
        ));
    }
    Ok(value)
}

fn validate_save(
    tenant: &str,
    req: &SaveConfig,
    key_root: Option<&Path>,
) -> Result<ValidatedConfig, String> {
    let state = req.state.trim().to_owned();
    if state.as_str() != STATE_ACTIVE && state.as_str() != STATE_DISABLED {
        return Err(format!(
            "state must be {STATE_ACTIVE:?} or {STATE_DISABLED:?}"
        ));
    }
    let has_app =
        req.app_id.is_some() || req.installation_id.is_some() || req.private_key_ref.is_some();
    let has_user_token = req.user_token_ref.is_some();
    let (app_id, installation_id, private_key_ref, user_token_ref) = match (has_app, has_user_token)
    {
        (true, true) => {
            return Err(
                "set either the App credentials (app_id, installation_id, private_key_ref) or \
                 user_token_ref, not both"
                    .to_owned(),
            );
        }
        (false, false) => {
            return Err(
                "app_id, installation_id and private_key_ref are required, or user_token_ref"
                    .to_owned(),
            );
        }
        (true, false) => {
            let app_id = req
                .app_id
                .as_deref()
                .ok_or_else(|| "app_id is required with private_key_ref".to_owned())?
                .trim()
                .to_owned();
            numeric_id("app_id", &app_id)?;
            let installation_id = req
                .installation_id
                .as_deref()
                .ok_or_else(|| "installation_id is required with app_id".to_owned())?
                .trim()
                .to_owned();
            numeric_id("installation_id", &installation_id)?;
            let private_key_ref = clean_reference(
                "private_key_ref",
                req.private_key_ref
                    .as_deref()
                    .ok_or_else(|| "private_key_ref is required with app_id".to_owned())?,
            )?;
            crate::github_app::validate_key_reference(tenant, &private_key_ref, key_root)?;
            (
                Some(app_id),
                Some(installation_id),
                Some(private_key_ref),
                None,
            )
        }
        (false, true) => {
            let user_token_ref = clean_reference(
                "user_token_ref",
                req.user_token_ref
                    .as_deref()
                    .ok_or_else(|| "user_token_ref is required".to_owned())?,
            )?;
            crate::github_app::validate_user_token_reference(tenant, &user_token_ref, key_root)?;
            (None, None, None, Some(user_token_ref))
        }
    };
    let allowlists = RepoAllowlists {
        source_repos: clean_repo_list("source_repos", &req.source_repos)?,
        output_repos: clean_repo_list("output_repos", &req.output_repos)?,
        admin_repos: req
            .admin_repos
            .as_ref()
            .map(|entries| clean_repo_list("admin_repos", entries))
            .transpose()?,
        create_orgs: clean_org_list("create_orgs", &req.create_orgs)?,
    };
    Ok(ValidatedConfig {
        app_id,
        installation_id,
        private_key_ref,
        user_token_ref,
        state,
        allowlists,
    })
}

/// Save (upsert) one tenant's GitHub configuration and allowlists. Validation runs first; nothing
/// is written when any field is invalid, and the response never carries key or token material.
///
/// # Errors
///
/// `400 github_app_config_invalid` for a bad id, state, key/token reference or allowlist entry,
/// and a database error when the upsert fails.
pub async fn save_config(
    pool: &PgPool,
    tenant: &str,
    req: &SaveConfig,
    key_root: Option<&Path>,
) -> Result<ConfigView, AppError> {
    let validated = validate_save(tenant, req, key_root).map_err(config_invalid)?;
    let mut tx = pool.begin().await?;
    sqlx::query(
        r"
        INSERT INTO tenant_github_apps
            (tenant_id, app_id, installation_id, private_key_ref, user_token_ref, state)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (tenant_id) DO UPDATE SET
            app_id = EXCLUDED.app_id,
            installation_id = EXCLUDED.installation_id,
            private_key_ref = EXCLUDED.private_key_ref,
            user_token_ref = EXCLUDED.user_token_ref,
            state = EXCLUDED.state,
            updated_at = now()
        ",
    )
    .bind(tenant)
    .bind(validated.app_id.as_deref())
    .bind(validated.installation_id.as_deref())
    .bind(validated.private_key_ref.as_deref())
    .bind(validated.user_token_ref.as_deref())
    .bind(&validated.state)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        r"
        INSERT INTO tenant_github_allowlists
            (tenant_id, source_repos, output_repos, admin_repos, create_orgs)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (tenant_id) DO UPDATE SET
            source_repos = EXCLUDED.source_repos,
            output_repos = EXCLUDED.output_repos,
            admin_repos = EXCLUDED.admin_repos,
            create_orgs = EXCLUDED.create_orgs,
            updated_at = now()
        ",
    )
    .bind(tenant)
    .bind(&validated.allowlists.source_repos)
    .bind(&validated.allowlists.output_repos)
    .bind(validated.allowlists.admin_repos.clone())
    .bind(&validated.allowlists.create_orgs)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ConfigView {
        tenant_id: tenant.to_owned(),
        app_id: validated.app_id,
        installation_id: validated.installation_id,
        private_key_ref: validated.private_key_ref,
        user_token_ref: validated.user_token_ref,
        state: validated.state,
        source_repos: validated.allowlists.source_repos,
        output_repos: validated.allowlists.output_repos,
        admin_repos: validated.allowlists.admin_repos,
        create_orgs: validated.allowlists.create_orgs,
    })
}

/// Read one tenant's stored credential configuration.
///
/// # Errors
///
/// A database error when the query fails.
pub async fn load_app(pool: &PgPool, tenant: &str) -> Result<Option<AppConfig>, AppError> {
    type Row = (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    );
    let row: Option<Row> = sqlx::query_as(
        r"
        SELECT app_id, installation_id, private_key_ref, user_token_ref, state
        FROM tenant_github_apps
        WHERE tenant_id = $1
        ",
    )
    .bind(tenant)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(
        |(app_id, installation_id, private_key_ref, user_token_ref, state)| AppConfig {
            app_id,
            installation_id,
            private_key_ref,
            user_token_ref,
            state,
        },
    ))
}

/// The four allowlist columns of one `tenant_github_allowlists` row.
type AllowlistRow = (Vec<String>, Vec<String>, Option<Vec<String>>, Vec<String>);

/// Read one tenant's allowlists.
///
/// # Errors
///
/// A database error when the query fails.
pub async fn load_allowlists(
    pool: &PgPool,
    tenant: &str,
) -> Result<Option<RepoAllowlists>, AppError> {
    let row: Option<AllowlistRow> = sqlx::query_as(
        r"
        SELECT source_repos, output_repos, admin_repos, create_orgs
        FROM tenant_github_allowlists
        WHERE tenant_id = $1
        ",
    )
    .bind(tenant)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(
        |(source_repos, output_repos, admin_repos, create_orgs)| RepoAllowlists {
            source_repos,
            output_repos,
            admin_repos,
            create_orgs,
        },
    ))
}

/// The tenant's source allowlist from its rows (the one resolver for worker-side paths that
/// already hold the resolved App). A tenant with no allowlist row gets an empty list, which
/// refuses every repository before any GitHub call.
///
/// # Errors
///
/// A database error when the query fails.
pub async fn source_allowlist(pool: &PgPool, tenant: &str) -> Result<Vec<String>, AppError> {
    Ok(load_allowlists(pool, tenant)
        .await?
        .map_or_else(Vec::new, |allowlists| allowlists.source_repos))
}

/// Read one tenant's configuration and allowlists for the API. Rows only: there is no legacy
/// fallback, so an unconfigured tenant answers `404 github_app_config_not_found`.
///
/// # Errors
///
/// `404 github_app_config_not_found` when the tenant has no configuration, and a database error
/// when the query fails.
pub async fn get_config_view(pool: &PgPool, tenant: &str) -> Result<ConfigView, AppError> {
    let app = load_app(pool, tenant)
        .await?
        .ok_or_else(|| config_not_found(tenant))?;
    let allowlists = load_allowlists(pool, tenant).await?.unwrap_or_default();
    Ok(ConfigView {
        tenant_id: tenant.to_owned(),
        app_id: app.app_id,
        installation_id: app.installation_id,
        private_key_ref: app.private_key_ref,
        user_token_ref: app.user_token_ref,
        state: app.state,
        source_repos: allowlists.source_repos,
        output_repos: allowlists.output_repos,
        admin_repos: allowlists.admin_repos,
        create_orgs: allowlists.create_orgs,
    })
}

/// The deployment allowlists from the process environment, used only by the bootstrap.
#[must_use]
pub fn legacy_allowlists_from_env() -> RepoAllowlists {
    RepoAllowlists {
        source_repos: crate::allowlist::configured_source_repos(),
        output_repos: crate::deliver::configured_output_repos(),
        // Unset in the environment means "inherit output_repos"; explicitly set (even empty)
        // keeps the explicit value, so an empty setting denies elevated writes.
        admin_repos: std::env::var(GITHUB_ADMIN_REPOS_ENV)
            .ok()
            .map(|value| parse_list(&value)),
        create_orgs: crate::repo_create::configured_create_orgs(),
    }
}

/// The deployment defaults from an [`crate::AppState`], used by the bootstrap.
#[must_use]
pub fn legacy_defaults_for_state(state: &crate::AppState) -> LegacyTenantDefaults<'_> {
    LegacyTenantDefaults {
        github_app: state.github_app.as_deref(),
        allowlists: RepoAllowlists {
            source_repos: state.source_repos.clone(),
            output_repos: state.output_repos.clone(),
            admin_repos: if state.github_admin_repos.is_empty() {
                None
            } else {
                Some(state.github_admin_repos.clone())
            },
            create_orgs: state.create_orgs.clone(),
        },
        key_root: state.github_key_root.clone(),
    }
}

/// What the startup bootstrap materialises as the configured tenants' rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapDefaults {
    /// The deployment credential configuration (App or user token), if any.
    pub app: Option<AppConfig>,
    /// The deployment allowlists.
    pub allowlists: RepoAllowlists,
}

/// Build the bootstrap defaults from the deployment environment variables.
#[must_use]
pub fn bootstrap_defaults_from_env() -> BootstrapDefaults {
    let read = |name: &str| {
        std::env::var(name)
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let app_id = read(crate::github_app::APP_ID_ENV);
    let installation_id = read(crate::github_app::INSTALLATION_ID_ENV);
    let key_path = read(crate::github_app::PRIVATE_KEY_PATH_ENV);
    let user_token = read(crate::github_app::USER_TOKEN_ENV)
        .or_else(|| read(crate::github_app::USER_TOKEN_FILE_ENV));
    let app = match (app_id, installation_id, key_path) {
        (Some(app_id), Some(installation_id), Some(_)) => Some(AppConfig {
            app_id: Some(app_id),
            installation_id: Some(installation_id),
            private_key_ref: Some(LEGACY_KEY_REF.to_owned()),
            user_token_ref: None,
            state: STATE_ACTIVE.to_owned(),
        }),
        _ if user_token.is_some() => Some(AppConfig {
            app_id: None,
            installation_id: None,
            private_key_ref: None,
            user_token_ref: Some(LEGACY_KEY_REF.to_owned()),
            state: STATE_ACTIVE.to_owned(),
        }),
        _ => None,
    };
    BootstrapDefaults {
        app,
        allowlists: legacy_allowlists_from_env(),
    }
}

/// Build the bootstrap defaults from an [`crate::AppState`] (the same values the server serves).
#[must_use]
pub fn bootstrap_defaults_for_state(state: &crate::AppState) -> BootstrapDefaults {
    let app = match state.github_app.as_deref() {
        Some(app) if app.primary_app_id().is_some() && app.primary_installation_id().is_some() => {
            Some(AppConfig {
                app_id: app.primary_app_id().map(str::to_owned),
                installation_id: app.primary_installation_id().map(str::to_owned),
                private_key_ref: Some(LEGACY_KEY_REF.to_owned()),
                user_token_ref: None,
                state: STATE_ACTIVE.to_owned(),
            })
        }
        Some(app) if app.has_user_token() => Some(AppConfig {
            app_id: None,
            installation_id: None,
            private_key_ref: None,
            user_token_ref: Some(LEGACY_KEY_REF.to_owned()),
            state: STATE_ACTIVE.to_owned(),
        }),
        _ => None,
    };
    let allowlists = legacy_defaults_for_state(state).allowlists;
    BootstrapDefaults { app, allowlists }
}

/// Parse `CODING_GITHUB_BOOTSTRAP_TENANTS`: comma/space-separated tenant ids, each a valid
/// tenant id (`1..=128` ASCII alphanumerics, `-` or `_`). An unset, empty or all-invalid list
/// yields [`DEFAULT_TENANT`] only; invalid entries are dropped and duplicates collapsed in order.
#[must_use]
pub fn parse_bootstrap_tenants(raw: &str) -> Vec<String> {
    let mut tenants: Vec<String> = Vec::new();
    for token in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let valid = token.len() <= 128
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid {
            tracing::warn!(
                tenant = %token,
                env = BOOTSTRAP_TENANTS_ENV,
                "ignoring invalid tenant id in bootstrap tenant list"
            );
            continue;
        }
        if !tenants.iter().any(|existing| existing == token) {
            tenants.push(token.to_owned());
        }
    }
    if tenants.is_empty() {
        tenants.push(DEFAULT_TENANT.to_owned());
    }
    tenants
}

/// The tenants whose rows the startup bootstrap materialises from the deployment environment:
/// `CODING_GITHUB_BOOTSTRAP_TENANTS` when set and non-empty, otherwise [`DEFAULT_TENANT`] only.
#[must_use]
pub fn bootstrap_tenants() -> Vec<String> {
    match std::env::var(BOOTSTRAP_TENANTS_ENV) {
        Ok(raw) if !raw.trim().is_empty() => parse_bootstrap_tenants(&raw),
        _ => vec![DEFAULT_TENANT.to_owned()],
    }
}

/// Materialise the deployment's current App (or user token) and allowlists as the rows of every
/// configured bootstrap tenant ([`bootstrap_tenants`]) that has no rows yet. Idempotent: an
/// existing row for a tenant is never overwritten, so a tenant configuration saved through the
/// API stays authoritative. Returns the tenants whose rows were inserted.
///
/// # Errors
///
/// A database error when the insert fails.
pub async fn bootstrap_deployment_tenants(
    pool: &PgPool,
    defaults: &BootstrapDefaults,
) -> Result<Vec<String>, AppError> {
    bootstrap_tenants_for(pool, defaults, &bootstrap_tenants()).await
}

/// Materialise the deployment's current App (or user token) and allowlists as rows for `tenants`
/// that have no rows yet. Idempotent: an existing row for a tenant is never overwritten, so a
/// tenant configuration saved through the API stays authoritative. Returns the tenants whose rows
/// were inserted.
///
/// # Errors
///
/// A database error when the insert fails.
pub async fn bootstrap_tenants_for(
    pool: &PgPool,
    defaults: &BootstrapDefaults,
    tenants: &[String],
) -> Result<Vec<String>, AppError> {
    let lists = &defaults.allowlists;
    let has_lists = !lists.source_repos.is_empty()
        || !lists.output_repos.is_empty()
        || !lists.create_orgs.is_empty()
        || lists.admin_repos.is_some();
    if defaults.app.is_none() && !has_lists {
        return Ok(Vec::new());
    }
    let mut missing: Vec<String> = Vec::new();
    for tenant in tenants {
        let app_present = sqlx::query("SELECT 1 FROM tenant_github_apps WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_optional(pool)
            .await?
            .is_some();
        let allow_present =
            sqlx::query("SELECT 1 FROM tenant_github_allowlists WHERE tenant_id = $1")
                .bind(tenant)
                .fetch_optional(pool)
                .await?
                .is_some();
        if !app_present && !allow_present {
            missing.push(tenant.clone());
        }
    }
    if missing.is_empty() {
        return Ok(Vec::new());
    }
    let mut tx = pool.begin().await?;
    for tenant in &missing {
        if let Some(app) = &defaults.app {
            sqlx::query(
                r"
                INSERT INTO tenant_github_apps
                    (tenant_id, app_id, installation_id, private_key_ref, user_token_ref, state)
                VALUES ($1, $2, $3, $4, $5, $6)
                ON CONFLICT (tenant_id) DO NOTHING
                ",
            )
            .bind(tenant)
            .bind(app.app_id.as_deref())
            .bind(app.installation_id.as_deref())
            .bind(app.private_key_ref.as_deref())
            .bind(app.user_token_ref.as_deref())
            .bind(&app.state)
            .execute(&mut *tx)
            .await?;
        }
        if has_lists || defaults.app.is_some() {
            sqlx::query(
                r"
                INSERT INTO tenant_github_allowlists
                    (tenant_id, source_repos, output_repos, admin_repos, create_orgs)
                VALUES ($1, $2, $3, $4, $5)
                ON CONFLICT (tenant_id) DO NOTHING
                ",
            )
            .bind(tenant)
            .bind(&lists.source_repos)
            .bind(&lists.output_repos)
            .bind(lists.admin_repos.clone())
            .bind(&lists.create_orgs)
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    Ok(missing)
}

/// Resolve one tenant's stored credential configuration into a usable App view.
fn resolve_app<'a>(
    tenant: &str,
    config: &AppConfig,
    legacy: &LegacyTenantDefaults<'a>,
) -> Result<ResolvedApp<'a>, AppError> {
    if let Some(user_token_ref) = config.user_token_ref.as_deref() {
        if user_token_ref == LEGACY_KEY_REF {
            // Only the deployment bootstrap can write the `legacy:` sentinel (the configuration
            // API refuses it), so the row itself is the authority for which tenants it covers.
            return Ok(legacy
                .github_app
                .filter(|app| app.has_user_token())
                .map_or(ResolvedApp::None, ResolvedApp::Legacy));
        }
        let token = crate::github_app::read_tenant_user_token_reference(
            tenant,
            user_token_ref,
            legacy.key_root.as_deref(),
        )
        .map_err(|message| AppError::coded(StatusCode::FORBIDDEN, CONFIG_INVALID_CODE, message))?;
        let api_base = legacy.github_app.as_ref().map_or_else(
            || GitHubApp::stateless().api_base().to_owned(),
            |app| app.api_base().to_owned(),
        );
        return Ok(ResolvedApp::Tenant(GitHubApp::with_user_token_only(
            &token, &api_base,
        )));
    }
    let (Some(app_id), Some(installation_id), Some(private_key_ref)) = (
        config.app_id.as_deref(),
        config.installation_id.as_deref(),
        config.private_key_ref.as_deref(),
    ) else {
        return Err(AppError::coded(
            StatusCode::FORBIDDEN,
            CONFIG_INVALID_CODE,
            "stored tenant GitHub configuration is incomplete".to_owned(),
        ));
    };
    if private_key_ref == LEGACY_KEY_REF {
        // Only the deployment bootstrap can write the `legacy:` sentinel (the configuration API
        // refuses it), so the row itself is the authority for which tenants it covers.
        return Ok(legacy
            .github_app
            .map_or(ResolvedApp::None, ResolvedApp::Legacy));
    }
    let view = if let Some(app) = legacy.github_app {
        app.tenant_view(
            tenant,
            app_id,
            installation_id,
            private_key_ref,
            legacy.key_root.as_deref(),
        )
    } else {
        let holder = GitHubApp::stateless();
        holder.tenant_view(
            tenant,
            app_id,
            installation_id,
            private_key_ref,
            legacy.key_root.as_deref(),
        )
    }
    .map_err(|message| AppError::coded(StatusCode::FORBIDDEN, CONFIG_INVALID_CODE, message))?;
    Ok(ResolvedApp::Tenant(view))
}

/// Resolve the tenant's GitHub App and allowlists for one request or job from its rows only.
///
/// There is no environment fallback: a tenant with no rows (even one absent from
/// `CODING_GITHUB_BOOTSTRAP_TENANTS`) gets no App and empty allowlists and fails closed with
/// `github_app_not_installed`.
///
/// # Errors
///
/// `403 github_app_config_invalid` when a stored configuration's key or token reference cannot be
/// resolved, and a database error when the lookup fails.
pub async fn resolve<'a>(
    pool: &PgPool,
    tenant: &str,
    legacy: &LegacyTenantDefaults<'a>,
) -> Result<ResolvedTenant<'a>, AppError> {
    let config = load_app(pool, tenant).await?;
    let allowlists = load_allowlists(pool, tenant).await?.unwrap_or_default();
    let app = match config {
        Some(config) if config.state.as_str() == STATE_ACTIVE => {
            resolve_app(tenant, &config, legacy)?
        }
        _ => ResolvedApp::None,
    };
    Ok(ResolvedTenant {
        tenant: tenant.to_owned(),
        allowlists,
        app,
    })
}

/// The repository a job input touches on GitHub, for audit rows (never payloads or secrets).
#[must_use]
pub fn repo_from_input(input: &serde_json::Value) -> String {
    let url_repo = |value: &serde_json::Value| -> Option<String> {
        let url = value.get("url").and_then(serde_json::Value::as_str)?;
        crate::github_app::github_repo_from_url(url)
    };
    if let Some(repo) = input.get("source").and_then(url_repo) {
        return repo;
    }
    if let Some(repo) = input
        .get("sources")
        .and_then(serde_json::Value::as_array)
        .and_then(|sources| {
            sources
                .iter()
                .find_map(|entry| entry.get("source").and_then(url_repo))
        })
    {
        return repo;
    }
    for key in ["read", "github", "repo_create", "ci_wait", "closure_audit"] {
        if let Some(repo) = input
            .get(key)
            .and_then(|spec| spec.get("repo"))
            .and_then(serde_json::Value::as_str)
            .filter(|repo| !repo.is_empty())
        {
            return repo.to_owned();
        }
    }
    if let Some(repo) = input
        .get("output")
        .and_then(|spec| spec.get("repo"))
        .and_then(serde_json::Value::as_str)
    {
        return repo.to_owned();
    }
    input
        .get("outputs")
        .and_then(serde_json::Value::as_array)
        .and_then(|outputs| {
            outputs
                .iter()
                .find_map(|spec| spec.get("repo").and_then(serde_json::Value::as_str))
        })
        .unwrap_or_default()
        .to_owned()
}

/// Shared job-create precheck: every path that enqueues a job resolves the tenant's rows through
/// this one function and refuses an unallowlisted repository or a missing installation before the
/// job (and any GitHub call) starts. Denials are audited.
///
/// # Errors
///
/// The same typed 403/400 refusals as the per-kind checks (`github_app_not_installed`,
/// `source_repo_not_allowed`, `output_repo_not_allowed`, `create_org_not_allowed`) and database
/// errors.
#[allow(clippy::too_many_lines)] // reason: one ordered precheck covering every job kind's GitHub surface.
pub async fn precheck_job_input<'a>(
    pool: &PgPool,
    tenant: &str,
    kind: JobKind,
    input: &JobInput,
    legacy: &LegacyTenantDefaults<'a>,
) -> Result<ResolvedTenant<'a>, AppError> {
    let resolved = resolve(pool, tenant, legacy).await?;
    let github_source = input
        .git_source_urls()
        .into_iter()
        .filter_map(crate::github_app::github_repo_from_url)
        .collect::<Vec<_>>();
    let needs_app = !github_source.is_empty()
        || matches!(
            kind,
            JobKind::RepoTree
                | JobKind::RepoFile
                | JobKind::RepoCreate
                | JobKind::Github
                | JobKind::GithubOp
                | JobKind::CiWait
        );
    if needs_app && resolved.app().is_none() {
        let error = resolved.missing_installation_error();
        audit_denial(
            pool,
            tenant,
            "job_create",
            &repo_from_input(&serde_json::to_value(input).unwrap_or_default()),
            &error,
        )
        .await;
        return Err(error);
    }
    if kind == JobKind::RepoCreate
        && let Some(spec) = input.repo_create.as_ref()
    {
        let org = spec.repo.split_once('/').map_or("", |(org, _)| org);
        if let Err(error) = resolved.require_create_org(org) {
            audit_denial(pool, tenant, "job_create", &spec.repo, &error).await;
            return Err(error);
        }
    }
    if matches!(kind, JobKind::RepoTree | JobKind::RepoFile)
        && let Some(read) = input.read.as_ref()
        && let Err(error) = resolved.require_source_repo(&read.repo)
    {
        audit_denial(pool, tenant, "job_create", &read.repo, &error).await;
        return Err(error);
    }
    for repo in &github_source {
        if let Err(error) = resolved.require_source_repo(repo) {
            audit_denial(pool, tenant, "job_create", repo, &error).await;
            return Err(error);
        }
    }
    if kind == JobKind::Github
        && let Some(spec) = input.github.as_ref()
    {
        let check = if spec.operation.is_write() {
            resolved.require_output_repo(&spec.repo)
        } else {
            resolved.require_source_repo(&spec.repo)
        };
        if let Err(error) = check {
            audit_denial(pool, tenant, "job_create", &spec.repo, &error).await;
            return Err(error);
        }
    }
    if kind == JobKind::GithubOp {
        for output in input.delivery_outputs() {
            if let Err(error) = resolved.require_output_repo(&output.repo) {
                audit_denial(pool, tenant, "job_create", &output.repo, &error).await;
                return Err(error);
            }
        }
    }
    if kind == JobKind::CiWait
        && let Some(spec) = input.ci_wait.as_ref()
        && let Err(error) = resolved.require_source_repo(&spec.repo)
    {
        audit_denial(pool, tenant, "job_create", &spec.repo, &error).await;
        return Err(error);
    }
    Ok(resolved)
}

/// Record one GitHub access outcome. Payloads, bodies and secrets are never recorded; a failed
/// insert is logged and never masks the caller's operation.
pub async fn record_audit(
    pool: &PgPool,
    tenant: &str,
    op: &str,
    repo: &str,
    outcome: AuditOutcome,
    code: Option<&str>,
) {
    let tenant_value: String = tenant.chars().take(128).collect();
    let op_value: String = op.chars().take(128).collect();
    let repo_value: String = repo.chars().take(200).collect();
    let code_value: Option<String> = code.map(|value| value.chars().take(64).collect());
    let result = sqlx::query(
        r"
        INSERT INTO github_access_audit (tenant_id, op, repo, outcome, code)
        VALUES ($1, $2, $3, $4, $5)
        ",
    )
    .bind(&tenant_value)
    .bind(&op_value)
    .bind(&repo_value)
    .bind(outcome.as_str())
    .bind(code_value.as_deref())
    .execute(pool)
    .await;
    if let Err(error) = result {
        tracing::warn!(
            tenant = %tenant_value,
            op = %op_value,
            error = %error,
            "github access audit write failed"
        );
    }
}

/// Emit one `github_audit` trace event (tenant, op, repo, outcome, code; never a secret).
pub fn trace_audit(tenant: &str, op: &str, repo: &str, outcome: AuditOutcome, code: Option<&str>) {
    tracing::info!(
        target: "github_audit",
        tenant = tenant,
        op = op,
        repo = repo,
        outcome = outcome.as_str(),
        code = code.unwrap_or(""),
        "github access outcome"
    );
}

/// Record a trace event and audit row for a refusal.
pub async fn audit_denial(pool: &PgPool, tenant: &str, op: &str, repo: &str, error: &AppError) {
    let (outcome, code) = classify_error(error);
    record_audit(pool, tenant, op, repo, outcome, code).await;
    trace_audit(tenant, op, repo, outcome, code);
}

/// Classify a [`JobError`] into an audit outcome and code. Successful results are handled by
/// [`audit_job_outcome`].
#[must_use]
pub fn classify_job_error(error: &JobError) -> (AuditOutcome, Option<&str>) {
    let denied = matches!(
        error.code.as_str(),
        APP_NOT_INSTALLED_CODE
            | SOURCE_REPO_NOT_ALLOWED_CODE
            | OUTPUT_REPO_NOT_ALLOWED_CODE
            | CREATE_ORG_NOT_ALLOWED_CODE
            | "github_app_config_invalid"
            | "github_permission_denied"
            | "github_not_configured"
            | "read_not_configured"
            | "output_not_configured"
            | "repo_create_not_configured"
            | "github_app_error"
            | "github_api_error"
            | "protected_branch"
    );
    let outcome = if denied {
        AuditOutcome::Denied
    } else {
        AuditOutcome::Error
    };
    (outcome, Some(error.code.as_str()))
}

/// Record a trace event and audit row for a worker job's GitHub outcome (success or failure).
pub async fn audit_job_outcome(
    pool: &PgPool,
    tenant: &str,
    op: &str,
    repo: &str,
    result: &Result<serde_json::Value, JobError>,
) {
    let (outcome, code) = match result {
        Ok(_) => (AuditOutcome::Allowed, None),
        Err(error) => classify_job_error(error),
    };
    record_audit(pool, tenant, op, repo, outcome, code).await;
    trace_audit(tenant, op, repo, outcome, code);
}

/// Classify an [`AppError`] into the audit outcome and typed code.
#[must_use]
pub fn classify_error(error: &AppError) -> (AuditOutcome, Option<&'static str>) {
    // A coded 403 (and a legacy 400 allowlist refusal) is a denial; other errors are not.
    match error {
        AppError::Coded { status, code, .. } => {
            let outcome = if *status == StatusCode::FORBIDDEN
                || *status == StatusCode::BAD_REQUEST
                    && matches!(
                        *code,
                        SOURCE_REPO_NOT_ALLOWED_CODE
                            | OUTPUT_REPO_NOT_ALLOWED_CODE
                            | CREATE_ORG_NOT_ALLOWED_CODE
                    ) {
                AuditOutcome::Denied
            } else {
                AuditOutcome::Error
            };
            (outcome, Some(*code))
        }
        AppError::Unauthorized(_) => (AuditOutcome::Denied, Some("unauthorized")),
        _ => (AuditOutcome::Error, None),
    }
}
