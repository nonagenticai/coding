//! Per-tenant GitHub App configuration, tenant-scoped allowlists, resolution and access audit
//! (U14).
//!
//! One multi-tenant coding deployment: the tenant is the trusted `X-Tenant-Id` header
//! ([`crate::tenant`]). Each tenant configures its own GitHub App installation and repository
//! allowlists in `tenant_github_apps` / `tenant_github_allowlists`; the legacy deployment
//! environment variables act as the `default` tenant's configuration for compatibility.
//!
//! Resolution is fail-closed: a missing or disabled tenant installation is
//! `github_app_not_installed` (403), a repository outside the tenant's allowlist is
//! `source_repo_not_allowed` / `output_repo_not_allowed` (403), both decided before any GitHub
//! call or token mint. Once any tenant configuration or allowlist row exists, a tenant without
//! its own installation never falls back to the legacy deployment App or another tenant's
//! credentials. A deployment with no tenant rows at all keeps the previous deployment-wide
//! environment behaviour.
//!
//! Installation tokens are minted by [`crate::github_app::GitHubApp`] and cached in memory per
//! tenant + installation until shortly before expiry; they are never stored in the database,
//! returned in a response or placed in a Pod spec. Every GitHub-facing outcome is recorded in
//! `github_access_audit` (tenant, operation, repository, outcome, typed code; never payloads or
//! secrets).

use std::path::{Path, PathBuf};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::allowlist::{org_allowed, repo_allowed, valid_org_pattern, valid_repo_pattern};
use crate::error::AppError;
use crate::github_app::GitHubApp;

/// The tenant whose configuration comes from the legacy deployment environment variables.
pub const DEFAULT_TENANT: &str = "default";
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

/// One tenant's GitHub App installation configuration. `private_key_ref` is a reference,
/// never key material: a relative PEM path below the tenant's own key directory
/// (`CODING_GITHUB_TENANT_KEY_ROOT`) or `env:` naming the tenant's own key variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AppConfig {
    /// Numeric GitHub App id.
    pub app_id: String,
    /// Numeric installation id for the App on the tenant's account.
    pub installation_id: String,
    /// Reference to the private key: a relative path below the tenant's key directory, or
    /// `env:` naming the tenant's own key variable.
    pub private_key_ref: String,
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
    /// Repositories where elevated writes (merge, workflow control) are allowed.
    #[serde(default)]
    pub admin_repos: Vec<String>,
    /// Organisations where repositories may be created.
    #[serde(default)]
    pub create_orgs: Vec<String>,
}

/// Request body of `POST /api/github/config/save`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveConfig {
    /// Numeric GitHub App id.
    pub app_id: String,
    /// Numeric installation id for the App on the tenant's account.
    pub installation_id: String,
    /// Reference to the private key: a relative path below the tenant's key directory, or
    /// `env:` naming the tenant's own key variable. Never key material.
    pub private_key_ref: String,
    /// `active` or `disabled`.
    pub state: String,
    /// Repositories whose contents may be read and imported.
    #[serde(default)]
    pub source_repos: Vec<String>,
    /// Repositories whose branches and pull requests may be written.
    #[serde(default)]
    pub output_repos: Vec<String>,
    /// Repositories where elevated writes (merge, workflow control) are allowed.
    #[serde(default)]
    pub admin_repos: Vec<String>,
    /// Organisations where repositories may be created.
    #[serde(default)]
    pub create_orgs: Vec<String>,
}

/// One tenant's stored GitHub App configuration and allowlists, as returned by the API. Key
/// material never appears here: only the `private_key_ref` reference is returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ConfigView {
    /// Tenant this configuration belongs to.
    pub tenant_id: String,
    /// Numeric GitHub App id.
    pub app_id: String,
    /// Numeric installation id.
    pub installation_id: String,
    /// Reference to the private key (never key material).
    pub private_key_ref: String,
    /// `active` or `disabled`.
    pub state: String,
    /// Repositories whose contents may be read and imported.
    pub source_repos: Vec<String>,
    /// Repositories whose branches and pull requests may be written.
    pub output_repos: Vec<String>,
    /// Repositories where elevated writes are allowed.
    pub admin_repos: Vec<String>,
    /// Organisations where repositories may be created.
    pub create_orgs: Vec<String>,
}

/// Legacy deployment-level defaults from the environment or [`crate::AppState`].
#[derive(Clone)]
pub struct LegacyTenantDefaults<'a> {
    /// The deployment's configured GitHub App, if any.
    pub github_app: Option<&'a GitHubApp>,
    /// The deployment's environment/state allowlists.
    pub allowlists: RepoAllowlists,
    /// `CODING_GITHUB_TENANT_KEY_ROOT`: root directory for per-tenant key files.
    pub key_root: Option<PathBuf>,
}

/// The resolved GitHub App for a request: the tenant's own installation or the legacy default.
pub enum ResolvedApp<'a> {
    /// A tenant-bound view sharing the deployment App's identity and token cache.
    Tenant(GitHubApp),
    /// The legacy deployment-level App (only for the `default` tenant or a deployment with no
    /// tenant-scoped rows).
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
    /// The allowlists that govern the operation.
    pub allowlists: RepoAllowlists,
    /// The App view (tenant installation, legacy App, or none).
    pub app: ResolvedApp<'a>,
    /// True when tenant-scoped rules apply: the tenant has configuration/allowlists, or the
    /// deployment holds tenant rows and this tenant has none. In that mode there is never a
    /// fallback to the legacy App or allowlists.
    pub tenant_scoped: bool,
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

    /// Fail-closed source-access precheck for tenant-scoped deployments: the installation must
    /// be active and the repository on the tenant's source allowlist before any GitHub call.
    /// Legacy (deployment-wide) resolution leaves the existing flow-specific checks untouched.
    ///
    /// # Errors
    ///
    /// `403 github_app_not_installed` when the tenant has no active installation, and
    /// `403 source_repo_not_allowed` when the repository is outside the tenant's allowlist.
    pub fn require_source_repo(&self, repo: &str) -> Result<(), AppError> {
        if !self.tenant_scoped {
            return Ok(());
        }
        if self.app().is_none() {
            return Err(self.missing_installation_error());
        }
        if repo_shape_ok(repo) && !repo_allowed(&self.allowlists.source_repos, repo) {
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

    /// Fail-closed output-access precheck for tenant-scoped deployments.
    ///
    /// # Errors
    ///
    /// `403 github_app_not_installed` or `403 output_repo_not_allowed`.
    pub fn require_output_repo(&self, repo: &str) -> Result<(), AppError> {
        if !self.tenant_scoped {
            return Ok(());
        }
        if self.app().is_none() {
            return Err(self.missing_installation_error());
        }
        if repo_shape_ok(repo) && !repo_allowed(&self.allowlists.output_repos, repo) {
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

    /// Fail-closed create-org precheck for tenant-scoped deployments.
    ///
    /// # Errors
    ///
    /// `403 github_app_not_installed` or `403 create_org_not_allowed`.
    pub fn require_create_org(&self, org: &str) -> Result<(), AppError> {
        if !self.tenant_scoped {
            return Ok(());
        }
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

/// Whether `repo` has the `owner/name` shape the allowlist checks understand.
fn repo_shape_ok(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    crate::allowlist::valid_owner(owner) && crate::allowlist::valid_repo_component(name)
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
    app_id: String,
    installation_id: String,
    private_key_ref: String,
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

fn validate_save(
    tenant: &str,
    req: &SaveConfig,
    key_root: Option<&Path>,
) -> Result<ValidatedConfig, String> {
    let app_id = req.app_id.trim().to_owned();
    numeric_id("app_id", &app_id)?;
    let installation_id = req.installation_id.trim().to_owned();
    numeric_id("installation_id", &installation_id)?;
    let state = req.state.trim().to_owned();
    if state.as_str() != STATE_ACTIVE && state.as_str() != STATE_DISABLED {
        return Err(format!(
            "state must be {STATE_ACTIVE:?} or {STATE_DISABLED:?}"
        ));
    }
    let private_key_ref = req.private_key_ref.trim().to_owned();
    if private_key_ref.is_empty()
        || private_key_ref.len() > 512
        || private_key_ref.chars().any(char::is_control)
    {
        return Err("private_key_ref must be 1..=512 non-control characters".to_owned());
    }
    crate::github_app::validate_key_reference(tenant, &private_key_ref, key_root)?;
    let allowlists = RepoAllowlists {
        source_repos: clean_repo_list("source_repos", &req.source_repos)?,
        output_repos: clean_repo_list("output_repos", &req.output_repos)?,
        admin_repos: clean_repo_list("admin_repos", &req.admin_repos)?,
        create_orgs: clean_org_list("create_orgs", &req.create_orgs)?,
    };
    Ok(ValidatedConfig {
        app_id,
        installation_id,
        private_key_ref,
        state,
        allowlists,
    })
}

/// Save (upsert) one tenant's App configuration and allowlists. Validation runs first; nothing
/// is written when any field is invalid, and the response never carries key material.
///
/// # Errors
///
/// `400 github_app_config_invalid` for a bad id, state, key reference or allowlist entry, and a
/// database error when the upsert fails.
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
            (tenant_id, app_id, installation_id, private_key_ref, state)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (tenant_id) DO UPDATE SET
            app_id = EXCLUDED.app_id,
            installation_id = EXCLUDED.installation_id,
            private_key_ref = EXCLUDED.private_key_ref,
            state = EXCLUDED.state,
            updated_at = now()
        ",
    )
    .bind(tenant)
    .bind(&validated.app_id)
    .bind(&validated.installation_id)
    .bind(&validated.private_key_ref)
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
    .bind(&validated.allowlists.admin_repos)
    .bind(&validated.allowlists.create_orgs)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ConfigView {
        tenant_id: tenant.to_owned(),
        app_id: validated.app_id,
        installation_id: validated.installation_id,
        private_key_ref: validated.private_key_ref,
        state: validated.state,
        source_repos: validated.allowlists.source_repos,
        output_repos: validated.allowlists.output_repos,
        admin_repos: validated.allowlists.admin_repos,
        create_orgs: validated.allowlists.create_orgs,
    })
}

/// Read one tenant's App configuration.
///
/// # Errors
///
/// A database error when the query fails.
pub async fn load_app(pool: &PgPool, tenant: &str) -> Result<Option<AppConfig>, AppError> {
    let row: Option<(String, String, String, String)> = sqlx::query_as(
        r"
        SELECT app_id, installation_id, private_key_ref, state
        FROM tenant_github_apps
        WHERE tenant_id = $1
        ",
    )
    .bind(tenant)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(
        |(app_id, installation_id, private_key_ref, state)| AppConfig {
            app_id,
            installation_id,
            private_key_ref,
            state,
        },
    ))
}

/// The four `text[]` allowlist columns of one `tenant_github_allowlists` row.
type AllowlistRow = (Vec<String>, Vec<String>, Vec<String>, Vec<String>);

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

/// Whether any tenant configuration or allowlist row exists (a multi-tenant deployment).
async fn any_tenant_rows(pool: &PgPool) -> Result<bool, AppError> {
    let row: Option<(i32,)> = sqlx::query_as(
        "SELECT 1 FROM tenant_github_apps UNION ALL SELECT 1 FROM tenant_github_allowlists \
         LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;
    Ok(row.is_some())
}

/// The legacy deployment environment configuration as the `default` tenant's view, when the
/// deployment-level App variables are set.
fn legacy_default_app() -> Option<AppConfig> {
    let read = |name: &str| {
        std::env::var(name)
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let app_id = read(crate::github_app::APP_ID_ENV)?;
    let installation_id = read(crate::github_app::INSTALLATION_ID_ENV)?;
    let private_key_ref = read(crate::github_app::PRIVATE_KEY_PATH_ENV)?;
    Some(AppConfig {
        app_id,
        installation_id,
        private_key_ref,
        state: STATE_ACTIVE.to_owned(),
    })
}

/// Read one tenant's configuration and allowlists for the API. For the `default` tenant with no
/// stored row, the legacy deployment environment is exposed as its configuration.
///
/// # Errors
///
/// `404 github_app_config_not_found` when the tenant has no configuration, and a database error
/// when the query fails.
pub async fn get_config_view(pool: &PgPool, tenant: &str) -> Result<ConfigView, AppError> {
    let app = load_app(pool, tenant).await?;
    let allowlists = load_allowlists(pool, tenant).await?.unwrap_or_default();
    let app = match app {
        Some(app) => app,
        None if tenant == DEFAULT_TENANT => {
            legacy_default_app().ok_or_else(|| config_not_found(tenant))?
        }
        None => return Err(config_not_found(tenant)),
    };
    Ok(ConfigView {
        tenant_id: tenant.to_owned(),
        app_id: app.app_id,
        installation_id: app.installation_id,
        private_key_ref: app.private_key_ref,
        state: app.state,
        source_repos: allowlists.source_repos,
        output_repos: allowlists.output_repos,
        admin_repos: allowlists.admin_repos,
        create_orgs: allowlists.create_orgs,
    })
}

/// The legacy deployment allowlists from the process environment.
#[must_use]
pub fn legacy_allowlists_from_env() -> RepoAllowlists {
    RepoAllowlists {
        source_repos: crate::allowlist::configured_source_repos(),
        output_repos: crate::deliver::configured_output_repos(),
        admin_repos: crate::allowlist::configured_github_admin_repos(),
        create_orgs: crate::repo_create::configured_create_orgs(),
    }
}

/// The legacy deployment defaults from an [`crate::AppState`].
#[must_use]
pub fn legacy_defaults_for_state(state: &crate::AppState) -> LegacyTenantDefaults<'_> {
    LegacyTenantDefaults {
        github_app: state.github_app.as_deref(),
        allowlists: RepoAllowlists {
            source_repos: state.source_repos.clone(),
            output_repos: state.output_repos.clone(),
            admin_repos: state.github_admin_repos.clone(),
            create_orgs: state.create_orgs.clone(),
        },
        key_root: state.github_key_root.clone(),
    }
}

/// Resolve the tenant's GitHub App and allowlists for one request or job.
///
/// A tenant with a stored configuration uses its own App installation (must be `active`) and
/// its own allowlists. The `default` tenant without a row uses the legacy environment. Any
/// other tenant falls back to the legacy environment only on a deployment with no tenant rows
/// at all; once tenant configuration exists it fails closed with an empty allowlist and no App.
///
/// # Errors
///
/// `403 github_app_config_invalid` when a stored configuration's key reference cannot be
/// resolved, and a database error when the lookup fails.
pub async fn resolve<'a>(
    pool: &PgPool,
    tenant: &str,
    legacy: &LegacyTenantDefaults<'a>,
) -> Result<ResolvedTenant<'a>, AppError> {
    let config = load_app(pool, tenant).await?;
    let row_lists = load_allowlists(pool, tenant).await?;
    if let Some(config) = config {
        let allowlists = row_lists.unwrap_or_default();
        let app = if config.state.as_str() == STATE_ACTIVE {
            let view = if let Some(app) = legacy.github_app {
                app.tenant_view(
                    tenant,
                    &config.app_id,
                    &config.installation_id,
                    &config.private_key_ref,
                    legacy.key_root.as_deref(),
                )
            } else {
                let holder = GitHubApp::stateless();
                holder.tenant_view(
                    tenant,
                    &config.app_id,
                    &config.installation_id,
                    &config.private_key_ref,
                    legacy.key_root.as_deref(),
                )
            }
            .map_err(|message| {
                AppError::coded(StatusCode::FORBIDDEN, CONFIG_INVALID_CODE, message)
            })?;
            ResolvedApp::Tenant(view)
        } else {
            ResolvedApp::None
        };
        return Ok(ResolvedTenant {
            tenant: tenant.to_owned(),
            allowlists,
            app,
            tenant_scoped: true,
        });
    }
    if tenant == DEFAULT_TENANT {
        let allowlists = row_lists.unwrap_or_else(|| legacy.allowlists.clone());
        let app = legacy
            .github_app
            .map_or(ResolvedApp::None, ResolvedApp::Legacy);
        return Ok(ResolvedTenant {
            tenant: tenant.to_owned(),
            allowlists,
            app,
            tenant_scoped: false,
        });
    }
    let multi_tenant = row_lists.is_some() || any_tenant_rows(pool).await?;
    if multi_tenant {
        return Ok(ResolvedTenant {
            tenant: tenant.to_owned(),
            allowlists: row_lists.unwrap_or_default(),
            app: ResolvedApp::None,
            tenant_scoped: true,
        });
    }
    Ok(ResolvedTenant {
        tenant: tenant.to_owned(),
        allowlists: legacy.allowlists.clone(),
        app: legacy
            .github_app
            .map_or(ResolvedApp::None, ResolvedApp::Legacy),
        tenant_scoped: false,
    })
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

/// Classify an [`AppError`] into the audit outcome and typed code.
#[must_use]
pub fn classify_error(error: &AppError) -> (AuditOutcome, Option<&'static str>) {
    match error {
        AppError::Coded { status, code, .. } => {
            let outcome = if *status == StatusCode::FORBIDDEN {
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
