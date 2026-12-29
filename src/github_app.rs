//! The GitHub App identities that let a job clone, read, deliver and create repositories.
//!
//! The estate runs two Apps for this work:
//!
//! * the primary `code-graph-helper-app` (id 2333879, installed on `nonagenticai`), unchanged;
//! * the public `nonagenticai` App (id 5029921, installed on the `conveyor-coding` sandbox
//!   organisation with `administration: write`), which the older `coding-github` service used as
//!   `PUBLIC_APP` for sandbox repositories.
//!
//! A token mint is installation-scoped, so the worker selects the identity by the repository's
//! owner: a configured sandbox owner routes to the public App, every other owner keeps the
//! primary. The worker signs a short-lived RS256 JWT with the App's private key, exchanges it for
//! an **installation token** (1 h), and hands that token to the Pod for one clone. The private key
//! never leaves the worker.
//!
//! Fail-safe rules:
//!
//! * No configuration means "public repositories only" — the worker still starts, and a git job
//!   clones unauthenticated exactly as it did before this module existed.
//! * A token is minted **only for a github.com URL**. Handing an installation token to a host of
//!   the request's choosing would be a credential leak with a one-line exploit.
//! * The token lives in the Pod spec for one job and expires within the hour; nothing stores it.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex as StdMutex};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::domain::JobError;
use crate::github_refusal::{Outage, Refusal};

/// `CODING_GITHUB_APP_ID`.
pub const APP_ID_ENV: &str = "CODING_GITHUB_APP_ID";
/// `CODING_GITHUB_APP_INSTALLATION_ID`: the App's installation on the account that owns the repos.
pub const INSTALLATION_ID_ENV: &str = "CODING_GITHUB_APP_INSTALLATION_ID";
/// `CODING_GITHUB_APP_PRIVATE_KEY_PATH`: the PEM file, mounted from a Secret.
pub const PRIVATE_KEY_PATH_ENV: &str = "CODING_GITHUB_APP_PRIVATE_KEY_PATH";
/// `CODING_GITHUB_PUBLIC_APP_ID`: the public App id for sandbox-org repositories.
pub const PUBLIC_APP_ID_ENV: &str = "CODING_GITHUB_PUBLIC_APP_ID";
/// `CODING_GITHUB_PUBLIC_APP_INSTALLATION_ID`: the public App's installation on the sandbox org.
pub const PUBLIC_INSTALLATION_ID_ENV: &str = "CODING_GITHUB_PUBLIC_APP_INSTALLATION_ID";
/// `CODING_GITHUB_PUBLIC_APP_PRIVATE_KEY_PATH`: the public App's PEM file, mounted from a Secret.
pub const PUBLIC_PRIVATE_KEY_PATH_ENV: &str = "CODING_GITHUB_PUBLIC_APP_PRIVATE_KEY_PATH";
/// `CODING_GITHUB_PUBLIC_APP_OWNERS`: comma/space-separated owners routed to the public App
/// (for example `conveyor-coding`). Every other owner keeps the primary App.
pub const PUBLIC_APP_OWNERS_ENV: &str = "CODING_GITHUB_PUBLIC_APP_OWNERS";
/// `CODING_GITHUB_USER_TOKEN_FILE`: a user-scoped GitHub token (a fine-grained or classic PAT)
/// in a mounted file. When set, it is used for every GitHub call the service makes — clones,
/// workspace imports, reads, gateway calls and deliveries — so the repositories available are
/// exactly those the user can access. Unlike an App installation token it is not an hourly
/// installation token; it is read once at startup and never logged.
pub const USER_TOKEN_FILE_ENV: &str = "CODING_GITHUB_USER_TOKEN_FILE";
/// `CODING_GITHUB_USER_TOKEN`: the same user-scoped token as a direct environment value
/// (used when [`USER_TOKEN_FILE_ENV`] is unset).
pub const USER_TOKEN_ENV: &str = "CODING_GITHUB_USER_TOKEN";
/// `CODING_GITHUB_TENANT_KEY_ROOT`: the directory holding per-tenant GitHub App private keys.
/// A tenant's `private_key_ref` may only name a relative path below `<root>/<tenant>/`. Unset
/// refuses every file-path tenant key reference (fail closed); the legacy deployment App is
/// unaffected because its key comes from [`PRIVATE_KEY_PATH_ENV`] and never from tenant input.
pub const TENANT_KEY_ROOT_ENV: &str = "CODING_GITHUB_TENANT_KEY_ROOT";
/// Largest tenant PEM file accepted from a tenant key reference.
const MAX_TENANT_KEY_BYTES: u64 = 64 * 1024;

/// How long a minted installation token is reused when GitHub omits `expires_at`. GitHub issues
/// them for an hour; the margin covers clock skew and the longest clone.
const TOKEN_TTL: Duration = Duration::from_mins(50);
/// Refresh a cached installation token this long before the expiry GitHub returned.
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(60);
/// The JWT's lifetime: GitHub rejects anything over 10 minutes.
const JWT_TTL_SECONDS: u64 = 540;
/// How far in the past `iat` sits, for a worker whose clock runs slightly fast.
const JWT_BACKDATE_SECONDS: u64 = 60;

/// Signs the JWT's signing input. Production is the App's RSA key; a test supplies its own so no
/// private key ever lands in the repository (the estate's secret scan would — correctly — flag it).
type Signer = Box<dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync>;

/// A cached installation token with the instant it stops being reused.
struct CachedToken {
    token: String,
    expires_at: Instant,
}

/// One App identity, with its own cached installation token.
struct Identity {
    app_id: String,
    installation_id: String,
    sign: Signer,
    /// Where the API answers. Overridable so a test can point it at a local server.
    api_base: String,
    cached: Mutex<Option<CachedToken>>,
}

impl Identity {
    fn from_parts(
        app_id: Option<String>,
        installation_id: Option<String>,
        key_path: Option<String>,
        env_names: (&str, &str, &str),
    ) -> Result<Option<Self>, String> {
        let (app_id_env, installation_id_env, key_path_env) = env_names;
        match (app_id, installation_id, key_path) {
            (None, None, None) => Ok(None),
            (Some(app_id), Some(installation_id), Some(path)) => {
                let pem = std::fs::read(&path)
                    .map_err(|err| format!("{key_path_env} {path} cannot be read: {err}"))?;
                let key = parse_private_key(&pem)
                    .map_err(|err| format!("{key_path_env} {path} is not an RSA key: {err}"))?;
                Ok(Some(Self {
                    app_id,
                    installation_id,
                    sign: rsa_signer(key),
                    api_base: std::env::var("CODING_GITHUB_API_BASE")
                        .unwrap_or_else(|_| "https://api.github.com".to_owned()),
                    cached: Mutex::new(None),
                }))
            }
            // Half a configuration is a mistake, not a choice.
            _ => Err(format!(
                "{app_id_env}, {installation_id_env} and {key_path_env} must be set together"
            )),
        }
    }

    /// Build one App identity from tenant key bytes already read from a confined reference.
    ///
    /// # Errors
    ///
    /// A `String` naming the failure when the bytes are not an RSA key. The message never carries
    /// key material.
    fn from_pem(
        app_id: &str,
        installation_id: &str,
        key_ref: &str,
        pem: &[u8],
        api_base: &str,
    ) -> Result<Self, String> {
        let key = parse_private_key(pem)
            .map_err(|err| format!("private_key_ref {key_ref} is not an RSA key: {err}"))?;
        Ok(Self {
            app_id: app_id.to_owned(),
            installation_id: installation_id.to_owned(),
            sign: rsa_signer(key),
            api_base: api_base.trim_end_matches('/').to_owned(),
            cached: Mutex::new(None),
        })
    }

    fn api_base(&self) -> &str {
        &self.api_base
    }

    /// An installation token, reusing the cached one until shortly before it expires.
    ///
    /// # Errors
    ///
    /// [`TokenError`] when the app JWT cannot be signed, the token request fails or is refused, or
    /// the response is unreadable or carries an empty token.
    async fn installation_token(&self) -> Result<String, TokenError> {
        // The lock covers the cache, never the mint: holding it across `mint().await` lets one
        // hung token request block every clone and delivery in the process. A concurrent pair of
        // callers may mint twice; an installation token is not single-use, so that is harmless.
        if let Some(cached) = self.cached.lock().await.as_ref()
            && Instant::now() + TOKEN_REFRESH_MARGIN < cached.expires_at
        {
            return Ok(cached.token.clone());
        }
        let minted = self.mint().await?;
        let now = Instant::now();
        let expires_at = minted
            .expires_at
            .as_deref()
            .and_then(remaining_until)
            .map_or(now + TOKEN_TTL, |remaining| now + remaining);
        // A token GitHub already reports as expired (or about to) is returned for this call but
        // not cached, so the next call mints a fresh one instead of reusing a dead token.
        *self.cached.lock().await = if expires_at > now + TOKEN_REFRESH_MARGIN {
            Some(CachedToken {
                token: minted.token.clone(),
                expires_at,
            })
        } else {
            None
        };
        Ok(minted.token)
    }

    /// Exchange a fresh App JWT for an installation token.
    async fn mint(&self) -> Result<Minted, TokenError> {
        let jwt = self.jwt()?;
        let url = format!(
            "{}/app/installations/{}/access_tokens",
            self.api_base, self.installation_id
        );
        // A mint that never returns would otherwise pin every caller behind it, so both the
        // connect and the whole request are bounded.
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|err| format!("could not build the GitHub App client: {err}"))?;
        let response = client
            .post(&url)
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .header("user-agent", "coding-worker")
            .bearer_auth(&jwt)
            .send()
            .await
            .map_err(|err| {
                TokenError::transport(format!("the GitHub App token request failed: {err}"))
            })?;
        let status = response.status();
        if !status.is_success() {
            return Err(TokenError {
                message: format!("GitHub refused the installation token ({status})"),
                outage: Refusal::read(response).await.outage(),
            });
        }
        let body = response.text().await.map_err(|err| {
            TokenError::transport(format!("the GitHub App token answer was cut off: {err}"))
        })?;
        let minted: Minted = serde_json::from_str(&body)
            .map_err(|err| format!("unreadable token response: {err}"))?;
        if minted.token.is_empty() {
            return Err("GitHub returned an empty installation token"
                .to_owned()
                .into());
        }
        Ok(minted)
    }

    /// The App JWT: RS256 over `header.payload`, valid for [`JWT_TTL_SECONDS`].
    ///
    /// # Errors
    ///
    /// A `String` naming the failure when the system clock is before the Unix epoch or the
    /// signer rejects the signing input.
    fn jwt(&self) -> Result<String, String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|err| format!("system clock is before the epoch: {err}"))?
            .as_secs();
        let header = base64_url(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = base64_url(
            format!(
                r#"{{"iat":{},"exp":{},"iss":"{}"}}"#,
                now.saturating_sub(JWT_BACKDATE_SECONDS),
                now + JWT_TTL_SECONDS,
                self.app_id
            )
            .as_bytes(),
        );
        let signing_input = format!("{header}.{claims}");
        let signature = (self.sign)(signing_input.as_bytes())?;
        Ok(format!("{signing_input}.{}", base64_url(&signature)))
    }
}

/// Why no installation token could be obtained. The message never quotes GitHub's answer.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct TokenError {
    pub(crate) message: String,
    /// Set when GitHub is throttling or down; `None` for a refused or misconfigured App.
    pub(crate) outage: Option<Outage>,
}

impl TokenError {
    fn transport(message: String) -> Self {
        Self {
            message,
            outage: Some(Outage::TRANSPORT),
        }
    }
}

impl From<String> for TokenError {
    fn from(message: String) -> Self {
        Self {
            message,
            outage: None,
        }
    }
}

impl From<TokenError> for JobError {
    fn from(error: TokenError) -> Self {
        Self {
            code: "github_app_error".to_owned(),
            message: error.message,
            details: error
                .outage
                .and_then(|outage| outage.retry_after)
                .map(|seconds| serde_json::json!({"retry_after_seconds": seconds})),
            retryable: error.outage.is_some(),
        }
    }
}

/// The public App identity together with the repository owners it serves.
struct PublicIdentity {
    owners: Vec<String>,
    identity: Arc<Identity>,
}

/// Shared cache of tenant-bound App identities, each carrying its own installation-token cache.
type TenantIdentityCache = Arc<StdMutex<HashMap<String, Arc<Identity>>>>;

/// The process-wide identity cache used by [`GitHubApp::stateless`], so a multi-tenant
/// deployment without a legacy deployment-level App still mints each tenant's installation
/// token once per installation.
static STATELESS_TENANT_IDENTITIES: LazyLock<TenantIdentityCache> =
    LazyLock::new(new_tenant_identity_cache);

fn new_tenant_identity_cache() -> TenantIdentityCache {
    Arc::new(StdMutex::new(HashMap::new()))
}

/// The GitHub credentials: an optional user-scoped token, an optional primary App and an
/// optional public App. A user token, when configured, is preferred for every repository; the
/// App identities remain for a deployment that only holds App keys.
///
/// Per-tenant App installations (U14) are cached as shared [`Identity`] values in
/// `tenant_identities`, keyed by tenant + App id + installation id + key reference, so a tenant's
/// installation token is minted once and reused until shortly before GitHub's one-hour expiry.
pub struct GitHubApp {
    primary: Option<Arc<Identity>>,
    public: Option<PublicIdentity>,
    user_token: Option<String>,
    /// The API base used with a user token (github.com, or a test stub).
    api_base: String,
    /// Tenant-bound App identities, each carrying its own installation-token cache.
    tenant_identities: TenantIdentityCache,
}

impl GitHubApp {
    /// Read the Apps from the environment. `Ok(None)` means "not configured": public clones only.
    /// A *present but broken* configuration is an error, so a typo cannot silently downgrade to
    /// anonymous clones of private repositories.
    ///
    /// # Errors
    ///
    /// A `String` naming the failure when only some of the variables of an App are set, when the
    /// public App and its owner list disagree, or when a private key file cannot be read or is
    /// not an RSA key.
    pub fn from_env() -> Result<Option<Self>, String> {
        let read = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let public_owners = read(PUBLIC_APP_OWNERS_ENV);
        let user_token = match read(USER_TOKEN_FILE_ENV) {
            Some(path) => {
                let value = std::fs::read_to_string(&path)
                    .map_err(|err| format!("{USER_TOKEN_FILE_ENV} {path} cannot be read: {err}"))?;
                let value = value.trim().to_owned();
                if value.is_empty() {
                    return Err(format!("{USER_TOKEN_FILE_ENV} {path} is empty"));
                }
                Some(value)
            }
            None => read(USER_TOKEN_ENV),
        };
        Self::from_parts_full(
            (
                read(APP_ID_ENV),
                read(INSTALLATION_ID_ENV),
                read(PRIVATE_KEY_PATH_ENV),
            ),
            (
                read(PUBLIC_APP_ID_ENV),
                read(PUBLIC_INSTALLATION_ID_ENV),
                read(PUBLIC_PRIVATE_KEY_PATH_ENV),
            ),
            public_owners.as_deref(),
            user_token,
        )
    }

    /// The primary-only configuration rule, split out so it is testable without mutating the
    /// process env (`#![forbid(unsafe_code)]` rules out `set_var`).
    ///
    /// # Errors
    ///
    /// A `String` naming the failure when only some of the three values are present, or when
    /// `key_path` cannot be read or is not an RSA key.
    pub fn from_parts(
        app_id: Option<String>,
        installation_id: Option<String>,
        key_path: Option<String>,
    ) -> Result<Option<Self>, String> {
        Self::from_parts_with_public(
            (app_id, installation_id, key_path),
            (None, None, None),
            None,
        )
    }

    /// Both identities, with the public App's owner list. The public trio and the owner list
    /// are all-or-nothing: either both are configured, or neither is.
    ///
    /// # Errors
    ///
    /// The same classes as [`Self::from_parts`], plus a public App without owners or owners
    /// without the public App.
    pub fn from_parts_with_public(
        primary: (Option<String>, Option<String>, Option<String>),
        public: (Option<String>, Option<String>, Option<String>),
        public_owners: Option<&str>,
    ) -> Result<Option<Self>, String> {
        Self::from_parts_full(primary, public, public_owners, None)
    }

    /// The full configuration rule: primary App, public App and a user-scoped token. At least
    /// one credential must be configured; a token-only deployment (no App) is valid.
    ///
    /// # Errors
    ///
    /// The same classes as [`Self::from_parts_with_public`], plus an App key that cannot be
    /// read or is not an RSA key.
    pub fn from_parts_full(
        primary: (Option<String>, Option<String>, Option<String>),
        public: (Option<String>, Option<String>, Option<String>),
        public_owners: Option<&str>,
        user_token: Option<String>,
    ) -> Result<Option<Self>, String> {
        let user_token = user_token
            .map(|token| token.trim().to_owned())
            .filter(|token| !token.is_empty());
        let primary = Identity::from_parts(
            primary.0,
            primary.1,
            primary.2,
            (APP_ID_ENV, INSTALLATION_ID_ENV, PRIVATE_KEY_PATH_ENV),
        )?
        .map(Arc::new);
        let owners = parse_owners(public_owners);
        let public_configured = public.0.is_some() || public.1.is_some() || public.2.is_some();
        let public = Identity::from_parts(
            public.0,
            public.1,
            public.2,
            (
                PUBLIC_APP_ID_ENV,
                PUBLIC_INSTALLATION_ID_ENV,
                PUBLIC_PRIVATE_KEY_PATH_ENV,
            ),
        )?
        .map(Arc::new);
        let api_base = std::env::var("CODING_GITHUB_API_BASE")
            .unwrap_or_else(|_| "https://api.github.com".to_owned())
            .trim_end_matches('/')
            .to_owned();
        if primary.is_none() && user_token.is_some() {
            if public_configured || !owners.is_empty() {
                return Err(format!(
                    "{PUBLIC_APP_ID_ENV} needs the primary App ({APP_ID_ENV}, \
                     {INSTALLATION_ID_ENV}, {PRIVATE_KEY_PATH_ENV})"
                ));
            }
            return Ok(Some(Self {
                primary: None,
                public: None,
                user_token,
                api_base,
                tenant_identities: new_tenant_identity_cache(),
            }));
        }
        let Some(primary) = primary else {
            if public_configured || !owners.is_empty() {
                return Err(format!(
                    "{PUBLIC_APP_ID_ENV} needs the primary App ({APP_ID_ENV}, \
                     {INSTALLATION_ID_ENV}, {PRIVATE_KEY_PATH_ENV})"
                ));
            }
            return Ok(None);
        };
        let public = match (public, owners.is_empty()) {
            (Some(identity), false) => Some(PublicIdentity { owners, identity }),
            (Some(_), true) => {
                return Err(format!(
                    "{PUBLIC_APP_OWNERS_ENV} must name at least one owner when the public App is \
                     configured"
                ));
            }
            (None, true) => None,
            (None, false) => {
                return Err(format!(
                    "{PUBLIC_APP_OWNERS_ENV} is set but {PUBLIC_APP_ID_ENV}, \
                     {PUBLIC_INSTALLATION_ID_ENV} and {PUBLIC_PRIVATE_KEY_PATH_ENV} are not"
                ));
            }
        };
        Ok(Some(Self {
            primary: Some(primary),
            public,
            user_token,
            api_base,
            tenant_identities: new_tenant_identity_cache(),
        }))
    }

    /// A test App pointed at a local API, with a caller-supplied signer.
    pub fn with_signer(
        app_id: &str,
        installation_id: &str,
        api_base: &str,
        sign: impl Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync + 'static,
    ) -> Self {
        let api_base = api_base.trim_end_matches('/').to_owned();
        Self {
            primary: Some(Arc::new(Identity {
                app_id: app_id.to_owned(),
                installation_id: installation_id.to_owned(),
                sign: Box::new(sign),
                api_base: api_base.clone(),
                cached: Mutex::new(None),
            })),
            public: None,
            user_token: None,
            api_base,
            tenant_identities: new_tenant_identity_cache(),
        }
    }

    /// A credential-free holder for the API base and the per-tenant identity cache.
    ///
    /// Used when a multi-tenant deployment has no legacy deployment-level App: tenant Apps are
    /// still resolved and minted against `CODING_GITHUB_API_BASE` (default `https://api.github.com`).
    #[must_use]
    pub fn stateless() -> Self {
        let api_base = std::env::var("CODING_GITHUB_API_BASE")
            .unwrap_or_else(|_| "https://api.github.com".to_owned())
            .trim_end_matches('/')
            .to_owned();
        Self {
            primary: None,
            public: None,
            user_token: None,
            api_base,
            tenant_identities: Arc::clone(&STATELESS_TENANT_IDENTITIES),
        }
    }

    /// A view of this deployment's GitHub credentials bound to one tenant's App installation.
    ///
    /// The installation identity is cached on the shared `GitHubApp` and its installation token is
    /// cached inside the identity until shortly before it expires, so repeated calls for the same
    /// tenant mint once. The returned view has that identity as its primary and no public App or
    /// user-token fallback: every repository it is asked about resolves to this tenant's App.
    ///
    /// # Errors
    ///
    /// A `String` naming the failure when the tenant's private-key reference is refused, cannot
    /// be read, or is not an RSA key.
    pub fn tenant_view(
        &self,
        tenant: &str,
        app_id: &str,
        installation_id: &str,
        private_key_ref: &str,
        key_root: Option<&Path>,
    ) -> Result<Self, String> {
        // Read the key material before the cache lookup and fingerprint it: rotating the file (or
        // the tenant's key variable) changes the fingerprint, so the next call builds a new
        // identity and mints with the rotated key without a restart.
        let pem = read_tenant_key_reference(tenant, private_key_ref, key_root)?;
        let root_key = key_root.map_or_default(|path| path.to_string_lossy().into_owned());
        let key = format!(
            "{tenant}\u{1f}{app_id}\u{1f}{installation_id}\u{1f}{private_key_ref}\u{1f}{root_key}\u{1f}{}",
            sha256_hex(&pem)
        );
        let identity = {
            let mut cache = match self.tenant_identities.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(existing) = cache.get(&key) {
                Arc::clone(existing)
            } else {
                let created = Arc::new(Identity::from_pem(
                    app_id,
                    installation_id,
                    private_key_ref,
                    &pem,
                    &self.api_base,
                )?);
                cache.insert(key, Arc::clone(&created));
                created
            }
        };
        Ok(Self {
            primary: Some(identity),
            public: None,
            user_token: None,
            api_base: self.api_base.clone(),
            tenant_identities: new_tenant_identity_cache(),
        })
    }

    /// Whether a user-scoped token is configured on this credential set.
    #[must_use]
    pub fn has_user_token(&self) -> bool {
        self.user_token.is_some()
    }

    /// The configured primary App id, when a primary App is present.
    #[must_use]
    pub fn primary_app_id(&self) -> Option<&str> {
        self.primary
            .as_ref()
            .map(|identity| identity.app_id.as_str())
    }

    /// The configured primary App installation id, when a primary App is present.
    #[must_use]
    pub fn primary_installation_id(&self) -> Option<&str> {
        self.primary
            .as_ref()
            .map(|identity| identity.installation_id.as_str())
    }

    /// Use a user-scoped GitHub token for every call (tests and composition).
    #[must_use]
    pub fn with_user_token(mut self, token: &str) -> Self {
        self.user_token = Some(token.to_owned());
        self
    }

    /// A token-only credential (no App), for tests and token-only deployments.
    #[must_use]
    pub fn with_user_token_only(token: &str, api_base: &str) -> Self {
        Self {
            primary: None,
            public: None,
            user_token: Some(token.to_owned()),
            api_base: api_base.trim_end_matches('/').to_owned(),
            tenant_identities: new_tenant_identity_cache(),
        }
    }

    /// Add a public App identity serving `owners`, for tests and composition.
    #[must_use]
    pub fn with_public_signer(
        mut self,
        owners: &[&str],
        app_id: &str,
        installation_id: &str,
        api_base: &str,
        sign: impl Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync + 'static,
    ) -> Self {
        self.public = Some(PublicIdentity {
            owners: owners.iter().map(|owner| (*owner).to_owned()).collect(),
            identity: Arc::new(Identity {
                app_id: app_id.to_owned(),
                installation_id: installation_id.to_owned(),
                sign: Box::new(sign),
                api_base: api_base.trim_end_matches('/').to_owned(),
                cached: Mutex::new(None),
            }),
        });
        self
    }

    /// The public App identity when `repo`'s owner is one it serves.
    fn public_identity_for(&self, repo: &str) -> Option<&Identity> {
        let owner = repo.split_once('/').map_or(repo, |(owner, _)| owner);
        self.public.as_ref().and_then(|public| {
            public
                .owners
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(owner))
                .then_some(public.identity.as_ref())
        })
    }

    /// The primary API base (github.com, or a test stub).
    #[must_use]
    pub fn api_base(&self) -> &str {
        self.primary
            .as_ref()
            .map_or(self.api_base.as_str(), |identity| identity.api_base())
    }

    /// The API base serving `repo` (github.com, or a test stub).
    #[must_use]
    pub fn api_base_for(&self, repo: &str) -> &str {
        if let Some(public) = self.public_identity_for(repo) {
            return public.api_base();
        }
        if self.user_token.is_some() {
            return self.api_base.as_str();
        }
        self.primary
            .as_ref()
            .map_or(self.api_base.as_str(), |identity| identity.api_base())
    }

    /// The primary token: the user token when configured, else the primary App's installation
    /// token (kept for callers with no repository owner).
    ///
    /// # Errors
    ///
    /// The same classes as [`Self::installation_token_for`], plus `no GitHub credential is
    /// configured`.
    pub async fn installation_token(&self) -> Result<String, TokenError> {
        if let Some(token) = &self.user_token {
            return Ok(token.clone());
        }
        let identity = self
            .primary
            .as_ref()
            .ok_or_else(|| "no GitHub credential is configured".to_owned())?;
        identity.installation_token().await
    }

    /// A token for `repo` (`owner/name`): the user token when configured, else the App
    /// installation selected by its owner.
    ///
    /// # Errors
    ///
    /// [`TokenError`] when the app JWT cannot be signed, the token request fails or is refused, or
    /// the response is unreadable or carries an empty token.
    pub async fn installation_token_for(&self, repo: &str) -> Result<String, TokenError> {
        if let Some(public) = self.public_identity_for(repo) {
            return public.installation_token().await;
        }
        if let Some(token) = &self.user_token {
            return Ok(token.clone());
        }
        let identity = self
            .primary
            .as_ref()
            .ok_or_else(|| "no GitHub credential is configured".to_owned())?;
        identity.installation_token().await
    }

    /// The token and trimmed API base for `repo`.
    ///
    /// # Errors
    ///
    /// The same classes as [`Self::installation_token_for`].
    pub async fn token_and_api_for(&self, repo: &str) -> Result<(String, String), TokenError> {
        if let Some(public) = self.public_identity_for(repo) {
            let token = public.installation_token().await?;
            return Ok((token, public.api_base().trim_end_matches('/').to_owned()));
        }
        if let Some(token) = &self.user_token {
            return Ok((token.clone(), self.api_base.clone()));
        }
        let identity = self
            .primary
            .as_ref()
            .ok_or_else(|| "no GitHub credential is configured".to_owned())?;
        let token = identity.installation_token().await?;
        Ok((token, identity.api_base().trim_end_matches('/').to_owned()))
    }

    /// The primary App JWT: RS256 over `header.payload`, valid for [`JWT_TTL_SECONDS`].
    ///
    /// # Errors
    ///
    /// A `String` naming the failure when no App is configured, the system clock is before the
    /// Unix epoch, or the signer rejects the signing input.
    pub fn jwt(&self) -> Result<String, String> {
        self.primary
            .as_ref()
            .ok_or_else(|| "no GitHub App is configured".to_owned())?
            .jwt()
    }
}

/// Split an owner list on commas or whitespace, dropping empty entries.
fn parse_owners(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|owner| !owner.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The slice of GitHub's response this module needs.
#[derive(Debug, Deserialize)]
struct Minted {
    token: String,
    /// ISO-8601 UTC time GitHub reports the token expires, e.g. `2026-12-25T12:00:00Z`.
    #[serde(default)]
    expires_at: Option<String>,
}

/// Lower-case hex SHA-256 of `bytes`, used to fingerprint key material for the identity cache.
fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest.as_slice() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// How long until GitHub's `expires_at` timestamp (ISO-8601 UTC `YYYY-MM-DDTHH:MM:SSZ`), relative
/// to the wall clock. `None` when the value is malformed; `Some(Duration::ZERO)` when passed.
fn remaining_until(expires_at: &str) -> Option<Duration> {
    let trimmed = expires_at.trim();
    if trimmed.len() < 20 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = trimmed.get(0..4)?.parse().ok()?;
    let month: u32 = trimmed.get(5..7)?.parse().ok()?;
    let day: u32 = trimmed.get(8..10)?.parse().ok()?;
    let hour: i64 = trimmed.get(11..13)?.parse().ok()?;
    let minute: i64 = trimmed.get(14..16)?.parse().ok()?;
    let second: i64 = trimmed.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, i64::from(month), i64::from(day));
    let expires_epoch =
        days.checked_mul(86_400)? + hour.checked_mul(3_600)? + minute.checked_mul(60)? + second;
    let now_epoch = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs(),
    )
    .ok()?;
    let remaining = expires_epoch.checked_sub(now_epoch)?;
    if remaining <= 0 {
        return Some(Duration::ZERO);
    }
    Some(Duration::from_secs(u64::try_from(remaining).ok()?))
}

/// Days since 1970-01-01 for a proleptic Gregorian calendar date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_index = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Whether a clone URL names github.com over TLS. Only these receive an installation token: the
/// token is a credential, and the request chooses the URL.
///
/// This parses the URL rather than looking for the string `github.com`, because a string search
/// is how a credential leaks: `https://github.com:443@evil.example/r.git` starts with the right
/// characters and sends every byte to `evil.example`. The parsed host must be exactly
/// `github.com`, the scheme must be `https`, there must be no userinfo, and the port must be the
/// default — a token is never attached to a URL that another host could receive.
#[must_use]
pub fn is_github_url(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    parsed.scheme() == "https"
        && parsed
            .host_str()
            .is_some_and(|host| host.eq_ignore_ascii_case("github.com"))
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && matches!(parsed.port(), None | Some(443))
}

/// The `owner/name` a github.com clone URL names, for allowlist checks. `None` for any URL
/// [`is_github_url`] refuses or a path that is not exactly two segments.
#[must_use]
pub fn github_repo_from_url(url: &str) -> Option<String> {
    if !is_github_url(url) {
        return None;
    }
    let parsed = reqwest::Url::parse(url).ok()?;
    let segments: Vec<&str> = parsed
        .path_segments()?
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments.len() != 2 {
        return None;
    }
    let owner = segments[0];
    let name = segments[1].strip_suffix(".git").unwrap_or(segments[1]);
    if owner.is_empty() || name.is_empty() {
        return None;
    }
    Some(format!("{owner}/{name}"))
}

/// The `AUTHORIZATION` header value a git client needs for an installation token.
///
/// GitHub accepts the token as the password of the `x-access-token` user; the value goes in a
/// header and never in the URL, which is what a proxy or a log would record.
#[must_use]
pub fn git_authorization_header(token: &str) -> String {
    format!(
        "AUTHORIZATION: basic {}",
        base64_std(format!("x-access-token:{token}").as_bytes())
    )
}

/// Wrap an RSA key as the production signer.
fn rsa_signer(key: RsaKeyPair) -> Signer {
    Box::new(move |input: &[u8]| {
        let mut signature = vec![0u8; key.public_modulus_len()];
        key.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            input,
            &mut signature,
        )
        .map_err(|err| format!("cannot sign the App JWT: {err:?}"))?;
        Ok(signature)
    })
}

/// The configured per-tenant key root (`CODING_GITHUB_TENANT_KEY_ROOT`), when set and non-empty.
#[must_use]
pub fn configured_tenant_key_root() -> Option<PathBuf> {
    std::env::var(TENANT_KEY_ROOT_ENV)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Whether `tenant` can name one directory directly below the tenant key root.
fn valid_tenant_key_component(tenant: &str) -> bool {
    !tenant.is_empty()
        && tenant.len() <= 128
        && tenant
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// The single environment variable a tenant's `env:` reference may read.
///
/// Hex-encodes the tenant id, so the derivation is injective: distinct tenant ids, including
/// case variants such as `acme` and `Acme`, map to distinct variable names. An `env:`
/// reference can never probe another tenant's or the deployment's environment.
#[cfg(test)]
fn tenant_key_env_name(tenant: &str) -> String {
    tenant_secret_env_name("CODING_TENANT_GITHUB_KEY_", tenant)
}

/// Hex-encode the tenant id into a per-tenant environment variable name, so the derivation is
/// injective and cannot probe another tenant's or the deployment's environment.
fn tenant_secret_env_name(prefix: &str, tenant: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut name = String::from(prefix);
    for byte in tenant.bytes() {
        name.push(char::from(HEX[usize::from(byte >> 4)]));
        name.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    name
}

/// Read the bytes a tenant's secret reference names, confined to that tenant.
///
/// Supported references:
/// * `env:NAME` — only the tenant's own `<env_prefix><HEX>` variable, where `<HEX>` is the
///   uppercase hex of the tenant id bytes, so an `env:` reference cannot read another tenant's
///   or the deployment's environment.
/// * a relative path below `<CODING_GITHUB_TENANT_KEY_ROOT>/<tenant>/` (optionally prefixed
///   `file:`), typically a Secret mounted for that tenant. Only plain path components are
///   accepted, the canonicalized target must stay inside the tenant's own directory (so `..`
///   and symlinks cannot escape it), and it must be a regular file of at most 64 KiB.
///
/// Tenant input never reaches `std::fs::read` unconfined (path-injection alert
/// `rust/path-injection` on this function); the containment below is the fix.
fn read_tenant_secret_reference(
    tenant: &str,
    reference: &str,
    key_root: Option<&Path>,
    env_prefix: &str,
    label: &str,
) -> Result<Vec<u8>, String> {
    if !valid_tenant_key_component(tenant) {
        return Err("tenant id cannot name a key directory".to_owned());
    }
    if let Some(name) = reference.strip_prefix("env:") {
        let expected = tenant_secret_env_name(env_prefix, tenant);
        if name != expected {
            return Err(format!(
                "{label} env {name} is not permitted; only {expected} is readable"
            ));
        }
        let value =
            std::env::var(&expected).map_err(|_| format!("{label} env {expected} is not set"))?;
        if value.trim().is_empty() {
            return Err(format!("{label} env {expected} is empty"));
        }
        return Ok(value.into_bytes());
    }
    let root = key_root.ok_or_else(|| {
        format!("{TENANT_KEY_ROOT_ENV} is not set; a tenant key file reference is refused")
    })?;
    let canonical_root = std::fs::canonicalize(root)
        .map_err(|_| format!("{TENANT_KEY_ROOT_ENV} cannot be resolved"))?;
    let relative = reference.strip_prefix("file:").unwrap_or(reference);
    let relative_path = Path::new(relative);
    let plain_relative = !relative.is_empty()
        && relative.len() <= 512
        && relative_path
            .components()
            .all(|component| matches!(component, Component::Normal(_)));
    if !plain_relative {
        return Err(format!(
            "{label} {reference:?} must be a relative path below the tenant key directory"
        ));
    }
    let tenant_dir = std::fs::canonicalize(canonical_root.join(tenant))
        .map_err(|_| format!("the key directory for tenant {tenant} is not available"))?;
    if !tenant_dir.starts_with(&canonical_root) || !tenant_dir.is_dir() {
        return Err(format!(
            "the key directory for tenant {tenant} is outside {TENANT_KEY_ROOT_ENV}"
        ));
    }
    let candidate = std::fs::canonicalize(tenant_dir.join(relative_path))
        .map_err(|err| format!("{label} {reference} cannot be resolved: {err}"))?;
    if !candidate.starts_with(&tenant_dir) {
        return Err(format!(
            "{label} {reference} resolves outside the tenant key directory"
        ));
    }
    // Open once and check + read through the handle, capped at the key size, so the size check
    // and the read apply to the same file even if the path is replaced.
    let file = std::fs::File::open(&candidate)
        .map_err(|err| format!("{label} {reference} cannot be read: {err}"))?;
    let metadata = file
        .metadata()
        .map_err(|err| format!("{label} {reference} cannot be read: {err}"))?;
    if !metadata.is_file() {
        return Err(format!("{label} {reference} is not a regular file"));
    }
    if metadata.len() > MAX_TENANT_KEY_BYTES {
        return Err(format!(
            "{label} {reference} exceeds the {MAX_TENANT_KEY_BYTES}-byte key cap"
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_TENANT_KEY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("{label} {reference} cannot be read: {err}"))?;
    if u64::try_from(bytes.len()).is_ok_and(|len| len > MAX_TENANT_KEY_BYTES) {
        return Err(format!(
            "{label} {reference} exceeds the {MAX_TENANT_KEY_BYTES}-byte key cap"
        ));
    }
    Ok(bytes)
}

/// Read the PEM bytes a tenant's `private_key_ref` names (see [`read_tenant_secret_reference`]
/// for the supported reference forms).
///
/// # Errors
///
/// A `String` naming the failure when the reference is refused, cannot be resolved or read, or
/// the `env:` variable is unset or empty. The message never carries key material.
pub fn read_tenant_key_reference(
    tenant: &str,
    key_ref: &str,
    key_root: Option<&Path>,
) -> Result<Vec<u8>, String> {
    read_tenant_secret_reference(
        tenant,
        key_ref,
        key_root,
        "CODING_TENANT_GITHUB_KEY_",
        "private_key_ref",
    )
}

/// Read the user-scoped token bytes a tenant's `user_token_ref` names (same confinement as
/// [`read_tenant_key_reference`]). The bytes are a credential and are never logged or returned.
///
/// # Errors
///
/// A `String` naming the failure when the reference is refused, cannot be resolved or read, or
/// the `env:` variable is unset or empty. The message never carries the token.
pub fn read_tenant_user_token_reference(
    tenant: &str,
    token_ref: &str,
    key_root: Option<&Path>,
) -> Result<String, String> {
    let bytes = read_tenant_secret_reference(
        tenant,
        token_ref,
        key_root,
        "CODING_TENANT_GITHUB_TOKEN_",
        "user_token_ref",
    )?;
    let token = String::from_utf8(bytes)
        .map_err(|_| "user_token_ref is not valid UTF-8".to_owned())?
        .trim()
        .to_owned();
    if token.is_empty() {
        return Err("user_token_ref is empty".to_owned());
    }
    Ok(token)
}

/// Validate that a tenant's `user_token_ref` resolves to a non-empty token without keeping it.
///
/// # Errors
///
/// A `String` naming the failure when the reference is refused, cannot be read, or is empty.
pub fn validate_user_token_reference(
    tenant: &str,
    token_ref: &str,
    key_root: Option<&Path>,
) -> Result<(), String> {
    read_tenant_user_token_reference(tenant, token_ref, key_root).map(|_| ())
}

/// Validate that a tenant's `private_key_ref` resolves to a parseable RSA private key without
/// keeping the material.
///
/// # Errors
///
/// A `String` naming the failure when the reference is refused, cannot be read, or is not an RSA
/// key.
pub fn validate_key_reference(
    tenant: &str,
    key_ref: &str,
    key_root: Option<&Path>,
) -> Result<(), String> {
    let pem = read_tenant_key_reference(tenant, key_ref, key_root)?;
    parse_private_key(&pem).map(|_| ())
}

/// Parse an RSA private key in the PEM form GitHub hands out (PKCS#1), accepting PKCS#8 too.
fn parse_private_key(pem: &[u8]) -> Result<RsaKeyPair, String> {
    let text = std::str::from_utf8(pem).map_err(|_| "the PEM is not UTF-8".to_owned())?;
    let begin = text
        .find("-----BEGIN")
        .ok_or_else(|| "no BEGIN line".to_owned())?;
    let header_end = text[begin..]
        .find('\n')
        .map(|offset| begin + offset + 1)
        .ok_or_else(|| "the BEGIN line is unterminated".to_owned())?;
    let end = text
        .find("-----END")
        .ok_or_else(|| "no END line".to_owned())?;
    if end < header_end {
        return Err("the END line precedes the body".to_owned());
    }
    let body: String = text[header_end..end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let der = base64_decode(&body).map_err(|err| format!("the PEM body is not base64: {err}"))?;
    // PKCS#1 (`BEGIN RSA PRIVATE KEY`) is what GitHub hands out; PKCS#8 (`BEGIN PRIVATE KEY`) is
    // accepted as well so a generated or exported key works without conversion.
    RsaKeyPair::from_der(&der)
        .or_else(|err| RsaKeyPair::from_pkcs8(&der).map_err(|_| err))
        .map_err(|err| format!("not a PKCS#1 or PKCS#8 RSA private key ({err:?})"))
}

/// base64url without padding, as JWT requires.
fn base64_url(input: impl AsRef<[u8]>) -> String {
    base64_encode(input.as_ref(), true)
}

/// base64 with padding, as HTTP Basic requires.
fn base64_std(input: &[u8]) -> String {
    base64_encode(input, false)
}

const URL_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const STD_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8], url: bool) -> String {
    let alphabet = if url { URL_ALPHABET } else { STD_ALPHABET };
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(alphabet[(n >> 18) as usize & 63] as char);
        out.push(alphabet[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(alphabet[(n >> 6) as usize & 63] as char);
        } else if !url {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[n as usize & 63] as char);
        } else if !url {
            out.push('=');
        }
    }
    out
}

pub(crate) fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut values = Vec::with_capacity(input.len());
    for c in input.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => continue,
            other => return Err(format!("unexpected character {:?}", other as char)),
        };
        values.push(value);
    }
    if values.len() % 4 == 1 {
        return Err("a base64 group cannot have a single character".to_owned());
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        let mut n = 0u32;
        for (index, value) in chunk.iter().enumerate() {
            n |= u32::from(*value) << (18 - 6 * index);
        }
        let [_, high, middle, low] = n.to_be_bytes();
        out.push(high);
        if chunk.len() > 2 {
            out.push(middle);
        }
        if chunk.len() > 3 {
            out.push(low);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A token endpoint whose FIRST request hangs until released, and whose later requests
    /// answer at once. Proves the mint lock is not held across the network call.
    #[derive(Clone, Default)]
    struct MintStub {
        requests: std::sync::Arc<std::sync::Mutex<usize>>,
        started: std::sync::Arc<tokio::sync::Notify>,
        release: std::sync::Arc<tokio::sync::Notify>,
    }

    async fn mint_token(
        axum::extract::State(stub): axum::extract::State<MintStub>,
    ) -> axum::Json<serde_json::Value> {
        let number = {
            let mut requests = stub.requests.lock().expect("stub lock");
            *requests += 1;
            *requests
        };
        if number == 1 {
            stub.started.notify_one();
            stub.release.notified().await;
        }
        axum::Json(serde_json::json!({"token": format!("token-{number}")}))
    }

    #[tokio::test]
    async fn a_hung_mint_does_not_block_a_second_caller() {
        let stub = MintStub::default();
        let app = axum::Router::new()
            .route(
                "/app/installations/{id}/access_tokens",
                axum::routing::post(mint_token),
            )
            .with_state(stub.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let address = listener.local_addr().expect("stub address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let github = std::sync::Arc::new(GitHubApp::with_signer(
            "1",
            "2",
            &format!("http://{address}"),
            |_| Ok(vec![1u8; 256]),
        ));

        let first = {
            let github = std::sync::Arc::clone(&github);
            tokio::spawn(async move { github.installation_token().await })
        };
        stub.started.notified().await;
        let second = tokio::time::timeout(Duration::from_secs(2), github.installation_token())
            .await
            .expect("a hung mint must not block another caller")
            .expect("the second mint answers");
        assert_eq!(second, "token-2");
        stub.release.notify_one();
        assert!(first.await.expect("join").is_ok());
    }

    #[test]
    fn base64_round_trips_both_alphabets() {
        for (url, sample) in [
            (true, &b"any carnal pleasure."[..]),
            (false, &b"any carnal pleasure."[..]),
            (true, &b"\x00\xff\xfe"[..]),
            (false, &b"\x00\xff\xfe"[..]),
        ] {
            let encoded = base64_encode(sample, url);
            assert_eq!(base64_decode(&encoded).unwrap(), sample, "{encoded}");
            if url {
                assert!(!encoded.contains('='), "url alphabet has no padding");
            }
        }
        assert_eq!(base64_std(b"user:pass"), "dXNlcjpwYXNz");
    }

    #[test]
    fn only_github_urls_get_a_token() {
        for url in [
            "https://github.com/nonagenticai/coding.git",
            "https://github.com/nonagenticai/coding",
            "https://github.com:443/o/r",
            "https://GitHub.com/o/r",
        ] {
            assert!(is_github_url(url), "{url}");
        }
        for url in [
            "https://gitlab.com/o/r.git",
            "https://github.com.evil.example/o/r",
            "https://evil.example/github.com/o/r",
            "git://github.com/o/r",
            "https://gist.github.com/o/r",
            // Cleartext: the token would travel unprotected.
            "http://github.com/o/r",
            // Userinfo is the host-confusion attack: the real host is after the `@`.
            "https://github.com:443@evil.example/o/r",
            "https://github.com@evil.example/o/r",
            "https://user:pass@github.com/o/r",
            // A non-default port is not the address GitHub serves the API from.
            "https://github.com:8443/o/r",
            // A trailing dot is a different host spelling; refusing it is the safe direction.
            "https://github.com./o/r",
            "",
        ] {
            assert!(!is_github_url(url), "{url}");
        }
    }

    #[test]
    fn a_github_url_names_exactly_one_repo() {
        assert_eq!(
            github_repo_from_url("https://github.com/nonagenticai/coding.git").as_deref(),
            Some("nonagenticai/coding")
        );
        assert_eq!(
            github_repo_from_url("https://github.com/o/r/").as_deref(),
            Some("o/r")
        );
        assert_eq!(github_repo_from_url("https://github.com/o"), None);
        assert_eq!(
            github_repo_from_url("https://github.com/o/r/tree/main"),
            None
        );
        assert_eq!(github_repo_from_url("https://gitlab.com/o/r"), None);
    }

    #[test]
    fn the_authorization_header_carries_the_token_out_of_the_url() {
        let header = git_authorization_header("ghs_example");
        assert!(header.starts_with("AUTHORIZATION: basic "));
        let decoded = base64_decode(header.trim_start_matches("AUTHORIZATION: basic ")).unwrap();
        assert_eq!(
            String::from_utf8(decoded).unwrap(),
            "x-access-token:ghs_example"
        );
    }

    #[test]
    fn a_jwt_is_three_url_segments_over_the_app_claims() {
        // The signer is injected: a real key here would be a private key in the repository, and
        // the production signature is proven by the live mint against GitHub.
        let app = GitHubApp::with_signer("2333879", "12345678", "http://127.0.0.1:1", |input| {
            assert!(input.starts_with(b"eyJ"), "the signer sees header.payload");
            Ok(vec![7u8; 256])
        });
        let jwt = app.jwt().expect("signs");
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3, "{jwt}");
        let header = String::from_utf8(base64_decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header, r#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = String::from_utf8(base64_decode(parts[1]).unwrap()).unwrap();
        assert!(claims.contains(r#""iss":"2333879""#), "{claims}");
        assert!(claims.contains(r#""exp":"#), "{claims}");
        assert_eq!(
            base64_decode(parts[2]).unwrap(),
            vec![7u8; 256],
            "the signer's bytes are the third segment"
        );
        // A signer that fails must surface, not be papered over.
        let broken = GitHubApp::with_signer("1", "2", "http://x", |_| Err("no key".to_owned()));
        assert!(broken.jwt().unwrap_err().contains("no key"));
    }

    #[test]
    fn a_half_configuration_is_an_error_not_a_silent_downgrade() {
        // Nothing at all is a choice: public clones only.
        assert!(
            GitHubApp::from_parts(None, None, None)
                .ok()
                .flatten()
                .is_none()
        );
        // Half of it is a mistake, and must be loud: a typo would otherwise silently turn every
        // private clone into an anonymous one.
        for parts in [
            (Some("2333879".to_owned()), None, None),
            (Some("2333879".to_owned()), Some("1".to_owned()), None),
            (None, Some("1".to_owned()), Some("/k".to_owned())),
        ] {
            let Err(error) = GitHubApp::from_parts(parts.0, parts.1, parts.2) else {
                panic!("a half configuration must be refused");
            };
            assert!(error.contains("set together"), "{error}");
        }
    }

    /// The PEM markers are BUILT, never written literally: a literal `-----BEGIN … PRIVATE KEY-----`
    /// block in a source file is indistinguishable from a leaked key to the estate's secret scan
    /// (measured 2026-11-14 — it failed `main`'s scan on exactly these two lines).
    fn pem(marker: &str, body: &str) -> String {
        format!("-----BEGIN {marker}-----\n{body}\n-----END {marker}-----\n")
    }

    #[test]
    fn a_key_that_is_not_pkcs1_is_refused_with_a_clear_message() {
        let not_a_key = pem("PRIVATE KEY", "AAAA");
        let error = parse_private_key(not_a_key.as_bytes()).expect_err("not PKCS#1");
        assert!(error.contains("PKCS#1"), "{error}");
    }

    #[test]
    fn a_pem_without_a_body_is_refused() {
        for bad in [
            String::new(),
            pem("RSA PRIVATE KEY", ""),
            "no markers at all".to_owned(),
        ] {
            assert!(parse_private_key(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    /// A unique temp directory for one key-confinement test, removed on drop.
    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "coding-github-key-{tag}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create temp root");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_tenant_key_reference_reads_only_its_own_directory() {
        let root = TempRoot::new("confine");
        let a = root.path().join("tenant-a");
        let b = root.path().join("tenant-b");
        std::fs::create_dir_all(a.join("sub")).expect("tenant a dir");
        std::fs::create_dir_all(&b).expect("tenant b dir");
        std::fs::write(a.join("key.pem"), b"tenant-a-key").expect("write a key");
        std::fs::write(a.join("sub/other.pem"), b"nested").expect("nested key");
        std::fs::write(b.join("key.pem"), b"tenant-b-key").expect("write b key");
        std::fs::create_dir_all(a.join("dir.pem")).expect("a directory named like a key");

        assert_eq!(
            read_tenant_key_reference("tenant-a", "key.pem", Some(root.path())).unwrap(),
            b"tenant-a-key"
        );
        assert_eq!(
            read_tenant_key_reference("tenant-a", "file:sub/other.pem", Some(root.path())).unwrap(),
            b"nested"
        );

        for hostile in [
            "../tenant-b/key.pem",
            "sub/../../tenant-b/key.pem",
            "./key.pem",
            "/etc/passwd",
            "file:/etc/passwd",
            "",
        ] {
            let error = read_tenant_key_reference("tenant-a", hostile, Some(root.path()))
                .expect_err(hostile);
            assert!(error.contains("relative path"), "{hostile}: {error}");
        }
        let not_file = read_tenant_key_reference("tenant-a", "dir.pem", Some(root.path()))
            .expect_err("a directory is not a key file");
        assert!(not_file.contains("regular file"), "{not_file}");
        let unconfigured = read_tenant_key_reference("tenant-a", "key.pem", None)
            .expect_err("no configured root refuses file references");
        assert!(unconfigured.contains(TENANT_KEY_ROOT_ENV), "{unconfigured}");
        let bad_tenant = read_tenant_key_reference("../tenant-a", "key.pem", Some(root.path()))
            .expect_err("a tenant id with separators cannot name a directory");
        assert!(bad_tenant.contains("tenant id"), "{bad_tenant}");
    }

    #[cfg(unix)]
    #[test]
    fn a_tenant_key_symlink_cannot_escape_its_directory() {
        let root = TempRoot::new("symlink");
        let a = root.path().join("tenant-a");
        let b = root.path().join("tenant-b");
        std::fs::create_dir_all(&a).expect("tenant a dir");
        std::fs::create_dir_all(&b).expect("tenant b dir");
        std::fs::write(b.join("key.pem"), b"tenant-b-key").expect("write b key");
        std::os::unix::fs::symlink(b.join("key.pem"), a.join("escape.pem")).expect("symlink");
        let error = read_tenant_key_reference("tenant-a", "escape.pem", Some(root.path()))
            .expect_err("a symlink escape must be refused");
        assert!(
            error.contains("outside the tenant key directory"),
            "{error}"
        );
        let outside = TempRoot::new("outside");
        let outside_dir = outside.path().join("tenant-c");
        std::fs::create_dir_all(&outside_dir).expect("outside tenant dir");
        std::fs::write(outside_dir.join("key.pem"), b"outside").expect("outside key");
        std::os::unix::fs::symlink(&outside_dir, root.path().join("tenant-c"))
            .expect("tenant dir symlink");
        let escaped_dir = read_tenant_key_reference("tenant-c", "key.pem", Some(root.path()))
            .expect_err("a tenant directory symlink outside the root must be refused");
        assert!(escaped_dir.contains(TENANT_KEY_ROOT_ENV), "{escaped_dir}");
    }

    #[test]
    fn env_key_references_are_scoped_to_the_tenant() {
        assert_eq!(
            tenant_key_env_name("tenant-a"),
            "CODING_TENANT_GITHUB_KEY_74656E616E742D61"
        );
        assert_eq!(
            tenant_key_env_name("tenant_a"),
            "CODING_TENANT_GITHUB_KEY_74656E616E745F61"
        );
        assert_ne!(tenant_key_env_name("a-b"), tenant_key_env_name("a_b"));
        assert_ne!(tenant_key_env_name("acme"), tenant_key_env_name("Acme"));
        assert_ne!(tenant_key_env_name("a"), tenant_key_env_name("A"));
        let error =
            read_tenant_key_reference("tenant-a", "env:CODING_GITHUB_APP_PRIVATE_KEY_PATH", None)
                .expect_err("a deployment variable is not a tenant key reference");
        assert!(error.contains("not permitted"), "{error}");
        let own = format!("env:{}", tenant_key_env_name("tenant-a"));
        let unset = read_tenant_key_reference("tenant-a", &own, None)
            .expect_err("an unset tenant variable is refused");
        assert!(unset.contains("is not set"), "{unset}");
    }

    /// A token endpoint that names itself and the installation id, so a test can tell which
    /// identity minted.
    async fn token_stub(label: &'static str) -> String {
        async fn mint(
            axum::extract::State(label): axum::extract::State<&'static str>,
            axum::extract::Path(id): axum::extract::Path<String>,
        ) -> axum::Json<serde_json::Value> {
            axum::Json(serde_json::json!({"token": format!("{label}-{id}")}))
        }
        let app = axum::Router::new()
            .route(
                "/app/installations/{id}/access_tokens",
                axum::routing::post(mint),
            )
            .with_state(label);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let address = listener.local_addr().expect("stub address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{address}")
    }

    fn two_apps(primary: &str, public: &str) -> GitHubApp {
        GitHubApp::with_signer("2333879", "131797507", primary, |_| Ok(vec![1u8; 256]))
            .with_public_signer(&["conveyor-coding"], "5029921", "170529260", public, |_| {
                Ok(vec![1u8; 256])
            })
    }

    #[tokio::test]
    async fn a_sandbox_owner_routes_to_the_public_app() {
        let primary = token_stub("primary").await;
        let public = token_stub("public").await;
        let app = two_apps(&primary, &public);
        let (token, api) = app
            .token_and_api_for("conveyor-coding/mcp-demo-fixture")
            .await
            .expect("the public identity mints");
        assert_eq!(token, "public-170529260");
        assert_eq!(api, public);
        assert_eq!(
            app.api_base_for("Conveyor-Coding/mcp-demo-fixture"),
            public,
            "the owner match is case-insensitive"
        );
    }

    #[tokio::test]
    async fn a_platform_owner_keeps_the_primary_app() {
        let primary = token_stub("primary").await;
        let public = token_stub("public").await;
        let app = two_apps(&primary, &public);
        let (token, api) = app
            .token_and_api_for("nonagenticai/coding")
            .await
            .expect("the primary identity mints");
        assert_eq!(token, "primary-131797507");
        assert_eq!(api, primary);
        assert_eq!(app.api_base_for("nonagenticai/coding"), primary);
    }

    #[tokio::test]
    async fn a_user_token_serves_any_repository_without_an_app() {
        let app = GitHubApp::with_user_token_only("user-pat", "https://api.example");
        let (token, api) = app
            .token_and_api_for("NetCare-B-V/planningstool-videoafspraken")
            .await
            .expect("a user token needs no App mint");
        assert_eq!(token, "user-pat");
        assert_eq!(api, "https://api.example");
        assert_eq!(
            app.installation_token_for("NetCare-B-V/planningstool-videoafspraken")
                .await
                .expect("user token"),
            "user-pat"
        );
    }

    #[tokio::test]
    async fn a_user_token_is_preferred_over_a_configured_app() {
        let base = token_stub("primary").await;
        let app =
            GitHubApp::with_signer("1", "2", &base, |_| Ok(vec![1])).with_user_token("user-pat");
        let (token, api) = app
            .token_and_api_for("NetCare-B-V/planningstool-videoafspraken")
            .await
            .expect("user token");
        assert_eq!(token, "user-pat");
        assert_eq!(api, base);
    }

    #[test]
    fn a_token_only_configuration_is_valid_without_app_keys() {
        let app = GitHubApp::from_parts_full(
            (None, None, None),
            (None, None, None),
            None,
            Some("pat".to_owned()),
        )
        .expect("valid")
        .expect("configured");
        assert!(app.api_base().starts_with("https://"));
    }

    #[test]
    fn a_half_public_configuration_is_refused() {
        let partial = GitHubApp::from_parts_with_public(
            (None, None, None),
            (Some("5029921".to_owned()), None, None),
            Some("conveyor-coding"),
        );
        let Err(error) = partial else {
            panic!("a half public trio must be refused");
        };
        assert!(error.contains("set together"), "{error}");

        let owners_only = GitHubApp::from_parts_with_public(
            (None, None, None),
            (None, None, None),
            Some("conveyor-coding"),
        );
        let Err(error) = owners_only else {
            panic!("owners without an App must be refused");
        };
        assert!(error.contains("needs the primary App"), "{error}");

        assert!(
            GitHubApp::from_parts_with_public((None, None, None), (None, None, None), None)
                .ok()
                .flatten()
                .is_none()
        );
    }
}
