//! The worker's half of the dependency cache: who may read and write which archive.
//!
//! A run Pod starts with an empty target directory, so every job rebuilds every dependency. Even
//! when sccache answers all of them, cargo still starts one wrapper process and one download per
//! unit. The runner therefore keeps the *built dependencies* of a workspace as one archive (see
//! [`crate::runner::dependency_cache`]); this module decides where that archive lives.
//!
//! * **Tenant separation.** The Pod runs a tenant's code, so it never holds a bucket credential.
//!   The worker signs one GET and one PUT URL for exactly one object, whose key it derives from
//!   the claim's own tenant, source and kind. A Pod cannot name another tenant's object.
//! * **A bucket of its own.** The sccache credentials are inside the Pods, and other clients of the
//!   sccache bucket may write all of it. No prefix in that bucket is safe from them, so a
//!   configuration that names the sccache bucket is refused.
//! * **Ref separation.** The key also holds the git ref the code came from: what a job of one
//!   branch leaves behind is never restored by a job of another.
//! * **Concurrency.** One object holds one complete archive and an S3 PUT replaces it atomically:
//!   two jobs that save at the same time leave one of the two archives, never a mixture.
//! * **Bound.** [`DependencyCache::sweep`] removes archives past the retention age and the oldest
//!   archives of a tenant above its byte limit.
//!
//! Without configuration there is no cache, and no failure in here fails a job.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::cache_sts::{
    CacheSession, StsConfig, assume_role_with_policy, session_duration, session_policy_for,
};
use crate::domain::JobKind;
use crate::error::AppError;
use crate::sandbox::SCCACHE_BUCKET_ENV;
use crate::source_archive::sha256_hex;
use crate::store::JobClaim;
use crate::workspace_git::state::DEFAULT_BRANCH;

/// The bucket. Unset or empty disables the dependency cache; the sccache bucket is refused.
pub const BUCKET_ENV: &str = "CODING_DEPENDENCY_CACHE_BUCKET";
/// The S3 endpoint. Required with a bucket.
pub const ENDPOINT_ENV: &str = "CODING_DEPENDENCY_CACHE_ENDPOINT";
/// The signing region; `MinIO` accepts any.
pub const REGION_ENV: &str = "CODING_DEPENDENCY_CACHE_REGION";
/// The object prefix inside the bucket.
pub const KEY_PREFIX_ENV: &str = "CODING_DEPENDENCY_CACHE_KEY_PREFIX";
/// The worker's own credential, the only one that reaches the bucket. Never placed in a Pod.
pub const ACCESS_KEY_ENV: &str = "CODING_DEPENDENCY_CACHE_ACCESS_KEY";
/// The secret half of [`ACCESS_KEY_ENV`].
pub const SECRET_KEY_ENV: &str = "CODING_DEPENDENCY_CACHE_SECRET_KEY";
/// The largest compressed archive a runner may restore or save.
pub const MAX_ARCHIVE_BYTES_ENV: &str = "CODING_DEPENDENCY_CACHE_MAX_ARCHIVE_BYTES";
/// The most bytes one tenant keeps; the oldest archives go first.
pub const TENANT_MAX_BYTES_ENV: &str = "CODING_DEPENDENCY_CACHE_TENANT_MAX_BYTES";
/// The age after which an archive is removed.
pub const RETENTION_SECONDS_ENV: &str = "CODING_DEPENDENCY_CACHE_RETENTION_SECONDS";
/// The optional non-secret role ARN sent to `STS` `AssumeRole` for per-job sessions.
pub const STS_ROLE_ENV: &str = "CODING_DEPENDENCY_CACHE_STS_ROLE";

const DEFAULT_REGION: &str = "us-east-1";
const DEFAULT_KEY_PREFIX: &str = "deps/";
const DEFAULT_STS_ROLE: &str = "arn:aws:iam::000000000000:role/coding-dependency-cache";
const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 1536 * 1024 * 1024;
const DEFAULT_TENANT_MAX_BYTES: u64 = 10 * 1024 * 1024 * 1024;
const DEFAULT_RETENTION_SECONDS: u64 = 14 * 24 * 60 * 60;
/// How long a signed URL outlives the job's own timeout: the Pod's startup grace is not part of it.
const URL_SLACK_SECONDS: u64 = 1800;
/// Kept free between a signed URL's expiry and its session's expiry.
const URL_SESSION_MARGIN_SECONDS: u64 = 60;
/// The longest lifetime `SigV4` allows.
const MAX_URL_SECONDS: u64 = 7 * 24 * 60 * 60;
/// The lifetime of the URLs the sweep signs for itself.
const SWEEP_URL_SECONDS: u64 = 300;
/// How often the sweep runs.
pub const SWEEP_INTERVAL: Duration = Duration::from_hours(1);
/// A bucket listing is at most 1000 keys a page; this bounds a sweep against an endless one.
const MAX_LIST_PAGES: usize = 100;
/// Room the offer needs inside the Pod's bounded spec: two presigned URLs carrying a realistic
/// session token (a 694-character token, worst-case percent-encoded, keeps the offer under this)
/// plus the object byte limit. The exact offer size is checked again before it is returned.
const OFFER_SPEC_BYTES: usize = 8 * 1024;
/// Timeout for connecting to the storage `STS` endpoint.
const STS_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Total timeout for one storage `STS` `AssumeRole` call.
const STS_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Where the archives live and how much they may take.
#[derive(Clone, PartialEq, Eq)]
pub struct DependencyCache {
    scheme: &'static str,
    host: String,
    bucket: String,
    region: String,
    prefix: String,
    access_key: String,
    secret_key: String,
    /// Parent identity used only to mint per-job sessions; absent means no offers.
    sts: Option<StsConfig>,
    max_archive_bytes: u64,
    tenant_max_bytes: u64,
    retention: Duration,
}

/// The credential never reaches a log.
impl std::fmt::Debug for DependencyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DependencyCache")
            .field("host", &self.host)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

/// One stored archive, as the bucket listing names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredArchive {
    pub key: String,
    /// `YYYY-MM-DDTHH:MM:SS…`, always UTC, so it orders as text.
    pub last_modified: String,
    pub bytes: u64,
}

/// The process-wide cache. A configuration mistake is logged once and disables it: a cache must
/// never keep a worker from starting.
pub fn configured() -> Option<&'static DependencyCache> {
    static CONFIGURED: OnceLock<Option<DependencyCache>> = OnceLock::new();
    CONFIGURED
        .get_or_init(
            || match DependencyCache::from_lookup(|name| std::env::var(name).ok()) {
                Ok(Some(cache)) => {
                    if cache.sts.is_none() {
                        tracing::warn!(
                            "dependency cache: STS session configuration unavailable; jobs run uncached"
                        );
                    }
                    Some(cache)
                }
                Ok(None) => None,
                Err(reason) => {
                    tracing::error!(%reason, "dependency cache: disabled by its configuration");
                    None
                }
            },
        )
        .as_ref()
}

impl DependencyCache {
    /// Build the cache from a variable lookup; `Ok(None)` when no bucket is named.
    ///
    /// # Errors
    ///
    /// A message naming the variable that is missing or unusable, or saying that the bucket is the
    /// sccache bucket. It never carries a value.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let get = |name: &str| {
            lookup(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let required = |name: &str| get(name).ok_or_else(|| format!("{name} is not set"));
        let number = |name: &str, default: u64| match get(name) {
            None => Ok(default),
            Some(raw) => raw
                .parse::<u64>()
                .ok()
                .filter(|value| *value > 0)
                .ok_or_else(|| format!("{name} is not a positive integer")),
        };
        let Some(bucket) = get(BUCKET_ENV) else {
            return Ok(None);
        };
        // Endpoints are not compared: two spellings can name one server.
        if get(SCCACHE_BUCKET_ENV).is_some_and(|sccache| sccache.eq_ignore_ascii_case(&bucket)) {
            return Err(format!(
                "{BUCKET_ENV} names the bucket of {SCCACHE_BUCKET_ENV}, which credentials inside \
                 the run Pods can reach; the dependency cache needs a bucket of its own"
            ));
        }
        let endpoint = required(ENDPOINT_ENV)?;
        let (scheme, rest, default_port) = if let Some(rest) = endpoint.strip_prefix("https://") {
            ("https", rest, ":443")
        } else if let Some(rest) = endpoint.strip_prefix("http://") {
            ("http", rest, ":80")
        } else {
            return Err(format!("{ENDPOINT_ENV} is not an http(s) URL"));
        };
        // The signature covers the Host header, and an HTTP client omits the default port there.
        let host = rest.trim_end_matches('/');
        let host = host.strip_suffix(default_port).unwrap_or(host).to_owned();
        if host.is_empty() || host.contains(['/', '@', '?', '#']) {
            return Err(format!("{ENDPOINT_ENV} must be scheme, host and port only"));
        }
        let prefix = get(KEY_PREFIX_ENV).unwrap_or_else(|| DEFAULT_KEY_PREFIX.to_owned());
        let prefix = format!("{}/", prefix.trim_matches('/'));
        if prefix == "/" {
            return Err(format!("{KEY_PREFIX_ENV} must not be the bucket root"));
        }
        let region = get(REGION_ENV).unwrap_or_else(|| DEFAULT_REGION.to_owned());
        let access_key = required(ACCESS_KEY_ENV)?;
        let secret_key = required(SECRET_KEY_ENV)?;
        let role = get(STS_ROLE_ENV).unwrap_or_else(|| DEFAULT_STS_ROLE.to_owned());
        // STS shares the S3 origin. A malformed STS role or region leaves the cache configured
        // for its sweep but makes every offer fall back to uncached; it never fails startup.
        let sts = StsConfig::new(
            &format!("{scheme}://{host}"),
            &region,
            &role,
            &access_key,
            &secret_key,
        )
        .ok();
        Ok(Some(Self {
            scheme,
            host,
            bucket,
            region,
            prefix,
            access_key,
            secret_key,
            sts,
            max_archive_bytes: number(MAX_ARCHIVE_BYTES_ENV, DEFAULT_MAX_ARCHIVE_BYTES)?,
            tenant_max_bytes: number(TENANT_MAX_BYTES_ENV, DEFAULT_TENANT_MAX_BYTES)?,
            retention: Duration::from_secs(number(
                RETENTION_SECONDS_ENV,
                DEFAULT_RETENTION_SECONDS,
            )?),
        }))
    }

    /// The object key for one claim, or `None` when the job has no cacheable identity.
    ///
    /// The claim is the authenticated job row: neither the tenant nor the source identity can be
    /// chosen by the code that runs in the Pod. `workspace_ref` is what [`workspace_ref`] answered
    /// for a workspace source; without it such a job is not cached. A `command` claim is offered
    /// the cache like the four Rust kinds; the runner decides on the materialised tree whether
    /// the command is a Rust one (a single Rust tree or an argv starting with `cargo`).
    #[must_use]
    pub fn key_for(&self, claim: &JobClaim, workspace_ref: Option<&str>) -> Option<String> {
        if !matches!(
            claim.kind,
            JobKind::Build | JobKind::Test | JobKind::Check | JobKind::Lint | JobKind::Command
        ) {
            return None;
        }
        let profile = claim.input.get("profile").and_then(Value::as_str);
        if profile.is_some_and(|profile| profile != "rust") {
            return None;
        }
        let scope = source_scope(claim, workspace_ref)?;
        Some(format!(
            "{}v1/{}/{}/{}.tar.gz",
            self.prefix,
            sha256_hex(claim.tenant_id.as_bytes()),
            sha256_hex(scope.as_bytes()),
            claim.kind.as_str()
        ))
    }

    /// The offer placed in the runner spec: two session-signed URLs for this claim's one object.
    ///
    /// Each cache-eligible job mints two short-lived storage sessions from the worker-only
    /// parent identity: a read session that may only `GetObject` the exact object key and a
    /// write session that may only `PutObject` it. The GET URL is signed with the read session
    /// and the PUT URL with the write session, so the Pod holds URLs for one object and no
    /// credential. Any `STS` failure, timeout or absent STS configuration logs a non-secret
    /// warning and returns `None`: the job runs uncached and its verdict is unaffected.
    ///
    /// `spec_bytes` is the size of the spec so far. A spec near its cap goes without a cache
    /// rather than being refused because of one.
    #[allow(clippy::too_many_lines)] // reason: one session-minting and offer fallback flow.
    pub async fn offer(
        &self,
        claim: &JobClaim,
        workspace_ref: Option<&str>,
        spec_bytes: usize,
    ) -> Option<Value> {
        if spec_bytes.saturating_add(OFFER_SPEC_BYTES) > crate::sandbox::MAX_SPEC_BYTES {
            return None;
        }
        let key = self.key_for(claim, workspace_ref)?;
        let Some(sts) = self.sts.as_ref() else {
            tracing::warn!(
                job_id = %claim.id,
                "dependency cache: no STS configuration; job runs uncached"
            );
            return None;
        };
        let deadline = u64::try_from(claim.timeout_seconds).unwrap_or(0);
        let Some(session_seconds) = session_duration(Some(deadline)) else {
            tracing::warn!(
                job_id = %claim.id,
                "dependency cache: job deadline exceeds the session ceiling; job runs uncached"
            );
            return None;
        };
        let read_policy = match session_policy_for(&self.bucket, std::slice::from_ref(&key), &[]) {
            Ok(policy) => policy,
            Err(reason) => {
                tracing::warn!(
                    job_id = %claim.id,
                    reason = %reason,
                    "dependency cache: read session policy unavailable; job runs uncached"
                );
                return None;
            }
        };
        let write_policy = match session_policy_for(&self.bucket, &[], std::slice::from_ref(&key)) {
            Ok(policy) => policy,
            Err(reason) => {
                tracing::warn!(
                    job_id = %claim.id,
                    reason = %reason,
                    "dependency cache: write session policy unavailable; job runs uncached"
                );
                return None;
            }
        };
        let client = match sts_client() {
            Ok(client) => client,
            Err(reason) => {
                tracing::warn!(
                    job_id = %claim.id,
                    reason = %reason,
                    "dependency cache: STS client unavailable; job runs uncached"
                );
                return None;
            }
        };
        let read_session =
            match assume_role_with_policy(client, sts, &read_policy, session_seconds).await {
                Ok(session) => session,
                Err(reason) => {
                    tracing::warn!(
                        job_id = %claim.id,
                        reason = %reason,
                        "dependency cache: read session unavailable; job runs uncached"
                    );
                    return None;
                }
            };
        let write_session =
            match assume_role_with_policy(client, sts, &write_policy, session_seconds).await {
                Ok(session) => session,
                Err(reason) => {
                    tracing::warn!(
                        job_id = %claim.id,
                        reason = %reason,
                        "dependency cache: write session unavailable; job runs uncached"
                    );
                    return None;
                }
            };
        let now = unix_now();
        let lifetime = offer_url_lifetime(deadline, session_seconds);
        if lifetime == 0 {
            tracing::warn!(
                job_id = %claim.id,
                "dependency cache: no URL lifetime left inside the session; job runs uncached"
            );
            return None;
        }
        let offer = json!({
            "get_url": self.presign_with(
                "GET",
                Some(&key),
                &[],
                lifetime,
                now,
                Some(&read_session)
            ),
            "put_url": self.presign_with(
                "PUT",
                Some(&key),
                &[],
                lifetime,
                now,
                Some(&write_session)
            ),
            "max_bytes": self.max_archive_bytes,
        });
        let offer_bytes = serde_json::to_string(&offer).map_or(usize::MAX, |text| text.len());
        if spec_bytes.saturating_add(offer_bytes) > crate::sandbox::MAX_SPEC_BYTES {
            tracing::warn!(
                job_id = %claim.id,
                "dependency cache: offer would exceed the job spec limit; job runs uncached"
            );
            return None;
        }
        Some(offer)
    }

    /// Sign one request into its URL (AWS Signature Version 4, query form, unsigned payload).
    fn presign(
        &self,
        method: &str,
        key: Option<&str>,
        extra: &[(&str, &str)],
        lifetime: u64,
        now: u64,
    ) -> String {
        self.presign_with(method, key, extra, lifetime, now, None)
    }

    /// Sign one request into its URL with the parent credential, or with a session credential
    /// when one is given (its session token joins the canonical query).
    fn presign_with(
        &self,
        method: &str,
        key: Option<&str>,
        extra: &[(&str, &str)],
        lifetime: u64,
        now: u64,
        session: Option<&CacheSession>,
    ) -> String {
        let path = match key {
            Some(key) => format!("/{}/{}", encode(&self.bucket, false), encode(key, true)),
            None => format!("/{}", encode(&self.bucket, false)),
        };
        let (access_key, secret_key, session_token) = match session {
            Some(session) => (
                session.access_key(),
                session.secret_key(),
                Some(session.session_token()),
            ),
            None => (self.access_key.as_str(), self.secret_key.as_str(), None),
        };
        let signer = Signer {
            access_key,
            secret_key,
            region: &self.region,
            session_token,
        };
        let query = signer.query(method, &self.host, &path, extra, lifetime, now);
        format!("{}://{}{path}?{query}", self.scheme, self.host)
    }

    /// Remove what is too old or too much. Returns how many archives were deleted.
    ///
    /// # Errors
    ///
    /// A message without a URL (a signed URL is a credential) when the bucket cannot be listed
    /// or an archive cannot be deleted.
    pub async fn sweep(&self) -> Result<usize, String> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|error| error.without_url().to_string())?;
        let mut archives = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..MAX_LIST_PAGES {
            let mut query = vec![("list-type", "2"), ("prefix", self.prefix.as_str())];
            if let Some(token) = token.as_deref() {
                query.push(("continuation-token", token));
            }
            let url = self.presign("GET", None, &query, SWEEP_URL_SECONDS, unix_now());
            let body = answer(client.get(url)).await?;
            let (page, next) = parse_listing(&body);
            archives.extend(page);
            token = next;
            if token.is_none() {
                break;
            }
        }
        let cutoff = timestamp(unix_now().saturating_sub(self.retention.as_secs()));
        let mut deleted = 0;
        for key in surplus(&self.prefix, archives, &cutoff, self.tenant_max_bytes) {
            let url = self.presign("DELETE", Some(&key), &[], SWEEP_URL_SECONDS, unix_now());
            answer(client.delete(url)).await?;
            deleted += 1;
        }
        Ok(deleted)
    }
}

/// How long a signed URL may live: the job deadline plus the startup slack, capped by the
/// longest `SigV4` allows and by the session's remaining lifetime minus a small margin so a
/// URL never outlives the session that signed it.
fn offer_url_lifetime(deadline_seconds: u64, session_seconds: u64) -> u64 {
    let wanted = deadline_seconds
        .saturating_add(URL_SLACK_SECONDS)
        .min(MAX_URL_SECONDS);
    let ceiling = session_seconds.saturating_sub(URL_SESSION_MARGIN_SECONDS);
    wanted.min(ceiling)
}

/// The worker's shared `STS` HTTP client: no redirects, bounded connect and total time so a
/// stalled `STS` endpoint cannot hold a job worker for long.
fn sts_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .connect_timeout(STS_CONNECT_TIMEOUT)
                .timeout(STS_REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|error| error.without_url().to_string())
        })
        .as_ref()
        .map_err(ToString::to_string)
}

/// Sweep now and then every [`SWEEP_INTERVAL`]. Returns at once when no cache is configured.
pub async fn sweep_loop() {
    let Some(cache) = configured() else { return };
    let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        match cache.sweep().await {
            Ok(0) => {}
            Ok(count) => tracing::info!(count, "dependency cache: removed old archives"),
            Err(error) => tracing::warn!(%error, "dependency cache: sweep failed"),
        }
    }
}

/// Send one request and return its body, or a message without the URL.
async fn answer(request: reqwest::RequestBuilder) -> Result<String, String> {
    let response = request
        .send()
        .await
        .map_err(|error| error.without_url().to_string())?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("the bucket answered {status}"));
    }
    response
        .text()
        .await
        .map_err(|error| error.without_url().to_string())
}

/// What a job's dependencies belong to: its workspace or repository, at one ref.
///
/// The ref is in the key so that the code of one branch cannot influence a later job of another.
/// Letting only the default branch write would need that branch's name from GitHub for every job,
/// and would leave a workspace on any other branch cold for ever; this way the second job of
/// every branch is warm.
///
/// An upload or inline tree names no ref the service can check, so it is not cached. A job with
/// several named sources builds several target directories; it is not cached either.
fn source_scope(claim: &JobClaim, workspace_ref: Option<&str>) -> Option<String> {
    let has_sources = claim
        .input
        .get("sources")
        .and_then(Value::as_array)
        .is_some_and(|sources| !sources.is_empty());
    if has_sources {
        return None;
    }
    let source = claim.input.get("source")?;
    let text = |key: &str| source.get(key).and_then(Value::as_str);
    // JSON, so that no spelling of one part can run into the next.
    match text("kind")? {
        "workspace" => Some(json!(["workspace", text("id")?, workspace_ref?]).to_string()),
        "git" => {
            let url = text("url")?.trim().trim_end_matches('/');
            let url = url.strip_suffix(".git").unwrap_or(url);
            let git_ref = text("ref").unwrap_or(DEFAULT_BRANCH);
            Some(json!(["git", url, git_ref]).to_string())
        }
        _ => None,
    }
}

/// The ref of workspace `w` in one text: its branch (`$3` when it has none) and its git bases.
pub(crate) const WORKSPACE_REF_SQL: &str = "jsonb_build_array(
    COALESCE((SELECT g.current_branch FROM workspace_git_state g WHERE g.workspace_id = w.id),
             $3::text),
    (SELECT jsonb_agg(jsonb_build_array(b.repo, b.root, b.git_ref)
                      ORDER BY b.created_at, b.repo, b.root)
     FROM workspace_bases b WHERE b.workspace_id = w.id)
)::text";

/// The ref a workspace's tree stands for: its current branch, and the repositories and refs its
/// files were imported from, the latest last.
///
/// The branch alone is not enough: switching it does not change the files, and a fetch of another
/// ref into the same branch does. The order matters: a workspace that imported a fork and then its
/// own repository again must not get the archive the fork's code could write.
///
/// `prepared` is the `{id, revision}` list of the trees the worker packed for this job. When the
/// workspace has moved past that revision, its ref now may not be the ref of the packed tree: then
/// this is the one recorded when the job was submitted, or `None`. Also `None` for any other
/// source.
///
/// # Errors
///
/// `AppError::Database` on a query failure.
pub async fn workspace_ref(
    pool: &PgPool,
    claim: &JobClaim,
    prepared: &[Value],
) -> Result<Option<String>, AppError> {
    let source = &claim.input["source"];
    if source["kind"] != "workspace" {
        return Ok(None);
    }
    let Some(id) = source["id"].as_str() else {
        return Ok(None);
    };
    let Some(revision) = prepared
        .iter()
        .find(|workspace| workspace["id"] == id)
        .and_then(|workspace| workspace["revision"].as_i64())
    else {
        return Ok(None);
    };
    let sql = format!(
        r"
        SELECT COALESCE(
            (SELECT {WORKSPACE_REF_SQL} FROM workspaces w
             WHERE w.tenant_id = $1 AND w.id = $2::uuid AND w.revision = $4),
            (SELECT j.workspace_ref FROM jobs j
             WHERE j.tenant_id = $1 AND j.id = $5::uuid
               AND (j.workspace_revisions ->> $2::text)::bigint = $4)
        )
        "
    );
    let found: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(&claim.tenant_id)
        .bind(id)
        .bind(DEFAULT_BRANCH)
        .bind(revision)
        .bind(&claim.id)
        .fetch_one(pool)
        .await?;
    Ok(found)
}

/// The keys to delete: everything last written before `cutoff`, then each tenant's oldest
/// archives until the rest fits `tenant_max_bytes`.
#[must_use]
pub fn surplus(
    prefix: &str,
    archives: Vec<StoredArchive>,
    cutoff: &str,
    tenant_max_bytes: u64,
) -> Vec<String> {
    let mut tenants: BTreeMap<String, Vec<StoredArchive>> = BTreeMap::new();
    for archive in archives {
        // `<prefix><version>/<tenant>/…`. Anything else is not ours to delete.
        let Some(rest) = archive.key.strip_prefix(prefix) else {
            continue;
        };
        let Some(tenant) = rest.split('/').nth(1).map(str::to_owned) else {
            continue;
        };
        tenants.entry(tenant).or_default().push(archive);
    }
    let mut out = Vec::new();
    for archives in tenants.values_mut() {
        archives.sort_by(|a, b| b.last_modified.cmp(&a.last_modified));
        let mut kept = 0u64;
        for archive in archives.iter() {
            let total = kept.saturating_add(archive.bytes);
            if archive.last_modified.as_str() < cutoff || total > tenant_max_bytes {
                out.push(archive.key.clone());
            } else {
                kept = total;
            }
        }
    }
    out
}

/// Read one `ListObjectsV2` page: its archives and the token of the next page.
///
/// The keys are ours (hex and fixed names), so no XML entity can occur in them. The token is the
/// server's own and is unescaped.
fn parse_listing(body: &str) -> (Vec<StoredArchive>, Option<String>) {
    let archives = body
        .split("<Contents>")
        .skip(1)
        .filter_map(|entry| {
            let entry = entry.split("</Contents>").next()?;
            Some(StoredArchive {
                key: element(entry, "Key")?.to_owned(),
                last_modified: element(entry, "LastModified")?.to_owned(),
                bytes: element(entry, "Size")?.parse().ok()?,
            })
        })
        .collect();
    let next = element(body, "NextContinuationToken").map(|token| {
        token
            .replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&")
    });
    (archives, next)
}

/// The text of the first `<name>` element.
fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let (_, rest) = xml.split_once(&format!("<{name}>"))?;
    let (text, _) = rest.split_once(&format!("</{name}>"))?;
    Some(text)
}

/// The credential and region one signature is made with. A session credential also carries its
/// session token into the canonical query as `X-Amz-Security-Token`.
struct Signer<'a> {
    access_key: &'a str,
    secret_key: &'a str,
    region: &'a str,
    session_token: Option<&'a str>,
}

impl Signer<'_> {
    /// The complete signed query string for one request.
    fn query(
        &self,
        method: &str,
        host: &str,
        path: &str,
        extra: &[(&str, &str)],
        lifetime: u64,
        now: u64,
    ) -> String {
        let iso = timestamp(now);
        let stamp: String = iso.chars().filter(|c| !matches!(c, '-' | ':')).collect();
        let day = &stamp[..8];
        let scope = format!("{day}/{}/s3/aws4_request", self.region);
        let credential = format!("{}/{scope}", self.access_key);
        let lifetime = lifetime.to_string();
        let mut pairs: Vec<(String, String)> = [
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
            ("X-Amz-Credential", credential.as_str()),
            ("X-Amz-Date", stamp.as_str()),
            ("X-Amz-Expires", lifetime.as_str()),
            ("X-Amz-SignedHeaders", "host"),
        ]
        .iter()
        .chain(extra)
        .map(|(name, value)| (encode(name, false), encode(value, false)))
        .collect();
        if let Some(token) = self.session_token {
            pairs.push((encode("X-Amz-Security-Token", false), encode(token, false)));
        }
        pairs.sort();
        let query = pairs
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("&");
        let request = format!("{method}\n{path}\n{query}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD");
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
            sha256_hex(request.as_bytes())
        );
        let mut key = format!("AWS4{}", self.secret_key).into_bytes();
        for part in [day, self.region, "s3", "aws4_request"] {
            key = hmac_sha256(&key, part.as_bytes());
        }
        let mut signature = String::with_capacity(64);
        for byte in hmac_sha256(&key, to_sign.as_bytes()) {
            let _ = write!(signature, "{byte:02x}");
        }
        format!("{query}&X-Amz-Signature={signature}")
    }
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&key, message).as_ref().to_vec()
}

/// RFC 3986 percent-encoding as `SigV4` wants it; `keep_slash` for an object path.
fn encode(text: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~')
            || (keep_slash && byte == b'/')
        {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// `YYYY-MM-DDTHH:MM:SSZ` for a unix time (Howard Hinnant's `civil_from_days`).
fn timestamp(unix: u64) -> String {
    let (days, seconds) = (unix / 86_400, unix % 86_400);
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600,
        seconds % 3600 / 60,
        seconds % 60
    )
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Body;
    use axum::extract::State;
    use axum::http::{Request, StatusCode};
    use axum::response::Response;

    use super::*;
    use crate::store::LeaseOwner;

    fn lookup(name: &str) -> Option<String> {
        match name {
            BUCKET_ENV => Some("cache".to_owned()),
            ENDPOINT_ENV => Some("http://127.0.0.1:9000/".to_owned()),
            ACCESS_KEY_ENV => Some("worker".to_owned()),
            SECRET_KEY_ENV => Some("not-a-secret".to_owned()),
            _ => None,
        }
    }

    fn cache() -> DependencyCache {
        DependencyCache::from_lookup(lookup)
            .expect("valid")
            .expect("enabled")
    }

    fn claim(tenant: &str, kind: JobKind, input: Value) -> JobClaim {
        JobClaim {
            id: "job-1".to_owned(),
            tenant_id: tenant.to_owned(),
            kind,
            workspace_id: None,
            input,
            timeout_seconds: 900,
            attempts: 1,
            shutdowns: 0,
            tier: crate::job_tier::JobTier::Heavy,
            escalated: false,
            lease_owner: LeaseOwner::new("worker/1"),
        }
    }

    fn workspace(id: &str) -> Value {
        json!({"source": {"kind": "workspace", "id": id}})
    }

    #[test]
    fn a_missing_bucket_disables_and_a_half_configuration_is_named() {
        assert_eq!(DependencyCache::from_lookup(|_| None), Ok(None));
        let error = DependencyCache::from_lookup(|name| {
            (name != SECRET_KEY_ENV).then(|| lookup(name)).flatten()
        })
        .expect_err("a secret is required");
        assert!(error.contains(SECRET_KEY_ENV), "{error}");
        let root = DependencyCache::from_lookup(|name| {
            if name == KEY_PREFIX_ENV {
                Some("/".to_owned())
            } else {
                lookup(name)
            }
        });
        assert!(root.is_err(), "the sweep must never own a whole bucket");
    }

    #[test]
    fn the_sccache_bucket_is_refused_whatever_the_prefix() {
        let with = |sccache: &'static str, prefix: &'static str| {
            DependencyCache::from_lookup(move |name| match name {
                SCCACHE_BUCKET_ENV => Some(sccache.to_owned()),
                KEY_PREFIX_ENV => Some(prefix.to_owned()),
                other => lookup(other),
            })
        };
        for prefix in ["deps/", "coding/deps/", "elsewhere/"] {
            for bucket in ["cache", " cache ", "Cache"] {
                let error = with(bucket, prefix).expect_err("a shared bucket is refused");
                assert!(error.contains(SCCACHE_BUCKET_ENV), "{error}");
            }
            assert!(matches!(with("compiler-cache", prefix), Ok(Some(_))));
        }
    }

    #[test]
    fn debug_output_never_shows_the_credential() {
        assert!(!format!("{:?}", cache()).contains("not-a-secret"));
    }

    /// The worked example of the AWS documentation ("Authenticating Requests: Using Query
    /// Parameters"), so the signature is checked against something this code did not produce.
    #[test]
    fn the_signature_matches_the_published_example() {
        let secret = ["wJalrXUtnFEMI", "K7MDENG", "bPxRfiCYEXAMPLEKEY"].join("/");
        let signer = Signer {
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: &secret,
            region: "us-east-1",
            session_token: None,
        };
        let query = signer.query(
            "GET",
            "examplebucket.s3.amazonaws.com",
            "/test.txt",
            &[],
            86_400,
            1_369_353_600,
        );
        assert!(
            query.ends_with(
                "X-Amz-Signature=\
                 aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
            ),
            "{query}"
        );
    }

    #[test]
    fn timestamps_are_calendar_correct() {
        assert_eq!(timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(timestamp(1_369_353_600), "2013-05-24T00:00:00Z");
        assert_eq!(timestamp(1_709_251_199), "2024-02-29T23:59:59Z");
    }

    #[test]
    fn keys_separate_tenants_workspaces_and_kinds() {
        let cache = cache();
        let key = |tenant: &str, kind, id: &str| {
            cache.key_for(&claim(tenant, kind, workspace(id)), Some("main"))
        };
        let base = key("a", JobKind::Lint, "w1").expect("cacheable");
        assert!(base.starts_with("deps/v1/"), "{base}");
        assert_eq!(key("a", JobKind::Lint, "w1"), Some(base.clone()));
        assert_ne!(key("b", JobKind::Lint, "w1"), Some(base.clone()));
        assert_ne!(key("a", JobKind::Lint, "w2"), Some(base.clone()));
        assert_ne!(key("a", JobKind::Test, "w1"), Some(base));
        // A tenant id is hashed, so it cannot walk to another tenant's path.
        let hostile = key("../b", JobKind::Lint, "w1").expect("cacheable");
        assert!(!hostile.contains(".."), "{hostile}");
    }

    /// A Rust `command` job gets an archive of its own; any other command claim does not.
    #[test]
    fn a_rust_command_is_cacheable_and_other_commands_are_not() {
        let cache = cache();
        let command = |input: Value| claim("a", JobKind::Command, input);
        let workspace_command = |profile: Option<&str>| {
            let mut input = json!({
                "source": {"kind": "workspace", "id": "w1"},
                "command": {"argv": ["cargo", "check", "--locked"]},
            });
            if let Some(profile) = profile {
                input["profile"] = json!(profile);
            }
            cache.key_for(&command(input), Some("main"))
        };
        let default_profile =
            workspace_command(None).expect("a default-profile Rust command is cached");
        assert_eq!(
            workspace_command(Some("rust")),
            Some(default_profile.clone())
        );
        assert!(
            default_profile.ends_with("/command.tar.gz"),
            "{default_profile}"
        );
        assert_ne!(
            workspace_command(Some("rust")),
            cache.key_for(&claim("a", JobKind::Test, workspace("w1")), Some("main")),
            "a command archive never shares an object with a test archive"
        );
        assert_eq!(
            workspace_command(Some("python")),
            None,
            "a non-Rust profile is not cached"
        );
        let git = || {
            command(json!({
                "source": {"kind": "git", "url": "https://example.com/o/r", "ref": "main"},
                "command": {"argv": ["cargo", "check"]},
            }))
        };
        assert!(
            cache.key_for(&git(), None).is_some(),
            "a git-sourced Rust command is cached"
        );
        let mut from_git = git();
        from_git.input["profile"] = json!("python");
        assert_eq!(
            cache.key_for(&from_git, None),
            None,
            "a non-Rust git command"
        );

        for input in [
            json!({"source": {"kind": "upload", "id": "u"}, "command": {"argv": ["cargo", "check"]}}),
            json!({"source": {"kind": "inline", "files": []}, "command": {"argv": ["cargo", "check"]}}),
            json!({
                "sources": [{"name": "x", "source": {"kind": "workspace", "id": "w1"}}],
                "command": {"argv": ["cargo", "check"]},
            }),
        ] {
            assert_eq!(
                cache.key_for(&command(input.clone()), Some("main")),
                None,
                "{input:?}"
            );
        }
    }

    #[test]
    fn a_branch_never_shares_an_archive_with_another() {
        let cache = cache();
        let from_workspace = claim("a", JobKind::Lint, workspace("w1"));
        let main = cache.key_for(&from_workspace, Some("main"));
        assert!(main.is_some());
        assert_eq!(main, cache.key_for(&from_workspace, Some("main")));
        assert_ne!(main, cache.key_for(&from_workspace, Some("feature")));
        // An unknown ref is a job without a cache, never a shared one.
        assert_eq!(cache.key_for(&from_workspace, None), None);

        let git = |git_ref: Option<&str>| {
            let mut source = json!({"kind": "git", "url": "https://example.com/o/r"});
            if let Some(git_ref) = git_ref {
                source["ref"] = json!(git_ref);
            }
            cache.key_for(&claim("a", JobKind::Lint, json!({"source": source})), None)
        };
        assert!(git(Some("main")).is_some());
        assert_eq!(git(None), git(Some("main")));
        assert_ne!(git(Some("feature")), git(Some("main")));
    }

    #[test]
    fn a_job_without_a_lasting_identity_gets_no_cache() {
        let cache = cache();
        let none = [
            claim(
                "a",
                JobKind::Lint,
                json!({"source": {"kind": "upload", "id": "u"}}),
            ),
            claim("a", JobKind::Analyze, workspace("w1")),
            claim(
                "a",
                JobKind::Lint,
                json!({"profile": "python", "source": {"kind": "workspace", "id": "w1"}}),
            ),
            claim(
                "a",
                JobKind::Lint,
                json!({"sources": [{"name": "x", "source": {"kind": "workspace", "id": "w1"}}]}),
            ),
        ];
        for claim in none {
            assert_eq!(
                cache.key_for(&claim, Some("main")),
                None,
                "{:?}",
                claim.input
            );
        }
        // An upload that only claims to belong to a workspace carries files nobody checked.
        let mut upload = claim(
            "a",
            JobKind::Lint,
            json!({"source": {"kind": "upload", "id": "u"}}),
        );
        upload.workspace_id = Some("w1".to_owned());
        assert_eq!(cache.key_for(&upload, Some("main")), None);
        let git = |url: &str| {
            let input = json!({"source": {"kind": "git", "url": url}});
            cache.key_for(&claim("a", JobKind::Lint, input), None)
        };
        assert!(git("https://example.com/o/r").is_some());
        assert_eq!(
            git("https://example.com/o/r.git"),
            git("https://example.com/o/r/")
        );
    }

    #[derive(Clone, Debug)]
    struct RecordedSts {
        method: String,
        uri: String,
        headers: Vec<(String, String)>,
        body: String,
    }

    #[derive(Clone)]
    struct DepsStubState {
        status: u16,
        read_response: String,
        write_response: String,
        list_body: String,
        requests: Arc<Mutex<Vec<RecordedSts>>>,
    }

    async fn deps_stub_handler(
        State(state): State<DepsStubState>,
        request: Request<Body>,
    ) -> Response {
        let method = request.method().as_str().to_owned();
        let uri = request.uri().to_string();
        let headers = request
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    value.to_str().unwrap_or_default().to_owned(),
                )
            })
            .collect();
        let bytes = axum::body::to_bytes(request.into_body(), 1_048_576)
            .await
            .unwrap_or_default();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        state
            .requests
            .lock()
            .expect("requests lock")
            .push(RecordedSts {
                method: method.clone(),
                uri,
                headers,
                body: body.clone(),
            });
        let (status, text) = if method == "GET" {
            (200, state.list_body.clone())
        } else if method == "DELETE" {
            (200, String::new())
        } else if body.contains("%3AGetObject") {
            (state.status, state.read_response.clone())
        } else {
            (state.status, state.write_response.clone())
        };
        let mut response = Response::new(Body::from(text));
        *response.status_mut() =
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        response
    }

    async fn deps_stub(
        status: u16,
        read_response: String,
        write_response: String,
        list_body: String,
    ) -> (String, Arc<Mutex<Vec<RecordedSts>>>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind storage stub");
        let address = listener.local_addr().expect("storage stub address");
        let app = Router::new()
            .fallback(deps_stub_handler)
            .with_state(DepsStubState {
                status,
                read_response,
                write_response,
                list_body,
                requests: requests.clone(),
            });
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{address}"), requests)
    }

    fn session_xml(access_key: &str, secret_key: &str, session_token: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
             <AssumeRoleResult><Credentials>\
             <AccessKeyId>{access_key}</AccessKeyId>\
             <SecretAccessKey>{secret_key}</SecretAccessKey>\
             <Expiration>2027-01-01T01:00:00Z</Expiration>\
             <SessionToken>{session_token}</SessionToken>\
             </Credentials></AssumeRoleResult>\
             </AssumeRoleResponse>"
        )
    }

    async fn ok_sts() -> (String, Arc<Mutex<Vec<RecordedSts>>>) {
        deps_stub(
            200,
            session_xml("read-access", "read-secret-sentinel", "read-token-sentinel"),
            session_xml(
                "write-access",
                "write-secret-sentinel",
                "write-token-sentinel",
            ),
            "<ListBucketResult></ListBucketResult>".to_owned(),
        )
        .await
    }

    fn cache_with(endpoint: &str) -> DependencyCache {
        DependencyCache::from_lookup(|name| match name {
            BUCKET_ENV => Some("cache".to_owned()),
            ENDPOINT_ENV => Some(endpoint.to_owned()),
            ACCESS_KEY_ENV => Some("worker".to_owned()),
            SECRET_KEY_ENV => Some("not-a-secret-sentinel".to_owned()),
            _ => None,
        })
        .expect("valid")
        .expect("enabled")
    }

    #[tokio::test]
    async fn the_offer_names_one_object_and_never_the_secret() {
        let (endpoint, requests) = ok_sts().await;
        let cache = cache_with(&endpoint);
        let job = claim("a", JobKind::Lint, workspace("w1"));
        let key = cache.key_for(&job, Some("main")).expect("cacheable");
        let offer = cache.offer(&job, Some("main"), 0).await.expect("offered");
        let get_url = offer["get_url"].as_str().expect("get url");
        let put_url = offer["put_url"].as_str().expect("put url");
        for url in [get_url, put_url] {
            assert!(
                url.starts_with(&format!("{endpoint}/cache/{key}?")),
                "{url}"
            );
            // timeout 900 -> session 1800 -> URL lifetime 1800 - 60 margin.
            assert!(url.contains("X-Amz-Expires=1740"), "{url}");
            assert!(!url.contains("not-a-secret-sentinel"), "{url}");
            assert!(!url.contains("read-secret-sentinel"), "{url}");
            assert!(!url.contains("write-secret-sentinel"), "{url}");
            let parsed = reqwest::Url::parse(url).expect("url");
            assert_eq!(parsed.path(), format!("/cache/{key}"));
        }
        assert!(get_url.contains("X-Amz-Security-Token=read-token-sentinel"));
        assert!(get_url.contains("X-Amz-Credential=read-access%2F"));
        assert!(put_url.contains("X-Amz-Security-Token=write-token-sentinel"));
        assert!(put_url.contains("X-Amz-Credential=write-access%2F"));
        assert_ne!(get_url, put_url);
        assert_eq!(offer["max_bytes"].as_u64(), Some(DEFAULT_MAX_ARCHIVE_BYTES));
        let offer_text = serde_json::to_string(&offer).expect("offer json");
        assert!(
            offer_text.len() <= OFFER_SPEC_BYTES,
            "offer is {} bytes",
            offer_text.len()
        );

        let recorded = requests.lock().expect("requests").clone();
        assert_eq!(recorded.len(), 2, "one read and one write STS call");
        for request in &recorded {
            let header = |name: &str| {
                request
                    .headers
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value.as_str())
            };
            assert_eq!(
                header("content-type"),
                Some("application/x-www-form-urlencoded")
            );
            let authorization = header("authorization").expect("authorization header");
            assert!(
                authorization.starts_with("AWS4-HMAC-SHA256 Credential=worker/"),
                "STS is signed with the parent identity: {authorization}"
            );
            assert!(!authorization.contains("not-a-secret-sentinel"));
            assert!(!authorization.contains("read-access"));
            assert!(!authorization.contains("write-access"));
        }
        assert!(
            recorded[0].body.contains("%22s3%3AGetObject%22"),
            "read session grants GetObject only"
        );
        assert!(!recorded[0].body.contains("%22s3%3APutObject%22"));
        assert!(!recorded[0].body.contains("x-amz-copy-source"));
        assert!(
            recorded[1].body.contains("%22s3%3APutObject%22"),
            "write session grants PutObject"
        );
        assert!(recorded[1].body.contains("s3%3Ax-amz-copy-source"));
        assert!(!recorded[1].body.contains("%22s3%3AGetObject%22"));

        // A spec near its cap is sent without a cache instead of being refused, before STS runs.
        assert_eq!(
            cache
                .offer(&job, Some("main"), crate::sandbox::MAX_SPEC_BYTES)
                .await,
            None
        );
        assert_eq!(requests.lock().expect("requests").len(), 2);
    }

    /// @verify=R3.2: the session token joins the canonical query and is covered by the signature
    /// (fixed reference vector computed independently of this implementation).
    #[test]
    #[allow(clippy::duration_suboptimal_units)] // reason: epoch-seconds test vector for a known date.
    fn presigned_urls_carry_the_session_token() {
        let now = 1_798_761_600;
        let signer = Signer {
            access_key: "ASIAEXAMPLEKEY",
            secret_key: "test-session-secret-key",
            region: "us-east-1",
            session_token: Some("session+token/value="),
        };
        let query = signer.query(
            "GET",
            "storage.example:9000",
            "/bucket/deps/v1/abc/lint.tar.gz",
            &[],
            900,
            now,
        );
        assert!(
            query.contains("X-Amz-Security-Token=session%2Btoken%2Fvalue%3D"),
            "{query}"
        );
        let token_pos = query.find("X-Amz-Security-Token=").expect("token position");
        let signed_headers_pos = query
            .find("X-Amz-SignedHeaders=")
            .expect("signed headers position");
        assert!(
            token_pos < signed_headers_pos,
            "query parameters are sorted: {query}"
        );
        assert!(
            query.ends_with(
                "X-Amz-Signature=\
                 ba520231f2f6b82560215fc001f9c0382bcbdea83d8239f99f46b5fb253b7006"
            ),
            "{query}"
        );

        let without = Signer {
            access_key: "ASIAEXAMPLEKEY",
            secret_key: "test-session-secret-key",
            region: "us-east-1",
            session_token: None,
        }
        .query(
            "GET",
            "storage.example:9000",
            "/bucket/deps/v1/abc/lint.tar.gz",
            &[],
            900,
            now,
        );
        assert!(!without.contains("X-Amz-Security-Token"));
        assert!(
            without.ends_with(
                "X-Amz-Signature=\
                 17463d84ecdd3f2e1c2b42e6aeaf744f02d7da39755d5ccaa3760be9b800a523"
            ),
            "{without}"
        );
        assert_ne!(query, without);
    }

    /// @verify=R3.2: a presigned URL never outlives its session, and still outlives the job.
    #[tokio::test]
    async fn offer_urls_are_bounded_by_session_expiry() {
        let (endpoint, _requests) = ok_sts().await;
        let cache = cache_with(&endpoint);
        for timeout in [0_i64, 60, 900, 3600, 86_400, 603_900] {
            let mut job = claim("a", JobKind::Lint, workspace("w1"));
            job.timeout_seconds = timeout;
            let deadline = u64::try_from(timeout).expect("non-negative");
            let session = session_duration(Some(deadline)).expect("session fits");
            let expected = offer_url_lifetime(deadline, session);
            assert!(
                expected > deadline,
                "URL lifetime {expected} <= deadline {deadline}"
            );
            assert!(
                expected <= session.saturating_sub(URL_SESSION_MARGIN_SECONDS),
                "URL lifetime {expected} exceeds session {session}"
            );
            let offer = cache.offer(&job, Some("main"), 0).await.expect("offered");
            for name in ["get_url", "put_url"] {
                let url = offer[name].as_str().expect("url");
                let expires: u64 = url
                    .split("X-Amz-Expires=")
                    .nth(1)
                    .expect("expires parameter")
                    .split('&')
                    .next()
                    .expect("expires value")
                    .parse()
                    .expect("expires number");
                assert_eq!(expires, expected);
                assert!(
                    expires <= session,
                    "URL lifetime {expires} outlives the session {session}"
                );
                assert!(expires > deadline, "URL must cover the job deadline");
            }
        }
    }

    /// @verify=R3.3: a job whose deadline exceeds the session ceiling gets no offer and no STS call.
    #[tokio::test]
    async fn a_job_beyond_the_session_maximum_gets_no_offer() {
        let (endpoint, requests) = ok_sts().await;
        let cache = cache_with(&endpoint);
        for timeout in [603_901_i64, 604_800, 700_000] {
            let mut job = claim("a", JobKind::Lint, workspace("w1"));
            job.timeout_seconds = timeout;
            assert_eq!(
                cache.offer(&job, Some("main"), 0).await,
                None,
                "timeout {timeout}"
            );
        }
        assert!(
            requests.lock().expect("requests").is_empty(),
            "no session is requested beyond the backend maximum"
        );
    }

    /// @verify=R3.4: an STS rejection or unusable response yields no offer and the job is uncached.
    #[tokio::test]
    async fn sts_failure_returns_no_offer() {
        let job = claim("a", JobKind::Lint, workspace("w1"));
        let error_xml =
            "<Error><Code>AccessDenied</Code><Message>secret-body-sentinel</Message></Error>"
                .to_owned();
        let (endpoint, requests) =
            deps_stub(403, error_xml.clone(), error_xml, String::new()).await;
        let cache = cache_with(&endpoint);
        assert_eq!(cache.offer(&job, Some("main"), 0).await, None);
        assert_eq!(
            requests.lock().expect("requests").len(),
            1,
            "a failed read session stops before the write session"
        );

        let (endpoint, _requests) = deps_stub(
            200,
            "<AssumeRoleResponse></AssumeRoleResponse>".to_owned(),
            "<AssumeRoleResponse></AssumeRoleResponse>".to_owned(),
            String::new(),
        )
        .await;
        let cache = cache_with(&endpoint);
        assert_eq!(cache.offer(&job, Some("main"), 0).await, None);

        let cache = cache_with("http://127.0.0.1:1");
        assert_eq!(cache.offer(&job, Some("main"), 0).await, None);
    }

    /// @verify=R3.4: absent or invalid STS configuration leaves the cache configured (sweep) but
    /// mints no session and offers nothing.
    #[tokio::test]
    async fn absent_sts_configuration_returns_no_offer() {
        let cache = DependencyCache::from_lookup(|name| match name {
            BUCKET_ENV => Some("cache".to_owned()),
            ENDPOINT_ENV => Some("http://127.0.0.1:9000".to_owned()),
            ACCESS_KEY_ENV => Some("worker".to_owned()),
            SECRET_KEY_ENV => Some("not-a-secret-sentinel".to_owned()),
            STS_ROLE_ENV => Some("not-an-arn".to_owned()),
            _ => None,
        })
        .expect("valid cache")
        .expect("still configured for its sweep");
        assert!(cache.sts.is_none());
        let job = claim("a", JobKind::Lint, workspace("w1"));
        assert_eq!(cache.offer(&job, Some("main"), 0).await, None);

        let (endpoint, _requests) = ok_sts().await;
        let default_cache = cache_with(&endpoint);
        assert!(
            format!("{:?}", default_cache.sts)
                .contains("arn:aws:iam::000000000000:role/coding-dependency-cache"),
            "{:?}",
            default_cache.sts
        );
        let custom = DependencyCache::from_lookup(|name| match name {
            BUCKET_ENV => Some("cache".to_owned()),
            ENDPOINT_ENV => Some(endpoint.clone()),
            ACCESS_KEY_ENV => Some("worker".to_owned()),
            SECRET_KEY_ENV => Some("not-a-secret-sentinel".to_owned()),
            STS_ROLE_ENV => Some("arn:aws:iam::1:role/custom".to_owned()),
            _ => None,
        })
        .expect("valid cache")
        .expect("configured");
        assert!(
            format!("{:?}", custom.sts).contains("arn:aws:iam::1:role/custom"),
            "{:?}",
            custom.sts
        );
    }

    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("capture lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// @verify=R3.4: an STS failure logs a non-secret warning (status and code only).
    #[tokio::test]
    async fn offer_never_logs_secrets() {
        let error_xml =
            "<Error><Code>AccessDenied</Code><Message>secret-body-sentinel</Message></Error>"
                .to_owned();
        let (endpoint, _requests) =
            deps_stub(403, error_xml.clone(), error_xml, String::new()).await;
        let cache = cache_with(&endpoint);
        let job = claim("a", JobKind::Lint, workspace("w1"));

        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let sink = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || CaptureWriter(sink.clone()))
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        let offer = cache.offer(&job, Some("main"), 0).await;
        drop(guard);
        assert_eq!(offer, None);
        let logged = String::from_utf8(captured.lock().expect("capture lock").clone())
            .expect("captured log is utf8");
        assert!(logged.contains("dependency cache:"), "{logged}");
        assert!(logged.contains("HTTP 403"), "{logged}");
        assert!(logged.contains("AccessDenied"), "{logged}");
        for forbidden in [
            "secret-body-sentinel",
            "not-a-secret-sentinel",
            "read-secret-sentinel",
            "write-secret-sentinel",
            "read-token-sentinel",
            "write-token-sentinel",
            "X-Amz-Signature",
            "X-Amz-Credential",
            "127.0.0.1",
        ] {
            assert!(
                !logged.contains(forbidden),
                "log leaked {forbidden}: {logged}"
            );
        }
    }

    /// @verify=R3.5: the sweep still signs its list and delete requests with the parent static
    /// credential, never a per-job session, and never calls STS.
    #[tokio::test]
    async fn sweep_uses_the_parent_credential() {
        let list_body = "<ListBucketResult>\
             <Contents>\
             <Key>deps/v1/aaaa/bbbb/lint.tar.gz</Key>\
             <LastModified>2020-01-01T00:00:00.000Z</LastModified>\
             <Size>1</Size>\
             </Contents>\
             </ListBucketResult>"
            .to_owned();
        let (endpoint, requests) = deps_stub(
            200,
            session_xml("read-access", "read-secret-sentinel", "read-token-sentinel"),
            session_xml(
                "write-access",
                "write-secret-sentinel",
                "write-token-sentinel",
            ),
            list_body,
        )
        .await;
        let cache = cache_with(&endpoint);
        assert!(cache.sts.is_some(), "cache has STS configured");
        let deleted = cache.sweep().await.expect("sweep");
        assert_eq!(deleted, 1);
        let recorded = requests.lock().expect("requests").clone();
        assert_eq!(recorded.len(), 2, "one list and one delete request");
        assert_eq!(recorded[0].method, "GET");
        assert_eq!(recorded[1].method, "DELETE");
        assert!(
            recorded[1]
                .uri
                .contains("/cache/deps/v1/aaaa/bbbb/lint.tar.gz")
        );
        for request in &recorded {
            assert!(
                request.uri.contains("X-Amz-Credential=worker%2F"),
                "sweep signs with the parent credential: {}",
                request.uri
            );
            assert!(
                !request.uri.contains("X-Amz-Security-Token"),
                "sweep must not use a per-job session token: {}",
                request.uri
            );
        }
        assert!(
            recorded.iter().all(|request| request.method != "POST"),
            "sweep must not mint per-job sessions"
        );
    }

    /// @verify=R3.1: two URLs carrying a long (694-character) worst-case session token still fit
    /// the 8 KiB offer estimate; a token too long for the remaining spec space yields no offer.
    #[tokio::test]
    async fn offer_fits_with_a_long_session_token() {
        let long_token = "+".repeat(694);
        let (endpoint, _requests) = deps_stub(
            200,
            session_xml("read-access", "read-secret-sentinel", &long_token),
            session_xml("write-access", "write-secret-sentinel", &long_token),
            String::new(),
        )
        .await;
        let cache = cache_with(&endpoint);
        let job = claim("a", JobKind::Lint, workspace("w1"));
        let offer = cache.offer(&job, Some("main"), 0).await.expect("offered");
        let offer_text = serde_json::to_string(&offer).expect("offer json");
        assert!(
            offer_text.len() <= OFFER_SPEC_BYTES,
            "long-token offer is {} bytes, estimate {OFFER_SPEC_BYTES}",
            offer_text.len()
        );
        for name in ["get_url", "put_url"] {
            let url = offer[name].as_str().expect("url");
            assert!(
                url.contains(&format!("X-Amz-Security-Token={}", "%2B".repeat(694))),
                "token is percent-encoded in the query"
            );
        }
        // At the exact edge of the estimate the offer still fits.
        let edge = crate::sandbox::MAX_SPEC_BYTES - OFFER_SPEC_BYTES;
        assert!(cache.offer(&job, Some("main"), edge).await.is_some());

        // A 4096-character token exceeds the fixed estimate; the exact check still refuses an
        // offer that would push the spec over its cap rather than being refused by the Pod.
        let huge_token = "+".repeat(4096);
        let (endpoint, _requests) = deps_stub(
            200,
            session_xml("read-access", "read-secret-sentinel", &huge_token),
            session_xml("write-access", "write-secret-sentinel", &huge_token),
            String::new(),
        )
        .await;
        let cache = cache_with(&endpoint);
        let huge = cache
            .offer(&job, Some("main"), 0)
            .await
            .expect("fits an empty spec");
        let huge_text = serde_json::to_string(&huge).expect("offer json");
        assert!(huge_text.len() > OFFER_SPEC_BYTES);
        assert_eq!(cache.offer(&job, Some("main"), edge).await, None);
    }

    fn archive(key: &str, at: &str, bytes: u64) -> StoredArchive {
        StoredArchive {
            key: key.to_owned(),
            last_modified: at.to_owned(),
            bytes,
        }
    }

    #[test]
    fn the_sweep_removes_the_old_and_then_the_oldest_per_tenant() {
        let removed = surplus(
            "deps/",
            vec![
                archive("deps/v1/a/s1/lint.tar.gz", "2026-12-03T00:00:00.000Z", 60),
                archive("deps/v1/a/s2/lint.tar.gz", "2026-12-02T00:00:00.000Z", 60),
                archive("deps/v1/b/s1/lint.tar.gz", "2026-12-02T00:00:00.000Z", 60),
                archive("deps/v1/b/s2/lint.tar.gz", "2026-11-01T00:00:00.000Z", 1),
                archive("other/v1/a/s1/x", "2020-01-01T00:00:00.000Z", 1),
            ],
            "2026-12-01T00:00:00Z",
            100,
        );
        assert_eq!(
            removed,
            ["deps/v1/a/s2/lint.tar.gz", "deps/v1/b/s2/lint.tar.gz"]
        );
    }

    #[test]
    fn a_listing_page_is_read_with_its_continuation() {
        let (page, next) = parse_listing(
            "<ListBucketResult><IsTruncated>true</IsTruncated>\
             <Contents><Key>deps/v1/a/s/lint.tar.gz</Key>\
             <LastModified>2026-12-03T00:00:00.000Z</LastModified><Size>7</Size></Contents>\
             <NextContinuationToken>a&amp;b</NextContinuationToken></ListBucketResult>",
        );
        assert_eq!(
            page,
            [archive(
                "deps/v1/a/s/lint.tar.gz",
                "2026-12-03T00:00:00.000Z",
                7
            )]
        );
        assert_eq!(next.as_deref(), Some("a&b"));
        assert_eq!(parse_listing("<ListBucketResult/>"), (Vec::new(), None));
    }
}
