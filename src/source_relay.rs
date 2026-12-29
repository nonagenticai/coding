//! Serve a packed source archive from the worker's memory instead of storing it in Postgres.
//!
//! The runner still fetches `GET /api/sources/{id}/blob` from the API: that is the only address
//! its network policy and the mesh let it reach. When the archive is not in `sources`, the API
//! finds the worker that holds it in `source_relays` and streams it through ([`forward`]). The
//! archive then never travels to the database and back.
//!
//! Whether an API process can reach this worker depends on the deployment, so the worker asks for
//! the archive through the API ([`Relay::offer`]) before it hands the address to a runner. If that
//! fails, the caller stores the archive in Postgres as before.
//!
//! A worker that restarts loses its archives, but not their rows. The next worker to run the job
//! packs the same tree again, and [`register`] then points the existing row at that worker: a Pod
//! of the earlier attempt that is still starting keeps its address and token.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::error::AppError;

const TOKEN_HEADER: &str = "x-source-token";
const SHA256_HEADER: &str = "x-source-sha256";
/// How long the check through the API may take before the archive is stored instead.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a failed check keeps the relay unused, so a deployment where it cannot work does not
/// pay for the check on every job.
const PROBE_BACKOFF: Duration = Duration::from_mins(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest silence between two reads of a relayed archive.
const READ_TIMEOUT: Duration = Duration::from_secs(60);

struct Held {
    job_id: String,
    token: String,
    sha256: String,
    archive: Bytes,
}

type Archives = Arc<Mutex<HashMap<String, Held>>>;

fn locked(archives: &Archives) -> MutexGuard<'_, HashMap<String, Held>> {
    archives.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The worker's side: the held archives and the listener that serves them to the API.
pub struct Relay {
    addr: SocketAddr,
    limit: usize,
    archives: Archives,
    client: reqwest::Client,
    blocked_until: Mutex<Option<Instant>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Relay {
    /// Listen on a free port of every interface, and advertise the address this host uses to
    /// reach `api_url`. At most `limit` bytes of archives are held at once.
    ///
    /// # Errors
    ///
    /// The I/O error when the API's address does not resolve or no port can be bound.
    pub async fn start(api_url: &str, limit: usize) -> std::io::Result<Self> {
        let url = reqwest::Url::parse(api_url).map_err(std::io::Error::other)?;
        let host = url.host_str().unwrap_or_default().to_owned();
        let port = url.port_or_known_default().unwrap_or(80);
        // Connecting a UDP socket sends nothing; it only selects the local address of the route.
        let route = tokio::net::UdpSocket::bind(("0.0.0.0", 0)).await?;
        route.connect((host.as_str(), port)).await?;
        let ip = route.local_addr()?.ip();

        let listener = tokio::net::TcpListener::bind(("0.0.0.0", 0)).await?;
        let addr = SocketAddr::new(ip, listener.local_addr()?.port());
        let archives = Archives::default();
        let router = Router::new()
            .route("/relay/{id}", get(serve_archive))
            .with_state(Arc::clone(&archives));
        let server = tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, router).await {
                tracing::warn!(error = %error, "source relay: the listener stopped");
            }
        });
        Ok(Self {
            addr,
            limit,
            archives,
            client: client()?,
            blocked_until: Mutex::new(None),
            server,
        })
    }

    /// Hold `archive` for `job_id` and return the prepared upload source the runner fetches, or
    /// `None` when the caller must store the archive instead: too many bytes are held already, or
    /// the API cannot serve this worker's archive.
    pub async fn offer(
        &self,
        pool: &PgPool,
        api_url: &str,
        tenant: &str,
        job_id: &str,
        sha256: &str,
        archive: Bytes,
    ) -> Option<Value> {
        if self.blocked() {
            return None;
        }
        let (id, token) =
            match register(pool, tenant, job_id, self.addr, sha256, archive.len()).await {
                Ok(registered) => registered,
                Err(error) => {
                    tracing::warn!(error = %error, "source relay: could not register an archive");
                    return None;
                }
            };
        if !self.hold(&id, job_id, &token, sha256, archive) {
            return None;
        }
        let url = format!("{}/api/sources/{id}/blob", api_url.trim_end_matches('/'));
        if let Err(reason) = self.probe(&url, &token, sha256).await {
            locked(&self.archives).remove(&id);
            *self
                .blocked_until
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(Instant::now() + PROBE_BACKOFF);
            tracing::warn!(
                reason,
                worker_addr = %self.addr,
                "source relay: the API cannot serve this worker's archive; storing sources in \
                 Postgres for now"
            );
            return None;
        }
        Some(json!({"kind": "upload", "id": id, "url": url, "token": token, "sha256": sha256}))
    }

    /// Release every archive held for `job_id`.
    pub fn release(&self, job_id: &str) {
        locked(&self.archives).retain(|_, held| held.job_id != job_id);
    }

    /// Bytes of archives held now; identical archives share one buffer and count once.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        held_bytes(&locked(&self.archives))
    }

    fn blocked(&self) -> bool {
        self.blocked_until
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some_and(|until| Instant::now() < until)
    }

    fn hold(&self, id: &str, job_id: &str, token: &str, sha256: &str, archive: Bytes) -> bool {
        let mut archives = locked(&self.archives);
        let shared = archives
            .values()
            .find(|held| held.sha256 == sha256)
            .map(|held| held.archive.clone());
        if shared.is_none() && held_bytes(&archives).saturating_add(archive.len()) > self.limit {
            return false;
        }
        archives.insert(
            id.to_owned(),
            Held {
                job_id: job_id.to_owned(),
                token: token.to_owned(),
                sha256: sha256.to_owned(),
                archive: shared.unwrap_or(archive),
            },
        );
        true
    }

    /// Ask the API for the archive the way the runner will, without the body.
    async fn probe(&self, url: &str, token: &str, sha256: &str) -> Result<(), String> {
        let response = self
            .client
            .head(url)
            .header(TOKEN_HEADER, token)
            .timeout(PROBE_TIMEOUT)
            .send()
            .await
            .map_err(|error| error.to_string())?;
        let served = response
            .headers()
            .get(SHA256_HEADER)
            .and_then(|value| value.to_str().ok());
        if response.status().is_success() && served == Some(sha256) {
            Ok(())
        } else {
            Err(format!("the API answered {}", response.status()))
        }
    }
}

fn held_bytes(archives: &HashMap<String, Held>) -> usize {
    let mut seen = HashSet::new();
    archives
        .values()
        .filter(|held| seen.insert(held.sha256.as_str()))
        .map(|held| held.archive.len())
        .sum()
}

fn client() -> std::io::Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .build()
        .map_err(std::io::Error::other)
}

/// The worker's only route. An unknown id and a wrong token answer the same, like the API's.
async fn serve_archive(
    State(archives): State<Archives>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let token = headers
        .get(TOKEN_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let found = locked(&archives)
        .get(&id)
        .filter(|held| !token.is_empty() && held.token == token)
        .map(|held| (held.sha256.clone(), held.archive.clone()));
    let Some((sha256, archive)) = found else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut response = archive.into_response();
    if let Ok(value) = HeaderValue::from_str(&sha256) {
        response.headers_mut().insert(SHA256_HEADER, value);
    }
    response
}

/// The id and token for this job's archive: those of the live row an earlier attempt made for the
/// same content, else of a new row.
async fn register(
    pool: &PgPool,
    tenant: &str,
    job_id: &str,
    addr: SocketAddr,
    sha256: &str,
    bytes: usize,
) -> Result<(String, String), sqlx::Error> {
    sqlx::query("DELETE FROM source_relays WHERE expires_at < now()")
        .execute(pool)
        .await?;
    let existing = sqlx::query_as(
        r"
        UPDATE source_relays
        SET worker_addr = $4, expires_at = now() + interval '30 minutes'
        WHERE tenant_id = $1 AND job_id = $2::uuid AND sha256 = $3
        RETURNING id::text, token
        ",
    )
    .bind(tenant)
    .bind(job_id)
    .bind(sha256)
    .bind(addr.to_string())
    .fetch_optional(pool)
    .await?;
    if let Some(existing) = existing {
        return Ok(existing);
    }
    sqlx::query_as(
        r"
        INSERT INTO source_relays
            (tenant_id, job_id, worker_addr, sha256, bytes, token, expires_at)
        VALUES ($1, $2::uuid, $3, $4, $5,
                replace(gen_random_uuid()::text, '-', '')
                    || replace(gen_random_uuid()::text, '-', ''),
                now() + interval '30 minutes')
        RETURNING id::text, token
        ",
    )
    .bind(tenant)
    .bind(job_id)
    .bind(addr.to_string())
    .bind(sha256)
    .bind(i64::try_from(bytes).unwrap_or(i64::MAX))
    .fetch_one(pool)
    .await
}

/// The API's side: stream the archive from the worker that holds it, or `None` when no live relay
/// matches the id and token. A `HEAD` request is answered without reading the archive.
///
/// The address comes from a row only a worker writes; no caller can choose it. It is logged here
/// and never part of the answer, which ends up in the job's log.
///
/// # Errors
///
/// `AppError::Database` when the lookup fails, and `AppError::Unavailable` (which a runner
/// retries) when the worker does not answer with the archive.
pub async fn forward(
    pool: &PgPool,
    id: &str,
    token: &str,
    method: &Method,
) -> Result<Option<Response>, AppError> {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

    let row: Option<(String,)> = sqlx::query_as(
        r"
        SELECT worker_addr FROM source_relays
        WHERE id = $1::uuid AND token = $2 AND expires_at > now()
        ",
    )
    .bind(id)
    .bind(token)
    .fetch_optional(pool)
    .await?;
    let Some((worker_addr,)) = row else {
        return Ok(None);
    };
    let unavailable = |reason: String| {
        tracing::warn!(
            source_id = id,
            worker_addr,
            reason,
            "source relay: no archive"
        );
        AppError::Unavailable(format!("source {id} is not available at the moment"))
    };
    let addr: SocketAddr = worker_addr
        .parse()
        .map_err(|_| unavailable("the worker address is malformed".to_owned()))?;
    let client = if let Some(client) = CLIENT.get() {
        client
    } else {
        let built = client().map_err(|error| unavailable(error.to_string()))?;
        CLIENT.get_or_init(|| built)
    };
    let url = format!("http://{addr}/relay/{id}");
    let request = if *method == Method::HEAD {
        client.head(url)
    } else {
        client.get(url)
    };
    let upstream = request
        .header(TOKEN_HEADER, token)
        .send()
        .await
        .map_err(|error| unavailable(error.to_string()))?;
    if !upstream.status().is_success() {
        return Err(unavailable(format!(
            "the worker answered {}",
            upstream.status()
        )));
    }
    let mut response = Response::new(Body::empty());
    for name in [
        header::CONTENT_LENGTH,
        header::HeaderName::from_static(SHA256_HEADER),
    ] {
        if let Some(value) = upstream.headers().get(&name) {
            response.headers_mut().insert(name, value.clone());
        }
    }
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/gzip"),
    );
    if *method != Method::HEAD {
        *response.body_mut() = Body::new(reqwest::Body::from(upstream));
    }
    Ok(Some(response))
}
