//! The HTTP listener for job Pods (`CODING_SANDBOX_BIND_ADDR`).
//!
//! Job and builder Pods get their addresses on this listener (the worker's `CODING_API_URL`). It
//! serves only what such a Pod calls, and every route checks a capability token the worker minted
//! for one job:
//!
//! | route | token header | used by |
//! |---|---|---|
//! | `GET /api/sources/{id}/blob` | `x-source-token` | every job with an uploaded source, builders |
//! | `POST /api/jobs/files/upload` | `x-files-token` | `format` and `lock` jobs |
//! | `POST /api/jobs/artifacts/upload` | `x-artifact-token` | `analyze` jobs |
//! | `POST /api/jobs/dev-env-build/upload` | `x-build-token` | `dev_env_build` builders |
//!
//! The job and its tenant come from the token's row. The router's state is the database pool, not
//! [`crate::AppState`], so a handler that takes a [`crate::tenant::TenantId`] does not compile
//! here: `X-Tenant-Id` and the default tenant cannot have an effect on this listener.

use axum::Router;
use axum::extract::DefaultBodyLimit;
use sqlx::PgPool;
use tower_http::trace::TraceLayer;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::routes::{artifacts, dev_envs, jobs, sources};

/// The routes for job Pods; any other path is a 404. The body limits are those of the API.
pub fn router(pool: PgPool) -> Router {
    let files = OpenApiRouter::<PgPool>::new()
        .routes(routes!(jobs::job_files_upload))
        .layer(DefaultBodyLimit::max(crate::MAX_JOB_FILES_REQUEST_BYTES));
    let reports = OpenApiRouter::<PgPool>::new()
        .routes(routes!(artifacts::job_artifact_upload))
        .layer(DefaultBodyLimit::max(
            crate::domain::MAX_JOB_ARTIFACT_REQUEST_BYTES,
        ));
    let (router, _) = OpenApiRouter::<PgPool>::new()
        .routes(routes!(sources::source_blob))
        .routes(routes!(dev_envs::upload_dev_env_build))
        .merge(files)
        .merge(reports)
        .split_for_parts();
    router.layer(TraceLayer::new_for_http()).with_state(pool)
}
