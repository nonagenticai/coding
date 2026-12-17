//! Contract-scanning routes. Owned by the contracts wave; mounted from `src/lib.rs` through
//! [`router`] so adding handlers needs no shared-file edit.

use utoipa_axum::router::OpenApiRouter;

use crate::AppState;

/// Contract routes.
#[must_use]
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
}
