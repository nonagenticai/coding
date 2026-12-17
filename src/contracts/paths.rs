//! Path normalization, closest-route similarity and root-cause classification.
//!
//! Semantics are translated from the reference `contract_scanner_service`
//! (`src/checks/types.py`, `src/enrichment/path_similarity.py`, `src/enrichment/enricher.py`).

use std::sync::LazyLock;

use regex::Regex;

/// Closest-route similarity threshold (reference `MATCH_THRESHOLD`).
pub const MATCH_THRESHOLD: f64 = 0.40;

/// Root-cause labels shared with the reference scanner.
pub mod root_cause {
    /// Client path misses a leading prefix the route has.
    pub const MISSING_PREFIX: &str = "missing_prefix";
    /// The route exists but with a different HTTP method.
    pub const WRONG_METHOD: &str = "wrong_method";
    /// The path was restructured.
    pub const PATH_RESTRUCTURED: &str = "path_restructured";
    /// No endpoint matches.
    pub const MISSING_ENDPOINT: &str = "missing_endpoint";
    /// `/api/v1/internal/...` vs `/_internal/v1/...` convention mismatch.
    pub const INTERNAL_PATH_CONVENTION: &str = "internal_path_convention";
    /// Required request field missing.
    pub const MISSING_FIELD: &str = "missing_field";
    /// Response field not defined by the model.
    pub const UNKNOWN_RESPONSE_FIELD: &str = "unknown_response_field";
    /// Well-formed `/api/` path absent from the service.
    pub const STALE_EXTERNAL_ROUTE: &str = "stale_external_route";
    /// Unowned route (cross-target).
    pub const UNOWNED_ROUTE: &str = "unowned_route";
    /// API version mismatch.
    pub const VERSION_MISMATCH: &str = "version_mismatch";
    /// Path differs by one extra/missing segment.
    pub const EXTRA_PATH_SEGMENT: &str = "extra_path_segment";
    /// Required query parameter missing.
    pub const MISSING_QUERY_PARAM: &str = "missing_query_param";
    /// Route returns a non-200 status the client should handle.
    pub const STATUS_CODE_MISMATCH: &str = "status_code_mismatch";
    /// Source syntax error.
    pub const SYNTAX_ERROR: &str = "syntax_error";
    /// Flow field missing.
    pub const FLOW_FIELD_MISSING: &str = "flow_field_missing";
    /// Flow field type mismatch.
    pub const FLOW_TYPE_MISMATCH: &str = "flow_type_mismatch";
    /// Flow required field dropped.
    pub const FLOW_REQUIRED_DROPPED: &str = "flow_required_dropped";
    /// Dynamic/opaque path or prefix.
    pub const DYNAMIC_PATH: &str = "dynamic_path";
    /// Allowlist entry without a reason or malformed.
    pub const ALLOWLIST_INVALID: &str = "allowlist_invalid";
    /// Dead-surface ratchet failure.
    pub const RATCHET_REGRESSION: &str = "ratchet_regression";
    /// GraphQL schema unavailable/degraded.
    pub const GRAPHQL_SCHEMA_UNAVAILABLE: &str = "graphql_schema_unavailable";
}

static BRACE_PARAM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{[^}]+\}").unwrap_or_else(|_| unreachable_regex()));
static COLON_PARAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r":[A-Za-z_][A-Za-z0-9_]*").unwrap_or_else(|_| unreachable_regex())
});
static VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/v(\d+)/").unwrap_or_else(|_| unreachable_regex()));

fn unreachable_regex() -> Regex {
    // Static patterns are valid; this fallback exists only to keep the initialiser infallible
    // without `unwrap` in non-test code.
    Regex::new("$^").unwrap_or_else(|_| panic!("empty regex is valid"))
}

/// Normalize a path for contract matching.
///
/// Handles `/api/...` prefix truncation, query/fragment stripping, trailing slash removal and
/// both `{param}` and `:param` placeholders, collapsing them to `{param}`.
#[must_use]
pub fn normalize_path(path: &str) -> String {
    let mut path = path.split('?').next().unwrap_or(path);
    path = path.split('#').next().unwrap_or(path);
    if !path.starts_with('/') {
        let mut anchored = None;
        for anchor in ["/api/", "/_internal/"] {
            if let Some(index) = path.find(anchor) {
                anchored = Some(&path[index..]);
                break;
            }
        }
        if let Some(found) = anchored {
            path = found;
        }
    }
    let path = if path.len() > 1 && path.ends_with('/') {
        path.trim_end_matches('/')
    } else {
        path
    };
    let with_braces = BRACE_PARAM.replace_all(path, "{param}");
    COLON_PARAM
        .replace_all(&with_braces, "{param}")
        .into_owned()
}

/// Normalize a path for dead-surface comparison, collapsing placeholders to `{*}` and collapsing
/// adjacent placeholders (`{*}{*}` from `${prefix}${path}` templates).
#[must_use]
pub fn normalize_surface_path(path: &str) -> String {
    let mut path = path.split('#').next().unwrap_or(path);
    path = path.split('?').next().unwrap_or(path);
    if !path.starts_with('/') {
        let mut anchored = None;
        for anchor in ["/api/", "/_internal/"] {
            if let Some(index) = path.find(anchor) {
                anchored = Some(&path[index..]);
                break;
            }
        }
        if let Some(found) = anchored {
            path = found;
        } else if !path.is_empty() {
            // Keep relative template fragments comparable; prepend "/" like the reference
            // frontend consumer scanner does.
            let owned = format!("/{path}");
            return normalize_surface_owned(&owned);
        }
    }
    normalize_surface_owned(path)
}

fn normalize_surface_owned(path: &str) -> String {
    let with_braces = BRACE_PARAM.replace_all(path, "{*}");
    let mut normalized = COLON_PARAM.replace_all(&with_braces, "{*}").into_owned();
    while normalized.contains("{*}{*") {
        normalized = normalized.replace("{*}{*", "{*}");
    }
    if normalized.len() > 1 && normalized.ends_with('/') {
        normalized.truncate(normalized.trim_end_matches('/').len());
    }
    if normalized.is_empty() {
        "/".to_owned()
    } else {
        normalized
    }
}

/// First segment after `/api/`, or the empty string (reference `first_api_segment`).
#[must_use]
pub fn first_api_segment(path: &str) -> &str {
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    if parts.len() < 2 || parts[0] != "api" {
        return "";
    }
    parts[1]
}

/// Normalize and split a path into segments for similarity scoring.
#[must_use]
pub fn normalize_and_split(path: &str) -> Vec<String> {
    normalize_path(path)
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Segment-overlap similarity score between two paths, clamped to `[0, 1]`.
///
/// Translates the reference scoring: shared-segment ratio, terminal bonus, prefix bonus and
/// length penalty.
#[must_use]
#[allow(clippy::cast_precision_loss)] // reason: path segment counts are tiny; score is a heuristic ratio.
pub fn segment_overlap_score(path_a: &str, path_b: &str) -> f64 {
    let segs_a = normalize_and_split(path_a);
    let segs_b = normalize_and_split(path_b);
    if segs_a.is_empty() || segs_b.is_empty() {
        return 0.0;
    }
    let max_len = segs_a.len().max(segs_b.len());
    let mut remaining = segs_b.clone();
    let mut common = 0usize;
    for seg in &segs_a {
        if let Some(index) = remaining.iter().position(|item| item == seg) {
            common += 1;
            remaining.remove(index);
        }
    }
    let base_score = common as f64 / max_len as f64;
    #[allow(clippy::float_cmp)] // reason: exact equality is the reference terminal-segment rule.
    let terminal_bonus = if segs_a.last() == segs_b.last() {
        0.3
    } else {
        0.0
    };
    let (shorter, longer) = if segs_a.len() <= segs_b.len() {
        (&segs_a, &segs_b)
    } else {
        (&segs_b, &segs_a)
    };
    let prefix_bonus = if longer.starts_with(shorter) {
        0.2
    } else {
        0.0
    };
    let length_penalty = 0.1 * (segs_a.len().abs_diff(segs_b.len())) as f64;
    (base_score + terminal_bonus + prefix_bonus - length_penalty).clamp(0.0, 1.0)
}

/// Find the closest route path above the threshold.
#[must_use]
pub fn closest_route(client_path: &str, route_paths: &[String]) -> Option<(String, f64)> {
    let mut best: Option<(String, f64)> = None;
    for service_path in route_paths {
        let score = segment_overlap_score(client_path, service_path);
        if score > best.as_ref().map_or(0.0, |(_, best_score)| *best_score) {
            best = Some((service_path.clone(), score));
        }
    }
    match best {
        Some((path, score)) if score >= MATCH_THRESHOLD => Some((path, score)),
        _ => None,
    }
}

fn version_mismatch(client_path: &str, closest_path: &str) -> bool {
    let client_versions: Vec<&str> = VERSION
        .captures_iter(client_path)
        .filter_map(|caps| caps.get(1).map(|m| m.as_str()))
        .collect();
    let closest_versions: Vec<&str> = VERSION
        .captures_iter(closest_path)
        .filter_map(|caps| caps.get(1).map(|m| m.as_str()))
        .collect();
    if !client_versions.is_empty() && !closest_versions.is_empty() {
        return client_versions[0] != closest_versions[0];
    }
    false
}

fn is_extra_path_segment(client_segs: &[String], match_segs: &[String]) -> bool {
    if client_segs.len().abs_diff(match_segs.len()) != 1 {
        return false;
    }
    let (shorter, longer) = if client_segs.len() < match_segs.len() {
        (client_segs, match_segs)
    } else {
        (match_segs, client_segs)
    };
    let mut j = 0usize;
    for seg in longer {
        if j < shorter.len() && seg == &shorter[j] {
            j += 1;
        }
    }
    j == shorter.len()
}

fn is_internal_convention(client_path: &str, closest: Option<&str>) -> bool {
    let Some(closest) = closest else {
        return false;
    };
    let client_internal =
        client_path.contains("/internal/") || client_path.starts_with("/_internal");
    let match_internal = closest.contains("/internal/") || closest.starts_with("/_internal");
    client_internal && match_internal
}

/// Classify the root cause of a missing route path.
#[must_use]
pub fn classify_route_path(
    client_path: &str,
    closest_path: Option<&str>,
    score: f64,
) -> &'static str {
    if is_internal_convention(client_path, closest_path) {
        return root_cause::INTERNAL_PATH_CONVENTION;
    }
    let Some(closest) = closest_path else {
        if client_path.starts_with("/api/") {
            return root_cause::STALE_EXTERNAL_ROUTE;
        }
        return root_cause::MISSING_ENDPOINT;
    };
    if version_mismatch(client_path, closest) {
        return root_cause::VERSION_MISMATCH;
    }
    let client_segs = normalize_and_split(client_path);
    let match_segs = normalize_and_split(closest);
    if client_segs.len() < match_segs.len()
        && match_segs[match_segs.len() - client_segs.len()..] == client_segs[..]
    {
        return root_cause::MISSING_PREFIX;
    }
    if match_segs.len() < client_segs.len()
        && client_segs[client_segs.len() - match_segs.len()..] == match_segs[..]
    {
        return root_cause::MISSING_PREFIX;
    }
    if is_extra_path_segment(&client_segs, &match_segs) {
        return root_cause::EXTRA_PATH_SEGMENT;
    }
    if !client_segs.is_empty() && !match_segs.is_empty() && client_segs.last() == match_segs.last()
    {
        return root_cause::PATH_RESTRUCTURED;
    }
    if score >= MATCH_THRESHOLD {
        return root_cause::PATH_RESTRUCTURED;
    }
    root_cause::MISSING_ENDPOINT
}

/// Generate a human fix suggestion from a finding's root cause and context.
#[must_use]
pub fn suggestion(root_cause: &str, closest_match: Option<&str>, message: &str) -> String {
    let closest = closest_match.unwrap_or("N/A");
    if root_cause == root_cause::WRONG_METHOD {
        if let Some(start) = message.find("only defines [") {
            let rest = &message[start + "only defines [".len()..];
            if let Some(end) = rest.find(']') {
                let methods = &rest[..end];
                return format!("Change HTTP method to one of [{methods}]");
            }
        }
        return "Change HTTP method to match service definition".to_owned();
    }
    if root_cause == root_cause::MISSING_FIELD {
        // Parse "does not send required field 'x' expected by Model".
        let marker = "required field '";
        if let Some(start) = message.find(marker) {
            let rest = &message[start + marker.len()..];
            if let Some(end) = rest.find('\'') {
                let field = &rest[..end];
                if let Some(model_start) = message.find("expected by ") {
                    let model = message[model_start + "expected by ".len()..].trim();
                    return format!(
                        "Add required field '{field}' (expected by {model}) to the request payload"
                    );
                }
            }
        }
        return "Add the missing field to the client's request payload".to_owned();
    }
    match root_cause {
        root_cause::VERSION_MISMATCH => {
            format!("API version mismatch — update client path to '{closest}'")
        }
        root_cause::EXTRA_PATH_SEGMENT => {
            format!("Path has extra/missing segment — closest is '{closest}'")
        }
        root_cause::STALE_EXTERNAL_ROUTE => {
            "Route may have been removed — verify with service maintainer".to_owned()
        }
        root_cause::MISSING_PREFIX => format!("Update client path to '{closest}'"),
        root_cause::PATH_RESTRUCTURED => {
            format!("Update client path — closest service route is '{closest}'")
        }
        root_cause::MISSING_ENDPOINT => {
            "Endpoint not found in service — remove client call or add the endpoint".to_owned()
        }
        root_cause::INTERNAL_PATH_CONVENTION => {
            format!("Fix internal path convention — service uses '{closest}'")
        }
        root_cause::UNKNOWN_RESPONSE_FIELD => {
            "Check field name — service schema may have changed".to_owned()
        }
        root_cause::MISSING_QUERY_PARAM => {
            "Add the missing query parameter to the client request".to_owned()
        }
        root_cause::STATUS_CODE_MISMATCH => {
            "Route returns non-200 status — ensure client handles this correctly".to_owned()
        }
        root_cause::SYNTAX_ERROR => {
            "Fix Python 3 syntax error — module cannot be imported at runtime".to_owned()
        }
        root_cause::DYNAMIC_PATH => {
            "Path/prefix is computed at runtime — opaque; resolve it or declare attribution"
                .to_owned()
        }
        _ => "Review violation details".to_owned(),
    }
}
