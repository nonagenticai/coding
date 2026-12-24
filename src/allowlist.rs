//! Repository allowlists: exact `owner/name` entries and `owner/*` organisation patterns.
//!
//! Two different authorities, two different variables, on purpose:
//!
//! * `CODING_SOURCE_REPOS` — repositories a caller may **read**: workspace import from git and
//!   `repo_tree` / `repo_file`. A source repository is never writable through this service.
//! * `CODING_OUTPUT_REPOS` — repositories a `github_op` delivery may **write** to (a branch and a
//!   pull request). `repo_create` has its own organisation allowlist (`CODING_CREATE_ORGS`).
//!
//! Sharing one list would make a read-only source repository writable the day it is added for
//! reading. An entry is either an exact `owner/name` (case-insensitive, like GitHub) or
//! `owner/*`, matching any repository directly under that owner.

/// Whether `repo` (`owner/name`) is allowed by any entry in `allowlist`.
///
/// `*/*` (or `*`) means "any repository the credential can access" — the access boundary is
/// then the GitHub credential itself, not a second list. `owner/*` matches any repository
/// directly under that owner; an exact `owner/name` matches one repository.
#[must_use]
pub fn repo_allowed(allowlist: &[String], repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if name.is_empty() || name.contains('/') || owner.is_empty() {
        return false;
    }
    allowlist.iter().any(|allowed| {
        if allowed == "*" || allowed == "*/*" {
            return true;
        }
        if let Some(org) = allowed.strip_suffix("/*") {
            org == "*" || org.eq_ignore_ascii_case(owner)
        } else {
            allowed.eq_ignore_ascii_case(repo)
        }
    })
}

/// Whether `org` is allowed by an organisation list (`CODING_CREATE_ORGS`). `*` allows any.
#[must_use]
pub fn org_allowed(allowlist: &[String], org: &str) -> bool {
    allowlist
        .iter()
        .any(|allowed| allowed == "*" || allowed.eq_ignore_ascii_case(org))
}

/// Parse a comma- or whitespace-separated list, dropping empty entries.
#[must_use]
pub fn parse_list(raw: &str) -> Vec<String> {
    raw.split([',', ' '])
        .map(str::trim)
        .filter(|repo| !repo.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The configured read allowlist (`CODING_SOURCE_REPOS`), empty when unset.
#[must_use]
pub fn configured_source_repos() -> Vec<String> {
    parse_list(&std::env::var("CODING_SOURCE_REPOS").unwrap_or_default())
}

/// The name of the read-allowlist variable, for error messages.
pub const SOURCE_REPOS_ENV: &str = "CODING_SOURCE_REPOS";
/// The name of the write-allowlist variable, for error messages.
pub const OUTPUT_REPOS_ENV: &str = "CODING_OUTPUT_REPOS";
/// The name of the elevated-write allowlist variable (merge and workflow control).
pub const GITHUB_ADMIN_REPOS_ENV: &str = "CODING_GITHUB_ADMIN_REPOS";

/// The name of the repository-creation organisation allowlist variable, for error messages.
pub const CREATE_ORGS_ENV: &str = "CODING_CREATE_ORGS";

/// The configured elevated-write allowlist (`CODING_GITHUB_ADMIN_REPOS`), empty when unset.
#[must_use]
pub fn configured_github_admin_repos() -> Vec<String> {
    parse_list(&std::env::var(GITHUB_ADMIN_REPOS_ENV).unwrap_or_default())
}

/// Whether `value` is a valid GitHub owner (login): 1..=39 of `[A-Za-z0-9-]`, no leading or
/// trailing hyphen.
#[must_use]
pub fn valid_owner(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 39
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
}

/// Whether `value` is a valid repository name component: 1..=100 of `[A-Za-z0-9._-]`, not `.`
/// or `..`.
#[must_use]
pub fn valid_repo_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 100
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        && value != "."
        && value != ".."
}

/// Whether `entry` is a valid repository allowlist entry: `*`, `*/*`, `owner/*` or `owner/name`.
/// Matching is case-insensitive at check time, like GitHub.
#[must_use]
pub fn valid_repo_pattern(entry: &str) -> bool {
    if entry == "*" || entry == "*/*" {
        return true;
    }
    if let Some(owner) = entry.strip_suffix("/*") {
        return valid_owner(owner);
    }
    let Some((owner, name)) = entry.split_once('/') else {
        return false;
    };
    valid_owner(owner) && valid_repo_component(name) && entry.len() <= 140
}

/// Whether `entry` is a valid organisation allowlist entry: `*` or a valid owner login.
#[must_use]
pub fn valid_org_pattern(entry: &str) -> bool {
    entry == "*" || valid_owner(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|entry| (*entry).to_owned()).collect()
    }

    #[test]
    fn exact_and_org_patterns_match_case_insensitively() {
        let allowed = list(&["NonAgenticAI/coding", "conveyor-coding/*"]);
        assert!(repo_allowed(&allowed, "nonagenticai/CODING"));
        assert!(repo_allowed(&allowed, "conveyor-coding/py2rs-fixture-svc"));
        assert!(!repo_allowed(&allowed, "conveyor-coding/nested/repo"));
        assert!(!repo_allowed(&allowed, "conveyor-coding/"));
        assert!(!repo_allowed(&allowed, "nonagenticai/conveyor"));
        assert!(!repo_allowed(&allowed, "no-slash"));
    }

    #[test]
    fn an_empty_allowlist_allows_nothing() {
        assert!(!repo_allowed(&[], "owner/repo"));
    }

    #[test]
    fn a_wildcard_allows_any_valid_repository() {
        let wildcard = list(&["*/*"]);
        assert!(repo_allowed(
            &wildcard,
            "NetCare-B-V/planningstool-videoafspraken"
        ));
        assert!(repo_allowed(&wildcard, "someone/else"));
        assert!(!repo_allowed(&wildcard, "owner/"));
        assert!(!repo_allowed(&wildcard, "no-slash"));
    }

    #[test]
    fn an_org_wildcard_accepts_any_org_and_star_accepts_all() {
        assert!(org_allowed(&list(&["nonagenticai"]), "NonAgenticAI"));
        assert!(!org_allowed(&list(&["nonagenticai"]), "NetCare-B-V"));
        assert!(org_allowed(&list(&["*"]), "NetCare-B-V"));
    }

    #[test]
    fn parse_list_splits_on_commas_and_spaces() {
        assert_eq!(
            parse_list(" a/b, c/*  ,,d/e "),
            vec!["a/b".to_owned(), "c/*".to_owned(), "d/e".to_owned()]
        );
    }

    #[test]
    fn the_admin_allowlist_reads_the_dedicated_variable() {
        assert_eq!(GITHUB_ADMIN_REPOS_ENV, "CODING_GITHUB_ADMIN_REPOS");
        assert_eq!(
            parse_list(" acme/repo, acme/* "),
            vec!["acme/repo", "acme/*"]
        );
    }
}
