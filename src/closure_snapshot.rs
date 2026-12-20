//! Read-only capture of a normalized closure snapshot from GitHub.
//!
//! This is the only impure part of the closure audit: it reads closed issues, closed pull
//! requests and added marker lines from an allowlisted repository with the worker's GitHub App
//! installation token, and returns a bounded `coding.closures/1` document. The audit itself is a
//! pure function over that snapshot and a source tree.

use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use serde_json::Value;

use crate::closure_audit::{
    CLOSURE_SNAPSHOT_SCHEMA, ClosedIssue, ClosedPull, ClosureAuditSpec, ClosureSnapshot, PullFile,
    is_rule_relevant_added_line,
};
use crate::deliver::{github, github_failed};
use crate::domain::JobError;
use crate::github_app::GitHubApp;

const DEFAULT_MAX_ISSUES: u32 = 500;
const DEFAULT_MAX_PULLS: u32 = 200;
const MAX_BODY_CHARS: usize = 64_000;
const MAX_ADDED_LINES_PER_FILE: usize = 100;
const MAX_PAGES: u32 = 100;

static CLOSING_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s+#(\d+)")
        .expect("closing reference regex compiles")
});

/// Fetch a closure snapshot for the repository named by the spec.
///
/// # Errors
///
/// `github_app_error` when no App is configured, `source_repo_not_allowed` when the repository is
/// not on the read allowlist, and `github_api_error` for a failed GitHub read.
#[allow(clippy::too_many_lines)]
pub async fn fetch(
    github_app: Option<&GitHubApp>,
    spec: &ClosureAuditSpec,
) -> Result<ClosureSnapshot, JobError> {
    let repo = spec
        .repo
        .as_deref()
        .filter(|repo| !repo.is_empty())
        .ok_or_else(|| {
            error(
                "invalid_job_spec",
                "mode snapshot requires input.closure_audit.repo",
            )
        })?;
    let allowlist = crate::allowlist::configured_source_repos();
    if !crate::allowlist::repo_allowed(&allowlist, repo) {
        return Err(error(
            "source_repo_not_allowed",
            &format!(
                "{repo} is not on {}; a snapshot may only read an allowlisted repository",
                crate::allowlist::SOURCE_REPOS_ENV
            ),
        ));
    }
    let app = github_app.ok_or_else(|| {
        error(
            "github_app_error",
            "the GitHub App is not configured, so a closure snapshot cannot be captured",
        )
    })?;
    let (token, api) = app
        .token_and_api_for(repo)
        .await
        .map_err(|message| error("github_app_error", &message))?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(90))
        .build()
        .map_err(|err| {
            error(
                "github_api_error",
                &format!("could not build the GitHub client: {err}"),
            )
        })?;

    let mut truncated = false;
    let max_issues = usize::try_from(spec.max_issues.unwrap_or(DEFAULT_MAX_ISSUES)).unwrap_or(500);
    let max_pulls = usize::try_from(spec.max_pulls.unwrap_or(DEFAULT_MAX_PULLS)).unwrap_or(200);

    let raw_issues = list(
        &client,
        &api,
        &token,
        &format!("/repos/{repo}/issues?state=closed"),
        max_issues,
        &mut truncated,
    )
    .await?;
    let raw_open = list(
        &client,
        &api,
        &token,
        &format!("/repos/{repo}/issues?state=open"),
        max_issues,
        &mut truncated,
    )
    .await?;
    let raw_pulls = list(
        &client,
        &api,
        &token,
        &format!("/repos/{repo}/pulls?state=closed"),
        max_pulls,
        &mut truncated,
    )
    .await?;

    let mut issues: Vec<ClosedIssue> = raw_issues
        .iter()
        .filter(|item| item.get("pull_request").is_none())
        .map(|item| ClosedIssue {
            number: number(item, "number"),
            title: bounded_text(
                item.get("title")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            ),
            state_reason: item
                .get("state_reason")
                .and_then(Value::as_str)
                .map(str::to_owned),
            body: bounded_text(item.get("body").and_then(Value::as_str).unwrap_or_default()),
            comments: Vec::new(),
            closing_prs: Vec::new(),
        })
        .collect();
    let mut open_issues: Vec<u64> = raw_open
        .iter()
        .filter(|item| item.get("pull_request").is_none())
        .map(|item| number(item, "number"))
        .collect();
    open_issues.sort_unstable();
    open_issues.dedup();

    let mut pulls = Vec::new();
    for item in &raw_pulls {
        let pr_number = number(item, "number");
        let body = bounded_text(item.get("body").and_then(Value::as_str).unwrap_or_default());
        let closing_issues = closing_issues(&body);
        let files = pull_files(&client, &api, &token, repo, pr_number).await?;
        pulls.push(ClosedPull {
            number: pr_number,
            title: bounded_text(
                item.get("title")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            ),
            merged: item.get("merged_at").is_some_and(|value| !value.is_null()),
            merge_commit: item
                .get("merge_commit_sha")
                .and_then(Value::as_str)
                .map(str::to_owned),
            body,
            comments: Vec::new(),
            closing_issues,
            files,
        });
    }
    let closing_by_issue: std::collections::BTreeMap<u64, Vec<u64>> = {
        let mut map: std::collections::BTreeMap<u64, Vec<u64>> = std::collections::BTreeMap::new();
        for pull in &pulls {
            for issue in &pull.closing_issues {
                map.entry(*issue).or_default().push(pull.number);
            }
        }
        map
    };
    for issue in &mut issues {
        if let Some(closing) = closing_by_issue.get(&issue.number) {
            issue.closing_prs = closing.clone();
        }
    }
    issues.sort_by_key(|issue| issue.number);
    pulls.sort_by_key(|pull| pull.number);

    Ok(ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        repo: Some(repo.to_owned()),
        as_of: spec.as_of.clone(),
        source_commit: None,
        issues,
        pulls,
        open_issues,
        truncated,
    })
}

async fn list(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    base: &str,
    max_items: usize,
    truncated: &mut bool,
) -> Result<Vec<Value>, JobError> {
    let mut items = Vec::new();
    let mut page = 1u32;
    loop {
        if page > MAX_PAGES {
            *truncated = true;
            break;
        }
        let separator = if base.contains('?') { '&' } else { '?' };
        let path = format!("{base}{separator}per_page=100&page={page}");
        let value = get_json(client, api, token, &path).await?;
        let page_items = value.as_array().cloned().unwrap_or_default();
        let count = page_items.len();
        let remaining = max_items.saturating_sub(items.len());
        if count > remaining {
            items.extend(page_items.into_iter().take(remaining));
            *truncated = true;
            break;
        }
        items.extend(page_items);
        if count < 100 || items.len() >= max_items {
            if count == 100 && items.len() >= max_items {
                *truncated = true;
            }
            break;
        }
        page += 1;
    }
    Ok(items)
}

async fn pull_files(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    number: u64,
) -> Result<Vec<PullFile>, JobError> {
    let mut truncated = false;
    let raw = list(
        client,
        api,
        token,
        &format!("/repos/{repo}/pulls/{number}/files"),
        300,
        &mut truncated,
    )
    .await?;
    let mut files = Vec::new();
    for item in raw {
        let Some(path) = item.get("filename").and_then(Value::as_str) else {
            continue;
        };
        let diff_patch = item
            .get("patch")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let added_lines = added_rule_lines(diff_patch);
        if !added_lines.is_empty() {
            files.push(PullFile {
                path: path.to_owned(),
                added_lines,
            });
        }
    }
    Ok(files)
}

/// Added lines from a unified diff patch that carry a rule-relevant marker.
#[must_use]
pub fn added_rule_lines(patch: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for raw in patch.lines() {
        if raw.starts_with("+++") || !raw.starts_with('+') {
            continue;
        }
        let line = raw[1..].trim();
        if line.is_empty() || line.len() > 512 {
            continue;
        }
        if is_rule_relevant_added_line(line) && !lines.iter().any(|existing| existing == line) {
            lines.push(line.to_owned());
            if lines.len() >= MAX_ADDED_LINES_PER_FILE {
                break;
            }
        }
    }
    lines.sort();
    lines
}

/// Issue numbers named by closing keywords in a pull-request body.
#[must_use]
pub fn closing_issues(body: &str) -> Vec<u64> {
    let mut issues: Vec<u64> = CLOSING_REF
        .captures_iter(body)
        .filter_map(|capture| capture.get(1)?.as_str().parse::<u64>().ok())
        .collect();
    issues.sort_unstable();
    issues.dedup();
    issues
}

async fn get_json(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    path: &str,
) -> Result<Value, JobError> {
    let response = github(client, api, token, reqwest::Method::GET, path, None).await?;
    if !response.status.is_success() {
        return Err(github_failed(response.status, &response.body, path));
    }
    Ok(response.body)
}

fn number(item: &Value, field: &str) -> u64 {
    item.get(field).and_then(Value::as_u64).unwrap_or_default()
}

fn bounded_text(text: &str) -> String {
    text.chars().take(MAX_BODY_CHARS).collect()
}

fn error(code: &str, message: &str) -> JobError {
    JobError {
        code: code.to_owned(),
        message: message.to_owned(),
        details: None,
        retryable: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_refs_are_parsed_and_deduplicated() {
        let body = "Closes #12\nFixes #34, fixes #12\nResolves #56\nnot #99";
        assert_eq!(closing_issues(body), vec![12, 34, 56]);
    }

    #[test]
    fn only_rule_relevant_added_lines_are_kept() {
        let patch = "@@ -1 +1 @@\n-old\n+todo!()\n+let x = 1;\n+#[ignore]\n+// TODO later\n";
        assert_eq!(
            added_rule_lines(patch),
            vec![
                "#[ignore]".to_owned(),
                "// TODO later".to_owned(),
                "todo!()".to_owned()
            ]
        );
    }

    #[test]
    fn snapshot_validation_requires_repo_for_snapshot_mode() {
        let spec = ClosureAuditSpec {
            mode: Some("snapshot".to_owned()),
            ..ClosureAuditSpec::default()
        };
        assert!(crate::closure_audit::validate_spec(&spec).is_err());
    }
}
