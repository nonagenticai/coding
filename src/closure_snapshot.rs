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
const MAX_BODY_CHARS: usize = 16_000;
const MAX_ADDED_LINES_PER_FILE: usize = 100;
const MAX_PAGES: u32 = 100;
/// The most conversation comments captured per issue or pull request (one page).
const MAX_COMMENTS_PER_ITEM: usize = 10;
/// The most characters captured from one comment.
const MAX_COMMENT_CHARS: usize = 1_000;
/// The most concurrent comment requests in flight.
const MAX_COMMENT_CONCURRENCY: usize = 4;
/// Headroom left below the accepted snapshot cap for the envelope around the items.
const SNAPSHOT_JSON_HEADROOM: usize = 64 * 1024;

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
    let allowlist = crate::allowlist::configured_source_repos();
    fetch_with_allowlist(github_app, spec, &allowlist).await
}

/// Fetch a closure snapshot using an explicit read allowlist instead of the process environment.
///
/// # Errors
///
/// The same errors as [`fetch`], with `source_repo_not_allowed` decided against `allowlist`.
#[allow(clippy::too_many_lines)]
pub async fn fetch_with_allowlist(
    github_app: Option<&GitHubApp>,
    spec: &ClosureAuditSpec,
    allowlist: &[String],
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
    if !crate::allowlist::repo_allowed(allowlist, repo) {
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

    let raw_closed_issues: Vec<&Value> = raw_issues
        .iter()
        .filter(|item| item.get("pull_request").is_none())
        .collect();
    let mut numbers: Vec<u64> = raw_closed_issues
        .iter()
        .map(|item| number(item, "number"))
        .collect();
    numbers.extend(raw_pulls.iter().map(|item| number(item, "number")));
    let comments = comments_for_many(&client, &api, &token, repo, numbers, &mut truncated).await?;

    let budget = crate::closure_audit::MAX_SNAPSHOT_BYTES.saturating_sub(SNAPSHOT_JSON_HEADROOM);
    // Reserve most of the budget for issues, which carry the completion claims and DoD text,
    // while keeping room for pulls so a large issue history cannot starve PR capture.
    let issues_budget = budget.saturating_mul(70) / 100;
    let mut used = 0usize;
    let mut issues: Vec<ClosedIssue> = Vec::new();
    for item in raw_closed_issues {
        let issue_number = number(item, "number");
        let (issue_comments, comments_truncated) =
            comments.get(&issue_number).cloned().unwrap_or_default();
        truncated |= comments_truncated;
        let issue = ClosedIssue {
            number: issue_number,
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
            comments: issue_comments,
            closing_prs: Vec::new(),
        };
        let len = json_len(&issue);
        if used.saturating_add(len) > issues_budget {
            truncated = true;
            break;
        }
        used += len;
        issues.push(issue);
    }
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
        let (pull_comments, comments_truncated) =
            comments.get(&pr_number).cloned().unwrap_or_default();
        truncated |= comments_truncated;
        let mut pull = ClosedPull {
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
            comments: pull_comments,
            closing_issues,
            files: Vec::new(),
        };
        let base_len = json_len(&pull);
        if used.saturating_add(base_len) > budget {
            truncated = true;
            break;
        }
        let (files, files_truncated) = pull_files(&client, &api, &token, repo, pr_number).await?;
        truncated |= files_truncated;
        pull.files = files;
        let len = json_len(&pull);
        if used.saturating_add(len) > budget {
            truncated = true;
            break;
        }
        used += len;
        pulls.push(pull);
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

    let mut snapshot = ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        repo: Some(repo.to_owned()),
        as_of: spec.as_of.clone(),
        source_commit: None,
        issues,
        pulls,
        open_issues,
        truncated,
    };
    while json_len(&snapshot) > crate::closure_audit::MAX_SNAPSHOT_BYTES {
        if snapshot.pulls.pop().is_none() && snapshot.issues.pop().is_none() {
            break;
        }
        snapshot.truncated = true;
    }
    Ok(snapshot)
}

fn json_len<T: serde::Serialize>(value: &T) -> usize {
    serde_json::to_string(value).map_or(0, |json| json.len() + 1)
}

type Comments = (Vec<String>, bool);
type CommentTask = Result<(u64, Vec<String>, bool), JobError>;

async fn comments_for_many(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    numbers: Vec<u64>,
    truncated: &mut bool,
) -> Result<std::collections::BTreeMap<u64, Comments>, JobError> {
    let mut results = std::collections::BTreeMap::new();
    if numbers.is_empty() {
        return Ok(results);
    }
    let mut queue = numbers.into_iter();
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..MAX_COMMENT_CONCURRENCY {
        let Some(number) = queue.next() else {
            break;
        };
        spawn_comments(
            &mut set,
            client.clone(),
            api.to_owned(),
            token.to_owned(),
            repo.to_owned(),
            number,
        );
    }
    while let Some(joined) = set.join_next().await {
        let (number, comments, was_truncated) = joined.map_err(|join_error| {
            error(
                "github_api_error",
                &format!("a comment reader task failed: {join_error}"),
            )
        })??;
        *truncated |= was_truncated;
        results.insert(number, (comments, was_truncated));
        if let Some(number) = queue.next() {
            spawn_comments(
                &mut set,
                client.clone(),
                api.to_owned(),
                token.to_owned(),
                repo.to_owned(),
                number,
            );
        }
    }
    Ok(results)
}

fn spawn_comments(
    set: &mut tokio::task::JoinSet<CommentTask>,
    client: reqwest::Client,
    api: String,
    token: String,
    repo: String,
    number: u64,
) {
    set.spawn(async move {
        let (comments, was_truncated) =
            comments_for_one(&client, &api, &token, &repo, number).await?;
        Ok::<(u64, Vec<String>, bool), JobError>((number, comments, was_truncated))
    });
}

async fn comments_for_one(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    number: u64,
) -> Result<Comments, JobError> {
    let path = format!("/repos/{repo}/issues/{number}/comments?per_page=100&page=1");
    let value = get_json(client, api, token, &path).await?;
    let items = value.as_array().cloned().unwrap_or_default();
    let mut was_truncated = items.len() > MAX_COMMENTS_PER_ITEM;
    let mut comments = Vec::new();
    for item in items.into_iter().take(MAX_COMMENTS_PER_ITEM) {
        let body = item.get("body").and_then(Value::as_str).unwrap_or_default();
        if body.chars().count() > MAX_COMMENT_CHARS {
            was_truncated = true;
        }
        comments.push(body.chars().take(MAX_COMMENT_CHARS).collect());
    }
    Ok((comments, was_truncated))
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
) -> Result<(Vec<PullFile>, bool), JobError> {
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
    Ok((files, truncated))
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
    // `github` already retries three attempts; the collector doubles that with a longer
    // exponential backoff because a large snapshot makes thousands of requests and GitHub
    // answers intermittent 502/503/504 under that load.
    let mut attempt = 0u32;
    loop {
        let response = github(client, api, token, reqwest::Method::GET, path, None).await?;
        if response.status.is_success() {
            return Ok(response.body);
        }
        if response.status.is_server_error() && attempt < 3 {
            attempt += 1;
            tokio::time::sleep(Duration::from_millis(1_000 * 2u64.pow(attempt))).await;
            continue;
        }
        return Err(github_failed(response.status, &response.body, path));
    }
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
