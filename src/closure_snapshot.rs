//! Read-only capture of a normalized closure snapshot from GitHub.
//!
//! This is the only impure part of the closure audit: it reads closed issues, closed pull
//! requests and added marker lines from an allowlisted repository with the worker's GitHub App
//! installation token, and returns a bounded `coding.closures/1` document. The audit itself is a
//! pure function over that snapshot and a source tree.
//!
//! Request budget: comments are read only for completed closed issues (the audit never reads
//! pull comments); pull files only for merged pull requests that close a completed issue. Closing
//! links come from closing keywords in the pull title/body and, for completed issues still
//! unlinked, GitHub's `closedByPullRequestsReferences` GraphQL field (a read-only POST).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use serde_json::{Value, json};

use crate::closure_audit::{
    CLOSURE_SNAPSHOT_SCHEMA, ClosedIssue, ClosedPull, ClosureAuditSpec, ClosureSnapshot, PullFile,
    is_rule_relevant_added_line, is_rule_scope_path,
};
use crate::deliver::{github, github_failed};
use crate::domain::JobError;
use crate::github_app::GitHubApp;

const DEFAULT_MAX_ISSUES: u32 = 500;
const DEFAULT_MAX_PULLS: u32 = 200;
/// Complete issue bodies are kept up to this length (conveyor's longest closed body is ~84k).
const MAX_BODY_CHARS: usize = 100_000;
/// Body length used when the snapshot budget is under pressure.
const TRIM_BODY_CHARS: usize = 16_000;
/// Pull body length used on the second budget attempt.
const TRIM_PULL_BODY_CHARS: usize = 2_000;
const MAX_ADDED_LINES_PER_FILE: usize = 100;
const MAX_PAGES: u32 = 100;
/// The most conversation comments captured per issue (one page).
const MAX_COMMENTS_PER_ITEM: usize = 10;
/// The most characters captured from one comment.
const MAX_COMMENT_CHARS: usize = 1_000;
/// The most concurrent comment requests in flight.
const MAX_COMMENT_CONCURRENCY: usize = 6;
/// The most concurrent pull-file requests in flight.
const MAX_FILE_CONCURRENCY: usize = 4;
/// The most issues queried in one GraphQL request.
const GRAPHQL_BATCH_SIZE: usize = 40;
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

    let mut sections: BTreeSet<String> = BTreeSet::new();
    let max_issues = usize::try_from(spec.max_issues.unwrap_or(DEFAULT_MAX_ISSUES)).unwrap_or(500);
    let max_pulls = usize::try_from(spec.max_pulls.unwrap_or(DEFAULT_MAX_PULLS)).unwrap_or(200);

    let raw_issues = list_issues(
        &client,
        &api,
        &token,
        &format!("/repos/{repo}/issues?state=closed"),
        max_issues,
        "issues",
        &mut sections,
    )
    .await?;
    let raw_open = list_issues(
        &client,
        &api,
        &token,
        &format!("/repos/{repo}/issues?state=open"),
        max_issues,
        "open_issues",
        &mut sections,
    )
    .await?;
    let raw_pulls = list(
        &client,
        &api,
        &token,
        &format!("/repos/{repo}/pulls?state=closed"),
        max_pulls,
        "pulls",
        &mut sections,
    )
    .await?;

    let raw_closed_issues: Vec<&Value> = raw_issues
        .iter()
        .filter(|item| item.get("pull_request").is_none())
        .collect();
    let mut completed: BTreeSet<u64> = BTreeSet::new();
    let mut issues: Vec<ClosedIssue> = Vec::with_capacity(raw_closed_issues.len());
    for item in raw_closed_issues {
        let issue_number = number(item, "number");
        let state_reason = item
            .get("state_reason")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if state_reason
            .as_deref()
            .is_none_or(|reason| reason.eq_ignore_ascii_case("completed"))
        {
            completed.insert(issue_number);
        }
        let raw_body = item.get("body").and_then(Value::as_str).unwrap_or_default();
        if raw_body.chars().count() > MAX_BODY_CHARS {
            sections.insert("bodies".to_owned());
        }
        issues.push(ClosedIssue {
            number: issue_number,
            title: bounded_text(
                item.get("title")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            ),
            state_reason,
            body: bounded_text(raw_body),
            comments: Vec::new(),
            closing_prs: Vec::new(),
        });
    }
    let mut open_issues: Vec<u64> = raw_open
        .iter()
        .filter(|item| item.get("pull_request").is_none())
        .map(|item| number(item, "number"))
        .collect();
    open_issues.sort_unstable();
    open_issues.dedup();

    let mut pulls: Vec<ClosedPull> = Vec::with_capacity(raw_pulls.len());
    for item in &raw_pulls {
        let title = bounded_text(
            item.get("title")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        );
        let body = bounded_text(item.get("body").and_then(Value::as_str).unwrap_or_default());
        let closing = closing_issues(&format!("{title}\n{body}"));
        pulls.push(ClosedPull {
            number: number(item, "number"),
            title,
            merged: item.get("merged_at").is_some_and(|value| !value.is_null()),
            merge_commit: item
                .get("merge_commit_sha")
                .and_then(Value::as_str)
                .map(str::to_owned),
            body,
            comments: Vec::new(),
            closing_issues: closing,
            files: Vec::new(),
        });
    }

    // Closing links: keywords already parsed per pull; ask GitHub for its authoritative linked
    // pull requests for completed issues that no keyword linked.
    let mut closing_by_issue: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for pull in &pulls {
        for issue_number in &pull.closing_issues {
            closing_by_issue
                .entry(*issue_number)
                .or_default()
                .push(pull.number);
        }
    }
    let unresolved: Vec<u64> = completed
        .iter()
        .copied()
        .filter(|issue_number| !closing_by_issue.contains_key(issue_number))
        .collect();
    let linked =
        linked_pulls_for_issues(&client, &api, &token, repo, &unresolved, &mut sections).await;
    for (issue_number, numbers) in linked {
        closing_by_issue
            .entry(issue_number)
            .or_default()
            .extend(numbers);
    }
    for issue in &mut issues {
        if let Some(numbers) = closing_by_issue.get(&issue.number) {
            issue.closing_prs = numbers.clone();
        }
    }

    let comment_numbers: Vec<u64> = completed.iter().copied().collect();
    let comments =
        comments_for_many(&client, &api, &token, repo, comment_numbers, &mut sections).await?;
    for issue in &mut issues {
        if let Some(issue_comments) = comments.get(&issue.number) {
            issue.comments.clone_from(issue_comments);
        }
    }

    let completed_closing_prs: BTreeSet<u64> = issues
        .iter()
        .filter(|issue| completed.contains(&issue.number))
        .flat_map(|issue| issue.closing_prs.iter().copied())
        .collect();
    let files_for: Vec<u64> = pulls
        .iter()
        .filter(|pull| pull.merged && completed_closing_prs.contains(&pull.number))
        .map(|pull| pull.number)
        .collect();
    let files = pull_files_for_many(&client, &api, &token, repo, &files_for, &mut sections).await?;
    for pull in &mut pulls {
        if let Some(change_files) = files.get(&pull.number) {
            pull.files.clone_from(change_files);
        }
    }

    let budget = crate::closure_audit::MAX_SNAPSHOT_BYTES.saturating_sub(SNAPSHOT_JSON_HEADROOM);
    let issues_budget = budget.saturating_mul(60) / 100;
    let pulls_budget = budget.saturating_sub(issues_budget);

    let (assembled_issues, fit) = accumulate_issues(&issues, issues_budget);
    let mut assembled_issues = if fit {
        assembled_issues
    } else {
        let mut no_comments = issues.clone();
        for issue in &mut no_comments {
            issue.comments.clear();
        }
        let (without_comments, fit_without_comments) =
            accumulate_issues(&no_comments, issues_budget);
        if fit_without_comments {
            sections.insert("comments".to_owned());
            without_comments
        } else {
            let mut trimmed = no_comments;
            for issue in &mut trimmed {
                if issue.body.chars().count() > TRIM_BODY_CHARS {
                    issue.body = issue.body.chars().take(TRIM_BODY_CHARS).collect();
                }
            }
            let (trimmed_issues, fit_trimmed) = accumulate_issues(&trimmed, issues_budget);
            sections.insert("comments".to_owned());
            sections.insert("bodies".to_owned());
            if fit_trimmed {
                trimmed_issues
            } else {
                sections.insert("issues".to_owned());
                trimmed_issues
            }
        }
    };

    let mut assembled_pulls = {
        let (full, fit_full) = accumulate_pulls(&pulls, pulls_budget);
        if fit_full {
            full
        } else {
            let mut trimmed = pulls.clone();
            for pull in &mut trimmed {
                pull.body = pull.body.chars().take(TRIM_PULL_BODY_CHARS).collect();
            }
            let (trimmed_pulls, fit_trimmed) = accumulate_pulls(&trimmed, pulls_budget);
            sections.insert("bodies".to_owned());
            if fit_trimmed {
                trimmed_pulls
            } else {
                sections.insert("pulls".to_owned());
                trimmed_pulls
            }
        }
    };

    assembled_issues.sort_by_key(|issue| issue.number);
    assembled_pulls.sort_by_key(|pull| pull.number);
    let truncated_sections: Vec<String> = sections.iter().cloned().collect();
    let mut snapshot = ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        repo: Some(repo.to_owned()),
        as_of: spec.as_of.clone(),
        source_commit: None,
        issues: assembled_issues,
        pulls: assembled_pulls,
        open_issues,
        truncated: !truncated_sections.is_empty(),
        truncated_sections,
    };
    while json_len(&snapshot) > crate::closure_audit::MAX_SNAPSHOT_BYTES {
        let section = if snapshot.pulls.pop().is_some() {
            "pulls"
        } else if snapshot.issues.pop().is_some() {
            "issues"
        } else {
            break;
        };
        snapshot.truncated = true;
        if !snapshot
            .truncated_sections
            .iter()
            .any(|name| name == section)
        {
            snapshot.truncated_sections.push(section.to_owned());
        }
    }
    snapshot.truncated_sections.sort();
    snapshot.truncated_sections.dedup();
    Ok(snapshot)
}

fn accumulate_issues(issues: &[ClosedIssue], budget: usize) -> (Vec<ClosedIssue>, bool) {
    let mut out = Vec::new();
    let mut used = 0usize;
    for issue in issues {
        let len = json_len(issue);
        if used.saturating_add(len) > budget {
            return (out, false);
        }
        used += len;
        out.push(issue.clone());
    }
    (out, true)
}

fn accumulate_pulls(pulls: &[ClosedPull], budget: usize) -> (Vec<ClosedPull>, bool) {
    let mut out = Vec::new();
    let mut used = 0usize;
    for pull in pulls {
        let len = json_len(pull);
        if used.saturating_add(len) > budget {
            return (out, false);
        }
        used += len;
        out.push(pull.clone());
    }
    (out, true)
}

fn json_len<T: serde::Serialize>(value: &T) -> usize {
    serde_json::to_string(value).map_or(0, |json| json.len() + 1)
}

type Comments = Vec<String>;
type CommentTask = Result<(u64, Comments, bool), JobError>;
type FileTask = Result<(u64, Vec<PullFile>, bool), JobError>;

async fn comments_for_many(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    numbers: Vec<u64>,
    sections: &mut BTreeSet<String>,
) -> Result<BTreeMap<u64, Comments>, JobError> {
    let mut results = BTreeMap::new();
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
        if was_truncated {
            sections.insert("comments".to_owned());
        }
        results.insert(number, comments);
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
        Ok::<_, JobError>((number, comments, was_truncated))
    });
}

async fn comments_for_one(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    number: u64,
) -> Result<(Comments, bool), JobError> {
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

async fn pull_files_for_many(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    numbers: &[u64],
    sections: &mut BTreeSet<String>,
) -> Result<BTreeMap<u64, Vec<PullFile>>, JobError> {
    let mut results = BTreeMap::new();
    if numbers.is_empty() {
        return Ok(results);
    }
    let mut queue = numbers.iter().copied();
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..MAX_FILE_CONCURRENCY {
        let Some(number) = queue.next() else {
            break;
        };
        spawn_pull_files(
            &mut set,
            client.clone(),
            api.to_owned(),
            token.to_owned(),
            repo.to_owned(),
            number,
        );
    }
    while let Some(joined) = set.join_next().await {
        let (number, files, was_truncated) = joined.map_err(|join_error| {
            error(
                "github_api_error",
                &format!("a pull-file reader task failed: {join_error}"),
            )
        })??;
        if was_truncated {
            sections.insert("files".to_owned());
        }
        results.insert(number, files);
        if let Some(number) = queue.next() {
            spawn_pull_files(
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

fn spawn_pull_files(
    set: &mut tokio::task::JoinSet<FileTask>,
    client: reqwest::Client,
    api: String,
    token: String,
    repo: String,
    number: u64,
) {
    set.spawn(async move {
        let (files, was_truncated) = pull_files(&client, &api, &token, &repo, number).await?;
        Ok::<_, JobError>((number, files, was_truncated))
    });
}

/// Read GitHub's authoritative linked pull requests for completed issues that no closing
/// keyword in a pull title or body linked. Read-only GraphQL (`closedByPullRequestsReferences`),
/// aliased in batches. A failed or errored batch marks the `links` section truncated so absence
/// claims stay `unverified`.
async fn linked_pulls_for_issues(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    issue_numbers: &[u64],
    sections: &mut BTreeSet<String>,
) -> BTreeMap<u64, Vec<u64>> {
    let mut linked: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    if issue_numbers.is_empty() {
        return linked;
    }
    let Some((owner, name)) = repo.split_once('/') else {
        sections.insert("links".to_owned());
        return linked;
    };
    for chunk in issue_numbers.chunks(GRAPHQL_BATCH_SIZE) {
        let mut fields = String::new();
        for issue_number in chunk {
            let _ = write!(
                fields,
                " i{issue_number}: issue(number: {issue_number}) {{ closedByPullRequestsReferences(first: 20) {{ nodes {{ number }} }} }}"
            );
        }
        let query = format!(
            "query($owner: String!, $name: String!) {{ repository(owner: $owner, name: $name) {{ {fields} }} }}"
        );
        let body = json!({"query": query, "variables": {"owner": owner, "name": name}});
        let response = match github(
            client,
            api,
            token,
            reqwest::Method::POST,
            "/graphql",
            Some(&body),
        )
        .await
        {
            Ok(response) if response.status.is_success() => response,
            _ => {
                sections.insert("links".to_owned());
                continue;
            }
        };
        if response.body.get("errors").is_some() {
            sections.insert("links".to_owned());
        }
        let Some(repository) = response
            .body
            .get("data")
            .and_then(|data| data.get("repository"))
        else {
            sections.insert("links".to_owned());
            continue;
        };
        for issue_number in chunk {
            let Some(nodes) = repository
                .get(format!("i{issue_number}"))
                .and_then(|issue| issue.get("closedByPullRequestsReferences"))
                .and_then(|references| references.get("nodes"))
                .and_then(Value::as_array)
            else {
                continue;
            };
            let numbers: Vec<u64> = nodes
                .iter()
                .filter_map(|node| node.get("number").and_then(Value::as_u64))
                .collect();
            if !numbers.is_empty() {
                linked.insert(*issue_number, numbers);
            }
        }
    }
    linked
}

/// Page an `/issues` listing until `max_items` **issues** (not pull requests) are captured.
/// GitHub returns pull requests in the issues endpoint, so a raw item cap would spend its
/// budget on PRs; conveyor's 1,561 closed issues sit among 1,547 closed PRs.
async fn list_issues(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    base: &str,
    max_items: usize,
    section: &str,
    sections: &mut BTreeSet<String>,
) -> Result<Vec<Value>, JobError> {
    let mut items = Vec::new();
    let mut page = 1u32;
    loop {
        if page > MAX_PAGES {
            sections.insert(section.to_owned());
            break;
        }
        let separator = if base.contains('?') { '&' } else { '?' };
        let path = format!("{base}{separator}per_page=100&page={page}");
        let value = get_json(client, api, token, &path).await?;
        let page_items = value.as_array().cloned().unwrap_or_default();
        let count = page_items.len();
        for item in page_items {
            if item.get("pull_request").is_some() {
                continue;
            }
            if items.len() >= max_items {
                sections.insert(section.to_owned());
                return Ok(items);
            }
            items.push(item);
        }
        if count < 100 {
            break;
        }
        if items.len() >= max_items {
            sections.insert(section.to_owned());
            break;
        }
        page += 1;
    }
    Ok(items)
}

async fn list(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    base: &str,
    max_items: usize,
    section: &str,
    sections: &mut BTreeSet<String>,
) -> Result<Vec<Value>, JobError> {
    let mut items = Vec::new();
    let mut page = 1u32;
    loop {
        if page > MAX_PAGES {
            sections.insert(section.to_owned());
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
            sections.insert(section.to_owned());
            break;
        }
        items.extend(page_items);
        if count < 100 || items.len() >= max_items {
            if count == 100 && items.len() >= max_items {
                sections.insert(section.to_owned());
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
    let mut sections = BTreeSet::new();
    let raw = list(
        client,
        api,
        token,
        &format!("/repos/{repo}/pulls/{number}/files"),
        300,
        "files",
        &mut sections,
    )
    .await?;
    truncated |= sections.contains("files");
    let mut files = Vec::new();
    for item in raw {
        let Some(path) = item.get("filename").and_then(Value::as_str) else {
            continue;
        };
        if !is_rule_scope_path(path) {
            continue;
        }
        let diff_patch = item
            .get("patch")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let added_lines = added_rule_lines(diff_patch, path);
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
pub fn added_rule_lines(unified_diff: &str, path: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for raw in unified_diff.lines() {
        if raw.starts_with("+++") || !raw.starts_with('+') {
            continue;
        }
        let line = raw[1..].trim();
        if line.is_empty() || line.len() > 512 {
            continue;
        }
        if is_rule_relevant_added_line(path, line) && !lines.iter().any(|existing| existing == line)
        {
            lines.push(line.to_owned());
            if lines.len() >= MAX_ADDED_LINES_PER_FILE {
                break;
            }
        }
    }
    lines.sort();
    lines
}

/// Issue numbers named by closing keywords in a pull title or body.
#[must_use]
pub fn closing_issues(text: &str) -> Vec<u64> {
    let mut issues: Vec<u64> = CLOSING_REF
        .captures_iter(text)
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
    // `github` already retries three attempts and honours Retry-After and a rate-limit reset;
    // the collector doubles that with a longer exponential backoff because a large snapshot
    // makes thousands of requests and GitHub answers intermittent 502/503/504 under that load.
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
            added_rule_lines(patch, "src/lib.rs"),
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
