//! `code_search`, `issues_search` and `pulls_search`: search held inside one allowlisted repository.
//!
//! The scope qualifiers are the gateway's. A caller's query may use only the qualifiers listed
//! here, so it cannot add a `repo:`, `org:` or `user:` of its own, and boolean operators and
//! grouping are refused because they could move the scope into one branch of an `OR`. The answer is
//! checked again: an item that is not from the repository is dropped, and GitHub's total is given
//! only when the page shows that it counts this repository.

use reqwest::Method;
use serde_json::{Value, json};

use super::{
    Api, GithubOp, GithubRequest, MAX_CODE_QUERY_BYTES, MAX_PER_PAGE, MAX_SEARCH_ITEMS,
    array_field, bad, need, push_paging, query_string, required_text,
};
use crate::error::AppError;

/// Code-search qualifiers that narrow a search and cannot widen its scope.
const CODE_QUALIFIERS: &[&str] = &["extension", "filename", "in", "language", "path", "size"];

/// Issue-search qualifiers that narrow a search and cannot widen its scope.
const ISSUE_QUALIFIERS: &[&str] = &[
    "assignee",
    "author",
    "base",
    "closed",
    "commenter",
    "comments",
    "created",
    "draft",
    "head",
    "in",
    "involves",
    "is",
    "label",
    "linked",
    "mentions",
    "merged",
    "milestone",
    "no",
    "reason",
    "review",
    "review-requested",
    "reviewed-by",
    "sort",
    "state",
    "status",
    "updated",
];

/// `is:` values; the item type is the operation's.
const IS_VALUES: &[&str] = &[
    "blocked", "blocking", "closed", "draft", "locked", "merged", "open", "queued", "unlocked",
    "unmerged",
];

/// Check the caller's query.
pub(super) fn validate(req: &GithubRequest) -> Result<(), AppError> {
    required_text("query", req.query.as_deref(), MAX_CODE_QUERY_BYTES)?;
    let allowed = if req.op == GithubOp::CodeSearch {
        CODE_QUALIFIERS
    } else {
        ISSUE_QUALIFIERS
    };
    check_query(need(req.query.as_deref(), "query")?, allowed)
}

/// `code_search`: the repository's files that match.
pub(super) async fn code(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    let query = need(req.query.as_deref(), "query")?.trim();
    let per_page = req.per_page.unwrap_or(30).min(MAX_PER_PAGE);
    let page = req.page.unwrap_or(1);
    let pairs = [
        ("q", format!("repo:{repo} {query}")),
        ("per_page", per_page.to_string()),
        ("page", page.to_string()),
    ];
    let path = format!("/search/code{}", query_string(&pairs));
    let answer = api.expect_ok(Method::GET, &path, None).await?;
    let found = array_field(&answer, "items");
    let items: Vec<Value> = found
        .iter()
        .filter(|item| {
            item["repository"]["full_name"]
                .as_str()
                .is_some_and(|home| home.eq_ignore_ascii_case(repo))
        })
        .take(MAX_SEARCH_ITEMS)
        .map(|item| {
            json!({
                "path": item["path"],
                "name": item["name"],
                "sha": item["sha"],
                "repository": item["repository"]["full_name"],
                "html_url": item["html_url"],
                "text_matches": item["text_matches"],
            })
        })
        .collect();
    let total = proven_total(&answer, found.len(), items.len());
    Ok(json!({
        "repo": repo,
        "query": query,
        "total_count": total,
        "truncated": total.is_some_and(|total| total > items.len() as u64),
        "items": items,
        "page": page,
        "per_page": per_page,
    }))
}

/// GitHub's total, when the page has items and all of them are the repository's.
///
/// The scope admits one repository, so such a page shows which one was counted. An empty page shows
/// nothing: a renamed repository, for example, is searched under its new name.
fn proven_total(answer: &Value, found: usize, kept: usize) -> Option<u64> {
    (kept > 0 && kept == found)
        .then(|| answer["total_count"].as_u64())
        .flatten()
}

/// Run the search and return the repository's items.
pub(super) async fn document(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    let query = need(req.query.as_deref(), "query")?.trim();
    let kind = if req.op == GithubOp::PullsSearch {
        "pull-request"
    } else {
        "issue"
    };
    let mut pairs = vec![("q", format!("repo:{repo} is:{kind} {query}"))];
    push_paging(&mut pairs, req);
    let path = format!("/search/issues{}", query_string(&pairs));
    let answer = api.expect_ok(Method::GET, &path, None).await?;
    let found = array_field(&answer, "items");
    let items: Vec<Value> = found
        .iter()
        .filter(|item| belongs_to(item, repo))
        .map(summary)
        .collect();
    Ok(json!({
        "repo": repo,
        "query": query,
        "count": items.len(),
        "total_count": proven_total(&answer, found.len(), items.len()),
        "incomplete_results": answer["incomplete_results"],
        "items": items,
    }))
}

fn belongs_to(item: &Value, repo: &str) -> bool {
    item["repository_url"]
        .as_str()
        .and_then(|url| url.split_once("/repos/"))
        .is_some_and(|(_, home)| home.eq_ignore_ascii_case(repo))
}

fn names(item: &Value, list: &str, key: &str) -> Vec<Value> {
    array_field(item, list)
        .iter()
        .map(|entry| entry[key].clone())
        .collect()
}

fn summary(item: &Value) -> Value {
    json!({
        "number": item["number"],
        "title": item["title"],
        "state": item["state"],
        "state_reason": item["state_reason"],
        "draft": item["draft"],
        "merged_at": item["pull_request"]["merged_at"],
        "author": item["user"]["login"],
        "labels": names(item, "labels", "name"),
        "assignees": names(item, "assignees", "login"),
        "milestone": item["milestone"]["title"],
        "comments": item["comments"],
        "created_at": item["created_at"],
        "updated_at": item["updated_at"],
        "closed_at": item["closed_at"],
        "url": item["html_url"],
    })
}

/// Accept words, quoted phrases and the `allowed` qualifiers; refuse everything else.
fn check_query(query: &str, allowed: &[&str]) -> Result<(), AppError> {
    if query
        .chars()
        .any(|character| character.is_control() || character == '\\')
    {
        return Err(bad(
            "query must not contain control characters or backslashes".to_owned(),
        ));
    }
    let mut rest = query.trim_start();
    while !rest.is_empty() {
        rest = check_term(rest, allowed)?.trim_start();
    }
    Ok(())
}

/// Check the term `text` starts with and return what follows it.
fn check_term<'a>(text: &'a str, allowed: &[&str]) -> Result<&'a str, AppError> {
    let end = text
        .find(|character: char| character.is_whitespace() || character == '"')
        .unwrap_or(text.len());
    let (word, rest) = text.split_at(end);
    if word.contains(['(', ')']) {
        return Err(bad(
            "query must not group terms with parentheses; quote text that contains them".to_owned(),
        ));
    }
    if matches!(word, "AND" | "OR" | "NOT") {
        return Err(bad(format!(
            "query must not use the {word} operator; terms are combined with AND, and a leading \
             - excludes one"
        )));
    }
    let bare = word.strip_prefix('-').unwrap_or(word);
    let value = match bare.split_once(':') {
        Some((name, value)) => {
            check_qualifier(name, value, allowed)?;
            value
        }
        None => bare,
    };
    let Some(quoted) = rest.strip_prefix('"') else {
        return Ok(rest);
    };
    // A quote inside a word could hide where GitHub splits it.
    let after = quoted.split_once('"').map(|(_, after)| after);
    match after {
        Some(after) if value.is_empty() && after.chars().next().is_none_or(char::is_whitespace) => {
            Ok(after)
        }
        _ => Err(bad(
            "query has a misplaced or unclosed double quote; quote a whole phrase or a whole \
             qualifier value"
                .to_owned(),
        )),
    }
}

fn check_qualifier(name: &str, value: &str, allowed: &[&str]) -> Result<(), AppError> {
    let name = name.to_ascii_lowercase();
    if !allowed.contains(&name.as_str()) {
        return Err(bad(format!(
            "query qualifier {name:?} is not allowed: the search is limited to repo. Quote text \
             that contains a colon. Allowed: {}",
            allowed.join(", ")
        )));
    }
    if name == "is" && !IS_VALUES.contains(&value.to_ascii_lowercase().as_str()) {
        return Err(bad(format!(
            "query is:{value} is not allowed; use one of {}",
            IS_VALUES.join(", ")
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_phrases_and_narrowing_qualifiers_are_accepted() {
        for query in [
            "flaky test",
            "\"error: mismatched types\" is:open",
            "label:\"status: ready\" -label:blocked no:assignee",
            "author:octo created:>=2026-01-01 sort:updated-desc",
            "-\"repo:other/repo\"",
            "nor android note",
            "IS:Closed",
        ] {
            assert!(check_query(query, ISSUE_QUALIFIERS).is_ok(), "{query}");
        }
        for query in [
            "fn main",
            "\"std::fs\" language:rust",
            "todo path:src/routes -filename:mod.rs extension:rs in:file size:>100",
        ] {
            assert!(check_query(query, CODE_QUALIFIERS).is_ok(), "{query}");
        }
    }

    #[test]
    fn a_query_cannot_leave_the_repository() {
        for query in [
            "repo:other/repo",
            "x REPO:other/repo",
            "-repo:acme/app",
            "org:other",
            "user:other",
            "owner:other",
            "project:other/1",
            "team:other/team",
            "x) OR (repo:other/repo",
            "x OR y",
            "NOT x",
            "(x",
            "label:\"a\"repo:other/repo",
            "x\"y\" z",
            "\"unclosed",
            "is:issue",
            "is:public",
            "repo:\"other/repo\"",
            "--repo:other/repo",
            "a\\\"b",
            "a\nb",
            "x\u{a0}repo:other/repo",
        ] {
            for allowed in [ISSUE_QUALIFIERS, CODE_QUALIFIERS] {
                assert!(check_query(query, allowed).is_err(), "{query:?}");
            }
        }
        for query in ["fork:true", "enterprise:other", "is:open", "std::fs"] {
            assert!(check_query(query, CODE_QUALIFIERS).is_err(), "{query:?}");
        }
    }
}
