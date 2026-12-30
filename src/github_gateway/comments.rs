//! Conversation comments of issues and pull requests: list them, and change the App's own.
//!
//! GitHub lets an App with issue write access change anybody's comment. The gateway compares the
//! comment's author with the token's own identity first and refuses every other comment.

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use super::{
    Api, GithubOp, GithubRequest, MAX_BODY_BYTES, MAX_PAGE, MAX_PER_PAGE, clip_text, need,
    permission_denied, query_string, required_text,
};
use crate::error::AppError;

/// Most comment text in one answer. GitHub's longest comment, 65,536 characters, always fits.
const MAX_LIST_BODY_BYTES: usize = 256 * 1024;

/// `issues_comments_list`: one page of comments, oldest first.
pub(super) async fn list(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    let number = need(req.issue_number, "issue_number")?;
    let page = req.page.unwrap_or(1);
    let per_page = req.per_page.unwrap_or(30).min(MAX_PER_PAGE);
    let path = format!(
        "/repos/{repo}/issues/{number}/comments{}",
        query_string(&[
            ("page", page.to_string()),
            ("per_page", per_page.to_string()),
        ])
    );
    let answer = api.expect_ok(Method::GET, &path, None).await?;
    let found = answer.as_array().map_or(&[][..], Vec::as_slice);
    let mut room = MAX_LIST_BODY_BYTES;
    let mut shortened = 0usize;
    let mut comments = Vec::with_capacity(found.len());
    for comment in found {
        let text = comment["body"].as_str().unwrap_or_default();
        let (body, clipped) = clip_text(text, room);
        room -= body.len();
        shortened += usize::from(clipped);
        comments.push(json!({
            "id": comment["id"],
            "author": comment["user"]["login"],
            "author_type": comment["user"]["type"],
            "author_association": comment["author_association"],
            "created_at": comment["created_at"],
            "updated_at": comment["updated_at"],
            "url": comment["html_url"],
            "body": body,
            "body_bytes": text.len(),
            "body_truncated": clipped,
        }));
    }
    let full = u64::try_from(found.len()).is_ok_and(|count| count >= u64::from(per_page));
    Ok(json!({
        "repo": repo,
        "issue_number": number,
        "count": comments.len(),
        "comments": comments,
        "page": page,
        "per_page": per_page,
        "next": (full && page < MAX_PAGE).then_some(page + 1),
        "shortened_bodies": shortened,
    }))
}

/// Check the comment id, and the body of an edit.
pub(super) fn validate(req: &GithubRequest) -> Result<(), AppError> {
    need(req.comment_id, "comment_id")?;
    if req.op == GithubOp::IssuesCommentEdit {
        required_text("body", req.body.as_deref(), MAX_BODY_BYTES)?;
    }
    Ok(())
}

/// Edit or delete one conversation comment of an issue or pull request.
pub(super) async fn change(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    let id = need(req.comment_id, "comment_id")?;
    let path = format!("/repos/{repo}/issues/comments/{id}");
    let comment = api.expect_ok(Method::GET, &path, None).await?;
    let own = own_login(api).await?;
    let author = &comment["user"];
    let written_by_app = author["type"] == "Bot"
        && author["login"]
            .as_str()
            .is_some_and(|login| login.eq_ignore_ascii_case(&own));
    if !written_by_app {
        return Err(permission_denied(format!(
            "comment {id} was not written by this GitHub App ({own}); only its own comments can be \
             edited or deleted"
        )));
    }
    if req.op == GithubOp::IssuesCommentDelete {
        api.expect_ok(Method::DELETE, &path, None).await?;
        return Ok(json!({ "repo": repo, "comment_id": id, "deleted": true }));
    }
    let body = need(req.body.as_deref(), "body")?;
    let edited = api
        .expect_ok(Method::PATCH, &path, Some(&json!({ "body": body })))
        .await?;
    Ok(json!({
        "repo": repo,
        "comment_id": id,
        "edited": true,
        "url": edited["html_url"],
        "updated_at": edited["updated_at"],
    }))
}

/// The login the gateway's token acts as.
async fn own_login(api: &Api<'_>) -> Result<String, AppError> {
    let answer = api.graphql("query { viewer { login } }", json!({})).await?;
    match answer["data"]["viewer"]["login"].as_str() {
        Some(login) if !login.is_empty() => Ok(login.to_owned()),
        _ => Err(AppError::coded(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            "GitHub did not name the App's own login, so the comment's author cannot be checked",
        )),
    }
}
