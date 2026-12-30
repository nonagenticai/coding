//! `issues_comment_edit` and `issues_comment_delete`: change a comment the App itself wrote.
//!
//! GitHub lets an App with issue write access change anybody's comment. The gateway compares the
//! comment's author with the token's own identity first and refuses every other comment.

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use super::{Api, GithubOp, GithubRequest, MAX_BODY_BYTES, need, permission_denied, required_text};
use crate::error::AppError;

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
