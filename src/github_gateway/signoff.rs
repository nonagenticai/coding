//! Commits created through the Git data API with a `Signed-off-by` trailer that names the
//! identity GitHub itself recorded as the commit author.

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use super::Api;
use crate::error::AppError;

/// A created commit whose message carries its author's sign-off.
pub(super) struct SignedOffCommit {
    /// Sha of the commit.
    pub(super) sha: String,
    /// The full message, trailer included.
    pub(super) message: String,
    /// `Name <email>` as written in the trailer.
    pub(super) signed_off_by: String,
}

/// Create a single-parent commit signed off by the identity the token commits as.
///
/// An explicit `author` would lose GitHub's verified App signature, and the App's own name and
/// email are not known up front. So the commit is created once without the trailer to read the
/// author GitHub assigned (that object stays unreferenced), then once with it. The second author
/// must equal the signer, so a trailer never names somebody else.
pub(super) async fn create_signed_off_commit(
    api: &Api<'_>,
    repo: &str,
    message: &str,
    tree_sha: &str,
    parent_sha: &str,
) -> Result<SignedOffCommit, AppError> {
    let path = format!("/repos/{repo}/git/commits");
    let create =
        |message: &str| json!({"message": message, "tree": tree_sha, "parents": [parent_sha]});
    let probe = api
        .expect_ok(Method::POST, &path, Some(&create(message)))
        .await?;
    let signed_off_by = author_identity(&probe).ok_or_else(|| {
        identity_error(format!(
            "GitHub returned no usable author for a commit on {repo}, so it cannot be signed off"
        ))
    })?;
    let message = with_sign_off(message, &signed_off_by);
    let commit = api
        .expect_ok(Method::POST, &path, Some(&create(&message)))
        .await?;
    if author_identity(&commit).as_deref() != Some(signed_off_by.as_str()) {
        return Err(identity_error(format!(
            "GitHub recorded a different author than the sign-off for a commit on {repo}"
        )));
    }
    let sha = commit["sha"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| identity_error(format!("GitHub returned no sha for a commit on {repo}")))?;
    Ok(SignedOffCommit {
        sha,
        message,
        signed_off_by,
    })
}

fn identity_error(message: String) -> AppError {
    AppError::coded(StatusCode::BAD_GATEWAY, "github_api_error", message)
}

/// `Name <email>` of a created commit's author, when it can stand in a trailer line.
fn author_identity(commit: &Value) -> Option<String> {
    let name = commit["author"]["name"].as_str()?.trim();
    let email = commit["author"]["email"].as_str()?.trim();
    let unusable = |ch: char| ch.is_control() || ch == '<' || ch == '>';
    let (local, domain) = email.split_once('@')?;
    if name.is_empty()
        || local.is_empty()
        || domain.is_empty()
        || name.contains(unusable)
        || email.contains(|ch: char| unusable(ch) || ch.is_whitespace())
    {
        return None;
    }
    Some(format!("{name} <{email}>"))
}

/// `message` with a `Signed-off-by: {signer}` trailer, joined to an existing trailer block and
/// never repeated.
fn with_sign_off(message: &str, signer: &str) -> String {
    let message = message.trim_end();
    let trailer = format!("Signed-off-by: {signer}");
    if message.lines().any(|line| line == trailer) {
        return message.to_owned();
    }
    let ends_in_trailers = message.rsplit_once("\n\n").is_some_and(|(_, last)| {
        last.lines().all(|line| {
            line.split_once(": ").is_some_and(|(key, value)| {
                !key.is_empty()
                    && !value.trim().is_empty()
                    && key
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        })
    });
    let separator = if ends_in_trailers { "\n" } else { "\n\n" };
    format!("{message}{separator}{trailer}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGNER: &str = "app[bot] <7+app[bot]@users.noreply.github.com>";

    #[test]
    fn the_trailer_is_its_own_paragraph_or_joins_the_trailer_block() {
        assert_eq!(
            with_sign_off("lane: start\n", SIGNER),
            format!("lane: start\n\nSigned-off-by: {SIGNER}")
        );
        assert_eq!(
            with_sign_off("subject\n\nCo-Authored-By: A <a@example.test>", SIGNER),
            format!("subject\n\nCo-Authored-By: A <a@example.test>\nSigned-off-by: {SIGNER}")
        );
        // A subject that looks like `key: value` is not a trailer block.
        assert_eq!(
            with_sign_off("fix: thing", SIGNER),
            format!("fix: thing\n\nSigned-off-by: {SIGNER}")
        );
    }

    #[test]
    fn an_existing_identical_trailer_is_kept_and_another_signer_does_not_replace_it() {
        let signed = format!("subject\n\nSigned-off-by: {SIGNER}");
        assert_eq!(with_sign_off(&signed, SIGNER), signed);
        let other = "subject\n\nSigned-off-by: Other <other@example.test>";
        assert_eq!(
            with_sign_off(other, SIGNER),
            format!("{other}\nSigned-off-by: {SIGNER}")
        );
    }

    #[test]
    fn an_author_that_cannot_stand_in_a_trailer_is_refused() {
        let commit = |name: &str, email: &str| json!({"author": {"name": name, "email": email}});
        assert_eq!(
            author_identity(&commit("app[bot]", "7+app[bot]@users.noreply.github.com")).as_deref(),
            Some(SIGNER)
        );
        for (name, email) in [
            ("", "a@example.test"),
            ("a", ""),
            ("a", "no-at-sign"),
            ("a", "@example.test"),
            ("a", "a b@example.test"),
            ("a\nSigned-off-by: b", "a@example.test"),
            ("a <x>", "a@example.test"),
        ] {
            assert_eq!(
                author_identity(&commit(name, email)),
                None,
                "{name:?} {email:?}"
            );
        }
        assert_eq!(author_identity(&json!({"sha": "x"})), None);
    }
}
