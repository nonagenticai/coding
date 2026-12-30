//! Repository objects inside GitHub's answers.
//!
//! A pull request names the repository of its head and base, and a workflow run the repository of
//! its head. For a pull request from a fork, that is a repository the caller may not read.

use serde_json::Value;

use crate::allowlist::repo_allowed;

/// The fields GitHub puts such an object in: `head.repo` and `base.repo` of a pull request, also
/// where a check run or workflow run lists its `pull_requests`, and `head_repository` of a run.
const FIELDS: [&str; 2] = ["repo", "head_repository"];

/// Replace every repository object in `answer` with null, unless it is `repo` or on `source`.
///
/// The gateway's own `repo` fields are strings and stay, as does the null of a deleted fork.
pub(super) fn hide(answer: &mut Value, repo: &str, source: &[String]) {
    match answer {
        Value::Array(items) => {
            for item in items {
                hide(item, repo, source);
            }
        }
        Value::Object(object) => {
            for (key, value) in object {
                let readable = full_name(value).is_some_and(|name| {
                    name.eq_ignore_ascii_case(repo) || repo_allowed(source, name)
                });
                if FIELDS.contains(&key.as_str()) && value.is_object() && !readable {
                    *value = Value::Null;
                } else {
                    hide(value, repo, source);
                }
            }
        }
        _ => {}
    }
}

/// `owner/name`; the short form inside `pull_requests` has it only in its API URL.
fn full_name(repository: &Value) -> Option<&str> {
    repository["full_name"].as_str().or_else(|| {
        let (_, name) = repository["url"].as_str()?.split_once("/repos/")?;
        Some(name)
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn only_readable_repositories_stay() {
        let source = ["acme/lib".to_owned(), "tools/*".to_owned()];
        for (repository, stays) in [
            (json!({"full_name": "acme/app"}), true),
            (json!({"full_name": "Acme/Lib"}), true),
            (json!({"full_name": "tools/x"}), true),
            (
                json!({"url": "https://api.github.com/repos/acme/app"}),
                true,
            ),
            (json!({"full_name": "octo/app"}), false),
            (
                json!({"url": "https://api.github.com/repos/octo/app"}),
                false,
            ),
            // Without a name it cannot be shown to be readable.
            (json!({"id": 9, "name": "app"}), false),
            (json!("acme/other"), true),
            (Value::Null, true),
        ] {
            let mut answer = json!([{"head": {"repo": repository, "sha": "abc"}}]);
            let kept = if stays { repository } else { Value::Null };
            hide(&mut answer, "acme/app", &source);
            assert_eq!(answer, json!([{"head": {"repo": kept, "sha": "abc"}}]));
        }
    }
}
