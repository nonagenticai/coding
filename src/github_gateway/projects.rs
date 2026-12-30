//! Projects v2: list a project's items of one repository, and set a single-select field.
//!
//! A project belongs to an organization or user and can hold items of any repository. The owner is
//! the owner of `repo`, and only items whose issue or pull request is in `repo` are returned or
//! changed, so the repository allowlist still decides what a caller reaches.

use reqwest::StatusCode;
use serde_json::{Map, Value, json};

use super::{Api, GithubRequest, array_field, bad, need, required_text};
use crate::error::AppError;

const MAX_FIELD_BYTES: usize = 256;
const MAX_CURSOR_BYTES: usize = 512;
const DEFAULT_ITEMS: u32 = 50;

const LIST_QUERY: &str = r"
query($owner: String!, $number: Int!, $first: Int!, $after: String, $filter: String!) {
  repositoryOwner(login: $owner) { ... on ProjectV2Owner { projectV2(number: $number) {
    title
    items(first: $first, after: $after, query: $filter) {
      pageInfo { hasNextPage endCursor }
      nodes {
        isArchived
        content {
          __typename
          ... on Issue {
            number title state url
            repository { nameWithOwner }
            labels(first: 50) { nodes { name } }
          }
          ... on PullRequest {
            number title state url
            repository { nameWithOwner }
            labels(first: 50) { nodes { name } }
          }
        }
        fieldValues(first: 50) { nodes {
          ... on ProjectV2ItemFieldSingleSelectValue {
            name field { ... on ProjectV2FieldCommon { name } }
          }
          ... on ProjectV2ItemFieldTextValue {
            text field { ... on ProjectV2FieldCommon { name } }
          }
          ... on ProjectV2ItemFieldDateValue {
            date field { ... on ProjectV2FieldCommon { name } }
          }
          ... on ProjectV2ItemFieldIterationValue {
            title field { ... on ProjectV2FieldCommon { name } }
          }
          ... on ProjectV2ItemFieldNumberValue {
            number field { ... on ProjectV2FieldCommon { name } }
          }
        } }
      }
    }
  } } }
}";

const FIELD_QUERY: &str = r"
query($owner: String!, $name: String!, $number: Int!, $field: String!, $item: Int!) {
  repositoryOwner(login: $owner) { ... on ProjectV2Owner { projectV2(number: $number) {
    id
    title
    field(name: $field) { ... on ProjectV2SingleSelectField { id name options { id name } } }
  } } }
  repository(owner: $owner, name: $name) { issueOrPullRequest(number: $item) {
    __typename
    ... on Issue { repository { nameWithOwner } projectItems(first: 100, includeArchived: false) { nodes {
      id
      project { id }
      fieldValueByName(name: $field) { ... on ProjectV2ItemFieldSingleSelectValue { name } }
    } } }
    ... on PullRequest { repository { nameWithOwner } projectItems(first: 100, includeArchived: false) { nodes {
      id
      project { id }
      fieldValueByName(name: $field) { ... on ProjectV2ItemFieldSingleSelectValue { name } }
    } } }
  } }
}";

const SET_MUTATION: &str = r"
mutation($project: ID!, $item: ID!, $fieldId: ID!, $option: String!, $field: String!) {
  updateProjectV2ItemFieldValue(input: {
    projectId: $project, itemId: $item, fieldId: $fieldId,
    value: { singleSelectOptionId: $option }
  }) {
    projectV2Item {
      fieldValueByName(name: $field) { ... on ProjectV2ItemFieldSingleSelectValue { name } }
    }
  }
}";

/// Check `projects_items_list`.
pub(super) fn validate_list(req: &GithubRequest) -> Result<(), AppError> {
    project_number(req)?;
    if req.project_field.is_some() != req.project_value.is_some() {
        return Err(bad(
            "project_field and project_value filter together; give both or neither".to_owned(),
        ));
    }
    if req.project_field.is_some() {
        validate_field(req)?;
    }
    if let Some(cursor) = req.cursor.as_deref() {
        required_text("cursor", Some(cursor), MAX_CURSOR_BYTES)?;
    }
    Ok(())
}

/// Check `projects_item_field_set`.
pub(super) fn validate_set(req: &GithubRequest) -> Result<(), AppError> {
    project_number(req)?;
    validate_field(req)?;
    item_number(req).map(|_| ())
}

fn validate_field(req: &GithubRequest) -> Result<(), AppError> {
    required_text(
        "project_field",
        req.project_field.as_deref(),
        MAX_FIELD_BYTES,
    )?;
    required_text(
        "project_value",
        req.project_value.as_deref(),
        MAX_FIELD_BYTES,
    )
}

fn project_number(req: &GithubRequest) -> Result<u32, AppError> {
    // GraphQL's Int is 32-bit signed.
    match need(req.project_number, "project_number")? {
        number if number >= 1 && i32::try_from(number).is_ok() => Ok(number),
        _ => Err(bad("project_number must be 1..=2147483647".to_owned())),
    }
}

fn item_number(req: &GithubRequest) -> Result<u32, AppError> {
    match (req.issue_number, req.pull_number) {
        (Some(number), None) | (None, Some(number)) if i32::try_from(number).is_ok() => Ok(number),
        _ => Err(bad(
            "give exactly one of issue_number and pull_number".to_owned()
        )),
    }
}

/// `projects_items_list`: one page of the project's items that belong to `repo`.
pub(super) async fn list(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    let number = project_number(req)?;
    let wanted = req
        .project_field
        .as_deref()
        .zip(req.project_value.as_deref());
    let answer = api
        .graphql(
            LIST_QUERY,
            json!({
                "owner": owner_and_name(repo).0,
                "number": number,
                "first": req.per_page.unwrap_or(DEFAULT_ITEMS),
                "after": req.cursor,
                "filter": filter(repo, wanted),
            }),
        )
        .await
        .map_err(|error| explain(error, repo, number, "read"))?;
    let answer = &answer["data"];
    let project = found_project(answer, repo, number)?;
    let page = &project["items"]["pageInfo"];
    let items: Vec<Value> = array_field(&project["items"], "nodes")
        .iter()
        .filter(|item| in_repository(item, repo))
        .map(summary)
        .filter(|item| wanted.is_none_or(|(field, value)| has_value(item, field, value)))
        .collect();
    let more = page["hasNextPage"] == true;
    Ok(json!({
        "repo": repo,
        "project_number": number,
        "project_title": project["title"],
        "count": items.len(),
        "items": items,
        "next_cursor": if more { page["endCursor"].clone() } else { Value::Null },
        "truncated": more,
    }))
}

/// `projects_item_field_set`: set one single-select field of one issue or pull request.
pub(super) async fn set_field(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    let number = project_number(req)?;
    let item = item_number(req)?;
    let field = need(req.project_field.as_deref(), "project_field")?;
    let value = need(req.project_value.as_deref(), "project_value")?;
    let (owner, name) = owner_and_name(repo);
    let answer = api
        .graphql(
            FIELD_QUERY,
            json!({
                "owner": owner, "name": name, "number": number, "field": field, "item": item,
            }),
        )
        .await
        .map_err(|error| explain(error, repo, number, "read"))?;
    let answer = &answer["data"];
    let project = found_project(answer, repo, number)?;
    let content = &answer["repository"]["issueOrPullRequest"];
    let expected = if req.pull_number.is_some() {
        "PullRequest"
    } else {
        "Issue"
    };
    // A transferred issue can answer from its new repository.
    let home = content["repository"]["nameWithOwner"].as_str();
    if content["__typename"] != expected || home.is_none_or(|home| !home.eq_ignore_ascii_case(repo))
    {
        return Err(not_found(format!("{repo} has no {expected} #{item}")));
    }
    let Some(entry) = array_field(&content["projectItems"], "nodes")
        .iter()
        .find(|entry| entry["project"]["id"] == project["id"])
    else {
        return Err(not_found(format!(
            "#{item} is not an item of project {number}"
        )));
    };
    let option = select_option(&project["field"], field, value)?;
    let previous = entry["fieldValueByName"]["name"].clone();
    let changed = previous != option["name"];
    if changed {
        let written = api
            .graphql(
                SET_MUTATION,
                json!({
                    "project": project["id"], "item": entry["id"],
                    "fieldId": project["field"]["id"], "option": option["id"], "field": field,
                }),
            )
            .await
            .map_err(|error| explain(error, repo, number, "read and write"))?;
        let stored =
            &written["data"]["updateProjectV2ItemFieldValue"]["projectV2Item"]["fieldValueByName"];
        if stored["name"] != option["name"] {
            return Err(AppError::coded(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!("GitHub accepted the change but {field:?} of #{item} did not change"),
            ));
        }
    }
    Ok(json!({
        "repo": repo,
        "project_number": number,
        "number": item,
        "field": project["field"]["name"],
        "previous": previous,
        "value": option["name"],
        "changed": changed,
    }))
}

fn select_option<'a>(
    definition: &'a Value,
    field: &str,
    value: &str,
) -> Result<&'a Value, AppError> {
    let options = array_field(definition, "options");
    if options.is_empty() {
        return Err(bad(format!(
            "the project has no single-select field {field:?}"
        )));
    }
    options
        .iter()
        .find(|option| option["name"] == value)
        .ok_or_else(|| {
            let names: Vec<&str> = options
                .iter()
                .filter_map(|option| option["name"].as_str())
                .collect();
            bad(format!(
                "{field:?} has no option {value:?}; use one of {}",
                names.join(", ")
            ))
        })
}

fn owner_and_name(repo: &str) -> (&str, &str) {
    repo.split_once('/').unwrap_or((repo, ""))
}

/// The server-side item filter. The field is included only when it needs no escaping; the caller
/// checks every item again, so leaving it out makes pages sparser and never wrong.
fn filter(repo: &str, wanted: Option<(&str, &str)>) -> String {
    let scope = format!("repo:{repo}");
    match wanted {
        Some((field, value))
            if field.bytes().all(|byte| byte.is_ascii_alphanumeric())
                && !value.contains(['"', '\\']) =>
        {
            format!("{scope} {}:\"{value}\"", field.to_ascii_lowercase())
        }
        _ => scope,
    }
}

fn found_project<'a>(answer: &'a Value, repo: &str, number: u32) -> Result<&'a Value, AppError> {
    let project = &answer["repositoryOwner"]["projectV2"];
    if project.is_object() {
        Ok(project)
    } else {
        Err(not_found(missing(repo, number, "read")))
    }
}

fn missing(repo: &str, number: u32, level: &str) -> String {
    format!(
        "project {number} of {} was not found, or the GitHub App may not use it. The App needs the \
         organization permission \"Projects\" ({level}); an organization owner grants it in the \
         App's settings",
        owner_and_name(repo).0
    )
}

/// Name the missing permission when GitHub hides or refuses a project.
fn explain(error: AppError, repo: &str, number: u32, level: &str) -> AppError {
    match error {
        AppError::Coded {
            code: code @ ("github_not_found" | "github_permission_denied"),
            status,
            message,
            ..
        } if !message.contains("issue or pull request") => AppError::coded(
            status,
            code,
            format!("{}: {message}", missing(repo, number, level)),
        ),
        other => other,
    }
}

fn not_found(message: String) -> AppError {
    AppError::coded(StatusCode::NOT_FOUND, "github_not_found", message)
}

fn in_repository(item: &Value, repo: &str) -> bool {
    item["content"]["repository"]["nameWithOwner"]
        .as_str()
        .is_some_and(|home| home.eq_ignore_ascii_case(repo))
}

fn summary(item: &Value) -> Value {
    let content = &item["content"];
    let mut fields = Map::new();
    for value in array_field(&item["fieldValues"], "nodes") {
        let Some(name) = value["field"]["name"].as_str() else {
            continue;
        };
        let stored = ["name", "text", "date", "title", "number"]
            .iter()
            .find_map(|key| value.get(key));
        fields.insert(name.to_owned(), stored.cloned().unwrap_or(Value::Null));
    }
    let labels: Vec<&Value> = array_field(&content["labels"], "nodes")
        .iter()
        .map(|label| &label["name"])
        .collect();
    json!({
        "type": content["__typename"],
        "number": content["number"],
        "title": content["title"],
        "state": content["state"],
        "labels": labels,
        "url": content["url"],
        "archived": item["isArchived"],
        "fields": fields,
    })
}

fn has_value(item: &Value, field: &str, value: &str) -> bool {
    item["fields"].as_object().is_some_and(|fields| {
        fields.iter().any(|(name, stored)| {
            name.eq_ignore_ascii_case(field)
                && stored.as_str().map_or_else(
                    || {
                        stored
                            .as_f64()
                            .is_some_and(|number| value.parse() == Ok(number))
                    },
                    |stored| stored.eq_ignore_ascii_case(value),
                )
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_filter_always_names_the_repository_and_never_escapes_a_quote() {
        assert_eq!(filter("o/r", None), "repo:o/r");
        assert_eq!(
            filter("o/r", Some(("Status", "In Progress"))),
            "repo:o/r status:\"In Progress\""
        );
        // These are matched by the gateway instead of by GitHub.
        for wanted in [
            ("Work package", "x"),
            ("Status", "a\" repo:other/repo \""),
            ("x repo:other/repo", "y"),
        ] {
            assert_eq!(filter("o/r", Some(wanted)), "repo:o/r");
        }
    }

    #[test]
    fn a_field_matches_by_name_text_and_number() {
        let item = json!({"fields": {"Status": "Ready", "Tranche": 4.0}});
        assert!(has_value(&item, "status", "ready"));
        assert!(has_value(&item, "Tranche", "4"));
        assert!(!has_value(&item, "Tranche", "x"));
        assert!(!has_value(&item, "Status", "Done"));
        assert!(!has_value(&item, "Absent", "Ready"));
    }
}
