//! Catalog entries for the legacy `github` job operations (PR/issue reads and comments).

use serde_json::{Map, Value, json};

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, Endpoint, ExecutionTarget,
    FieldDescriptor, FieldKind,
};
use crate::domain::{GithubOperation, GithubSpec, JobKind};

const JOB_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/jobs",
};

fn fields(op: GithubOperation) -> Vec<FieldDescriptor> {
    let mut fields = vec![
        FieldDescriptor::choice(
            "operation",
            "Operation",
            "GitHub read or comment operation.",
            &[
                "pr_state",
                "pr_checks",
                "pr_files",
                "pr_comments",
                "issue",
                "issue_comments",
                "branch",
                "compare",
                "pr_comment",
                "issue_comment",
            ],
        )
        .default_value(json!(op.as_str())),
        FieldDescriptor::repo("repo", "Repository", "owner/name on github.com.").required(),
        FieldDescriptor::integer(
            "number",
            "PR/issue number",
            "PR or issue number for numbered operations.",
            1,
            i64::MAX,
        ),
        FieldDescriptor::new(
            "ref",
            "Ref",
            "Head branch/ref for branch and compare.",
            FieldKind::Ref,
        ),
        FieldDescriptor::new("base", "Base ref", "Base ref for compare.", FieldKind::Ref),
        FieldDescriptor::text(
            "body",
            "Comment body",
            "Comment body for pr_comment or issue_comment.",
        ),
        FieldDescriptor::integer("page", "Page", "1-based page for paged reads.", 1, 1_000),
        FieldDescriptor::integer("per_page", "Per page", "Items per page (1..=100).", 1, 100),
        FieldDescriptor::integer(
            "timeout_seconds",
            "Timeout (seconds)",
            "Job timeout in seconds, 1..=86400.",
            1,
            86_400,
        )
        .default_value(json!(900)),
        FieldDescriptor::string(
            "idempotency_key",
            "Idempotency key",
            "Replay with the same key returns the original job for this tenant.",
        ),
    ];
    if op.needs_number()
        && let Some(number) = fields.iter_mut().find(|field| field.name == "number")
    {
        number.required = true;
    }
    if matches!(op, GithubOperation::Branch | GithubOperation::Compare)
        && let Some(git_ref) = fields.iter_mut().find(|field| field.name == "ref")
    {
        git_ref.required = true;
    }
    if op == GithubOperation::Compare
        && let Some(base) = fields.iter_mut().find(|field| field.name == "base")
    {
        base.required = true;
    }
    if op.is_write()
        && let Some(body) = fields.iter_mut().find(|field| field.name == "body")
    {
        body.required = true;
    }
    fields
}

fn build_with(
    op: GithubOperation,
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    build::job_request(JobKind::Github, values, |input| {
        input.github = Some(GithubSpec {
            operation: op,
            repo: build::required_string(values, "repo")?,
            number: build::u64_field(values, "number")?,
            git_ref: build::string(values, "ref"),
            base: build::string(values, "base"),
            body: build::string(values, "body"),
            page: build::u32_field(values, "page")?,
            per_page: build::u32_field(values, "per_page")?,
        });
        Ok(())
    })
}

fn op_title(op: GithubOperation) -> &'static str {
    match op {
        GithubOperation::PrState => "PR state",
        GithubOperation::PrChecks => "PR checks",
        GithubOperation::PrFiles => "PR files",
        GithubOperation::PrComments => "PR comments",
        GithubOperation::Issue => "Issue",
        GithubOperation::IssueComments => "Issue comments",
        GithubOperation::Branch => "Branch",
        GithubOperation::Compare => "Compare refs",
        GithubOperation::PrComment => "Comment on PR",
        GithubOperation::IssueComment => "Comment on issue",
    }
}

macro_rules! op_builder {
    ($name:ident, $variant:ident) => {
        fn $name(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
            build_with(GithubOperation::$variant, values)
        }
    };
}

op_builder!(build_pr_state, PrState);
op_builder!(build_pr_checks, PrChecks);
op_builder!(build_pr_files, PrFiles);
op_builder!(build_pr_comments, PrComments);
op_builder!(build_issue, Issue);
op_builder!(build_issue_comments, IssueComments);
op_builder!(build_branch, Branch);
op_builder!(build_compare, Compare);
op_builder!(build_pr_comment, PrComment);
op_builder!(build_issue_comment, IssueComment);

fn entry(op: GithubOperation, builder: ActionBuilder) -> ActionEntry {
    let description = if op.is_write() {
        "Posts a comment through the worker-side GitHub job using the write allowlist; the exact \
         repository and number are shown before submission."
    } else {
        "Reads GitHub PR/issue state through the worker-side GitHub job using the read allowlist."
    };
    let mut entry = ActionEntry::new(
        format!("github.{}", op.as_str()),
        ActionGroup::Github,
        op_title(op),
        description,
        ExecutionTarget::Job,
        ActionBinding::Github(op),
        JOB_ENDPOINT,
        builder,
    )
    .fields(fields(op))
    .requires_repo();
    if op.is_write() {
        entry.destructive = true;
    }
    entry
}

/// Every legacy GitHub job operation.
#[must_use]
pub fn entries() -> Vec<ActionEntry> {
    vec![
        entry(GithubOperation::PrState, build_pr_state),
        entry(GithubOperation::PrChecks, build_pr_checks),
        entry(GithubOperation::PrFiles, build_pr_files),
        entry(GithubOperation::PrComments, build_pr_comments),
        entry(GithubOperation::Issue, build_issue),
        entry(GithubOperation::IssueComments, build_issue_comments),
        entry(GithubOperation::Branch, build_branch),
        entry(GithubOperation::Compare, build_compare),
        entry(GithubOperation::PrComment, build_pr_comment),
        entry(GithubOperation::IssueComment, build_issue_comment),
    ]
}
