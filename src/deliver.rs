//! `github_op`: deliver a bounded output tree as a branch and a pull request.
//!
//! The tree is the job's `source`: an archive uploaded with the job, or the files the agent
//! produced carried inline. The targets are `input.output` or `input.outputs`. This runs in the
//! WORKER — no Pod is created — so the App's installation token never reaches untrusted code,
//! and the untrusted tree never reaches a shell. Every check runs before the first write: the
//! repo must be on `CODING_OUTPUT_REPOS`, the installation must see it, the base ref must exist,
//! and the source's own caps bound the tree. The delivery is an overlay: the tree POST names the
//! base commit's tree as `base_tree` and only the files this job changes, so every other file is
//! preserved. A workspace delivery pins its repository base commit and only prunes paths that
//! were imported from that base. A branch that already exists keeps its history: the delivery adds
//! one commit on top of its head (see [`branch`]).

mod branch;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::domain::{InlineFile, JobError, JobInput, JobKind, OutputSpec, Source};
use crate::github_app::GitHubApp;
use crate::github_gateway::is_protected_branch;
use crate::limits;
use crate::source_archive;
use crate::store::JobClaim;
use crate::workspace::{PathFilter, Tree as WorkspaceTree};
use crate::workspace_git::lineage::Descent;
use crate::workspace_git::{UpstreamRepo, import_check, state};
use crate::workspace_store;

/// The repositories a delivery may write to. Unset or empty is a configuration error, never a
/// silent "allow all": the worker is the one holding the write token.
const OUTPUT_REPOS_ENV: &str = "CODING_OUTPUT_REPOS";
/// A delivery carries at most the shared entry cap; per-file and total byte caps come from the
/// same [`limits`] table.
const MAX_DELIVER_FILES: usize = limits::MAX_ENTRIES;
/// How many blob uploads are in flight at once. A serial loop is one round trip per file; eight
/// keeps GitHub's secondary rate limits and the worker's CPU in view while cutting the window by
/// nearly an order of magnitude.
const BLOB_CONCURRENCY: usize = 8;
/// Attempts for a request whose repetition is safe (a GET, a blob, a tree, a commit, a ref).
const GITHUB_ATTEMPTS: u32 = 3;
/// The first wait between those attempts; each later wait doubles.
const RETRY_BACKOFF: Duration = Duration::from_millis(500);
/// The longest wait a retry may take. A `Retry-After` of minutes would outlive the job anyway.
const MAX_RETRY_WAIT: Duration = Duration::from_secs(10);
/// The temp tree is per attempt, not per job: a lease retry (or a second attempt in the same
/// worker) must never share, or delete, another attempt's tree.
static DELIVERY_SEQ: AtomicU64 = AtomicU64::new(0);

/// Deliver one `github_op` claim with the tenant's resolved output allowlist.
///
/// # Errors
///
/// `JobError` with `output_not_configured` (no allowlist / no App), `output_repo_not_allowed`,
/// `output_repo_not_visible`, `output_base_missing`, `workspace_base_missing`,
/// `workspace_base_stale`, `output_branch_moved`, `output_branch_conflict`, `source_unavailable`, `output_invalid` (the archive),
/// `github_app_error` or `github_api_error` (retryable on 5xx/429).
// One linear write sequence: every check precedes the first write, and splitting the steps into
// helpers would scatter that order across call sites — the order IS the safety argument.
#[allow(clippy::too_many_lines)]
pub async fn execute_with_allowlist(
    pool: &PgPool,
    github_app: Option<&GitHubApp>,
    claim: JobClaim,
    allowlist: &[String],
) -> Result<Value, JobError> {
    let input: JobInput = serde_json::from_value(claim.input.clone())
        .map_err(|err| invalid(format!("the job input is not a valid JobInput: {err}")))?;
    // Re-check the contract the route checked: the inline caps (a bounded file count, relative
    // unique paths, 49,152 bytes total) bound the tree this worker is about to write and upload.
    input
        .validate(JobKind::GithubOp)
        .map_err(|err| invalid(format!("the job input is invalid: {}", err.message)))?;
    let outputs: Vec<OutputSpec> = input.delivery_outputs().into_iter().cloned().collect();
    let workspace_source = matches!(input.source, Some(Source::Workspace { .. }));
    match &input.source {
        Some(Source::Upload { .. } | Source::Inline { .. } | Source::Workspace { .. }) => {}
        _ => {
            return Err(invalid(
                "github_op requires an upload, inline or workspace source".to_owned(),
            ));
        }
    }
    for output in &outputs {
        if !crate::allowlist::repo_allowed(allowlist, &output.repo) {
            return Err(JobError {
                code: "output_repo_not_allowed".to_owned(),
                message: format!(
                    "{} is not on {OUTPUT_REPOS_ENV}; a delivery may only write to an allowlisted \
                     repository",
                    output.repo
                ),
                details: None,
                retryable: false,
            });
        }
    }
    let app = github_app.ok_or_else(|| JobError {
        code: "output_not_configured".to_owned(),
        message: "the GitHub App is not configured, so nothing can be delivered".to_owned(),
        details: None,
        retryable: false,
    })?;

    // The tree: an upload is read straight from the store (the same row and token the runner
    // would fetch) and unpacked under the archive's caps; an inline source is written into the
    // same temp tree, skipping the unpack; a workspace is snapshotted once. Both are walked by
    // `collect_files` and bounded by every cap below.
    let dir = std::env::temp_dir().join(format!(
        "coding-deliver-{}-{}-{}",
        claim.id,
        std::process::id(),
        DELIVERY_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let _cleanup = Cleanup(dir.clone());
    let mut workspace_usage: Option<Value> = None;
    let mut workspace_id: Option<String> = None;
    let mut workspace_revision: Option<i64> = None;
    let mut descent: Option<Descent> = None;
    match &input.source {
        Some(Source::Upload { id, .. }) => {
            let blob = fetch_upload(pool, &claim, id).await?;
            source_archive::unpack(&blob, &dir)
                .map_err(|err| invalid(format!("the output archive is invalid: {err}")))?;
        }
        Some(Source::Inline { files }) => {
            materialize_inline(&dir, files)?;
        }
        Some(Source::Workspace { id, revision }) => {
            workspace_store::ensure_ready(pool, &claim.tenant_id, id)
                .await
                .map_err(deliver_app_error)?;
            let (meta, tree) = workspace_store::load_snapshot(pool, &claim.tenant_id, id)
                .await
                .map_err(deliver_app_error)?;
            refuse_unfinished_operation(pool, &claim.tenant_id, id, meta.revision).await?;
            let files = Descent::load(pool, &claim.tenant_id, id, meta.revision)
                .await
                .map_err(deliver_app_error)?;
            files.ensure_resolved().map_err(deliver_app_error)?;
            descent = Some(files);
            if let Some(expected) = *revision
                && expected != meta.revision
            {
                return Err(JobError {
                    code: "revision_conflict".to_owned(),
                    message: format!(
                        "workspace {id} is at revision {}, not the expected {expected}",
                        meta.revision
                    ),
                    details: Some(json!({"current_revision": meta.revision})),
                    retryable: false,
                });
            }
            materialize_workspace(&dir, &tree)?;
            workspace_usage = Some(json!({"id": id, "revision": meta.revision}));
            workspace_id = Some(id.clone());
            workspace_revision = Some(meta.revision);
        }
        _ => return Err(invalid("github_op requires a source tree".to_owned())),
    }

    let workspace_roots = if let Some(workspace_id) = workspace_id.as_deref() {
        let roots = workspace_store::roots(pool, &claim.tenant_id, workspace_id)
            .await
            .map_err(deliver_app_error)?;
        for output in &outputs {
            check_delivery_protection(&roots, output)?;
        }
        Some(roots)
    } else {
        None
    };

    // A stalled connection must not pin a worker slot forever: the heartbeat keeps renewing the
    // lease while this future runs, so only these bounds (and the job's own timeout) end it.
    let deadline = tokio::time::Instant::now()
        + Duration::from_secs(u64::try_from(claim.timeout_seconds).unwrap_or(0));
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|err| JobError {
            code: "github_api_error".to_owned(),
            message: format!("could not build the GitHub client: {err}"),
            details: None,
            retryable: true,
        })?;

    let mut results = Vec::with_capacity(outputs.len());
    for output in &outputs {
        ensure_time(deadline)?;
        // Each target's repository owner selects the App identity, so a multi-output delivery
        // across organisations mints one installation token per identity.
        let (token, api) = app
            .token_and_api_for(&output.repo)
            .await
            .map_err(JobError::from)?;
        let context = DeliveryContext {
            pool,
            claim: &claim,
            workspace_id: workspace_id.as_deref(),
            workspace_revision,
            descent: descent.as_ref(),
            workspace_source,
            roots: workspace_roots.as_deref(),
            dir: &dir,
            client: &client,
            api: &api,
            token: &token,
            deadline,
        };
        results.push(deliver_one(&context, output).await?);
    }
    Ok(combine_results(&results, workspace_usage.as_ref()))
}

/// The delivered files as git tree leaves.
fn file_entries(files: &[TreeFile]) -> Result<branch::Entries, JobError> {
    let mut entries = branch::Entries::new();
    for file in files {
        let data = read_delivered_file(file)?;
        entries.insert(
            file.relative.clone(),
            branch::Entry {
                sha: git_blob_sha1(&data),
                mode: delivery_git_mode(file).to_owned(),
                kind: "blob".to_owned(),
            },
        );
    }
    Ok(entries)
}

/// Refuse a workspace in the middle of a merge or rebase: its files hold conflict markers or only
/// part of the replayed commits.
async fn refuse_unfinished_operation(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    snapshot: i64,
) -> Result<(), JobError> {
    state::ensure_no_operation(pool, tenant, workspace_id)
        .await
        .map_err(deliver_app_error)?;
    // An operation that was aborted since the snapshot has moved the revision.
    let now = workspace_store::get(pool, tenant, workspace_id)
        .await
        .map_err(deliver_app_error)?
        .revision;
    if now == snapshot {
        return Ok(());
    }
    Err(JobError {
        code: "revision_conflict".to_owned(),
        message: format!(
            "workspace {workspace_id} moved from revision {snapshot} to {now} while its files \
             were read; nothing was delivered"
        ),
        details: Some(json!({"current_revision": now})),
        retryable: true,
    })
}

/// Shared state for delivering one output target.
struct DeliveryContext<'a> {
    pool: &'a PgPool,
    claim: &'a JobClaim,
    workspace_id: Option<&'a str>,
    /// The workspace revision being delivered.
    workspace_revision: Option<i64>,
    /// What the delivered files descend from.
    descent: Option<&'a Descent>,
    workspace_source: bool,
    /// The workspace's roots when the source is a workspace; `None` for upload/inline sources.
    roots: Option<&'a [workspace_store::WorkspaceRoot]>,
    dir: &'a Path,
    client: &'a reqwest::Client,
    api: &'a str,
    token: &'a str,
    deadline: tokio::time::Instant,
}

/// Deliver one output target: pin its base, select its subtree, upload blobs, create the commit,
/// branch and pull request (reusing an open PR on the same head).
// One linear write sequence: every check precedes the first write, and splitting the steps into
// helpers would scatter that order across call sites — the order IS the safety argument.
#[allow(clippy::too_many_lines)]
async fn deliver_one(
    context: &DeliveryContext<'_>,
    output: &OutputSpec,
) -> Result<Value, JobError> {
    let filter = PathFilter::for_delivery(&output.include, &output.exclude)
        .map_err(|error| invalid(format!("output include/exclude: {error}")))?;
    let dir = context.dir;
    let subdir = match output.root.as_deref() {
        Some(root) => dir.join(root),
        None => dir.to_path_buf(),
    };
    if !subdir.is_dir() {
        return Err(invalid(format!(
            "output.root {:?} is not a directory in the delivered tree",
            output.root.as_deref().unwrap_or("")
        )));
    }
    let mut files = collect_files(&subdir)?;
    // A file under a protected descendant root belongs to that root, not to the writable root
    // being delivered: exclude it instead of refusing the whole delivery. The root prefix is the
    // workspace-relative path (`output.root` + the file's path below it).
    let output_root = output.root.as_deref().unwrap_or("");
    let delivers = |relative: &str| {
        let full = if output_root.is_empty() {
            relative.to_owned()
        } else {
            format!("{output_root}/{relative}")
        };
        filter.matches(relative)
            && context.roots.is_none_or(|roots| {
                workspace_store::owning_root(roots, &full).is_none_or(|owner| !owner.read_only)
            })
    };
    files.retain(|file| delivers(&file.relative));
    if files.len() > MAX_DELIVER_FILES {
        return Err(invalid(format!(
            "the output archive has {} files, over the {MAX_DELIVER_FILES}-file delivery cap",
            files.len()
        )));
    }
    let repo = output.repo.clone();
    ensure_time(context.deadline)?;
    let visible = github(
        context.client,
        context.api,
        context.token,
        Method::GET,
        &format!("/repos/{repo}"),
        None,
    )
    .await?;
    if !visible.status.is_success() {
        return Err(match visible.status {
            StatusCode::NOT_FOUND => JobError {
                code: "output_repo_not_visible".to_owned(),
                message: format!(
                    "the App installation cannot see {repo}; check the installation's repository \
                     access"
                ),
                details: None,
                retryable: false,
            },
            status => github_failed(status, &visible.body, &format!("/repos/{repo}")),
        });
    }

    let branch_name = output
        .branch
        .clone()
        .unwrap_or_else(|| format!("{}/{}", output.branch_prefix, context.claim.id));
    if is_protected_branch(&branch_name, visible.body["default_branch"].as_str()) {
        return Err(JobError {
            code: "output_branch_protected".to_owned(),
            message: format!(
                "branch {branch_name} is a protected or the default branch of {repo}; deliver to \
                 a branch of its own and merge it through a pull request"
            ),
            details: Some(json!({"repo": repo, "branch": branch_name})),
            retryable: false,
        });
    }

    let base_path = format!("/repos/{repo}/git/ref/heads/{}", output.base);
    ensure_time(context.deadline)?;
    let base_ref = github(
        context.client,
        context.api,
        context.token,
        Method::GET,
        &base_path,
        None,
    )
    .await?;
    let base_sha = if base_ref.status.is_success() {
        base_ref.body["object"]["sha"]
            .as_str()
            .ok_or_else(|| invalid(format!("the base ref {} has no commit", output.base)))?
            .to_owned()
    } else {
        return Err(match base_ref.status {
            StatusCode::NOT_FOUND => JobError {
                code: "output_base_missing".to_owned(),
                message: format!("{} has no branch named {}", repo, output.base),
                details: None,
                retryable: false,
            },
            status => github_failed(status, &base_ref.body, &base_path),
        });
    };

    // Workspace deliveries pin the base recorded when the subtree was imported. A moved base is
    // refused before any write: the workspace cannot know what changed upstream, so syncing or
    // pruning against it could delete another change. With `allow_moved_base` it is allowed
    // only when the delivered paths do not intersect what changed upstream since the base;
    // that check runs after both trees are fetched. A base the workspace already took in is not
    // moved: the workspace was opened from a branch on top of it, or merged it. An empty/upload
    // workspace has no base; overlay is allowed, prune is not.
    let base_root = output_root;
    let mut tracked: BTreeSet<String> = BTreeSet::new();
    let mut pinned_base: Option<String> = None;
    let mut moved_base: Option<String> = None;
    let mut newer_base: Option<String> = None;
    if let Some(workspace_id) = context.workspace_id {
        let stored = workspace_store::base_for(
            context.pool,
            &context.claim.tenant_id,
            workspace_id,
            &repo,
            base_root,
        )
        .await
        .map_err(deliver_app_error)?;
        if let Some(base) = &stored {
            if let Some(descent) = context.descent
                && let Some(taken_in) = base.revision
                && !descent.holds_revision(taken_in)
                && !descent.holds_commit(&base.commit)
            {
                return Err(JobError {
                    code: "workspace_base_not_in_files".to_owned(),
                    message: format!(
                        "the workspace files are from before base {} of {repo} was taken in (a \
                         restore or a branch switch), so this delivery would undo its changes; \
                         nothing was written. Merge that commit into the current branch, or \
                         restore a later revision, and deliver again",
                        base.commit
                    ),
                    details: Some(json!({
                        "workspace_base": base.commit,
                        "taken_in_at_revision": taken_in,
                        "delivered_revision": context.workspace_revision,
                    })),
                    retryable: false,
                });
            }
            if base.commit != base_sha {
                let merged = base_root.is_empty()
                    && context
                        .descent
                        .is_some_and(|descent| descent.holds_commit(&base_sha));
                if merged || branch::contains(context, &repo, &base.commit, &base_sha).await? {
                    newer_base = Some(base.commit.clone());
                } else {
                    if !output.allow_moved_base {
                        return Err(JobError {
                            code: "workspace_base_stale".to_owned(),
                            message: format!(
                                "workspace base for {repo} at root {base_root:?} is commit {}, but {} \
                             now points at {base_sha}; refusing a delivery against a moved base",
                                base.commit, output.base
                            ),
                            details: Some(json!({
                                "workspace_base": base.commit,
                                "remote_base": base_sha,
                            })),
                            retryable: false,
                        });
                    }
                    moved_base = Some(base.commit.clone());
                }
            }
            pinned_base = Some(base.commit.clone());
        } else if output.prune {
            return Err(JobError {
                code: "workspace_base_missing".to_owned(),
                message: format!(
                    "workspace has no recorded base for {repo} at root {base_root:?}; prune \
                     needs a base imported from that repository"
                ),
                details: None,
                retryable: false,
            });
        }
        if output.prune {
            tracked = workspace_store::base_entries(
                context.pool,
                &context.claim.tenant_id,
                workspace_id,
                &repo,
                base_root,
            )
            .await
            .map_err(deliver_app_error)?;
        }
    }

    if let Some(workspace_id) = context.workspace_id {
        let upstream = UpstreamRepo::with_token(context.client, context.api, context.token, &repo);
        import_check::ensure_exact(
            context.pool,
            &context.claim.tenant_id,
            workspace_id,
            &upstream,
            false,
        )
        .await
        .map_err(deliver_app_error)?;
    }

    // The base commit's tree: the tree POST names it as `base_tree`, so the entries are an
    // overlay. Without it GitHub builds a tree of only these entries, and the branch deletes
    // every file the delivery did not carry. This is a check, and it precedes the first write.
    let base_tree = branch::commit(context, &repo, &base_sha).await?.tree;

    // The branch: an explicit `output.branch` keeps one branch/PR across iterative deliveries;
    // otherwise `<prefix>/<job id>`. An existing branch is the parent of this delivery, so its
    // tree is what the entries overlay.
    let existing = branch::head(context, &repo, &branch_name).await?;
    let must_have_landed = branch::check_expected_head(output, &branch_name, existing.as_ref())?;
    let head = existing.as_ref().map(|head| head.sha.as_str());
    let pinned = output.expected_head.is_some();
    let seen =
        branch::refuse_rewound(context, &repo, &branch_name, head, &base_sha, pinned).await?;
    let target_tree = existing
        .as_ref()
        .map_or_else(|| base_tree.clone(), |head| head.tree.clone());

    // A workspace delivery compares against the target tree so only added/modified files
    // are uploaded, and against the state the workspace started from so a change someone else
    // made on the branch is kept. Deletions are opt-in (`prune`) and limited to paths recorded as imported from
    // this repository's base: an upstream file the workspace never carried is never deleted.
    // Upload/inline sources keep the original overlay semantics (every file they carry).
    let mut deletion_entries: Vec<Value> = Vec::new();
    let mut kept_paths: Vec<String> = Vec::new();
    let mut unchanged = false;
    let kept_count: usize;
    let kept_bytes: u64;
    if context.workspace_source {
        let base_entries = branch::tree_entries(context, &repo, &base_tree).await?;
        // Files from commits between the base and the workspace's own start are only known to be
        // on a branch that has those commits.
        let started_on_branch = match (&newer_base, &existing) {
            (Some(start), Some(head)) => branch::contains(context, &repo, &head.sha, start).await?,
            _ => false,
        };
        let recorded = moved_base
            .as_ref()
            .or_else(|| newer_base.as_ref().filter(|_| started_on_branch));
        let recorded_entries = match recorded {
            Some(recorded) => {
                let recorded = branch::commit(context, &repo, recorded).await?;
                Some(branch::tree_entries(context, &repo, &recorded.tree).await?)
            }
            None => None,
        };
        let branch_entries = if target_tree == base_tree {
            None
        } else {
            Some(branch::tree_entries(context, &repo, &target_tree).await?)
        };
        let target = branch_entries.as_ref().unwrap_or(&base_entries);
        let origin = recorded_entries.as_ref().unwrap_or(&base_entries);

        let delivered = file_entries(&files)?;
        // `tracked` is empty unless the delivery prunes.
        let mut absent: BTreeSet<String> = tracked
            .iter()
            .filter(|path| !delivered.contains_key(*path) && delivers(path))
            .cloned()
            .collect();
        if let Some(recorded_commit) = &moved_base {
            // A moved base is allowed only when the paths this workspace changed do not intersect
            // what changed upstream since the workspace base. Any overlap is refused before the
            // first write.
            let conflict_paths =
                branch::moved_base_conflicts(&delivered, &absent, origin, &base_entries);
            if !conflict_paths.is_empty() {
                return Err(JobError {
                    code: "workspace_base_stale".to_owned(),
                    message: format!(
                        "workspace base for {repo} at root {base_root:?} is commit \
                         {recorded_commit}, but {} now points at {base_sha}; the delivery writes \
                         or deletes paths changed upstream since the workspace base",
                        output.base
                    ),
                    details: Some(json!({
                        "workspace_base": recorded_commit,
                        "remote_base": base_sha,
                        "conflict_paths": conflict_paths,
                    })),
                    retryable: false,
                });
            }
        }
        let carries_change = delivered
            .iter()
            .any(|(path, file)| origin.get(path) != Some(file))
            || absent.iter().any(|path| origin.contains_key(path));
        let reference = match &existing {
            Some(head) => {
                branch::reference(context, output, &branch_name, &head.sha, origin).await?
            }
            None => None,
        };
        if let Some(reference) = &reference {
            // A file this workspace added in an earlier delivery and has since deleted. A file of
            // the base stays unless the delivery prunes.
            absent.extend(
                reference
                    .held
                    .iter()
                    .filter(|path| {
                        !delivered.contains_key(*path)
                            && delivers(path)
                            && (output.prune
                                || !(origin.contains_key(*path)
                                    || base_entries.contains_key(*path)))
                    })
                    .cloned(),
            );
        }
        let known = reference
            .as_ref()
            .map(|reference| &reference.entries)
            .or_else(|| pinned_base.is_some().then_some(origin));
        let plan = branch::plan(&delivered, &absent, known, target);
        if let Some(head) = &existing
            && output.expected_head.is_none()
            && !plan.conflicts.is_empty()
        {
            if known.is_some() {
                return Err(branch::conflict(
                    &repo,
                    &branch_name,
                    &head.sha,
                    &plan.conflicts,
                ));
            }
            if !branch::is_own_head(context, &repo, &branch_name, &head.sha).await? {
                return Err(branch::unrecorded(
                    &repo,
                    &branch_name,
                    &head.sha,
                    &plan.conflicts,
                ));
            }
        }
        unchanged = plan.is_empty();
        let on_branch = existing
            .as_ref()
            .is_some_and(|head| carries_change && head.sha != base_sha);
        if unchanged && !on_branch {
            return Err(JobError {
                code: "nothing_to_deliver".to_owned(),
                message: format!(
                    "the workspace matches the target base tree for {repo}; there is no change to \
                     deliver"
                ),
                details: None,
                retryable: false,
            });
        }
        deletion_entries = branch::deletions(&plan.delete, target);
        let kept: Vec<TreeFile> = files
            .into_iter()
            .filter(|file| plan.write.contains(&file.relative))
            .collect();
        kept_paths = plan.kept;
        kept_count = kept.len();
        let mut total_bytes = 0u64;
        for file in &kept {
            let data = read_delivered_file(file)?;
            total_bytes = total_bytes.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        }
        kept_bytes = total_bytes;
        files = kept;
    } else {
        if files.is_empty() {
            return Err(invalid(
                "the output tree has no files after include/exclude filtering".to_owned(),
            ));
        }
        if let Some(head) = &existing
            && output.expected_head.is_none()
            && !branch::is_own_head(context, &repo, &branch_name, &head.sha).await?
        {
            // Somebody else wrote to the branch, and an upload cannot say what it started from.
            let target = branch::tree_entries(context, &repo, &head.tree).await?;
            let plan = branch::plan(&file_entries(&files)?, &BTreeSet::new(), None, &target);
            if !plan.conflicts.is_empty() {
                return Err(branch::unrecorded(
                    &repo,
                    &branch_name,
                    &head.sha,
                    &plan.conflicts,
                ));
            }
        }
        kept_count = files.len();
        let mut total_bytes = 0u64;
        for file in &files {
            let data = read_delivered_file(file)?;
            total_bytes = total_bytes.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        }
        kept_bytes = total_bytes;
    }
    if !limits::workspace_fits(kept_bytes) {
        return Err(invalid(format!(
            "the output tree carries {kept_bytes} bytes, over the {}-byte delivery cap",
            limits::MAX_WORKSPACE_BYTES
        )));
    }

    if must_have_landed && context.workspace_source && !unchanged {
        return Err(branch::moved(
            &repo,
            &branch_name,
            output.expected_head.as_deref(),
            existing.as_ref().map(|head| head.sha.as_str()),
        ));
    }

    // One blob per file, then one tree, one commit, one branch and one PR. Blobs go out in
    // bounded parallel chunks: the files are independent and each POST is content-addressed, so
    // a repeated request cannot create a different object.
    let mut entries = Vec::with_capacity(files.len() + deletion_entries.len());
    entries.extend(deletion_entries);
    for chunk in files.chunks(BLOB_CONCURRENCY) {
        ensure_time(context.deadline)?;
        let mut tasks = Vec::with_capacity(chunk.len());
        for file in chunk {
            let client = context.client.clone();
            let api = context.api.to_owned();
            let token = context.token.to_owned();
            let repo = repo.clone();
            let path = file.path.clone();
            let relative = file.relative.clone();
            let symlink = file.symlink;
            let mode = delivery_git_mode(file);
            tasks.push(tokio::spawn(async move {
                let data = read_file_bytes(&path, &relative, symlink)?;
                let body = json!({"content": base64_standard(&data), "encoding": "base64"});
                let blob = github(
                    &client,
                    &api,
                    &token,
                    Method::POST,
                    &format!("/repos/{repo}/git/blobs"),
                    Some(&body),
                )
                .await?;
                if !blob.status.is_success() {
                    return Err(github_failed(
                        blob.status,
                        &blob.body,
                        &format!("/repos/{repo}/git/blobs"),
                    ));
                }
                let sha = blob.body["sha"]
                    .as_str()
                    .ok_or_else(|| invalid(format!("the blob for {relative} has no sha")))?
                    .to_owned();
                Ok(json!({
                    "path": relative,
                    "mode": mode,
                    "type": "blob",
                    "sha": sha,
                }))
            }));
        }
        for task in tasks {
            let entry = task.await.map_err(|err| JobError {
                code: "github_api_error".to_owned(),
                message: format!("a blob upload task failed: {err}"),
                details: None,
                retryable: true,
            })?;
            entries.push(entry?);
        }
    }
    let head_sha = match &existing {
        // Everything this delivery carries is already on the branch: a retry, or a repeat.
        Some(head) if unchanged => head.sha.clone(),
        _ => {
            let tree_sha = create_tree(context, &repo, &target_tree, &entries).await?;
            match &existing {
                Some(head) if head.tree == tree_sha && head.sha != base_sha => head.sha.clone(),
                Some(head) if must_have_landed => {
                    return Err(branch::moved(
                        &repo,
                        &branch_name,
                        output.expected_head.as_deref(),
                        Some(&head.sha),
                    ));
                }
                _ => {
                    let parent = existing.as_ref().map_or(&base_sha, |head| &head.sha);
                    create_commit(context, output, &tree_sha, parent).await?
                }
            }
        }
    };
    let branch_updated = existing.as_ref().is_none_or(|head| head.sha != head_sha);
    if branch_updated {
        branch::publish(context, &repo, &branch_name, existing.as_ref(), &head_sha).await?;
    }
    // The workspace does not store the new commit, so a later push needs to be told what is in it.
    let parent = existing.as_ref().map_or(&base_sha, |head| &head.sha);
    let below: Vec<&str> = std::iter::once(parent)
        .chain(&seen)
        .map(String::as_str)
        .collect();
    branch::record(context, output, &branch_name, &head_sha, &below).await?;
    let mut delivered = json!({
        "repo": output.repo,
        "root": output.root,
        "branch": branch_name,
        "head_sha": head_sha,
        "branch_updated": branch_updated,
        "previous_head": existing.as_ref().map(|head| head.sha.as_str()),
        "files": kept_count,
        "bytes": kept_bytes,
    });
    if let Some(base) = &pinned_base {
        delivered["base_commit"] = json!(base);
    }
    if !kept_paths.is_empty() {
        delivered["branch_changes_kept"] = json!(branch::listed(&kept_paths));
    }

    // The PR: reuse the open one for this head before creating a twin. The POST is deliberately
    // not auto-retried — a lost response may mean the PR already exists — so a retryable failure
    // looks first, then tries once more.
    let pr_path = format!("/repos/{repo}/pulls");
    let head = format!(
        "{}:{branch_name}",
        repo.split_once('/')
            .map_or(repo.as_str(), |(owner, _)| owner)
    );
    ensure_time(context.deadline)?;
    if let Some(open) = open_pull_request(context, &pr_path, &head).await? {
        update_pull_request(context, &repo, open.number, &open, output).await?;
        if output.mark_ready {
            mark_ready(
                context,
                &repo,
                open.number,
                open.node_id.as_deref(),
                open.draft,
            )
            .await?;
        }
        return Ok(output_result(delivered, open.number, &open.url));
    }
    let mut pr_body = json!({
        "title": output.title,
        "body": output.body,
        "head": branch_name,
        "base": output.base,
    });
    if output.draft {
        pr_body["draft"] = json!(true);
    }
    let pr = match github_once(
        context.client,
        context.api,
        context.token,
        Method::POST,
        &pr_path,
        Some(&pr_body),
    )
    .await
    {
        Ok(pr) if pr.status.is_success() => pr,
        Ok(pr) if retryable_response(&pr) => {
            if let Some(open) = open_pull_request(context, &pr_path, &head).await? {
                update_pull_request(context, &repo, open.number, &open, output).await?;
                if output.mark_ready {
                    mark_ready(
                        context,
                        &repo,
                        open.number,
                        open.node_id.as_deref(),
                        open.draft,
                    )
                    .await?;
                }
                return Ok(output_result(delivered, open.number, &open.url));
            }
            let retry = github_once(
                context.client,
                context.api,
                context.token,
                Method::POST,
                &pr_path,
                Some(&pr_body),
            )
            .await?;
            if !retry.status.is_success() {
                return Err(github_failed(retry.status, &retry.body, &pr_path));
            }
            retry
        }
        Ok(pr) => return Err(github_failed(pr.status, &pr.body, &pr_path)),
        Err(error) => {
            if let Some(open) = open_pull_request(context, &pr_path, &head).await? {
                update_pull_request(context, &repo, open.number, &open, output).await?;
                if output.mark_ready {
                    mark_ready(
                        context,
                        &repo,
                        open.number,
                        open.node_id.as_deref(),
                        open.draft,
                    )
                    .await?;
                }
                return Ok(output_result(delivered, open.number, &open.url));
            }
            return Err(error);
        }
    };
    let number = pr.body["number"]
        .as_u64()
        .ok_or_else(|| invalid("the PR has no number".to_owned()))?;
    let url = pr.body["html_url"].as_str().unwrap_or_default().to_owned();
    if output.mark_ready && output.draft {
        mark_ready(
            context,
            &repo,
            number,
            pr.body["node_id"].as_str(),
            pr.body["draft"].as_bool(),
        )
        .await?;
    }
    Ok(output_result(delivered, number, &url))
}

/// Create the tree that puts `entries` over `base_tree`.
async fn create_tree(
    context: &DeliveryContext<'_>,
    repo: &str,
    base_tree: &str,
    entries: &[Value],
) -> Result<String, JobError> {
    let path = format!("/repos/{repo}/git/trees");
    let body = json!({"tree": entries, "base_tree": base_tree});
    ensure_time(context.deadline)?;
    let tree = github(
        context.client,
        context.api,
        context.token,
        Method::POST,
        &path,
        Some(&body),
    )
    .await?;
    if !tree.status.is_success() {
        return Err(github_failed(tree.status, &tree.body, &path));
    }
    tree.body["sha"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid("the tree has no sha".to_owned()))
}

/// Create the delivery's commit on top of `parent`.
async fn create_commit(
    context: &DeliveryContext<'_>,
    output: &OutputSpec,
    tree: &str,
    parent: &str,
) -> Result<String, JobError> {
    let path = format!("/repos/{}/git/commits", output.repo);
    let message = output.commit_message.clone().unwrap_or_else(|| {
        format!("{}\n\n{}", output.title, output.body)
            .trim()
            .to_owned()
    });
    let body = json!({"message": message, "tree": tree, "parents": [parent]});
    ensure_time(context.deadline)?;
    let commit = github(
        context.client,
        context.api,
        context.token,
        Method::POST,
        &path,
        Some(&body),
    )
    .await?;
    if !commit.status.is_success() {
        return Err(github_failed(commit.status, &commit.body, &path));
    }
    commit.body["sha"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid("the commit has no sha".to_owned()))
}

/// One output's delivery result: what was `delivered`, and its pull request.
fn output_result(mut delivered: Value, number: u64, url: &str) -> Value {
    delivered["pr_number"] = json!(number);
    delivered["pr_url"] = json!(url);
    delivered
}

/// Combine per-output results into the job result. A single output keeps the original top-level
/// fields and also carries the one-element `outputs` list.
fn combine_results(results: &[Value], workspace_usage: Option<&Value>) -> Value {
    if results.len() == 1 {
        let mut result = results[0].clone();
        let number = result["pr_number"].as_u64().unwrap_or(0);
        let repo = result["repo"].as_str().unwrap_or_default().to_owned();
        result["status"] = json!("succeeded");
        result["summary"] = json!(format!("delivered to PR #{} in {repo}", number));
        result["outputs"] = json!(results);
        if let Some(usage) = workspace_usage {
            result["workspaces"] = json!([usage]);
        }
        return result;
    }
    let count = results.len();
    let mut result = json!({
        "status": "succeeded",
        "summary": format!("delivered {count} outputs"),
        "outputs": results,
    });
    if let Some(usage) = workspace_usage {
        result["workspaces"] = json!([usage]);
    }
    result
}

/// Remove the unpacked tree on every exit path, including an early error.
struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The configured repository allowlist (`CODING_OUTPUT_REPOS`), empty when unset. Used only by
/// the startup bootstrap that materialises the `default` tenant's rows.
#[must_use]
pub fn configured_output_repos() -> Vec<String> {
    parse_allowlist(&std::env::var(OUTPUT_REPOS_ENV).unwrap_or_default())
}

fn parse_allowlist(raw: &str) -> Vec<String> {
    raw.split([',', ' '])
        .map(str::trim)
        .filter(|repo| !repo.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
fn allowlist_from(raw: &str) -> Result<Vec<String>, JobError> {
    let repos = parse_allowlist(raw);
    if repos.is_empty() {
        return Err(JobError {
            code: "output_not_configured".to_owned(),
            message: format!(
                "{OUTPUT_REPOS_ENV} is empty; a delivery needs an explicit repository allowlist"
            ),
            details: None,
            retryable: false,
        });
    }
    Ok(repos)
}

/// The uploaded archive for this job: mint a capability token exactly as the runner path does,
/// then read the blob through the store.
async fn fetch_upload(
    pool: &PgPool,
    claim: &JobClaim,
    source_id: &str,
) -> Result<Vec<u8>, JobError> {
    let minted = crate::store::mint_source_token(pool, &claim.tenant_id, &claim.id, source_id)
        .await
        .map_err(|error| JobError {
            code: "source_unavailable".to_owned(),
            message: format!("could not mint a token for source {source_id}: {error}"),
            details: None,
            retryable: true,
        })?;
    let Some((token, sha256)) = minted else {
        return Err(invalid(format!(
            "source {source_id} does not exist for this tenant (it may have been reaped)"
        )));
    };
    let blob = crate::store::source_blob(pool, source_id, &token)
        .await
        .map_err(|error| JobError {
            code: "source_unavailable".to_owned(),
            message: format!("could not read source {source_id}: {error}"),
            details: None,
            retryable: true,
        })?
        .ok_or_else(|| invalid(format!("source {source_id} is gone")))?;
    if source_archive::sha256_hex(&blob) != sha256 {
        return Err(JobError {
            code: "source_unavailable".to_owned(),
            message: format!("source {source_id} does not match the hash it was stored with"),
            details: None,
            retryable: true,
        });
    }
    Ok(blob)
}

/// Write an inline source under `dir`, the same tree shape the archive path produces.
///
/// [`JobInput::validate`] has already admitted the source: at least one file, every path a safe
/// relative path, no repeated path, and the total text within the inline cap. The directories
/// along each path are created here because an inline file names only its own path.
fn materialize_inline(dir: &Path, files: &[InlineFile]) -> Result<(), JobError> {
    std::fs::create_dir_all(dir)
        .map_err(|err| invalid(format!("cannot create {:?}: {err}", dir.display())))?;
    for file in files {
        let path = dir.join(&file.path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| invalid(format!("cannot create {:?}: {err}", parent.display())))?;
        }
        std::fs::write(&path, file.text.as_bytes())
            .map_err(|err| invalid(format!("cannot write {:?}: {err}", file.path)))?;
    }
    Ok(())
}

/// Write a workspace tree under `dir` with the same layout, executable bits and safe relative
/// symlinks the archive path produces, so `collect_files` and the GitHub blob loop are shared.
fn materialize_workspace(dir: &Path, tree: &WorkspaceTree) -> Result<(), JobError> {
    std::fs::create_dir_all(dir)
        .map_err(|err| invalid(format!("cannot create {:?}: {err}", dir.display())))?;
    for (path, file) in tree {
        let target = dir.join(path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| invalid(format!("cannot create {:?}: {err}", parent.display())))?;
        }
        if file.symlink {
            let link_target = std::str::from_utf8(&file.data)
                .map_err(|_| invalid(format!("symlink {path} has a non-UTF-8 target")))?;
            if !crate::workspace::safe_symlink_target(path, link_target) {
                return Err(invalid(format!(
                    "symlink {path} -> {link_target:?} escapes the tree"
                )));
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(link_target, &target)
                .map_err(|err| invalid(format!("cannot link {path}: {err}")))?;
            #[cfg(not(unix))]
            return Err(invalid(format!(
                "symlink {path} cannot be materialised on this platform"
            )));
        } else {
            std::fs::write(&target, &file.data)
                .map_err(|err| invalid(format!("cannot write {path}: {err}")))?;
            #[cfg(unix)]
            if file.executable {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755));
            }
        }
    }
    Ok(())
}

/// The git blob SHA-1 GitHub's tree API uses: sha1("blob <len>\0" + bytes), lowercase hex.
#[must_use]
pub fn git_blob_sha1(data: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    use std::fmt::Write as _;
    let mut hasher = Sha1::new();
    hasher.update(format!("blob {}\0", data.len()).as_bytes());
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(40);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Map a workspace-store refusal onto the job error envelope.
/// Refuse a delivery whose output root resolves to a read-only workspace root, before the App
/// token is minted or any GitHub call is made. Files owned by protected descendant roots are
/// excluded from a writable root's delivery by [`deliver_one`], not a refusal: the owning root
/// (longest matching prefix) decides whether a path belongs to the protected reference source.
fn check_delivery_protection(
    roots: &[workspace_store::WorkspaceRoot],
    output: &OutputSpec,
) -> Result<(), JobError> {
    if roots.is_empty() {
        return Ok(());
    }
    let root = output.root.as_deref().unwrap_or("");
    if let Some(owner) = workspace_store::owning_root(roots, root)
        && owner.read_only
    {
        return Err(protected_delivery(root, &owner.root));
    }
    Ok(())
}

fn protected_delivery(path: &str, root: &str) -> JobError {
    JobError {
        code: "path_protected".to_owned(),
        message: format!("delivery path {path:?} is inside the read-only workspace root {root:?}"),
        details: Some(json!({"path": path, "root": root})),
        retryable: false,
    }
}

fn deliver_app_error(error: crate::error::AppError) -> JobError {
    match error {
        crate::error::AppError::Coded {
            code,
            message,
            details,
            retryable,
            ..
        } => JobError {
            code: code.to_owned(),
            message,
            details,
            retryable,
        },
        other => JobError {
            code: "source_unavailable".to_owned(),
            message: other.to_string(),
            details: None,
            retryable: true,
        },
    }
}

/// One entry of the unpacked tree: a regular file or a symlink link entry.
struct TreeFile {
    /// Path relative to the unpacked root, `/`-separated.
    relative: String,
    /// Absolute path on the worker's disk.
    path: PathBuf,
    executable: bool,
    symlink: bool,
}

fn delivery_git_mode(file: &TreeFile) -> &'static str {
    if file.symlink {
        "120000"
    } else if file.executable {
        "100755"
    } else {
        "100644"
    }
}

fn read_file_bytes(path: &Path, relative: &str, symlink: bool) -> Result<Vec<u8>, JobError> {
    if symlink {
        let target = std::fs::read_link(path)
            .map_err(|err| invalid(format!("cannot read symlink {relative}: {err}")))?;
        let text = target
            .to_str()
            .ok_or_else(|| invalid(format!("symlink {relative} has a non-UTF-8 target")))?;
        Ok(text.as_bytes().to_vec())
    } else {
        std::fs::read(path).map_err(|err| invalid(format!("cannot read {relative}: {err}")))
    }
}

fn read_delivered_file(file: &TreeFile) -> Result<Vec<u8>, JobError> {
    read_file_bytes(&file.path, &file.relative, file.symlink)
}

fn collect_files(root: &Path) -> Result<Vec<TreeFile>, JobError> {
    let mut files = Vec::new();
    collect_into(root, root, &mut files)?;
    files.sort_by(|left, right| left.relative.cmp(&right.relative));
    Ok(files)
}

fn collect_into(root: &Path, dir: &Path, files: &mut Vec<TreeFile>) -> Result<(), JobError> {
    let entries = std::fs::read_dir(dir)
        .map_err(|err| invalid(format!("cannot read {:?}: {err}", dir.display())))?;
    for entry in entries {
        let entry = entry.map_err(|err| invalid(format!("cannot read an entry: {err}")))?;
        let path = entry.path();
        // `symlink_metadata` never follows a link: a symlink is a link entry, not its target.
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|err| invalid(format!("cannot stat {:?}: {err}", path.display())))?;
        if meta.is_dir() {
            collect_into(root, &path, files)?;
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .map_err(|err| invalid(format!("path escaped the archive root: {err}")))?
            .to_string_lossy()
            .replace('\\', "/");
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&path)
                .map_err(|err| invalid(format!("cannot read symlink {relative}: {err}")))?;
            let target = target
                .to_str()
                .ok_or_else(|| invalid(format!("symlink {relative} has a non-UTF-8 target")))?;
            if !crate::workspace::safe_symlink_target(&relative, target) {
                return Err(invalid(format!(
                    "symlink {relative} -> {target:?} escapes the tree"
                )));
            }
            let size = u64::try_from(target.len()).unwrap_or(u64::MAX);
            if !limits::file_fits(size) {
                return Err(invalid(format!(
                    "symlink {relative} target is {size} bytes, over the {}-byte per-file cap",
                    limits::MAX_FILE_BYTES
                )));
            }
            files.push(TreeFile {
                relative,
                path,
                executable: false,
                symlink: true,
            });
        } else if meta.is_file() {
            if !limits::file_fits(meta.len()) {
                return Err(invalid(format!(
                    "{relative} is {} bytes, over the {}-byte per-file cap",
                    meta.len(),
                    limits::MAX_FILE_BYTES
                )));
            }
            files.push(TreeFile {
                relative,
                path,
                executable: is_executable(&meta),
                symlink: false,
            });
        }
        // Devices, sockets and fifos are not carried by a delivery tree.
    }
    Ok(())
}

#[cfg(unix)]
fn is_executable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &std::fs::Metadata) -> bool {
    false
}

/// One GitHub API answer. Transport and parse failures are `Err`; every HTTP status is `Ok` so
/// the caller decides which statuses are meaningful (404 for the repo, 422 for a taken branch).
pub(crate) struct Github {
    pub(crate) status: StatusCode,
    pub(crate) body: Value,
    /// `Retry-After` as GitHub sent it, for the retrying caller.
    retry_after: Option<Duration>,
    /// `403` with the primary rate limit at zero: retry later, not never.
    rate_limited: bool,
}

/// Whether repeating this answer could succeed. A 5xx, a 429 and an exhausted primary rate
/// limit are all "later"; every other status is the answer.
fn retryable_response(response: &Github) -> bool {
    response.rate_limited
        || response.status == StatusCode::TOO_MANY_REQUESTS
        || response.status.is_server_error()
}

/// One attempt. Every HTTP status is `Ok` so the caller decides which are meaningful.
pub(crate) async fn github_once(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Github, JobError> {
    let mut request = client
        .request(method, format!("{api}{path}"))
        .header("accept", "application/vnd.github+json")
        .header("x-github-api-version", "2022-11-28")
        .header("user-agent", "coding-worker")
        .bearer_auth(token);
    if let Some(body) = body {
        request = request.json(body);
    }
    let response = request.send().await.map_err(|err| JobError {
        code: "github_api_error".to_owned(),
        message: format!("the GitHub request failed: {err}"),
        details: None,
        retryable: true,
    })?;
    let status = response.status();
    let retry_after = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(Duration::from_secs);
    let rate_limited = status == StatusCode::FORBIDDEN
        && response
            .headers()
            .get("x-ratelimit-remaining")
            .and_then(|value| value.to_str().ok())
            == Some("0");
    let text = response.text().await.unwrap_or_default();
    let body = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or_else(|_| Value::String(text.clone()))
    };
    Ok(Github {
        status,
        body,
        retry_after,
        rate_limited,
    })
}

/// One GitHub call, retried a bounded number of times on a transport failure, a 5xx, a 429 or an
/// exhausted rate limit. Only use this for requests whose repetition is safe; the PR create uses
/// [`github_once`] and its own lookup, because a retried POST can open a second PR.
///
/// # Errors
///
/// `JobError` with `github_api_error` when the request cannot be sent at all, or when the last
/// attempt still fails. Every HTTP status, including an error status, returns `Ok` so the caller
/// decides which statuses are meaningful.
pub(crate) async fn github(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Github, JobError> {
    let mut attempt = 1;
    loop {
        match github_once(client, api, token, method.clone(), path, body).await {
            Ok(response) if attempt < GITHUB_ATTEMPTS && retryable_response(&response) => {
                let backoff = RETRY_BACKOFF * 2u32.pow(attempt - 1);
                let wait = response
                    .retry_after
                    .map_or(backoff, |after| after.min(MAX_RETRY_WAIT));
                tokio::time::sleep(wait).await;
                attempt += 1;
            }
            Ok(response) => return Ok(response),
            Err(_) if attempt < GITHUB_ATTEMPTS => {
                tokio::time::sleep(RETRY_BACKOFF * 2u32.pow(attempt - 1)).await;
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

/// The open PR whose head is `owner:branch`, if there is one.
///
/// A retried job must reuse it: a second PR on the same branch is a duplicate a reviewer has to
/// notice. A failed lookup answers "none"; it must not mask the POST's own error.
struct OpenPr {
    number: u64,
    url: String,
    node_id: Option<String>,
    draft: Option<bool>,
    title: Option<String>,
    body: Option<String>,
}

async fn open_pull_request(
    context: &DeliveryContext<'_>,
    pr_path: &str,
    head: &str,
) -> Result<Option<OpenPr>, JobError> {
    let path = format!("{pr_path}?head={head}&state=open");
    let response = github(
        context.client,
        context.api,
        context.token,
        Method::GET,
        &path,
        None,
    )
    .await?;
    if !response.status.is_success() {
        return Ok(None);
    }
    let Some(items) = response.body.as_array() else {
        return Ok(None);
    };
    let Some(pr) = items.first() else {
        return Ok(None);
    };
    let Some(number) = pr["number"].as_u64() else {
        return Ok(None);
    };
    Ok(Some(OpenPr {
        number,
        url: pr["html_url"].as_str().unwrap_or_default().to_owned(),
        node_id: pr["node_id"].as_str().map(str::to_owned),
        draft: pr["draft"].as_bool(),
        title: pr["title"].as_str().map(str::to_owned),
        body: pr["body"].as_str().map(str::to_owned),
    }))
}

/// Update an existing open PR's title/body when either changed, so iterative deliveries refresh
/// the description without a no-op PATCH on every retry.
async fn update_pull_request(
    context: &DeliveryContext<'_>,
    repo: &str,
    number: u64,
    open: &OpenPr,
    output: &OutputSpec,
) -> Result<(), JobError> {
    if open.title.as_deref() == Some(output.title.as_str())
        && open.body.as_deref() == Some(output.body.as_str())
    {
        return Ok(());
    }
    let path = format!("/repos/{repo}/pulls/{number}");
    let response = github(
        context.client,
        context.api,
        context.token,
        Method::PATCH,
        &path,
        Some(&json!({"title": output.title, "body": output.body})),
    )
    .await?;
    if !response.status.is_success() {
        return Err(github_failed(response.status, &response.body, &path));
    }
    Ok(())
}

/// Mark a draft PR ready for review through GitHub's GraphQL mutation. An already-ready PR is a
/// no-op, including when the list response omitted `draft` and the state has to be read first.
async fn mark_ready(
    context: &DeliveryContext<'_>,
    repo: &str,
    number: u64,
    node_id: Option<&str>,
    draft: Option<bool>,
) -> Result<(), JobError> {
    if draft == Some(false) {
        return Ok(());
    }
    let mut node_id = node_id.map(str::to_owned);
    if draft.is_none() || node_id.is_none() {
        let path = format!("/repos/{repo}/pulls/{number}");
        let response = github(
            context.client,
            context.api,
            context.token,
            Method::GET,
            &path,
            None,
        )
        .await?;
        if !response.status.is_success() {
            return Err(github_failed(response.status, &response.body, &path));
        }
        if response.body["draft"].as_bool() == Some(false) {
            return Ok(());
        }
        if node_id.is_none() {
            node_id = response.body["node_id"].as_str().map(str::to_owned);
        }
    }
    let Some(node_id) = node_id else {
        return Err(invalid("the PR has no node_id".to_owned()));
    };
    let graphql = if let Some(base) = context.api.strip_suffix("/api/v3") {
        format!("{base}/api/graphql")
    } else {
        format!("{}/graphql", context.api.trim_end_matches('/'))
    };
    let query = "mutation($id: ID!) { markPullRequestReadyForReview(input: {pullRequestId: $id}) { pullRequest { id isDraft } } }";
    let response = context
        .client
        .post(&graphql)
        .bearer_auth(context.token)
        .json(&json!({"query": query, "variables": {"id": node_id}}))
        .send()
        .await
        .map_err(|error| JobError {
            code: "github_api_error".to_owned(),
            message: format!("mark_ready request failed: {error}"),
            details: None,
            retryable: true,
        })?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    if !status.is_success() {
        return Err(github_failed(status, &body, "/graphql"));
    }
    if let Some(errors) = body.get("errors").and_then(Value::as_array)
        && !errors.is_empty()
    {
        return Err(JobError {
            code: "github_api_error".to_owned(),
            message: format!("mark_ready returned GraphQL errors: {errors:?}"),
            details: Some(body),
            retryable: false,
        });
    }
    Ok(())
}

/// Refuse to start another step once the job's own timeout has passed.
fn ensure_time(deadline: tokio::time::Instant) -> Result<(), JobError> {
    if tokio::time::Instant::now() >= deadline {
        return Err(JobError {
            code: "timeout".to_owned(),
            message: "the delivery did not finish within the job's timeout".to_owned(),
            details: None,
            retryable: true,
        });
    }
    Ok(())
}

pub(crate) fn github_failed(status: StatusCode, body: &Value, path: &str) -> JobError {
    JobError {
        code: "github_api_error".to_owned(),
        message: format!(
            "GitHub answered {status} for {path}: {}",
            body.to_string().chars().take(300).collect::<String>()
        ),
        details: None,
        retryable: status.is_server_error()
            || status == StatusCode::TOO_MANY_REQUESTS
            || (status == StatusCode::FORBIDDEN
                && crate::github_gateway::indicates_rate_limit(body)),
    }
}

fn invalid(message: String) -> JobError {
    JobError {
        code: "invalid_job_spec".to_owned(),
        message,
        details: None,
        retryable: false,
    }
}

/// Standard base64 with padding, as the blobs API expects for `encoding: "base64"`.
fn base64_standard(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).map_or(0, |byte| u32::from(*byte));
        let third = chunk.get(2).map_or(0, |byte| u32::from(*byte));
        let packed = (first << 16) | (second << 8) | third;
        let index = |shift: u32| -> char {
            let value = (packed >> shift) & 0x3F;
            char::from(ALPHABET[value as usize])
        };
        out.push(index(18));
        out.push(index(12));
        out.push(if chunk.len() > 1 { index(6) } else { '=' });
        out.push(if chunk.len() > 2 { index(0) } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64_standard(b""), "");
        assert_eq!(base64_standard(b"f"), "Zg==");
        assert_eq!(base64_standard(b"fo"), "Zm8=");
        assert_eq!(base64_standard(b"foo"), "Zm9v");
        assert_eq!(base64_standard(b"foob"), "Zm9vYg==");
        assert_eq!(base64_standard(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_standard(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn the_allowlist_is_explicit_and_splits_on_commas_or_spaces() {
        let repos = allowlist_from(" nonagenticai/fixture, other/repo ").expect("allowlist");
        assert_eq!(repos, vec!["nonagenticai/fixture", "other/repo"]);
        let error = allowlist_from("  ,  ").expect_err("empty allowlist");
        assert_eq!(error.code, "output_not_configured");
    }

    #[test]
    fn tree_files_are_sorted_and_keep_their_executable_bit() {
        let dir = std::env::temp_dir().join(format!("coding-deliver-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("mkdir");
        std::fs::write(dir.join("src/b.rs"), "b").expect("write");
        std::fs::write(dir.join("a.rs"), "a").expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(dir.join("run.sh"), "#!/bin/sh\n").expect("write");
            std::fs::set_permissions(dir.join("run.sh"), std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
        }
        let files = collect_files(&dir).expect("collect");
        let names: Vec<&str> = files.iter().map(|file| file.relative.as_str()).collect();
        assert_eq!(names, vec!["a.rs", "run.sh", "src/b.rs"]);
        #[cfg(unix)]
        assert!(
            files
                .iter()
                .any(|file| file.relative == "run.sh" && file.executable)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
