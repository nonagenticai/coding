//! The coding MCP tool surface: JSON schemas and dispatch over the coding HTTP API.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use sqlx::PgPool;

use crate::client::pack;
use crate::workspace;

use super::client::{CodingHttp, Config, clamp_task_ttl_ms};
use super::error::{AdapterError, ErrorClass};
use super::filter::{TOOLS_ENV, ToolFilter};
use super::http::McpHttpConfig;
use super::journal::{JournalStore, PgJournal, Snapshot};
use super::tasks::{TaskRecord, TaskSnapshot, now_timestamp};

/// Maximum seconds `job_wait` and the run helpers may poll in one call.
const MAX_WAIT_SECONDS: u64 = 45;
/// Maximum seconds `workspace_open` and `workspace_import` may poll for readiness in one call.
/// Kept below the ~100 s HTTP edge timeout; the other bounded waits cap at 45 s.
const MAX_WORKSPACE_WAIT_SECONDS: u64 = 90;
/// Upper bound on status polls in one `job_wait` call, even with a tiny interval.
const MAX_POLLS: u32 = 1_000;
/// Every job kind the coding service accepts at create time.
const JOB_KINDS: &[&str] = &[
    "test",
    "lint",
    "build",
    "check",
    "evaluate",
    "command",
    "github",
    "format",
    "lock",
    "analyze",
    "scan",
    "sbom",
    "sbom_vulns",
    "image_scan",
    "github_op",
    "dependency_upgrade",
    "crate_map",
    "repo_create",
    "parity_openapi",
    "parity_schema",
    "parity_behaviour",
    "repo_tree",
    "repo_file",
    "graph",
    "diagram",
    "architecture",
    "traceability",
    "impact",
    "contract",
    "ci_wait",
    "hunt",
    "closure_audit",
];
/// Kinds refused by the service at create time; the adapter names them unsupported early.
const UNSUPPORTED_KINDS: &[&str] = &["parity_perf"];

/// Tools whose work is a durable coding job and may be returned as an MCP task.
const TASK_AUGMENTABLE_TOOLS: &[&str] = &[
    "job_submit",
    "run_check",
    "run_test",
    "run_lint",
    "run_build",
    "run_format",
    "run_lock",
    "run_evaluate",
    "run_scan",
    "run_analyze",
    "run_upgrade",
    "run_report",
    "run_parity",
    "deliver",
    "create_repo",
    "job_apply_files",
];

/// Stable message for every unknown, foreign or expired task.
pub(crate) const TASK_NOT_FOUND_MESSAGE: &str = "task not found";

/// Outcome of one `tools/call`, in either synchronous or task-augmented mode.
#[derive(Debug)]
pub(crate) enum CallOutcome {
    /// The tool completed synchronously with this structured result.
    Result(Value),
    /// The tool failed synchronously with this adapter error.
    Error(AdapterError),
    /// The call is backed by a durable task; `job` is the service's job view at creation.
    Task { record: TaskRecord, job: Value },
}

/// Reconstructed result of a completed task, mirroring the synchronous tool result.
#[derive(Debug)]
pub(crate) enum TaskResult {
    /// The task succeeded; the value is the synchronous tool result.
    Success(Value),
    /// The task failed; the error is the synchronous tool failure.
    Error(AdapterError),
    /// The task was cancelled and has no result.
    Cancelled,
}

/// Per-call tool context.
pub(crate) struct Context {
    http: CodingHttp,
    journal: JournalStore,
    tenant: String,
    /// Whether this transport may read the server process's local working tree. Only stdio does;
    /// the HTTP transport serves remote tenants and must never expose the service cwd.
    local_sources: bool,
    pub(crate) poll_interval: Duration,
    pub(crate) tasks_enabled: bool,
    pub(crate) task_ttl_ms: u64,
    /// Which tools this context exposes (`CODING_MCP_TOOLS`; an HTTP header may override it
    /// per request). Narrowing it drops tool definitions from `tools/list` and refuses
    /// `tools/call` for a tool outside the filter.
    pub(crate) tool_filter: ToolFilter,
}

impl Context {
    pub(crate) fn new() -> Result<Self, AdapterError> {
        let config = Config::from_env();
        let http = CodingHttp::from_config(&config)?;
        let tool_filter = ToolFilter::parse(std::env::var(TOOLS_ENV).ok().as_deref())
            .map_err(|message| AdapterError::invalid_argument(format!("{TOOLS_ENV}: {message}")))?;
        Ok(Self {
            http,
            journal: JournalStore::File(config.journal),
            tenant: config.tenant,
            local_sources: true,
            poll_interval: config.poll_interval,
            tasks_enabled: config.tasks_enabled,
            task_ttl_ms: config.task_ttl_ms,
            tool_filter,
        })
    }

    /// Context for one HTTP MCP request: loops back to the service's own listener with the
    /// inbound tenant and keeps MCP state in the per-tenant Postgres tables. Never reads the
    /// stdio adapter's environment (`CODING_URL`, `CODING_TENANT`, `CODING_TOKEN`, journal path).
    pub(crate) fn for_http(
        config: &McpHttpConfig,
        tenant: &str,
        pool: PgPool,
        tool_filter: ToolFilter,
    ) -> Self {
        Self {
            http: CodingHttp::for_http(config.client.clone(), &config.base_url, tenant),
            journal: JournalStore::Pg(PgJournal::new(pool, tenant)),
            tenant: tenant.to_owned(),
            local_sources: false,
            poll_interval: config.poll_interval,
            tasks_enabled: config.tasks_enabled,
            task_ttl_ms: config.task_ttl_ms,
            tool_filter,
        }
    }
}

impl Context {
    /// POST a typed action request body to a service route with this transport's auth.
    pub(crate) async fn post(&self, path: &str, body: &Value) -> Result<Value, AdapterError> {
        self.http.post(path, body, None).await
    }

    /// Record the revision a workspace-mutating catalog action produced, so a later job submit
    /// derives its idempotency key from the revision the adapter last observed.
    pub(crate) async fn record_action_revision(
        &self,
        path: &str,
        response: &Value,
    ) -> Result<(), AdapterError> {
        if !matches!(
            path,
            "/api/workspaces/apply" | "/api/workspaces/import" | "/api/workspaces/restore"
        ) {
            return Ok(());
        }
        if let Some(id) = response.get("id").and_then(Value::as_str)
            && let Some(revision) = response.get("revision").and_then(Value::as_i64)
        {
            self.journal.record_revision(id, revision).await?;
        }
        Ok(())
    }
}

/// Whether `name` is a task-augmentable tool (`execution.taskSupport: "optional"`).
#[must_use]
pub(crate) fn is_task_augmentable(name: &str) -> bool {
    TASK_AUGMENTABLE_TOOLS.contains(&name)
}

/// The single task-not-found error used by lookups, cancels and reconstruction.
#[must_use]
pub(crate) fn task_not_found() -> AdapterError {
    AdapterError::not_found(TASK_NOT_FOUND_MESSAGE)
}

/// Whether `error` is the adapter's task-not-found error.
#[must_use]
pub(crate) fn is_task_not_found(error: &AdapterError) -> bool {
    error.class == ErrorClass::NotFound && error.message == TASK_NOT_FOUND_MESSAGE
}

/// The MCP `tools/list` tool definitions the `filter` exposes: the fixed tools when it includes
/// them, plus the generated `coding_action_*` tools of the action groups it includes.
#[allow(clippy::too_many_lines)] // reason: one explicit schema per tool is the client-facing contract.
pub(crate) fn definitions(filter: &ToolFilter) -> Vec<Value> {
    let github_ops: Vec<&'static str> = crate::github_gateway::ALL_OPS
        .iter()
        .copied()
        .map(crate::github_gateway::GithubOp::as_str)
        .collect();
    let workspace = json!({
        "type": "string",
        "description": "Workspace id or alias recorded in the journal; defaults to the current workspace"
    });
    let expected_revision = json!({
        "type": "integer",
        "description": "Optimistic-concurrency pin; defaults to the journal's known revision"
    });
    let idempotency = json!({
        "type": "string",
        "description": "Idempotency-Key override; defaults to a deterministic key for the call"
    });
    let workspace_wait = json!({
        "type": "integer",
        "minimum": 1,
        "maximum": MAX_WORKSPACE_WAIT_SECONDS,
        "description": format!(
            "Optional bounded wait (1..={MAX_WORKSPACE_WAIT_SECONDS} seconds, clamped) when the create/import response state is creating: polls until ready or failed and returns the final status with state, ingest progress, skipped and revision. Omitted, 0, or a synchronous or terminal response returns the immediate response unchanged."
        )
    });
    let mut tools = vec![
        json!({
            "name": "workspace_open",
            "description": "Open a workspace from empty, an uploaded source id, an allowlisted git repo or a local working tree; records the alias, current workspace and revision in the local journal.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "from": {"type": "object", "description": "{\"kind\":\"empty\"} | {\"kind\":\"upload\",\"id\":...} | {\"kind\":\"git\",\"repo\":...,\"ref\":...} | {\"kind\":\"local\",\"dir\":\".\"}"},
                    "name": {"type": "string"},
                    "alias": {"type": "string", "description": "Local journal alias for this workspace"},
                    "read_only": {"type": "boolean", "description": "Mark the workspace's whole-tree root read-only"},
                    "wait_seconds": workspace_wait.clone(),
                    "idempotency_key": idempotency
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "source_upload",
            "description": "Pack a local git working tree under the MCP server's current directory as a gzip tar (at most 256 MiB) and upload it to POST /api/sources; returns the source id, sha256, bytes and file count. A path escaping the server cwd is refused.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dir": {"type": "string", "description": "Directory relative to (or equal to) the MCP server cwd; default \".\". Paths escaping the cwd are refused."}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_use",
            "description": "Verify a workspace (id or alias) and make it the current workspace for later tool calls.",
            "inputSchema": {
                "type": "object",
                "properties": {"workspace": workspace},
                "required": ["workspace"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_import",
            "description": "Import an uploaded or allowlisted git tree into a workspace, optionally under a prefix, pinned to the expected revision.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "from": {"type": "object", "description": "{\"kind\":\"upload\",\"id\":...} | {\"kind\":\"git\",\"repo\":...,\"ref\":...}"},
                    "prefix": {"type": "string"},
                    "include": {"type": "array", "items": {"type": "string"}},
                    "exclude": {"type": "array", "items": {"type": "string"}},
                    "replace": {"type": "boolean"},
                    "read_only": {"type": "boolean", "description": "Mark the imported root read-only: later mutations under it are refused path_protected"},
                    "wait_seconds": workspace_wait.clone(),
                    "expected_revision": expected_revision,
                    "idempotency_key": idempotency
                },
                "required": ["from"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_status",
            "description": "Read workspace metadata and revision, updating the journal's known revision.",
            "inputSchema": {
                "type": "object",
                "properties": {"workspace": workspace},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_list",
            "description": "List the tenant's workspaces in id order.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer"},
                    "after": {"type": "string"}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_delete",
            "description": "Delete a workspace and clear its alias/current state in the journal.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "idempotency_key": idempotency
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_restore",
            "description": "Restore a workspace (all paths or explicit paths) to its creation snapshot, pinned to the expected revision.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "paths": {"type": "array", "items": {"type": "string"}},
                    "expected_revision": expected_revision,
                    "idempotency_key": idempotency
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_diff",
            "description": "Diff the workspace's current tree against its base snapshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "paths": {"type": "array", "items": {"type": "string"}}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_revisions",
            "description": "List a workspace's immutable revision history in ascending order.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "limit": {"type": "integer"},
                    "after": {"type": "integer"}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_checkpoint",
            "description": "Label a workspace revision (default: the current revision) without moving it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "label": {"type": "string"},
                    "revision": {"type": "integer"},
                    "idempotency_key": idempotency
                },
                "required": ["label"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_blob",
            "description": "Read a base64 byte range of one workspace file (binaries, large files). Returns 64 KiB unless length is set; while truncated is true, repeat with offset set to next_offset.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "path": {"type": "string"},
                    "offset": {"type": "integer"},
                    "length": {
                        "type": "integer",
                        "description": "Bytes to return (default 65536)."
                    },
                    "revision": {"type": "integer"}
                },
                "required": ["path"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_files",
            "description": "List workspace files with path prefix and glob filters.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "prefix": {"type": "string"},
                    "include": {"type": "array", "items": {"type": "string"}},
                    "exclude": {"type": "array", "items": {"type": "string"}},
                    "after": {"type": "string"},
                    "limit": {"type": "integer"}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "grep",
            "description": "Search all workspace text files for a literal or regular expression. The result covers every file only when complete is true. Otherwise incomplete_reason says why it stopped: repeat the same call with cursor set to next_cursor to continue, or narrow path_prefix or include.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "pattern": {"type": "string"},
                    "regex": {"type": "boolean"},
                    "case_sensitive": {"type": "boolean"},
                    "path_prefix": {"type": "string"},
                    "include": {"type": "array", "items": {"type": "string"}},
                    "exclude": {"type": "array", "items": {"type": "string"}},
                    "context_lines": {
                        "type": "integer",
                        "description": "Lines before and after each hit (0..=20); above 5, lower max_results."
                    },
                    "max_results": {"type": "integer"},
                    "cursor": {"type": "string"}
                },
                "required": ["pattern"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "read_file",
            "description": "Read one file (optionally a line range) or up to 16 files from a workspace.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "path": {"type": "string"},
                    "paths": {"type": "array", "items": {"type": "string"}},
                    "start_line": {"type": "integer"},
                    "end_line": {"type": "integer"},
                    "revision": {"type": "integer"}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "symbols",
            "description": "Parse workspace source files (Rust, Python, JavaScript/TypeScript, Go, C/C++, Java and C#) into symbols and imports.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "path": {"type": "string"},
                    "paths": {"type": "array", "items": {"type": "string"}},
                    "path_prefix": {"type": "string"},
                    "include": {"type": "array", "items": {"type": "string"}},
                    "exclude": {"type": "array", "items": {"type": "string"}}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_graph",
            "description": "Build the deterministic multi-language code graph (nodes, edges, anchors, digest) over a workspace snapshot, optionally with graph analyses (cycles, coupling, routes, dead_code, boundaries).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "path_prefix": {"type": "string"},
                    "include": {"type": "array", "items": {"type": "string"}},
                    "exclude": {"type": "array", "items": {"type": "string"}},
                    "languages": {"type": "array", "items": {"type": "string"}},
                    "analyses": {"type": "array", "items": {"type": "string", "enum": ["cycles", "coupling", "routes", "dead_code", "boundaries"]}}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_architecture",
            "description": "Return the low-level architecture bundle (components, interfaces/routes, data entities, external dependencies, env integrations, entrypoints) for a workspace snapshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "path_prefix": {"type": "string"},
                    "include": {"type": "array", "items": {"type": "string"}},
                    "exclude": {"type": "array", "items": {"type": "string"}},
                    "languages": {"type": "array", "items": {"type": "string"}}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_diagrams",
            "description": "Generate UML/architecture diagrams (class, package, component, sequence, er, use_case) as conveyor-uml JSON, Mermaid, PlantUML and DOT.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "path_prefix": {"type": "string"},
                    "include": {"type": "array", "items": {"type": "string"}},
                    "exclude": {"type": "array", "items": {"type": "string"}},
                    "languages": {"type": "array", "items": {"type": "string"}},
                    "diagrams": {"type": "array", "items": {"type": "object", "properties": {"kind": {"type": "string", "enum": ["class", "package", "component", "sequence", "er", "use_case"]}, "formats": {"type": "array", "items": {"type": "string", "enum": ["conveyor_uml", "mermaid", "plantuml", "dot"]}}}, "required": ["kind"]}}
                },
                "required": ["diagrams"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_traceability",
            "description": "Resolve Gherkin @verify scenarios and caller-supplied artifact anchors (ArchiMate/BPMN/UML/BDD) to code anchors and compute conformance gaps.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "path_prefix": {"type": "string"},
                    "include": {"type": "array", "items": {"type": "string"}},
                    "exclude": {"type": "array", "items": {"type": "string"}},
                    "languages": {"type": "array", "items": {"type": "string"}},
                    "anchors": {"type": "array", "items": {"type": "object", "properties": {"id": {"type": "string"}, "kind": {"type": "string"}, "paths": {"type": "array", "items": {"type": "string"}}, "symbols": {"type": "array", "items": {"type": "string"}}, "routes": {"type": "array", "items": {"type": "string"}}, "tests": {"type": "array", "items": {"type": "string"}}, "verify": {"type": "array", "items": {"type": "string"}}}, "required": ["id"]}}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_impact",
            "description": "Report code elements affected by changed workspace paths (or the workspace diff): symbols, components, routes, tests and BDD scenarios.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "paths": {"type": "array", "items": {"type": "string"}},
                    "include_workspace_diff": {"type": "boolean"},
                    "path_prefix": {"type": "string"},
                    "include": {"type": "array", "items": {"type": "string"}},
                    "exclude": {"type": "array", "items": {"type": "string"}},
                    "languages": {"type": "array", "items": {"type": "string"}}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_redundancy",
            "description": "Return deterministic structural-redundancy candidates (coding.redundancy/1) for a workspace snapshot: similar symbol signatures, component dependency/route sets and Gherkin step shingles. Candidates for adjudication only, not semantic equivalence.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "path_prefix": {"type": "string"},
                    "include": {"type": "array", "items": {"type": "string"}},
                    "exclude": {"type": "array", "items": {"type": "string"}},
                    "languages": {"type": "array", "items": {"type": "string"}}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "write",
            "description": "Create or replace a file in a workspace with a pinned expected_revision.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "path": {"type": "string"},
                    "text": {"type": "string"},
                    "base64": {"type": "string"},
                    "encoding": {"type": "string", "enum": ["base64", "gzip+base64"]},
                    "executable": {"type": "boolean"},
                    "expected_revision": expected_revision,
                    "idempotency_key": idempotency
                },
                "required": ["path"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "edit",
            "description": "Replace an exact text anchor in a workspace file with a pinned expected_revision.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "path": {"type": "string"},
                    "old_text": {"type": "string"},
                    "new_text": {"type": "string"},
                    "replace_all": {"type": "boolean"},
                    "expected_revision": expected_revision,
                    "idempotency_key": idempotency
                },
                "required": ["path", "old_text", "new_text"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "apply",
            "description": "Apply a batch of edit operations atomically to a workspace at a pinned revision.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "ops": {"type": "array", "items": {"type": "object"}},
                    "expected_revision": expected_revision,
                    "idempotency_key": idempotency
                },
                "required": ["ops"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "patch",
            "description": "Apply a strict unified diff to a workspace file with a pinned expected_revision.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "path": {"type": "string"},
                    "diff": {"type": "string"},
                    "expected_revision": expected_revision,
                    "idempotency_key": idempotency
                },
                "required": ["path", "diff"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "move",
            "description": "Move a workspace file to a new path with a pinned expected_revision.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "from": {"type": "string"},
                    "to": {"type": "string"},
                    "expected_revision": expected_revision,
                    "idempotency_key": idempotency
                },
                "required": ["from", "to"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "delete",
            "description": "Delete a workspace file with a pinned expected_revision.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "path": {"type": "string"},
                    "expected_revision": expected_revision,
                    "idempotency_key": idempotency
                },
                "required": ["path"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "job_submit",
            "description": "Submit any coding job kind with its closed input; records the job id, workspace and revision in the journal.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string"},
                    "input": {"type": "object"},
                    "workspace": workspace,
                    "timeout_seconds": {"type": "integer"},
                    "idempotency_key": idempotency
                },
                "required": ["kind"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "job_wait",
            "description": "Poll a job to completion for at most 45 seconds (bounded). A failed check verdict returns code_failed; an unfinished job returns wait_timed_out.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job": {"type": "string"},
                    "wait_seconds": {"type": "integer", "description": "0..45; larger values are clamped"}
                },
                "required": ["job"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "job_status",
            "description": "Read a job's current state.",
            "inputSchema": {
                "type": "object",
                "properties": {"job": {"type": "string"}},
                "required": ["job"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "job_events",
            "description": "Read a page of a job's event log after a cursor. A running job reports `progress` events: its current phase and the last part of its output.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job": {"type": "string"},
                    "after": {"type": "integer"},
                    "limit": {"type": "integer"}
                },
                "required": ["job"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "job_cancel",
            "description": "Request cancellation of a queued or running job.",
            "inputSchema": {
                "type": "object",
                "properties": {"job": {"type": "string"}},
                "required": ["job"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "jobs_list",
            "description": "List the tenant's jobs, newest first, with a keyset cursor and optional kind/status/workspace filters.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer"},
                    "after": {"type": "string"},
                    "kind": {"type": "string"},
                    "status": {"type": "string"},
                    "workspace": {"type": "string", "description": "Only jobs that ran on this workspace id."}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "job_files_list",
            "description": "Page through a job's stored changed-file artifact entries.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job": {"type": "string"},
                    "after": {"type": "integer"},
                    "limit": {"type": "integer"}
                },
                "required": ["job"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "job_artifact",
            "description": "Fetch a job's complete stored report artifact as JSON (for duplication: kind duplication_report; the full cluster list, may be large).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job": {"type": "string"},
                    "kind": {"type": "string", "description": "Artifact kind; defaults to duplication_report."},
                    "source": {"type": "string", "description": "Named source for a multi-source job."}
                },
                "required": ["job"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "github_call",
            "description": "Run one typed POST /api/github gateway operation (issues, branches, commits, pulls, actions, workflows), including bounded changed-file/patch reads: commits_files, pulls_files, pulls_commits_list and the bounded commits_compare.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "op": {
                        "type": "string",
                        "enum": github_ops,
                        "description": "Closed gateway operation (GithubOp enum)."
                    },
                    "repo": {"type": "string"}
                },
                "required": ["op", "repo"],
                "additionalProperties": true
            }
        }),
        run_tool_definition(
            "run_check",
            "Run the repository check gate (format, lint and tests) on a workspace and wait up to 45 seconds. On a large Rust workspace, name the crates you changed in packages: only those and their dependencies are built. Crates that depend on them are not linted or tested; result.build_scope says what was built.",
        ),
        run_tool_definition(
            "run_test",
            "Run the test gate on a workspace and wait up to 45 seconds. On a large Rust workspace, name the crates you changed in packages (or one directory in root): only those and their dependencies are built. test_filter alone still builds everything. Crates that depend on them are not tested; result.build_scope says what was built.",
        ),
        run_tool_definition(
            "run_lint",
            "Run the lint gate on a workspace and wait up to 45 seconds. On a large Rust workspace, name the crates you changed in packages (or one directory in root) to lint only those; crates that depend on them are not linted.",
        ),
        run_tool_definition(
            "run_build",
            "Run the build gate on a workspace and wait up to 45 seconds. On a large Rust workspace, name the crates you changed in packages (or one directory in root) to build only those; crates that depend on them are not built.",
        ),
        run_tool_definition(
            "run_format",
            "Run the formatter on a workspace and wait up to 45 seconds; changed files are in the job result.",
        ),
        run_tool_definition(
            "run_lock",
            "Re-resolve the lockfile on a workspace and wait up to 45 seconds; changed files are in the job result.",
        ),
        run_tool_definition(
            "run_evaluate",
            "Trial-evaluate edits against a workspace at a pinned revision and wait up to 45 seconds.",
        ),
        run_tool_definition(
            "run_scan",
            "Run secret/dependency/IaC scanning on a workspace and wait up to 45 seconds.",
        ),
        run_tool_definition(
            "run_analyze",
            "Run static analysis on a workspace and wait up to 45 seconds.",
        ),
        json!({
            "name": "run_upgrade",
            "description": "Run dependency_upgrade on a workspace (outdated lookup, an in-range lockfile rewrite with apply, or apply with mode latest to bump every outdated direct dependency of Rust, Python uv, JavaScript/TypeScript npm/pnpm/bun or Go and rewrite manifest constraints; C/C++, Java and C# answer unsupported) and wait up to 45 seconds.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "apply": {"type": "boolean"},
                    "packages": {"type": "array", "items": {"type": "string"}},
                    "mode": {
                        "type": "string",
                        "enum": ["in_range", "latest", "all", "major"],
                        "description": "in_range (default) refreshes the lockfile within manifest constraints; latest (aliases all/major) bumps every outdated direct dependency to its newest stable release, rewriting manifest constraints and the lockfile (Rust, Python uv, JavaScript npm/pnpm/bun and Go; C/C++, Java and C# answer unsupported)."
                    },
                    "ecosystem": {
                        "type": "string",
                        "enum": ["rust", "python", "javascript", "go"],
                        "description": "Look up or upgrade only this ecosystem; the job is unsupported when its files are not at the project root. Omit to detect one ecosystem from the root."
                    },
                    "profile": {"type": "string"},
                    "timeout_seconds": {"type": "integer"},
                    "wait_seconds": {"type": "integer"},
                    "idempotency_key": idempotency,
                    "input": {"type": "object"},
                    "source": {"type": "object"},
                    "sources": {"type": "array", "items": {"type": "object"}},
                    "root": {"type": "string"}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "run_report",
            "description": "Run a report kind (crate_map, sbom, sbom_vulns, image_scan, repo_tree, repo_file) and wait up to 45 seconds. Select it with report (or kind).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "report": {"type": "string"},
                    "kind": {"type": "string"},
                    "workspace": workspace,
                    "image": {"type": "string"},
                    "read": {"type": "object"},
                    "profile": {"type": "string"},
                    "timeout_seconds": {"type": "integer"},
                    "wait_seconds": {"type": "integer"},
                    "idempotency_key": idempotency,
                    "input": {"type": "object"},
                    "source": {"type": "object"},
                    "sources": {"type": "array", "items": {"type": "object"}},
                    "root": {"type": "string"}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "run_parity",
            "description": "Run a parity job (parity_schema or parity_behaviour; also parity_openapi) with input.sources and wait up to 45 seconds.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "description": "parity_schema, parity_behaviour or parity_openapi"},
                    "parity": {"type": "object", "description": "Parity contract object merged into input.parity"},
                    "schema": {"type": "object", "description": "input.parity.schema {mapping?, ignore?}"},
                    "behaviour": {"type": "object", "description": "input.parity.behaviour {cases, ignore_paths?, compare_stderr?, sides}"},
                    "target": {"type": "string", "description": "input.parity.target (default target)"},
                    "workspace": workspace,
                    "source": {"type": "object"},
                    "sources": {"type": "array", "items": {"type": "object"}},
                    "root": {"type": "string"},
                    "profile": {"type": "string"},
                    "timeout_seconds": {"type": "integer"},
                    "wait_seconds": {"type": "integer"},
                    "idempotency_key": idempotency,
                    "input": {"type": "object"}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "job_apply_files",
            "description": "Apply every file a succeeded mutating job changed or deleted, all or none, at the journal-recorded revision (at most 2,000 files, 64 MiB and 1,000 deletions). ignored_changes in the answer names changes under skipped directories (dist, build, bin, target, ...) that were NOT applied.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job": {"type": "string"},
                    "workspace": workspace,
                    "expected_revision": expected_revision,
                    "wait_seconds": {"type": "integer", "description": "Optional bounded wait (0..45) for the job to finish"},
                    "idempotency_key": idempotency
                },
                "required": ["job"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "deliver",
            "description": "Submit a github_op delivery from the current (or named) workspace as a branch and pull request, and wait up to 45 seconds. An existing branch keeps its commits: the delivery adds one on top of its head and never forces the ref.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": workspace,
                    "repo": {"type": "string"},
                    "title": {"type": "string"},
                    "body": {"type": "string"},
                    "base": {"type": "string"},
                    "branch": {"type": "string"},
                    "branch_prefix": {"type": "string"},
                    "commit_message": {"type": "string"},
                    "draft": {"type": "boolean"},
                    "include": {"type": "array", "items": {"type": "string"}},
                    "exclude": {"type": "array", "items": {"type": "string"}},
                    "root": {"type": "string", "description": "Workspace subtree whose contents become the repository root; paths outside it are not delivered"},
                    "prune": {"type": "boolean", "description": "Delete paths imported from the repository base that are absent from the delivered subtree; default false (overlay only). Requires a recorded workspace base"},
                    "mark_ready": {"type": "boolean"},
                    "allow_moved_base": {"type": "boolean", "description": "Deliver although the base branch moved past the workspace base, as long as no path changed on both sides; default false (refuse with workspace_base_stale)"},
                    "expected_head": {"type": "string", "description": "Full SHA the delivery branch must be at; another head is refused with output_branch_moved. With it, a path both sides changed takes the workspace version instead of output_branch_conflict"},
                    "timeout_seconds": {"type": "integer"},
                    "wait_seconds": {"type": "integer"},
                    "idempotency_key": idempotency
                },
                "required": ["repo", "title"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "create_repo",
            "description": "Submit a repo_create job for an allowlisted organisation and wait up to 45 seconds.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": {"type": "string"},
                    "private": {"type": "boolean"},
                    "description": {"type": "string"},
                    "timeout_seconds": {"type": "integer"},
                    "wait_seconds": {"type": "integer"},
                    "idempotency_key": idempotency
                },
                "required": ["repo"],
                "additionalProperties": false
            }
        }),
    ];
    if !filter.includes_fixed() {
        tools.clear();
    }
    for tool in &mut tools {
        let augmentable = tool
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(is_task_augmentable);
        if augmentable && let Some(object) = tool.as_object_mut() {
            object.insert("execution".to_owned(), json!({"taskSupport": "optional"}));
        }
    }
    tools.extend(super::actions::definitions(filter));
    tools
}

fn run_tool_definition(name: &str, description: &str) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Workspace id or alias; defaults to the current workspace"},
                "source": {"type": "object"},
                "sources": {"type": "array", "items": {"type": "object"}},
                "root": {"type": "string", "description": "Directory of the workspace to run in, such as crates/<name>. It must hold the profile's marker file (Cargo.toml for rust). The whole tree is still there, but only that member is built and tested, and no dependency cache is used: prefer packages when the package name is known"},
                "options": {"type": "object"},
                "skip_doc_tests": {"type": "boolean"},
                "test_filter": {"type": "string", "description": "Run only matching tests. It does not limit what is compiled: combine it with packages or root"},
                "coverage": {"type": "boolean", "description": "Test only: compute coverage into result.coverage"},
                "list_tests": {"type": "boolean", "description": "Test only: list test names into result.list_tests without running them"},
                "race": {"type": "boolean", "description": "Go test only: run go test with -race"},
                "no_fail_fast": {"type": "boolean", "description": "Rust test/check only: run every test even after one failed"},
                "partition": {"type": "string", "description": "Rust test only: one shard, count:M/N or hash:M/N (N <= 64); doctests run in shard 1"},
                "test_threads": {"type": "integer", "minimum": 1, "maximum": 8, "description": "Rust test/check only: concurrent test processes"},
                "packages": {"type": "array", "items": {"type": "string"}, "maxItems": 32, "description": "Rust test/lint/check/build only: exact names of the packages to build, lint and test (cargo -p). Packages that depend on them are not tested"},
                "features": {"type": "array", "items": {"type": "string"}, "maxItems": 32, "description": "Rust test/lint/check/build only: features to enable, <feature> or <package>/<feature>"},
                "test_targets": {"type": "array", "items": {"type": "string"}, "maxItems": 32, "description": "Rust test only: exact names of the integration test targets to build and run (cargo --test); unit tests and doctests are left out"},
                "profile": {"type": "string"},
                "changes": {"type": "array", "items": {"type": "object"}},
                "expected_revision": {"type": "integer"},
                "evaluate_kind": {"type": "string"},
                "target": {"type": "string"},
                "evaluate": {"type": "object"},
                "timeout_seconds": {"type": "integer"},
                "wait_seconds": {"type": "integer"},
                "idempotency_key": {"type": "string"},
                "input": {"type": "object"}
            },
            "additionalProperties": false
        }
    })
}

/// The error for a tool the active [`ToolFilter`] does not expose.
fn tool_not_exposed(name: &str) -> AdapterError {
    AdapterError::unsupported(format!(
        "tool {name:?} is not exposed by this server (CODING_MCP_TOOLS / X-Coding-Mcp-Tools)"
    ))
}

/// Dispatch one `tools/call`.
pub(crate) async fn call(ctx: &Context, name: &str, args: &Value) -> Result<Value, AdapterError> {
    if !ctx.tool_filter.allows(name) {
        return Err(tool_not_exposed(name));
    }
    let map = args
        .as_object()
        .ok_or_else(|| AdapterError::invalid_argument("arguments must be a JSON object"))?;
    match name {
        "workspace_open" => workspace_open(ctx, map).await,
        "source_upload" => source_upload(ctx, map).await,
        "workspace_use" => workspace_use(ctx, map).await,
        "workspace_import" => workspace_import(ctx, map).await,
        "workspace_status" => workspace_status(ctx, map).await,
        "workspace_list" => workspace_list(ctx, map).await,
        "workspace_delete" => workspace_delete(ctx, map).await,
        "workspace_restore" => workspace_restore(ctx, map).await,
        "workspace_diff" => workspace_diff(ctx, map).await,
        "workspace_revisions" => workspace_revisions(ctx, map).await,
        "workspace_checkpoint" => workspace_checkpoint(ctx, map).await,
        "workspace_blob" => workspace_blob(ctx, map).await,
        "list_files" => list_files(ctx, map).await,
        "grep" => grep(ctx, map).await,
        "read_file" => read_file(ctx, map).await,
        "symbols" => symbols(ctx, map).await,
        "write" => write_file(ctx, map).await,
        "edit" => edit_file(ctx, map).await,
        "apply" => apply_ops(ctx, map).await,
        "patch" => patch_file(ctx, map).await,
        "move" => move_file(ctx, map).await,
        "delete" => delete_file(ctx, map).await,
        "job_submit" => job_submit(ctx, map).await,
        "job_wait" => job_wait(ctx, map).await,
        "job_status" => job_status(ctx, map).await,
        "job_events" => job_events(ctx, map).await,
        "job_cancel" => job_cancel(ctx, map).await,
        "jobs_list" => jobs_list(ctx, map).await,
        "job_files_list" => job_files_list(ctx, map).await,
        "job_artifact" => job_artifact(ctx, map).await,
        "github_call" => github_call(ctx, map).await,
        "workspace_graph" => {
            intelligence_tool(ctx, map, "/api/workspaces/graph", &["analyses"]).await
        }
        "workspace_architecture" => {
            intelligence_tool(ctx, map, "/api/workspaces/architecture", &[]).await
        }
        "workspace_diagrams" => {
            intelligence_tool(ctx, map, "/api/workspaces/diagrams", &["diagrams"]).await
        }
        "workspace_traceability" => {
            intelligence_tool(ctx, map, "/api/workspaces/traceability", &["anchors"]).await
        }
        "workspace_impact" => {
            intelligence_tool(
                ctx,
                map,
                "/api/workspaces/impact",
                &["paths", "include_workspace_diff"],
            )
            .await
        }
        "workspace_redundancy" => {
            intelligence_tool(ctx, map, "/api/workspaces/redundancy", &[]).await
        }
        "run_check" => run_gate(ctx, "check", map).await,
        "run_test" => run_gate(ctx, "test", map).await,
        "run_lint" => run_gate(ctx, "lint", map).await,
        "run_build" => run_gate(ctx, "build", map).await,
        "run_format" => run_gate(ctx, "format", map).await,
        "run_lock" => run_gate(ctx, "lock", map).await,
        "run_evaluate" => run_gate(ctx, "evaluate", map).await,
        "run_scan" => run_gate(ctx, "scan", map).await,
        "run_analyze" => run_gate(ctx, "analyze", map).await,
        "run_upgrade" => run_upgrade(ctx, map).await,
        "run_report" => run_report(ctx, map).await,
        "run_parity" => run_parity(ctx, map).await,
        "job_apply_files" => job_apply_files(ctx, map).await,
        "deliver" => deliver(ctx, map).await,
        "create_repo" => create_repo(ctx, map).await,
        other if other.starts_with(super::actions::TOOL_PREFIX) => {
            super::actions::call(ctx, other, args).await
        }
        other => Err(AdapterError::unsupported(format!("unknown tool {other:?}"))),
    }
}

/// The job spec a job-backed tool prepares before submitting to `POST /api/jobs`.
struct JobSpec {
    kind: String,
    input: Value,
    timeout: Option<u32>,
    idempotency_key: Option<String>,
}

/// Dispatch one `tools/call`, returning a task handle when task mode applies.
///
/// With `task_ttl_ms` absent, tasks disabled, or a tool that is not task-augmentable, this is
/// exactly the synchronous [`call`] path.
#[allow(clippy::too_many_lines)] // reason: one match arm per task-augmentable tool.
pub(crate) async fn call_with_task(
    ctx: &Context,
    name: &str,
    args: &Value,
    task_ttl_ms: Option<u64>,
) -> CallOutcome {
    if !ctx.tool_filter.allows(name) {
        return CallOutcome::Error(tool_not_exposed(name));
    }
    let Some(ttl_ms) = task_ttl_ms.filter(|_| ctx.tasks_enabled && is_task_augmentable(name))
    else {
        return match call(ctx, name, args).await {
            Ok(value) => CallOutcome::Result(value),
            Err(error) => CallOutcome::Error(error),
        };
    };
    let Some(map) = args.as_object() else {
        return CallOutcome::Error(AdapterError::invalid_argument(
            "arguments must be a JSON object",
        ));
    };
    let ttl_ms = clamp_task_ttl_ms(ttl_ms);
    match name {
        "job_submit" => {
            submit_task_job_submit(
                ctx,
                name,
                checked_task_spec(map, prepare_job_submit(ctx, map).await),
                ttl_ms,
            )
            .await
        }
        "run_check" => {
            submit_task_with_check(
                ctx,
                name,
                checked_task_spec(map, prepare_run_gate(ctx, "check", map).await),
                ttl_ms,
            )
            .await
        }
        "run_test" => {
            submit_task_with_check(
                ctx,
                name,
                checked_task_spec(map, prepare_run_gate(ctx, "test", map).await),
                ttl_ms,
            )
            .await
        }
        "run_lint" => {
            submit_task_with_check(
                ctx,
                name,
                checked_task_spec(map, prepare_run_gate(ctx, "lint", map).await),
                ttl_ms,
            )
            .await
        }
        "run_build" => {
            submit_task_with_check(
                ctx,
                name,
                checked_task_spec(map, prepare_run_gate(ctx, "build", map).await),
                ttl_ms,
            )
            .await
        }
        "run_format" => {
            submit_task_with_check(
                ctx,
                name,
                checked_task_spec(map, prepare_run_gate(ctx, "format", map).await),
                ttl_ms,
            )
            .await
        }
        "run_lock" => {
            submit_task_with_check(
                ctx,
                name,
                checked_task_spec(map, prepare_run_gate(ctx, "lock", map).await),
                ttl_ms,
            )
            .await
        }
        "run_evaluate" => {
            submit_task_with_check(
                ctx,
                name,
                checked_task_spec(map, prepare_run_gate(ctx, "evaluate", map).await),
                ttl_ms,
            )
            .await
        }
        "run_scan" => {
            submit_task_with_check(
                ctx,
                name,
                checked_task_spec(map, prepare_run_gate(ctx, "scan", map).await),
                ttl_ms,
            )
            .await
        }
        "run_analyze" => {
            submit_task_with_check(
                ctx,
                name,
                checked_task_spec(map, prepare_run_gate(ctx, "analyze", map).await),
                ttl_ms,
            )
            .await
        }
        "run_upgrade" => {
            submit_task_with_check(
                ctx,
                name,
                checked_task_spec(map, prepare_run_upgrade(ctx, map).await),
                ttl_ms,
            )
            .await
        }
        "run_report" => {
            submit_task_with_check(
                ctx,
                name,
                checked_task_spec(map, prepare_run_report(ctx, map).await),
                ttl_ms,
            )
            .await
        }
        "run_parity" => {
            submit_task_with_check(
                ctx,
                name,
                checked_task_spec(map, prepare_run_parity(ctx, map).await),
                ttl_ms,
            )
            .await
        }
        "deliver" => {
            submit_task_with_check(
                ctx,
                name,
                checked_task_spec(map, prepare_deliver(ctx, map).await),
                ttl_ms,
            )
            .await
        }
        "create_repo" => {
            submit_task_with_check(
                ctx,
                name,
                checked_task_spec(map, prepare_create_repo(map)),
                ttl_ms,
            )
            .await
        }
        "job_apply_files" => job_apply_files_task(ctx, map, ttl_ms).await,
        other => match call(ctx, other, args).await {
            Ok(value) => CallOutcome::Result(value),
            Err(error) => CallOutcome::Error(error),
        },
    }
}

/// Validate the keys the synchronous path parses after `prepare_*` (here `wait_seconds`) before
/// task mode submits the job, so malformed arguments fail with the same error as sync calls.
fn checked_task_spec(
    map: &Map<String, Value>,
    spec: Result<JobSpec, AdapterError>,
) -> Result<JobSpec, AdapterError> {
    let spec = spec?;
    let _ = opt_u64(map, "wait_seconds")?;
    Ok(spec)
}

fn job_response_id(job: &Value) -> Option<&str> {
    job.get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
}

fn job_created_at(job: &Value) -> String {
    job.pointer("/timings/queued_at")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map_or_else(now_timestamp, str::to_owned)
}

async fn ensure_task_record(
    ctx: &Context,
    task_id: &str,
    tool: &str,
    created_at: String,
    ttl_ms: u64,
    snapshot: Option<TaskSnapshot>,
) -> Result<TaskRecord, AdapterError> {
    if let Some(existing) = ctx.journal.lookup_task(&ctx.tenant, task_id).await? {
        return Ok(existing);
    }
    let record = TaskRecord {
        task_id: task_id.to_owned(),
        tenant: ctx.tenant.clone(),
        tool: tool.to_owned(),
        created_at,
        ttl_ms,
        snapshot,
    };
    ctx.journal.record_task(&record).await?;
    Ok(record)
}

async fn submit_task_job_submit(
    ctx: &Context,
    name: &str,
    spec: Result<JobSpec, AdapterError>,
    ttl_ms: u64,
) -> CallOutcome {
    let spec = match spec {
        Ok(spec) => spec,
        Err(error) => return CallOutcome::Error(error),
    };
    let response = match submit_job(
        ctx,
        &spec.kind,
        spec.input,
        spec.timeout,
        spec.idempotency_key.as_deref(),
    )
    .await
    {
        Ok(response) => response,
        Err(error) => return CallOutcome::Error(error),
    };
    let Some(job_id) = job_response_id(&response) else {
        return CallOutcome::Error(
            AdapterError::infra_transient("job create response has no id").with_retryable(false),
        );
    };
    let created_at = job_created_at(&response);
    match ensure_task_record(ctx, job_id, name, created_at, ttl_ms, None).await {
        Ok(record) => CallOutcome::Task {
            record,
            job: response,
        },
        Err(error) => CallOutcome::Error(error),
    }
}

async fn submit_task_with_check(
    ctx: &Context,
    name: &str,
    spec: Result<JobSpec, AdapterError>,
    ttl_ms: u64,
) -> CallOutcome {
    let spec = match spec {
        Ok(spec) => spec,
        Err(error) => return CallOutcome::Error(error),
    };
    let response = match submit_job(
        ctx,
        &spec.kind,
        spec.input,
        spec.timeout,
        spec.idempotency_key.as_deref(),
    )
    .await
    {
        Ok(response) => response,
        Err(error) => return CallOutcome::Error(error),
    };
    let Some(job_id) = job_response_id(&response) else {
        return CallOutcome::Error(
            AdapterError::infra_transient("job create response has no id").with_retryable(false),
        );
    };
    let (job, timed_out) = match wait_for_job(ctx, job_id, 0).await {
        Ok(result) => result,
        Err(error) => return CallOutcome::Error(error),
    };
    match ctx.journal.lookup_task(&ctx.tenant, job_id).await {
        Ok(Some(record)) => return CallOutcome::Task { record, job },
        Ok(None) => {}
        Err(error) => return CallOutcome::Error(error),
    }
    if !timed_out {
        return match verdict(&job) {
            Ok(()) => CallOutcome::Result(job),
            Err(error) => CallOutcome::Error(error),
        };
    }
    let created_at = job_created_at(&job);
    match ensure_task_record(ctx, job_id, name, created_at, ttl_ms, None).await {
        Ok(record) => CallOutcome::Task { record, job },
        Err(error) => CallOutcome::Error(error),
    }
}

async fn job_apply_task_snapshot(
    ctx: &Context,
    map: &Map<String, Value>,
    job_id: &str,
) -> Result<TaskSnapshot, AdapterError> {
    let journal = ctx.journal.load().await?;
    let job_record = journal.jobs.get(job_id).cloned();
    let workspace = opt_str(map, "workspace")?.map(str::to_owned);
    let requested_id = workspace
        .as_deref()
        .map(|token| resolve_token_in(&journal, token))
        .transpose()?;
    let recorded_id = job_record
        .as_ref()
        .and_then(|record| record.workspace_id.clone());
    let workspace_id = match (requested_id, recorded_id) {
        (Some(requested), Some(recorded)) if requested != recorded => {
            return Err(AdapterError::stale_snapshot(format!(
                "job {job_id} was recorded for workspace {recorded}, not {requested}"
            )));
        }
        (Some(requested), _) => Some(requested),
        (None, recorded) => recorded,
    };
    Ok(TaskSnapshot {
        workspace,
        workspace_id,
        revision: job_record.and_then(|record| record.revision),
        expected_revision: opt_i64(map, "expected_revision")?,
        idempotency_key: opt_str(map, "idempotency_key")?.map(str::to_owned),
    })
}

async fn job_apply_files_task_inner(
    ctx: &Context,
    map: &Map<String, Value>,
    ttl_ms: u64,
) -> Result<CallOutcome, AdapterError> {
    check_keys(
        map,
        &[
            "job",
            "workspace",
            "expected_revision",
            "wait_seconds",
            "idempotency_key",
        ],
    )?;
    let job_id = req_nonempty(map, "job")?;
    let _ = opt_u64(map, "wait_seconds")?;
    let job = ctx
        .http
        .post("/api/jobs/status", &json!({"id": job_id}), None)
        .await?;
    let status = job.get("status").and_then(Value::as_str).ok_or_else(|| {
        AdapterError::infra_transient("job status response has no status").with_retryable(false)
    })?;
    match ctx.journal.lookup_task(&ctx.tenant, job_id).await? {
        Some(record) if record.tool == "job_apply_files" => {
            return Ok(CallOutcome::Task { record, job });
        }
        Some(_) => {
            // The job belongs to another tool's task record (for example run_format). Returning
            // that handle would skip the apply, and a second record cannot use the same job id,
            // so follow the synchronous job_apply_files path instead.
            return Ok(match job_apply_files(ctx, map).await {
                Ok(value) => CallOutcome::Result(value),
                Err(error) => CallOutcome::Error(error),
            });
        }
        None => {}
    }
    if is_terminal_status(status) {
        let value = apply_job_files_job(ctx, map, job_id, &job).await?;
        return Ok(CallOutcome::Result(value));
    }
    let snapshot = job_apply_task_snapshot(ctx, map, job_id).await?;
    let created_at = job_created_at(&job);
    let record = ensure_task_record(
        ctx,
        job_id,
        "job_apply_files",
        created_at,
        ttl_ms,
        Some(snapshot),
    )
    .await?;
    Ok(CallOutcome::Task { record, job })
}

async fn job_apply_files_task(ctx: &Context, map: &Map<String, Value>, ttl_ms: u64) -> CallOutcome {
    match job_apply_files_task_inner(ctx, map, ttl_ms).await {
        Ok(outcome) => outcome,
        Err(error) => CallOutcome::Error(error),
    }
}

/// Replay `job_apply_files` from the recorded task snapshot only, never from newer journal state.
async fn task_apply_files(
    ctx: &Context,
    record: &TaskRecord,
    job: &Value,
) -> Result<Value, AdapterError> {
    verdict(job)?;
    let Some(snapshot) = record.snapshot.as_ref() else {
        return Err(AdapterError::stale_snapshot(format!(
            "job {} has no recorded workspace snapshot",
            record.task_id
        )));
    };
    let Some(workspace_id) = snapshot.workspace_id.as_deref() else {
        return Err(AdapterError::stale_snapshot(format!(
            "job {} has no recorded workspace snapshot",
            record.task_id
        )));
    };
    let recorded_revision = snapshot.revision.ok_or_else(|| {
        AdapterError::stale_snapshot(format!(
            "job {} has no recorded workspace revision",
            record.task_id
        ))
    })?;
    if let Some(explicit) = snapshot.expected_revision
        && explicit != recorded_revision
    {
        return Err(AdapterError::stale_snapshot(format!(
            "expected_revision {explicit} differs from the recorded revision {recorded_revision}"
        )));
    }
    apply_job_result_files(
        ctx,
        &record.task_id,
        job,
        workspace_id,
        recorded_revision,
        snapshot.idempotency_key.as_deref(),
    )
    .await
}

/// Reconstruct the synchronous tool result for a terminal job of a recorded task.
pub(crate) async fn task_result(ctx: &Context, record: &TaskRecord, job: &Value) -> TaskResult {
    if job.get("status").and_then(Value::as_str) == Some("cancelled") {
        return TaskResult::Cancelled;
    }
    match record.tool.as_str() {
        "job_apply_files" => match task_apply_files(ctx, record, job).await {
            Ok(value) => TaskResult::Success(value),
            Err(error) => TaskResult::Error(error),
        },
        _ => match verdict(job) {
            Ok(()) => TaskResult::Success(job.clone()),
            Err(error) => TaskResult::Error(error),
        },
    }
}

/// Look up the recorded task for `task_id` and fetch its job view.
///
/// # Errors
/// Returns `task_not_found()` when the task record is absent for this tenant or the service
/// answers that the job does not exist; propagates every other journal or HTTP error.
pub(crate) async fn task_lookup(
    ctx: &Context,
    task_id: &str,
) -> Result<(TaskRecord, Value), AdapterError> {
    let record = ctx
        .journal
        .lookup_task(&ctx.tenant, task_id)
        .await?
        .ok_or_else(task_not_found)?;
    let job = match ctx
        .http
        .post("/api/jobs/status", &json!({"id": task_id}), None)
        .await
    {
        Ok(job) => job,
        Err(error) if error.class == ErrorClass::NotFound => return Err(task_not_found()),
        Err(error) => return Err(error),
    };
    Ok((record, job))
}

/// Request cooperative cancellation of the job behind `task_id`.
///
/// # Errors
/// Returns `task_not_found()` when the service reports the job unknown or invalid;
/// propagates every other HTTP error. Terminal tasks are acknowledged idempotently.
pub(crate) async fn task_cancel(ctx: &Context, task_id: &str) -> Result<(), AdapterError> {
    match ctx
        .http
        .post("/api/jobs/cancel", &json!({"id": task_id}), None)
        .await
    {
        Ok(_) => Ok(()),
        Err(error) if error.class == ErrorClass::NotFound || error.http_status == Some(400) => {
            Err(task_not_found())
        }
        Err(error) => Err(error),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Argument helpers
// ─────────────────────────────────────────────────────────────────────────────

fn check_keys(map: &Map<String, Value>, allowed: &[&str]) -> Result<(), AdapterError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(AdapterError::invalid_argument(format!(
                "unknown argument {key:?}"
            )));
        }
    }
    Ok(())
}

fn opt_str<'a>(map: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, AdapterError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.as_str())),
        Some(_) => Err(AdapterError::invalid_argument(format!(
            "{key} must be a string"
        ))),
    }
}

fn req_str<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a str, AdapterError> {
    opt_str(map, key)?
        .ok_or_else(|| AdapterError::invalid_argument(format!("missing required argument {key}")))
}

fn req_nonempty<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a str, AdapterError> {
    let value = req_str(map, key)?;
    if value.is_empty() {
        return Err(AdapterError::invalid_argument(format!(
            "{key} must not be empty"
        )));
    }
    Ok(value)
}

fn opt_i64(map: &Map<String, Value>, key: &str) -> Result<Option<i64>, AdapterError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| AdapterError::invalid_argument(format!("{key} must be an integer"))),
    }
}

fn opt_u64(map: &Map<String, Value>, key: &str) -> Result<Option<u64>, AdapterError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or_else(|| {
            AdapterError::invalid_argument(format!("{key} must be a non-negative integer"))
        }),
    }
}

fn opt_bool(map: &Map<String, Value>, key: &str) -> Result<Option<bool>, AdapterError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(AdapterError::invalid_argument(format!(
            "{key} must be a boolean"
        ))),
    }
}

fn opt_str_array(map: &Map<String, Value>, key: &str) -> Result<Option<Vec<String>>, AdapterError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                let Some(text) = item.as_str() else {
                    return Err(AdapterError::invalid_argument(format!(
                        "{key} must be an array of strings"
                    )));
                };
                values.push(text.to_owned());
            }
            Ok(Some(values))
        }
        Some(_) => Err(AdapterError::invalid_argument(format!(
            "{key} must be an array of strings"
        ))),
    }
}

fn insert_opt(body: &mut Map<String, Value>, key: &str, value: Option<Value>) {
    if let Some(value) = value
        && !value.is_null()
    {
        body.insert(key.to_owned(), value);
    }
}

fn insert_str(body: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(value) = value {
        body.insert(key.to_owned(), json!(value));
    }
}

fn insert_str_array(body: &mut Map<String, Value>, key: &str, values: Option<&[String]>) {
    if let Some(values) = values
        && !values.is_empty()
    {
        body.insert(key.to_owned(), json!(values));
    }
}

fn validate_alias(alias: &str) -> Result<(), AdapterError> {
    let valid = !alias.is_empty()
        && alias.len() <= 64
        && alias
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid {
        return Err(AdapterError::invalid_argument(
            "alias must be 1..=64 characters of [A-Za-z0-9._-]",
        ));
    }
    Ok(())
}

fn validate_idempotency_key(key: &str) -> Result<(), AdapterError> {
    let valid = !key.is_empty()
        && key.len() <= 200
        && key.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
    if !valid {
        return Err(AdapterError::invalid_argument(
            "idempotency_key must be 1..=200 printable ASCII bytes without spaces",
        ));
    }
    Ok(())
}

fn idempotency_key(
    provided: Option<&str>,
    tenant: &str,
    action: &str,
    payload: &Value,
) -> Result<String, AdapterError> {
    if let Some(key) = provided {
        validate_idempotency_key(key)?;
        return Ok(key.to_owned());
    }
    let material = json!({"tenant": tenant, "action": action, "payload": payload});
    let wire = serde_json::to_string(&material).unwrap_or_default();
    let digest = workspace::sha256_hex(wire.as_bytes());
    Ok(format!("mcp-{}", &digest[..40]))
}

fn opt_timeout(map: &Map<String, Value>) -> Result<Option<u32>, AdapterError> {
    match opt_u64(map, "timeout_seconds")? {
        None => Ok(None),
        Some(value) => u32::try_from(value)
            .map(Some)
            .map_err(|_| AdapterError::invalid_argument("timeout_seconds is out of range")),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Workspace resolution and revision pinning
// ─────────────────────────────────────────────────────────────────────────────

fn resolve_token_in(snapshot: &Snapshot, token: &str) -> Result<String, AdapterError> {
    if let Some(id) = snapshot.aliases.get(token) {
        if snapshot.deleted.contains(id) {
            return Err(AdapterError::not_found(format!("workspace {token}")));
        }
        return Ok(id.clone());
    }
    if snapshot.deleted.contains(token) {
        return Err(AdapterError::not_found(format!("workspace {token}")));
    }
    Ok(token.to_owned())
}

async fn resolve_workspace_id(
    ctx: &Context,
    map: &Map<String, Value>,
) -> Result<String, AdapterError> {
    let snapshot = ctx.journal.load().await?;
    match opt_str(map, "workspace")? {
        Some(token) => {
            if token.is_empty() {
                return Err(AdapterError::invalid_argument(
                    "workspace must not be empty",
                ));
            }
            resolve_token_in(&snapshot, token)
        }
        None => snapshot.current.ok_or_else(|| {
            AdapterError::invalid_argument(
                "no current workspace; call workspace_open or workspace_use",
            )
        }),
    }
}

async fn pinned_revision(
    ctx: &Context,
    workspace_id: &str,
    explicit: Option<i64>,
) -> Result<i64, AdapterError> {
    if let Some(revision) = explicit {
        return Ok(revision);
    }
    if let Some(revision) = ctx
        .journal
        .load()
        .await?
        .revisions
        .get(workspace_id)
        .copied()
    {
        return Ok(revision);
    }
    let status = ctx
        .http
        .post("/api/workspaces/status", &json!({"id": workspace_id}), None)
        .await?;
    let revision = status
        .get("revision")
        .and_then(Value::as_i64)
        .ok_or_else(|| {
            AdapterError::infra_transient("workspace status response has no revision")
                .with_retryable(false)
        })?;
    ctx.journal.record_revision(workspace_id, revision).await?;
    Ok(revision)
}

async fn record_revision(
    ctx: &Context,
    workspace_id: &str,
    response: &Value,
) -> Result<(), AdapterError> {
    if let Some(revision) = response.get("revision").and_then(Value::as_i64) {
        ctx.journal.record_revision(workspace_id, revision).await?;
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Workspace tools
// ─────────────────────────────────────────────────────────────────────────────

fn validate_from_map(from: &Value, allowed_kinds: &[&str]) -> Result<(), AdapterError> {
    let Some(object) = from.as_object() else {
        return Err(AdapterError::invalid_argument(
            "from must be a JSON object with a kind",
        ));
    };
    let Some(kind) = object.get("kind").and_then(Value::as_str) else {
        return Err(AdapterError::invalid_argument("from.kind is required"));
    };
    if !allowed_kinds.contains(&kind) {
        return Err(AdapterError::invalid_argument(format!(
            "from.kind {kind:?} is not one of {allowed_kinds:?}"
        )));
    }
    Ok(())
}

/// Resolve a local source directory against the MCP server's process cwd and refuse any path
/// that canonically escapes it (including `..`, absolute paths outside and symlinks).
fn confine_local_dir(dir: &str) -> Result<PathBuf, AdapterError> {
    if dir.is_empty() || dir.contains('\0') {
        return Err(AdapterError::invalid_argument(
            "dir must be a non-empty path under the MCP server working directory",
        ));
    }
    let cwd = std::env::current_dir()
        .and_then(|cwd| cwd.canonicalize())
        .map_err(|error| {
            AdapterError::invalid_argument(format!(
                "cannot resolve the MCP server working directory: {error}"
            ))
        })?;
    let requested = Path::new(dir);
    let candidate = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        cwd.join(requested)
    };
    let canonical = candidate.canonicalize().map_err(|error| {
        AdapterError::invalid_argument(format!("local directory {dir:?} is unavailable: {error}"))
    })?;
    if !canonical.starts_with(&cwd) {
        return Err(AdapterError::invalid_argument(format!(
            "local directory {dir:?} escapes the MCP server working directory"
        )));
    }
    if !canonical.is_dir() {
        return Err(AdapterError::invalid_argument(format!(
            "local path {dir:?} is not a directory"
        )));
    }
    Ok(canonical)
}

/// Keep only files under the requested directory when that directory is a subdirectory of the
/// git repository root `pack::collect` reported, re-rooting their paths at the requested dir.
fn restrict_tree_to_dir(tree: &mut pack::Tree, dir: &Path) -> Result<(), AdapterError> {
    let tree_root = tree
        .root
        .canonicalize()
        .unwrap_or_else(|_| tree.root.clone());
    let relative = dir.strip_prefix(&tree_root).map_err(|_| {
        AdapterError::invalid_argument("local source directory is outside the git repository root")
    })?;
    if relative.as_os_str().is_empty() {
        return Ok(());
    }
    let prefix = format!(
        "{}/",
        relative.to_str().ok_or_else(|| {
            AdapterError::invalid_argument("local source directory path is not valid UTF-8")
        })?
    );
    tree.files.retain(|file| file.path.starts_with(&prefix));
    for file in &mut tree.files {
        file.path = file.path[prefix.len()..].to_owned();
    }
    tree.skipped_secrets
        .retain(|path| path.starts_with(&prefix));
    tree.skipped_irregular
        .retain(|path| path.starts_with(&prefix));
    tree.root = dir.to_path_buf();
    if tree.files.is_empty() {
        return Err(AdapterError::invalid_argument(
            "the local source directory has no files to upload",
        ));
    }
    Ok(())
}

/// Pack a local working tree confined under the MCP server cwd and upload it to
/// `POST /api/sources`, returning the service's `{id, sha256, bytes, files}` response.
async fn local_upload(ctx: &Context, dir: &str) -> Result<Value, AdapterError> {
    if !ctx.local_sources {
        return Err(AdapterError::unsupported(
            "local working-tree sources are not available over the HTTP MCP transport; pass an uploaded source id or a git source instead",
        ));
    }
    let canonical = confine_local_dir(dir)?;
    let mut tree =
        pack::collect(&canonical, pack::Snapshot::Worktree).map_err(|error| match error {
            pack::PackError::Usage(message) => AdapterError::invalid_argument(message),
            pack::PackError::Io(message) => {
                AdapterError::invalid_argument(format!("local source: {message}"))
            }
        })?;
    restrict_tree_to_dir(&mut tree, &canonical)?;
    let blob = pack::pack(&tree).map_err(|error| match error {
        pack::PackError::Usage(message) => AdapterError::invalid_argument(message),
        pack::PackError::Io(message) => {
            if message.contains("-byte cap") || message.contains("-entry cap") {
                AdapterError::limit(message)
            } else {
                AdapterError::invalid_argument(message)
            }
        }
    })?;
    if !crate::limits::compressed_fits(blob.len()) {
        return Err(AdapterError::limit(format!(
            "source archive is {} bytes, over the {}-byte cap",
            blob.len(),
            crate::limits::MAX_COMPRESSED_BYTES
        )));
    }
    let response = ctx.http.post_archive("/api/sources", blob).await?;
    let has_id = response
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|id| !id.is_empty());
    if !has_id {
        return Err(
            AdapterError::infra_transient("source upload response has no id").with_retryable(false),
        );
    }
    Ok(response)
}

fn local_from_dir(from: &Value) -> Result<String, AdapterError> {
    let object = from
        .as_object()
        .ok_or_else(|| AdapterError::invalid_argument("from must be a JSON object with a kind"))?;
    for key in object.keys() {
        if key != "kind" && key != "dir" {
            return Err(AdapterError::invalid_argument(format!(
                "unknown local source argument {key:?}"
            )));
        }
    }
    match object.get("dir") {
        None | Some(Value::Null) => Ok(".".to_owned()),
        Some(Value::String(dir)) => Ok(dir.clone()),
        Some(_) => Err(AdapterError::invalid_argument("from.dir must be a string")),
    }
}

async fn source_upload(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(map, &["dir"])?;
    let dir = opt_str(map, "dir")?.unwrap_or(".");
    local_upload(ctx, dir).await
}

async fn workspace_open(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(
        map,
        &[
            "from",
            "name",
            "alias",
            "read_only",
            "wait_seconds",
            "idempotency_key",
        ],
    )?;
    let wait_seconds = opt_u64(map, "wait_seconds")?;
    let from = map
        .get("from")
        .cloned()
        .unwrap_or_else(|| json!({"kind": "empty"}));
    validate_from_map(&from, &["empty", "upload", "git", "local"])?;
    let alias = opt_str(map, "alias")?;
    if let Some(alias) = alias {
        validate_alias(alias)?;
    }
    let name = opt_str(map, "name")?;
    let read_only = opt_bool(map, "read_only")?;
    let workspace_from = if from.get("kind").and_then(Value::as_str) == Some("local") {
        let dir = local_from_dir(&from)?;
        let uploaded = local_upload(ctx, &dir).await?;
        let source_id = uploaded
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        json!({"kind": "upload", "id": source_id})
    } else {
        from
    };
    let mut body = Map::new();
    body.insert("from".to_owned(), workspace_from);
    insert_str(&mut body, "name", name);
    insert_opt(&mut body, "read_only", read_only.map(Value::Bool));
    let payload = Value::Object(body);
    let fingerprint = json!({"payload": payload, "alias": alias});
    let key = idempotency_key(
        opt_str(map, "idempotency_key")?,
        &ctx.tenant,
        "workspace.open",
        &fingerprint,
    )?;
    ctx.journal
        .record_idempotency(&key, "workspace.open", None, None)
        .await?;
    let response = ctx
        .http
        .post("/api/workspaces", &payload, Some(&key))
        .await?;
    let id = response
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            AdapterError::infra_transient("workspace create response has no id")
                .with_retryable(false)
        })?
        .to_owned();
    if let Some(alias) = alias {
        ctx.journal.record_alias(alias, &id).await?;
    }
    ctx.journal.set_current(&id).await?;
    record_revision(ctx, &id, &response).await?;
    await_workspace_ready(ctx, &id, response, wait_seconds).await
}

async fn workspace_use(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(map, &["workspace"])?;
    let token = req_nonempty(map, "workspace")?;
    let snapshot = ctx.journal.load().await?;
    let id = resolve_token_in(&snapshot, token)?;
    let response = ctx
        .http
        .post("/api/workspaces/status", &json!({"id": id}), None)
        .await?;
    ctx.journal.set_current(&id).await?;
    record_revision(ctx, &id, &response).await?;
    Ok(response)
}

async fn workspace_import(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(
        map,
        &[
            "workspace",
            "from",
            "prefix",
            "include",
            "exclude",
            "replace",
            "read_only",
            "wait_seconds",
            "expected_revision",
            "idempotency_key",
        ],
    )?;
    let id = resolve_workspace_id(ctx, map).await?;
    let from = map
        .get("from")
        .cloned()
        .ok_or_else(|| AdapterError::invalid_argument("missing required argument from"))?;
    validate_from_map(&from, &["upload", "git"])?;
    let wait_seconds = opt_u64(map, "wait_seconds")?;
    let explicit = opt_i64(map, "expected_revision")?;
    let revision = pinned_revision(ctx, &id, explicit).await?;
    let mut body = Map::new();
    body.insert("id".to_owned(), json!(id));
    body.insert("from".to_owned(), from);
    body.insert("expected_revision".to_owned(), json!(revision));
    insert_str(&mut body, "prefix", opt_str(map, "prefix")?);
    let include = opt_str_array(map, "include")?;
    let exclude = opt_str_array(map, "exclude")?;
    insert_str_array(&mut body, "include", include.as_deref());
    insert_str_array(&mut body, "exclude", exclude.as_deref());
    insert_opt(
        &mut body,
        "replace",
        opt_bool(map, "replace")?.map(Value::Bool),
    );
    insert_opt(
        &mut body,
        "read_only",
        opt_bool(map, "read_only")?.map(Value::Bool),
    );
    let payload = Value::Object(body);
    let key = idempotency_key(
        opt_str(map, "idempotency_key")?,
        &ctx.tenant,
        "workspace.import",
        &payload,
    )?;
    ctx.journal
        .record_idempotency(&key, "workspace.import", Some(&id), None)
        .await?;
    let response = ctx
        .http
        .post("/api/workspaces/import", &payload, Some(&key))
        .await?;
    record_revision(ctx, &id, &response).await?;
    await_workspace_ready(ctx, &id, response, wait_seconds).await
}

/// Whether a workspace state is terminal for a bounded readiness wait.
fn workspace_state_terminal(state: Option<&str>) -> bool {
    matches!(state, Some("ready" | "failed"))
}

/// Merge the latest `/api/workspaces/status` response into the create/import response so the
/// caller sees the final state, ingest progress, skipped entries and revision without losing
/// the route-specific fields (`skipped`, `imported`, `import_check`).
fn merge_workspace_status(initial: &Value, status: &Value) -> Value {
    let mut merged = initial.as_object().cloned().unwrap_or_default();
    if let Some(object) = status.as_object() {
        for (key, value) in object {
            merged.insert(key.clone(), value.clone());
        }
    }
    let ingest_skipped = status
        .get("ingest")
        .and_then(|ingest| ingest.get("skipped"))
        .filter(|value| value.is_array())
        .cloned();
    if let Some(skipped) = ingest_skipped {
        merged.insert("skipped".to_owned(), skipped);
    } else if !merged.contains_key("skipped") {
        merged.insert("skipped".to_owned(), json!([]));
    }
    Value::Object(merged)
}

/// Whether a create/import response has a background ingest worth waiting for.
///
/// Only the async git create/import answers `state: "creating"`. A synchronous open/import has
/// no `state` (or is already `ready`/`failed`); it must be returned unchanged so polling does
/// not merge the workspace's earlier ingest (for example a git create's stale
/// `ingest.skipped`) over the route's own `skipped` array.
fn workspace_state_pending(state: Option<&str>) -> bool {
    state == Some("creating")
}

/// Poll a creating workspace until it reaches `ready` or `failed` or the bounded deadline.
///
/// Only a response with `state: "creating"` is polled; any other response (such as a
/// synchronous open/import with no `state`) is returned unchanged. `wait_seconds` omitted or `0`
/// returns the initial response unchanged. Otherwise the deadline is clamped to
/// [`MAX_WORKSPACE_WAIT_SECONDS`]; a workspace still `creating` when the deadline expires is
/// returned with its last observed status and `wait_timed_out: true`, not as an error.
async fn await_workspace_ready(
    ctx: &Context,
    workspace_id: &str,
    initial: Value,
    wait_seconds: Option<u64>,
) -> Result<Value, AdapterError> {
    let Some(seconds) = wait_seconds.filter(|seconds| *seconds > 0) else {
        return Ok(initial);
    };
    if !workspace_state_pending(initial.get("state").and_then(Value::as_str)) {
        return Ok(initial);
    }
    let deadline = Instant::now() + Duration::from_secs(seconds.min(MAX_WORKSPACE_WAIT_SECONDS));
    let mut observed = initial;
    loop {
        let status = ctx
            .http
            .post("/api/workspaces/status", &json!({"id": workspace_id}), None)
            .await?;
        record_revision(ctx, workspace_id, &status).await?;
        observed = merge_workspace_status(&observed, &status);
        if workspace_state_terminal(status.get("state").and_then(Value::as_str)) {
            return Ok(observed);
        }
        let now = Instant::now();
        if now >= deadline {
            if let Some(object) = observed.as_object_mut() {
                object.insert("wait_timed_out".to_owned(), Value::Bool(true));
            }
            return Ok(observed);
        }
        tokio::time::sleep(
            ctx.poll_interval
                .min(deadline.saturating_duration_since(now)),
        )
        .await;
    }
}

async fn workspace_status(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(map, &["workspace"])?;
    let id = resolve_workspace_id(ctx, map).await?;
    let response = ctx
        .http
        .post("/api/workspaces/status", &json!({"id": id}), None)
        .await?;
    record_revision(ctx, &id, &response).await?;
    Ok(response)
}

async fn workspace_list(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(map, &["limit", "after"])?;
    let mut body = Map::new();
    insert_opt(&mut body, "limit", opt_u64(map, "limit")?.map(Value::from));
    insert_str(&mut body, "after", opt_str(map, "after")?);
    ctx.http
        .post("/api/workspaces/list", &Value::Object(body), None)
        .await
}

async fn workspace_delete(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(map, &["workspace", "idempotency_key"])?;
    let id = resolve_workspace_id(ctx, map).await?;
    let payload = json!({"id": id});
    let key = idempotency_key(
        opt_str(map, "idempotency_key")?,
        &ctx.tenant,
        "workspace.delete",
        &payload,
    )?;
    ctx.journal
        .record_idempotency(&key, "workspace.delete", Some(&id), None)
        .await?;
    let response = ctx
        .http
        .post("/api/workspaces/delete", &payload, Some(&key))
        .await?;
    ctx.journal.record_delete(&id).await?;
    Ok(response)
}

async fn workspace_restore(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(
        map,
        &["workspace", "paths", "expected_revision", "idempotency_key"],
    )?;
    let id = resolve_workspace_id(ctx, map).await?;
    let explicit = opt_i64(map, "expected_revision")?;
    let revision = pinned_revision(ctx, &id, explicit).await?;
    let mut body = Map::new();
    body.insert("id".to_owned(), json!(id));
    body.insert("expected_revision".to_owned(), json!(revision));
    let paths = opt_str_array(map, "paths")?;
    insert_str_array(&mut body, "paths", paths.as_deref());
    let payload = Value::Object(body);
    let key = idempotency_key(
        opt_str(map, "idempotency_key")?,
        &ctx.tenant,
        "workspace.restore",
        &payload,
    )?;
    ctx.journal
        .record_idempotency(&key, "workspace.restore", Some(&id), None)
        .await?;
    let response = ctx
        .http
        .post("/api/workspaces/restore", &payload, Some(&key))
        .await?;
    record_revision(ctx, &id, &response).await?;
    Ok(response)
}

async fn workspace_diff(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(map, &["workspace", "paths"])?;
    let id = resolve_workspace_id(ctx, map).await?;
    let mut body = Map::new();
    body.insert("id".to_owned(), json!(id));
    let paths = opt_str_array(map, "paths")?;
    insert_str_array(&mut body, "paths", paths.as_deref());
    ctx.http
        .post("/api/workspaces/diff", &Value::Object(body), None)
        .await
}

async fn workspace_revisions(
    ctx: &Context,
    map: &Map<String, Value>,
) -> Result<Value, AdapterError> {
    check_keys(map, &["workspace", "limit", "after"])?;
    let id = resolve_workspace_id(ctx, map).await?;
    let mut body = Map::new();
    body.insert("id".to_owned(), json!(id));
    insert_opt(&mut body, "limit", opt_u64(map, "limit")?.map(Value::from));
    insert_opt(&mut body, "after", opt_i64(map, "after")?.map(Value::from));
    ctx.http
        .post("/api/workspaces/revisions", &Value::Object(body), None)
        .await
}

async fn workspace_checkpoint(
    ctx: &Context,
    map: &Map<String, Value>,
) -> Result<Value, AdapterError> {
    check_keys(map, &["workspace", "label", "revision", "idempotency_key"])?;
    let id = resolve_workspace_id(ctx, map).await?;
    let label = req_nonempty(map, "label")?;
    let mut body = Map::new();
    body.insert("id".to_owned(), json!(id));
    body.insert("label".to_owned(), json!(label));
    insert_opt(
        &mut body,
        "revision",
        opt_i64(map, "revision")?.map(Value::from),
    );
    let payload = Value::Object(body);
    let key = idempotency_key(
        opt_str(map, "idempotency_key")?,
        &ctx.tenant,
        "workspace.checkpoint",
        &payload,
    )?;
    ctx.journal
        .record_idempotency(&key, "workspace.checkpoint", Some(&id), None)
        .await?;
    ctx.http
        .post("/api/workspaces/checkpoint", &payload, Some(&key))
        .await
}

async fn workspace_blob(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(map, &["workspace", "path", "offset", "length", "revision"])?;
    let id = resolve_workspace_id(ctx, map).await?;
    let path = req_nonempty(map, "path")?;
    let mut body = Map::new();
    body.insert("id".to_owned(), json!(id));
    body.insert("path".to_owned(), json!(path));
    insert_opt(
        &mut body,
        "offset",
        opt_u64(map, "offset")?.map(Value::from),
    );
    insert_opt(
        &mut body,
        "length",
        opt_u64(map, "length")?.map(Value::from),
    );
    insert_opt(
        &mut body,
        "revision",
        opt_i64(map, "revision")?.map(Value::from),
    );
    ctx.http
        .post("/api/workspaces/blob", &Value::Object(body), None)
        .await
}

// ─────────────────────────────────────────────────────────────────────────────
// File read/search/symbol tools
// ─────────────────────────────────────────────────────────────────────────────

async fn list_files(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(
        map,
        &[
            "workspace",
            "prefix",
            "include",
            "exclude",
            "after",
            "limit",
        ],
    )?;
    let id = resolve_workspace_id(ctx, map).await?;
    let mut body = Map::new();
    body.insert("id".to_owned(), json!(id));
    insert_str(&mut body, "prefix", opt_str(map, "prefix")?);
    let include = opt_str_array(map, "include")?;
    let exclude = opt_str_array(map, "exclude")?;
    insert_str_array(&mut body, "include", include.as_deref());
    insert_str_array(&mut body, "exclude", exclude.as_deref());
    insert_str(&mut body, "after", opt_str(map, "after")?);
    insert_opt(&mut body, "limit", opt_u64(map, "limit")?.map(Value::from));
    ctx.http
        .post("/api/workspaces/tree", &Value::Object(body), None)
        .await
}

async fn grep(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(
        map,
        &[
            "workspace",
            "pattern",
            "regex",
            "case_sensitive",
            "path_prefix",
            "include",
            "exclude",
            "context_lines",
            "max_results",
            "cursor",
        ],
    )?;
    let id = resolve_workspace_id(ctx, map).await?;
    let pattern = req_str(map, "pattern")?;
    let mut body = Map::new();
    body.insert("id".to_owned(), json!(id));
    body.insert("pattern".to_owned(), json!(pattern));
    for key in ["regex", "case_sensitive"] {
        insert_opt(&mut body, key, opt_bool(map, key)?.map(Value::Bool));
    }
    insert_str(&mut body, "path_prefix", opt_str(map, "path_prefix")?);
    let include = opt_str_array(map, "include")?;
    let exclude = opt_str_array(map, "exclude")?;
    insert_str_array(&mut body, "include", include.as_deref());
    insert_str_array(&mut body, "exclude", exclude.as_deref());
    for key in ["context_lines", "max_results"] {
        insert_opt(&mut body, key, opt_u64(map, key)?.map(Value::from));
    }
    insert_str(&mut body, "cursor", opt_str(map, "cursor")?);
    ctx.http
        .post("/api/workspaces/search", &Value::Object(body), None)
        .await
}

async fn read_file(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(
        map,
        &[
            "workspace",
            "path",
            "paths",
            "start_line",
            "end_line",
            "revision",
        ],
    )?;
    let id = resolve_workspace_id(ctx, map).await?;
    let path = opt_str(map, "path")?;
    let paths = opt_str_array(map, "paths")?;
    let has_paths = match &paths {
        None => false,
        Some(items) => !items.is_empty(),
    };
    if path.is_none() && !has_paths {
        return Err(AdapterError::invalid_argument(
            "read_file needs path or paths",
        ));
    }
    let mut body = Map::new();
    body.insert("id".to_owned(), json!(id));
    insert_str(&mut body, "path", path);
    insert_str_array(&mut body, "paths", paths.as_deref());
    for key in ["start_line", "end_line"] {
        insert_opt(&mut body, key, opt_u64(map, key)?.map(Value::from));
    }
    insert_opt(
        &mut body,
        "revision",
        opt_i64(map, "revision")?.map(Value::from),
    );
    ctx.http
        .post("/api/workspaces/read", &Value::Object(body), None)
        .await
}

async fn symbols(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(
        map,
        &[
            "workspace",
            "path",
            "paths",
            "path_prefix",
            "include",
            "exclude",
        ],
    )?;
    let id = resolve_workspace_id(ctx, map).await?;
    let mut body = Map::new();
    body.insert("id".to_owned(), json!(id));
    insert_str(&mut body, "path", opt_str(map, "path")?);
    let paths = opt_str_array(map, "paths")?;
    insert_str_array(&mut body, "paths", paths.as_deref());
    insert_str(&mut body, "path_prefix", opt_str(map, "path_prefix")?);
    let include = opt_str_array(map, "include")?;
    let exclude = opt_str_array(map, "exclude")?;
    insert_str_array(&mut body, "include", include.as_deref());
    insert_str_array(&mut body, "exclude", exclude.as_deref());
    ctx.http
        .post("/api/workspaces/symbols", &Value::Object(body), None)
        .await
}

// ─────────────────────────────────────────────────────────────────────────────
// File mutation tools
// ─────────────────────────────────────────────────────────────────────────────

async fn apply_operations(
    ctx: &Context,
    map: &Map<String, Value>,
    ops: Vec<Value>,
    action: &str,
) -> Result<Value, AdapterError> {
    let id = resolve_workspace_id(ctx, map).await?;
    let explicit = opt_i64(map, "expected_revision")?;
    let revision = pinned_revision(ctx, &id, explicit).await?;
    let payload = json!({
        "id": id,
        "expected_revision": revision,
        "ops": ops
    });
    let key = idempotency_key(
        opt_str(map, "idempotency_key")?,
        &ctx.tenant,
        action,
        &payload,
    )?;
    ctx.journal
        .record_idempotency(&key, action, Some(&id), None)
        .await?;
    let response = ctx
        .http
        .post("/api/workspaces/apply", &payload, Some(&key))
        .await?;
    record_revision(ctx, &id, &response).await?;
    Ok(response)
}

async fn write_file(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(
        map,
        &[
            "workspace",
            "path",
            "text",
            "base64",
            "encoding",
            "executable",
            "expected_revision",
            "idempotency_key",
        ],
    )?;
    let path = req_nonempty(map, "path")?;
    let mut op = Map::new();
    op.insert("op".to_owned(), json!("write"));
    op.insert("path".to_owned(), json!(path));
    insert_str(&mut op, "text", opt_str(map, "text")?);
    insert_str(&mut op, "base64", opt_str(map, "base64")?);
    insert_str(&mut op, "encoding", opt_str(map, "encoding")?);
    insert_opt(
        &mut op,
        "executable",
        opt_bool(map, "executable")?.map(Value::Bool),
    );
    apply_operations(ctx, map, vec![Value::Object(op)], "workspace.write").await
}

async fn edit_file(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(
        map,
        &[
            "workspace",
            "path",
            "old_text",
            "new_text",
            "replace_all",
            "expected_revision",
            "idempotency_key",
        ],
    )?;
    let path = req_nonempty(map, "path")?;
    let old_text = req_str(map, "old_text")?;
    let new_text = req_str(map, "new_text")?;
    let mut op = Map::new();
    op.insert("op".to_owned(), json!("edit"));
    op.insert("path".to_owned(), json!(path));
    op.insert("old_text".to_owned(), json!(old_text));
    op.insert("new_text".to_owned(), json!(new_text));
    insert_opt(
        &mut op,
        "replace_all",
        opt_bool(map, "replace_all")?.map(Value::Bool),
    );
    apply_operations(ctx, map, vec![Value::Object(op)], "workspace.edit").await
}

async fn apply_ops(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(
        map,
        &["workspace", "ops", "expected_revision", "idempotency_key"],
    )?;
    let Some(Value::Array(ops)) = map.get("ops") else {
        return Err(AdapterError::invalid_argument(
            "ops must be a non-empty array of edit operations",
        ));
    };
    if ops.is_empty() {
        return Err(AdapterError::invalid_argument(
            "ops must be a non-empty array of edit operations",
        ));
    }
    if ops.iter().any(|op| !op.is_object()) {
        return Err(AdapterError::invalid_argument(
            "every entry in ops must be an edit operation object",
        ));
    }
    apply_operations(ctx, map, ops.clone(), "workspace.apply").await
}

async fn patch_file(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(
        map,
        &[
            "workspace",
            "path",
            "diff",
            "expected_revision",
            "idempotency_key",
        ],
    )?;
    let path = req_nonempty(map, "path")?;
    let diff = req_str(map, "diff")?;
    let op = json!({"op": "patch", "path": path, "diff": diff});
    apply_operations(ctx, map, vec![op], "workspace.patch").await
}

async fn move_file(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(
        map,
        &[
            "workspace",
            "from",
            "to",
            "expected_revision",
            "idempotency_key",
        ],
    )?;
    let from = req_nonempty(map, "from")?;
    let to = req_nonempty(map, "to")?;
    let op = json!({"op": "move", "from": from, "to": to});
    apply_operations(ctx, map, vec![op], "workspace.move").await
}

async fn delete_file(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(
        map,
        &["workspace", "path", "expected_revision", "idempotency_key"],
    )?;
    let path = req_nonempty(map, "path")?;
    let op = json!({"op": "delete", "path": path});
    apply_operations(ctx, map, vec![op], "workspace.delete_file").await
}

// ─────────────────────────────────────────────────────────────────────────────
// Jobs
// ─────────────────────────────────────────────────────────────────────────────

fn resolve_input_aliases(snapshot: &Snapshot, input: &mut Value) -> Result<(), AdapterError> {
    if let Some(source) = input.get_mut("source")
        && source.get("kind").and_then(Value::as_str) == Some("workspace")
        && let Some(id) = source.get("id").and_then(Value::as_str).map(str::to_owned)
    {
        let resolved = resolve_token_in(snapshot, &id)?;
        if let Some(object) = source.as_object_mut() {
            object.insert("id".to_owned(), json!(resolved));
        }
    }
    if let Some(sources) = input.get_mut("sources").and_then(Value::as_array_mut) {
        for named in sources {
            if let Some(source) = named.get_mut("source")
                && source.get("kind").and_then(Value::as_str) == Some("workspace")
                && let Some(id) = source.get("id").and_then(Value::as_str).map(str::to_owned)
            {
                let resolved = resolve_token_in(snapshot, &id)?;
                if let Some(object) = source.as_object_mut() {
                    object.insert("id".to_owned(), json!(resolved));
                }
            }
        }
    }
    Ok(())
}

fn workspace_binding(input: &Value) -> Option<String> {
    if input.pointer("/source/kind").and_then(Value::as_str) == Some("workspace") {
        return input
            .pointer("/source/id")
            .and_then(Value::as_str)
            .map(str::to_owned);
    }
    let sources = input.get("sources").and_then(Value::as_array)?;
    if sources.is_empty() {
        return None;
    }
    let target = if input.get("evaluate").is_some() {
        input
            .pointer("/evaluate/target")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                sources
                    .iter()
                    .any(|source| source.get("name").and_then(Value::as_str) == Some("target"))
                    .then(|| "target".to_owned())
            })
            .or_else(|| {
                (sources.len() == 1).then(|| {
                    sources[0]
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                })
            })
    } else if sources.len() == 1 {
        sources[0]
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned)
    } else {
        None
    }?;
    let named = sources
        .iter()
        .find(|source| source.get("name").and_then(Value::as_str) == Some(target.as_str()))?;
    if named.pointer("/source/kind").and_then(Value::as_str) == Some("workspace") {
        named
            .pointer("/source/id")
            .and_then(Value::as_str)
            .map(str::to_owned)
    } else {
        None
    }
}

/// Every workspace an input references as `(id, explicit revision pin)`, in the order they
/// appear (`source`, then named `sources`). A repeated workspace id keeps the first position and
/// fills in a pin from a later reference when the first one carried none. Aliases must already
/// be resolved.
fn workspace_inputs(input: &Value) -> Vec<(String, Option<i64>)> {
    let mut workspaces: Vec<(String, Option<i64>)> = Vec::new();
    let mut add = |source: &Value| {
        if source.get("kind").and_then(Value::as_str) != Some("workspace") {
            return;
        }
        let Some(id) = source.get("id").and_then(Value::as_str) else {
            return;
        };
        let pin = source.get("revision").and_then(Value::as_i64);
        if let Some(existing) = workspaces
            .iter_mut()
            .find(|(existing, _)| existing.as_str() == id)
        {
            if existing.1.is_none() {
                existing.1 = pin;
            }
            return;
        }
        workspaces.push((id.to_owned(), pin));
    };
    if let Some(source) = input.get("source") {
        add(source);
    }
    if let Some(sources) = input.get("sources").and_then(Value::as_array) {
        for named in sources {
            if let Some(source) = named.get("source") {
                add(source);
            }
        }
    }
    workspaces
}

fn validate_job_kind(kind: &str) -> Result<(), AdapterError> {
    if UNSUPPORTED_KINDS.contains(&kind) {
        return Err(AdapterError::unsupported(format!(
            "job kind {kind} is not implemented by the coding service"
        )));
    }
    if !JOB_KINDS.contains(&kind) {
        return Err(AdapterError::invalid_argument(format!(
            "unknown job kind {kind:?}"
        )));
    }
    Ok(())
}

async fn submit_job(
    ctx: &Context,
    kind: &str,
    mut input: Value,
    timeout_seconds: Option<u32>,
    provided_key: Option<&str>,
) -> Result<Value, AdapterError> {
    validate_job_kind(kind)?;
    if !input.is_object() {
        return Err(AdapterError::invalid_argument(
            "job input must be a JSON object",
        ));
    }
    let snapshot = ctx.journal.load().await?;
    resolve_input_aliases(&snapshot, &mut input)?;
    let binding = workspace_binding(&input);
    let evaluate_pin = input
        .pointer("/evaluate/expected_revision")
        .and_then(Value::as_i64);
    let mut job_snapshot: Option<(String, i64)> = None;
    let mut workspace_revisions = Map::new();
    for (workspace_id, source_pin) in workspace_inputs(&input) {
        let bound = binding.as_deref() == Some(workspace_id.as_str());
        let explicit = if bound {
            evaluate_pin.or(source_pin)
        } else {
            source_pin
        };
        let revision = pinned_revision(ctx, &workspace_id, explicit).await?;
        if bound {
            job_snapshot = Some((workspace_id.clone(), revision));
        }
        workspace_revisions.insert(workspace_id, json!(revision));
    }
    if kind == "evaluate"
        && let Some((_, revision)) = &job_snapshot
        && let Some(evaluate) = input.get_mut("evaluate").and_then(Value::as_object_mut)
        && !evaluate.contains_key("expected_revision")
    {
        evaluate.insert("expected_revision".to_owned(), json!(revision));
    }

    let mut fingerprint = json!({
        "kind": kind,
        "input": input,
        "timeout_seconds": timeout_seconds
    });
    // A workspace-backed job is a request against the workspace's revision: include every
    // referenced workspace's pinned revision in the derived key so an identical re-run after a
    // workspace edit is a new job, while a retry against the same revision replays the original.
    if !workspace_revisions.is_empty() {
        fingerprint["workspace_revisions"] = Value::Object(workspace_revisions);
    }
    let key = idempotency_key(provided_key, &ctx.tenant, "job.submit", &fingerprint)?;
    let mut body = Map::new();
    body.insert("kind".to_owned(), json!(kind));
    body.insert("input".to_owned(), input);
    body.insert("idempotency_key".to_owned(), json!(key));
    insert_opt(
        &mut body,
        "timeout_seconds",
        timeout_seconds.map(Value::from),
    );
    ctx.journal
        .record_idempotency(
            &key,
            "job.submit",
            job_snapshot
                .as_ref()
                .map(|(workspace_id, _)| workspace_id.as_str()),
            None,
        )
        .await?;
    let response = ctx
        .http
        .post("/api/jobs", &Value::Object(body), None)
        .await?;
    let job_id = response
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            AdapterError::infra_transient("job create response has no id").with_retryable(false)
        })?
        .to_owned();
    ctx.journal
        .record_job(
            &job_id,
            kind,
            job_snapshot
                .as_ref()
                .map(|(workspace_id, _)| workspace_id.as_str()),
            job_snapshot.as_ref().map(|(_, revision)| *revision),
            Some(&key),
        )
        .await?;
    Ok(response)
}

async fn prepare_job_submit(
    ctx: &Context,
    map: &Map<String, Value>,
) -> Result<JobSpec, AdapterError> {
    check_keys(
        map,
        &[
            "kind",
            "input",
            "workspace",
            "timeout_seconds",
            "idempotency_key",
        ],
    )?;
    let kind = req_nonempty(map, "kind")?;
    let mut input = map.get("input").cloned().unwrap_or_else(|| json!({}));
    if !input.is_object() {
        return Err(AdapterError::invalid_argument(
            "input must be a JSON object",
        ));
    }
    if map.contains_key("workspace")
        && input.get("source").is_none()
        && input.get("sources").is_none()
        && JOB_KINDS.contains(&kind)
        && !matches!(
            kind,
            "repo_create" | "image_scan" | "repo_tree" | "repo_file" | "github"
        )
    {
        let id = resolve_workspace_id(ctx, map).await?;
        if let Some(object) = input.as_object_mut() {
            object.insert("source".to_owned(), json!({"kind": "workspace", "id": id}));
        }
    }
    let timeout = opt_timeout(map)?;
    Ok(JobSpec {
        kind: kind.to_owned(),
        input,
        timeout,
        idempotency_key: opt_str(map, "idempotency_key")?.map(str::to_owned),
    })
}

async fn job_submit(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    let spec = prepare_job_submit(ctx, map).await?;
    submit_job(
        ctx,
        &spec.kind,
        spec.input,
        spec.timeout,
        spec.idempotency_key.as_deref(),
    )
    .await
}

fn is_terminal_status(status: &str) -> bool {
    matches!(
        status,
        "succeeded" | "failed" | "cancelled" | "unsupported" | "timed_out"
    )
}

async fn wait_for_job(
    ctx: &Context,
    job_id: &str,
    wait_seconds: u64,
) -> Result<(Value, bool), AdapterError> {
    let wait = wait_seconds.min(MAX_WAIT_SECONDS);
    let deadline = Instant::now() + Duration::from_secs(wait);
    let mut polls = 0u32;
    loop {
        polls = polls.saturating_add(1);
        let job = ctx
            .http
            .post("/api/jobs/status", &json!({"id": job_id}), None)
            .await?;
        let status = job.get("status").and_then(Value::as_str).ok_or_else(|| {
            AdapterError::infra_transient("job status response has no status").with_retryable(false)
        })?;
        if is_terminal_status(status) {
            return Ok((job, false));
        }
        let now = Instant::now();
        if wait == 0 || now >= deadline || polls >= MAX_POLLS {
            return Ok((job, true));
        }
        let remaining = deadline.saturating_duration_since(now);
        let sleep_for = ctx.poll_interval.min(remaining);
        if sleep_for.is_zero() {
            return Ok((job, true));
        }
        tokio::time::sleep(sleep_for).await;
    }
}

fn mark_wait_timed_out(mut job: Value) -> Value {
    if let Some(object) = job.as_object_mut() {
        object.insert("wait_timed_out".to_owned(), json!(true));
        job
    } else {
        json!({"job": job, "wait_timed_out": true})
    }
}

fn job_message(job: &Value, fallback: &str) -> String {
    for pointer in ["/error/message", "/result/error/message", "/result/summary"] {
        if let Some(message) = job.pointer(pointer).and_then(Value::as_str)
            && !message.is_empty()
        {
            return message.to_owned();
        }
    }
    if let Some(checks) = job.pointer("/result/checks").and_then(Value::as_array) {
        for check in checks {
            let status = check.get("status").and_then(Value::as_str).unwrap_or("");
            if !matches!(status, "" | "passed" | "succeeded") {
                let name = check.get("name").and_then(Value::as_str).unwrap_or("check");
                return format!("check {name} {status}");
            }
        }
    }
    fallback.to_owned()
}

/// A `ci_wait` job that reaches its own wait budget completes with `result.status: "timeout"`,
/// `result.state: "timed_out"` and `result.terminal: false` — "CI is still pending", a normal
/// answer the caller acts on. The job row's `status` column maps that result to `timed_out`
/// (`store::completed_status`), so the result is what separates this outcome from a job that
/// genuinely ran out of time (`fail_job` with `error.code: "timeout"`, no non-terminal result).
fn is_pending_ci_timeout(job: &Value) -> bool {
    job.pointer("/result/state").and_then(Value::as_str) == Some("timed_out")
        && job.pointer("/result/terminal").and_then(Value::as_bool) == Some(false)
}

fn verdict(job: &Value) -> Result<(), AdapterError> {
    let status = job
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let details = json!({"job": job});
    match status {
        "succeeded" => Ok(()),
        "unsupported" => Err(
            AdapterError::unsupported(job_message(job, "job unsupported")).with_details(details),
        ),
        "failed" => {
            let result_status = job.pointer("/result/status").and_then(Value::as_str);
            let error_code = job.pointer("/error/code").and_then(Value::as_str);
            if matches!(result_status, Some("unsupported" | "invalid_spec"))
                || matches!(
                    error_code,
                    Some("invalid_job_spec" | "sandbox_not_configured" | "unsupported_job_kind")
                )
            {
                return Err(
                    AdapterError::unsupported(job_message(job, "job unsupported"))
                        .with_details(details),
                );
            }
            let checks_ran = job
                .pointer("/result/checks")
                .and_then(Value::as_array)
                .is_some_and(|checks| !checks.is_empty());
            let result_error = job
                .pointer("/result/error")
                .is_some_and(|error| !error.is_null());
            if result_status == Some("failed") && checks_ran && !result_error {
                Err(AdapterError::code_failed(job_message(job, "check failed"))
                    .with_details(details))
            } else if error_code == Some("cancelled") {
                Err(
                    AdapterError::infra_transient(job_message(job, "job was cancelled"))
                        .with_retryable(false)
                        .with_details(details),
                )
            } else {
                Err(
                    AdapterError::infra_transient(job_message(job, "job failed"))
                        .with_retryable(true)
                        .with_details(details),
                )
            }
        }
        "timed_out" if is_pending_ci_timeout(job) => Ok(()),
        "timed_out" => Err(
            AdapterError::infra_transient(job_message(job, "job timed out"))
                .with_retryable(true)
                .with_details(details),
        ),
        "cancelled" => Err(
            AdapterError::infra_transient(job_message(job, "job cancelled"))
                .with_retryable(false)
                .with_details(details),
        ),
        other => Err(
            AdapterError::infra_transient(format!("unexpected job status {other}"))
                .with_retryable(false)
                .with_details(details),
        ),
    }
}

async fn finish_wait(
    ctx: &Context,
    job_response: &Value,
    wait_seconds: u64,
) -> Result<Value, AdapterError> {
    let job_id = job_response
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            AdapterError::infra_transient("job response has no id").with_retryable(false)
        })?;
    let (job, timed_out) = wait_for_job(ctx, job_id, wait_seconds).await?;
    if timed_out {
        return Ok(mark_wait_timed_out(job));
    }
    verdict(&job)?;
    Ok(job)
}

async fn job_wait(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(map, &["job", "wait_seconds"])?;
    let job_id = req_nonempty(map, "job")?;
    let wait_seconds = opt_u64(map, "wait_seconds")?.unwrap_or(MAX_WAIT_SECONDS);
    let (job, timed_out) = wait_for_job(ctx, job_id, wait_seconds).await?;
    if timed_out {
        return Ok(mark_wait_timed_out(job));
    }
    verdict(&job)?;
    Ok(job)
}

async fn job_status(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(map, &["job"])?;
    let job_id = req_nonempty(map, "job")?;
    ctx.http
        .post("/api/jobs/status", &json!({"id": job_id}), None)
        .await
}

async fn job_events(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(map, &["job", "after", "limit"])?;
    let job_id = req_nonempty(map, "job")?;
    let mut body = Map::new();
    body.insert("id".to_owned(), json!(job_id));
    insert_opt(&mut body, "after", opt_i64(map, "after")?.map(Value::from));
    insert_opt(&mut body, "limit", opt_u64(map, "limit")?.map(Value::from));
    ctx.http
        .post("/api/jobs/events", &Value::Object(body), None)
        .await
}

async fn job_cancel(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(map, &["job"])?;
    let job_id = req_nonempty(map, "job")?;
    ctx.http
        .post("/api/jobs/cancel", &json!({"id": job_id}), None)
        .await
}

async fn jobs_list(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(map, &["limit", "after", "kind", "status", "workspace"])?;
    let mut body = Map::new();
    insert_opt(&mut body, "limit", opt_u64(map, "limit")?.map(Value::from));
    insert_str(&mut body, "after", opt_str(map, "after")?);
    insert_str(&mut body, "kind", opt_str(map, "kind")?);
    insert_str(&mut body, "status", opt_str(map, "status")?);
    insert_str(&mut body, "workspace_id", opt_str(map, "workspace")?);
    ctx.http
        .post("/api/jobs/list", &Value::Object(body), None)
        .await
}

async fn job_files_list(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(map, &["job", "after", "limit"])?;
    let job_id = req_nonempty(map, "job")?;
    let mut body = Map::new();
    body.insert("id".to_owned(), json!(job_id));
    insert_opt(&mut body, "after", opt_i64(map, "after")?.map(Value::from));
    insert_opt(&mut body, "limit", opt_u64(map, "limit")?.map(Value::from));
    ctx.http
        .post("/api/jobs/files", &Value::Object(body), None)
        .await
}

async fn job_artifact(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(map, &["job", "kind", "source"])?;
    let job_id = req_nonempty(map, "job")?;
    let mut body = Map::new();
    body.insert("id".to_owned(), json!(job_id));
    body.insert(
        "kind".to_owned(),
        json!(opt_str(map, "kind")?.unwrap_or("duplication_report")),
    );
    insert_opt(
        &mut body,
        "source",
        opt_str(map, "source")?.map(Value::from),
    );
    ctx.http
        .post("/api/jobs/artifacts", &Value::Object(body), None)
        .await
}

async fn github_call(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    req_nonempty(map, "op")?;
    req_nonempty(map, "repo")?;
    ctx.http
        .post("/api/github", &Value::Object(map.clone()), None)
        .await
}

async fn intelligence_tool(
    ctx: &Context,
    map: &Map<String, Value>,
    path: &str,
    extra_keys: &[&str],
) -> Result<Value, AdapterError> {
    let mut allowed: Vec<&str> = vec![
        "workspace",
        "path_prefix",
        "include",
        "exclude",
        "languages",
    ];
    allowed.extend_from_slice(extra_keys);
    check_keys(map, &allowed)?;
    let id = resolve_workspace_id(ctx, map).await?;
    let mut body = Map::new();
    body.insert("id".to_owned(), json!(id));
    insert_str(&mut body, "path_prefix", opt_str(map, "path_prefix")?);
    let include = opt_str_array(map, "include")?;
    let exclude = opt_str_array(map, "exclude")?;
    let languages = opt_str_array(map, "languages")?;
    insert_str_array(&mut body, "include", include.as_deref());
    insert_str_array(&mut body, "exclude", exclude.as_deref());
    insert_str_array(&mut body, "languages", languages.as_deref());
    for key in extra_keys {
        if let Some(value) = map.get(*key) {
            body.insert((*key).to_owned(), value.clone());
        }
    }
    ctx.http.post(path, &Value::Object(body), None).await
}

// ─────────────────────────────────────────────────────────────────────────────
// Run helpers, deliver, create_repo, job_apply_files
// ─────────────────────────────────────────────────────────────────────────────

const PARITY_KEYS: &[&str] = &[
    "kind",
    "parity",
    "schema",
    "behaviour",
    "target",
    "workspace",
    "source",
    "sources",
    "root",
    "profile",
    "timeout_seconds",
    "wait_seconds",
    "idempotency_key",
    "input",
];

fn parity_kind_hint(input: &Map<String, Value>) -> Option<String> {
    let parity = input.get("parity")?.as_object()?;
    if parity.get("behaviour").is_some() {
        Some("parity_behaviour".to_owned())
    } else if parity.get("schema").is_some() {
        Some("parity_schema".to_owned())
    } else if parity.contains_key("routes") {
        Some("parity_openapi".to_owned())
    } else {
        None
    }
}

async fn prepare_run_parity(
    ctx: &Context,
    map: &Map<String, Value>,
) -> Result<JobSpec, AdapterError> {
    check_keys(map, PARITY_KEYS)?;
    let mut input = base_input(map)?;
    if let Some(source) = map.get("source")
        && !source.is_null()
    {
        input.insert("source".to_owned(), source.clone());
    }
    if let Some(sources) = map.get("sources")
        && !sources.is_null()
    {
        input.insert("sources".to_owned(), sources.clone());
    }
    let profile = opt_str(map, "profile")?.map(str::to_owned);
    if !input.contains_key("source")
        && !input.contains_key("sources")
        && map.contains_key("workspace")
    {
        insert_workspace_source(ctx, map, &mut input, profile.as_deref()).await?;
    }
    if let Some(profile) = profile.as_deref()
        && profile != "rust"
        && !input.contains_key("sources")
    {
        input.insert("profile".to_owned(), json!(profile));
    }
    let mut parity = match map.get("parity") {
        Some(Value::Object(object)) => object.clone(),
        _ => Map::new(),
    };
    if let Some(Value::Object(object)) = input.get("parity") {
        for (key, value) in object {
            parity.insert(key.clone(), value.clone());
        }
    }
    if let Some(target) = opt_str(map, "target")? {
        parity.insert("target".to_owned(), json!(target));
    } else if !parity.contains_key("target") {
        parity.insert("target".to_owned(), json!("target"));
    }
    if let Some(schema) = map.get("schema")
        && !schema.is_null()
    {
        parity.insert("schema".to_owned(), schema.clone());
    }
    if let Some(behaviour) = map.get("behaviour")
        && !behaviour.is_null()
    {
        parity.insert("behaviour".to_owned(), behaviour.clone());
    }
    if !parity.is_empty() {
        input.insert("parity".to_owned(), Value::Object(parity));
    }
    let kind = if let Some(kind) = opt_str(map, "kind")? {
        kind.to_owned()
    } else if let Some(kind) = parity_kind_hint(&input) {
        kind
    } else {
        return Err(AdapterError::invalid_argument(
            "run_parity requires kind: parity_openapi, parity_schema or parity_behaviour",
        ));
    };
    if !matches!(
        kind.as_str(),
        "parity_openapi" | "parity_schema" | "parity_behaviour"
    ) {
        return Err(AdapterError::invalid_argument(format!(
            "run_parity supports parity_openapi, parity_schema or parity_behaviour, not {kind:?}"
        )));
    }
    let timeout = opt_timeout(map)?;
    Ok(JobSpec {
        kind,
        input: Value::Object(input),
        timeout,
        idempotency_key: opt_str(map, "idempotency_key")?.map(str::to_owned),
    })
}

async fn run_parity(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    let spec = prepare_run_parity(ctx, map).await?;
    let response = submit_job(
        ctx,
        &spec.kind,
        spec.input,
        spec.timeout,
        spec.idempotency_key.as_deref(),
    )
    .await?;
    let wait_seconds = opt_u64(map, "wait_seconds")?.unwrap_or(MAX_WAIT_SECONDS);
    finish_wait(ctx, &response, wait_seconds).await
}

const RUN_KEYS: &[&str] = &[
    "workspace",
    "source",
    "sources",
    "root",
    "options",
    "skip_doc_tests",
    "test_filter",
    "coverage",
    "list_tests",
    "race",
    "no_fail_fast",
    "partition",
    "test_threads",
    "features",
    "test_targets",
    "profile",
    "changes",
    "expected_revision",
    "evaluate_kind",
    "target",
    "evaluate",
    "apply",
    "packages",
    "upgrade",
    "image",
    "read",
    "report",
    "kind",
    "timeout_seconds",
    "wait_seconds",
    "idempotency_key",
    "input",
];

/// `run_upgrade` accepts `RUN_KEYS` plus the dependency-upgrade `mode` and `ecosystem`; keeping it separate means
/// gate and report helpers still refuse both as unknown arguments.
const RUN_UPGRADE_KEYS: &[&str] = &[
    "workspace",
    "source",
    "sources",
    "root",
    "options",
    "skip_doc_tests",
    "test_filter",
    "coverage",
    "list_tests",
    "race",
    "no_fail_fast",
    "partition",
    "test_threads",
    "features",
    "test_targets",
    "profile",
    "changes",
    "expected_revision",
    "evaluate_kind",
    "target",
    "evaluate",
    "apply",
    "packages",
    "mode",
    "ecosystem",
    "upgrade",
    "image",
    "read",
    "report",
    "kind",
    "timeout_seconds",
    "wait_seconds",
    "idempotency_key",
    "input",
];

fn base_input(map: &Map<String, Value>) -> Result<Map<String, Value>, AdapterError> {
    match map.get("input") {
        None | Some(Value::Null) => Ok(Map::new()),
        Some(Value::Object(object)) => Ok(object.clone()),
        Some(_) => Err(AdapterError::invalid_argument(
            "input must be a JSON object",
        )),
    }
}

async fn insert_workspace_source(
    ctx: &Context,
    map: &Map<String, Value>,
    input: &mut Map<String, Value>,
    profile: Option<&str>,
) -> Result<(), AdapterError> {
    if input.contains_key("sources") {
        return Ok(());
    }
    if let Some(source) = map.get("source") {
        input.insert("source".to_owned(), source.clone());
        return Ok(());
    }
    if map.get("sources").is_some() {
        return Ok(());
    }
    let id = resolve_workspace_id(ctx, map).await?;
    let source = json!({"kind": "workspace", "id": id});
    if let Some(root) = opt_str(map, "root")? {
        let named_profile = profile.unwrap_or("rust");
        input.insert(
            "sources".to_owned(),
            json!([{
                "name": "target",
                "profile": named_profile,
                "source": source,
                "root": root
            }]),
        );
    } else {
        input.insert("source".to_owned(), source);
    }
    Ok(())
}

fn apply_options(
    map: &Map<String, Value>,
    input: &mut Map<String, Value>,
) -> Result<(), AdapterError> {
    let mut options = match input.get("options") {
        Some(Value::Object(object)) => object.clone(),
        _ => Map::new(),
    };
    if let Some(Value::Object(extra)) = map.get("options") {
        for (key, value) in extra {
            options.insert(key.clone(), value.clone());
        }
    }
    if let Some(skip) = opt_bool(map, "skip_doc_tests")? {
        options.insert("skip_doc_tests".to_owned(), json!(skip));
    }
    if let Some(filter) = opt_str(map, "test_filter")? {
        options.insert("test_filter".to_owned(), json!(filter));
    }
    for key in ["coverage", "list_tests", "race", "no_fail_fast"] {
        if let Some(value) = opt_bool(map, key)? {
            options.insert(key.to_owned(), json!(value));
        }
    }
    if let Some(partition) = opt_str(map, "partition")? {
        options.insert("partition".to_owned(), json!(partition));
    }
    if let Some(threads) = opt_u64(map, "test_threads")? {
        options.insert("test_threads".to_owned(), json!(threads));
    }
    for key in ["packages", "features", "test_targets"] {
        if let Some(names) = opt_str_array(map, key)?
            && !names.is_empty()
        {
            options.insert(key.to_owned(), json!(names));
        }
    }
    if !options.is_empty() {
        input.insert("options".to_owned(), Value::Object(options));
    }
    Ok(())
}

async fn prepare_run_gate(
    ctx: &Context,
    kind: &str,
    map: &Map<String, Value>,
) -> Result<JobSpec, AdapterError> {
    check_keys(map, RUN_KEYS)?;
    let mut input = base_input(map)?;
    let profile = opt_str(map, "profile")?;
    insert_workspace_source(ctx, map, &mut input, profile).await?;
    if kind == "evaluate" {
        let mut evaluate = match input.get("evaluate") {
            Some(Value::Object(object)) => object.clone(),
            _ => match map.get("evaluate") {
                Some(Value::Object(object)) => object.clone(),
                _ => Map::new(),
            },
        };
        if let Some(changes) = map.get("changes")
            && !changes.is_null()
        {
            if !changes.is_array() {
                return Err(AdapterError::invalid_argument(
                    "changes must be an array of edit operations",
                ));
            }
            evaluate.insert("changes".to_owned(), changes.clone());
        }
        if let Some(revision) = opt_i64(map, "expected_revision")? {
            evaluate.insert("expected_revision".to_owned(), json!(revision));
        }
        if let Some(plan) = opt_str(map, "evaluate_kind")? {
            evaluate.insert("kind".to_owned(), json!(plan));
        }
        if let Some(target) = opt_str(map, "target")? {
            evaluate.insert("target".to_owned(), json!(target));
        }
        if let Some(profile) = profile
            && !input.contains_key("sources")
        {
            evaluate.insert("profile".to_owned(), json!(profile));
        }
        input.insert("evaluate".to_owned(), Value::Object(evaluate));
        apply_options(map, &mut input)?;
    } else {
        if let Some(profile) = profile
            && profile != "rust"
        {
            input.insert("profile".to_owned(), json!(profile));
        }
        apply_options(map, &mut input)?;
    }
    let timeout = opt_timeout(map)?;
    Ok(JobSpec {
        kind: kind.to_owned(),
        input: Value::Object(input),
        timeout,
        idempotency_key: opt_str(map, "idempotency_key")?.map(str::to_owned),
    })
}

async fn run_gate(
    ctx: &Context,
    kind: &str,
    map: &Map<String, Value>,
) -> Result<Value, AdapterError> {
    let spec = prepare_run_gate(ctx, kind, map).await?;
    let response = submit_job(
        ctx,
        &spec.kind,
        spec.input,
        spec.timeout,
        spec.idempotency_key.as_deref(),
    )
    .await?;
    let wait_seconds = opt_u64(map, "wait_seconds")?.unwrap_or(MAX_WAIT_SECONDS);
    finish_wait(ctx, &response, wait_seconds).await
}

/// Keys that only the test/gate run helpers apply through `apply_options`. `run_report` and
/// `run_upgrade` share the workspace/source/profile args but never apply options, so accepting
/// these keys would silently ignore them; they are refused with a clear error.
const GATE_ONLY_KEYS: &[&str] = &[
    "skip_doc_tests",
    "test_filter",
    "coverage",
    "list_tests",
    "race",
    "no_fail_fast",
    "partition",
    "test_threads",
    "features",
    "test_targets",
];

fn reject_gate_only_keys(tool: &str, map: &Map<String, Value>) -> Result<(), AdapterError> {
    for key in GATE_ONLY_KEYS {
        if map.contains_key(*key) {
            let tools = match *key {
                "features" => "run_check/run_test/run_lint/run_build/run_evaluate",
                "test_targets" => "run_test, or run_evaluate with kind test",
                _ => "run_check/run_test/run_lint/run_build/run_format/run_lock/run_evaluate",
            };
            return Err(AdapterError::invalid_argument(format!(
                "{tool} does not run a test or gate job, so {key} is not valid here; {key} \
                 belongs on {tools}"
            )));
        }
    }
    Ok(())
}

async fn prepare_run_upgrade(
    ctx: &Context,
    map: &Map<String, Value>,
) -> Result<JobSpec, AdapterError> {
    check_keys(map, RUN_UPGRADE_KEYS)?;
    reject_gate_only_keys("run_upgrade", map)?;
    let mut input = base_input(map)?;
    let profile = opt_str(map, "profile")?;
    insert_workspace_source(ctx, map, &mut input, profile).await?;
    let mut upgrade = match input.get("upgrade") {
        Some(Value::Object(object)) => object.clone(),
        _ => match map.get("upgrade") {
            Some(Value::Object(object)) => object.clone(),
            _ => Map::new(),
        },
    };
    if let Some(apply) = opt_bool(map, "apply")? {
        upgrade.insert("apply".to_owned(), json!(apply));
    }
    if let Some(packages) = opt_str_array(map, "packages")? {
        upgrade.insert("packages".to_owned(), json!(packages));
    }
    if let Some(mode) = opt_str(map, "mode")? {
        if !matches!(mode, "in_range" | "latest" | "all" | "major") {
            return Err(AdapterError::invalid_argument(format!(
                "mode must be in_range or latest, got {mode:?}"
            )));
        }
        upgrade.insert("mode".to_owned(), json!(mode));
    }
    if let Some(ecosystem) = opt_str(map, "ecosystem")? {
        if !matches!(ecosystem, "rust" | "python" | "javascript" | "go") {
            return Err(AdapterError::invalid_argument(format!(
                "ecosystem must be rust, python, javascript or go, got {ecosystem:?}"
            )));
        }
        upgrade.insert("ecosystem".to_owned(), json!(ecosystem));
    }
    if !upgrade.is_empty() {
        input.insert("upgrade".to_owned(), Value::Object(upgrade));
    }
    let timeout = opt_timeout(map)?;
    Ok(JobSpec {
        kind: "dependency_upgrade".to_owned(),
        input: Value::Object(input),
        timeout,
        idempotency_key: opt_str(map, "idempotency_key")?.map(str::to_owned),
    })
}

async fn run_upgrade(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    let spec = prepare_run_upgrade(ctx, map).await?;
    let response = submit_job(
        ctx,
        &spec.kind,
        spec.input,
        spec.timeout,
        spec.idempotency_key.as_deref(),
    )
    .await?;
    let wait_seconds = opt_u64(map, "wait_seconds")?.unwrap_or(MAX_WAIT_SECONDS);
    finish_wait(ctx, &response, wait_seconds).await
}

fn report_kind(report: &str) -> Result<&'static str, AdapterError> {
    match report {
        "crate_map" => Ok("crate_map"),
        "sbom" => Ok("sbom"),
        "sbom_vulns" => Ok("sbom_vulns"),
        "image_scan" => Ok("image_scan"),
        "dependency_upgrade" | "upgrade" => Ok("dependency_upgrade"),
        "repo_tree" => Ok("repo_tree"),
        "repo_file" => Ok("repo_file"),
        "scan" => Ok("scan"),
        "analyze" => Ok("analyze"),
        other => Err(AdapterError::invalid_argument(format!(
            "unknown report {other:?}; use crate_map, sbom, sbom_vulns, image_scan, dependency_upgrade, repo_tree, repo_file, scan or analyze"
        ))),
    }
}

async fn prepare_run_report(
    ctx: &Context,
    map: &Map<String, Value>,
) -> Result<JobSpec, AdapterError> {
    check_keys(map, RUN_KEYS)?;
    reject_gate_only_keys("run_report", map)?;
    if map.contains_key("packages") {
        return Err(AdapterError::invalid_argument(
            "run_report covers the whole source, so packages is not valid here; it belongs on \
             run_check/run_test/run_lint/run_build/run_evaluate, or on run_upgrade",
        ));
    }
    let report = opt_str(map, "report")?
        .or(opt_str(map, "kind")?)
        .ok_or_else(|| AdapterError::invalid_argument("run_report requires report or kind"))?;
    let kind = report_kind(report)?;
    let mut input = base_input(map)?;
    match kind {
        "image_scan" => {
            if let Some(image) = opt_str(map, "image")? {
                input.insert("image".to_owned(), json!(image));
            }
            if !input.contains_key("image") {
                return Err(AdapterError::invalid_argument("image_scan requires image"));
            }
        }
        "repo_tree" | "repo_file" => {
            if let Some(read) = map.get("read")
                && !read.is_null()
            {
                input.insert("read".to_owned(), read.clone());
            }
            if !input.contains_key("read") {
                return Err(AdapterError::invalid_argument(
                    "repo_tree/repo_file requires read",
                ));
            }
        }
        _ => {
            let profile = opt_str(map, "profile")?;
            insert_workspace_source(ctx, map, &mut input, profile).await?;
            if let Some(profile) = profile
                && profile != "rust"
            {
                input.insert("profile".to_owned(), json!(profile));
            }
        }
    }
    let timeout = opt_timeout(map)?;
    Ok(JobSpec {
        kind: kind.to_owned(),
        input: Value::Object(input),
        timeout,
        idempotency_key: opt_str(map, "idempotency_key")?.map(str::to_owned),
    })
}

async fn run_report(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    let spec = prepare_run_report(ctx, map).await?;
    let response = submit_job(
        ctx,
        &spec.kind,
        spec.input,
        spec.timeout,
        spec.idempotency_key.as_deref(),
    )
    .await?;
    let wait_seconds = opt_u64(map, "wait_seconds")?.unwrap_or(MAX_WAIT_SECONDS);
    finish_wait(ctx, &response, wait_seconds).await
}

#[allow(clippy::too_many_lines)] // reason: one linear delivery flow; argument mapping stays together.
async fn prepare_deliver(ctx: &Context, map: &Map<String, Value>) -> Result<JobSpec, AdapterError> {
    check_keys(
        map,
        &[
            "workspace",
            "repo",
            "title",
            "body",
            "base",
            "branch",
            "branch_prefix",
            "commit_message",
            "draft",
            "include",
            "exclude",
            "root",
            "prune",
            "mark_ready",
            "allow_moved_base",
            "expected_head",
            "timeout_seconds",
            "wait_seconds",
            "idempotency_key",
        ],
    )?;
    let workspace_id = resolve_workspace_id(ctx, map).await?;
    let repo = req_nonempty(map, "repo")?;
    let title = req_nonempty(map, "title")?;
    let mut output = Map::new();
    output.insert("repo".to_owned(), json!(repo));
    output.insert("title".to_owned(), json!(title));
    insert_str(&mut output, "body", opt_str(map, "body")?);
    insert_str(&mut output, "base", opt_str(map, "base")?);
    insert_str(&mut output, "branch", opt_str(map, "branch")?);
    insert_str(&mut output, "branch_prefix", opt_str(map, "branch_prefix")?);
    insert_str(
        &mut output,
        "commit_message",
        opt_str(map, "commit_message")?,
    );
    insert_opt(
        &mut output,
        "draft",
        opt_bool(map, "draft")?.map(Value::Bool),
    );
    insert_opt(
        &mut output,
        "mark_ready",
        opt_bool(map, "mark_ready")?.map(Value::Bool),
    );
    insert_opt(
        &mut output,
        "allow_moved_base",
        opt_bool(map, "allow_moved_base")?.map(Value::Bool),
    );
    insert_str(&mut output, "expected_head", opt_str(map, "expected_head")?);
    let include = opt_str_array(map, "include")?;
    let exclude = opt_str_array(map, "exclude")?;
    insert_str_array(&mut output, "include", include.as_deref());
    insert_str_array(&mut output, "exclude", exclude.as_deref());
    if let Some(root) = opt_str(map, "root")? {
        workspace::validate_path(root)
            .map_err(|error| AdapterError::invalid_argument(format!("root: {error}")))?;
        output.insert("root".to_owned(), json!(root));
    }
    insert_opt(
        &mut output,
        "prune",
        opt_bool(map, "prune")?.map(Value::Bool),
    );
    let input = json!({
        "source": {"kind": "workspace", "id": workspace_id},
        "output": Value::Object(output)
    });
    let timeout = opt_timeout(map)?;
    Ok(JobSpec {
        kind: "github_op".to_owned(),
        input,
        timeout,
        idempotency_key: opt_str(map, "idempotency_key")?.map(str::to_owned),
    })
}

async fn deliver(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    let spec = prepare_deliver(ctx, map).await?;
    let response = submit_job(
        ctx,
        &spec.kind,
        spec.input,
        spec.timeout,
        spec.idempotency_key.as_deref(),
    )
    .await?;
    let wait_seconds = opt_u64(map, "wait_seconds")?.unwrap_or(MAX_WAIT_SECONDS);
    finish_wait(ctx, &response, wait_seconds).await
}

fn prepare_create_repo(map: &Map<String, Value>) -> Result<JobSpec, AdapterError> {
    check_keys(
        map,
        &[
            "repo",
            "private",
            "description",
            "timeout_seconds",
            "wait_seconds",
            "idempotency_key",
        ],
    )?;
    let repo = req_nonempty(map, "repo")?;
    let mut spec = Map::new();
    spec.insert("repo".to_owned(), json!(repo));
    insert_opt(
        &mut spec,
        "private",
        opt_bool(map, "private")?.map(Value::Bool),
    );
    insert_str(&mut spec, "description", opt_str(map, "description")?);
    let input = json!({"repo_create": Value::Object(spec)});
    let timeout = opt_timeout(map)?;
    Ok(JobSpec {
        kind: "repo_create".to_owned(),
        input,
        timeout,
        idempotency_key: opt_str(map, "idempotency_key")?.map(str::to_owned),
    })
}

async fn create_repo(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    let spec = prepare_create_repo(map)?;
    let response = submit_job(
        ctx,
        &spec.kind,
        spec.input,
        spec.timeout,
        spec.idempotency_key.as_deref(),
    )
    .await?;
    let wait_seconds = opt_u64(map, "wait_seconds")?.unwrap_or(MAX_WAIT_SECONDS);
    finish_wait(ctx, &response, wait_seconds).await
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let index =
        |value: u32| -> char { char::from(TABLE[usize::try_from(value & 0x3f).unwrap_or(0)]) };
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let first = u32::from(chunk.first().copied().unwrap_or(0));
        let second = u32::from(chunk.get(1).copied().unwrap_or(0));
        let third = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (first << 16) | (second << 8) | third;
        out.push(index(triple >> 18));
        out.push(index(triple >> 12));
        if chunk.len() > 1 {
            out.push(index(triple >> 6));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(index(triple));
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_gzip_base64(path: &str, encoded: &str) -> Result<Vec<u8>, AdapterError> {
    let compressed = workspace::base64_decode(encoded).map_err(|error| {
        AdapterError::code_failed(format!("job result file {path}: invalid base64: {error}"))
    })?;
    let mut decoder = flate2::read::GzDecoder::new(compressed.as_slice());
    let mut out = Vec::new();
    let limit = u64::try_from(workspace::MAX_WORKSPACE_FILE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    decoder
        .by_ref()
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|error| {
            AdapterError::code_failed(format!("job result file {path}: invalid gzip: {error}"))
        })?;
    if out.len() > workspace::MAX_WORKSPACE_FILE_BYTES {
        return Err(AdapterError::limit(format!(
            "job result file {path}: decoded payload is over the {}-byte cap",
            workspace::MAX_WORKSPACE_FILE_BYTES
        )));
    }
    Ok(out)
}

async fn job_apply_files(ctx: &Context, map: &Map<String, Value>) -> Result<Value, AdapterError> {
    check_keys(
        map,
        &[
            "job",
            "workspace",
            "expected_revision",
            "wait_seconds",
            "idempotency_key",
        ],
    )?;
    let job_id = req_nonempty(map, "job")?;
    let wait_seconds = opt_u64(map, "wait_seconds")?.unwrap_or(0);
    let (job, timed_out) = wait_for_job(ctx, job_id, wait_seconds).await?;
    if timed_out {
        return Err(AdapterError::infra_transient(format!(
            "job {job_id} is still not terminal; call job_wait first"
        ))
        .with_retryable(true)
        .with_details(json!({"job": job})));
    }
    apply_job_files_job(ctx, map, job_id, &job).await
}

async fn apply_job_files_job(
    ctx: &Context,
    map: &Map<String, Value>,
    job_id: &str,
    job: &Value,
) -> Result<Value, AdapterError> {
    verdict(job)?;
    let snapshot = ctx.journal.load().await?;
    let record = snapshot.jobs.get(job_id).cloned().ok_or_else(|| {
        AdapterError::stale_snapshot(format!(
            "job {job_id} has no journal-recorded workspace revision; submit it through coding-mcp or pass a recorded revision"
        ))
    })?;
    let recorded_workspace = record.workspace_id.ok_or_else(|| {
        AdapterError::stale_snapshot(format!("job {job_id} has no recorded workspace snapshot"))
    })?;
    let recorded_revision = record.revision.ok_or_else(|| {
        AdapterError::stale_snapshot(format!("job {job_id} has no recorded workspace revision"))
    })?;
    let workspace_id = match opt_str(map, "workspace")? {
        Some(token) => resolve_token_in(&snapshot, token)?,
        None => recorded_workspace.clone(),
    };
    if workspace_id != recorded_workspace {
        return Err(AdapterError::stale_snapshot(format!(
            "job {job_id} was recorded for workspace {recorded_workspace}, not {workspace_id}"
        )));
    }
    if let Some(explicit) = opt_i64(map, "expected_revision")?
        && explicit != recorded_revision
    {
        return Err(AdapterError::stale_snapshot(format!(
            "expected_revision {explicit} differs from the recorded revision {recorded_revision}"
        )));
    }
    apply_job_result_files(
        ctx,
        job_id,
        job,
        &workspace_id,
        recorded_revision,
        opt_str(map, "idempotency_key")?,
    )
    .await
}

#[allow(clippy::too_many_lines)] // reason: one linear verified decode -> single atomic apply.
async fn apply_job_result_files(
    ctx: &Context,
    job_id: &str,
    job: &Value,
    workspace_id: &str,
    recorded_revision: i64,
    provided_key: Option<&str>,
) -> Result<Value, AdapterError> {
    if let Some(entries) = job.pointer("/result/workspaces").and_then(Value::as_array) {
        for entry in entries {
            if entry.get("id").and_then(Value::as_str) == Some(workspace_id)
                && let Some(revision) = entry.get("revision").and_then(Value::as_i64)
                && revision != recorded_revision
            {
                return Err(AdapterError::stale_snapshot(format!(
                    "job {job_id} result is for revision {revision}, recorded {recorded_revision}"
                )));
            }
        }
    }
    let ignored = job.pointer("/result/ignored_changes").cloned();
    let deleted = job
        .pointer("/result/deleted_files")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let artifact = job.pointer("/result/files_artifact");
    if artifact.is_some() || deleted > 0 {
        // The server holds the files: it verifies the set and applies it in one transaction.
        let payload = json!({
            "id": workspace_id,
            "expected_revision": recorded_revision,
            "job": job_id
        });
        let key = idempotency_key(provided_key, &ctx.tenant, "job.apply_files", &payload)?;
        ctx.journal
            .record_idempotency(&key, "job.apply_files", Some(workspace_id), Some(job_id))
            .await?;
        let response = ctx
            .http
            .post("/api/workspaces/apply", &payload, Some(&key))
            .await?;
        record_revision(ctx, workspace_id, &response).await?;
        // A set can hold thousands of files, so the answer counts them.
        let mut summary = json!({
            "id": workspace_id,
            "revision": response.get("revision"),
            "applied": artifact.and_then(|artifact| artifact.get("count")).unwrap_or(&json!(0)),
            "deleted": deleted
        });
        if let Some(ignored) = ignored {
            summary["ignored_changes"] = ignored;
        }
        return Ok(summary);
    }
    let Some(files) = job.pointer("/result/files").and_then(Value::as_array) else {
        let error = AdapterError::unsupported(format!(
            "job {job_id} result carries no changed files to apply"
        ));
        return Err(match ignored {
            Some(ignored) => error.with_details(json!({"ignored_changes": ignored})),
            None => error,
        });
    };
    if files.is_empty() {
        return Ok(json!({
            "id": workspace_id,
            "revision": recorded_revision,
            "results": [],
            "applied": 0
        }));
    }
    let mut ops = Vec::with_capacity(files.len());
    for file in files {
        let path = file
            .get("path")
            .and_then(Value::as_str)
            .filter(|path| !path.is_empty())
            .ok_or_else(|| {
                AdapterError::code_failed(format!("job {job_id} result file has no path"))
            })?;
        let encoding = file
            .get("encoding")
            .and_then(Value::as_str)
            .unwrap_or("gzip+base64");
        if encoding != "gzip+base64" {
            return Err(AdapterError::unsupported(format!(
                "job {job_id} result file {path} uses encoding {encoding:?}, expected gzip+base64"
            )));
        }
        let data = file.get("data").and_then(Value::as_str).ok_or_else(|| {
            AdapterError::code_failed(format!("job {job_id} result file {path} has no data"))
        })?;
        let decoded = decode_gzip_base64(path, data)?;
        if let Some(size) = file.get("size").and_then(Value::as_u64)
            && u64::try_from(decoded.len()).unwrap_or(u64::MAX) != size
        {
            return Err(AdapterError::code_failed(format!(
                "job {job_id} result file {path}: decoded size {} does not match declared {size}",
                decoded.len()
            )));
        }
        if let Some(expected) = file.get("sha256").and_then(Value::as_str) {
            let actual = workspace::sha256_hex(&decoded);
            if actual != expected {
                return Err(AdapterError::code_failed(format!(
                    "job {job_id} result file {path}: decoded sha256 {actual} does not match {expected}"
                )));
            }
        }
        ops.push(json!({
            "op": "write",
            "path": path,
            "base64": base64_encode(&decoded)
        }));
    }
    let payload = json!({
        "id": workspace_id,
        "expected_revision": recorded_revision,
        "ops": ops
    });
    let key = idempotency_key(provided_key, &ctx.tenant, "job.apply_files", &payload)?;
    ctx.journal
        .record_idempotency(&key, "job.apply_files", Some(workspace_id), Some(job_id))
        .await?;
    let mut response = ctx
        .http
        .post("/api/workspaces/apply", &payload, Some(&key))
        .await?;
    record_revision(ctx, workspace_id, &response).await?;
    if let (Some(ignored), Some(object)) = (ignored, response.as_object_mut()) {
        object.insert("ignored_changes".to_owned(), ignored);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::super::client::{CodingHttp, Config, DEFAULT_TASK_TTL_MS};
    use super::super::journal::Journal;
    use super::*;

    #[test]
    fn base64_encoding_matches_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
    }

    #[test]
    fn workspace_binding_finds_the_evaluate_target() {
        let input = json!({
            "sources": [
                {"name": "target", "profile": "rust", "source": {"kind": "workspace", "id": "ws-target"}},
                {"name": "origin", "profile": "python", "source": {"kind": "workspace", "id": "ws-origin"}}
            ],
            "evaluate": {}
        });
        assert_eq!(workspace_binding(&input).as_deref(), Some("ws-target"));
    }

    #[test]
    fn workspace_inputs_collect_every_workspace_source_with_its_pin() {
        let input = json!({
            "sources": [
                {"name": "target", "profile": "rust", "source": {"kind": "workspace", "id": "ws-target"}},
                {"name": "origin", "profile": "python", "source": {"kind": "workspace", "id": "ws-origin", "revision": 4}},
                {"name": "inline", "profile": "python", "source": {"kind": "inline", "files": []}}
            ],
            "evaluate": {}
        });
        assert_eq!(
            workspace_inputs(&input),
            vec![
                ("ws-target".to_owned(), None),
                ("ws-origin".to_owned(), Some(4))
            ]
        );
        let single = json!({"source": {"kind": "workspace", "id": "ws-1"}});
        assert_eq!(workspace_inputs(&single), vec![("ws-1".to_owned(), None)]);
        let repeated = json!({
            "sources": [
                {"name": "a", "profile": "rust", "source": {"kind": "workspace", "id": "ws-1"}},
                {"name": "b", "profile": "python", "source": {"kind": "workspace", "id": "ws-1", "revision": 7}}
            ]
        });
        assert_eq!(
            workspace_inputs(&repeated),
            vec![("ws-1".to_owned(), Some(7))]
        );
        let upload = json!({"source": {"kind": "upload", "id": "src-1"}});
        assert_eq!(workspace_inputs(&upload), Vec::new());
    }

    #[test]
    fn task_augmentable_tools_are_exactly_the_job_backed_helpers() {
        for name in [
            "job_submit",
            "run_check",
            "run_test",
            "run_lint",
            "run_build",
            "run_format",
            "run_lock",
            "run_evaluate",
            "run_scan",
            "run_analyze",
            "run_upgrade",
            "run_report",
            "run_parity",
            "deliver",
            "create_repo",
            "job_apply_files",
        ] {
            assert!(is_task_augmentable(name), "{name}");
        }
        for name in [
            "job_wait",
            "job_status",
            "job_cancel",
            "jobs_list",
            "job_events",
            "job_files_list",
            "github_call",
            "workspace_open",
            "read_file",
            "write",
            "workspace_graph",
            "unknown_tool",
        ] {
            assert!(!is_task_augmentable(name), "{name}");
        }
        assert_eq!(TASK_AUGMENTABLE_TOOLS.len(), 16);
    }

    #[test]
    fn definitions_mark_only_augmentable_tools_with_optional_task_support() {
        let tools = definitions(&ToolFilter::all());
        assert_eq!(
            tools.len(),
            52 + crate::action_catalog::catalog().actions.len()
        );
        let mut marked = 0usize;
        for tool in &tools {
            let name = tool["name"].as_str().expect("tool name");
            let execution = tool.get("execution");
            if is_task_augmentable(name) {
                marked += 1;
                assert_eq!(
                    execution,
                    Some(&json!({"taskSupport": "optional"})),
                    "{name}"
                );
            } else {
                assert!(
                    execution.is_none(),
                    "{name} must not advertise task support"
                );
            }
            assert_eq!(tool["inputSchema"]["type"], "object", "{name}");
        }
        assert_eq!(marked, TASK_AUGMENTABLE_TOOLS.len());
    }

    #[test]
    fn read_and_blob_tools_advertise_optional_historical_revision() {
        let tools = definitions(&ToolFilter::all());
        for name in ["read_file", "workspace_blob"] {
            let tool = tools
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap_or_else(|| panic!("{name} tool missing"));
            let schema = &tool["inputSchema"];
            assert_eq!(
                schema["properties"]["revision"],
                json!({"type": "integer"}),
                "{name}"
            );
            let required = schema
                .get("required")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            assert!(
                !required.iter().any(|field| field == "revision"),
                "{name} revision must be optional"
            );
        }
    }

    #[test]
    fn task_not_found_error_is_distinguishable_from_other_not_found_errors() {
        let error = task_not_found();
        assert_eq!(error.class, ErrorClass::NotFound);
        assert_eq!(error.message, TASK_NOT_FOUND_MESSAGE);
        assert!(is_task_not_found(&error));
        assert!(!is_task_not_found(&AdapterError::not_found("job x")));
        assert!(!is_task_not_found(&AdapterError::invalid_argument(
            TASK_NOT_FOUND_MESSAGE
        )));
    }

    #[test]
    fn job_created_at_prefers_queued_at_and_falls_back_to_now() {
        let timed = json!({"id": "job-1", "timings": {"queued_at": "2026-12-17T10:00:00Z"}});
        assert_eq!(job_created_at(&timed), "2026-12-17T10:00:00Z");
        let empty = json!({"id": "job-1", "timings": {"queued_at": ""}});
        let fallback = job_created_at(&empty);
        assert_ne!(fallback, "");
    }

    #[test]
    fn verdict_accepts_a_pending_ci_wait_timeout_and_rejects_an_infra_timeout() {
        let pending = json!({
            "id": "job-1",
            "kind": "ci_wait",
            "status": "timed_out",
            "result": {
                "status": "timeout",
                "state": "timed_out",
                "terminal": false,
                "summary": "ci_wait: timed out after 900s for org/repo#7; CI was still pending or missing checks"
            }
        });
        assert!(verdict(&pending).is_ok(), "{pending}");

        let infra = json!({
            "id": "job-2",
            "kind": "ci_wait",
            "status": "timed_out",
            "error": {"code": "timeout", "message": "job timed out"}
        });
        let error = verdict(&infra).expect_err("an infra timeout stays an error");
        assert_eq!(error.class, ErrorClass::InfraTransient);
        assert!(error.retryable);
        assert_eq!(error.message, "job timed out");

        let terminal = json!({
            "id": "job-3",
            "kind": "ci_wait",
            "status": "timed_out",
            "result": {"status": "timeout", "state": "timed_out", "terminal": true}
        });
        assert_eq!(
            verdict(&terminal)
                .expect_err("a terminal timeout stays an error")
                .class,
            ErrorClass::InfraTransient
        );
    }

    #[test]
    fn job_message_reads_the_result_summary_when_no_error_message_exists() {
        let job = json!({
            "id": "job-1",
            "status": "timed_out",
            "result": {"status": "timeout", "summary": "ci_wait: timed out after 900s"}
        });
        assert_eq!(
            job_message(&job, "job timed out"),
            "ci_wait: timed out after 900s"
        );
    }

    fn test_context(tenant: &str, journal: Journal) -> Context {
        let config = Config {
            base_url: None,
            tenant: tenant.to_owned(),
            token: None,
            journal: journal.clone(),
            poll_interval: Duration::from_millis(10),
            tasks_enabled: true,
            task_ttl_ms: DEFAULT_TASK_TTL_MS,
        };
        Context {
            http: CodingHttp::from_config(&config).expect("http client"),
            journal: JournalStore::File(journal),
            tenant: tenant.to_owned(),
            local_sources: true,
            poll_interval: Duration::from_millis(10),
            tasks_enabled: true,
            task_ttl_ms: DEFAULT_TASK_TTL_MS,
            tool_filter: ToolFilter::all(),
        }
    }

    #[test]
    fn definitions_honour_action_tokens_and_advertise_workspace_wait() {
        let filter = ToolFilter::parse(Some("fixed,git.commit,action:git.push")).unwrap();
        let tools = definitions(&filter);
        let names: Vec<&str> = tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(tools.len(), 54);
        assert!(names.contains(&"workspace_open"), "{names:?}");
        assert!(names.contains(&"coding_action_git_commit"), "{names:?}");
        assert!(names.contains(&"coding_action_git_push"), "{names:?}");
        assert!(!names.contains(&"coding_action_git_status"), "{names:?}");
        assert!(
            !names.contains(&"coding_action_workspace_create"),
            "{names:?}"
        );

        let only = definitions(&ToolFilter::parse(Some("action:git.commit")).unwrap());
        assert_eq!(only.len(), 1);
        assert_eq!(only[0]["name"], "coding_action_git_commit");

        let full = definitions(&ToolFilter::all());
        for name in ["workspace_open", "workspace_import"] {
            let tool = full
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap_or_else(|| panic!("{name} missing"));
            let schema = &tool["inputSchema"];
            assert_eq!(
                schema["properties"]["wait_seconds"]["type"],
                json!("integer"),
                "{name}"
            );
            assert_eq!(
                schema["properties"]["wait_seconds"]["maximum"],
                json!(MAX_WORKSPACE_WAIT_SECONDS),
                "{name}"
            );
            const {
                assert!(
                    MAX_WORKSPACE_WAIT_SECONDS <= 90,
                    "the workspace wait cap must stay safely under the ~100 s HTTP edge timeout"
                );
            }
            let advertised_range = format!("1..={MAX_WORKSPACE_WAIT_SECONDS}");
            assert!(
                schema["properties"]["wait_seconds"]["description"]
                    .as_str()
                    .is_some_and(|description| description.contains(advertised_range.as_str())),
                "{name}: description must advertise {advertised_range}"
            );
        }
    }

    #[test]
    fn workspace_status_merge_keeps_route_fields_and_uses_ingest_skipped() {
        let initial = json!({
            "id": "ws-1",
            "revision": 1,
            "state": "creating",
            "skipped": [],
            "imported": 0,
            "files": 0,
            "bytes": 0
        });
        let status = json!({
            "id": "ws-1",
            "revision": 2,
            "state": "ready",
            "files": 12,
            "bytes": 345,
            "ingest": {
                "kind": "import",
                "state": "done",
                "files_done": 12,
                "bytes_done": 345,
                "skipped": [{"path": "big.bin", "reason": "too_large", "size": 100}]
            }
        });
        let merged = merge_workspace_status(&initial, &status);
        assert_eq!(merged["state"], json!("ready"));
        assert_eq!(merged["revision"], json!(2));
        assert_eq!(merged["imported"], json!(0));
        assert_eq!(merged["files"], json!(12));
        assert_eq!(merged["ingest"]["state"], json!("done"));
        assert_eq!(merged["skipped"][0]["path"], json!("big.bin"));
    }

    #[test]
    fn only_a_creating_workspace_response_is_polled() {
        assert!(workspace_state_pending(Some("creating")));
        for state in [None, Some("ready"), Some("failed"), Some("queued")] {
            assert!(!workspace_state_pending(state), "{state:?}");
        }
    }

    #[test]
    fn ps5_the_gate_tools_lead_to_packages_and_root() {
        let tools = definitions(&ToolFilter::all());
        let tool = |name: &str| {
            tools
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap_or_else(|| panic!("{name} is defined"))
        };
        for (name, consequence) in [
            ("run_test", "are not tested"),
            ("run_check", "are not linted or tested"),
            ("run_lint", "are not linted"),
            ("run_build", "are not built"),
        ] {
            let tool = tool(name);
            let description = tool["description"].as_str().unwrap();
            for part in [
                "packages",
                "large Rust workspace",
                "depend on them",
                consequence,
            ] {
                assert!(description.contains(part), "{name} lacks {part:?}");
            }
            let fields = &tool["inputSchema"]["properties"];
            for field in ["packages", "features", "test_targets"] {
                assert_eq!(fields[field]["type"], "array", "{name}.{field}");
            }
            for field in ["root", "test_filter"] {
                let text = fields[field]["description"].as_str().unwrap();
                assert!(text.contains("packages"), "{name}.{field}: {text}");
            }
        }
    }

    #[test]
    fn definitions_honour_the_tool_filter() {
        let full = definitions(&ToolFilter::all());
        let fixed = definitions(&ToolFilter::parse(Some("fixed")).unwrap());
        assert_eq!(fixed.len(), 52);
        assert!(
            fixed
                .iter()
                .all(|tool| !tool["name"].as_str().unwrap().starts_with("coding_action_")),
            "fixed filter must not expose generated tools"
        );
        assert!(full.len() > fixed.len());

        let workspace = definitions(&ToolFilter::parse(Some("workspace")).unwrap());
        let names: Vec<&str> = workspace
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert!(
            names.contains(&"coding_action_workspace_create"),
            "{names:?}"
        );
        assert!(!names.contains(&"workspace_open"), "{names:?}");
        assert!(!names.contains(&"coding_action_job_test"), "{names:?}");
        let catalog = crate::action_catalog::catalog();
        for tool in &workspace {
            let name = tool["name"].as_str().unwrap();
            let entry = catalog
                .actions
                .iter()
                .find(|entry| crate::mcp::actions::tool_name(&entry.id) == name)
                .unwrap_or_else(|| panic!("{name} has no catalog entry"));
            assert_eq!(entry.group, crate::action_catalog::ActionGroup::Workspace);
        }
    }

    #[tokio::test]
    async fn a_filtered_out_tool_is_refused_without_a_request() {
        let path = std::env::temp_dir().join(format!(
            "coding-mcp-tools-filter-unit-{}.ndjson",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let journal = Journal::new(path.clone());
        let mut ctx = test_context("tenant-a", journal);
        ctx.tool_filter = ToolFilter::parse(Some("workspace")).unwrap();
        let error = call(&ctx, "coding_action_job_test", &json!({"profile": "rust"}))
            .await
            .unwrap_err();
        assert_eq!(error.class, ErrorClass::Unsupported);
        assert!(error.message.contains("not exposed"), "{}", error.message);
        assert!(matches!(
            call_with_task(&ctx, "run_check", &json!({}), Some(600_000)).await,
            CallOutcome::Error(error) if error.class == ErrorClass::Unsupported
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn ensure_task_record_reuses_an_existing_record_and_scopes_tenants() {
        let path = std::env::temp_dir().join(format!(
            "coding-mcp-tools-task-unit-{}.ndjson",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let journal = Journal::new(path.clone());
        let ctx_a = test_context("tenant-a", journal.clone());
        let ctx_b = test_context("tenant-b", journal.clone());

        let first = ensure_task_record(
            &ctx_a,
            "task-1",
            "job_submit",
            "2026-12-17T10:00:00Z".to_owned(),
            600_000,
            None,
        )
        .await
        .unwrap();
        let second = ensure_task_record(
            &ctx_a,
            "task-1",
            "run_test",
            "2030-01-01T00:00:00Z".to_owned(),
            120_000,
            None,
        )
        .await
        .unwrap();
        assert_eq!(second.tool, "job_submit");
        assert_eq!(second.created_at, "2026-12-17T10:00:00Z");
        assert_eq!(second.ttl_ms, 600_000);
        assert_eq!(first.task_id, second.task_id);

        let other = ensure_task_record(
            &ctx_b,
            "task-1",
            "deliver",
            "2026-12-17T10:00:00Z".to_owned(),
            600_000,
            None,
        )
        .await
        .unwrap();
        assert_eq!(other.tenant, "tenant-b");
        assert_eq!(other.tool, "deliver");

        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2, "duplicate task write: {text}");
        let _ = std::fs::remove_file(&path);
    }
}
