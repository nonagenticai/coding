//! Append-only local journal for workspace aliases, known revisions, job ids, idempotency keys
//! and the current workspace.
//!
//! The journal is a newline-delimited JSON file. Every append takes an in-process mutex, an
//! exclusive advisory file lock and `sync_all` (fsync) before releasing it, so concurrent
//! `coding-mcp` processes cannot interleave records. It stores only identifiers, revisions and
//! keys — never repository content and never the licence token (the token lives only in the
//! process environment and is never written here).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use super::error::AdapterError;
use super::tasks::{TaskRecord, TaskSnapshot};

static PROCESS_LOCK: Mutex<()> = Mutex::new(());

/// One job snapshot recorded at submit time: enough to pin `job_apply_files` later.
#[derive(Debug, Clone)]
pub(crate) struct JobRecord {
    pub(crate) workspace_id: Option<String>,
    pub(crate) revision: Option<i64>,
}

/// The materialised view of the append-only journal, rebuilt by replaying every line.
#[derive(Debug, Clone, Default)]
pub(crate) struct Snapshot {
    pub(crate) aliases: BTreeMap<String, String>,
    pub(crate) deleted: BTreeSet<String>,
    pub(crate) current: Option<String>,
    pub(crate) revisions: BTreeMap<String, i64>,
    pub(crate) jobs: BTreeMap<String, JobRecord>,
    pub(crate) idempotency: BTreeMap<String, IdempotencyRecord>,
    /// Adapter task metadata keyed by `(tenant, task_id)`; never shared across tenants.
    pub(crate) tasks: BTreeMap<(String, String), TaskRecord>,
}

/// One recorded idempotency key and the action that produced it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IdempotencyRecord {
    pub(crate) key: String,
    pub(crate) action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) job_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Record {
    Alias {
        alias: String,
        workspace_id: String,
    },
    Use {
        workspace_id: String,
    },
    Revision {
        workspace_id: String,
        revision: i64,
    },
    Delete {
        workspace_id: String,
    },
    Job {
        job_id: String,
        kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
    },
    Idempotency {
        key: String,
        action: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        job_id: Option<String>,
    },
    Task {
        task_id: String,
        tenant: String,
        tool: String,
        created_at: String,
        ttl_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snapshot: Option<TaskSnapshot>,
    },
}

impl Record {
    fn apply(self, snapshot: &mut Snapshot) {
        match self {
            Self::Alias {
                alias,
                workspace_id,
            } => {
                snapshot.aliases.insert(alias, workspace_id);
            }
            Self::Use { workspace_id } => {
                snapshot.current = Some(workspace_id);
            }
            Self::Revision {
                workspace_id,
                revision,
            } => {
                snapshot.revisions.insert(workspace_id, revision);
            }
            Self::Delete { workspace_id } => {
                snapshot.deleted.insert(workspace_id.clone());
                if snapshot.current.as_deref() == Some(workspace_id.as_str()) {
                    snapshot.current = None;
                }
                snapshot.revisions.remove(&workspace_id);
            }
            Self::Job {
                job_id,
                workspace_id,
                revision,
                ..
            } => {
                snapshot.jobs.insert(
                    job_id,
                    JobRecord {
                        workspace_id,
                        revision,
                    },
                );
            }
            Self::Idempotency {
                key,
                action,
                workspace_id,
                job_id,
            } => {
                snapshot.idempotency.insert(
                    key.clone(),
                    IdempotencyRecord {
                        key,
                        action,
                        workspace_id,
                        job_id,
                    },
                );
            }
            Self::Task {
                task_id,
                tenant,
                tool,
                created_at,
                ttl_ms,
                snapshot: task_snapshot,
            } => {
                snapshot.tasks.insert(
                    (tenant.clone(), task_id.clone()),
                    TaskRecord {
                        task_id,
                        tenant,
                        tool,
                        created_at,
                        ttl_ms,
                        snapshot: task_snapshot,
                    },
                );
            }
        }
    }
}

/// The append-only journal file.
#[derive(Debug, Clone)]
pub(crate) struct Journal {
    path: PathBuf,
}

impl Journal {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Resolve the journal path from `CODING_MCP_JOURNAL`, then `XDG_STATE_HOME`, then `HOME`.
    #[must_use]
    pub(crate) fn default_path() -> PathBuf {
        if let Some(explicit) = env_nonempty("CODING_MCP_JOURNAL") {
            return PathBuf::from(explicit);
        }
        if let Some(state) = env_nonempty("XDG_STATE_HOME") {
            return Path::new(&state).join("coding-mcp").join("journal.ndjson");
        }
        if let Some(home) = env_nonempty("HOME") {
            return Path::new(&home)
                .join(".local")
                .join("state")
                .join("coding-mcp")
                .join("journal.ndjson");
        }
        std::env::temp_dir().join("coding-mcp-journal.ndjson")
    }

    fn open(&self, exclusive: bool) -> Result<File, AdapterError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|error| self.io_error(&error))?;
        }
        let mut options = OpenOptions::new();
        options.read(true).append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&self.path)
            .map_err(|error| self.io_error(&error))?;
        if exclusive {
            file.lock().map_err(|error| self.io_error(&error))?;
        } else {
            file.lock_shared().map_err(|error| self.io_error(&error))?;
        }
        Ok(file)
    }

    fn io_error(&self, error: &std::io::Error) -> AdapterError {
        AdapterError::infra_transient(format!("journal {}: {error}", self.path.display()))
            .with_retryable(false)
    }

    /// Read the full state by replaying the append-only file under a shared lock.
    pub(crate) fn load(&self) -> Result<Snapshot, AdapterError> {
        let _guard = PROCESS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut file = self.open(false)?;
        self.read_snapshot(&mut file)
    }

    /// Replay the whole journal from `file`, which the caller holds locked.
    fn read_snapshot(&self, file: &mut File) -> Result<Snapshot, AdapterError> {
        file.seek(SeekFrom::Start(0))
            .map_err(|error| self.io_error(&error))?;
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|error| self.io_error(&error))?;
        let mut snapshot = Snapshot::default();
        for (index, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let record: Record = serde_json::from_str(line).map_err(|error| {
                AdapterError::infra_transient(format!(
                    "journal {} line {} is malformed: {error}",
                    self.path.display(),
                    index + 1
                ))
                .with_retryable(false)
            })?;
            record.apply(&mut snapshot);
        }
        Ok(snapshot)
    }

    fn append(&self, records: &[Record]) -> Result<(), AdapterError> {
        if records.is_empty() {
            return Ok(());
        }
        let _guard = PROCESS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut file = self.open(true)?;
        let mut payload = String::new();
        for record in records {
            let line = serde_json::to_string(record).map_err(|error| {
                AdapterError::invalid_argument(format!("journal record cannot serialise: {error}"))
            })?;
            payload.push_str(&line);
            payload.push('\n');
        }
        file.write_all(payload.as_bytes())
            .map_err(|error| self.io_error(&error))?;
        file.sync_all().map_err(|error| self.io_error(&error))?;
        Ok(())
    }

    pub(crate) fn record_alias(&self, alias: &str, workspace_id: &str) -> Result<(), AdapterError> {
        self.append(&[Record::Alias {
            alias: alias.to_owned(),
            workspace_id: workspace_id.to_owned(),
        }])
    }

    pub(crate) fn set_current(&self, workspace_id: &str) -> Result<(), AdapterError> {
        self.append(&[Record::Use {
            workspace_id: workspace_id.to_owned(),
        }])
    }

    pub(crate) fn record_revision(
        &self,
        workspace_id: &str,
        revision: i64,
    ) -> Result<(), AdapterError> {
        self.append(&[Record::Revision {
            workspace_id: workspace_id.to_owned(),
            revision,
        }])
    }

    pub(crate) fn record_delete(&self, workspace_id: &str) -> Result<(), AdapterError> {
        self.append(&[Record::Delete {
            workspace_id: workspace_id.to_owned(),
        }])
    }

    pub(crate) fn record_job(
        &self,
        job_id: &str,
        kind: &str,
        workspace_id: Option<&str>,
        revision: Option<i64>,
        idempotency_key: Option<&str>,
    ) -> Result<(), AdapterError> {
        self.append(&[Record::Job {
            job_id: job_id.to_owned(),
            kind: kind.to_owned(),
            workspace_id: workspace_id.map(str::to_owned),
            revision,
            idempotency_key: idempotency_key.map(str::to_owned),
        }])
    }

    pub(crate) fn record_idempotency(
        &self,
        key: &str,
        action: &str,
        workspace_id: Option<&str>,
        job_id: Option<&str>,
    ) -> Result<(), AdapterError> {
        self.append(&[Record::Idempotency {
            key: key.to_owned(),
            action: action.to_owned(),
            workspace_id: workspace_id.map(str::to_owned),
            job_id: job_id.map(str::to_owned),
        }])
    }

    /// Append one task record unless `(tenant, task_id)` is already recorded.
    ///
    /// The check and append hold one exclusive file lock so two processes sharing the journal
    /// cannot write the same task twice.
    ///
    /// # Errors
    /// Returns an adapter error when the journal cannot be locked, read, serialised or written.
    pub(crate) fn record_task(&self, record: &TaskRecord) -> Result<(), AdapterError> {
        let _guard = PROCESS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut file = self.open(true)?;
        let snapshot = self.read_snapshot(&mut file)?;
        let key = (record.tenant.clone(), record.task_id.clone());
        if snapshot.tasks.contains_key(&key) {
            return Ok(());
        }
        let line = serde_json::to_string(&Record::Task {
            task_id: record.task_id.clone(),
            tenant: record.tenant.clone(),
            tool: record.tool.clone(),
            created_at: record.created_at.clone(),
            ttl_ms: record.ttl_ms,
            snapshot: record.snapshot.clone(),
        })
        .map_err(|error| {
            AdapterError::invalid_argument(format!("journal record cannot serialise: {error}"))
        })?;
        let mut payload = line;
        payload.push('\n');
        file.write_all(payload.as_bytes())
            .map_err(|error| self.io_error(&error))?;
        file.sync_all().map_err(|error| self.io_error(&error))?;
        Ok(())
    }

    /// Look up one task record by tenant and task id.
    ///
    /// # Errors
    /// Returns an adapter error when the journal cannot be read or is malformed.
    pub(crate) fn lookup_task(
        &self,
        tenant: &str,
        task_id: &str,
    ) -> Result<Option<TaskRecord>, AdapterError> {
        let snapshot = self.load()?;
        Ok(snapshot
            .tasks
            .get(&(tenant.to_owned(), task_id.to_owned()))
            .cloned())
    }
}

fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "coding-mcp-journal-unit-{}-{name}.ndjson",
            std::process::id()
        ))
    }

    #[test]
    fn replay_is_append_only_and_delete_clears_current() {
        let path = temp_path("replay");
        let _ = fs::remove_file(&path);
        let journal = Journal::new(path.clone());
        journal.record_alias("demo", "ws-1").unwrap();
        journal.set_current("ws-1").unwrap();
        journal.record_revision("ws-1", 3).unwrap();
        journal
            .record_job("job-1", "check", Some("ws-1"), Some(3), Some("key-1"))
            .unwrap();
        journal
            .record_idempotency("key-1", "job.submit", Some("ws-1"), Some("job-1"))
            .unwrap();
        journal.record_delete("ws-1").unwrap();
        let snapshot = journal.load().unwrap();
        assert!(snapshot.current.is_none());
        assert_eq!(
            snapshot.aliases.get("demo").map(String::as_str),
            Some("ws-1")
        );
        assert!(snapshot.deleted.contains("ws-1"));
        assert!(snapshot.jobs.contains_key("job-1"));
        assert!(snapshot.idempotency.contains_key("key-1"));
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 6);
        for line in text.lines() {
            let _: serde_json::Value = serde_json::from_str(line).unwrap();
        }
        let _ = fs::remove_file(&path);
    }

    fn task_record(
        tenant: &str,
        task_id: &str,
        tool: &str,
        snapshot: Option<TaskSnapshot>,
    ) -> TaskRecord {
        TaskRecord {
            task_id: task_id.to_owned(),
            tenant: tenant.to_owned(),
            tool: tool.to_owned(),
            created_at: "2026-12-17T10:00:00Z".to_owned(),
            ttl_ms: 600_000,
            snapshot,
        }
    }

    #[test]
    fn record_task_is_idempotent_and_writes_only_metadata() {
        let path = temp_path("task-idempotent");
        let _ = fs::remove_file(&path);
        let journal = Journal::new(path.clone());
        let snapshot = TaskSnapshot {
            workspace: Some("demo".to_owned()),
            workspace_id: Some("ws-1".to_owned()),
            revision: Some(3),
            expected_revision: Some(3),
            idempotency_key: Some("key-1".to_owned()),
        };
        let first = task_record("tenant-a", "task-1", "job_apply_files", Some(snapshot));
        journal.record_task(&first).unwrap();
        let mut second = task_record("tenant-a", "task-1", "run_check", None);
        second.ttl_ms = 123;
        journal.record_task(&second).unwrap();

        let loaded = journal.lookup_task("tenant-a", "task-1").unwrap().unwrap();
        assert_eq!(loaded.tenant, "tenant-a");
        assert_eq!(loaded.tool, "job_apply_files");
        assert_eq!(loaded.ttl_ms, 600_000);
        let loaded_snapshot = loaded.snapshot.expect("snapshot");
        assert_eq!(loaded_snapshot.workspace.as_deref(), Some("demo"));
        assert_eq!(loaded_snapshot.workspace_id.as_deref(), Some("ws-1"));
        assert_eq!(loaded_snapshot.revision, Some(3));
        assert_eq!(loaded_snapshot.expected_revision, Some(3));
        assert_eq!(loaded_snapshot.idempotency_key.as_deref(), Some("key-1"));

        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "duplicate task write: {text}");
        let line: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        let allowed: BTreeSet<&str> = [
            "type",
            "task_id",
            "tenant",
            "tool",
            "created_at",
            "ttl_ms",
            "snapshot",
        ]
        .into_iter()
        .collect();
        let keys: BTreeSet<&str> = line
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, allowed, "task line carries unexpected fields: {line}");
        assert_eq!(line["type"], "task");
        let snapshot_keys: BTreeSet<&str> = line["snapshot"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let expected_snapshot_keys: BTreeSet<&str> = [
            "workspace",
            "workspace_id",
            "revision",
            "expected_revision",
            "idempotency_key",
        ]
        .into_iter()
        .collect();
        assert_eq!(snapshot_keys, expected_snapshot_keys);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_task_scopes_records_by_tenant() {
        let path = temp_path("task-tenants");
        let _ = fs::remove_file(&path);
        let journal = Journal::new(path.clone());
        journal
            .record_task(&task_record("tenant-a", "task-1", "run_check", None))
            .unwrap();
        journal
            .record_task(&task_record("tenant-b", "task-1", "deliver", None))
            .unwrap();

        let a = journal.lookup_task("tenant-a", "task-1").unwrap().unwrap();
        let b = journal.lookup_task("tenant-b", "task-1").unwrap().unwrap();
        assert_eq!(a.tool, "run_check");
        assert_eq!(b.tool, "deliver");
        assert!(journal.lookup_task("tenant-c", "task-1").unwrap().is_none());
        assert!(journal.lookup_task("tenant-a", "task-2").unwrap().is_none());
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_task_omits_an_absent_snapshot() {
        let path = temp_path("task-no-snapshot");
        let _ = fs::remove_file(&path);
        let journal = Journal::new(path.clone());
        journal
            .record_task(&task_record("tenant-a", "task-1", "job_submit", None))
            .unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let line: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
        assert!(line.get("snapshot").is_none(), "snapshot leaked: {line}");
        let loaded = journal.lookup_task("tenant-a", "task-1").unwrap().unwrap();
        assert!(loaded.snapshot.is_none());
        let _ = fs::remove_file(&path);
    }
}
