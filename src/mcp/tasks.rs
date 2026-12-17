//! MCP tasks (SEP-2663 `io.modelcontextprotocol/tasks` extension) state projection and wire
//! shapes, plus the shared tool-result and raw JSON-RPC error builders.
//!
//! A task is a projection over the coding service's durable job row: this module does not keep
//! task state itself. It maps job status to the coarse task status, formats and parses UTC
//! timestamps without external crates, and builds the flattened `CreateTaskResult`/task RPC
//! payloads.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::error::AdapterError;
use super::tools;

/// The MCP extension capability name for tasks.
pub(crate) const TASK_EXTENSION: &str = "io.modelcontextprotocol/tasks";
/// The protocol version that defines the tasks extension.
pub(crate) const TASK_PROTOCOL_VERSION: &str = "2026-07-28";

/// Coarse task status exposed to MCP clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaskStatus {
    Working,
    Completed,
    Cancelled,
}

impl TaskStatus {
    /// Stable wire spelling of the status.
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Working => "working",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
        }
    }

    /// Map a coding job status string to the coarse task status.
    #[must_use]
    pub(crate) fn from_job_status(status: &str) -> Self {
        match status {
            "succeeded" | "failed" | "unsupported" | "timed_out" => Self::Completed,
            "cancelled" => Self::Cancelled,
            // `queued`, `running` and any unknown status project as working.
            _ => Self::Working,
        }
    }
}

/// Non-content arguments needed to reconstruct a composed tool result (`job_apply_files`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TaskSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) workspace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expected_revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) idempotency_key: Option<String>,
}

/// The adapter-side task record keyed by `(tenant, task_id)` in the journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TaskRecord {
    pub(crate) task_id: String,
    pub(crate) tenant: String,
    pub(crate) tool: String,
    pub(crate) created_at: String,
    pub(crate) ttl_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) snapshot: Option<TaskSnapshot>,
}

/// The projected task view used to build `tasks/get` and `CreateTaskResult` responses.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TaskView {
    pub(crate) task_id: String,
    pub(crate) status: TaskStatus,
    pub(crate) status_message: Option<String>,
    pub(crate) created_at: String,
    pub(crate) last_updated_at: String,
    pub(crate) ttl_ms: u64,
    pub(crate) poll_interval_ms: u64,
    pub(crate) result: Option<Value>,
}

/// Current wall-clock time in milliseconds since the Unix epoch.
#[must_use]
pub(crate) fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
        })
}

/// Format milliseconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ` (UTC).
#[must_use]
pub(crate) fn format_timestamp(unix_ms: i64) -> String {
    let total_seconds = unix_ms.div_euclid(1_000);
    let days = total_seconds.div_euclid(86_400);
    let time_of_day = total_seconds.rem_euclid(86_400);
    let hour = time_of_day / 3_600;
    let minute = (time_of_day % 3_600) / 60;
    let second = time_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Current wall-clock time as an ISO-8601 UTC timestamp.
#[must_use]
pub(crate) fn now_timestamp() -> String {
    format_timestamp(now_unix_ms())
}

/// Parse `YYYY-MM-DDTHH:MM:SSZ` (UTC) back to milliseconds since the Unix epoch.
#[must_use]
pub(crate) fn parse_timestamp_ms(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() != 20 {
        return None;
    }
    let digit_positions = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];
    if !digit_positions
        .iter()
        .all(|&index| bytes[index].is_ascii_digit())
    {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return None;
    }
    let year = value[0..4].parse::<i64>().ok()?;
    let month = value[5..7].parse::<i64>().ok()?;
    let day_of_month = value[8..10].parse::<i64>().ok()?;
    let hour = value[11..13].parse::<i64>().ok()?;
    let minute = value[14..16].parse::<i64>().ok()?;
    let second = value[17..19].parse::<i64>().ok()?;
    if !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day_of_month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day_of_month);
    Some(days * 86_400_000 + (hour * 3_600 + minute * 60 + second) * 1_000)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

// Howard Hinnant's civil-calendar algorithms, with days relative to 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let adjusted_month = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * adjusted_month + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Pick the latest parseable timestamp from `values`, preserving its wire spelling.
#[must_use]
pub(crate) fn latest_timestamp(values: &[&str]) -> Option<String> {
    values
        .iter()
        .copied()
        .filter(|value| !value.is_empty())
        .filter_map(|value| parse_timestamp_ms(value).map(|millis| (millis, value)))
        .max_by_key(|(millis, _)| *millis)
        .map(|(_, value)| value.to_owned())
}

/// Project a task record and its coding job row into the wire-ready task view.
#[must_use]
pub(crate) fn build_task_view(
    record: &TaskRecord,
    job: &Value,
    poll_ms: u64,
    result: Option<Value>,
) -> TaskView {
    let status = TaskStatus::from_job_status(job_status(job));
    let queued_at = job_timestamp(job, "queued_at");
    let started_at = job_timestamp(job, "started_at");
    let finished_at = job_timestamp(job, "finished_at");
    let created_at = queued_at.map_or_else(|| record.created_at.clone(), str::to_owned);
    let mut candidates: Vec<&str> = Vec::with_capacity(4);
    if let Some(value) = queued_at {
        candidates.push(value);
    }
    if let Some(value) = started_at {
        candidates.push(value);
    }
    if let Some(value) = finished_at {
        candidates.push(value);
    }
    candidates.push(record.created_at.as_str());
    let last_updated_at =
        latest_timestamp(&candidates).unwrap_or_else(|| record.created_at.clone());
    TaskView {
        task_id: record.task_id.clone(),
        status,
        status_message: task_status_message(job, status),
        created_at,
        last_updated_at,
        ttl_ms: record.ttl_ms,
        poll_interval_ms: poll_ms,
        result,
    }
}

/// Build the flattened `CreateTaskResult` returned from a task-augmented `tools/call`.
#[must_use]
pub(crate) fn create_task_result(view: &TaskView) -> Value {
    let mut object = task_wire_fields(view);
    object.insert("resultType".to_owned(), json!("task"));
    object.insert("status".to_owned(), json!("working"));
    Value::Object(object)
}

/// Build the flattened `tasks/get` response.
#[must_use]
pub(crate) fn task_get_result(view: &TaskView) -> Value {
    let mut object = task_wire_fields(view);
    object.insert("resultType".to_owned(), json!("complete"));
    if let Some(result) = &view.result {
        object.insert("result".to_owned(), result.clone());
    }
    Value::Object(object)
}

/// Acknowledge a `tasks/cancel` request.
#[must_use]
pub(crate) fn task_cancel_ack() -> Value {
    json!({"resultType": "complete"})
}

fn task_wire_fields(view: &TaskView) -> Map<String, Value> {
    let mut object = Map::new();
    object.insert("taskId".to_owned(), json!(view.task_id));
    object.insert("status".to_owned(), json!(view.status.as_str()));
    object.insert("createdAt".to_owned(), json!(view.created_at));
    object.insert("lastUpdatedAt".to_owned(), json!(view.last_updated_at));
    object.insert("ttlMs".to_owned(), json!(view.ttl_ms));
    object.insert("pollIntervalMs".to_owned(), json!(view.poll_interval_ms));
    if let Some(message) = view.status_message.as_deref()
        && !message.is_empty()
    {
        object.insert("statusMessage".to_owned(), json!(message));
    }
    object
}

fn job_status(job: &Value) -> &str {
    job.get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
}

fn job_timestamp<'a>(job: &'a Value, field: &str) -> Option<&'a str> {
    job.pointer(&format!("/timings/{field}"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

fn task_status_message(job: &Value, status: TaskStatus) -> Option<String> {
    for pointer in ["/error/message", "/result/error/message"] {
        if let Some(message) = job.pointer(pointer).and_then(Value::as_str)
            && !message.is_empty()
        {
            return Some(message.to_owned());
        }
    }
    if status == TaskStatus::Working
        && job.get("cancel_requested").and_then(Value::as_bool) == Some(true)
    {
        return Some("cancel requested".to_owned());
    }
    None
}

/// A task expires only once its job is terminal and `finished_at + ttl_ms` has passed.
/// Working tasks never expire; a terminal job without `finished_at` does not expire either.
#[must_use]
pub(crate) fn is_task_expired(record: &TaskRecord, job: &Value, now_ms: i64) -> bool {
    if TaskStatus::from_job_status(job_status(job)) == TaskStatus::Working {
        return false;
    }
    let Some(finished_ms) = job_timestamp(job, "finished_at").and_then(parse_timestamp_ms) else {
        return false;
    };
    let ttl_ms = i64::try_from(record.ttl_ms).unwrap_or(i64::MAX);
    now_ms >= finished_ms.saturating_add(ttl_ms)
}

/// True when `value` is 36 bytes with dashes at 8/13/18/23 and hex digits elsewhere.
#[must_use]
pub(crate) fn is_uuid_shaped(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(index, &byte)| {
        if matches!(index, 8 | 13 | 18 | 23) {
            byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    })
}

/// Render a successful tool value as a `CallToolResult` (identical to the synchronous path).
#[must_use]
pub(crate) fn tool_ok(value: &Value) -> Value {
    let text = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": value,
        "isError": false
    })
}

/// Render an adapter error as a failed `CallToolResult` (identical to the synchronous path).
#[must_use]
pub(crate) fn tool_error(error: &AdapterError) -> Value {
    let body = error.to_json();
    let text = serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": body,
        "isError": true
    })
}

/// Embed a reconstructed task result in a `tasks/get` response, when there is one.
#[must_use]
pub(crate) fn embedded_result(result: tools::TaskResult) -> Option<Value> {
    match result {
        tools::TaskResult::Success(value) => Some(tool_ok(&value)),
        tools::TaskResult::Error(error) => Some(tool_error(&error)),
        tools::TaskResult::Cancelled => None,
    }
}

/// Build a raw JSON-RPC error object with no `data` member.
#[must_use]
pub(crate) fn rpc_error_raw(id: &Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message.into()}
    })
}

/// `-32601` with the method name as the message and no data.
#[must_use]
pub(crate) fn method_not_found_error(id: &Value, method: &str) -> Value {
    rpc_error_raw(id, -32_601, method)
}

/// `-32602` with the fixed message `task not found` and no data.
#[must_use]
pub(crate) fn task_not_found_error(id: &Value) -> Value {
    rpc_error_raw(id, -32_602, "task not found")
}

/// `-32021` when the client did not negotiate the tasks extension.
#[must_use]
pub(crate) fn missing_client_capability_error(id: &Value) -> Value {
    let mut extensions = Map::new();
    extensions.insert(TASK_EXTENSION.to_owned(), json!({}));
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32_021,
            "message": "Missing required client capability",
            "data": {"requiredCapabilities": {"extensions": extensions}}
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(created_at: &str, ttl_ms: u64) -> TaskRecord {
        TaskRecord {
            task_id: "123e4567-e89b-12d3-a456-426614174000".to_owned(),
            tenant: "local".to_owned(),
            tool: "run_test".to_owned(),
            created_at: created_at.to_owned(),
            ttl_ms,
            snapshot: None,
        }
    }

    #[test]
    fn timestamp_format_and_parse_round_trip() {
        let cases = [
            (0_i64, "1970-01-01T00:00:00Z"),
            (1_704_067_200_000, "2024-01-01T00:00:00Z"),
            (1_797_501_600_000, "2026-12-17T10:00:00Z"),
            (-1_000, "1969-12-31T23:59:59Z"),
        ];
        for (millis, expected) in cases {
            assert_eq!(format_timestamp(millis), expected);
            assert_eq!(parse_timestamp_ms(expected), Some(millis));
            assert_eq!(parse_timestamp_ms(&format_timestamp(millis)), Some(millis));
        }
        assert!(parse_timestamp_ms("2024-02-29T00:00:00Z").is_some());
        for invalid in [
            "",
            "2024-01-01T00:00:00",
            "2024-01-01 00:00:00Z",
            "2024-13-01T00:00:00Z",
            "2024-02-30T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:00:60Z",
            "2024-01-01T00:00:0xZ",
            "2024/01/01T00:00:00Z",
        ] {
            assert!(parse_timestamp_ms(invalid).is_none(), "{invalid}");
        }
    }

    #[test]
    fn latest_timestamp_picks_the_maximum_parseable_value() {
        let latest = latest_timestamp(&[
            "",
            "2026-12-17T10:00:00Z",
            "2026-12-17T09:59:59Z",
            "not-a-timestamp",
            "2026-12-17T10:00:05Z",
        ]);
        assert_eq!(latest.as_deref(), Some("2026-12-17T10:00:05Z"));
        assert_eq!(latest_timestamp(&["", "nope"]), None);
        assert_eq!(latest_timestamp(&[]), None);
    }

    #[test]
    fn uuid_shape_checks_length_dashes_and_hex() {
        assert!(is_uuid_shaped("123e4567-e89b-12d3-a456-426614174000"));
        assert!(is_uuid_shaped("123E4567-E89B-12D3-A456-426614174000"));
        assert!(!is_uuid_shaped(""));
        assert!(!is_uuid_shaped("123e4567-e89b-12d3-a456-42661417400"));
        assert!(!is_uuid_shaped("123e4567-e89b-12d3-a456-4266141740000"));
        assert!(!is_uuid_shaped("123e4567_e89b-12d3-a456-426614174000"));
        assert!(!is_uuid_shaped("123e4567-e89b-12d3-a456-42661417400g"));
        assert!(!is_uuid_shaped("job-123e4567-e89b-12d3-a456-426614"));
    }

    #[test]
    fn job_status_maps_to_coarse_task_status() {
        for status in ["queued", "running", "unknown", ""] {
            assert_eq!(
                TaskStatus::from_job_status(status),
                TaskStatus::Working,
                "{status}"
            );
        }
        for status in ["succeeded", "failed", "unsupported", "timed_out"] {
            assert_eq!(
                TaskStatus::from_job_status(status),
                TaskStatus::Completed,
                "{status}"
            );
        }
        assert_eq!(
            TaskStatus::from_job_status("cancelled"),
            TaskStatus::Cancelled
        );
        assert_eq!(TaskStatus::Working.as_str(), "working");
        assert_eq!(TaskStatus::Completed.as_str(), "completed");
        assert_eq!(TaskStatus::Cancelled.as_str(), "cancelled");
    }

    #[test]
    fn expiry_requires_terminal_job_and_elapsed_ttl() {
        let record = record("2026-12-17T10:00:00Z", 60_000);
        let finished_ms = parse_timestamp_ms("2026-12-17T10:05:00Z").expect("timestamp");
        let working = json!({
            "status": "running",
            "timings": {"queued_at": "2026-12-17T10:00:00Z"}
        });
        assert!(!is_task_expired(
            &record,
            &working,
            finished_ms + 10_000_000
        ));
        let completed = json!({
            "status": "succeeded",
            "timings": {
                "queued_at": "2026-12-17T10:00:00Z",
                "started_at": "2026-12-17T10:00:01Z",
                "finished_at": "2026-12-17T10:05:00Z"
            }
        });
        assert!(!is_task_expired(&record, &completed, finished_ms - 1));
        assert!(is_task_expired(&record, &completed, finished_ms + 60_000));
        assert!(is_task_expired(&record, &completed, finished_ms + 60_001));
        let cancelled = json!({
            "status": "cancelled",
            "timings": {"finished_at": "2026-12-17T10:05:00Z"}
        });
        assert!(is_task_expired(&record, &cancelled, finished_ms + 60_000));
        let no_finish = json!({
            "status": "failed",
            "timings": {"queued_at": "2026-12-17T10:00:00Z"}
        });
        assert!(!is_task_expired(
            &record,
            &no_finish,
            finished_ms + 10_000_000
        ));
    }

    #[test]
    fn task_view_uses_job_timings_and_record_fallbacks() {
        let record = record("2026-12-17T09:59:00Z", 604_800_000);
        let job = json!({
            "status": "running",
            "timings": {
                "queued_at": "2026-12-17T10:00:00Z",
                "started_at": "2026-12-17T10:00:05Z"
            }
        });
        let view = build_task_view(&record, &job, 2_000, None);
        assert_eq!(view.task_id, record.task_id);
        assert_eq!(view.status, TaskStatus::Working);
        assert_eq!(view.status_message, None);
        assert_eq!(view.created_at, "2026-12-17T10:00:00Z");
        assert_eq!(view.last_updated_at, "2026-12-17T10:00:05Z");
        assert_eq!(view.ttl_ms, 604_800_000);
        assert_eq!(view.poll_interval_ms, 2_000);
        assert_eq!(view.result, None);

        let create = create_task_result(&view);
        assert_eq!(create["resultType"], "task");
        assert_eq!(create["status"], "working");
        assert_eq!(create["taskId"], record.task_id);
        assert_eq!(create["createdAt"], "2026-12-17T10:00:00Z");
        assert_eq!(create["lastUpdatedAt"], "2026-12-17T10:00:05Z");
        assert_eq!(create["ttlMs"], 604_800_000);
        assert_eq!(create["pollIntervalMs"], 2_000);
        assert!(create.get("result").is_none());
        assert!(create.get("statusMessage").is_none());

        let get = task_get_result(&view);
        assert_eq!(get["resultType"], "complete");
        assert_eq!(get["status"], "working");
        assert!(get.get("result").is_none());

        let without_queued = json!({"status": "queued"});
        let fallback = build_task_view(&record, &without_queued, 10, None);
        assert_eq!(fallback.created_at, "2026-12-17T09:59:00Z");
        assert_eq!(fallback.last_updated_at, "2026-12-17T09:59:00Z");
    }

    #[test]
    fn task_get_result_embeds_result_only_when_present() {
        let record = record("2026-12-17T10:00:00Z", 60_000);
        let job = json!({
            "status": "succeeded",
            "timings": {
                "queued_at": "2026-12-17T10:00:00Z",
                "finished_at": "2026-12-17T10:00:09Z"
            }
        });
        let payload = tool_ok(&json!({"id": "job-1", "status": "succeeded"}));
        let view = build_task_view(&record, &job, 10, Some(payload.clone()));
        assert_eq!(view.status, TaskStatus::Completed);
        assert_eq!(view.last_updated_at, "2026-12-17T10:00:09Z");
        let get = task_get_result(&view);
        assert_eq!(get["status"], "completed");
        assert_eq!(get["result"], payload);

        let cancelled_job = json!({
            "status": "cancelled",
            "timings": {"queued_at": "2026-12-17T10:00:00Z"}
        });
        let cancelled = build_task_view(&record, &cancelled_job, 10, None);
        let get_cancelled = task_get_result(&cancelled);
        assert_eq!(get_cancelled["status"], "cancelled");
        assert!(get_cancelled.get("result").is_none());
    }

    #[test]
    fn status_message_prefers_job_error_then_cancel_requested() {
        let record = record("2026-12-17T10:00:00Z", 60_000);
        let failed = json!({
            "status": "failed",
            "error": {"message": "tests failed"},
            "result": {"error": {"message": "inner"}}
        });
        assert_eq!(
            build_task_view(&record, &failed, 10, None)
                .status_message
                .as_deref(),
            Some("tests failed")
        );
        let result_error = json!({
            "status": "failed",
            "result": {"error": {"message": "inner"}}
        });
        assert_eq!(
            build_task_view(&record, &result_error, 10, None)
                .status_message
                .as_deref(),
            Some("inner")
        );
        let cancelling = json!({
            "status": "running",
            "cancel_requested": true,
            "timings": {"queued_at": "2026-12-17T10:00:00Z"}
        });
        assert_eq!(
            build_task_view(&record, &cancelling, 10, None)
                .status_message
                .as_deref(),
            Some("cancel requested")
        );
        let done_cancel_requested = json!({
            "status": "succeeded",
            "cancel_requested": true
        });
        assert_eq!(
            build_task_view(&record, &done_cancel_requested, 10, None).status_message,
            None
        );
    }

    #[test]
    fn error_builders_have_the_contract_shapes() {
        let id = json!(7);
        assert_eq!(
            method_not_found_error(&id, "tasks/get"),
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "error": {"code": -32601, "message": "tasks/get"}
            })
        );
        assert_eq!(
            task_not_found_error(&id),
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "error": {"code": -32602, "message": "task not found"}
            })
        );
        assert_eq!(
            missing_client_capability_error(&id),
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "error": {
                    "code": -32021,
                    "message": "Missing required client capability",
                    "data": {
                        "requiredCapabilities": {
                            "extensions": {"io.modelcontextprotocol/tasks": {}}
                        }
                    }
                }
            })
        );
        assert_eq!(task_cancel_ack(), json!({"resultType": "complete"}));
    }
}
