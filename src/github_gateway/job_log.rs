//! `actions_job_logs`: one Actions job's log as bounded, redacted text.
//!
//! The log is streamed and scanned line by line, so a pattern is matched against the whole log
//! while only the newest selected lines are held in memory. Every line is redacted before the
//! pattern sees it: a caller cannot use a pattern to probe for a credential.

use std::collections::VecDeque;
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};
use serde_json::{Value, json};

use super::{Api, GithubRequest, bad, clip_text, download_failed, need, required_text};
use crate::error::AppError;

const DEFAULT_TAIL_LINES: u32 = 200;
const MAX_TAIL_LINES: u32 = 2_000;
const MAX_CONTEXT_LINES: u32 = 20;
const DEFAULT_LOG_TEXT_BYTES: usize = 64 * 1024;
const MAX_LOG_TEXT_BYTES: usize = 512 * 1024;
const MAX_PATTERN_BYTES: usize = 256;
/// Most log bytes read from GitHub; `scan_truncated` reports a longer log.
const MAX_SCAN_BYTES: usize = 128 * 1024 * 1024;
/// Most bytes of one raw line kept for matching.
const MAX_RAW_LINE_BYTES: usize = 64 * 1024;
/// Most bytes of one line returned.
const MAX_LINE_BYTES: usize = 2_000;
/// Most lines removed after a private-key header (an 8192-bit RSA key is about 100).
const MAX_KEY_LINES: usize = 120;
const REDACTED: &str = "[redacted]";

/// Check the fields only this operation takes.
pub(super) fn validate(req: &GithubRequest) -> Result<(), AppError> {
    if req.job_id.is_none() {
        return Err(bad("job_id is required and must be >= 1".to_owned()));
    }
    if let Some(lines) = req.tail_lines
        && !(1..=MAX_TAIL_LINES).contains(&lines)
    {
        return Err(bad(format!("tail_lines must be 1..={MAX_TAIL_LINES}")));
    }
    if let Some(lines) = req.context_lines
        && lines > MAX_CONTEXT_LINES
    {
        return Err(bad(format!(
            "context_lines must be 0..={MAX_CONTEXT_LINES}"
        )));
    }
    if max_text_bytes(req) > MAX_LOG_TEXT_BYTES {
        return Err(bad(format!(
            "max_bytes must be 1..={MAX_LOG_TEXT_BYTES} for actions_job_logs"
        )));
    }
    if req.pattern.is_none()
        && (req.regex.is_some() || req.ignore_case.is_some() || req.context_lines.is_some())
    {
        return Err(bad(
            "regex, ignore_case and context_lines need a pattern".to_owned()
        ));
    }
    compile(req).map(|_| ())
}

fn max_text_bytes(req: &GithubRequest) -> usize {
    req.max_bytes.map_or(DEFAULT_LOG_TEXT_BYTES, |value| {
        usize::try_from(value).unwrap_or(usize::MAX)
    })
}

fn compile(req: &GithubRequest) -> Result<Option<Regex>, AppError> {
    let Some(pattern) = req.pattern.as_deref() else {
        return Ok(None);
    };
    required_text("pattern", Some(pattern), MAX_PATTERN_BYTES)?;
    let source = if req.regex == Some(true) {
        pattern.to_owned()
    } else {
        regex::escape(pattern)
    };
    RegexBuilder::new(&source)
        .case_insensitive(req.ignore_case == Some(true))
        .size_limit(1024 * 1024)
        .build()
        .map(Some)
        .map_err(|error| {
            bad(format!(
                "pattern is not a valid regular expression: {error}"
            ))
        })
}

/// Read, redact and select one job's log.
pub(super) async fn document(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    let job_id = need(req.job_id, "job_id")?;
    let what = "job log";
    let mut response = api
        .open_download(
            &format!("/repos/{repo}/actions/jobs/{job_id}/logs"),
            what,
            None,
        )
        .await?;
    let mut lines = LineSplitter::default();
    let mut selection = Selection::new(req, compile(req)?);
    let mut redactor = Redactor::new(api.token);
    let mut scanned = 0usize;
    let mut scan_truncated = false;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| download_failed(what, &err))?
    {
        let room = MAX_SCAN_BYTES - scanned;
        let part = &chunk[..chunk.len().min(room)];
        scanned += part.len();
        lines.push(part, |line| selection.take(&redactor.clean(line)));
        if part.len() < chunk.len() {
            scan_truncated = true;
            break;
        }
    }
    lines.finish(|line| selection.take(&redactor.clean(line)));
    let mut document = selection.into_document();
    if let Value::Object(object) = &mut document {
        object.insert("repo".to_owned(), json!(repo));
        object.insert("job_id".to_owned(), json!(job_id));
        object.insert("scanned_bytes".to_owned(), json!(scanned));
        object.insert("scan_truncated".to_owned(), json!(scan_truncated));
        object.insert("redactions".to_owned(), json!(redactor.count));
        object.insert("clipped_lines".to_owned(), json!(lines.clipped));
    }
    Ok(document)
}

/// Splits a byte stream into lines, keeping at most [`MAX_RAW_LINE_BYTES`] of each.
#[derive(Default)]
struct LineSplitter {
    pending: Vec<u8>,
    overflowed: bool,
    clipped: usize,
}

impl LineSplitter {
    fn push(&mut self, bytes: &[u8], mut emit: impl FnMut(&str)) {
        for part in bytes.split_inclusive(|byte| *byte == b'\n') {
            let (content, ended) = part
                .strip_suffix(b"\n")
                .map_or((part, false), |content| (content, true));
            let room = MAX_RAW_LINE_BYTES - self.pending.len();
            self.pending
                .extend_from_slice(&content[..content.len().min(room)]);
            self.overflowed |= content.len() > room;
            if ended {
                self.flush(&mut emit);
            }
        }
    }

    fn finish(&mut self, mut emit: impl FnMut(&str)) {
        if !self.pending.is_empty() {
            self.flush(&mut emit);
        }
    }

    fn flush(&mut self, emit: &mut impl FnMut(&str)) {
        if self.overflowed {
            self.clipped += 1;
        }
        emit(&String::from_utf8_lossy(&self.pending));
        self.pending.clear();
        self.overflowed = false;
    }
}

struct Line {
    number: u64,
    matched: bool,
    shortened: bool,
    text: String,
}

/// The newest selected lines within the line and byte bounds.
struct Selection {
    pattern: Option<Regex>,
    context: usize,
    max_lines: usize,
    max_bytes: usize,
    before: VecDeque<Line>,
    after: usize,
    kept: VecDeque<Line>,
    kept_bytes: usize,
    selected: u64,
    matches: u64,
    total: u64,
}

impl Selection {
    fn new(req: &GithubRequest, pattern: Option<Regex>) -> Self {
        let lines = |value: u32| usize::try_from(value).unwrap_or(usize::MAX);
        Self {
            pattern,
            context: lines(req.context_lines.unwrap_or(0)),
            max_lines: lines(req.tail_lines.unwrap_or(DEFAULT_TAIL_LINES)),
            max_bytes: max_text_bytes(req),
            before: VecDeque::new(),
            after: 0,
            kept: VecDeque::new(),
            kept_bytes: 0,
            selected: 0,
            matches: 0,
            total: 0,
        }
    }

    fn take(&mut self, text: &str) {
        self.total += 1;
        let matched = self
            .pattern
            .as_ref()
            .is_some_and(|pattern| pattern.is_match(text));
        let (text, shortened) = clip_text(text, MAX_LINE_BYTES);
        let line = Line {
            number: self.total,
            matched,
            shortened,
            text: if shortened {
                format!("{text}…")
            } else {
                text
            },
        };
        if self.pattern.is_none() {
            self.keep(line);
        } else if matched {
            self.matches += 1;
            while let Some(context) = self.before.pop_front() {
                self.keep(context);
            }
            self.keep(line);
            self.after = self.context;
        } else if self.after > 0 {
            self.after -= 1;
            self.keep(line);
        } else if self.context > 0 {
            if self.before.len() == self.context {
                self.before.pop_front();
            }
            self.before.push_back(line);
        }
    }

    fn keep(&mut self, line: Line) {
        self.selected += 1;
        self.kept_bytes += rendered_len(&line);
        self.kept.push_back(line);
        while self.kept.len() > self.max_lines || self.kept_bytes > self.max_bytes {
            let Some(dropped) = self.kept.pop_front() else {
                break;
            };
            self.kept_bytes -= rendered_len(&dropped);
        }
    }

    fn into_document(self) -> Value {
        let returned = u64::try_from(self.kept.len()).unwrap_or(u64::MAX);
        let mut content = String::with_capacity(self.kept_bytes);
        for line in &self.kept {
            content.push_str(&line.number.to_string());
            content.push(if line.matched || self.pattern.is_none() {
                ':'
            } else {
                '-'
            });
            content.push_str(&line.text);
            content.push('\n');
        }
        let omitted = self.selected - returned;
        json!({
            "content": content,
            "encoding": "utf-8",
            "total_lines": self.total,
            "matches": self.pattern.as_ref().map(|_| self.matches),
            "selected_lines": self.selected,
            "returned_lines": returned,
            "omitted_lines": omitted,
            "shortened_lines": self.kept.iter().filter(|line| line.shortened).count(),
            "truncated": omitted > 0,
        })
    }
}

/// Bytes of `line` in the document: the number, a separator, the text and a newline.
fn rendered_len(line: &Line) -> usize {
    let digits = line
        .number
        .checked_ilog10()
        .map_or(1, |digits| usize::try_from(digits + 1).unwrap_or(1));
    digits + 1 + line.text.len() + 1
}

/// Removes terminal escapes, the runner's timestamps and credentials.
///
/// GitHub already masks the secrets a workflow registered. This covers what it does not know:
/// tokens a command printed itself. Known shapes only; an unlabelled random string passes.
struct Redactor {
    own_token: String,
    /// Lines of a private-key block still to remove. Bounded, so a log that only mentions a key
    /// header does not lose everything after it.
    key_lines_left: usize,
    count: usize,
}

static ESCAPES: LazyLock<Regex> = LazyLock::new(|| static_regex(r"\x1b\[[0-9;?]*[ -/]*[@-~]"));
static TIMESTAMP: LazyLock<Regex> =
    LazyLock::new(|| static_regex(r"^\x{feff}?\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z ?"));
static KEY_BEGIN: LazyLock<Regex> =
    LazyLock::new(|| static_regex(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY"));
static KEY_END: LazyLock<Regex> = LazyLock::new(|| static_regex(r"-----END [A-Z0-9 ]*PRIVATE KEY"));
/// Group 1, when present, is the label that stays readable.
static CREDENTIALS: LazyLock<Regex> = LazyLock::new(|| {
    static_regex(concat!(
        r"(?i:(authorization['\x22]?\s*[:=]\s*['\x22]?(?:basic|bearer|token)\s+))[^\s'\x22]+",
        r"|(?i:(bearer\s+))[A-Za-z0-9._~+/-]{20,}=*",
        // An installation token can be `ghs_<app id>_<JWT>`, with dots and dashes.
        r"|\bgh[pousr]_[A-Za-z0-9_.-]{15,}[A-Za-z0-9_-]",
        r"|\bgithub_pat_[A-Za-z0-9_]{20,}",
        r"|\bnpm_[A-Za-z0-9]{30,}",
        r"|\bsk-[A-Za-z0-9_-]{20,}",
        r"|\bxox[abprs]-[A-Za-z0-9-]{10,}",
        r"|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
        r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+",
        r"|(://[^/\s:@]*:)[^/\s@]+@",
    ))
});

fn static_regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static log pattern")
}

impl Redactor {
    fn new(own_token: &str) -> Self {
        Self {
            own_token: own_token.to_owned(),
            key_lines_left: 0,
            count: 0,
        }
    }

    fn clean(&mut self, line: &str) -> String {
        let line = line.trim_end_matches('\r');
        let line = TIMESTAMP.replace(line, "");
        let line = ESCAPES.replace_all(&line, "");
        if KEY_BEGIN.is_match(&line) {
            self.count += 1;
            self.key_lines_left = MAX_KEY_LINES;
        }
        if self.key_lines_left > 0 {
            self.key_lines_left = if KEY_END.is_match(&line) {
                0
            } else {
                self.key_lines_left - 1
            };
            return REDACTED.to_owned();
        }
        let mut found = 0usize;
        // The exact token goes first: a pattern that removed only a part of it would hide the rest
        // from this comparison.
        let line = if !self.own_token.is_empty() && line.contains(&self.own_token) {
            found += 1;
            line.replace(&self.own_token, REDACTED)
        } else {
            line.into_owned()
        };
        let cleaned = CREDENTIALS
            .replace_all(&line, |captures: &regex::Captures<'_>| {
                found += usize::from(!captures[0].contains(REDACTED));
                let label = captures
                    .iter()
                    .skip(1)
                    .flatten()
                    .next()
                    .map_or("", |label| label.as_str());
                let suffix = if label.starts_with("://") { "@" } else { "" };
                format!("{label}{REDACTED}{suffix}")
            })
            .into_owned();
        self.count += found;
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(extra: &Value) -> GithubRequest {
        let mut value = json!({"op": "actions_job_logs", "repo": "o/r", "job_id": 7});
        for (key, field) in extra.as_object().expect("object") {
            value[key] = field.clone();
        }
        serde_json::from_value(value).expect("request parses")
    }

    fn select(log: &str, extra: &Value) -> Value {
        let req = request(extra);
        req.validate().expect("valid request");
        let mut lines = LineSplitter::default();
        let mut selection = Selection::new(&req, compile(&req).expect("pattern"));
        // Odd chunk sizes: a line must survive being split anywhere.
        for chunk in log.as_bytes().chunks(7) {
            lines.push(chunk, |line| selection.take(line));
        }
        lines.finish(|line| selection.take(line));
        selection.into_document()
    }

    #[test]
    fn the_tail_keeps_the_newest_lines_and_counts_the_rest() {
        let document = select("a\nb\nc\nd", &json!({"tail_lines": 2}));
        assert_eq!(document["content"], "3:c\n4:d\n");
        assert_eq!(document["total_lines"], 4);
        assert_eq!(document["omitted_lines"], 2);
        assert_eq!(document["truncated"], true);
        assert_eq!(document["matches"], Value::Null);
        let whole = select("a\nb\n", &json!({}));
        assert_eq!(whole["content"], "1:a\n2:b\n");
        assert_eq!(whole["truncated"], false);
    }

    #[test]
    fn a_pattern_searches_the_whole_log_with_context() {
        let log = "x\nerror: one\ny\nz\nw\nerror: two\n";
        let document = select(log, &json!({"pattern": "error:", "context_lines": 1}));
        assert_eq!(
            document["content"],
            "1-x\n2:error: one\n3-y\n5-w\n6:error: two\n"
        );
        assert_eq!(document["matches"], 2);
        assert_eq!(document["truncated"], false);
        let newest = select(log, &json!({"pattern": "error:", "tail_lines": 1}));
        assert_eq!(newest["content"], "6:error: two\n");
        assert_eq!(newest["matches"], 2);
        assert_eq!(newest["omitted_lines"], 1);
        let none = select(log, &json!({"pattern": "absent"}));
        assert_eq!(none["content"], "");
        assert_eq!(none["matches"], 0);
        assert_eq!(none["truncated"], false);
    }

    #[test]
    fn a_pattern_is_literal_unless_regex_is_set() {
        let log = "a.c\nabc\nABC\n";
        assert_eq!(
            select(log, &json!({"pattern": "a.c"}))["content"],
            "1:a.c\n"
        );
        assert_eq!(
            select(log, &json!({"pattern": "a.c", "regex": true}))["content"],
            "1:a.c\n2:abc\n"
        );
        assert_eq!(
            select(log, &json!({"pattern": "abc", "ignore_case": true}))["content"],
            "2:abc\n3:ABC\n"
        );
    }

    #[test]
    fn the_byte_bound_drops_the_oldest_lines() {
        let document = select("aaaa\nbbbb\ncccc\n", &json!({"max_bytes": 14}));
        assert_eq!(document["content"], "2:bbbb\n3:cccc\n");
        assert_eq!(document["omitted_lines"], 1);
        let long = select(&"y".repeat(5_000), &json!({}));
        assert_eq!(long["shortened_lines"], 1);
        assert!(
            long["content"]
                .as_str()
                .is_some_and(|text| text.len() < 2_100)
        );
    }

    #[test]
    fn an_endless_line_is_clipped_in_memory() {
        let mut lines = LineSplitter::default();
        let mut seen = Vec::new();
        let chunk = vec![b'x'; MAX_RAW_LINE_BYTES];
        for _ in 0..3 {
            lines.push(&chunk, |line| seen.push(line.len()));
        }
        assert!(lines.pending.len() <= MAX_RAW_LINE_BYTES);
        lines.push(b"\nnext\n", |line| seen.push(line.len()));
        assert_eq!(seen, [MAX_RAW_LINE_BYTES, 4]);
        assert_eq!(lines.clipped, 1);
    }

    #[test]
    fn runner_noise_and_credentials_are_removed() {
        let mut redactor = Redactor::new("own-installation-token");
        let mut clean = |line: &str| redactor.clean(line);
        assert_eq!(
            clean("\u{feff}2026-12-30T10:00:00.1234567Z \u{1b}[31merror\u{1b}[0m: x\r"),
            "error: x"
        );
        let filler = "a1B2".repeat(10);
        for (line, expected) in [
            (
                format!("token ghs_{filler} end"),
                "token [redacted] end".to_owned(),
            ),
            (format!("github_pat_{filler}"), REDACTED.to_owned()),
            (
                format!("curl -H 'Authorization: Bearer {filler}'"),
                "curl -H 'Authorization: Bearer [redacted]'".to_owned(),
            ),
            (
                "authorization: basic Zm9vOmJhcg==".to_owned(),
                "authorization: basic [redacted]".to_owned(),
            ),
            (
                "postgres://user:hunter2@db.example.com/app".to_owned(),
                "postgres://user:[redacted]@db.example.com/app".to_owned(),
            ),
            (
                "x own-installation-token y".to_owned(),
                "x [redacted] y".to_owned(),
            ),
            (
                "error at https://example.test:443/a@b".to_owned(),
                "error at https://example.test:443/a@b".to_owned(),
            ),
        ] {
            assert_eq!(clean(&line), expected);
        }
        assert_eq!(redactor.count, 6);
    }

    #[test]
    fn a_dotted_installation_token_is_removed_whole() {
        // `ghs_<app id>_<header>.<payload>.<signature>`, built here so it is no credential.
        let parts = ["hEad-1".repeat(6), "pAy_2".repeat(20), "sIg-3".repeat(12)];
        let token = format!("ghs_12345_eyJ{}.{}.{}", parts[0], parts[1], parts[2]);
        let leaks = |text: &str| {
            ["hEad", "pAy", "sIg"]
                .iter()
                .any(|part| text.contains(part))
        };
        for own in [token.as_str(), "another-token", ""] {
            for (line, expected) in [
                (format!("use {token}."), "use [redacted]."),
                (format!("x={token} y"), "x=[redacted] y"),
                (
                    format!("Authorization: Bearer {token}"),
                    "Authorization: Bearer [redacted]",
                ),
                (
                    format!("https://x-access-token:{token}@github.com/o/r"),
                    "https://x-access-token:[redacted]@github.com/o/r",
                ),
            ] {
                let mut redactor = Redactor::new(own);
                assert_eq!(redactor.clean(&line), expected);
                assert_eq!(redactor.count, 1, "{expected}");
            }

            // Split between any two chunks, and with the line selected by a tail.
            let log = format!("before\nuse {token} now\nafter\n");
            for size in 1..log.len() {
                let req = request(&json!({"tail_lines": 2}));
                let mut redactor = Redactor::new(own);
                let mut lines = LineSplitter::default();
                let mut selection = Selection::new(&req, None);
                for chunk in log.as_bytes().chunks(size) {
                    lines.push(chunk, |line| selection.take(&redactor.clean(line)));
                }
                lines.finish(|line| selection.take(&redactor.clean(line)));
                assert_eq!(
                    selection.into_document()["content"],
                    "2:use [redacted] now\n3:after\n"
                );
            }

            // Cut by the bound on a returned line, and by the bound on a raw line.
            for bound in [MAX_LINE_BYTES, MAX_RAW_LINE_BYTES] {
                for kept in [20, 47, 60, 150, token.len()] {
                    let line = format!("{} {token} end", "x".repeat(bound - kept - 1));
                    let mut redactor = Redactor::new(own);
                    let mut lines = LineSplitter::default();
                    let mut seen = Vec::new();
                    lines.push(line.as_bytes(), |line| seen.push(redactor.clean(line)));
                    lines.finish(|line| seen.push(redactor.clean(line)));
                    assert_eq!(seen.len(), 1);
                    assert!(!leaks(&seen[0]), "{bound} {kept}");
                }
            }
        }
    }

    #[test]
    fn a_private_key_block_is_removed_whole() {
        let mut redactor = Redactor::new("");
        let kind = "PRIVATE KEY-----";
        let begin = format!("-----BEGIN RSA {kind}");
        let end = format!("-----END RSA {kind}");
        let cleaned: Vec<String> = [begin.as_str(), "bm90IGEga2V5", end.as_str(), "after"]
            .into_iter()
            .map(|line| redactor.clean(line))
            .collect();
        assert_eq!(cleaned, [REDACTED, REDACTED, REDACTED, "after"]);
        assert_eq!(redactor.count, 1);
        // A header without an end does not swallow the rest of the log.
        assert_eq!(redactor.clean(&begin), REDACTED);
        let removed = (0..500)
            .filter(|_| redactor.clean("line") == REDACTED)
            .count();
        assert_eq!(removed, MAX_KEY_LINES - 1);
    }

    #[test]
    fn out_of_bound_and_pointless_options_are_refused() {
        for (extra, expected) in [
            (json!({"tail_lines": 0}), "tail_lines"),
            (json!({"tail_lines": 2001}), "tail_lines"),
            (
                json!({"pattern": "x", "context_lines": 21}),
                "context_lines",
            ),
            (json!({"max_bytes": 524_289}), "max_bytes"),
            (json!({"context_lines": 2}), "need a pattern"),
            (json!({"regex": true}), "need a pattern"),
            (json!({"pattern": "(", "regex": true}), "regular expression"),
            (json!({"pattern": ""}), "pattern"),
            (json!({"job_id": 0}), "job_id"),
        ] {
            match request(&extra).validate() {
                Err(AppError::BadRequest(message)) => {
                    assert!(message.contains(expected), "{extra}: {message}");
                }
                other => panic!("{extra} must be refused, got {other:?}"),
            }
        }
    }
}
