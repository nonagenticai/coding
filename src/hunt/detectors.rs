//! Deterministic line-based bug-hunter detectors per toolchain profile.
//!
//! No model, network or execution is involved: each detector is a fixed regular expression
//! evaluated over the non-comment prefix of each line of files matching its profile. Findings
//! carry the rule id, severity, category, file, 1-based line/column and a bounded evidence line.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::intelligence::truncate;

/// The explicit profiles a hunt request may name.
pub const PROFILES: &[&str] = &["rust", "python", "js", "go", "c", "java", "csharp"];

/// One detected finding before cross-file normalization and fingerprinting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detected {
    /// Stable detector rule id.
    pub rule_id: &'static str,
    /// `info`, `low`, `medium`, `high` or `critical`.
    pub severity: &'static str,
    /// Finding category.
    pub category: &'static str,
    /// Fixed human message.
    pub message: &'static str,
    /// 1-based line.
    pub line: u32,
    /// 1-based byte column of the match.
    pub column: u32,
    /// Bounded trimmed source line.
    pub evidence: String,
}

struct Detector {
    rule_id: &'static str,
    severity: &'static str,
    category: &'static str,
    message: &'static str,
    regex: Regex,
}

impl Detector {
    fn new(
        rule_id: &'static str,
        severity: &'static str,
        category: &'static str,
        message: &'static str,
        pattern: &str,
    ) -> Self {
        Self {
            rule_id,
            severity,
            category,
            message,
            regex: Regex::new(pattern).expect("hunt detector regex compiles"),
        }
    }
}

static DETECTORS: LazyLock<BTreeMap<&'static str, Vec<Detector>>> = LazyLock::new(build_detectors);

#[allow(clippy::too_many_lines)] // reason: one closed per-profile detector table.
fn build_detectors() -> BTreeMap<&'static str, Vec<Detector>> {
    let mut map: BTreeMap<&'static str, Vec<Detector>> = BTreeMap::new();
    let common = || {
        vec![Detector::new(
            "common.todo_marker",
            "low",
            "maintainability",
            "unresolved work marker (TODO/FIXME/HACK/XXX)",
            r"\b(?:TODO|FIXME|HACK|XXX)\b",
        )]
    };
    let mut with_common = |profile: &'static str, rules: Vec<Detector>| {
        let mut all = common();
        all.extend(rules);
        map.insert(profile, all);
    };
    with_common(
        "rust",
        vec![
            Detector::new(
                "rust.unwrap",
                "medium",
                "reliability",
                "unwrap() can panic on None/Err",
                r"\.\s*unwrap\s*\(",
            ),
            Detector::new(
                "rust.expect",
                "low",
                "reliability",
                "expect() panics with the given message",
                r"\.\s*expect\s*\(",
            ),
            Detector::new(
                "rust.todo_macro",
                "medium",
                "completeness",
                "todo!/unimplemented! leaves a runtime panic",
                r"\b(?:todo|unimplemented)!\s*\(",
            ),
            Detector::new(
                "rust.panic_macro",
                "medium",
                "reliability",
                "explicit panic! call",
                r"\bpanic!\s*\(",
            ),
            Detector::new(
                "rust.unsafe_block",
                "medium",
                "safety",
                "unsafe block requires review",
                r"\bunsafe\s*\{",
            ),
            Detector::new(
                "rust.debug_print",
                "low",
                "hygiene",
                "debug print/println left in code",
                r"\b(?:dbg!|println!|eprintln!)\s*\(",
            ),
        ],
    );
    with_common(
        "python",
        vec![
            Detector::new(
                "python.bare_except",
                "high",
                "reliability",
                "bare except catches every exception including SystemExit",
                r"^\s*except\s*:",
            ),
            Detector::new(
                "python.eval_exec",
                "high",
                "safety",
                "eval/exec executes arbitrary code",
                r"\b(?:eval|exec)\s*\(",
            ),
            Detector::new(
                "python.shell_true",
                "high",
                "safety",
                "subprocess shell=True enables shell injection",
                r"shell\s*=\s*True",
            ),
            Detector::new(
                "python.os_system",
                "medium",
                "safety",
                "os.system runs a shell command",
                r"\bos\.system\s*\(",
            ),
            Detector::new(
                "python.mutable_default",
                "medium",
                "reliability",
                "mutable default argument is shared across calls",
                r"def\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*=\s*(?:\[\]|\{\})",
            ),
            Detector::new(
                "python.assert_usage",
                "low",
                "reliability",
                "assert is removed under python -O",
                r"^\s*assert\s+\S",
            ),
        ],
    );
    with_common(
        "js",
        vec![
            Detector::new(
                "js.loose_equality",
                "low",
                "reliability",
                "== performs type coercion; prefer ===",
                r"[^=!<>]==[^=]",
            ),
            Detector::new(
                "js.eval",
                "high",
                "safety",
                "eval executes arbitrary code",
                r"\beval\s*\(",
            ),
            Detector::new(
                "js.inner_html",
                "medium",
                "safety",
                "innerHTML assignment can inject markup",
                r"\.innerHTML\s*=",
            ),
            Detector::new(
                "js.console_log",
                "low",
                "hygiene",
                "console.log/debug left in code",
                r"\bconsole\.(?:log|debug)\s*\(",
            ),
            Detector::new(
                "js.var_decl",
                "low",
                "hygiene",
                "var declaration uses function scope",
                r"\bvar\s+[A-Za-z_$]",
            ),
            Detector::new(
                "js.any_type",
                "low",
                "typing",
                "explicit any disables type checking",
                r":\s*any\b",
            ),
            Detector::new(
                "js.debugger",
                "medium",
                "hygiene",
                "debugger statement stops execution",
                r"\bdebugger\s*;",
            ),
        ],
    );
    with_common(
        "go",
        vec![
            Detector::new(
                "go.panic",
                "medium",
                "reliability",
                "explicit panic call",
                r"\bpanic\s*\(",
            ),
            Detector::new(
                "go.ignored_assignment",
                "medium",
                "reliability",
                "assignment to _ discards a result (often an error)",
                r"^\s*_\s*(?:,\s*_\s*)?:?=",
            ),
            Detector::new(
                "go.fmt_print",
                "low",
                "hygiene",
                "fmt.Print/Println/Printf left in code",
                r"\bfmt\.Print(?:ln|f)?\s*\(",
            ),
            Detector::new(
                "go.exec_command",
                "low",
                "safety",
                "os/exec command execution site",
                r"\b(?:exec\.Command|os\.StartProcess)\s*\(",
            ),
        ],
    );
    with_common(
        "c",
        vec![
            Detector::new(
                "c.gets",
                "critical",
                "safety",
                "gets() has no bounds check",
                r"\bgets\s*\(",
            ),
            Detector::new(
                "c.strcpy",
                "medium",
                "safety",
                "strcpy does not bound the destination",
                r"\bstrcpy\s*\(",
            ),
            Detector::new(
                "c.sprintf",
                "medium",
                "safety",
                "sprintf does not bound the destination",
                r"\bsprintf\s*\(",
            ),
            Detector::new(
                "c.system",
                "high",
                "safety",
                "system() runs a shell command",
                r"\bsystem\s*\(",
            ),
            Detector::new(
                "c.malloc",
                "low",
                "reliability",
                "malloc return value requires a null check",
                r"\bmalloc\s*\(",
            ),
        ],
    );
    with_common(
        "java",
        vec![
            Detector::new(
                "java.system_out",
                "low",
                "hygiene",
                "System.out.println left in code",
                r"System\.out\.println\s*\(",
            ),
            Detector::new(
                "java.empty_catch",
                "high",
                "reliability",
                "empty catch block swallows exceptions",
                r"catch\s*\([^)]*\)\s*\{\s*\}",
            ),
            Detector::new(
                "java.runtime_exec",
                "high",
                "safety",
                "Runtime.exec launches an external process",
                r"Runtime\.getRuntime\(\)\.exec\s*\(",
            ),
            Detector::new(
                "java.thread_sleep",
                "low",
                "reliability",
                "Thread.sleep blocking call",
                r"Thread\.sleep\s*\(",
            ),
        ],
    );
    with_common(
        "csharp",
        vec![
            Detector::new(
                "csharp.console_write",
                "low",
                "hygiene",
                "Console.WriteLine left in code",
                r"Console\.WriteLine\s*\(",
            ),
            Detector::new(
                "csharp.empty_catch",
                "high",
                "reliability",
                "empty catch block swallows exceptions",
                r"catch\s*\([^)]*\)\s*\{\s*\}",
            ),
            Detector::new(
                "csharp.blocking_result",
                "medium",
                "reliability",
                ".Result/.Wait() blocks the calling thread",
                r"\.Result\b|\.Wait\s*\(",
            ),
            Detector::new(
                "csharp.process_start",
                "low",
                "safety",
                "Process.Start launches an external process",
                r"\bProcess\.Start\s*\(",
            ),
        ],
    );
    map
}

/// Canonicalize a profile name; `auto`/`default` return `Ok(None)` (detect from files).
///
/// # Errors
///
/// A message listing the accepted profile names.
pub fn parse_profile(name: &str) -> Result<Option<&'static str>, String> {
    let lowered = name.trim().to_ascii_lowercase();
    match lowered.as_str() {
        "" | "auto" | "default" => Ok(None),
        "rust" | "rs" => Ok(Some("rust")),
        "python" | "py" => Ok(Some("python")),
        "js" | "javascript" | "typescript" | "ts" | "tsx" => Ok(Some("js")),
        "go" | "golang" => Ok(Some("go")),
        "c" | "cpp" | "c++" | "cxx" => Ok(Some("c")),
        "java" => Ok(Some("java")),
        "csharp" | "c#" | "cs" => Ok(Some("csharp")),
        other => Err(format!(
            "unknown hunt profile {other:?}; expected one of {}",
            PROFILES.join(", ")
        )),
    }
}

/// Profile whose extensions include `path`, if any.
#[must_use]
pub fn profile_for_path(path: &str) -> Option<&'static str> {
    let ext = path
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())?;
    Some(match ext.as_str() {
        "rs" => "rust",
        "py" => "python",
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => "js",
        "go" => "go",
        "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => "c",
        "java" => "java",
        "cs" => "csharp",
        _ => return None,
    })
}

fn strip_comment<'a>(line: &'a str, profile: &str) -> &'a str {
    let trimmed = line.trim_start();
    let comment = if profile == "python" {
        trimmed.starts_with('#')
    } else {
        trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with("--")
    };
    if comment {
        return "";
    }
    line
}

/// The function-length threshold for `common.oversized_function` (the hunt-agent v1 rule).
pub const MAX_FUNCTION_LINES: u32 = 100;
/// The most functions parsed per file for the structural pass.
const MAX_FUNCTIONS_PER_FILE: usize = 1_000;
/// The most syntax-error findings emitted per file.
const MAX_SYNTAX_FINDINGS_PER_FILE: usize = 20;

/// Run the structural (tree-sitter) detectors for one file: syntax errors and oversized
/// functions. These complement the line-based table above and reuse the same grammars as the
/// outline and syntax validator.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one bounded structural pass over the parsed file.
pub fn detect_structural(profile: &str, path: &str, text: &str) -> Vec<Detected> {
    let mut out = Vec::new();
    let (_, issues, _) = crate::intelligence::validation::syntax_issues_for_path(
        path,
        text,
        MAX_SYNTAX_FINDINGS_PER_FILE,
    );
    let lines: Vec<&str> = text.lines().collect();
    for issue in issues.into_iter().take(MAX_SYNTAX_FINDINGS_PER_FILE) {
        let source_line = usize::try_from(issue.line.saturating_sub(1))
            .ok()
            .and_then(|index| lines.get(index))
            .map_or_else(String::new, |line| line.trim().to_owned());
        let evidence = if source_line.is_empty() {
            truncate(&format!("{}: {}", issue.kind, issue.message), 160)
        } else {
            truncate(&format!("{source_line} ({})", issue.message), 160)
        };
        out.push(Detected {
            rule_id: "common.syntax_error",
            severity: "high",
            category: "correctness",
            message: "source does not parse cleanly under tree-sitter",
            line: issue.line,
            column: issue.column,
            evidence,
        });
    }
    if !PROFILES.contains(&profile) {
        return out;
    }
    for metric in crate::symbols::function_metrics(path, text, MAX_FUNCTIONS_PER_FILE) {
        if metric.lines <= MAX_FUNCTION_LINES {
            continue;
        }
        let name = if metric.name.is_empty() {
            "<anonymous>".to_owned()
        } else {
            metric.name
        };
        out.push(Detected {
            rule_id: "common.oversized_function",
            severity: "low",
            category: "maintainability",
            message: "function exceeds the 100-line threshold; consider splitting it",
            line: metric.start_line,
            column: 1,
            evidence: truncate(
                &format!("{name} ({} lines, {})", metric.lines, metric.kind),
                160,
            ),
        });
    }
    out
}

/// Run every detector for `profile` over one file's text.
#[must_use]
pub fn detect(profile: &str, _path: &str, text: &str) -> Vec<Detected> {
    let Some(detectors) = DETECTORS.get(profile) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line = strip_comment(raw_line, profile);
        if line.trim().is_empty() {
            continue;
        }
        let evidence = truncate(
            &raw_line.split_whitespace().collect::<Vec<_>>().join(" "),
            160,
        );
        let line_no = u32::try_from(index + 1).unwrap_or(u32::MAX);
        for detector in detectors {
            if let Some(found) = detector.regex.find(line) {
                out.push(Detected {
                    rule_id: detector.rule_id,
                    severity: detector.severity,
                    category: detector.category,
                    message: detector.message,
                    line: line_no,
                    column: u32::try_from(found.start())
                        .unwrap_or(u32::MAX)
                        .saturating_add(1),
                    evidence: evidence.clone(),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_detectors_find_unwrap_panic_and_unsafe() {
        let findings = detect(
            "rust",
            "src/lib.rs",
            "pub fn f(x: Option<i32>) -> i32 {\n    // TODO ignore this comment\n    let y = x.unwrap();\n    unsafe { do_it(); }\n    panic!(\"boom\");\n    y\n}\n",
        );
        let ids: Vec<&str> = findings.iter().map(|found| found.rule_id).collect();
        assert!(ids.contains(&"rust.unwrap"), "{ids:?}");
        assert!(ids.contains(&"rust.unsafe_block"), "{ids:?}");
        assert!(ids.contains(&"rust.panic_macro"), "{ids:?}");
        assert!(
            !ids.contains(&"common.todo_marker"),
            "comment lines are skipped"
        );
        let unwrap = findings
            .iter()
            .find(|found| found.rule_id == "rust.unwrap")
            .expect("unwrap finding");
        assert_eq!(unwrap.line, 3);
        assert_eq!(unwrap.severity, "medium");
    }

    #[test]
    fn python_and_js_detectors_report_expected_rules() {
        let python = detect(
            "python",
            "app.py",
            "def f(x=[]):\n    try:\n        os.system(x)\n    except:\n        pass\n",
        );
        let python_ids: Vec<&str> = python.iter().map(|found| found.rule_id).collect();
        assert!(
            python_ids.contains(&"python.mutable_default"),
            "{python_ids:?}"
        );
        assert!(python_ids.contains(&"python.os_system"), "{python_ids:?}");
        assert!(python_ids.contains(&"python.bare_except"), "{python_ids:?}");

        let js = detect(
            "js",
            "app.js",
            "var x = eval(input);\nif (x == 1) console.log(x);\nnode.innerHTML = x;\n",
        );
        let js_ids: Vec<&str> = js.iter().map(|found| found.rule_id).collect();
        assert!(js_ids.contains(&"js.var_decl"), "{js_ids:?}");
        assert!(js_ids.contains(&"js.eval"), "{js_ids:?}");
        assert!(js_ids.contains(&"js.loose_equality"), "{js_ids:?}");
        assert!(js_ids.contains(&"js.console_log"), "{js_ids:?}");
        assert!(js_ids.contains(&"js.inner_html"), "{js_ids:?}");
    }

    #[test]
    fn remaining_profiles_have_detectors_and_strict_equality_is_not_loose() {
        let go = detect(
            "go",
            "main.go",
            "package main\nfunc main() { panic(\"x\") }\n",
        );
        assert!(go.iter().any(|found| found.rule_id == "go.panic"));
        let c = detect("c", "main.c", "int main() { char *p = gets(buf); }\n");
        assert!(c.iter().any(|found| found.rule_id == "c.gets"));
        let java = detect(
            "java",
            "Main.java",
            "class M { void f() { try {} catch (Exception e) {} } }\n",
        );
        assert!(java.iter().any(|found| found.rule_id == "java.empty_catch"));
        let cs = detect(
            "csharp",
            "Program.cs",
            "class P { int F() => Task.FromResult(1).Result; }\n",
        );
        assert!(
            cs.iter()
                .any(|found| found.rule_id == "csharp.blocking_result")
        );

        let js = detect("js", "app.js", "if (a === b) {}\n");
        assert!(!js.iter().any(|found| found.rule_id == "js.loose_equality"));
    }

    #[test]
    fn profile_parsing_and_path_mapping() {
        assert_eq!(parse_profile("rust").expect("rust"), Some("rust"));
        assert_eq!(parse_profile("auto").expect("auto"), None);
        assert!(parse_profile("cobol").is_err());
        assert_eq!(profile_for_path("src/lib.rs"), Some("rust"));
        assert_eq!(profile_for_path("web/app.tsx"), Some("js"));
        assert_eq!(profile_for_path("README.md"), None);
    }
}
