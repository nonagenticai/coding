//! Bounded, allowlisted command execution for the `command` job kind.
//!
//! The `command` kind exists for repository work that a fixed plan cannot express: `cargo add`,
//! code generation, lockfile changes and database migrations. It is **not** a shell:
//!
//! * `argv` is executed directly with `exec`; nothing is interpolated into `sh -c`, so `;`, `|`,
//!   `$()` and backticks in an argument are literal bytes of that argument;
//! * `argv[0]` must be a bare name from the compiled-in toolchain allowlist, and the subcommand
//!   (where the tool has one) must be explicitly listed. `publish`, `login`, arbitrary `-c`/`-e`
//!   evaluation flags, `--git`/install-from-URL forms and any argument carrying a URL are refused;
//! * argument count, per-argument length, total size and captured stdout/stderr are bounded;
//! * the command runs in the same isolated kata Pod as every other kind, with no credentials
//!   added beyond the existing sandbox environment;
//! * `mutates: true` snapshots the source tree before and after and returns changed files in the
//!   existing gzip+base64 `result.files` contract the workspace apply route already consumes.
//!
//! Throwaway PostgreSQL and Redis are started lazily by the caller (`exec`) before this module
//! runs, and the caller hands the URLs in as environment variables for this child only.

use std::path::{Path, PathBuf};

use tokio::time::Instant;

use crate::domain::CommandSpec;
use crate::runner::exec::{Cancellation, ChildCtx, Mode, Stop, run_child};
use crate::runner::mutate;
use crate::runner::result::{ChangedFile, Check, CheckStatus, MAX_CHECK_OUTPUT_BYTES, Status};
use crate::runner::spec::MAX_DEADLINE_SECONDS;

/// The most argv elements one command may carry, including the program.
pub const MAX_ARGV_LEN: usize = 64;
/// The most bytes one argv element may carry.
pub const MAX_ARG_BYTES: usize = 4096;
/// The most bytes the whole argv may occupy.
pub const MAX_ARGV_TOTAL_BYTES: usize = 16 * 1024;
/// Captured stdout cap carried in the result.
pub const MAX_STDOUT_BYTES: usize = 32 * 1024;
/// Captured stderr cap carried in the result.
pub const MAX_STDERR_BYTES: usize = 16 * 1024;
/// The longest command rendering used in a check summary.
const MAX_DISPLAY_BYTES: usize = 200;

/// The complete compiled-in program allowlist. A command cannot resolve an executable by path or
/// name anything outside this list.
pub const ALLOWED_PROGRAMS: &[&str] = &[
    "cargo",
    "rustc",
    "rustfmt",
    "uv",
    "ruff",
    "python",
    "python3",
    "pytest",
    "node",
    "bun",
    "npm",
    "pnpm",
    "go",
    "cmake",
    "make",
    "ctest",
    "clang-format",
    "sqlx",
];

/// What running one bounded command produced, ready to be attached to a [`RunnerResult`].
///
/// [`RunnerResult`]: crate::runner::result::RunnerResult
#[derive(Debug, Clone)]
pub struct Outcome {
    pub status: Status,
    pub summary: String,
    pub check: Option<Check>,
    pub files: Vec<ChangedFile>,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub error: Option<String>,
}

impl Outcome {
    fn plain(status: Status, summary: String, error: Option<String>) -> Self {
        Self {
            status,
            summary,
            check: None,
            files: Vec::new(),
            stdout: String::new(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            error,
        }
    }
}

/// Validate one command spec: argv allowlist and bounds, relative cwd and timeout range.
///
/// # Errors
///
/// A human-readable reason naming the first broken rule (program/subcommand, argument, cwd,
/// timeout).
pub fn validate_spec(spec: &CommandSpec) -> Result<(), String> {
    validate_argv(&spec.argv)?;
    if let Some(cwd) = &spec.cwd {
        validate_cwd(cwd)?;
    }
    if let Some(timeout) = spec.timeout
        && (timeout == 0 || timeout > MAX_DEADLINE_SECONDS)
    {
        return Err(format!(
            "command.timeout must be between 1 and {MAX_DEADLINE_SECONDS} seconds"
        ));
    }
    Ok(())
}

/// Validate a command's argv: bounds, bare allowlisted program and its explicit subcommand/flags.
///
/// # Errors
///
/// A human-readable reason naming the offending element or rule.
pub fn validate_argv(argv: &[String]) -> Result<(), String> {
    if argv.is_empty() {
        return Err("command.argv must carry at least the program".to_owned());
    }
    if argv.len() > MAX_ARGV_LEN {
        return Err(format!(
            "command.argv carries {} elements, over the {MAX_ARGV_LEN}-element cap",
            argv.len()
        ));
    }
    let mut total = 0usize;
    for (index, arg) in argv.iter().enumerate() {
        if arg.len() > MAX_ARG_BYTES {
            return Err(format!(
                "command.argv[{index}] is {} bytes, over the {MAX_ARG_BYTES}-byte cap",
                arg.len()
            ));
        }
        if arg.contains('\0') {
            return Err(format!("command.argv[{index}] contains NUL"));
        }
        total = total.saturating_add(arg.len());
    }
    if total > MAX_ARGV_TOTAL_BYTES {
        return Err(format!(
            "command.argv is {total} bytes, over the {MAX_ARGV_TOTAL_BYTES}-byte total cap"
        ));
    }
    let program = argv[0].as_str();
    if program.is_empty() || program.contains('/') || program.contains('\\') {
        return Err(format!(
            "argv[0] {program:?} must be a bare program name from the compiled-in allowlist"
        ));
    }
    if !ALLOWED_PROGRAMS.contains(&program) {
        return Err(format!(
            "program {program:?} is not on the compiled-in command allowlist; shells and \
             arbitrary binaries are refused"
        ));
    }
    let args = &argv[1..];
    reject_remote_specs(program, args)?;
    match program {
        "cargo" => validate_cargo(args),
        "rustc" => validate_rustc(args),
        "rustfmt" => validate_rustfmt(args),
        "uv" => validate_uv(args),
        "ruff" => validate_ruff(args),
        "python" | "python3" => validate_python(program, args),
        "pytest" => validate_pytest(args),
        "node" => validate_node(args),
        "bun" => validate_bun(args),
        "npm" => validate_npm(args),
        "pnpm" => validate_pnpm(args),
        "go" => validate_go(args),
        "cmake" => validate_cmake(args),
        "make" => validate_make(args),
        "ctest" => validate_ctest(args),
        "clang-format" => validate_clang_format(args),
        "sqlx" => validate_sqlx(args),
        _ => Err(format!("program {program:?} is not on the allowlist")),
    }
}

/// Validate a relative `cwd`: inside the source tree, with no way out.
///
/// # Errors
///
/// A reason when `cwd` is empty, absolute, contains `..`, backslashes or NUL, or exceeds the cap.
pub fn validate_cwd(cwd: &str) -> Result<(), String> {
    validate_relative_path("command.cwd", cwd)
}

/// Run one validated command in `dir`, bounded by the caller's deadline and SIGTERM handling.
///
/// # Errors
///
/// This function does not return a `Result`: every failure (invalid spec, missing cwd, failed
/// start, timeout, cancellation, changed-file contract failure) is encoded in [`Outcome`] so the
/// runner always writes a result line.
// reason: one linear validate -> resolve cwd -> snapshot -> run -> classify flow.
#[allow(clippy::too_many_lines)]
pub async fn run_unit(
    spec: &CommandSpec,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    env: &[(&str, &str)],
) -> Outcome {
    if let Err(message) = validate_spec(spec) {
        return Outcome::plain(Status::InvalidSpec, message.clone(), Some(message));
    }
    let cwd = match resolve_cwd(dir, spec.cwd.as_deref()) {
        Ok(cwd) => cwd,
        Err(message) => return Outcome::plain(Status::InvalidSpec, message.clone(), Some(message)),
    };
    let before = spec.mutates.then(|| mutate::snapshot(dir));
    let program = spec.argv[0].as_str();
    let args: Vec<&str> = spec.argv[1..].iter().map(String::as_str).collect();
    let started = Instant::now();
    let outcome = match run_child(
        Mode::Bounded {
            stdout_cap: MAX_STDOUT_BYTES,
            stderr_cap: MAX_STDERR_BYTES,
        },
        program,
        &args,
        &ChildCtx {
            dir: &cwd,
            target_dir,
            env,
        },
        deadline,
        cancel,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            let message = format!("`{}` could not start: {err}", display_argv(&spec.argv));
            return Outcome::plain(
                Status::Failed,
                format!("command `{}` could not start", display_argv(&spec.argv)),
                Some(message),
            );
        }
    };
    let stdout = outcome.stdout;
    let stderr = outcome.stderr;
    let stdout_truncated = outcome.stdout_truncated;
    let stderr_truncated = outcome.stderr_truncated;
    let label = display_argv(&spec.argv);
    match outcome.stop {
        Stop::TimedOut => Outcome {
            status: Status::Timeout,
            summary: format!("the command deadline was reached during `{label}`"),
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
            ..Outcome::plain(Status::Timeout, String::new(), None)
        },
        Stop::Cancelled => Outcome {
            status: Status::Cancelled,
            summary: format!("the job was cancelled while running `{label}`"),
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
            ..Outcome::plain(Status::Cancelled, String::new(), None)
        },
        Stop::Exited(code) => {
            let succeeded = code == Some(0);
            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let files = if succeeded && spec.mutates {
                match before.as_ref() {
                    Some(before) => {
                        let after = mutate::snapshot(dir);
                        match mutate::collect_changed(dir, before, &after) {
                            Ok(files) => files,
                            Err(reason) => {
                                let check = Check {
                                    source: None,
                                    name: "command".to_owned(),
                                    status: CheckStatus::Failed,
                                    exit_code: code,
                                    duration_ms,
                                    output_tail: Some(reason.clone()),
                                    findings: None,
                                    reason: Some(reason.clone()),
                                };
                                return Outcome {
                                    status: Status::Failed,
                                    summary: format!(
                                        "the changed files of `{label}` cannot be returned"
                                    ),
                                    check: Some(check),
                                    files: Vec::new(),
                                    stdout,
                                    stderr,
                                    stdout_truncated,
                                    stderr_truncated,
                                    error: Some(reason),
                                };
                            }
                        }
                    }
                    None => Vec::new(),
                }
            } else {
                Vec::new()
            };
            let failed = !succeeded;
            let output_tail = failed.then(|| bounded_tail(&combined_output(&stderr, &stdout)));
            let check = Check {
                source: None,
                name: "command".to_owned(),
                status: if failed {
                    CheckStatus::Failed
                } else {
                    CheckStatus::Passed
                },
                exit_code: code,
                duration_ms,
                output_tail,
                findings: None,
                reason: None,
            };
            let summary = if succeeded {
                format!("command `{label}` succeeded")
            } else {
                match code {
                    Some(exit) => format!("command `{label}` failed with exit code {exit}"),
                    None => format!("command `{label}` was terminated by a signal"),
                }
            };
            Outcome {
                status: if succeeded {
                    Status::Succeeded
                } else {
                    Status::Failed
                },
                summary,
                check: Some(check),
                files,
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
                error: None,
            }
        }
    }
}

/// Resolve `cwd` inside `dir`, refusing a symlink that leaves the source tree.
fn resolve_cwd(dir: &Path, cwd: Option<&str>) -> Result<PathBuf, String> {
    let Some(cwd) = cwd else {
        return Ok(dir.to_path_buf());
    };
    validate_cwd(cwd)?;
    let root = std::fs::canonicalize(dir)
        .map_err(|err| format!("the source tree is unavailable: {err}"))?;
    let candidate = dir.join(cwd);
    let resolved = std::fs::canonicalize(&candidate)
        .map_err(|err| format!("command.cwd {cwd:?} is not present in the source tree: {err}"))?;
    if !resolved.starts_with(&root) {
        return Err(format!(
            "command.cwd {cwd:?} resolves outside the source tree"
        ));
    }
    if !resolved.is_dir() {
        return Err(format!("command.cwd {cwd:?} is not a directory"));
    }
    Ok(resolved)
}

/// A short, single-line rendering of argv for checks and summaries.
fn display_argv(argv: &[String]) -> String {
    let mut text = String::new();
    for arg in argv {
        if !text.is_empty() {
            text.push(' ');
        }
        for ch in arg.chars() {
            text.push(if ch.is_control() { ' ' } else { ch });
        }
        if text.len() > MAX_DISPLAY_BYTES {
            break;
        }
    }
    if text.len() > MAX_DISPLAY_BYTES {
        let mut end = MAX_DISPLAY_BYTES;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("...");
    }
    text
}

fn combined_output(stderr: &str, stdout: &str) -> String {
    match (stderr.trim().is_empty(), stdout.trim().is_empty()) {
        (true, true) => "(no output)".to_owned(),
        (false, true) => stderr.to_owned(),
        (true, false) => stdout.to_owned(),
        (false, false) => format!("{stderr}\n{stdout}"),
    }
}

fn bounded_tail(text: &str) -> String {
    if text.len() <= MAX_CHECK_OUTPUT_BYTES {
        return text.to_owned();
    }
    let mut start = text.len() - MAX_CHECK_OUTPUT_BYTES;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", &text[start..])
}

fn is_help_or_version(args: &[String]) -> bool {
    args.len() == 1 && matches!(args[0].as_str(), "--version" | "-V" | "--help" | "-h")
}

fn subcommand<'a>(program: &str, args: &'a [String]) -> Result<&'a str, String> {
    let Some(sub) = args.first() else {
        return Err(format!(
            "{program}: expected a subcommand; run --version or --help for usage"
        ));
    };
    if sub.starts_with('-') {
        return Err(format!(
            "{program}: expected a subcommand as the first argument, found option {sub:?}"
        ));
    }
    Ok(sub.as_str())
}

fn reject_options(program: &str, args: &[String], options: &[&str]) -> Result<(), String> {
    for arg in args {
        if !arg.starts_with('-') {
            continue;
        }
        let name = arg.split('=').next().unwrap_or(arg.as_str());
        if options.contains(&name) {
            return Err(format!("{program}: option {arg:?} is not on the allowlist"));
        }
    }
    Ok(())
}

fn reject_option_prefixes(program: &str, args: &[String], prefixes: &[&str]) -> Result<(), String> {
    for arg in args {
        if prefixes.iter().any(|prefix| arg.starts_with(prefix)) {
            return Err(format!("{program}: option {arg:?} is not allowed"));
        }
    }
    Ok(())
}

fn reject_remote_specs(program: &str, args: &[String]) -> Result<(), String> {
    for arg in args {
        let lower = arg.to_ascii_lowercase();
        let remote = arg.contains("://")
            || [
                "git+",
                "github:",
                "gitlab:",
                "bitbucket:",
                "file:",
                "ssh:",
                "http:",
                "https:",
            ]
            .iter()
            .any(|prefix| lower.starts_with(prefix));
        if remote {
            return Err(format!(
                "{program}: argument {arg:?} is a URL or remote reference; installing or \
                 fetching from a URL is not allowed"
            ));
        }
    }
    Ok(())
}

fn validate_relative_path(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 512 {
        return Err(format!("{field} must be 1..=512 characters"));
    }
    if value.contains('\0') {
        return Err(format!("{field} contains NUL"));
    }
    if value.starts_with('/') || value.contains('\\') || value.ends_with('/') {
        return Err(format!(
            "{field} {value:?} must be a relative path inside the source tree"
        ));
    }
    if value == "." {
        return Ok(());
    }
    for component in value.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(format!(
                "{field} {value:?} must be a relative path inside the source tree"
            ));
        }
    }
    Ok(())
}

fn validate_relative_path_arg(program: &str, arg: &str) -> Result<(), String> {
    validate_relative_path(&format!("{program} path"), arg)
}

fn check_package_args(program: &str, args: &[String]) -> Result<(), String> {
    for arg in args {
        if arg.starts_with('-') {
            continue;
        }
        let bad = arg.starts_with("./")
            || arg.starts_with("../")
            || arg.starts_with('/')
            || arg.starts_with('~')
            || arg.ends_with(".tgz")
            || arg.ends_with(".tar.gz")
            || arg.ends_with(".git");
        if bad {
            return Err(format!(
                "{program}: package argument {arg:?} is a path or archive; only registry \
                 package names are allowed"
            ));
        }
        if arg.contains('/') {
            let scoped = arg.starts_with('@') && arg.matches('/').count() == 1;
            if !scoped {
                return Err(format!(
                    "{program}: package argument {arg:?} is not a registry package name"
                ));
            }
        }
    }
    Ok(())
}

fn validate_cargo(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    let sub = subcommand("cargo", args)?;
    const SAFE: &[&str] = &[
        "add",
        "remove",
        "update",
        "generate-lockfile",
        "new",
        "init",
        "fmt",
        "check",
        "test",
        "build",
        "clippy",
        "metadata",
        "tree",
        "fetch",
        "doc",
        "clean",
        "run",
        "bench",
        "nextest",
        "search",
        "info",
        "locate-project",
        "verify-project",
    ];
    if !SAFE.contains(&sub) {
        return Err(format!(
            "cargo: subcommand {sub:?} is not on the allowlist (publish, login, owner, yank and \
             install are refused)"
        ));
    }
    reject_option_prefixes("cargo", &args[1..], &["--git", "--config"])?;
    Ok(())
}

fn validate_rustc(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("rustc: expected a source file or --version".to_owned());
    }
    if is_help_or_version(args) {
        return Ok(());
    }
    for arg in args {
        if arg == "-c" || arg == "-e" {
            return Err(format!("rustc: option {arg:?} is not allowed"));
        }
    }
    Ok(())
}

fn validate_rustfmt(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("rustfmt: expected a file or --version".to_owned());
    }
    if is_help_or_version(args) {
        return Ok(());
    }
    reject_options("rustfmt", args, &["-c", "-e"])?;
    Ok(())
}

fn validate_uv(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    let sub = subcommand("uv", args)?;
    const SAFE: &[&str] = &[
        "lock", "sync", "run", "venv", "add", "remove", "tree", "init", "pip", "build",
    ];
    if !SAFE.contains(&sub) {
        return Err(format!(
            "uv: subcommand {sub:?} is not on the allowlist (publish, auth and tool installs \
             are refused)"
        ));
    }
    let rest = &args[1..];
    reject_option_prefixes("uv", rest, &["--git", "--config"])?;
    if sub == "pip" {
        let pip_sub = rest
            .first()
            .filter(|arg| !arg.starts_with('-'))
            .ok_or_else(|| "uv pip: expected a subcommand such as install or compile".to_owned())?;
        const PIP_SAFE: &[&str] = &[
            "install",
            "sync",
            "compile",
            "list",
            "freeze",
            "show",
            "check",
            "uninstall",
        ];
        if !PIP_SAFE.contains(&pip_sub.as_str()) {
            return Err(format!(
                "uv pip: subcommand {pip_sub:?} is not on the allowlist"
            ));
        }
    }
    Ok(())
}

fn validate_ruff(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    let sub = subcommand("ruff", args)?;
    const SAFE: &[&str] = &["check", "format", "rule", "clean"];
    if !SAFE.contains(&sub) {
        return Err(format!("ruff: subcommand {sub:?} is not on the allowlist"));
    }
    reject_options("ruff", &args[1..], &["-e", "--eval"])?;
    Ok(())
}

fn validate_python(program: &str, args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    if args.is_empty() {
        return Err(format!("{program}: expected a script or -m <module>"));
    }
    let mut index = 0usize;
    let mut module = false;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "-c" || arg == "-e" || arg == "--eval" || arg == "--execute" {
            return Err(format!(
                "{program}: option {arg:?} (arbitrary inline code) is not allowed"
            ));
        }
        if arg == "-m" {
            module = true;
            index += 1;
            break;
        }
        if matches!(
            arg,
            "-u" | "-B" | "-I" | "-q" | "-E" | "-s" | "-S" | "-O" | "-OO"
        ) {
            index += 1;
            continue;
        }
        if arg.starts_with('-') {
            return Err(format!("{program}: option {arg:?} is not allowlisted"));
        }
        break;
    }
    let Some(target) = args.get(index) else {
        return Err(format!("{program}: expected a script or -m <module>"));
    };
    if module {
        const MODULES: &[&str] = &["pytest", "unittest", "ruff", "compileall", "py_compile"];
        if !MODULES.contains(&target.as_str()) {
            return Err(format!(
                "{program}: module {target:?} is not on the allowlist"
            ));
        }
        reject_options(program, &args[index + 1..], &["-c", "-e"])?;
        return Ok(());
    }
    validate_relative_path_arg(program, target)
}

fn validate_pytest(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    reject_options("pytest", args, &["-c", "-e"])?;
    Ok(())
}

fn validate_node(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) || (args.len() == 1 && args[0] == "-v") {
        return Ok(());
    }
    if args.is_empty() {
        return Err("node: expected a script, --test or --version".to_owned());
    }
    reject_options(
        "node",
        args,
        &["-c", "-e", "--eval", "-p", "--print", "-i", "--interactive"],
    )?;
    let first = args[0].as_str();
    if first == "--test" {
        return Ok(());
    }
    if first.starts_with('-') {
        return Err(format!(
            "node: option {first:?} is not allowlisted before a script"
        ));
    }
    validate_relative_path_arg("node", first)
}

fn validate_bun(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    let sub = subcommand("bun", args)?;
    const SAFE: &[&str] = &[
        "run", "test", "build", "install", "i", "add", "remove", "rm", "update", "upgrade",
        "outdated", "pm", "audit",
    ];
    if !SAFE.contains(&sub) {
        return Err(format!(
            "bun: subcommand {sub:?} is not on the allowlist (publish, login and x are refused)"
        ));
    }
    let rest = &args[1..];
    reject_options("bun", rest, &["-c", "-e", "--eval", "-p", "--print"])?;
    if matches!(
        sub,
        "install" | "i" | "add" | "remove" | "rm" | "update" | "upgrade"
    ) {
        check_package_args("bun", rest)?;
    }
    Ok(())
}

fn validate_npm(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) || (args.len() == 1 && args[0] == "-v") {
        return Ok(());
    }
    let sub = subcommand("npm", args)?;
    const SAFE: &[&str] = &[
        "test",
        "t",
        "run",
        "run-script",
        "start",
        "ci",
        "install",
        "i",
        "add",
        "uninstall",
        "un",
        "remove",
        "rm",
        "update",
        "up",
        "outdated",
        "ls",
        "list",
        "audit",
        "view",
        "info",
        "pack",
        "init",
        "version",
        "pkg",
        "explain",
        "why",
        "fund",
        "doctor",
    ];
    if !SAFE.contains(&sub) {
        return Err(format!(
            "npm: subcommand {sub:?} is not on the allowlist (publish, login, token, exec and \
             x are refused)"
        ));
    }
    let rest = &args[1..];
    reject_options("npm", rest, &["-c", "-e", "--eval", "--package"])?;
    if matches!(sub, "install" | "i" | "ci" | "add" | "update" | "up") {
        check_package_args("npm", rest)?;
    }
    Ok(())
}

fn validate_pnpm(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) || (args.len() == 1 && args[0] == "-v") {
        return Ok(());
    }
    let sub = subcommand("pnpm", args)?;
    const SAFE: &[&str] = &[
        "test",
        "t",
        "run",
        "run-script",
        "start",
        "install",
        "i",
        "add",
        "update",
        "up",
        "remove",
        "rm",
        "uninstall",
        "outdated",
        "ls",
        "list",
        "audit",
        "why",
        "view",
        "info",
        "pack",
        "init",
        "build",
        "prune",
    ];
    if !SAFE.contains(&sub) {
        return Err(format!(
            "pnpm: subcommand {sub:?} is not on the allowlist (publish, login, exec and dlx are \
             refused)"
        ));
    }
    let rest = &args[1..];
    reject_options("pnpm", rest, &["-c", "-e", "--eval"])?;
    if matches!(sub, "install" | "i" | "add" | "update" | "up") {
        check_package_args("pnpm", rest)?;
    }
    Ok(())
}

fn validate_go(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    let sub = subcommand("go", args)?;
    const SAFE: &[&str] = &[
        "build", "test", "vet", "fmt", "run", "generate", "mod", "doc", "list", "version", "env",
        "clean", "bench",
    ];
    if !SAFE.contains(&sub) {
        return Err(format!(
            "go: subcommand {sub:?} is not on the allowlist (get and install are refused)"
        ));
    }
    if sub == "mod" {
        let mod_sub = args
            .get(1)
            .filter(|arg| !arg.starts_with('-'))
            .ok_or_else(|| "go mod: expected a subcommand such as tidy".to_owned())?;
        const MOD_SAFE: &[&str] = &[
            "tidy", "download", "verify", "graph", "why", "vendor", "edit",
        ];
        if !MOD_SAFE.contains(&mod_sub.as_str()) {
            return Err(format!(
                "go mod: subcommand {mod_sub:?} is not on the allowlist"
            ));
        }
    }
    reject_options("go", &args[1..], &["-c", "-e"])?;
    Ok(())
}

fn validate_cmake(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    if args.is_empty() {
        return Err("cmake: expected --build <dir>, configure flags or --version".to_owned());
    }
    let first = args[0].as_str();
    if matches!(first, "--install" | "--script" | "--build-and-test") || first.starts_with("-P") {
        return Err(format!("cmake: mode {first:?} is not on the allowlist"));
    }
    if first == "--build" {
        let Some(build_dir) = args.get(1) else {
            return Err("cmake --build requires a build directory".to_owned());
        };
        validate_relative_path_arg("cmake", build_dir)?;
        reject_options("cmake", &args[2..], &["-P", "--script", "--install"])?;
        return Ok(());
    }
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--script"
            || arg == "-C"
            || arg == "--install"
            || arg == "--build-and-test"
            || arg.starts_with("-P")
        {
            return Err(format!("cmake: option {arg:?} is not on the allowlist"));
        }
        let path_value = if arg == "-S" || arg == "-B" || arg == "--toolchain" {
            let Some(value) = args.get(index + 1) else {
                return Err(format!("cmake: option {arg:?} requires a path"));
            };
            index += 1;
            Some(value.as_str())
        } else if let Some(value) = arg
            .strip_prefix("-S")
            .or_else(|| arg.strip_prefix("-B"))
            .filter(|value| !value.is_empty())
        {
            Some(value)
        } else {
            None
        };
        if let Some(value) = path_value {
            validate_relative_path_arg("cmake", value)?;
        } else if !arg.starts_with('-') {
            validate_relative_path_arg("cmake", arg)?;
        }
        index += 1;
    }
    Ok(())
}

fn validate_make(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "-e" || arg == "--eval" || arg.starts_with("--eval=") {
            return Err(format!("make: option {arg:?} is not on the allowlist"));
        }
        if arg == "-C" || arg == "--directory" {
            let Some(value) = args.get(index + 1) else {
                return Err(format!("make: option {arg:?} requires a directory"));
            };
            validate_relative_path_arg("make", value)?;
            index += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("-C").filter(|value| !value.is_empty()) {
            validate_relative_path_arg("make", value)?;
        }
        index += 1;
    }
    Ok(())
}

fn validate_ctest(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    reject_options(
        "ctest",
        args,
        &[
            "--build-and-test",
            "--test-command",
            "--build-target",
            "--build-nocmake",
            "--build-makeprogram",
            "--build-project",
            "--build-generator",
            "--build-options",
            "--build-two-config",
        ],
    )?;
    for arg in args {
        if arg.starts_with("--test-command") || arg.starts_with("--build-and-test") {
            return Err(format!("ctest: option {arg:?} is not on the allowlist"));
        }
    }
    Ok(())
}

fn validate_clang_format(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) || (args.len() == 1 && args[0] == "-version") {
        return Ok(());
    }
    if args.is_empty() {
        return Err("clang-format: expected a file or --version".to_owned());
    }
    for arg in args {
        if arg.starts_with('-') {
            let ok = matches!(
                arg.as_str(),
                "-i" | "--dry-run"
                    | "--output-replacements-xml"
                    | "--Werror"
                    | "--sort-includes"
                    | "--verbose"
                    | "-verbose"
                    | "-dump-config"
                    | "--help"
                    | "--version"
            ) || arg.starts_with("-style=")
                || arg.starts_with("--style=")
                || arg.starts_with("--assume-filename=")
                || arg.starts_with("--fallback-style=")
                || arg.starts_with("-lines=")
                || arg.starts_with("--lines=");
            if !ok {
                return Err(format!(
                    "clang-format: option {arg:?} is not on the allowlist"
                ));
            }
        } else {
            validate_relative_path_arg("clang-format", arg)?;
        }
    }
    Ok(())
}

fn validate_sqlx(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    let sub = subcommand("sqlx", args)?;
    const SAFE: &[&str] = &["migrate", "database", "prepare"];
    if !SAFE.contains(&sub) {
        return Err(format!("sqlx: subcommand {sub:?} is not on the allowlist"));
    }
    let rest = &args[1..];
    for arg in rest {
        if arg == "--database-url" || arg.starts_with("--database-url=") || arg == "-D" {
            return Err(
                "sqlx: --database-url is not allowed; use the throwaway service DATABASE_URL \
                 exported by the runner"
                    .to_owned(),
            );
        }
    }
    if sub == "migrate" {
        let migrate_sub = rest
            .first()
            .filter(|arg| !arg.starts_with('-'))
            .ok_or_else(|| "sqlx migrate: expected a subcommand such as run".to_owned())?;
        const MIGRATE_SAFE: &[&str] = &["run", "add", "revert", "info", "create"];
        if !MIGRATE_SAFE.contains(&migrate_sub.as_str()) {
            return Err(format!(
                "sqlx migrate: subcommand {migrate_sub:?} is not on the allowlist"
            ));
        }
    }
    if sub == "database" {
        let database_sub = rest
            .first()
            .filter(|arg| !arg.starts_with('-'))
            .ok_or_else(|| "sqlx database: expected a subcommand such as create".to_owned())?;
        const DATABASE_SAFE: &[&str] = &["create", "drop", "reset", "setup"];
        if !DATABASE_SAFE.contains(&database_sub.as_str()) {
            return Err(format!(
                "sqlx database: subcommand {database_sub:?} is not on the allowlist"
            ));
        }
    }
    Ok(())
}
