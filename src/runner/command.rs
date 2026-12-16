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

/// Safe cargo subcommands, including the explicitly listed mutating ones.
const CARGO_SAFE: &[&str] = &[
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
    "deny",
];
/// Safe `cargo deny` subcommands; the `check` subcommand additionally accepts only named checks.
const CARGO_DENY_SUBCOMMANDS: &[&str] = &["check", "init", "fetch", "list", "tree", "fmt"];
/// The named checks `cargo deny check` may run.
const CARGO_DENY_CHECKS: &[&str] = &["advisories", "licenses", "bans", "sources", "all"];
const UV_SAFE: &[&str] = &[
    "lock", "sync", "run", "venv", "add", "remove", "tree", "init", "pip", "build",
];
const UV_PIP_SAFE: &[&str] = &[
    "install",
    "sync",
    "compile",
    "list",
    "freeze",
    "show",
    "check",
    "uninstall",
];
const RUFF_SAFE: &[&str] = &["check", "format", "rule", "clean"];
const PYTHON_MODULES_SAFE: &[&str] = &["pytest", "unittest", "ruff", "compileall", "py_compile"];
const BUN_SAFE: &[&str] = &[
    "run", "test", "build", "install", "i", "add", "remove", "rm", "update", "upgrade", "outdated",
    "pm", "audit",
];
const NPM_SAFE: &[&str] = &[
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
const PNPM_SAFE: &[&str] = &[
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
const GO_SAFE: &[&str] = &[
    "build", "test", "vet", "fmt", "run", "generate", "mod", "doc", "list", "version", "env",
    "clean", "bench",
];
const GO_MOD_SAFE: &[&str] = &[
    "tidy", "download", "verify", "graph", "why", "vendor", "edit",
];
const SQLX_SAFE: &[&str] = &["migrate", "database", "prepare"];
const SQLX_MIGRATE_SAFE: &[&str] = &["run", "add", "revert", "info", "create"];
const SQLX_DATABASE_SAFE: &[&str] = &["create", "drop", "reset", "setup"];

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

/// Shared length bounds for the command kind and the parity-side allowlist.
fn validate_argv_lengths(argv: &[String]) -> Result<(), String> {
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
    Ok(())
}

/// Shared argv bounds for the command kind and the parity-side allowlist.
fn validate_argv_bounds(argv: &[String]) -> Result<(), String> {
    validate_argv_lengths(argv)?;
    let program = argv[0].as_str();
    if program.is_empty() || program.contains('/') || program.contains('\\') {
        return Err(format!(
            "argv[0] {program:?} must be a bare program name from the compiled-in allowlist"
        ));
    }
    Ok(())
}

/// Whether `program` is an allowlisted relative target binary path:
/// `target/debug/<bin>` or `target/release/<bin>` with a single normal filename component.
/// Absolute paths, traversal, nested paths and other directories are refused.
#[must_use]
pub fn is_allowed_target_binary(program: &str) -> bool {
    let mut parts = program.split('/');
    let (Some("target"), Some(profile), Some(bin), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    matches!(profile, "debug" | "release") && valid_target_bin_name(bin)
}

fn valid_target_bin_name(bin: &str) -> bool {
    !bin.is_empty()
        && bin.len() <= 128
        && bin != "."
        && bin != ".."
        && bin
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
}

/// Validate a command's argv: bounds, bare allowlisted program and its explicit subcommand/flags.
///
/// # Errors
///
/// A human-readable reason naming the offending element or rule.
pub fn validate_argv(argv: &[String]) -> Result<(), String> {
    validate_argv_bounds(argv)?;
    let program = argv[0].as_str();
    if !ALLOWED_PROGRAMS.contains(&program) {
        return Err(format!(
            "program {program:?} is not on the compiled-in command allowlist; shells and \
             arbitrary binaries are refused"
        ));
    }
    let tokens = &argv[1..];
    reject_remote_specs(program, tokens)?;
    match program {
        "cargo" => validate_cargo(tokens),
        "rustc" => validate_rustc(tokens),
        "rustfmt" => validate_rustfmt(tokens),
        "uv" => validate_uv(tokens),
        "ruff" => validate_ruff(tokens),
        "python" | "python3" => validate_python(program, tokens),
        "pytest" => validate_pytest(tokens),
        "node" => validate_node(tokens),
        "bun" => validate_bun(tokens),
        "npm" => validate_npm(tokens),
        "pnpm" => validate_pnpm(tokens),
        "go" => validate_go(tokens),
        "cmake" => validate_cmake(tokens),
        "make" => validate_make(tokens),
        "ctest" => validate_ctest(tokens),
        "clang-format" => validate_clang_format(tokens),
        "sqlx" => validate_sqlx(tokens),
        _ => Err(format!("program {program:?} is not on the allowlist")),
    }
}

/// Bounded parity-side allowlist for `parity_behaviour` start/migrate/case argv and
/// `parity_schema`'s compiled-in migration check. It extends the command allowlist with the
/// service runtimes a ported service needs (Java, Maven, Gradle, .NET, Python ASGI via uvicorn
/// and `psql` for `schema.sql`) while keeping every path relative and every flag/goal bounded. No
/// shell is ever allowed.
///
/// # Errors
///
/// A human-readable reason naming the offending element or rule.
pub fn validate_side_argv(argv: &[String]) -> Result<(), String> {
    validate_argv_lengths(argv)?;
    let program = argv[0].as_str();
    let tokens = &argv[1..];
    if is_allowed_target_binary(program) {
        reject_remote_specs(program, tokens)?;
        return Ok(());
    }
    if program.is_empty() || program.contains('/') || program.contains('\\') {
        return Err(format!(
            "argv[0] {program:?} must be a bare program name from the compiled-in allowlist or \
             a relative target/debug|release binary"
        ));
    }
    if matches!(program, "python" | "python3") && python_uvicorn_start(tokens).is_some() {
        return validate_python_uvicorn(program, tokens);
    }
    if ALLOWED_PROGRAMS.contains(&program) {
        return validate_argv(argv);
    }
    if program == "psql" {
        return validate_psql(tokens);
    }
    reject_remote_specs(program, tokens)?;
    match program {
        "java" => validate_java(tokens),
        "mvn" => validate_mvn(tokens),
        "gradle" => validate_gradle(tokens),
        "dotnet" => validate_dotnet(tokens),
        "uvicorn" => validate_uvicorn_args(tokens),
        _ => Err(format!(
            "program {program:?} is not on the parity-side allowlist; shells and arbitrary \
             binaries are refused"
        )),
    }
}

/// Index just past `-m uvicorn` in a Python argv, if that is the module being launched.
fn python_uvicorn_start(args: &[String]) -> Option<usize> {
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "-m" {
            return (args.get(index + 1).map(String::as_str) == Some("uvicorn"))
                .then_some(index + 2);
        }
        if matches!(
            arg,
            "-u" | "-B" | "-I" | "-q" | "-E" | "-s" | "-S" | "-O" | "-OO"
        ) {
            index += 1;
            continue;
        }
        return None;
    }
    None
}

fn validate_python_uvicorn(program: &str, args: &[String]) -> Result<(), String> {
    let Some(start) = python_uvicorn_start(args) else {
        return Err(format!("{program}: expected -m uvicorn <module:attr>"));
    };
    let rest = &args[start..];
    reject_remote_specs(program, rest)?;
    validate_uvicorn_args(rest)
}

fn validate_app_import(program: &str, value: &str) -> Result<(), String> {
    let Some((module, attr)) = value.split_once(':') else {
        return Err(format!(
            "{program}: application {value:?} must be module:attribute"
        ));
    };
    let module_ok = !module.is_empty()
        && module.len() <= 128
        && module.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        });
    let attr_ok = !attr.is_empty()
        && attr.len() <= 128
        && attr
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
    if module_ok && attr_ok {
        Ok(())
    } else {
        Err(format!(
            "{program}: application {value:?} must be module:attribute with identifier segments"
        ))
    }
}

fn validate_host_value(program: &str, value: &str) -> Result<(), String> {
    let valid = !value.is_empty()
        && value.len() <= 255
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | ':' | '-' | '[' | ']'));
    if valid {
        Ok(())
    } else {
        Err(format!("{program}: host value {value:?} is not allowed"))
    }
}

fn validate_uvicorn_args(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    if args.is_empty() {
        return Err("uvicorn: expected an application import string (module:attr)".to_owned());
    }
    let mut index = 0usize;
    let mut saw_app = false;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--host" | "--port" | "--log-level" | "--app-dir" => {
                let Some(value) = args.get(index + 1) else {
                    return Err(format!("uvicorn: option {arg:?} requires a value"));
                };
                match arg {
                    "--host" => validate_host_value("uvicorn", value)?,
                    "--port" => {
                        if value.parse::<u16>().is_err() {
                            return Err(format!("uvicorn: port {value:?} must be 1..=65535"));
                        }
                    }
                    "--log-level" => {
                        if !matches!(
                            value.as_str(),
                            "critical" | "error" | "warning" | "info" | "debug" | "trace"
                        ) {
                            return Err(format!("uvicorn: log level {value:?} is not allowed"));
                        }
                    }
                    "--app-dir" => validate_relative_path_arg("uvicorn", value)?,
                    _ => {}
                }
                index += 2;
            }
            "--no-access-log" => index += 1,
            option if option.starts_with('-') => {
                return Err(format!(
                    "uvicorn: option {option:?} is not on the parity-side allowlist"
                ));
            }
            value => {
                if saw_app {
                    return Err(format!("uvicorn: unexpected argument {value:?}"));
                }
                validate_app_import("uvicorn", value)?;
                saw_app = true;
                index += 1;
            }
        }
    }
    if !saw_app {
        return Err("uvicorn: expected an application import string (module:attr)".to_owned());
    }
    Ok(())
}

fn validate_class_name(value: &str) -> Result<(), String> {
    let valid = !value.is_empty()
        && value.len() <= 256
        && value.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$'))
                && !segment.chars().next().is_some_and(|ch| ch.is_ascii_digit())
        });
    if valid {
        Ok(())
    } else {
        Err(format!(
            "java: main class {value:?} is not a valid class name"
        ))
    }
}

fn validate_java(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) || (args.len() == 1 && args[0].as_str() == "-version") {
        return Ok(());
    }
    let Some(first) = args.first() else {
        return Err(
            "java: expected -jar <relative.jar>, -cp <relative path> <MainClass> or --version"
                .to_owned(),
        );
    };
    match first.as_str() {
        "-jar" => {
            let Some(jar) = args.get(1) else {
                return Err("java: -jar requires a relative jar path".to_owned());
            };
            validate_relative_path_arg("java", jar)?;
            if !jar.to_ascii_lowercase().ends_with(".jar") {
                return Err(format!("java: -jar path {jar:?} must end with .jar"));
            }
            Ok(())
        }
        "-cp" | "-classpath" => {
            let Some(classpath) = args.get(1) else {
                return Err("java: -cp requires a relative classpath".to_owned());
            };
            for entry in classpath.split(':') {
                validate_relative_path_arg("java", entry)?;
            }
            let Some(main) = args.get(2) else {
                return Err("java: -cp requires a main class after the classpath".to_owned());
            };
            validate_class_name(main)
        }
        other => Err(format!(
            "java: argument {other:?} is not on the parity-side allowlist; use -jar \
             <relative.jar>, -cp <relative path> <MainClass> or --version"
        )),
    }
}

const PARITY_MVN_FLAGS: &[&str] = &[
    "-B",
    "-q",
    "-ntp",
    "--batch-mode",
    "--quiet",
    "--no-transfer-progress",
    "-Dstyle.color=never",
    "-DskipTests",
    "-DskipTests=true",
    "-Dmaven.test.skip=true",
];
const PARITY_MVN_GOALS: &[&str] = &[
    "test",
    "compile",
    "package",
    "verify",
    "test-compile",
    "spring-boot:run",
    "flyway:migrate",
    "liquibase:update",
];

fn validate_mvn(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    if args.is_empty() {
        return Err("mvn: expected a bounded goal such as test or flyway:migrate".to_owned());
    }
    let mut goal = false;
    for arg in args {
        let value = arg.as_str();
        if value.starts_with('-') {
            if !PARITY_MVN_FLAGS.contains(&value) {
                return Err(format!(
                    "mvn: option {value:?} is not on the parity-side allowlist"
                ));
            }
        } else if PARITY_MVN_GOALS.contains(&value) {
            goal = true;
        } else {
            return Err(format!(
                "mvn: goal {value:?} is not on the parity-side allowlist"
            ));
        }
    }
    if !goal {
        return Err("mvn: expected at least one allowlisted goal".to_owned());
    }
    Ok(())
}

const PARITY_GRADLE_FLAGS: &[&str] = &["--no-daemon", "--quiet", "-q", "--console=plain"];
const PARITY_GRADLE_TASKS: &[&str] = &[
    "test",
    "build",
    "run",
    "bootRun",
    "check",
    "flywayMigrate",
    "liquibaseUpdate",
];

fn validate_gradle(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    if args.is_empty() {
        return Err("gradle: expected a bounded task such as test or flywayMigrate".to_owned());
    }
    let mut task = false;
    for arg in args {
        let value = arg.as_str();
        if value.starts_with('-') {
            if !PARITY_GRADLE_FLAGS.contains(&value) {
                return Err(format!(
                    "gradle: option {value:?} is not on the parity-side allowlist"
                ));
            }
        } else if PARITY_GRADLE_TASKS.contains(&value) {
            task = true;
        } else {
            return Err(format!(
                "gradle: task {value:?} is not on the parity-side allowlist"
            ));
        }
    }
    if !task {
        return Err("gradle: expected at least one allowlisted task".to_owned());
    }
    Ok(())
}

fn validate_dotnet_run(args: &[String]) -> Result<(), String> {
    let mut index = 0usize;
    let mut after_separator = false;
    while index < args.len() {
        let arg = args[index].as_str();
        if after_separator {
            index += 1;
            continue;
        }
        match arg {
            "--" => {
                after_separator = true;
                index += 1;
            }
            "--no-build" | "--no-restore" => index += 1,
            "--project" => {
                let Some(value) = args.get(index + 1) else {
                    return Err("dotnet run: --project requires a relative path".to_owned());
                };
                validate_relative_path_arg("dotnet", value)?;
                index += 2;
            }
            other => {
                return Err(format!(
                    "dotnet run: argument {other:?} is not on the parity-side allowlist"
                ));
            }
        }
    }
    Ok(())
}

fn validate_dotnet_ef(args: &[String]) -> Result<(), String> {
    if args.len() < 2 || args[0].as_str() != "database" || args[1].as_str() != "update" {
        return Err(
            "dotnet ef: only `ef database update` is on the parity-side allowlist".to_owned(),
        );
    }
    let mut index = 2usize;
    while index < args.len() {
        match args[index].as_str() {
            "--no-build" => index += 1,
            option @ ("--project" | "--startup-project") => {
                let Some(value) = args.get(index + 1) else {
                    return Err(format!("dotnet ef: {option} requires a relative path"));
                };
                validate_relative_path_arg("dotnet", value)?;
                index += 2;
            }
            other => {
                return Err(format!(
                    "dotnet ef: argument {other:?} is not on the parity-side allowlist"
                ));
            }
        }
    }
    Ok(())
}

fn validate_dotnet(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) {
        return Ok(());
    }
    let Some(first) = args.first() else {
        return Err(
            "dotnet: expected run, build, test, ef database update, <relative.dll> or --version"
                .to_owned(),
        );
    };
    match first.as_str() {
        "run" => validate_dotnet_run(&args[1..]),
        "ef" => validate_dotnet_ef(&args[1..]),
        "build" | "test" => {
            for arg in &args[1..] {
                if !matches!(arg.as_str(), "--no-restore" | "--no-build") {
                    return Err(format!(
                        "dotnet {first}: argument {arg:?} is not on the parity-side allowlist"
                    ));
                }
            }
            Ok(())
        }
        value => {
            validate_relative_path_arg("dotnet", value)?;
            if !value.to_ascii_lowercase().ends_with(".dll") {
                return Err(format!(
                    "dotnet: argument {value:?} is not on the parity-side allowlist; use run, \
                     build, test, ef database update, <relative.dll> or --version"
                ));
            }
            Ok(())
        }
    }
}

fn validate_psql(args: &[String]) -> Result<(), String> {
    if is_help_or_version(args) || (args.len() == 1 && args[0].as_str() == "--version") {
        return Ok(());
    }
    let mut index = 0usize;
    let mut saw_dsn = false;
    while index < args.len() {
        match args[index].as_str() {
            "-X" | "--no-psqlrc" | "-q" | "--quiet" => index += 1,
            "-v" => {
                if args.get(index + 1).map(String::as_str) != Some("ON_ERROR_STOP=1") {
                    return Err("psql: -v only accepts ON_ERROR_STOP=1".to_owned());
                }
                index += 2;
            }
            "-f" => {
                let Some(path) = args.get(index + 1) else {
                    return Err("psql: -f requires a relative .sql path".to_owned());
                };
                validate_relative_path_arg("psql", path)?;
                if !path.to_ascii_lowercase().ends_with(".sql") {
                    return Err(format!("psql: -f path {path:?} must end with .sql"));
                }
                index += 2;
            }
            option if option.starts_with('-') => {
                return Err(format!(
                    "psql: option {option:?} is not on the parity-side allowlist"
                ));
            }
            dsn => {
                if saw_dsn {
                    return Err("psql: expected exactly one database argument".to_owned());
                }
                if !(dsn.starts_with("postgres://") || dsn.starts_with("postgresql://"))
                    || dsn.chars().any(char::is_whitespace)
                {
                    return Err("psql: database argument must be a postgres:// DSN".to_owned());
                }
                saw_dsn = true;
                index += 1;
            }
        }
    }
    if !saw_dsn {
        return Err("psql: expected a postgres:// database argument".to_owned());
    }
    Ok(())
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
                        match mutate::collect_changed_command(dir, before, &after) {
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
        let extension = Path::new(arg)
            .extension()
            .and_then(|ext| ext.to_str())
            .map(str::to_ascii_lowercase);
        let bad = arg.starts_with("./")
            || arg.starts_with("../")
            || arg.starts_with('/')
            || arg.starts_with('~')
            || matches!(extension.as_deref(), Some("tgz" | "gz" | "git"));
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
    if !CARGO_SAFE.contains(&sub) {
        return Err(format!(
            "cargo: subcommand {sub:?} is not on the allowlist (publish, login, owner, yank and \
             install are refused)"
        ));
    }
    reject_option_prefixes("cargo", &args[1..], &["--git", "--config"])?;
    if sub == "deny" {
        let rest = &args[1..];
        let Some(deny_sub) = rest.first() else {
            return Err(
                "cargo deny: expected a subcommand such as check, licenses or bans".to_owned(),
            );
        };
        if deny_sub.starts_with('-') {
            return Err(format!(
                "cargo deny: expected a subcommand as the first argument, found option \
                 {deny_sub:?}"
            ));
        }
        if !CARGO_DENY_SUBCOMMANDS.contains(&deny_sub.as_str()) {
            return Err(format!(
                "cargo deny: subcommand {deny_sub:?} is not on the allowlist"
            ));
        }
        if deny_sub == "check" {
            let tail = &rest[1..];
            let mut index = 0;
            while index < tail.len() {
                let arg = &tail[index];
                if arg.starts_with('-') {
                    if matches!(arg.as_str(), "--format" | "--log-level") {
                        index += 2;
                    } else {
                        index += 1;
                    }
                    continue;
                }
                if !CARGO_DENY_CHECKS.contains(&arg.as_str()) {
                    return Err(format!(
                        "cargo deny check: argument {arg:?} is not a check name"
                    ));
                }
                index += 1;
            }
        }
    }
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
    if !UV_SAFE.contains(&sub) {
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
        if !UV_PIP_SAFE.contains(&pip_sub.as_str()) {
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
    if !RUFF_SAFE.contains(&sub) {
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
        if !PYTHON_MODULES_SAFE.contains(&target.as_str()) {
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
    if !BUN_SAFE.contains(&sub) {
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
    if !NPM_SAFE.contains(&sub) {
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
    if !PNPM_SAFE.contains(&sub) {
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
    if !GO_SAFE.contains(&sub) {
        return Err(format!(
            "go: subcommand {sub:?} is not on the allowlist (get and install are refused)"
        ));
    }
    if sub == "mod" {
        let mod_sub = args
            .get(1)
            .filter(|arg| !arg.starts_with('-'))
            .ok_or_else(|| "go mod: expected a subcommand such as tidy".to_owned())?;
        if !GO_MOD_SAFE.contains(&mod_sub.as_str()) {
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
        } else {
            arg.strip_prefix("-S")
                .or_else(|| arg.strip_prefix("-B"))
                .filter(|value| !value.is_empty())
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
    if !SQLX_SAFE.contains(&sub) {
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
        if !SQLX_MIGRATE_SAFE.contains(&migrate_sub.as_str()) {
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
        if !SQLX_DATABASE_SAFE.contains(&database_sub.as_str()) {
            return Err(format!(
                "sqlx database: subcommand {database_sub:?} is not on the allowlist"
            ));
        }
    }
    Ok(())
}
