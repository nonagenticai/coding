//! Integration tests for the bounded `command` job kind: domain contract, compiled-in allowlist,
//! literal-argv no-shell proof, mutating changed files, timeout/cancel and lazy Postgres service.
//!
//! The runner tests use the real in-process executor against temporary work directories. The
//! timeout and Postgres tests exercise the throwaway service path; the Postgres test requires
//! `TEST_DATABASE_URL` in the environment (CI and the estate test harness provide a fresh
//! Postgres 19 Docker database).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use coding::domain::{CommandServices, CommandSpec, InlineFile, JobInput, JobKind, Source};
use coding::runner::command::validate_argv;
use coding::runner::exec::{self, Cancellation};
use coding::runner::result::Status;
use coding::runner::spec::RunnerSpec;
use coding::workspace::{EditOp, Tree, apply_ops_full, sha256_hex};
use serde_json::Value;

struct WorkDir(PathBuf);

impl WorkDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("coding-command-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        let _ = std::fs::remove_dir_all(format!("{}.target", self.0.display()));
    }
}

fn inline_source(files: &[(&str, &str)]) -> Source {
    Source::Inline {
        files: files
            .iter()
            .map(|(path, text)| InlineFile {
                path: (*path).to_owned(),
                text: (*text).to_owned(),
            })
            .collect(),
    }
}

fn spec_with(
    argv: &[&str],
    source: Option<Source>,
    cwd: Option<&str>,
    mutates: bool,
    services: Option<CommandServices>,
    timeout: Option<u64>,
) -> RunnerSpec {
    RunnerSpec {
        job_id: "job-command".to_owned(),
        tenant_id: "tenant-test".to_owned(),
        kind: JobKind::Command,
        attempt: 1,
        workspace_id: None,
        deadline_seconds: 120,
        input: JobInput {
            source,
            command: Some(CommandSpec {
                argv: argv.iter().map(|arg| (*arg).to_owned()).collect(),
                cwd: cwd.map(str::to_owned),
                mutates,
                services,
                timeout,
            }),
            ..JobInput::default()
        },
    }
}

fn argv(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn valid_command_input() -> JobInput {
    JobInput {
        source: Some(inline_source(&[("README.md", "hello\n")])),
        command: Some(CommandSpec {
            argv: argv(&["cargo", "test", "--locked"]),
            ..CommandSpec::default()
        }),
        ..JobInput::default()
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn l10_1_command_contract_is_closed_and_bounded() {
    // The happy path is one command spec on one source.
    let valid = valid_command_input();
    assert!(
        valid.validate(JobKind::Command).is_ok(),
        "{:?}",
        valid.validate(JobKind::Command)
    );

    // A command job without input.command is refused; a non-command kind carrying one is refused.
    let missing = JobInput {
        source: valid.source.clone(),
        ..JobInput::default()
    };
    let error = missing
        .validate(JobKind::Command)
        .expect_err("command requires input.command");
    assert_eq!(error.code, "invalid_job_input");
    assert!(error.message.contains("input.command"), "{}", error.message);
    let error = valid
        .validate(JobKind::Test)
        .expect_err("only command may set input.command");
    assert!(
        error.message.contains("must not set input.command"),
        "{}",
        error.message
    );

    // The spec is deny-unknown and so is a CommandSpec nested in JobInput.
    let unknown: Result<JobInput, _> = serde_json::from_value(serde_json::json!({
        "source": {"kind": "inline", "files": [{"path": "a.txt", "text": "x"}]},
        "command": {"argv": ["cargo", "test"], "bogus": 1}
    }));
    assert!(unknown.is_err(), "unknown command field must be refused");
    let unknown_service: Result<CommandSpec, _> = serde_json::from_value(serde_json::json!({
        "argv": ["cargo", "test"],
        "services": {"postgres": true, "mysql": true}
    }));
    assert!(
        unknown_service.is_err(),
        "unknown service field must be refused"
    );

    // Multiple sources and no source are both refused for command.
    let mut multi = valid.clone();
    multi.sources = vec![coding::domain::NamedSource {
        name: "target".to_owned(),
        profile: coding::domain::Profile::Rust,
        source: inline_source(&[("a.txt", "x")]),
        root: None,
    }];
    let error = multi
        .validate(JobKind::Command)
        .expect_err("command is single-source");
    assert!(error.message.contains("input.sources"), "{}", error.message);
    let no_source = JobInput {
        command: valid.command.clone(),
        ..JobInput::default()
    };
    assert!(no_source.validate(JobKind::Command).is_err());

    // cwd must stay inside the source tree.
    for bad in ["", "/etc/passwd", "../x", "a/../b", "a\\b", "a/"] {
        let mut input = valid.clone();
        input.command.as_mut().expect("command").cwd = Some(bad.to_owned());
        assert!(
            input.validate(JobKind::Command).is_err(),
            "cwd {bad:?} must be refused"
        );
    }
    let mut good_cwd = valid.clone();
    good_cwd.command.as_mut().expect("command").cwd = Some("sub/dir".to_owned());
    assert!(good_cwd.validate(JobKind::Command).is_ok());
    good_cwd.command.as_mut().expect("command").cwd = Some(".".to_owned());
    assert!(good_cwd.validate(JobKind::Command).is_ok());

    // Timeout is 1..=86400 seconds.
    for bad in [0u64, 86_401] {
        let mut input = valid.clone();
        input.command.as_mut().expect("command").timeout = Some(bad);
        assert!(
            input.validate(JobKind::Command).is_err(),
            "timeout {bad} must be refused"
        );
    }
    let mut good_timeout = valid.clone();
    good_timeout.command.as_mut().expect("command").timeout = Some(86_400);
    assert!(good_timeout.validate(JobKind::Command).is_ok());

    // Argument count, per-argument length and total size are capped.
    assert!(validate_argv(&argv(&[])).is_err());
    let too_many: Vec<String> = (0..=coding::runner::command::MAX_ARGV_LEN)
        .map(|index| {
            if index == 0 {
                "cargo".to_owned()
            } else {
                "arg".to_owned()
            }
        })
        .collect();
    assert!(validate_argv(&too_many).is_err(), "over-count argv");
    let long = "x".repeat(coding::runner::command::MAX_ARG_BYTES + 1);
    assert!(
        validate_argv(&argv(&["cargo", "test", &long])).is_err(),
        "over-long argument"
    );
    let five_big: Vec<String> = (0..5)
        .map(|index| {
            if index == 0 {
                "cargo".to_owned()
            } else {
                "x".repeat(4096)
            }
        })
        .collect();
    assert!(
        validate_argv(&five_big).is_err(),
        "over-total argv must be refused"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn l10_2_allowlist_accepts_safe_toolchain_commands() {
    let accepted: &[&[&str]] = &[
        &["cargo", "add", "serde"],
        &["cargo", "remove", "serde"],
        &["cargo", "update"],
        &["cargo", "generate-lockfile"],
        &["cargo", "new", "sample"],
        &["cargo", "fmt"],
        &["cargo", "check"],
        &["cargo", "test", "--locked"],
        &["cargo", "build", "--locked"],
        &["cargo", "clippy", "--all-targets"],
        &["cargo", "nextest", "run"],
        &["rustc", "--version"],
        &["rustc", "src/main.rs"],
        &["rustfmt", "--check", "src/main.rs"],
        &["rustfmt", "--version"],
        &["uv", "lock", "--check"],
        &["uv", "sync", "--all-extras", "--locked"],
        &["uv", "run", "pytest", "-q"],
        &["uv", "add", "requests"],
        &["uv", "remove", "requests"],
        &["uv", "tree", "--outdated"],
        &["uv", "pip", "compile", "requirements.in"],
        &["ruff", "check", "."],
        &["ruff", "format", "src"],
        &["python", "script.py"],
        &["python3", "-m", "pytest", "-q"],
        &["python3", "-m", "unittest", "discover"],
        &["pytest", "-q"],
        &["node", "script.js"],
        &["node", "--test"],
        &["bun", "run", "build"],
        &["bun", "test"],
        &["bun", "install"],
        &["bun", "add", "zod"],
        &["npm", "test"],
        &["npm", "run", "build"],
        &["npm", "ci"],
        &["npm", "install"],
        &["npm", "install", "@scope/pkg"],
        &["pnpm", "test"],
        &["pnpm", "install"],
        &["pnpm", "add", "zod"],
        &["go", "build", "./..."],
        &["go", "test", "./..."],
        &["go", "vet", "./..."],
        &["go", "fmt", "./..."],
        &["go", "mod", "tidy"],
        &["go", "mod", "edit", "-go=1.23"],
        &["cmake", "--build", "build"],
        &[
            "cmake",
            "-S",
            ".",
            "-B",
            "build",
            "-DCMAKE_BUILD_TYPE=Release",
        ],
        &["make", "test"],
        &["make", "-j4", "all"],
        &["ctest", "--test-dir", "build", "--output-on-failure"],
        &["clang-format", "-i", "src/a.c"],
        &["clang-format", "--dry-run", "--style=file", "src/a.c"],
        &["sqlx", "migrate", "run"],
        &["sqlx", "migrate", "add", "init"],
        &["sqlx", "database", "create"],
        &["sqlx", "prepare"],
        &["cargo", "--version"],
        &["python3", "--version"],
    ];
    for command in accepted {
        assert!(
            validate_argv(&argv(command)).is_ok(),
            "{command:?} must be accepted: {:?}",
            validate_argv(&argv(command))
        );
    }
}

#[test]
fn l10_3_allowlist_refuses_shell_publish_eval_and_url_install() {
    let refused: &[&[&str]] = &[
        &[],
        &["sh", "-c", "echo hi"],
        &["bash", "-c", "echo hi"],
        &["/bin/sh", "-c", "echo hi"],
        &["./cargo", "test"],
        &["does-not-exist", "--version"],
        &["cargo", "publish"],
        &["cargo", "login"],
        &["cargo", "install", "ripgrep"],
        &["cargo", "frobnicate"],
        &["cargo", "add", "--git", "https://github.com/example/crate"],
        &["cargo", "test", "--config", "runner=['sh']"],
        &["python", "-c", "print(1)"],
        &["python3", "-e", "print(1)"],
        &["python3", "-m", "pip", "install", "x"],
        &["python3", "/etc/passwd"],
        &["node", "-e", "1+1"],
        &["node", "--eval", "1+1"],
        &["node", "-p", "1+1"],
        &["node", "/etc/passwd"],
        &["npm", "publish"],
        &["npm", "login"],
        &["npm", "exec", "foo"],
        &["npm", "install", "https://example.com/pkg.tgz"],
        &["npm", "install", "github:user/repo"],
        &["npm", "install", "user/repo"],
        &["pnpm", "dlx", "foo"],
        &["pnpm", "install", "https://example.com/pkg.tgz"],
        &["bun", "publish"],
        &["bun", "-e", "1+1"],
        &["bun", "add", "github:user/repo"],
        &["uv", "publish"],
        &["uv", "auth", "login"],
        &["uv", "tool", "install", "ruff"],
        &["uv", "add", "https://example.com/pkg"],
        &["go", "get", "example.com/pkg"],
        &["go", "install", "example.com/pkg@latest"],
        &["cmake", "-P", "evil.cmake"],
        &["cmake", "--install", "build"],
        &["sqlx", "migrate", "run", "--database-url", "postgres://x/y"],
        &["sqlx", "frobnicate"],
        &["ctest", "--build-and-test", "a", "b", "c"],
        &["clang-format", "--frobnicate", "a.c"],
        &["make", "-e", "test"],
    ];
    for command in refused {
        let result = validate_argv(&argv(command));
        assert!(
            result.is_err(),
            "{command:?} must be refused, got {result:?}"
        );
    }
}

#[tokio::test]
async fn l10_4_arguments_are_literal_argv_without_a_shell() {
    let work = WorkDir::new("literal-argv");
    let script = "import json, sys\nprint(json.dumps(sys.argv[1:]))\n";
    let source = inline_source(&[("argv_dump.py", script)]);
    let literal = vec![
        "; touch pwned",
        "a|b",
        "$(touch pwned2)",
        "`touch pwned3`",
        "x && touch pwned4",
        "line\nbreak",
    ];
    let mut full_argv: Vec<&str> = vec!["python3", "argv_dump.py"];
    full_argv.extend(literal.iter().map(String::as_str));
    let spec = spec_with(&full_argv, Some(source), None, false, None, None);
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.path()).await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let stdout = result.stdout.as_deref().expect("stdout carried");
    let received: Vec<String> =
        serde_json::from_str(stdout.trim()).expect("script printed argv json");
    assert_eq!(
        received, literal,
        "each argument must arrive as one literal argv element: {stdout}"
    );
    let source_dir = work.path().join("src");
    for side_effect in ["pwned", "pwned2", "pwned3", "pwned4"] {
        assert!(
            !source_dir.join(side_effect).exists(),
            "shell metacharacters must not run: {side_effect} appeared"
        );
    }
}

#[tokio::test]
async fn l10_5_mutating_command_returns_changed_files_for_workspace_apply() {
    let work = WorkDir::new("mutating");
    let script = "from pathlib import Path\n\
                  Path('data.txt').write_text('new\\n')\n\
                  Path('../top.txt').write_text('top changed\\n')\n";
    let source = inline_source(&[
        ("sub/gen.py", script),
        ("sub/data.txt", "old\n"),
        ("top.txt", "top\n"),
    ]);
    let spec = spec_with(
        &["python3", "gen.py"],
        Some(source),
        Some("sub"),
        true,
        None,
        None,
    );
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.path()).await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let paths: Vec<&str> = result.files.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(paths, ["sub/data.txt", "top.txt"], "{result:?}");
    for file in &result.files {
        assert_eq!(file.encoding, "gzip+base64");
    }
    let by_path: std::collections::BTreeMap<&str, &coding::runner::result::ChangedFile> = result
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect();
    let data = by_path["sub/data.txt"];
    assert_eq!(data.size, 4);
    assert_eq!(data.sha256, sha256_hex(b"new\n"));
    let top = by_path["top.txt"];
    assert_eq!(top.size, 12);
    assert_eq!(top.sha256, sha256_hex(b"top changed\n"));

    // The existing workspace apply contract decodes the result files directly.
    let ops: Vec<EditOp> = result
        .files
        .iter()
        .map(|file| EditOp::Write {
            path: file.path.clone(),
            text: None,
            base64: Some(file.data.clone()),
            encoding: Some(file.encoding.to_owned()),
            executable: None,
        })
        .collect();
    let empty = Tree::new();
    let (tree, _) = apply_ops_full(&empty, &ops).expect("workspace apply accepts job result files");
    assert_eq!(tree["sub/data.txt"].data, b"new\n");
    assert_eq!(tree["top.txt"].data, b"top changed\n");

    // mutates false runs the same command but returns no files.
    let work = WorkDir::new("non-mutating");
    let source = inline_source(&[
        ("sub/gen.py", script),
        ("sub/data.txt", "old\n"),
        ("top.txt", "top\n"),
    ]);
    let spec = spec_with(
        &["python3", "gen.py"],
        Some(source),
        Some("sub"),
        false,
        None,
        None,
    );
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.path()).await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    assert!(
        result.files.is_empty(),
        "mutates false must return no files"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn l10_6_command_timeout_and_cancel_are_reported() {
    // Timeout: a command with a one-second CommandSpec timeout stops and reports timeout.
    let work = WorkDir::new("timeout");
    let source = inline_source(&[("sleep.py", "import time\ntime.sleep(10)\n")]);
    let spec = spec_with(
        &["python3", "sleep.py"],
        Some(source),
        None,
        false,
        None,
        Some(1),
    );
    let started = std::time::Instant::now();
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.path()).await;
    assert_eq!(result.status, Status::Timeout, "{result:?}");
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "the timeout must kill the child promptly, took {:?}",
        started.elapsed()
    );

    // Cancel: spawn the real runner binary and deliver SIGTERM while its command is running.
    let marker = format!("started-{}.flag", std::process::id());
    let script =
        format!("import pathlib, time\npathlib.Path({marker:?}).write_text('1')\ntime.sleep(30)\n");
    let job_spec = serde_json::json!({
        "job_id": format!("job-cancel-{}", std::process::id()),
        "tenant_id": "tenant-test",
        "kind": "command",
        "attempt": 1,
        "deadline_seconds": 60,
        "input": {
            "source": {"kind": "inline", "files": [{"path": "sleep.py", "text": script}]},
            "command": {"argv": ["python3", "sleep.py"]}
        }
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_coding-runner"))
        .env("CODING_JOB_SPEC", job_spec.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn coding-runner");
    let marker_path = Path::new("/tmp/src").join(&marker);
    let _ = std::fs::remove_file(&marker_path);
    let mut started_seen = false;
    for _ in 0..400 {
        if marker_path.exists() {
            started_seen = true;
            break;
        }
        if let Some(status) = child.try_wait().expect("runner status") {
            let _ = child.kill();
            panic!("coding-runner exited early with {status}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(started_seen, "the command never started: {marker_path:?}");
    let kill = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("run kill");
    assert!(kill.success(), "kill -TERM failed");
    let mut finished = false;
    for _ in 0..200 {
        if child.try_wait().expect("runner status").is_some() {
            finished = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !finished {
        let _ = child.kill();
    }
    let output = child.wait_with_output().expect("runner output");
    let _ = std::fs::remove_file(&marker_path);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .rev()
        .find(|line| line.contains("coding_result"))
        .expect("runner wrote a result line");
    let value: Value = serde_json::from_str(line).expect("result json");
    assert_eq!(
        value["coding_result"]["status"], "cancelled",
        "SIGTERM must produce cancelled: {stdout}"
    );
}

fn database_url_env() -> String {
    std::env::var("TEST_DATABASE_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .expect("TEST_DATABASE_URL must name a fresh Postgres 19 test database")
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn l10_7_throwaway_postgres_migration_happy_path_and_failure() {
    let url = database_url_env();
    let work = WorkDir::new("pg-migration");
    let migrate = "import os, pathlib, socket, sys\n\
                   from urllib.parse import urlparse\n\
                   url = os.environ.get('DATABASE_URL')\n\
                   if not url or not url.startswith('postgres://'):\n\
                       sys.stderr.write('missing DATABASE_URL\\n'); sys.exit(2)\n\
                   if os.environ.get('TEST_DATABASE_URL') != url:\n\
                       sys.stderr.write('TEST_DATABASE_URL mismatch\\n'); sys.exit(3)\n\
                   parsed = urlparse(url)\n\
                   socket.create_connection((parsed.hostname or '127.0.0.1', parsed.port or 5432), timeout=5).close()\n\
                   pathlib.Path('migrations').mkdir(exist_ok=True)\n\
                   pathlib.Path('migrations/0001_init.sql').write_text('SELECT 1;\\n')\n\
                   print('migration applied')\n";
    let source = inline_source(&[("migrate.py", migrate), ("README.md", "hello\n")]);
    let spec = spec_with(
        &["python3", "migrate.py"],
        Some(source),
        None,
        true,
        Some(CommandServices {
            postgres: true,
            redis: false,
        }),
        None,
    );
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.path()).await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    assert!(
        result
            .stdout
            .as_deref()
            .is_some_and(|stdout| stdout.contains("migration applied")),
        "{result:?}"
    );
    assert_eq!(result.files.len(), 1, "{result:?}");
    assert_eq!(result.files[0].path, "migrations/0001_init.sql");
    assert_eq!(
        result.files[0].sha256,
        sha256_hex(b"SELECT 1;\n"),
        "the migration file is returned through the gzip+base64 contract"
    );
    assert!(
        url.starts_with("postgres://"),
        "test database URL shape: {url}"
    );

    // Failure path: the migration command exits non-zero; files are not returned.
    let work = WorkDir::new("pg-migration-fail");
    let migrate_fail = "import os, pathlib, socket, sys\n\
                        from urllib.parse import urlparse\n\
                        url = os.environ['DATABASE_URL']\n\
                        parsed = urlparse(url)\n\
                        socket.create_connection((parsed.hostname or '127.0.0.1', parsed.port or 5432), timeout=5).close()\n\
                        pathlib.Path('migrations').mkdir(exist_ok=True)\n\
                        pathlib.Path('migrations/0001_bad.sql').write_text('BROKEN;\\n')\n\
                        sys.stderr.write('migration failed\\n')\n\
                        sys.exit(1)\n";
    let source = inline_source(&[("migrate.py", migrate_fail), ("README.md", "hello\n")]);
    let spec = spec_with(
        &["python3", "migrate.py"],
        Some(source),
        None,
        true,
        Some(CommandServices {
            postgres: true,
            redis: false,
        }),
        None,
    );
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.path()).await;
    assert_eq!(result.status, Status::Failed, "{result:?}");
    assert!(result.files.is_empty(), "a failed command returns no files");
    assert_eq!(result.checks.len(), 1, "{result:?}");
    assert_eq!(result.checks[0].exit_code, Some(1));
    assert!(
        result
            .stderr
            .as_deref()
            .is_some_and(|stderr| stderr.contains("migration failed")),
        "{result:?}"
    );
}
