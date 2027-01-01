//! The in-pod job executor: what `coding-runner` runs inside a kata Pod.
//!
//! One job arrives as JSON in `CODING_JOB_SPEC`, the runner materialises its source into
//! `/tmp/src`, runs a **closed** command plan for the job kind, and writes exactly one NDJSON
//! `{"coding_result": …}` line as the last line of stdout. The worker reads that line; there is
//! no other channel back.
//!
//! Properties this module deliberately has:
//!
//! * **No docker.** A runner is a process in a Pod; it never starts a container.
//! * **No payload-chosen argv.** [`plan`] maps a closed [`JobKind`] to fixed command plans. A
//!   request cannot name a binary, an argument or an image.
//! * **No shell.** Every child is spawned with an argv; nothing is interpolated into `sh -c`.
//! * **Self-bounded.** The job deadline and SIGTERM (Pod deletion on cancel) both stop the child
//!   and still produce a result, so a cancelled job is data rather than a missing log.

pub mod analysis;
pub mod child_env;
pub mod clean_code;
pub mod command;
pub mod contracts;
pub mod coverage;
pub mod crate_map;
pub mod data_architecture;
pub mod dependency_cache;
pub mod design;
pub mod discovery;
pub mod documentation;
pub mod duplication;
pub(crate) mod duplication_config;
pub mod exec;
pub mod junit;
pub mod mutate;
pub mod postgres;
pub mod redis;
pub mod reports;
pub mod result;
pub mod security;
pub mod selection;
pub mod spec;
pub(crate) mod test_quality;
pub mod tests;
pub mod upgrade;

use std::path::Path;

use crate::domain::{JobKind, JobOptions, Profile};

/// Where the runner image keeps the `CPython` it preinstalled for the Python profile. The image
/// installs it read-only; [`crate::runner::exec`] points uv at it for every Python step.
pub const PYTHON_INSTALL_DIR: &str = "/opt/uv/python";

/// One command in a job's plan. `program` and `args` are static: the plan is compiled in.
#[allow(clippy::struct_excessive_bools)] // reason: one compiled-in step carries independent flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Planned {
    /// The check name reported in the result.
    pub name: &'static str,
    /// The executable, resolved on `PATH`.
    pub program: &'static str,
    /// Fixed arguments.
    pub args: &'static [&'static str],
    /// Whether this step needs the job's throwaway database.
    ///
    /// Per **step**, not per kind: the cluster is started immediately before the first step that
    /// sets this, so a formatting or lint step never holds one open. Measured 2026-11-15 — a
    /// cluster started before `fmt`/`clippy` was gone by the time the tests ran, and the failed
    /// check that followed read as "your code is bad".
    pub needs_database: bool,
    /// Whether this step needs the job's throwaway Redis.
    ///
    /// The same per-step rule as [`Planned::needs_database`]: the server starts immediately before
    /// the step that sets this, so a formatting or lint step never holds one open.
    pub needs_redis: bool,
    /// Capture stdout separately (bounded) for a step whose output is parsed (Go test JSON).
    pub capture_stdout: bool,
    /// Fail the step when stdout is non-empty even with exit 0 (`gofmt -l` lists unformatted
    /// files while exiting 0).
    pub fail_on_stdout: bool,
}

/// Whether a kind's plan needs a database at all.
///
/// The estate's test harnesses fail closed without `TEST_DATABASE_URL`, so a kind that runs a
/// test suite gets a throwaway cluster; a kind that only formats, lints or compiles does not pay
/// for one. [`Planned::needs_database`] decides *which step* starts it.
#[must_use]
pub fn needs_database(kind: JobKind) -> bool {
    matches!(kind, JobKind::Test | JobKind::Check)
}

/// Whether a kind's plan needs a Redis at all.
///
/// The estate's harnesses read `TEST_REDIS_URL` / `REDIS_URL` and many fail closed without one, so
/// a kind that runs a test suite gets a throwaway server. [`Planned::needs_redis`] decides *which
/// step* starts it.
#[must_use]
pub fn needs_redis(kind: JobKind) -> bool {
    matches!(kind, JobKind::Test | JobKind::Check)
}

/// The Rust plans: one compiled-in table per runnable kind, built from named steps so `check` —
/// the client's default kind — is literally `lint` followed by `test`, in the order that fails
/// fastest. It used to carry its own copy, and that copy still ran plain `cargo test` after the
/// `test` kind moved to nextest: the same 894 s suite, on the path a bare `coding check` takes.
const RUST_CHECK: &[Planned] = &[RUST_FMT, RUST_CLIPPY, RUST_DOCTEST, RUST_NEXTEST];

/// `check` without the doctest step; see [`RUST_TEST_LITE`].
const RUST_CHECK_LITE: &[Planned] = &[RUST_FMT, RUST_CLIPPY, RUST_NEXTEST];

/// `cargo fmt --check`: the fastest failure, and the first step CI runs.
const RUST_FMT: Planned = Planned {
    name: "cargo fmt",
    program: "cargo",
    args: &["fmt", "--check"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};

/// CI's lint step, argument for argument. `--locked` matters: a gate that silently resolves a
/// newer dependency is judging a tree CI will never build.
const RUST_CLIPPY: Planned = Planned {
    name: "cargo clippy",
    program: "cargo",
    args: &[
        "clippy",
        "--all-targets",
        "--locked",
        "--",
        "-D",
        "warnings",
    ],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};

/// Doctests stay: nextest does not run them, and CI runs both for the same reason.
///
/// ⚠️ Order matters, and not for reporting: the throwaway `PostgreSQL`/Redis cluster is started
/// lazily immediately before the step that needs it and dies if it sits idle, so the doctest run —
/// which needs neither — goes FIRST and the suite that needs them is LAST. Doctests are also the
/// faster failure.
const RUST_DOCTEST: Planned = Planned {
    name: "cargo test --doc",
    program: "cargo",
    args: &["test", "--doc", "--locked"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};

/// The suite itself, under the runner CI uses. The choice is not cosmetic.
///
/// `cargo test` executes a workspace's test binaries ONE AT A TIME. On a workspace with hundreds
/// of integration-test files that is not a slower measurement of the same thing, it is a
/// different order of magnitude: measured on `conveyor` (266 integration-test files, sccache
/// fully warm at 997–1006 hits and 0–9 misses, so nothing was being compiled) plain `cargo test`
/// took 894 s and twice exceeded the 1800 s budget, while the same suite under `nextest` takes
/// about 170 s in CI. A timeout exits 3 and the hook FAILS OPEN, so the real cost was 30 minutes
/// of a blocked push buying no verdict at all.
const RUST_NEXTEST: Planned = Planned {
    name: "cargo nextest",
    program: "cargo-nextest",
    args: &[
        "nextest",
        "run",
        "--no-tests",
        "fail",
        "--color",
        "never",
        "--locked",
    ],
    needs_database: true,
    needs_redis: true,
    capture_stdout: false,
    fail_on_stdout: false,
};

const RUST_TEST: &[Planned] = &[RUST_DOCTEST, RUST_NEXTEST];

/// Rust coverage: `cargo llvm-cov nextest` writes an lcov report under the source tree. One step
/// (no doctests), because doctests are not instrumented by llvm-cov.
const RUST_COVERAGE_STEP: Planned = Planned {
    name: "cargo llvm-cov",
    program: "cargo",
    args: &[
        "llvm-cov",
        "nextest",
        "--lcov",
        "--output-path",
        ".coding-coverage.lcov",
        "--no-tests",
        "fail",
        "--color",
        "never",
        "--locked",
    ],
    needs_database: true,
    needs_redis: true,
    capture_stdout: false,
    fail_on_stdout: false,
};
const RUST_COVERAGE: &[Planned] = &[RUST_COVERAGE_STEP];

/// Rust test-name discovery through nextest's one-test-per-line listing.
///
/// `--message-format` accepts `auto`, `human`, `oneline`, `json` and `json-pretty`; `short` is a
/// `--cargo-message-format` value, not a list output format, and nextest rejects it with exit 2.
/// `--color never` keeps ANSI escapes out of the captured stdout the parser reads.
const RUST_TEST_LIST_STEP: Planned = Planned {
    name: "cargo nextest list",
    program: "cargo-nextest",
    args: &[
        "nextest",
        "list",
        "--message-format",
        "oneline",
        "--color",
        "never",
        "--locked",
    ],
    needs_database: false,
    needs_redis: false,
    capture_stdout: true,
    fail_on_stdout: false,
};
const RUST_TEST_LIST: &[Planned] = &[RUST_TEST_LIST_STEP];

/// The same plans without the doctest step, for the lightweight check: the doctest run is what
/// pushes a cold large workspace past a 900 s deadline (measured 2026-12-03 on care-bus-agents:
/// expired at 885 s during the doc run).
const RUST_TEST_LITE: &[Planned] = &[RUST_NEXTEST];

const RUST_LINT: &[Planned] = &[RUST_FMT, RUST_CLIPPY];

const RUST_BUILD_STEP: Planned = Planned {
    name: "cargo build",
    program: "cargo",
    args: &["build", "--locked"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const RUST_BUILD: &[Planned] = &[RUST_BUILD_STEP];

/// The Python plans mirror the estate's Python archetype command for command (`uv lock --check`,
/// `uv sync --all-extras`, `ruff check`, `ruff format --check`, `ty check`, `pytest`), so the
/// gate's verdict is the one CI would give. `uv sync --locked` instead of the archetype's plain
/// `uv sync`: the gate must never rewrite the lock file it is judging.
const PYTHON_LINT: &[Planned] = &[
    Planned {
        name: "uv lock",
        program: "uv",
        args: &["lock", "--check"],
        needs_database: false,
        needs_redis: false,
        capture_stdout: false,
        fail_on_stdout: false,
    },
    Planned {
        name: "uv sync",
        program: "uv",
        args: &["sync", "--all-extras", "--locked"],
        needs_database: false,
        needs_redis: false,
        capture_stdout: false,
        fail_on_stdout: false,
    },
    Planned {
        name: "ruff check",
        program: "uv",
        args: &["run", "ruff", "check", "."],
        needs_database: false,
        needs_redis: false,
        capture_stdout: false,
        fail_on_stdout: false,
    },
    Planned {
        name: "ruff format",
        program: "uv",
        // The `--config` value is ONE argv element, not shell text: this plan never goes
        // through a shell. It is the archetype's spelling, kept identical on purpose.
        args: &[
            "run",
            "ruff",
            "format",
            "--check",
            "--config",
            "extend-exclude=['*.md']",
            ".",
        ],
        needs_database: false,
        needs_redis: false,
        capture_stdout: false,
        fail_on_stdout: false,
    },
    Planned {
        name: "ty check",
        program: "uv",
        // `src` — the archetype's default scope, mirroring CI. Measured 2026-11-18 on a real
        // estate repository: a whole-project `ty check` reported 18 diagnostics that all live in
        // `tests/` and that CI (which checks `src`) never sees. A gate stricter than CI blocks a
        // push of code CI would accept, which is the one failure a gate must not have.
        args: &["run", "ty", "check", "src"],
        needs_database: false,
        needs_redis: false,
        capture_stdout: false,
        fail_on_stdout: false,
    },
];

const PYTHON_TEST: &[Planned] = &[
    Planned {
        name: "uv sync",
        program: "uv",
        args: &["sync", "--all-extras", "--locked"],
        needs_database: false,
        needs_redis: false,
        capture_stdout: false,
        fail_on_stdout: false,
    },
    Planned {
        name: "pytest",
        program: "uv",
        args: &["run", "pytest", "-v", "--tb=short"],
        needs_database: true,
        needs_redis: true,
        capture_stdout: false,
        fail_on_stdout: false,
    },
];

/// Python coverage: the archetype pytest run plus coverage.py's JSON report. `--cov-fail-under=0`
/// keeps a project's own `fail_under` from turning a measured run red. `pytest-cov` is injected
/// with `uv run --with pytest-cov` (unpinned): pinning a version here conflicts with a project
/// that pins another pytest-cov in its own lockfile.
const PYTHON_COVERAGE: &[Planned] = &[
    Planned {
        name: "uv sync",
        program: "uv",
        args: &["sync", "--all-extras", "--locked"],
        needs_database: false,
        needs_redis: false,
        capture_stdout: false,
        fail_on_stdout: false,
    },
    Planned {
        name: "pytest",
        program: "uv",
        args: &[
            "run",
            "--with",
            "pytest-cov",
            "pytest",
            "-v",
            "--tb=short",
            "--cov",
            "--cov-fail-under=0",
            "--cov-report=json:.coding-coverage-pytest.json",
        ],
        needs_database: true,
        needs_redis: true,
        capture_stdout: false,
        fail_on_stdout: false,
    },
];

/// Python test-name discovery through pytest collection.
const PYTHON_TEST_LIST: &[Planned] = &[
    Planned {
        name: "uv sync",
        program: "uv",
        args: &["sync", "--all-extras", "--locked"],
        needs_database: false,
        needs_redis: false,
        capture_stdout: false,
        fail_on_stdout: false,
    },
    Planned {
        name: "pytest --collect-only",
        program: "uv",
        args: &["run", "pytest", "--collect-only", "-q"],
        needs_database: false,
        needs_redis: false,
        capture_stdout: true,
        fail_on_stdout: false,
    },
];

const PYTHON_CHECK: &[Planned] = &[
    Planned {
        name: "uv lock",
        program: "uv",
        args: &["lock", "--check"],
        needs_database: false,
        needs_redis: false,
        capture_stdout: false,
        fail_on_stdout: false,
    },
    Planned {
        name: "uv sync",
        program: "uv",
        args: &["sync", "--all-extras", "--locked"],
        needs_database: false,
        needs_redis: false,
        capture_stdout: false,
        fail_on_stdout: false,
    },
    Planned {
        name: "ruff check",
        program: "uv",
        args: &["run", "ruff", "check", "."],
        needs_database: false,
        needs_redis: false,
        capture_stdout: false,
        fail_on_stdout: false,
    },
    Planned {
        name: "ruff format",
        program: "uv",
        args: &[
            "run",
            "ruff",
            "format",
            "--check",
            "--config",
            "extend-exclude=['*.md']",
            ".",
        ],
        needs_database: false,
        needs_redis: false,
        capture_stdout: false,
        fail_on_stdout: false,
    },
    Planned {
        name: "ty check",
        program: "uv",
        args: &["run", "ty", "check", "src"],
        needs_database: false,
        needs_redis: false,
        capture_stdout: false,
        fail_on_stdout: false,
    },
    Planned {
        name: "pytest",
        program: "uv",
        args: &["run", "pytest", "-v", "--tb=short"],
        needs_database: true,
        needs_redis: true,
        capture_stdout: false,
        fail_on_stdout: false,
    },
];

/// The JavaScript package manager selected by the tree's lockfile or `package.json`
/// `packageManager` field. Each manager has its own compiled-in argv plans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsManager {
    Bun,
    Npm,
    Pnpm,
}

impl JsManager {
    /// Stable spelling, also the program name on the runner image's `PATH`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bun => "bun",
            Self::Npm => "npm",
            Self::Pnpm => "pnpm",
        }
    }
}

/// The C/C++ build tool selected by its marker file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CBuild {
    Cmake,
    Make,
}

impl CBuild {
    /// Stable spelling for logs and tests.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cmake => "cmake",
            Self::Make => "make",
        }
    }
}

/// The Java build tool selected by its marker file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JavaBuild {
    Maven,
    Gradle,
}

impl JavaBuild {
    /// Stable spelling for logs and tests.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Maven => "maven",
            Self::Gradle => "gradle",
        }
    }
}

/// Detect the Java build tool from the materialised tree: a `pom.xml` selects Maven, otherwise
/// a `build.gradle(.kts)` selects Gradle.
#[must_use]
pub fn detect_java_build(dir: &Path) -> Option<JavaBuild> {
    if dir.join("pom.xml").is_file() {
        Some(JavaBuild::Maven)
    } else if dir.join("build.gradle").is_file() || dir.join("build.gradle.kts").is_file() {
        Some(JavaBuild::Gradle)
    } else {
        None
    }
}

/// Whether a Gradle tree applies the `jacoco` plugin (its build script mentions it). Coverage
/// for a Gradle tree without it falls back to the normal test plan and reports `computed: false`.
#[must_use]
pub fn gradle_has_jacoco(dir: &Path) -> bool {
    ["build.gradle", "build.gradle.kts"].iter().any(|name| {
        std::fs::read_to_string(dir.join(name))
            .is_ok_and(|text| text.to_ascii_lowercase().contains("jacoco"))
    })
}

/// Detect the JavaScript package manager from the materialised tree: a lockfile first, then
/// `package.json`'s `packageManager` field, defaulting to npm when neither names one.
#[must_use]
pub fn detect_js_manager(dir: &Path) -> JsManager {
    if dir.join("bun.lock").is_file() || dir.join("bun.lockb").is_file() {
        return JsManager::Bun;
    }
    if dir.join("pnpm-lock.yaml").is_file() {
        return JsManager::Pnpm;
    }
    if dir.join("package-lock.json").is_file() || dir.join("npm-shrinkwrap.json").is_file() {
        return JsManager::Npm;
    }
    if let Some(manager) = package_manager_field(dir) {
        return manager;
    }
    JsManager::Npm
}

/// Read `package.json`'s `"packageManager": "<name>@<version>"` marker, if it names a supported
/// manager.
fn package_manager_field(dir: &Path) -> Option<JsManager> {
    let text = std::fs::read_to_string(dir.join("package.json")).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let field = value.get("packageManager")?.as_str()?;
    let name = field.split('@').next()?;
    match name {
        "bun" => Some(JsManager::Bun),
        "pnpm" => Some(JsManager::Pnpm),
        "npm" => Some(JsManager::Npm),
        _ => None,
    }
}

/// Whether `package.json` declares a non-empty script named `name`. A missing or unparseable
/// `package.json` has no scripts, so the JS plans fall back to the bundled tools.
#[must_use]
pub fn js_has_script(dir: &Path, name: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(dir.join("package.json")) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    value
        .get("scripts")
        .and_then(serde_json::Value::as_object)
        .and_then(|scripts| scripts.get(name))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|command| !command.trim().is_empty())
}

/// Detect the C/C++ build tool from its marker: `CMakeLists.txt` wins over a bare `Makefile`.
#[must_use]
pub fn detect_c_build(dir: &Path) -> Option<CBuild> {
    if dir.join("CMakeLists.txt").is_file() {
        Some(CBuild::Cmake)
    } else if dir.join("Makefile").is_file() {
        Some(CBuild::Make)
    } else {
        None
    }
}

/// Extensions `clang-format` and the C lint step cover.
const C_SOURCE_EXTENSIONS: &[&str] = &["c", "cc", "cpp", "cxx", "h", "hh", "hpp", "hxx"];
/// Extensions `google-java-format` covers.
const JAVA_SOURCE_EXTENSIONS: &[&str] = &["java"];
/// Extensions static JavaScript/TypeScript test discovery scans.
const JS_SOURCE_EXTENSIONS: &[&str] = &["js", "jsx", "ts", "tsx", "mjs", "cjs", "mts", "cts"];
/// A bound on source files discovered in one tree.
const SOURCE_MAX_FILES: usize = 2_000;

/// Source files below `dir` with one of `extensions`, relative and sorted.
fn source_files(dir: &Path, extensions: &[&str]) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, extensions: &[&str], out: &mut Vec<String>) {
        if out.len() >= SOURCE_MAX_FILES {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            if out.len() >= SOURCE_MAX_FILES {
                return;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                if matches!(
                    name.as_ref(),
                    ".git"
                        | ".venv"
                        | ".coding-build"
                        | "build"
                        | "target"
                        | "node_modules"
                        | "dist"
                        | ".gradle"
                        | "obj"
                ) {
                    continue;
                }
                walk(root, &entry.path(), extensions, out);
            } else if file_type.is_file()
                && entry
                    .path()
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| {
                        let lower = ext.to_ascii_lowercase();
                        extensions.contains(&lower.as_str())
                    })
                && let Ok(relative) = entry.path().strip_prefix(root)
            {
                out.push(
                    relative
                        .components()
                        .map(|component| component.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/"),
                );
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, extensions, &mut out);
    out.sort();
    out
}

/// C/C++ source files below `dir`, relative and sorted. The list feeds the compiled-in
/// `clang-format` argv; no payload names a file or flag.
#[must_use]
pub fn c_source_files(dir: &Path) -> Vec<String> {
    source_files(dir, C_SOURCE_EXTENSIONS)
}

/// Java source files below `dir`, relative and sorted. The list feeds the compiled-in
/// `google-java-format` argv; no payload names a file or flag.
#[must_use]
pub fn java_source_files(dir: &Path) -> Vec<String> {
    source_files(dir, JAVA_SOURCE_EXTENSIONS)
}

/// JavaScript/TypeScript source files below `dir`, relative and sorted, bounded by the same
/// file cap as the formatter scans. Static test discovery filters this list; nothing executes.
#[must_use]
pub fn js_source_files(dir: &Path) -> Vec<String> {
    source_files(dir, JS_SOURCE_EXTENSIONS)
}

// ── JavaScript/TypeScript plans ──
const JS_BUN_INSTALL: Planned = Planned {
    name: "bun install",
    program: "bun",
    args: &["install", "--frozen-lockfile"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_BUN_LINT_STEP: Planned = Planned {
    name: "bun run lint",
    program: "bun",
    args: &["run", "lint"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_BUN_TEST_STEP: Planned = Planned {
    name: "bun test",
    program: "bun",
    args: &["test", "--reporter=junit"],
    needs_database: true,
    needs_redis: true,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_BUN_BUILD_STEP: Planned = Planned {
    name: "bun run build",
    program: "bun",
    args: &["run", "build"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_BUN_LINT: &[Planned] = &[JS_BUN_INSTALL, JS_BUN_LINT_STEP];
const JS_BUN_TEST: &[Planned] = &[JS_BUN_INSTALL, JS_BUN_TEST_STEP];
const JS_BUN_BUILD: &[Planned] = &[JS_BUN_INSTALL, JS_BUN_BUILD_STEP];
const JS_BUN_CHECK: &[Planned] = &[JS_BUN_INSTALL, JS_BUN_LINT_STEP, JS_BUN_TEST_STEP];
const JS_BUN_COVERAGE_TEST_STEP: Planned = Planned {
    name: "bun test",
    program: "bun",
    args: &[
        "test",
        "--reporter=junit",
        "--coverage",
        "--coverage-reporter=lcov",
        "--coverage-dir=.coding-coverage-bun",
    ],
    needs_database: true,
    needs_redis: true,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_BUN_COVERAGE: &[Planned] = &[JS_BUN_INSTALL, JS_BUN_COVERAGE_TEST_STEP];

const JS_NPM_INSTALL: Planned = Planned {
    name: "npm ci",
    program: "npm",
    args: &["ci"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_NPM_LINT_STEP: Planned = Planned {
    name: "npm run lint",
    program: "npm",
    args: &["run", "lint"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_NPM_TEST_STEP: Planned = Planned {
    name: "npm test",
    program: "npm",
    args: &["test"],
    needs_database: true,
    needs_redis: true,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_NPM_BUILD_STEP: Planned = Planned {
    name: "npm run build",
    program: "npm",
    args: &["run", "build"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_NPM_LINT: &[Planned] = &[JS_NPM_INSTALL, JS_NPM_LINT_STEP];
const JS_NPM_TEST: &[Planned] = &[JS_NPM_INSTALL, JS_NPM_TEST_STEP];
const JS_NPM_BUILD: &[Planned] = &[JS_NPM_INSTALL, JS_NPM_BUILD_STEP];
const JS_NPM_CHECK: &[Planned] = &[JS_NPM_INSTALL, JS_NPM_LINT_STEP, JS_NPM_TEST_STEP];

const JS_PNPM_INSTALL: Planned = Planned {
    name: "pnpm install",
    program: "pnpm",
    args: &["install", "--frozen-lockfile"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_PNPM_LINT_STEP: Planned = Planned {
    name: "pnpm run lint",
    program: "pnpm",
    args: &["run", "lint"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_PNPM_TEST_STEP: Planned = Planned {
    name: "pnpm test",
    program: "pnpm",
    args: &["test"],
    needs_database: true,
    needs_redis: true,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_PNPM_BUILD_STEP: Planned = Planned {
    name: "pnpm run build",
    program: "pnpm",
    args: &["run", "build"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_PNPM_LINT: &[Planned] = &[JS_PNPM_INSTALL, JS_PNPM_LINT_STEP];
const JS_PNPM_TEST: &[Planned] = &[JS_PNPM_INSTALL, JS_PNPM_TEST_STEP];
const JS_PNPM_BUILD: &[Planned] = &[JS_PNPM_INSTALL, JS_PNPM_BUILD_STEP];
const JS_PNPM_CHECK: &[Planned] = &[JS_PNPM_INSTALL, JS_PNPM_LINT_STEP, JS_PNPM_TEST_STEP];

/// Bundled lint/format/typecheck steps for a JS/TS tree whose `package.json` lacks the
/// corresponding script. The runner image installs `eslint`, `prettier` and `typescript` (`tsc`)
/// globally on `PATH`.
const JS_ESLINT_STEP: Planned = Planned {
    name: "eslint",
    program: "eslint",
    args: &["."],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_PRETTIER_CHECK_STEP: Planned = Planned {
    name: "prettier --check",
    program: "prettier",
    args: &["--check", "."],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_TSC_STEP: Planned = Planned {
    name: "tsc",
    program: "tsc",
    args: &["--noEmit"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const JS_BUN_LINT_FALLBACK: &[Planned] = &[JS_BUN_INSTALL, JS_ESLINT_STEP, JS_PRETTIER_CHECK_STEP];
const JS_NPM_LINT_FALLBACK: &[Planned] = &[JS_NPM_INSTALL, JS_ESLINT_STEP, JS_PRETTIER_CHECK_STEP];
const JS_PNPM_LINT_FALLBACK: &[Planned] =
    &[JS_PNPM_INSTALL, JS_ESLINT_STEP, JS_PRETTIER_CHECK_STEP];
const JS_BUN_BUILD_FALLBACK: &[Planned] = &[JS_BUN_INSTALL, JS_TSC_STEP];
const JS_NPM_BUILD_FALLBACK: &[Planned] = &[JS_NPM_INSTALL, JS_TSC_STEP];
const JS_PNPM_BUILD_FALLBACK: &[Planned] = &[JS_PNPM_INSTALL, JS_TSC_STEP];
const JS_BUN_CHECK_FALLBACK: &[Planned] = &[
    JS_BUN_INSTALL,
    JS_ESLINT_STEP,
    JS_PRETTIER_CHECK_STEP,
    JS_BUN_TEST_STEP,
];
const JS_NPM_CHECK_FALLBACK: &[Planned] = &[
    JS_NPM_INSTALL,
    JS_ESLINT_STEP,
    JS_PRETTIER_CHECK_STEP,
    JS_NPM_TEST_STEP,
];
const JS_PNPM_CHECK_FALLBACK: &[Planned] = &[
    JS_PNPM_INSTALL,
    JS_ESLINT_STEP,
    JS_PRETTIER_CHECK_STEP,
    JS_PNPM_TEST_STEP,
];

fn js_lint_plan(js: JsManager, has_script: bool) -> &'static [Planned] {
    match (js, has_script) {
        (JsManager::Bun, true) => JS_BUN_LINT,
        (JsManager::Bun, false) => JS_BUN_LINT_FALLBACK,
        (JsManager::Npm, true) => JS_NPM_LINT,
        (JsManager::Npm, false) => JS_NPM_LINT_FALLBACK,
        (JsManager::Pnpm, true) => JS_PNPM_LINT,
        (JsManager::Pnpm, false) => JS_PNPM_LINT_FALLBACK,
    }
}

fn js_build_plan(js: JsManager, has_script: bool) -> &'static [Planned] {
    match (js, has_script) {
        (JsManager::Bun, true) => JS_BUN_BUILD,
        (JsManager::Bun, false) => JS_BUN_BUILD_FALLBACK,
        (JsManager::Npm, true) => JS_NPM_BUILD,
        (JsManager::Npm, false) => JS_NPM_BUILD_FALLBACK,
        (JsManager::Pnpm, true) => JS_PNPM_BUILD,
        (JsManager::Pnpm, false) => JS_PNPM_BUILD_FALLBACK,
    }
}

fn js_check_plan(js: JsManager, has_lint_script: bool) -> &'static [Planned] {
    match (js, has_lint_script) {
        (JsManager::Bun, true) => JS_BUN_CHECK,
        (JsManager::Bun, false) => JS_BUN_CHECK_FALLBACK,
        (JsManager::Npm, true) => JS_NPM_CHECK,
        (JsManager::Npm, false) => JS_NPM_CHECK_FALLBACK,
        (JsManager::Pnpm, true) => JS_PNPM_CHECK,
        (JsManager::Pnpm, false) => JS_PNPM_CHECK_FALLBACK,
    }
}

// ── Go plans ──
const GO_FMT: Planned = Planned {
    name: "gofmt",
    program: "gofmt",
    args: &["-l", "."],
    needs_database: false,
    needs_redis: false,
    capture_stdout: true,
    fail_on_stdout: true,
};
const GO_VET: Planned = Planned {
    name: "go vet",
    program: "go",
    args: &["vet", "./..."],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const GO_TEST_STEP: Planned = Planned {
    name: "go test",
    program: "go",
    args: &["test", "-json", "./..."],
    needs_database: true,
    needs_redis: true,
    capture_stdout: true,
    fail_on_stdout: false,
};
const GO_BUILD_STEP: Planned = Planned {
    name: "go build",
    program: "go",
    args: &["build", "./..."],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const GO_COVERAGE_STEP: Planned = Planned {
    name: "go test",
    program: "go",
    args: &[
        "test",
        "-json",
        "-coverprofile=.coding-coverage-go.out",
        "./...",
    ],
    needs_database: true,
    needs_redis: true,
    capture_stdout: true,
    fail_on_stdout: false,
};
const GO_TEST_LIST_STEP: Planned = Planned {
    name: "go test -list",
    program: "go",
    args: &["test", "-list", ".", "./..."],
    needs_database: false,
    needs_redis: false,
    capture_stdout: true,
    fail_on_stdout: false,
};
/// Go integration tests run uncached (`-count=1`) so tests that hit external services are not
/// answered from the test cache.
const GO_INTEGRATION_TEST_STEP: Planned = Planned {
    name: "go test",
    program: "go",
    args: &["test", "-json", "-count=1", "./..."],
    needs_database: true,
    needs_redis: true,
    capture_stdout: true,
    fail_on_stdout: false,
};
const GO_LINT: &[Planned] = &[GO_FMT, GO_VET];
const GO_TEST_PLAN: &[Planned] = &[GO_TEST_STEP];
const GO_COVERAGE: &[Planned] = &[GO_COVERAGE_STEP];
const GO_TEST_LIST: &[Planned] = &[GO_TEST_LIST_STEP];
const GO_CHECK: &[Planned] = &[GO_FMT, GO_VET, GO_TEST_STEP];
const GO_INTEGRATION_TEST_PLAN: &[Planned] = &[GO_INTEGRATION_TEST_STEP];
const GO_INTEGRATION_CHECK: &[Planned] = &[GO_FMT, GO_VET, GO_INTEGRATION_TEST_STEP];
const GO_BUILD: &[Planned] = &[GO_BUILD_STEP];

// ── C/C++ plans ──
const CLANG_FORMAT_CHECK: Planned = Planned {
    name: "clang-format",
    program: "clang-format",
    args: &[
        "--dry-run",
        "--Werror",
        "--style=file",
        "--fallback-style=LLVM",
    ],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const CMAKE_CONFIGURE: Planned = Planned {
    name: "cmake configure",
    program: "cmake",
    args: &["-S", ".", "-B", ".coding-build", "-DCMAKE_BUILD_TYPE=Debug"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const CMAKE_BUILD_STEP: Planned = Planned {
    name: "cmake build",
    program: "cmake",
    args: &["--build", ".coding-build"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const CTEST_STEP: Planned = Planned {
    name: "ctest",
    program: "ctest",
    args: &["--test-dir", ".coding-build", "--output-on-failure"],
    needs_database: true,
    needs_redis: true,
    capture_stdout: false,
    fail_on_stdout: false,
};
const MAKE_BUILD_STEP: Planned = Planned {
    name: "make",
    program: "make",
    args: &[],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const MAKE_TEST_STEP: Planned = Planned {
    name: "make test",
    program: "make",
    args: &["test"],
    needs_database: true,
    needs_redis: true,
    capture_stdout: false,
    fail_on_stdout: false,
};
const C_CMAKE_LINT: &[Planned] = &[CLANG_FORMAT_CHECK];
const C_CMAKE_BUILD: &[Planned] = &[CMAKE_CONFIGURE, CMAKE_BUILD_STEP];
const C_CMAKE_TEST: &[Planned] = &[CMAKE_CONFIGURE, CMAKE_BUILD_STEP, CTEST_STEP];
const C_CMAKE_CHECK: &[Planned] = &[
    CLANG_FORMAT_CHECK,
    CMAKE_CONFIGURE,
    CMAKE_BUILD_STEP,
    CTEST_STEP,
];
const C_MAKE_LINT: &[Planned] = &[CLANG_FORMAT_CHECK];
const C_MAKE_BUILD: &[Planned] = &[MAKE_BUILD_STEP];
const C_MAKE_TEST: &[Planned] = &[MAKE_BUILD_STEP, MAKE_TEST_STEP];
const C_MAKE_CHECK: &[Planned] = &[CLANG_FORMAT_CHECK, MAKE_BUILD_STEP, MAKE_TEST_STEP];

/// C coverage: build with gcov instrumentation and let `gcovr` write Cobertura XML.
const CMAKE_COVERAGE_CONFIGURE: Planned = Planned {
    name: "cmake configure",
    program: "cmake",
    args: &[
        "-S",
        ".",
        "-B",
        ".coding-build",
        "-DCMAKE_BUILD_TYPE=Debug",
        "-DCMAKE_C_FLAGS=--coverage",
        "-DCMAKE_CXX_FLAGS=--coverage",
        "-DCMAKE_EXE_LINKER_FLAGS=--coverage",
    ],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};

// ── Java plans ──
const JAVA_GOOGLE_FORMAT: Planned = Planned {
    name: "google-java-format",
    program: "google-java-format",
    args: &["--dry-run", "--set-exit-if-changed"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const GCOVR_STEP: Planned = Planned {
    name: "gcovr",
    program: "gcovr",
    args: &["--xml", "-o", ".coding-coverage-c.xml", "--root", "."],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const C_CMAKE_COVERAGE: &[Planned] = &[
    CMAKE_COVERAGE_CONFIGURE,
    CMAKE_BUILD_STEP,
    CTEST_STEP,
    GCOVR_STEP,
];
const C_MAKE_COVERAGE: &[Planned] = &[MAKE_BUILD_STEP, MAKE_TEST_STEP, GCOVR_STEP];

/// C test discovery through `CTest`'s registered test list (`CMake` trees only).
const CTEST_LIST_STEP: Planned = Planned {
    name: "ctest -N",
    program: "ctest",
    args: &["--test-dir", ".coding-build", "-N"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: true,
    fail_on_stdout: false,
};
const C_CMAKE_TEST_LIST: &[Planned] = &[CMAKE_CONFIGURE, CTEST_LIST_STEP];

const MAVEN_TEST_STEP: Planned = Planned {
    name: "mvn test",
    program: "mvn",
    args: &["-B", "-Dstyle.color=never", "test"],
    needs_database: true,
    needs_redis: true,
    capture_stdout: true,
    fail_on_stdout: false,
};
const MAVEN_BUILD_STEP: Planned = Planned {
    name: "mvn package",
    program: "mvn",
    args: &["-B", "-DskipTests", "package"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const GRADLE_TEST_STEP: Planned = Planned {
    name: "gradle test",
    program: "gradle",
    args: &["--no-daemon", "test"],
    needs_database: true,
    needs_redis: true,
    capture_stdout: true,
    fail_on_stdout: false,
};
const GRADLE_BUILD_STEP: Planned = Planned {
    name: "gradle assemble",
    program: "gradle",
    args: &["--no-daemon", "assemble"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
/// The fixed, runner-owned Gradle init script written beside a Gradle coverage tree before its
/// test step runs. Gradle's `jacoco` plugin writes only the HTML report unless XML is enabled;
/// this script enables `reports.xml.required` for every `JaCoCoReport` task so
/// `jacocoTestReport` produces `build/reports/jacoco/test/jacocoTestReport.xml`. Both the path
/// and the content are compiled in: a job payload cannot choose a script path or arguments.
pub const GRADLE_JACOCO_INIT_SCRIPT: &str = ".coding-jacoco.init.gradle";
/// The content written to [`GRADLE_JACOCO_INIT_SCRIPT`].
pub const GRADLE_JACOCO_INIT_CONTENT: &str = "allprojects {
  plugins.withId('jacoco') {
    tasks.withType(org.gradle.testing.jacoco.tasks.JacocoReport).configureEach {
      reports.xml.required = true
    }
  }
}
";

/// Java coverage: `JaCoCo`'s Maven plugin is invoked by full coordinates so a project whose `pom`
/// does not configure `JaCoCo` still instruments, runs tests and writes
/// `target/site/jacoco/jacoco.xml`. The Gradle plan needs the project's `jacoco` plugin (checked
/// at plan time by [`gradle_has_jacoco`]), runs with the runner-owned init script
/// [`GRADLE_JACOCO_INIT_SCRIPT`] that enables the XML report, and writes the report via
/// `jacocoTestReport`.
const MAVEN_COVERAGE_STEP: Planned = Planned {
    name: "mvn test",
    program: "mvn",
    args: &[
        "-B",
        "-Dstyle.color=never",
        "org.jacoco:jacoco-maven-plugin:0.8.12:prepare-agent",
        "test",
        "org.jacoco:jacoco-maven-plugin:0.8.12:report",
    ],
    needs_database: true,
    needs_redis: true,
    capture_stdout: true,
    fail_on_stdout: false,
};
const GRADLE_COVERAGE_STEP: Planned = Planned {
    name: "gradle test",
    program: "gradle",
    args: &[
        "--no-daemon",
        "--init-script",
        GRADLE_JACOCO_INIT_SCRIPT,
        "test",
        "jacocoTestReport",
    ],
    needs_database: true,
    needs_redis: true,
    capture_stdout: true,
    fail_on_stdout: false,
};
const JAVA_MAVEN_COVERAGE: &[Planned] = &[MAVEN_COVERAGE_STEP];
const JAVA_GRADLE_COVERAGE: &[Planned] = &[GRADLE_COVERAGE_STEP];
const JAVA_LINT: &[Planned] = &[JAVA_GOOGLE_FORMAT];
const JAVA_MAVEN_TEST: &[Planned] = &[MAVEN_TEST_STEP];
const JAVA_MAVEN_BUILD: &[Planned] = &[MAVEN_BUILD_STEP];
const JAVA_MAVEN_CHECK: &[Planned] = &[JAVA_GOOGLE_FORMAT, MAVEN_TEST_STEP];
const JAVA_GRADLE_TEST: &[Planned] = &[GRADLE_TEST_STEP];
const JAVA_GRADLE_BUILD: &[Planned] = &[GRADLE_BUILD_STEP];
const JAVA_GRADLE_CHECK: &[Planned] = &[JAVA_GOOGLE_FORMAT, GRADLE_TEST_STEP];
/// Maven Failsafe integration tests: `verify` runs the integration-test phase and reads
/// `target/failsafe-reports`.
const MAVEN_VERIFY_STEP: Planned = Planned {
    name: "mvn verify",
    program: "mvn",
    args: &["-B", "-Dstyle.color=never", "verify"],
    needs_database: true,
    needs_redis: true,
    capture_stdout: true,
    fail_on_stdout: false,
};
/// Gradle integration tests: the conventional `integrationTest` task.
const GRADLE_INTEGRATION_TEST_STEP: Planned = Planned {
    name: "gradle integrationTest",
    program: "gradle",
    args: &["--no-daemon", "integrationTest"],
    needs_database: true,
    needs_redis: true,
    capture_stdout: true,
    fail_on_stdout: false,
};
const JAVA_MAVEN_INTEGRATION_TEST: &[Planned] = &[MAVEN_VERIFY_STEP];
const JAVA_MAVEN_INTEGRATION_CHECK: &[Planned] = &[JAVA_GOOGLE_FORMAT, MAVEN_VERIFY_STEP];
const JAVA_GRADLE_INTEGRATION_TEST: &[Planned] = &[GRADLE_INTEGRATION_TEST_STEP];
const JAVA_GRADLE_INTEGRATION_CHECK: &[Planned] =
    &[JAVA_GOOGLE_FORMAT, GRADLE_INTEGRATION_TEST_STEP];

// ── C# plans ──
const DOTNET_FORMAT_STEP: Planned = Planned {
    name: "dotnet format",
    program: "dotnet",
    args: &["format", "--verify-no-changes"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
const DOTNET_TEST_STEP: Planned = Planned {
    name: "dotnet test",
    program: "dotnet",
    args: &["test"],
    needs_database: true,
    needs_redis: true,
    capture_stdout: true,
    fail_on_stdout: false,
};
/// C# coverage: coverlet's `XPlat Code Coverage` collector writes
/// `.coding-coverage/<guid>/coverage.cobertura.xml` (the test project needs coverlet.collector).
const DOTNET_COVERAGE_STEP: Planned = Planned {
    name: "dotnet test",
    program: "dotnet",
    args: &[
        "test",
        "--collect:XPlat Code Coverage",
        "--results-directory",
        ".coding-coverage",
    ],
    needs_database: true,
    needs_redis: true,
    capture_stdout: true,
    fail_on_stdout: false,
};
/// C# test-name discovery through `dotnet test --list-tests`.
const DOTNET_TEST_LIST_STEP: Planned = Planned {
    name: "dotnet test --list-tests",
    program: "dotnet",
    args: &["test", "--list-tests"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: true,
    fail_on_stdout: false,
};
const CSHARP_TEST_LIST: &[Planned] = &[DOTNET_TEST_LIST_STEP];
const DOTNET_BUILD_STEP: Planned = Planned {
    name: "dotnet build",
    program: "dotnet",
    args: &["build"],
    needs_database: false,
    needs_redis: false,
    capture_stdout: false,
    fail_on_stdout: false,
};
/// C# integration tests: `dotnet test --filter Category=Integration` selects tests marked with
/// the conventional `Category=Integration` trait.
const DOTNET_INTEGRATION_TEST_STEP: Planned = Planned {
    name: "dotnet test",
    program: "dotnet",
    args: &["test", "--filter", "Category=Integration"],
    needs_database: true,
    needs_redis: true,
    capture_stdout: true,
    fail_on_stdout: false,
};
const CSHARP_LINT: &[Planned] = &[DOTNET_FORMAT_STEP];
const CSHARP_TEST_PLAN: &[Planned] = &[DOTNET_TEST_STEP];
const CSHARP_COVERAGE: &[Planned] = &[DOTNET_COVERAGE_STEP];
const CSHARP_BUILD: &[Planned] = &[DOTNET_BUILD_STEP];
const CSHARP_CHECK: &[Planned] = &[DOTNET_FORMAT_STEP, DOTNET_TEST_STEP];
const CSHARP_INTEGRATION_TEST: &[Planned] = &[DOTNET_INTEGRATION_TEST_STEP];
const CSHARP_INTEGRATION_CHECK: &[Planned] = &[DOTNET_FORMAT_STEP, DOTNET_INTEGRATION_TEST_STEP];

/// The command plan for a `(profile, kind)` pair. `None` means this runner cannot execute it —
/// an unimplemented kind, or a kind the profile has no gate for — and the runner reports
/// `unsupported` rather than guessing.
#[must_use]
pub fn plan(profile: Profile, kind: JobKind) -> Option<&'static [Planned]> {
    plan_with(profile, kind, &JobOptions::default())
}

/// The argv a planned step runs with under this job's options: the step's static argv plus the
/// test filter where the step honours one (cargo nextest and llvm-cov get `-E <filter>`; `pytest`
/// gets `-k <filter>`; `go test` gets `-run`; `ctest` gets `-R`; `dotnet test` gets `--filter`;
/// Maven `test` gets `-Dtest=<filter>` and `verify` gets `-Dit.test=<filter>`; Gradle `test` and
/// `integrationTest` get `--tests <filter>` after the task; `bun test` gets `-t <filter>`; npm
/// and pnpm test scripts get the filter passed through after `--`). The filter is one argv
/// element — no shell is involved.
#[must_use]
pub fn step_argv<'a>(step: &'a Planned, test_filter: Option<&'a str>) -> Vec<String> {
    step_argv_with_race(step, test_filter, false)
}

/// [`step_argv`] plus the Go race detector flag (`input.options.race`): `go test` gets `-race`
/// right after the subcommand, before package patterns.
#[must_use]
pub fn step_argv_with_race<'a>(
    step: &'a Planned,
    test_filter: Option<&'a str>,
    race: bool,
) -> Vec<String> {
    let mut argv: Vec<String> = Vec::with_capacity(step.args.len() + 4);
    if step.name == "go test" && race {
        if let Some((first, rest)) = step.args.split_first() {
            argv.push((*first).to_owned());
            argv.push("-race".to_owned());
            argv.extend(rest.iter().map(|arg| (*arg).to_owned()));
        }
    } else {
        argv.extend(step.args.iter().map(|arg| (*arg).to_owned()));
    }
    if let Some(filter) = test_filter {
        if step.program == "cargo-nextest" || step.name == "cargo llvm-cov" {
            argv.push("-E".to_owned());
            argv.push(filter.to_owned());
        } else if step.name == "pytest" {
            argv.push("-k".to_owned());
            argv.push(filter.to_owned());
        } else if step.name == "go test" {
            argv.push("-run".to_owned());
            argv.push(filter.to_owned());
        } else if step.name == "ctest" {
            argv.push("-R".to_owned());
            argv.push(filter.to_owned());
        } else if step.name == "dotnet test" {
            argv.push("--filter".to_owned());
            argv.push(filter.to_owned());
        } else if step.name == "mvn test" {
            argv.push(format!("-Dtest={filter}"));
        } else if step.name == "mvn verify" {
            argv.push(format!("-Dit.test={filter}"));
        } else if step.name == "gradle test" || step.name == "gradle integrationTest" {
            // Gradle binds `--tests` to the task immediately before it. In the coverage plan
            // `test jacocoTestReport` follows each other, so putting `--tests` at the end would
            // filter jacocoTestReport (an unknown option) instead of the test task. Insert the
            // option immediately after the test task token (`test` or `integrationTest`) in both
            // the normal and coverage argv.
            let task = if step.name == "gradle integrationTest" {
                "integrationTest"
            } else {
                "test"
            };
            if let Some(index) = argv.iter().position(|arg| arg == task) {
                argv.insert(index + 1, filter.to_owned());
                argv.insert(index + 1, "--tests".to_owned());
            } else {
                argv.push("--tests".to_owned());
                argv.push(filter.to_owned());
            }
        } else if step.name == "bun test" {
            argv.push("-t".to_owned());
            argv.push(filter.to_owned());
        } else if step.name == "npm test" || step.name == "pnpm test" {
            // npm/pnpm run the project's test script through `npm test -- <args>`; the filter
            // passes through as one argument to whatever runner the script invokes.
            argv.push("--".to_owned());
            argv.push(filter.to_owned());
        }
    }
    argv
}

/// Append `no_fail_fast`, `partition` and `test_threads` to the Rust test steps. Validation
/// refuses them on every other profile, so a step that takes none of them is left alone. Each
/// is one `--flag=value` element, which `cargo llvm-cov` forwards to nextest unchanged.
pub fn apply_test_run_options(step: &Planned, options: &JobOptions, argv: &mut Vec<String>) {
    let nextest = step.name == RUST_NEXTEST.name || step.name == RUST_COVERAGE_STEP.name;
    if options.no_fail_fast && (nextest || step.name == RUST_DOCTEST.name) {
        argv.push("--no-fail-fast".to_owned());
    }
    if !nextest {
        return;
    }
    if let Some(partition) = &options.partition {
        argv.push(format!("--partition={partition}"));
    }
    if let Some(threads) = options.test_threads {
        argv.push(format!("--test-threads={threads}"));
    }
}

/// Limit a Rust step to `input.options.packages`, `features` and `test_targets`. The formatter
/// takes the packages, every step that compiles also the features, and the test suite the test
/// targets. Each name is part of one `--flag=value` element and stands before a `--`.
pub fn apply_build_selection(step: &Planned, options: &JobOptions, argv: &mut Vec<String>) {
    let suite = [
        RUST_NEXTEST.name,
        RUST_COVERAGE_STEP.name,
        RUST_TEST_LIST_STEP.name,
    ]
    .contains(&step.name);
    let compiles =
        suite || [RUST_CLIPPY.name, RUST_DOCTEST.name, RUST_BUILD_STEP.name].contains(&step.name);
    if !compiles && step.name != RUST_FMT.name {
        return;
    }
    let mut selection: Vec<String> = options
        .packages
        .iter()
        .map(|package| format!("--package={package}"))
        .collect();
    if compiles && !options.features.is_empty() {
        selection.push(format!("--features={}", options.features.join(",")));
    }
    if suite {
        selection.extend(
            options
                .test_targets
                .iter()
                .map(|target| format!("--test={target}")),
        );
    }
    let at = argv
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(argv.len());
    argv.splice(at..at, selection);
}

/// Append the job's allowlisted `input.options.build_args` to a planned step's argv in the
/// position its tool expects: Go flags right after the subcommand (before package patterns) and
/// Maven, Gradle and `dotnet` arguments at the end. Entries meant for another tool are skipped.
pub fn apply_build_args(step: &Planned, build_args: &[String], argv: &mut Vec<String>) {
    let extra = crate::runner::command::build_args_for_program(step.program, build_args);
    if extra.is_empty() {
        return;
    }
    if step.program == "go" {
        let at = usize::from(!argv.is_empty());
        for (offset, arg) in extra.into_iter().enumerate() {
            argv.insert(at + offset, arg);
        }
    } else {
        argv.extend(extra);
    }
}

/// The integration-test plan for a `(profile, kind)` pair when `input.options.integration` is set.
fn integration_plan(
    profile: Profile,
    kind: JobKind,
    java: JavaBuild,
) -> Option<&'static [Planned]> {
    Some(match (profile, kind) {
        (Profile::Java, JobKind::Test) => match java {
            JavaBuild::Maven => JAVA_MAVEN_INTEGRATION_TEST,
            JavaBuild::Gradle => JAVA_GRADLE_INTEGRATION_TEST,
        },
        (Profile::Java, JobKind::Check) => match java {
            JavaBuild::Maven => JAVA_MAVEN_INTEGRATION_CHECK,
            JavaBuild::Gradle => JAVA_GRADLE_INTEGRATION_CHECK,
        },
        (Profile::Go, JobKind::Test) => GO_INTEGRATION_TEST_PLAN,
        (Profile::Go, JobKind::Check) => GO_INTEGRATION_CHECK,
        (Profile::CSharp, JobKind::Test) => CSHARP_INTEGRATION_TEST,
        (Profile::CSharp, JobKind::Check) => CSHARP_INTEGRATION_CHECK,
        _ => return None,
    })
}

/// The bounded command test-name discovery plan for a `(profile, toolchain)` pair, when one
/// exists. `None` means the profile has no command lister here: JavaScript and Java are listed
/// statically from their conventions in [`discovery`], and a Makefile-only C tree has no lister,
/// so that case answers `unsupported` with the reason rather than guessing.
#[must_use]
pub fn test_list_plan(profile: Profile, _js: JsManager, c: CBuild) -> Option<&'static [Planned]> {
    Some(match profile {
        Profile::Rust => RUST_TEST_LIST,
        Profile::Python => PYTHON_TEST_LIST,
        Profile::Go => GO_TEST_LIST,
        Profile::C => match c {
            CBuild::Cmake => C_CMAKE_TEST_LIST,
            CBuild::Make => return None,
        },
        Profile::CSharp => CSHARP_TEST_LIST,
        Profile::Js | Profile::Java => return None,
    })
}

/// The command plan for a `(profile, kind)` pair under this job's options.
#[must_use]
pub fn plan_with(
    profile: Profile,
    kind: JobKind,
    options: &JobOptions,
) -> Option<&'static [Planned]> {
    plan_with_toolchains(
        profile,
        kind,
        options,
        JsManager::Npm,
        CBuild::Cmake,
        JavaBuild::Maven,
    )
}

/// The command plan for a `(profile, kind)` pair in a materialised tree: identical to
/// [`plan_with_toolchains`] except that JS lint, build and check plans read `package.json` and
/// fall back to the image's bundled `eslint`/`prettier`/`tsc` when the corresponding package
/// script is absent. Format/lock are mutating kinds and handled by [`mutate`].
#[must_use]
pub fn plan_with_tree(
    profile: Profile,
    kind: JobKind,
    options: &JobOptions,
    js: JsManager,
    c: CBuild,
    java: JavaBuild,
    dir: &Path,
) -> Option<&'static [Planned]> {
    if profile == Profile::Js && !(options.coverage && kind == JobKind::Test) {
        let has_lint = js_has_script(dir, "lint");
        let has_build = js_has_script(dir, "build");
        match kind {
            JobKind::Lint => return Some(js_lint_plan(js, has_lint)),
            JobKind::Build => return Some(js_build_plan(js, has_build)),
            JobKind::Check => return Some(js_check_plan(js, has_lint)),
            _ => {}
        }
    }
    plan_with_toolchains(profile, kind, options, js, c, java)
}

/// Whether the doctests stay out of a Rust test plan. They run once per job set, in the first
/// shard; a filter and named test targets select from the suite, and `--doc` cannot be combined
/// with `--test`.
fn skips_doctests(options: &JobOptions) -> bool {
    let later_shard = options
        .partition
        .as_deref()
        .and_then(crate::domain::parse_test_partition)
        .is_some_and(|(shard, _)| shard > 1);
    options.skip_doc_tests
        || options.test_filter.is_some()
        || !options.test_targets.is_empty()
        || later_shard
}

/// The command plan for a `(profile, kind)` pair with the lockfile-selected JavaScript package
/// manager, the marker-selected C/C++ build tool and the marker-selected Java build tool. `None`
/// means this runner cannot execute it — an unimplemented kind, or a kind the profile has no gate
/// for — and the runner reports `unsupported` rather than guessing.
#[must_use]
pub fn plan_with_toolchains(
    profile: Profile,
    kind: JobKind,
    options: &JobOptions,
    js: JsManager,
    c: CBuild,
    java: JavaBuild,
) -> Option<&'static [Planned]> {
    if options.integration {
        return integration_plan(profile, kind, java);
    }
    // A coverage run uses the profile's coverage-aware test plan. JavaScript coverage only has a
    // plan for bun; npm/pnpm keep their normal test plan and `coverage.rs` reports the explicit
    // `computed: false` reason.
    if options.coverage && kind == JobKind::Test {
        match profile {
            Profile::Rust => return Some(RUST_COVERAGE),
            Profile::Python => return Some(PYTHON_COVERAGE),
            Profile::Go => return Some(GO_COVERAGE),
            Profile::Js if js == JsManager::Bun => return Some(JS_BUN_COVERAGE),
            Profile::Js => {}
            Profile::C => {
                return Some(match c {
                    CBuild::Cmake => C_CMAKE_COVERAGE,
                    CBuild::Make => C_MAKE_COVERAGE,
                });
            }
            Profile::Java => {
                return Some(match java {
                    JavaBuild::Maven => JAVA_MAVEN_COVERAGE,
                    JavaBuild::Gradle => JAVA_GRADLE_COVERAGE,
                });
            }
            Profile::CSharp => return Some(CSHARP_COVERAGE),
        }
    }
    let skip_doctests = skips_doctests(options);
    Some(match (profile, kind) {
        (Profile::Rust, JobKind::Test) if skip_doctests => RUST_TEST_LITE,
        (Profile::Rust, JobKind::Check) if skip_doctests => RUST_CHECK_LITE,
        (Profile::Rust, JobKind::Test) => RUST_TEST,
        (Profile::Rust, JobKind::Lint) => RUST_LINT,
        (Profile::Rust, JobKind::Build) => RUST_BUILD,
        (Profile::Rust, JobKind::Check) => RUST_CHECK,
        (Profile::Python, JobKind::Test) => PYTHON_TEST,
        (Profile::Python, JobKind::Lint) => PYTHON_LINT,
        (Profile::Python, JobKind::Check) => PYTHON_CHECK,
        (Profile::Js, JobKind::Lint) => match js {
            JsManager::Bun => JS_BUN_LINT,
            JsManager::Npm => JS_NPM_LINT,
            JsManager::Pnpm => JS_PNPM_LINT,
        },
        (Profile::Js, JobKind::Test) => match js {
            JsManager::Bun => JS_BUN_TEST,
            JsManager::Npm => JS_NPM_TEST,
            JsManager::Pnpm => JS_PNPM_TEST,
        },
        (Profile::Js, JobKind::Build) => match js {
            JsManager::Bun => JS_BUN_BUILD,
            JsManager::Npm => JS_NPM_BUILD,
            JsManager::Pnpm => JS_PNPM_BUILD,
        },
        (Profile::Js, JobKind::Check) => match js {
            JsManager::Bun => JS_BUN_CHECK,
            JsManager::Npm => JS_NPM_CHECK,
            JsManager::Pnpm => JS_PNPM_CHECK,
        },
        (Profile::Go, JobKind::Lint) => GO_LINT,
        (Profile::Go, JobKind::Test) => GO_TEST_PLAN,
        (Profile::Go, JobKind::Build) => GO_BUILD,
        (Profile::Go, JobKind::Check) => GO_CHECK,
        (Profile::C, JobKind::Lint) => match c {
            CBuild::Cmake => C_CMAKE_LINT,
            CBuild::Make => C_MAKE_LINT,
        },
        (Profile::C, JobKind::Test) => match c {
            CBuild::Cmake => C_CMAKE_TEST,
            CBuild::Make => C_MAKE_TEST,
        },
        (Profile::C, JobKind::Build) => match c {
            CBuild::Cmake => C_CMAKE_BUILD,
            CBuild::Make => C_MAKE_BUILD,
        },
        (Profile::C, JobKind::Check) => match c {
            CBuild::Cmake => C_CMAKE_CHECK,
            CBuild::Make => C_MAKE_CHECK,
        },
        (Profile::Java, JobKind::Lint) => JAVA_LINT,
        (Profile::Java, JobKind::Test) => match java {
            JavaBuild::Maven => JAVA_MAVEN_TEST,
            JavaBuild::Gradle => JAVA_GRADLE_TEST,
        },
        (Profile::Java, JobKind::Build) => match java {
            JavaBuild::Maven => JAVA_MAVEN_BUILD,
            JavaBuild::Gradle => JAVA_GRADLE_BUILD,
        },
        (Profile::Java, JobKind::Check) => match java {
            JavaBuild::Maven => JAVA_MAVEN_CHECK,
            JavaBuild::Gradle => JAVA_GRADLE_CHECK,
        },
        (Profile::CSharp, JobKind::Lint) => CSHARP_LINT,
        (Profile::CSharp, JobKind::Test) => CSHARP_TEST_PLAN,
        (Profile::CSharp, JobKind::Build) => CSHARP_BUILD,
        (Profile::CSharp, JobKind::Check) => CSHARP_CHECK,
        // Python has no `build` gate in the estate's archetype. Inventing one would produce a
        // verdict CI never gives, so this runner says `unsupported` instead. C and C# have no
        // lockfile gate, and the remaining kinds belong to other milestones (analysis, scans,
        // GitHub, parity).
        _ => return None,
    })
}

#[cfg(test)]
mod runner_plan_tests {
    use super::*;

    #[test]
    fn only_plans_that_run_tests_get_a_database() {
        for kind in [JobKind::Test, JobKind::Check] {
            assert!(needs_database(kind), "{kind:?} runs a test suite");
        }
        for kind in [JobKind::Lint, JobKind::Build, JobKind::Scan] {
            assert!(!needs_database(kind), "{kind:?} must not pay for a cluster");
        }
    }

    #[test]
    fn only_plans_that_run_tests_get_a_redis() {
        for kind in [JobKind::Test, JobKind::Check] {
            assert!(needs_redis(kind), "{kind:?} runs a test suite");
        }
        for kind in [JobKind::Lint, JobKind::Build, JobKind::Scan] {
            assert!(!needs_redis(kind), "{kind:?} must not pay for a server");
        }
    }

    #[test]
    fn only_the_last_step_of_a_test_plan_asks_for_a_database() {
        // The cluster is started lazily, so a step that does not need one must never start it:
        // in the measured failure of 2026-11-15 the cluster died during fmt/clippy's idle
        // window, and the failed `cargo test` that followed read as a bad repository.
        for profile in [
            Profile::Rust,
            Profile::Python,
            Profile::Js,
            Profile::Go,
            Profile::C,
            Profile::Java,
            Profile::CSharp,
        ] {
            for kind in [JobKind::Test, JobKind::Check] {
                let plan = plan(profile, kind).expect("runnable kind");
                let last = plan.last().expect("a plan has at least one step");
                for step in plan {
                    let expected = std::ptr::eq(step, last);
                    assert_eq!(
                        step.needs_database, expected,
                        "{profile:?}/{kind:?}: {} has the wrong database flag",
                        step.name
                    );
                    assert_eq!(
                        step.needs_redis, expected,
                        "{profile:?}/{kind:?}: {} has the wrong Redis flag",
                        step.name
                    );
                }
            }
        }
        for (profile, kind) in [
            (Profile::Rust, JobKind::Lint),
            (Profile::Rust, JobKind::Build),
            (Profile::Python, JobKind::Lint),
            (Profile::Js, JobKind::Lint),
            (Profile::Js, JobKind::Build),
            (Profile::Go, JobKind::Lint),
            (Profile::Go, JobKind::Build),
            (Profile::C, JobKind::Lint),
            (Profile::C, JobKind::Build),
            (Profile::Java, JobKind::Lint),
            (Profile::Java, JobKind::Build),
            (Profile::CSharp, JobKind::Lint),
            (Profile::CSharp, JobKind::Build),
        ] {
            for step in plan(profile, kind).expect("runnable kind") {
                assert!(
                    !step.needs_database && !step.needs_redis,
                    "{profile:?}/{kind:?}: {} must not start a cluster or a server",
                    step.name
                );
            }
        }
    }

    #[test]
    fn only_runnable_kinds_have_a_plan() {
        for profile in [
            Profile::Rust,
            Profile::Python,
            Profile::Js,
            Profile::Go,
            Profile::C,
            Profile::Java,
            Profile::CSharp,
        ] {
            for kind in [JobKind::Test, JobKind::Lint, JobKind::Check] {
                assert!(plan(profile, kind).is_some(), "{profile:?}/{kind:?}");
            }
        }
        for profile in [
            Profile::Rust,
            Profile::Js,
            Profile::Go,
            Profile::C,
            Profile::Java,
            Profile::CSharp,
        ] {
            assert!(plan(profile, JobKind::Build).is_some(), "{profile:?}/build");
        }
        assert!(
            plan(Profile::Python, JobKind::Build).is_none(),
            "python has no build gate in the archetype"
        );
        assert!(
            plan(Profile::C, JobKind::Lock).is_none(),
            "C/C++ has no lockfile kind"
        );
        assert!(
            plan(Profile::Java, JobKind::Lock).is_none(),
            "Java has no lockfile kind"
        );
        assert!(
            plan(Profile::CSharp, JobKind::Lock).is_none(),
            "C# has no lockfile kind"
        );
        for profile in [
            Profile::Rust,
            Profile::Python,
            Profile::Js,
            Profile::Go,
            Profile::C,
            Profile::Java,
            Profile::CSharp,
        ] {
            for kind in [
                JobKind::Format,
                JobKind::Lock,
                JobKind::Analyze,
                JobKind::Scan,
                JobKind::GithubOp,
                JobKind::DependencyUpgrade,
                JobKind::CrateMap,
                JobKind::ParityOpenapi,
                JobKind::ParitySchema,
                JobKind::ParityBehaviour,
                JobKind::ParityPerf,
            ] {
                assert!(
                    plan(profile, kind).is_none(),
                    "{profile:?}/{kind:?} must be unsupported"
                );
            }
        }
    }

    #[test]
    fn the_check_plan_is_lint_then_test() {
        // `check` claims to run every check the toolchain runs. If it is not literally the two
        // plans it advertises, it drifts — which is exactly how it kept a plain `cargo test`
        // after the `test` kind moved to nextest.
        let check = plan(Profile::Rust, JobKind::Check).expect("runnable kind");
        let mut expected = Vec::new();
        expected.extend_from_slice(plan(Profile::Rust, JobKind::Lint).expect("runnable kind"));
        expected.extend_from_slice(plan(Profile::Rust, JobKind::Test).expect("runnable kind"));
        assert_eq!(check, expected.as_slice());
    }

    fn argv_with(step: &Planned, options: &JobOptions) -> Vec<String> {
        let mut argv = step_argv(step, options.test_filter.as_deref());
        apply_test_run_options(step, options, &mut argv);
        argv
    }

    #[test]
    fn default_options_leave_every_rust_test_argv_unchanged() {
        for step in [&RUST_DOCTEST, &RUST_NEXTEST, &RUST_COVERAGE_STEP] {
            let argv = argv_with(step, &JobOptions::default());
            assert_eq!(argv, step.args, "{}", step.name);
        }
    }

    #[test]
    fn test_run_options_reach_nextest_and_only_the_steps_that_honour_them() {
        let options = JobOptions {
            no_fail_fast: true,
            partition: Some("count:2/4".to_owned()),
            test_threads: Some(2),
            ..JobOptions::default()
        };
        for step in [&RUST_NEXTEST, &RUST_COVERAGE_STEP] {
            let argv = argv_with(step, &options);
            assert_eq!(
                argv[argv.len() - 3..],
                [
                    "--no-fail-fast",
                    "--partition=count:2/4",
                    "--test-threads=2"
                ],
                "{}",
                step.name
            );
        }
        let doctest = argv_with(&RUST_DOCTEST, &options);
        assert_eq!(doctest, ["test", "--doc", "--locked", "--no-fail-fast"]);
        for step in RUST_LINT {
            assert_eq!(argv_with(step, &options), step.args, "{}", step.name);
        }
    }

    #[test]
    fn ps1_a_selection_limits_every_rust_step() {
        let options = JobOptions {
            packages: vec!["alpha".to_owned(), "beta".to_owned()],
            features: vec!["tls".to_owned(), "alpha/x".to_owned()],
            test_targets: vec!["smoke".to_owned()],
            ..JobOptions::default()
        };
        let argv = |step: &Planned| {
            let mut argv = argv_with(step, &options);
            apply_build_selection(step, &options, &mut argv);
            argv.join(" ")
        };
        let packages = "--package=alpha --package=beta";
        let built = format!("{packages} --features=tls,alpha/x");
        assert_eq!(argv(&RUST_FMT), format!("fmt --check {packages}"));
        assert_eq!(
            argv(&RUST_CLIPPY),
            format!("clippy --all-targets --locked {built} -- -D warnings")
        );
        assert_eq!(
            argv(&RUST_DOCTEST),
            format!("test --doc --locked {built}"),
            "cargo refuses --doc together with --test"
        );
        assert_eq!(argv(&RUST_BUILD_STEP), format!("build --locked {built}"));
        for step in [&RUST_NEXTEST, &RUST_COVERAGE_STEP, &RUST_TEST_LIST_STEP] {
            let argv = argv(step);
            assert!(argv.ends_with(&format!("{built} --test=smoke")), "{argv}");
        }
    }

    #[test]
    fn ps1_no_selection_leaves_every_step_as_it_was() {
        for step in [&RUST_FMT, &RUST_CLIPPY, &RUST_DOCTEST, &RUST_NEXTEST] {
            let mut argv = step_argv(step, None);
            apply_build_selection(step, &JobOptions::default(), &mut argv);
            assert_eq!(argv, step.args, "{}", step.name);
        }
    }

    #[test]
    fn ps1_filter_and_shard_apply_inside_the_selection() {
        let options = JobOptions {
            packages: vec!["alpha".to_owned()],
            test_filter: Some("test(needle)".to_owned()),
            partition: Some("count:1/2".to_owned()),
            ..JobOptions::default()
        };
        let mut argv = step_argv(&RUST_NEXTEST, options.test_filter.as_deref());
        apply_test_run_options(&RUST_NEXTEST, &options, &mut argv);
        apply_build_selection(&RUST_NEXTEST, &options, &mut argv);
        for expected in [
            "-E",
            "test(needle)",
            "--partition=count:1/2",
            "--package=alpha",
        ] {
            assert!(
                argv.iter().any(|arg| arg == expected),
                "{expected}: {argv:?}"
            );
        }

        // After a `--` cargo hands an argument on to clippy or the test program, which would
        // build everything and only then complain, or ignore it.
        let mut argv = step_argv(&RUST_CLIPPY, options.test_filter.as_deref());
        apply_test_run_options(&RUST_CLIPPY, &options, &mut argv);
        apply_build_selection(&RUST_CLIPPY, &options, &mut argv);
        let at = |wanted: &str| argv.iter().position(|arg| arg == wanted);
        let package = at("--package=alpha").expect("the package");
        assert!(package < at("--").expect("a separator"), "{argv:?}");
    }

    #[test]
    fn ps1_named_test_targets_leave_the_doctests_out() {
        let names = |options: &JobOptions| -> Vec<&str> {
            plan_with(Profile::Rust, JobKind::Test, options)
                .expect("plan")
                .iter()
                .map(|step| step.name)
                .collect()
        };
        let targets = JobOptions {
            test_targets: vec!["smoke".to_owned()],
            ..JobOptions::default()
        };
        assert_eq!(names(&targets), [RUST_NEXTEST.name]);
        let packages = JobOptions {
            packages: vec!["alpha".to_owned()],
            ..JobOptions::default()
        };
        assert_eq!(names(&packages), [RUST_DOCTEST.name, RUST_NEXTEST.name]);
    }

    #[test]
    fn doctests_run_in_the_first_shard_only() {
        let names = |partition: &str| -> Vec<&str> {
            let options = JobOptions {
                partition: Some(partition.to_owned()),
                ..JobOptions::default()
            };
            plan_with(Profile::Rust, JobKind::Test, &options)
                .expect("plan")
                .iter()
                .map(|step| step.name)
                .collect()
        };
        assert_eq!(names("count:1/3"), [RUST_DOCTEST.name, RUST_NEXTEST.name]);
        assert_eq!(names("count:2/3"), [RUST_NEXTEST.name]);
        assert_eq!(names("hash:3/3"), [RUST_NEXTEST.name]);
    }

    #[test]
    fn a_test_filter_narrows_nextest_and_pytest_and_skips_doctests() {
        let options = JobOptions {
            test_filter: Some("test(needle)".to_owned()),
            ..JobOptions::default()
        };
        let rust = plan_with(Profile::Rust, JobKind::Check, &options).expect("check");
        assert!(
            rust.iter().all(|step| step.name != "cargo test --doc"),
            "a filtered run skips doctests: {rust:?}"
        );
        let nextest = rust
            .iter()
            .find(|step| step.program == "cargo-nextest")
            .expect("nextest step");
        let argv = step_argv(nextest, options.test_filter.as_deref());
        assert_eq!(
            argv[argv.len() - 2..],
            ["-E".to_owned(), "test(needle)".to_owned()]
        );
        let python = plan(Profile::Python, JobKind::Test).expect("python test");
        let pytest = python
            .iter()
            .find(|step| step.name == "pytest")
            .expect("pytest step");
        let argv = step_argv(pytest, options.test_filter.as_deref());
        assert_eq!(
            argv[argv.len() - 2..],
            ["-k".to_owned(), "test(needle)".to_owned()]
        );
        let fmt = plan(Profile::Rust, JobKind::Lint)
            .expect("lint")
            .first()
            .expect("fmt step");
        assert_eq!(
            step_argv(fmt, options.test_filter.as_deref()),
            fmt.args
                .iter()
                .map(|arg| (*arg).to_owned())
                .collect::<Vec<_>>(),
            "a lint step ignores the test filter"
        );
        let dotnet = plan(Profile::CSharp, JobKind::Test).expect("csharp test");
        let argv = step_argv(&dotnet[0], options.test_filter.as_deref());
        assert_eq!(
            argv[argv.len() - 2..],
            ["--filter".to_owned(), "test(needle)".to_owned()]
        );
        let maven = plan_with_toolchains(
            Profile::Java,
            JobKind::Test,
            &JobOptions::default(),
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("java maven test");
        let argv = step_argv(&maven[0], options.test_filter.as_deref());
        assert_eq!(argv.last().map(String::as_str), Some("-Dtest=test(needle)"));
        let gradle = plan_with_toolchains(
            Profile::Java,
            JobKind::Test,
            &JobOptions::default(),
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Gradle,
        )
        .expect("java gradle test");
        let argv = step_argv(&gradle[0], options.test_filter.as_deref());
        assert_eq!(
            argv,
            ["--no-daemon", "test", "--tests", "test(needle)"].map(str::to_owned)
        );
    }

    #[test]
    fn a_test_filter_passes_through_to_every_js_test_runner() {
        let options = JobOptions {
            test_filter: Some("needle".to_owned()),
            ..JobOptions::default()
        };
        let bun = plan_with_toolchains(
            Profile::Js,
            JobKind::Test,
            &options,
            JsManager::Bun,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("bun test");
        let bun_test = bun
            .iter()
            .find(|step| step.name == "bun test")
            .expect("bun test step");
        let argv = step_argv(bun_test, options.test_filter.as_deref());
        assert_eq!(
            argv[argv.len() - 2..],
            ["-t".to_owned(), "needle".to_owned()]
        );
        for (manager, expected) in [(JsManager::Npm, "npm test"), (JsManager::Pnpm, "pnpm test")] {
            let plan = plan_with_toolchains(
                Profile::Js,
                JobKind::Test,
                &options,
                manager,
                CBuild::Cmake,
                JavaBuild::Maven,
            )
            .expect("js test");
            let test_step = plan
                .iter()
                .find(|step| step.name == expected)
                .expect("test step");
            let argv = step_argv(test_step, options.test_filter.as_deref());
            assert_eq!(
                argv[argv.len() - 2..],
                ["--".to_owned(), "needle".to_owned()],
                "{expected}"
            );
        }
        let check = plan_with_toolchains(
            Profile::Js,
            JobKind::Check,
            &options,
            JsManager::Bun,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("js check");
        let bun_check = check
            .iter()
            .find(|step| step.name == "bun test")
            .expect("check test step");
        let argv = step_argv(bun_check, options.test_filter.as_deref());
        assert_eq!(
            argv[argv.len() - 2..],
            ["-t".to_owned(), "needle".to_owned()],
            "check's test step is filtered too"
        );
    }

    #[test]
    fn a_gradle_coverage_test_filter_attaches_to_the_test_task_not_jacoco() {
        let options = JobOptions {
            coverage: true,
            test_filter: Some("test(needle)".to_owned()),
            ..JobOptions::default()
        };
        let gradle = plan_with_toolchains(
            Profile::Java,
            JobKind::Test,
            &options,
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Gradle,
        )
        .expect("java gradle coverage");
        let argv = step_argv(&gradle[0], options.test_filter.as_deref());
        assert_eq!(
            argv,
            [
                "--no-daemon",
                "--init-script",
                ".coding-jacoco.init.gradle",
                "test",
                "--tests",
                "test(needle)",
                "jacocoTestReport",
            ]
            .map(str::to_owned)
        );
        assert!(
            crate::runner::GRADLE_JACOCO_INIT_CONTENT.contains("reports.xml.required = true"),
            "the runner-owned init script must enable the XML report"
        );
    }

    #[test]
    fn plans_never_contain_a_shell() {
        for profile in [
            Profile::Rust,
            Profile::Python,
            Profile::Js,
            Profile::Go,
            Profile::C,
            Profile::Java,
            Profile::CSharp,
        ] {
            for kind in [JobKind::Test, JobKind::Lint, JobKind::Build, JobKind::Check] {
                let Some(planned) = plan(profile, kind) else {
                    continue;
                };
                for step in planned {
                    assert_ne!(step.program, "sh");
                    assert_ne!(step.program, "bash");
                    assert!(!step.args.contains(&"-c"));
                }
            }
        }
    }

    #[test]
    fn python_plans_are_the_archetype_commands() {
        // Drift guard: the gate's verdict is only worth something if these are the commands the
        // estate's Python CI runs (python-service.yml). Change both together or neither.
        let lint: Vec<(&str, &[&str])> = plan(Profile::Python, JobKind::Lint)
            .expect("lint")
            .iter()
            .map(|step| (step.program, step.args))
            .collect();
        assert_eq!(
            lint,
            vec![
                ("uv", &["lock", "--check"][..]),
                ("uv", &["sync", "--all-extras", "--locked"][..]),
                ("uv", &["run", "ruff", "check", "."][..]),
                (
                    "uv",
                    &[
                        "run",
                        "ruff",
                        "format",
                        "--check",
                        "--config",
                        "extend-exclude=['*.md']",
                        ".",
                    ][..],
                ),
                ("uv", &["run", "ty", "check", "src"][..]),
            ]
        );
        let test = plan(Profile::Python, JobKind::Test).expect("test");
        assert_eq!(test.len(), 2, "sync, then pytest");
        assert_eq!(test[1].name, "pytest");
        assert_eq!(test[1].args, ["run", "pytest", "-v", "--tb=short"]);
    }

    #[test]
    fn js_plans_are_lockfile_manager_specific() {
        let lint = |manager| {
            plan_with_toolchains(
                Profile::Js,
                JobKind::Lint,
                &JobOptions::default(),
                manager,
                CBuild::Cmake,
                JavaBuild::Maven,
            )
            .expect("js lint")
            .iter()
            .map(|step| (step.name, step.program, step.args))
            .collect::<Vec<_>>()
        };
        assert_eq!(
            lint(JsManager::Bun),
            vec![
                ("bun install", "bun", &["install", "--frozen-lockfile"][..]),
                ("bun run lint", "bun", &["run", "lint"][..]),
            ]
        );
        assert_eq!(
            lint(JsManager::Npm),
            vec![
                ("npm ci", "npm", &["ci"][..]),
                ("npm run lint", "npm", &["run", "lint"][..]),
            ]
        );
        assert_eq!(
            lint(JsManager::Pnpm),
            vec![
                (
                    "pnpm install",
                    "pnpm",
                    &["install", "--frozen-lockfile"][..]
                ),
                ("pnpm run lint", "pnpm", &["run", "lint"][..]),
            ]
        );
    }

    #[allow(clippy::too_many_lines)] // reason: one fixture matrix over managers, kinds and scripts.
    #[test]
    fn js_plans_fall_back_to_bundled_tools_without_package_scripts() {
        let dir = std::env::temp_dir().join(format!(
            "coding-js-scripts-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tree");
        std::fs::write(
            dir.join("package.json"),
            "{\"name\":\"x\",\"scripts\":{\"lint\":\"  \"}}\n",
        )
        .expect("package.json");
        assert!(!js_has_script(&dir, "lint"), "blank scripts are absent");
        assert!(!js_has_script(&dir, "build"));

        let steps = |kind: JobKind, manager: JsManager| {
            plan_with_tree(
                Profile::Js,
                kind,
                &JobOptions::default(),
                manager,
                CBuild::Cmake,
                JavaBuild::Maven,
                &dir,
            )
            .expect("js plan")
            .to_vec()
        };
        for (manager, install) in [
            (JsManager::Bun, "bun install"),
            (JsManager::Npm, "npm ci"),
            (JsManager::Pnpm, "pnpm install"),
        ] {
            let lint = steps(JobKind::Lint, manager);
            let names: Vec<&str> = lint.iter().map(|step| step.name).collect();
            assert_eq!(names, [install, "eslint", "prettier --check"]);
            assert_eq!(lint[1].program, "eslint");
            assert_eq!(lint[1].args, ["."]);
            assert_eq!(lint[2].program, "prettier");
            assert_eq!(lint[2].args, ["--check", "."]);

            let build = steps(JobKind::Build, manager);
            let names: Vec<&str> = build.iter().map(|step| step.name).collect();
            assert_eq!(names, [install, "tsc"]);
            assert_eq!(build[1].program, "tsc");
            assert_eq!(build[1].args, ["--noEmit"]);

            let check = steps(JobKind::Check, manager);
            let names: Vec<&str> = check.iter().map(|step| step.name).collect();
            assert_eq!(
                names,
                [
                    install,
                    "eslint",
                    "prettier --check",
                    match manager {
                        JsManager::Bun => "bun test",
                        JsManager::Npm => "npm test",
                        JsManager::Pnpm => "pnpm test",
                    },
                ]
            );
        }

        std::fs::write(
            dir.join("package.json"),
            "{\"name\":\"x\",\"scripts\":{\"lint\":\"eslint .\",\"build\":\"tsc -p .\"}}\n",
        )
        .expect("package.json");
        assert!(js_has_script(&dir, "lint"));
        assert!(js_has_script(&dir, "build"));
        let lint = plan_with_tree(
            Profile::Js,
            JobKind::Lint,
            &JobOptions::default(),
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
            &dir,
        )
        .expect("js lint");
        assert_eq!(
            lint.iter().map(|step| step.name).collect::<Vec<_>>(),
            ["npm ci", "npm run lint"]
        );
        let build = plan_with_tree(
            Profile::Js,
            JobKind::Build,
            &JobOptions::default(),
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
            &dir,
        )
        .expect("js build");
        assert_eq!(
            build.iter().map(|step| step.name).collect::<Vec<_>>(),
            ["npm ci", "npm run build"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn go_and_c_plans_select_fixed_toolchain_argv() {
        let go = plan(Profile::Go, JobKind::Check).expect("go check");
        let names: Vec<&str> = go.iter().map(|step| step.name).collect();
        assert_eq!(names, ["gofmt", "go vet", "go test"]);
        assert!(go[0].fail_on_stdout && go[0].capture_stdout);
        assert!(go[2].capture_stdout);
        let cmake = plan_with_toolchains(
            Profile::C,
            JobKind::Check,
            &JobOptions::default(),
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("c check");
        let names: Vec<&str> = cmake.iter().map(|step| step.name).collect();
        assert_eq!(
            names,
            ["clang-format", "cmake configure", "cmake build", "ctest"]
        );
        let make = plan_with_toolchains(
            Profile::C,
            JobKind::Check,
            &JobOptions::default(),
            JsManager::Npm,
            CBuild::Make,
            JavaBuild::Maven,
        )
        .expect("c make check");
        let names: Vec<&str> = make.iter().map(|step| step.name).collect();
        assert_eq!(names, ["clang-format", "make", "make test"]);
        assert!(
            plan_with_toolchains(
                Profile::C,
                JobKind::Lock,
                &JobOptions::default(),
                JsManager::Npm,
                CBuild::Cmake,
                JavaBuild::Maven,
            )
            .is_none()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn coverage_plans_switch_the_test_step_per_profile() {
        let options = JobOptions {
            coverage: true,
            ..JobOptions::default()
        };
        let rust = plan_with_toolchains(
            Profile::Rust,
            JobKind::Test,
            &options,
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("rust coverage");
        assert_eq!(rust.len(), 1);
        assert_eq!(rust[0].name, "cargo llvm-cov");
        assert!(rust[0].needs_database && rust[0].needs_redis);
        let python = plan_with_toolchains(
            Profile::Python,
            JobKind::Test,
            &options,
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("python coverage");
        assert_eq!(python.last().expect("pytest").name, "pytest");
        assert!(
            python
                .last()
                .expect("pytest")
                .args
                .iter()
                .any(|arg| arg.starts_with("--cov-report=json:"))
        );
        let go = plan_with_toolchains(
            Profile::Go,
            JobKind::Test,
            &options,
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("go coverage");
        assert!(
            go[0]
                .args
                .iter()
                .any(|arg| arg.starts_with("-coverprofile="))
        );
        let bun = plan_with_toolchains(
            Profile::Js,
            JobKind::Test,
            &options,
            JsManager::Bun,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("bun coverage");
        assert!(bun.last().expect("bun test").args.contains(&"--coverage"));
        let npm = plan_with_toolchains(
            Profile::Js,
            JobKind::Test,
            &options,
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("npm test");
        assert_eq!(npm.last().expect("npm test").name, "npm test");
        let c = plan_with_toolchains(
            Profile::C,
            JobKind::Test,
            &options,
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("c coverage");
        assert_eq!(c.last().expect("gcovr").name, "gcovr");
        let maven = plan_with_toolchains(
            Profile::Java,
            JobKind::Test,
            &options,
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("java maven coverage");
        assert_eq!(maven[0].name, "mvn test");
        assert!(
            maven[0]
                .args
                .iter()
                .any(|arg| arg == &"org.jacoco:jacoco-maven-plugin:0.8.12:prepare-agent"),
            "{:?}",
            maven[0].args
        );
        assert!(
            maven[0]
                .args
                .iter()
                .any(|arg| arg == &"org.jacoco:jacoco-maven-plugin:0.8.12:report"),
            "{:?}",
            maven[0].args
        );
        let gradle = plan_with_toolchains(
            Profile::Java,
            JobKind::Test,
            &options,
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Gradle,
        )
        .expect("java gradle coverage");
        assert_eq!(
            gradle[0].args,
            [
                "--no-daemon",
                "--init-script",
                ".coding-jacoco.init.gradle",
                "test",
                "jacocoTestReport",
            ]
        );
        let csharp = plan(Profile::CSharp, JobKind::Test).expect("csharp test");
        let csharp_cov = plan_with_toolchains(
            Profile::CSharp,
            JobKind::Test,
            &options,
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("csharp coverage");
        assert_eq!(
            csharp_cov[0].args,
            [
                "test",
                "--collect:XPlat Code Coverage",
                "--results-directory",
                ".coding-coverage",
            ]
        );
        assert_ne!(
            csharp[0].args, csharp_cov[0].args,
            "coverage uses its own dotnet test plan"
        );
    }

    #[test]
    fn race_adds_the_go_race_flag_before_packages() {
        let go = plan(Profile::Go, JobKind::Test).expect("go test");
        let argv = step_argv_with_race(&go[0], None, true);
        assert_eq!(argv, ["test", "-race", "-json", "./..."].map(str::to_owned));
        let filtered = step_argv_with_race(&go[0], Some("TestAdd"), true);
        assert_eq!(
            filtered,
            ["test", "-race", "-json", "./...", "-run", "TestAdd"].map(str::to_owned)
        );
        let no_race = step_argv_with_race(&go[0], None, false);
        assert!(!no_race.iter().any(|arg| arg == "-race"));
        let nextest = &plan(Profile::Rust, JobKind::Test).expect("rust test")[1];
        let argv = step_argv_with_race(nextest, Some("test(a)"), true);
        assert_eq!(
            argv[argv.len() - 2..],
            ["-E".to_owned(), "test(a)".to_owned()]
        );
    }

    #[test]
    fn test_list_plans_exist_only_for_profiles_with_command_listers() {
        assert!(test_list_plan(Profile::Rust, JsManager::Npm, CBuild::Cmake).is_some());
        assert!(test_list_plan(Profile::Python, JsManager::Npm, CBuild::Cmake).is_some());
        assert!(test_list_plan(Profile::Go, JsManager::Npm, CBuild::Cmake).is_some());
        assert!(test_list_plan(Profile::C, JsManager::Npm, CBuild::Cmake).is_some());
        assert!(test_list_plan(Profile::C, JsManager::Npm, CBuild::Make).is_none());
        assert!(test_list_plan(Profile::Js, JsManager::Bun, CBuild::Cmake).is_none());
        let rust =
            test_list_plan(Profile::Rust, JsManager::Npm, CBuild::Cmake).expect("rust lister");
        assert_eq!(rust[0].program, "cargo-nextest");
        assert_eq!(
            rust[0].args,
            [
                "nextest",
                "list",
                "--message-format",
                "oneline",
                "--color",
                "never",
                "--locked"
            ]
        );
        let csharp =
            test_list_plan(Profile::CSharp, JsManager::Npm, CBuild::Cmake).expect("csharp lister");
        assert_eq!(csharp[0].args, ["test", "--list-tests"]);
        assert!(test_list_plan(Profile::Java, JsManager::Npm, CBuild::Cmake).is_none());
    }

    #[test]
    fn java_and_csharp_plans_select_fixed_toolchain_argv() {
        let maven = plan_with_toolchains(
            Profile::Java,
            JobKind::Check,
            &JobOptions::default(),
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("java maven check");
        let names: Vec<&str> = maven.iter().map(|step| step.name).collect();
        assert_eq!(names, ["google-java-format", "mvn test"]);
        assert_eq!(maven[0].args, ["--dry-run", "--set-exit-if-changed"]);
        assert_eq!(maven[1].args, ["-B", "-Dstyle.color=never", "test"]);
        let maven_build = plan_with_toolchains(
            Profile::Java,
            JobKind::Build,
            &JobOptions::default(),
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("java maven build");
        assert_eq!(maven_build[0].args, ["-B", "-DskipTests", "package"]);

        let gradle = plan_with_toolchains(
            Profile::Java,
            JobKind::Check,
            &JobOptions::default(),
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Gradle,
        )
        .expect("java gradle check");
        let names: Vec<&str> = gradle.iter().map(|step| step.name).collect();
        assert_eq!(names, ["google-java-format", "gradle test"]);
        assert_eq!(gradle[1].args, ["--no-daemon", "test"]);
        let gradle_build = plan_with_toolchains(
            Profile::Java,
            JobKind::Build,
            &JobOptions::default(),
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Gradle,
        )
        .expect("java gradle build");
        assert_eq!(gradle_build[0].args, ["--no-daemon", "assemble"]);

        let csharp = plan(Profile::CSharp, JobKind::Check).expect("csharp check");
        let names: Vec<&str> = csharp.iter().map(|step| step.name).collect();
        assert_eq!(names, ["dotnet format", "dotnet test"]);
        assert_eq!(csharp[0].args, ["format", "--verify-no-changes"]);
        assert_eq!(csharp[1].args, ["test"]);
        let build = plan(Profile::CSharp, JobKind::Build).expect("csharp build");
        assert_eq!(build[0].args, ["build"]);
    }

    #[test]
    fn integration_plans_cover_java_maven_gradle_go_and_csharp() {
        let options = JobOptions {
            integration: true,
            ..JobOptions::default()
        };
        let java = |build| {
            plan_with_toolchains(
                Profile::Java,
                JobKind::Test,
                &options,
                JsManager::Npm,
                CBuild::Cmake,
                build,
            )
            .expect("java integration test")
        };
        let maven = java(JavaBuild::Maven);
        assert_eq!(maven[0].name, "mvn verify");
        assert_eq!(maven[0].args, ["-B", "-Dstyle.color=never", "verify"]);
        let gradle = java(JavaBuild::Gradle);
        assert_eq!(gradle[0].name, "gradle integrationTest");
        assert_eq!(gradle[0].args, ["--no-daemon", "integrationTest"]);
        for (profile, expected) in [
            (Profile::Java, "mvn verify"),
            (Profile::Go, "go test"),
            (Profile::CSharp, "dotnet test"),
        ] {
            let planned = plan_with(profile, JobKind::Test, &options).expect("integration test");
            assert_eq!(planned[0].name, expected, "{profile:?}");
            let last = planned.last().expect("last");
            assert!(
                last.needs_database && last.needs_redis,
                "{profile:?}: the integration test step asks for the throwaway services"
            );
        }
        let go = plan_with(Profile::Go, JobKind::Test, &options).expect("go integration");
        assert_eq!(go[0].args, ["test", "-json", "-count=1", "./..."]);
        let csharp = plan_with(Profile::CSharp, JobKind::Test, &options).expect("csharp");
        assert_eq!(csharp[0].args, ["test", "--filter", "Category=Integration"]);
        let java_check = plan_with_toolchains(
            Profile::Java,
            JobKind::Check,
            &options,
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("java integration check");
        let names: Vec<&str> = java_check.iter().map(|step| step.name).collect();
        assert_eq!(names, ["google-java-format", "mvn verify"]);
        assert!(
            plan_with(Profile::Rust, JobKind::Test, &options).is_none(),
            "rust has no integration plan"
        );
    }

    #[test]
    fn integration_test_filters_attach_to_the_integration_step() {
        let options = JobOptions {
            integration: true,
            test_filter: Some("CalcIT".to_owned()),
            ..JobOptions::default()
        };
        let maven = plan_with_toolchains(
            Profile::Java,
            JobKind::Test,
            &options,
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Maven,
        )
        .expect("maven integration");
        let argv = step_argv(&maven[0], options.test_filter.as_deref());
        assert_eq!(argv.last().map(String::as_str), Some("-Dit.test=CalcIT"));
        let gradle = plan_with_toolchains(
            Profile::Java,
            JobKind::Test,
            &options,
            JsManager::Npm,
            CBuild::Cmake,
            JavaBuild::Gradle,
        )
        .expect("gradle integration");
        let argv = step_argv(&gradle[0], options.test_filter.as_deref());
        assert_eq!(
            argv,
            ["--no-daemon", "integrationTest", "--tests", "CalcIT"].map(str::to_owned)
        );
    }

    #[test]
    fn build_args_apply_only_to_their_tool_and_in_the_right_position() {
        let mvn = plan(Profile::Java, JobKind::Test).expect("java test");
        let mut with_args = step_argv(&mvn[0], Some("CalcTest"));
        apply_build_args(
            &mvn[0],
            &["-Pintegration".to_owned(), "verify".to_owned()],
            &mut with_args,
        );
        assert_eq!(
            with_args,
            [
                "-B",
                "-Dstyle.color=never",
                "test",
                "-Dtest=CalcTest",
                "-Pintegration",
                "verify",
            ]
            .map(str::to_owned)
        );
        let go = plan_with(Profile::Go, JobKind::Test, &JobOptions::default()).expect("go test");
        let mut argv = step_argv(&go[0], None);
        apply_build_args(
            &go[0],
            &["-tags=integration".to_owned(), "--no-daemon".to_owned()],
            &mut argv,
        );
        assert_eq!(
            argv,
            ["test", "-tags=integration", "-json", "./..."].map(str::to_owned),
            "go flags precede package patterns; flags for another tool are skipped"
        );
        let dotnet =
            plan_with(Profile::CSharp, JobKind::Test, &JobOptions::default()).expect("dotnet");
        let mut argv = step_argv(&dotnet[0], None);
        apply_build_args(
            &dotnet[0],
            &["--configuration=Release".to_owned()],
            &mut argv,
        );
        assert_eq!(argv, ["test", "--configuration=Release"].map(str::to_owned));
    }
}
