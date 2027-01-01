#![forbid(unsafe_code)]
//! Binary entry point. No mode guesses a port or a database:
//! - no arguments: serve the HTTP API (what the container entrypoint runs);
//! - `serve`: the same, spelled out;
//! - `worker`: run the job worker loop;
//! - `check`: pack this working tree, run it in a kata Pod, print the verdict and exit with it;
//! - `hook install|uninstall`: a git hook that runs `check` (fails open);
//! - `--print-openapi`: write the `OpenAPI` JSON to stdout and exit without reading any env or
//!   touching a database (the parity tooling runs it in a bare workspace).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use sqlx::PgPool;
use tokio::net::TcpListener;

// The crate's own imports stay in their own group so a rename never reorders them.
use coding::client::{self, CheckArgs};
use coding::config::{Config, WorkerConfig};
use coding::domain::JobKind;
use coding::error::StartupError;
use coding::{AppState, BUILD_VERSION, app, db, openapi, telemetry, worker};

#[derive(Debug, Parser)]
#[command(version = BUILD_VERSION, about)]
struct Cli {
    /// Print the `OpenAPI` document as JSON to stdout and exit.
    #[arg(long)]
    print_openapi: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Serve the HTTP API. This is also the default when no subcommand is given.
    Serve,
    /// Run the job worker loop (claim, heartbeat, execute, report).
    Worker,
    /// Check this repository's working tree in a kata Pod; exit with the verdict.
    Check(CheckCmd),
    /// Browse the machine-readable action catalog (`list`) or show one action (`show`).
    Actions(client::actions::ActionsCmd),
    /// Invoke one catalog action: build its typed request and submit it.
    Action(client::actions::ActionCmd),
    /// Install or remove a git hook that runs `coding check`.
    Hook(HookCmd),
    /// Fail-closed Claude Code `PreToolUse` hook: allow only `mcp__coding__*` tools.
    McpHook,
}

/// The job kinds a check can ask for. All four are executable by the runner today; anything else
/// would answer `unsupported`, which is a worse way to learn the kind is not implemented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum KindArg {
    /// Every check the repository's toolchain runs (the pre-push gate).
    Check,
    /// The fast static checks only: cargo fmt + clippy, or ruff + ty (the pre-commit gate).
    Lint,
    Test,
    Build,
}

impl From<KindArg> for JobKind {
    fn from(kind: KindArg) -> Self {
        match kind {
            KindArg::Check => JobKind::Check,
            KindArg::Lint => JobKind::Lint,
            KindArg::Test => JobKind::Test,
            KindArg::Build => JobKind::Build,
        }
    }
}

#[derive(Debug, clap::Args)]
struct CheckCmd {
    /// The app's base URL. Falls back to `CODING_URL`.
    #[arg(long)]
    url: Option<String>,
    /// The tenant to attribute the job to. Falls back to `CODING_TENANT`, then `local`.
    #[arg(long)]
    tenant: Option<String>,
    /// The licence bearer token. Falls back to `CODING_TOKEN`, then `git config coding.token`.
    #[arg(long, env = "CODING_TOKEN")]
    token: Option<String>,
    /// One gate kind. Cannot be combined with `--gates`; default `check`.
    #[arg(long, value_enum)]
    kind: Option<KindArg>,
    /// Run several gates against ONE packed and uploaded snapshot, in order (`build,test`).
    /// This is what the pre-push hook uses: a build failure stops before the test gate, and the
    /// archive travels once.
    #[arg(long, value_enum, value_delimiter = ',')]
    gates: Vec<KindArg>,
    /// The toolchain profile to run. `auto` reads the packed tree: Cargo.toml + Cargo.lock is
    /// rust; pyproject.toml + uv.lock is python; package.json/tsconfig.json is js; go.mod is go;
    /// CMakeLists.txt/Makefile is c; pom.xml/build.gradle(.kts) is java; a root .sln/.csproj is
    /// csharp.
    #[arg(long, value_enum, default_value_t = client::ProfileArg::Auto)]
    profile: client::ProfileArg,
    /// Which snapshot to check: the working tree (default), the index (what a commit would
    /// record), or HEAD (what a push sends).
    #[arg(long, value_enum, default_value_t = client::pack::Snapshot::Worktree)]
    snapshot: client::pack::Snapshot,
    /// How long the job may run inside the Pod, in seconds.
    #[arg(long, default_value_t = 1800)]
    timeout: u32,
    /// Skip the doctest step of the Rust check plan (the lightweight gate).
    #[arg(long)]
    skip_doc_tests: bool,
    /// Build, lint and test only this package of a Rust workspace; repeat for more. Packages that
    /// depend on it are not tested.
    #[arg(long = "package", short = 'p', value_name = "NAME")]
    packages: Vec<String>,
    /// Cargo features to enable, comma-separated: <feature> or <package>/<feature>.
    #[arg(long, value_delimiter = ',', value_name = "FEATURES")]
    features: Vec<String>,
    /// With --kind test, build and run only this integration test target; repeat for more.
    #[arg(long = "test-target", value_name = "NAME")]
    test_targets: Vec<String>,
    /// Print the job JSON instead of the human verdict.
    #[arg(long)]
    json: bool,
    /// Pack the tree and print the manifest; upload nothing.
    #[arg(long)]
    dry_run: bool,
    /// The repository directory to pack; the current directory by default.
    #[arg(long)]
    dir: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct HookCmd {
    #[command(subcommand)]
    action: HookAction,
}

#[derive(Debug, Subcommand)]
enum HookAction {
    /// Write the hook (refuses to replace one it did not write without --force).
    Install {
        /// Which git hook to write.
        #[arg(long, value_enum, default_value_t = HookName::PrePush)]
        hook: HookName,
        /// The pre-commit job kind (default: lint). The pre-push hook ignores it and runs
        /// `build` then `test` against HEAD as two gates in one invocation.
        #[arg(long, value_enum)]
        kind: Option<KindArg>,
        /// Replace a hook that coding did not write.
        #[arg(long)]
        force: bool,
        /// The repository directory; the current directory by default.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Remove the hook, if coding wrote it.
    Uninstall {
        #[arg(long, value_enum, default_value_t = HookName::PrePush)]
        hook: HookName,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum HookName {
    PrePush,
    PreCommit,
}

impl HookName {
    fn kind(self) -> client::hook::HookKind {
        match self {
            Self::PrePush => client::hook::HookKind::PrePush,
            Self::PreCommit => client::hook::HookKind::PreCommit,
        }
    }

    fn default_job(self) -> JobKind {
        match self {
            Self::PrePush => JobKind::Check,
            Self::PreCommit => JobKind::Lint,
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.print_openapi {
        return match openapi().to_pretty_json() {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: cannot serialise OpenAPI: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let command = cli.command.unwrap_or(Command::Serve);
    // The client modes run before tracing is initialised: their output is for a human at a
    // terminal, and a log line in the middle of a verdict is noise.
    let command = match command {
        Command::Check(cmd) => {
            let gates = match gates_of(cmd.kind, cmd.gates) {
                Ok(gates) => gates,
                Err(message) => {
                    eprintln!("coding check: {message}");
                    return ExitCode::from(client::EXIT_USAGE);
                }
            };
            let code = client::check(CheckArgs {
                url: cmd.url,
                tenant: cmd.tenant,
                token: cmd.token,
                gates,
                profile: cmd.profile,
                snapshot: cmd.snapshot,
                timeout_seconds: cmd.timeout,
                skip_doc_tests: cmd.skip_doc_tests,
                packages: cmd.packages,
                features: cmd.features,
                test_targets: cmd.test_targets,
                json: cmd.json,
                dry_run: cmd.dry_run,
                dir: cmd.dir,
            })
            .await;
            return ExitCode::from(code);
        }
        Command::Hook(cmd) => return run_hook(cmd),
        Command::McpHook => return coding::mcp::hook::run(),
        Command::Actions(cmd) => {
            return ExitCode::from(client::actions::run_actions(cmd).await);
        }
        Command::Action(cmd) => {
            return ExitCode::from(client::actions::run_action(cmd).await);
        }
        other => other,
    };
    telemetry::init_tracing();
    let result = match command {
        Command::Serve => serve().await,
        Command::Worker => worker_main().await,
        Command::Check(_)
        | Command::Hook(_)
        | Command::McpHook
        | Command::Actions(_)
        | Command::Action(_) => unreachable!("handled before telemetry"),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "startup failed");
            ExitCode::FAILURE
        }
    }
}

/// Resolve `--kind` / `--gates` into the ordered gate list.
///
/// A default cannot say whether the caller typed `--kind`, so `kind` is an `Option` and the two
/// flags are refused together instead of one silently winning.
fn gates_of(kind: Option<KindArg>, gates: Vec<KindArg>) -> Result<Vec<JobKind>, String> {
    match (kind, gates.is_empty()) {
        (Some(_), false) => Err("pass --kind or --gates, not both".to_owned()),
        (Some(kind), true) => Ok(vec![kind.into()]),
        (None, false) => Ok(gates.into_iter().map(JobKind::from).collect()),
        (None, true) => Ok(vec![JobKind::Check]),
    }
}

fn run_hook(cmd: HookCmd) -> ExitCode {
    let dir = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(error) => {
            eprintln!("coding hook: cannot read the working directory: {error}");
            return ExitCode::from(client::EXIT_USAGE);
        }
    };
    let outcome = match cmd.action {
        HookAction::Install {
            hook,
            kind,
            force,
            dir: flag_dir,
        } => {
            let dir = flag_dir.unwrap_or(dir);
            let kind = kind.map_or_else(|| hook.default_job(), JobKind::from);
            client::hook::install(&dir, hook.kind(), kind, force)
                .map(|path| format!("installed {}", path.display()))
        }
        HookAction::Uninstall {
            hook,
            dir: flag_dir,
        } => {
            let dir = flag_dir.unwrap_or(dir);
            client::hook::uninstall(&dir, hook.kind())
                .map(|path| format!("removed {}", path.display()))
        }
    };
    match outcome {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("coding hook: {message}");
            ExitCode::from(client::EXIT_USAGE)
        }
    }
}

/// Connect and migrate. The migrator takes a session-level advisory lock, which is unsafe
/// through pgbouncer's transaction pooling — hence the optional direct URL.
async fn connect_and_migrate(
    database_url: &str,
    migrate_url: Option<&str>,
) -> Result<PgPool, StartupError> {
    let pool = db::connect(database_url).await?;
    match migrate_url {
        Some(url) => {
            let direct = db::connect(url).await?;
            db::migrate(&direct).await?;
            direct.close().await;
        }
        None => db::migrate(&pool).await?,
    }
    tracing::info!("migrations applied");
    Ok(pool)
}

async fn serve() -> Result<(), StartupError> {
    let cfg = Config::from_env()?;
    cfg.admitted_tenants.log_startup();
    let pool = connect_and_migrate(&cfg.database_url, cfg.database_migrate_url.as_deref()).await?;

    let github_app = coding::github_app::GitHubApp::from_env()
        .map_err(|message| {
            StartupError::Worker(coding::error::AppError::Unavailable(format!(
                "github app: {message}"
            )))
        })?
        .map(std::sync::Arc::new);
    // Materialise the deployment's current environment App/allowlists for the configured
    // bootstrap tenants (`CODING_GITHUB_BOOTSTRAP_TENANTS`) once; every tenant reads rows only
    // afterwards.
    let bootstrap = coding::tenant_github::bootstrap_defaults_from_env();
    match coding::tenant_github::bootstrap_deployment_tenants(&pool, &bootstrap).await {
        Ok(tenants) if !tenants.is_empty() => {
            tracing::info!(?tenants, "materialised deployment tenant GitHub rows");
        }
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(error = %error, "deployment tenant GitHub bootstrap failed");
        }
    }
    let listener = TcpListener::bind(cfg.bind_addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "listening");
    let sandbox_listener = match cfg.sandbox_bind_addr {
        Some(addr) => Some(TcpListener::bind(addr).await?),
        None => None,
    };
    let mcp_http = if cfg.mcp_http {
        let base_url = cfg
            .mcp_http_url
            .clone()
            .unwrap_or_else(|| coding::mcp::http::default_base_url(cfg.bind_addr));
        // The loopback client backs every HTTP MCP tool call. One request may run long:
        // `session.exec` up to its 300 s cap (session.open is asynchronous and answers at
        // once), and a service start waits up to its 120 s readiness probe. 330 s leaves
        // headroom above the 300 s exec cap and stays below the /coding/mcp route timeout
        // (360 s). A 30 s timeout failed those with `infra_transient: error sending request`
        // (measured live 2026-12-24).
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(330))
            .build()
            .map_err(|error| {
                StartupError::Worker(coding::error::AppError::Unavailable(format!(
                    "mcp http client: {error}"
                )))
            })?;
        Some(std::sync::Arc::new(coding::mcp::http::McpHttpConfig::new(
            client,
            base_url,
            cfg.mcp_poll_interval,
            cfg.mcp_tasks_enabled,
            cfg.mcp_task_ttl_ms,
            cfg.mcp_tools.clone(),
        )))
    } else {
        None
    };
    let state = AppState {
        pool,
        default_tenant: cfg.default_tenant.clone(),
        admitted_tenants: cfg.admitted_tenants.clone(),
        source_repos: coding::allowlist::configured_source_repos(),
        output_repos: coding::deliver::configured_output_repos(),
        github_app,
        create_orgs: coding::repo_create::configured_create_orgs(),
        github_admin_repos: coding::allowlist::configured_github_admin_repos(),
        mcp_http,
        github_key_root: cfg.github_key_root.clone(),
    };
    coding::routes::workspaces::spawn_ingest_worker(state.clone());
    serve_listeners(listener, sandbox_listener, state).await?;
    Ok(())
}

/// Serve the API and, when it is configured, the listener for job Pods. Either one failing ends
/// the process, so a Pod that is up always serves both.
async fn serve_listeners(
    listener: TcpListener,
    sandbox_listener: Option<TcpListener>,
    state: AppState,
) -> std::io::Result<()> {
    let pool = state.pool.clone();
    let api = async {
        axum::serve(listener, app(state))
            .with_graceful_shutdown(shutdown_signal())
            .await
    };
    let sandbox = async {
        let Some(listener) = sandbox_listener else {
            return Ok(());
        };
        tracing::info!(addr = %listener.local_addr()?, "listening for job pods");
        axum::serve(listener, coding::sandbox_listener::router(pool))
            .with_graceful_shutdown(shutdown_signal())
            .await
    };
    tokio::try_join!(api, sandbox)?;
    Ok(())
}

async fn worker_main() -> Result<(), StartupError> {
    let cfg = WorkerConfig::from_env()?;
    let pool = connect_and_migrate(&cfg.database_url, cfg.database_migrate_url.as_deref()).await?;
    tracing::info!(worker_id = %cfg.worker_id, "worker mode");
    worker::run(pool, cfg.worker_id, shutdown_signal()).await?;
    Ok(())
}

/// SIGTERM (Kubernetes) or Ctrl-C.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = term => {},
    }
    tracing::info!("shutdown signal received");
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gates_resolve_from_kind_or_gates_but_not_both() {
        assert_eq!(gates_of(None, Vec::new()).unwrap(), vec![JobKind::Check]);
        assert_eq!(
            gates_of(Some(KindArg::Lint), Vec::new()).unwrap(),
            vec![JobKind::Lint]
        );
        assert_eq!(
            gates_of(None, vec![KindArg::Build, KindArg::Test]).unwrap(),
            vec![JobKind::Build, JobKind::Test]
        );
        assert!(gates_of(Some(KindArg::Lint), vec![KindArg::Test]).is_err());
    }

    #[test]
    fn the_check_cli_takes_gates_as_one_comma_separated_argument() {
        let cli = Cli::try_parse_from(["coding", "check", "--gates", "build,test"])
            .expect("the gates flag parses");
        let Some(Command::Check(cmd)) = cli.command else {
            panic!("check subcommand");
        };
        assert_eq!(cmd.gates, vec![KindArg::Build, KindArg::Test]);
        assert!(cmd.kind.is_none());
    }

    #[test]
    fn action_flags_after_the_id_are_captured_for_catalog_parsing() {
        let cli = Cli::try_parse_from([
            "coding",
            "action",
            "job.test",
            "--input",
            "fields.json",
            "--timeout_seconds",
            "60",
            "--wait",
            "--json",
            "--help",
        ])
        .expect("the action command parses");
        let Some(Command::Action(cmd)) = cli.command else {
            panic!("action subcommand");
        };
        assert_eq!(cmd.id, "job.test");
        assert_eq!(
            cmd.rest,
            vec![
                "--input",
                "fields.json",
                "--timeout_seconds",
                "60",
                "--wait",
                "--json",
                "--help"
            ]
        );
    }

    #[test]
    fn actions_list_takes_group_target_and_json_flags() {
        let cli = Cli::try_parse_from([
            "coding",
            "actions",
            "list",
            "--group",
            "execution",
            "--target",
            "job",
            "--json",
        ])
        .expect("the actions list command parses");
        let Some(Command::Actions(cmd)) = cli.command else {
            panic!("actions subcommand");
        };
        let client::actions::ActionsAction::List(list) = cmd.action else {
            panic!("list subcommand");
        };
        assert_eq!(list.group.as_deref(), Some("execution"));
        assert_eq!(list.target.as_deref(), Some("job"));
        assert!(list.json);
    }
}
