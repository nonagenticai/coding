//! `coding-builder` — the in-pod dev-environment Containerfile builder (U16).
//!
//! ENTRYPOINT of `images/builder/Dockerfile`. It reads `CODING_JOB_SPEC`, downloads the bounded
//! build context with its per-job capability token, runs rootless `BuildKit` (`buildkitd` +
//! `buildctl`) to an OCI layout, injects the declared base image digest into the manifest/config,
//! enforces the archive caps and uploads the archive to the coding API with the per-job
//! `x-build-token` capability. The Pod holds no registry, GitHub or tenant credential: the
//! service pushes the archive to the deployment registry.
//!
//! Usage: `coding-builder` (reads `CODING_JOB_SPEC`), `coding-builder --version`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use coding::dev_env_build::{
    BUILDER_FETCH_ATTEMPTS, BUILDER_FETCH_BACKOFF, FetchAttemptError, MAX_OCI_ARCHIVE_BYTES,
    fetch_build_context_with_retry, finalize_oci_archive, oci_output_spec, parse_oci_archive,
    rootless_buildkitd_args, rootlesskit_buildkit_args,
};
use coding::domain::{JobKind, Source};
use coding::runner::spec::{RunnerSpec, SPEC_ENV};
use coding::source_archive::sha256_hex;
use serde_json::{Value, json};
use tokio::process::Command;

const WORK_ROOT: &str = "/tmp/builder";
const BUILDKIT_SOCKET: &str = "/tmp/run/buildkit/buildkitd.sock";
const BUILDKIT_ADDR: &str = "unix:///tmp/run/buildkit/buildkitd.sock";
const BUILDKIT_LOG: &str = "/tmp/buildkitd.log";

#[tokio::main]
async fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    if let Some(first) = arguments.next() {
        match first.as_str() {
            "--version" | "-V" => {
                println!("coding-builder {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--help" | "-h" => {
                println!(
                    "coding-builder {version}\n\n\
                     In a Pod: reads {SPEC_ENV} (JSON), builds the bounded Containerfile context \
                     with rootless BuildKit, uploads the OCI archive, and writes one line \
                     {{\"coding_result\": …}} to stdout.\n\
                     \nUsage:\n  coding-builder            run the job in {SPEC_ENV}\n  \
                     coding-builder --version  print the version (image smoke test)\n",
                    version = env!("CARGO_PKG_VERSION"),
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!(
                    "coding-builder: unexpected argument {other:?}; a Pod passes the job in {SPEC_ENV}"
                );
                return ExitCode::from(2);
            }
        }
    }
    let spec = match RunnerSpec::from_env() {
        Ok(spec) => spec,
        Err(error) => {
            emit_failed(&format!("invalid builder spec: {error}"));
            return ExitCode::SUCCESS;
        }
    };
    if spec.kind != JobKind::DevEnvBuild {
        emit_failed(&format!(
            "coding-builder only runs kind dev_env_build, not {}",
            spec.kind.as_str()
        ));
        return ExitCode::SUCCESS;
    }
    println!("{}", coding::log_text::start_line(&spec.job_id));
    match run(&spec).await {
        Ok(result) => {
            emit(&json!({ "coding_result": result }));
            ExitCode::SUCCESS
        }
        Err(message) => {
            emit_failed(&message);
            ExitCode::SUCCESS
        }
    }
}

fn emit_failed(message: &str) {
    emit(&json!({
        "coding_result": {
            "status": "failed",
            "summary": message,
        }
    }));
}

fn emit(value: &Value) {
    use std::io::Write as _;
    // One write, so that a partial line of a build process cannot fuse with this one.
    let _ = std::io::stdout().write_all(format!("\n{value}\n").as_bytes());
}

#[allow(clippy::too_many_lines)] // reason: one linear fetch → build → finalize → upload sequence.
async fn run(spec: &RunnerSpec) -> Result<Value, String> {
    let build = spec
        .input
        .dev_env_build
        .as_ref()
        .ok_or_else(|| "builder spec has no input.dev_env_build".to_owned())?;
    let upload = spec
        .build_upload
        .as_ref()
        .ok_or_else(|| "builder spec has no build_upload capability".to_owned())?;
    let (source_url, source_token, source_sha256) = match &spec.input.source {
        Some(Source::Upload {
            url: Some(url),
            token: Some(token),
            sha256: Some(sha256),
            ..
        }) => (url.clone(), token.clone(), sha256.clone()),
        _ => {
            return Err(
                "builder spec requires a prepared upload source with url, token and sha256"
                    .to_owned(),
            );
        }
    };
    let (_, base_digest) = build
        .base_image
        .rsplit_once('@')
        .ok_or_else(|| "base_image is not digest-pinned".to_owned())?;
    let deadline_seconds = spec.deadline_seconds.saturating_sub(5).max(1);
    let started = Instant::now();
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|error| format!("could not build the HTTP client: {error}"))?;

    // 1. Download and unpack the bounded build context with the capability token. A kata Pod is
    // `Running` before its guest network is, so the first connect can be refused outright; retry
    // with backoff inside the job deadline.
    let remaining = deadline_seconds.saturating_sub(started.elapsed().as_secs());
    let fetch_deadline = tokio::time::Instant::now() + Duration::from_secs(remaining.max(1));
    let archive = fetch_build_context_with_retry(
        BUILDER_FETCH_ATTEMPTS,
        BUILDER_FETCH_BACKOFF,
        fetch_deadline,
        |_attempt| {
            let client = client.clone();
            let source_url = source_url.clone();
            let source_token = source_token.clone();
            async move {
                let response = client
                    .get(&source_url)
                    .header("x-source-token", &source_token)
                    .send()
                    .await
                    .map_err(|error| FetchAttemptError {
                        message: format!("could not fetch the build context: {error}"),
                        retryable: true,
                    })?;
                let status = response.status();
                if !status.is_success() {
                    return Err(FetchAttemptError {
                        message: format!("build context fetch answered {status}"),
                        retryable: status.is_server_error()
                            || status == reqwest::StatusCode::TOO_MANY_REQUESTS,
                    });
                }
                let bytes = response.bytes().await.map_err(|error| FetchAttemptError {
                    message: format!("build context download failed: {error}"),
                    retryable: true,
                })?;
                Ok(bytes.to_vec())
            }
        },
    )
    .await?;
    let actual_sha = sha256_hex(&archive);
    if !actual_sha.eq_ignore_ascii_case(&source_sha256) {
        return Err("build context archive sha256 does not match the job spec".to_owned());
    }
    let root = PathBuf::from(WORK_ROOT);
    if root.exists() {
        std::fs::remove_dir_all(&root)
            .map_err(|error| format!("cannot clear {WORK_ROOT}: {error}"))?;
    }
    std::fs::create_dir_all(&root)
        .map_err(|error| format!("cannot create {WORK_ROOT}: {error}"))?;
    coding::source_archive::unpack(&archive, &root)
        .map_err(|error| format!("build context archive is invalid: {error}"))?;
    let containerfile = root.join("Containerfile");
    if !containerfile.is_file() {
        return Err("build context archive carries no Containerfile".to_owned());
    }

    // 2. Ensure rootless BuildKit is up, then build to an OCI layout tar.
    let address = ensure_buildkit(started, deadline_seconds).await?;
    let raw_oci = root.join("oci-raw.tar");
    let context_dir = root.join("context");
    let build_args = build_args(build);
    let mut command = coding::runner::child_env::tokio_command(
        "buildctl",
        coding::runner::child_env::Profile::Builder,
    );
    command
        .arg("--addr")
        .arg(&address)
        .arg("build")
        .arg("--frontend")
        .arg("dockerfile.v0")
        .arg("--local")
        .arg(format!("context={}", context_dir.display()))
        .arg("--local")
        .arg(format!("dockerfile={}", root.display()))
        .arg("--opt")
        .arg("filename=Containerfile");
    for arg in &build_args {
        command.arg("--opt").arg(arg);
    }
    command.arg("--output").arg(oci_output_spec(&raw_oci));
    run_with_deadline(command, started, deadline_seconds, "buildctl").await?;
    let metadata = std::fs::metadata(&raw_oci)
        .map_err(|error| format!("BuildKit produced no OCI archive: {error}"))?;
    if usize::try_from(metadata.len()).unwrap_or(usize::MAX) > MAX_OCI_ARCHIVE_BYTES {
        return Err(format!(
            "buildkit OCI archive is {} bytes, over the {MAX_OCI_ARCHIVE_BYTES}-byte cap",
            metadata.len()
        ));
    }
    let raw = std::fs::read(&raw_oci)
        .map_err(|error| format!("could not read the BuildKit OCI archive: {error}"))?;

    // 3. Inject the declared base digest and enforce caps.
    let final_archive = finalize_oci_archive(&raw, &build.base_image, base_digest)
        .map_err(|error| format!("OCI archive finalisation failed: {error}"))?;
    let parsed = parse_oci_archive(&final_archive, Some(base_digest))
        .map_err(|error| format!("OCI archive failed local validation: {error}"))?;

    // 4. Upload the archive with the per-job capability token.
    let response = client
        .post(&upload.url)
        .header("x-build-token", &upload.token)
        .header("content-type", "application/octet-stream")
        .body(final_archive.clone())
        .send()
        .await
        .map_err(|error| format!("could not upload the OCI archive: {error}"))?;
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if !status.is_success() {
        let excerpt: String = body.chars().take(512).collect();
        return Err(format!(
            "the service refused the OCI archive ({status}): {excerpt}"
        ));
    }
    Ok(json!({
        "status": "succeeded",
        "summary": format!(
            "built dev-env image {} ({} layers, {} bytes)",
            build.content_hash,
            parsed.layers.len(),
            final_archive.len()
        ),
        "content_hash": build.content_hash,
        "archive_sha256": sha256_hex(&final_archive),
        "archive_bytes": final_archive.len(),
        "layers": parsed.layers.len(),
        "manifest_digest": parsed.manifest_digest,
    }))
}

fn build_args(build: &coding::domain::DevEnvBuildSpec) -> Vec<String> {
    build
        .args
        .iter()
        .map(|arg| format!("build-arg:{}={}", arg.name, arg.value))
        .collect()
}

/// Start rootless `BuildKit` if it is not already listening and return its address.
async fn ensure_buildkit(started: Instant, deadline_seconds: u64) -> Result<String, String> {
    if Path::new(BUILDKIT_SOCKET).exists() {
        return Ok(BUILDKIT_ADDR.to_owned());
    }
    std::fs::create_dir_all("/tmp/run/buildkit")
        .map_err(|error| format!("cannot create the BuildKit runtime dir: {error}"))?;
    std::fs::create_dir_all("/tmp/buildkit")
        .map_err(|error| format!("cannot create the BuildKit state dir: {error}"))?;
    let log = std::fs::File::create(BUILDKIT_LOG)
        .map_err(|error| format!("cannot create {BUILDKIT_LOG}: {error}"))?;
    let error_log = log
        .try_clone()
        .map_err(|error| format!("cannot duplicate the BuildKit log handle: {error}"))?;
    let mut command = if Path::new("/usr/local/bin/buildkitd-rootless.sh").exists() {
        let mut command = coding::runner::child_env::tokio_command(
            "/usr/local/bin/buildkitd-rootless.sh",
            coding::runner::child_env::Profile::Builder,
        );
        command.env("XDG_RUNTIME_DIR", "/tmp/run");
        command
    } else if Path::new("/usr/local/bin/rootlesskit").exists() {
        let mut command = coding::runner::child_env::tokio_command(
            "/usr/local/bin/rootlesskit",
            coding::runner::child_env::Profile::Builder,
        );
        command
            .env("XDG_RUNTIME_DIR", "/tmp/run")
            .env("HOME", "/tmp")
            .args(rootlesskit_buildkit_args(
                BUILDKIT_ADDR,
                "/tmp/buildkit/root",
            ));
        command
    } else {
        let mut command = coding::runner::child_env::tokio_command(
            "buildkitd",
            coding::runner::child_env::Profile::Builder,
        );
        command.args(rootless_buildkitd_args(BUILDKIT_ADDR, "/tmp/buildkit/root"));
        command
    };
    command
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(error_log))
        .spawn()
        .map_err(|error| format!("could not start buildkitd: {error}"))?;
    let budget = Duration::from_secs(deadline_seconds).min(Duration::from_secs(60));
    while started.elapsed() < budget {
        if Path::new(BUILDKIT_SOCKET).exists() {
            return Ok(BUILDKIT_ADDR.to_owned());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(format!(
        "rootless BuildKit did not start within 60s; see {BUILDKIT_LOG}"
    ))
}

async fn run_with_deadline(
    mut command: Command,
    started: Instant,
    deadline_seconds: u64,
    label: &str,
) -> Result<(), String> {
    let mut child = command
        .spawn()
        .map_err(|error| format!("could not start {label}: {error}"))?;
    let budget = Duration::from_secs(deadline_seconds).saturating_sub(started.elapsed());
    let status = match tokio::time::timeout(budget.max(Duration::from_secs(1)), child.wait()).await
    {
        Ok(Ok(status)) => status,
        Ok(Err(error)) => return Err(format!("{label} failed to run: {error}")),
        Err(_) => {
            let _ = child.kill().await;
            return Err(format!("{label} did not finish within the job deadline"));
        }
    };
    if !status.success() {
        return Err(format!("{label} exited {}", status.code().unwrap_or(1)));
    }
    Ok(())
}
