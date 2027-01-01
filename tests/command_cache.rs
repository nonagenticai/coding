//! Integration tests for the dependency cache and cache stats on the bounded `command` kind.
//!
//! Each test drives the real `coding-runner` binary with a private `--work-dir`, a local HTTP
//! server standing in for the dependency-cache object store and (where cache stats matter) a fake
//! `sccache` on PATH. The restore/save test builds a real registry crate (`itoa`, taken from the
//! cargo home this repository was built with, so no network is needed).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::routing::get;
use serde_json::{Value, json};

/// This repository's own pin, so the fixture builds with the installed toolchain.
const FIXTURE_TOOLCHAIN: &str = include_str!("../rust-toolchain.toml");
const FIXTURE_LIB: &str =
    "pub fn text(n: u8) -> String {\n    itoa::Buffer::new().format(n).to_owned()\n}\n";
const FIXTURE_MAIN_LIB: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "coding-command-cache-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("scratch dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What the offer server saw: the stored archive and the GET/PUT counts.
#[derive(Default)]
struct OfferState {
    archive: Option<Vec<u8>>,
    gets: usize,
    puts: usize,
}

#[derive(Clone, Default)]
struct OfferStub {
    inner: Arc<Mutex<OfferState>>,
}

async fn offer_get(State(stub): State<OfferStub>) -> (StatusCode, Vec<u8>) {
    let mut state = stub.inner.lock().expect("offer lock");
    state.gets += 1;
    state.archive.clone().map_or_else(
        || (StatusCode::NOT_FOUND, Vec::new()),
        |bytes| (StatusCode::OK, bytes),
    )
}

async fn offer_put(State(stub): State<OfferStub>, body: Bytes) -> StatusCode {
    let mut state = stub.inner.lock().expect("offer lock");
    state.puts += 1;
    state.archive = Some(body.to_vec());
    StatusCode::OK
}

async fn start_offer_stub() -> (String, OfferStub) {
    let stub = OfferStub::default();
    let app = Router::new()
        .route("/archive", get(offer_get).put(offer_put))
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .with_state(stub.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind offer stub");
    let address = listener.local_addr().expect("offer address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}"), stub)
}

/// A fake `sccache`: answers the runner's server-start and stats probes, and acts as a
/// transparent rustc wrapper when cargo invokes it.
fn fake_sccache(dir: &Path) {
    std::fs::create_dir_all(dir).expect("sccache bin dir");
    let path = dir.join("sccache");
    std::fs::write(
        &path,
        "#!/bin/sh\n\
         case \"$1\" in\n\
           --version) echo 'sccache 0.19.0'; exit 0 ;;\n\
           --start-server) exit 0 ;;\n\
           --show-stats) printf '%s\\n' '{\"stats\":{\"cache_hits\":7,\"cache_misses\":2,\"cache_errors\":1}}'; exit 0 ;;\n\
           *) exec \"$@\" ;;\n\
         esac\n",
    )
    .expect("write fake sccache");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod sccache");
}

fn inline_source(files: &[(&str, &str)]) -> Value {
    json!({
        "kind": "inline",
        "files": files
            .iter()
            .map(|(path, text)| json!({"path": path, "text": text}))
            .collect::<Vec<_>>(),
    })
}

fn command_spec(files: &[(&str, &str)], argv: &[&str], offer: &str) -> Value {
    json!({
        "job_id": "job-command-cache",
        "tenant_id": "tenant-test",
        "kind": "command",
        "attempt": 1,
        "deadline_seconds": 120,
        "input": {
            "source": inline_source(files),
            "command": {"argv": argv}
        },
        "dependency_cache": {
            "get_url": format!("{offer}/archive"),
            "put_url": format!("{offer}/archive"),
            "max_bytes": 64 * 1024 * 1024
        }
    })
}

fn host_cargo_home() -> PathBuf {
    std::env::var_os("CARGO_HOME").map_or_else(
        || PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".cargo"),
        PathBuf::from,
    )
}

fn copy_file(from: &Path, to: &Path) {
    std::fs::create_dir_all(to.parent().expect("a parent")).expect("mkdir");
    std::fs::copy(from, to).unwrap_or_else(|error| panic!("{}: {error}", from.display()));
}

/// Copy `itoa` (its index entry and its `.crate` file) into a new cargo home from the one this
/// repository was built with. Returns the locked version.
fn seed_itoa_registry(cargo_home: &Path) -> String {
    let lock: toml::Table = include_str!("../Cargo.lock").parse().expect("a lock file");
    let version = lock["package"]
        .as_array()
        .expect("packages")
        .iter()
        .find(|package| package["name"].as_str() == Some("itoa"))
        .and_then(|package| package["version"].as_str())
        .expect("itoa is a dependency")
        .to_owned();
    let registry = host_cargo_home().join("registry");
    let file = format!("itoa-{version}.crate");
    let source = std::fs::read_dir(registry.join("cache"))
        .expect("a registry cache")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
        .find(|name| registry.join("cache").join(name).join(&file).is_file())
        .expect("the crate file of a built dependency");
    for path in [
        Path::new("cache").join(&source).join(&file),
        Path::new("index").join(&source).join("config.json"),
        Path::new("index").join(&source).join(".cache/it/oa/itoa"),
    ] {
        copy_file(
            &registry.join(&path),
            &cargo_home.join("registry").join(&path),
        );
    }
    version
}

fn fixture_cargo_toml(version: &str) -> String {
    format!(
        "[package]\nname = \"cmd-cache-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\nitoa = \"={version}\"\n\n[workspace]\n"
    )
}

/// Generate the fixture's `Cargo.lock` offline against the seeded cargo home.
fn generate_lock(cargo_home: &Path, version: &str, scratch: &Path) -> String {
    let dir = scratch.join("lock-gen");
    std::fs::create_dir_all(dir.join("src")).expect("lock gen dir");
    std::fs::write(dir.join("Cargo.toml"), fixture_cargo_toml(version)).expect("write manifest");
    std::fs::write(dir.join("src/lib.rs"), FIXTURE_LIB).expect("write lib");
    std::fs::write(dir.join("rust-toolchain.toml"), FIXTURE_TOOLCHAIN).expect("write toolchain");
    let output = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(&dir)
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_TERM_COLOR", "never")
        .output()
        .expect("run cargo generate-lockfile");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::read_to_string(dir.join("Cargo.lock")).expect("generated lock")
}

/// A local `/healthz` endpoint for the runner's bounded cache proxy readiness probe.
fn start_health_server() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind health stub");
    let address = listener.local_addr().expect("health stub address");
    std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        for mut stream in listener.incoming().flatten() {
            let mut buffer = [0_u8; 1024];
            let _ = stream.read(&mut buffer);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    format!("http://{address}")
}

/// Run the real runner binary on one command spec, returning its stdout and result object.
async fn run_runner(
    work: &Path,
    spec: &Value,
    cargo_home: &Path,
    sccache_bin: Option<&Path>,
) -> (String, Value) {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_coding-runner"));
    command
        .arg("--work-dir")
        .arg(work)
        .env("CODING_JOB_SPEC", spec.to_string())
        .env("CARGO_HOME", cargo_home)
        .stdin(Stdio::null());
    if let Some(bin) = sccache_bin {
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        command.env("PATH", path);
        // The runner starts and uses its own sccache server only when the Pod environment
        // enables the wrapper; pointing the runner at the fake binary is not enough. The runner
        // probes the cache proxy `/healthz` before starting its server.
        command.env("RUSTC_WRAPPER", "sccache");
        command.env("SCCACHE_ENDPOINT", start_health_server());
        command.env("SCCACHE_BUCKET", "test-bucket");
        command.env("SCCACHE_REGION", "us-east-1");
        command.env("SCCACHE_S3_KEY_PREFIX", "coding/test/");
        command.env("SCCACHE_S3_NO_CREDENTIALS", "true");
        command.env_remove("AWS_ACCESS_KEY_ID");
        command.env_remove("AWS_SECRET_ACCESS_KEY");
    } else {
        command.env_remove("RUSTC_WRAPPER");
    }
    let output = command.output().await.expect("run coding-runner");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "runner exited {:?}: {stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let line = stdout
        .lines()
        .rev()
        .find(|line| line.starts_with("{\"coding_result\""))
        .expect("runner wrote a result line");
    let doc: Value = serde_json::from_str(line).expect("result json");
    (stdout, doc["coding_result"].clone())
}

/// A Rust command restores the offered archive before running, saves the built dependencies
/// afterwards and reports the sccache counters; a second run finds the dependency fresh.
#[tokio::test]
async fn rust_command_restores_saves_and_reports_cache_stats() {
    let scratch = Scratch::new("rust-command-cache");
    let cargo_home = scratch.path().join("cargo-home");
    let version = seed_itoa_registry(&cargo_home);
    let lock = generate_lock(&cargo_home, &version, scratch.path());
    let sccache = scratch.path().join("bin");
    fake_sccache(&sccache);
    let cargo_toml = fixture_cargo_toml(&version);
    let files = [
        ("Cargo.toml", cargo_toml.as_str()),
        ("Cargo.lock", lock.as_str()),
        ("rust-toolchain.toml", FIXTURE_TOOLCHAIN),
        ("src/lib.rs", FIXTURE_LIB),
    ];
    let (offer, stub) = start_offer_stub().await;
    let spec = command_spec(
        &files,
        &["cargo", "check", "--offline", "--locked", "-v"],
        &offer,
    );
    let work = scratch.path().join("work");
    std::fs::create_dir_all(&work).expect("work dir");

    // Cold: the offer has no archive yet; the command builds and saves its dependencies.
    let (stdout, result) = run_runner(&work, &spec, &cargo_home, Some(&sccache)).await;
    assert_eq!(result["status"], "succeeded", "{result}");
    assert!(
        stdout.contains("dependency cache: not restored (no archive yet)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("dependency cache: saved units="),
        "{stdout}"
    );
    assert!(
        result["stderr"]
            .as_str()
            .is_some_and(|text| text.contains("Checking itoa")),
        "{result}"
    );
    assert_eq!(
        result["cache"],
        json!({"hits": 7, "misses": 2, "errors": 1}),
        "{result}"
    );
    {
        let state = stub.inner.lock().expect("offer lock");
        assert_eq!((state.gets, state.puts), (1, 1), "restore then save");
        assert!(
            state
                .archive
                .as_ref()
                .is_some_and(|bytes| !bytes.is_empty()),
            "the saved archive is not empty"
        );
    }

    // Warm: a fresh Pod starts with an empty scratch volume. The same work dir keeps the same
    // target and cargo-home paths (the archive's identity), but saving consumes the built
    // dependencies and the registry files out of both directories, so clear them like a new Pod.
    std::fs::remove_dir_all(work.join("src.target")).expect("clear target");
    std::fs::remove_dir_all(&cargo_home).expect("clear cargo home");
    let (stdout, result) = run_runner(&work, &spec, &cargo_home, Some(&sccache)).await;
    assert_eq!(result["status"], "succeeded", "{result}");
    assert!(
        stdout.contains("dependency cache: restored units="),
        "{stdout}"
    );
    assert!(
        result["stderr"]
            .as_str()
            .is_some_and(|text| text.contains("Fresh itoa") && !text.contains("Checking itoa")),
        "a restored dependency must be fresh: {result}"
    );
    assert_eq!(
        result["cache"],
        json!({"hits": 7, "misses": 2, "errors": 1}),
        "{result}"
    );
    assert_eq!(
        stub.inner.lock().expect("offer lock").gets,
        2,
        "the second run fetched the offer"
    );
}

/// A single Rust tree enters the dependency-cache path even when the argv is not `cargo`.
#[tokio::test]
async fn rust_tree_with_non_cargo_argv_uses_the_dependency_cache() {
    let scratch = Scratch::new("rust-tree-bash");
    let cargo_home = scratch.path().join("cargo-home");
    std::fs::create_dir_all(&cargo_home).expect("cargo home");
    let (offer, stub) = start_offer_stub().await;
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"tree\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
        ),
        (
            "Cargo.lock",
            "# This file is automatically @generated by Cargo.\nversion = 4\n\n\
             [[package]]\nname = \"tree\"\nversion = \"0.1.0\"\n",
        ),
        ("rust-toolchain.toml", FIXTURE_TOOLCHAIN),
        ("ok.sh", "echo ok\n"),
    ];
    let spec = command_spec(&files, &["bash", "ok.sh"], &offer);
    let work = scratch.path().join("work");
    std::fs::create_dir_all(&work).expect("work dir");
    let (stdout, result) = run_runner(&work, &spec, &cargo_home, None).await;
    assert_eq!(result["status"], "succeeded", "{result}");
    assert!(
        stdout.contains("dependency cache: not restored"),
        "{stdout}"
    );
    let state = stub.inner.lock().expect("offer lock");
    assert_eq!(
        state.gets, 1,
        "a single Rust tree enters the dependency-cache path"
    );
    assert_eq!(state.puts, 0, "no registry dependencies were built");
}

/// An argv starting with `cargo` enters the dependency-cache path even without a Cargo.toml.
#[tokio::test]
async fn cargo_argv_uses_the_dependency_cache_without_a_cargo_manifest() {
    let scratch = Scratch::new("cargo-argv-no-manifest");
    let cargo_home = scratch.path().join("cargo-home");
    std::fs::create_dir_all(&cargo_home).expect("cargo home");
    let (offer, stub) = start_offer_stub().await;
    let files = [
        ("README.md", "no manifest here\n"),
        ("src/lib.rs", FIXTURE_MAIN_LIB),
    ];
    let spec = command_spec(&files, &["cargo", "--version"], &offer);
    let work = scratch.path().join("work");
    std::fs::create_dir_all(&work).expect("work dir");
    let (stdout, result) = run_runner(&work, &spec, &cargo_home, None).await;
    assert_eq!(result["status"], "succeeded", "{result}");
    assert!(
        stdout.contains("dependency cache: not restored"),
        "{stdout}"
    );
    let state = stub.inner.lock().expect("offer lock");
    assert_eq!(
        state.gets, 1,
        "an argv starting with cargo enters the dependency-cache path"
    );
    assert_eq!(state.puts, 0);
}

/// A non-Rust command runs untouched: no archive is fetched or saved and no cache field appears.
#[tokio::test]
async fn non_rust_command_leaves_the_dependency_cache_untouched() {
    let scratch = Scratch::new("non-rust-command");
    let cargo_home = scratch.path().join("cargo-home");
    std::fs::create_dir_all(&cargo_home).expect("cargo home");
    let sccache = scratch.path().join("bin");
    fake_sccache(&sccache);
    let (offer, stub) = start_offer_stub().await;
    let files = [("ok.sh", "echo ok\n"), ("README.md", "not a Rust tree\n")];
    let spec = command_spec(&files, &["bash", "ok.sh"], &offer);
    let work = scratch.path().join("work");
    std::fs::create_dir_all(&work).expect("work dir");
    let (stdout, result) = run_runner(&work, &spec, &cargo_home, Some(&sccache)).await;
    assert_eq!(result["status"], "succeeded", "{result}");
    assert!(
        result.get("cache").is_none(),
        "a non-Rust command reports no cache field: {result}"
    );
    assert!(!stdout.contains("sccache hits="), "{stdout}");
    assert!(!stdout.contains("dependency cache:"), "{stdout}");
    let state = stub.inner.lock().expect("offer lock");
    assert_eq!(
        (state.gets, state.puts),
        (0, 0),
        "no archive is fetched or saved"
    );
}
