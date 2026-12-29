//! The dependency cache against a real cargo: a restored dependency is fresh, and an error in the
//! workspace is still found.
//!
//! The dependency is a crate this repository itself builds with, copied from the cargo home the
//! test was built from, so the test needs no network.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime};

use coding::runner::dependency_cache::{
    Layout, Limits, Manifest, install, pack, registry_packages, units, unpack,
};

const LIMITS: Limits = Limits {
    archive_bytes: 64 * 1024 * 1024,
    unpacked_bytes: 256 * 1024 * 1024,
    entries: 10_000,
};

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
    std::fs::write(path, text).expect("write");
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to.parent().expect("a parent")).expect("mkdir");
    std::fs::copy(from, to).unwrap_or_else(|error| panic!("{}: {error}", from.display()));
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("coding-deps-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("mkdir");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Copy `itoa` — its index entry and its `.crate` file — into a new cargo home. Returns the
/// version this repository's lock file names.
fn seed_registry(cargo_home: &Path) -> String {
    let lock: toml::Table = include_str!("../Cargo.lock").parse().expect("a lock file");
    let version = lock["package"]
        .as_array()
        .expect("packages")
        .iter()
        .find(|package| package["name"].as_str() == Some("itoa"))
        .and_then(|package| package["version"].as_str())
        .expect("itoa is a dependency")
        .to_owned();
    let home = std::env::var_os("CARGO_HOME").map_or_else(
        || PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".cargo"),
        PathBuf::from,
    );
    let registry = home.join("registry");
    let file = format!("itoa-{version}.crate");
    let source = std::fs::read_dir(registry.join("cache"))
        .expect("a registry cache")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
        .find(|name| registry.join("cache").join(name).join(&file).is_file())
        .expect("the crate file of a built dependency");
    let crate_file = Path::new("cache").join(&source).join(&file);
    let index = Path::new("index").join(&source);
    for path in [
        crate_file,
        index.join("config.json"),
        index.join(".cache/it/oa/itoa"),
    ] {
        copy(
            &registry.join(&path),
            &cargo_home.join("registry").join(&path),
        );
    }
    version
}

fn cargo(args: &[&str], source: &Path, layout: &Layout) -> Output {
    std::process::Command::new("cargo")
        .args(args)
        .current_dir(source)
        .env("CARGO_HOME", &layout.cargo_home)
        .env("CARGO_TARGET_DIR", &layout.target_dir)
        .env("CARGO_TERM_COLOR", "never")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTFLAGS")
        .output()
        .expect("cargo runs")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn a_restored_dependency_is_fresh_and_an_old_dated_error_is_still_found() {
    let scratch = Scratch::new("fresh");
    let source = scratch.0.join("src");
    let layout = Layout {
        target_dir: scratch.0.join("src.target"),
        cargo_home: scratch.0.join("cargo"),
    };
    let version = seed_registry(&layout.cargo_home);
    write(
        &source.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"mine\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
             [dependencies]\nitoa = \"={version}\"\n[workspace]\n"
        ),
    );
    let lib = source.join("src/lib.rs");
    write(
        &lib,
        "pub fn text(n: u8) -> String { itoa::Buffer::new().format(n).to_owned() }\n",
    );
    let locked = cargo(&["generate-lockfile", "--offline"], &source, &layout);
    assert!(locked.status.success(), "{}", stderr(&locked));

    let check = ["check", "--offline", "--locked", "-v"];
    let cold = cargo(&check, &source, &layout);
    assert!(cold.status.success(), "{}", stderr(&cold));
    assert!(!stderr(&cold).contains("Fresh itoa"), "{}", stderr(&cold));

    let lock = std::fs::read_to_string(source.join("Cargo.lock")).expect("a lock file");
    let keep = registry_packages(&lock);
    assert!(
        !units(&layout.target_dir, &keep).is_empty(),
        "this cargo no longer uses <profile>/build/<package>/<hash>; the cache would store nothing"
    );
    let archive = scratch.0.join("archive");
    let stop = Arc::new(AtomicBool::new(false));
    pack(
        &layout,
        &keep,
        &Manifest::new("here", 0),
        &archive,
        LIMITS,
        &stop,
    )
    .expect("packed");
    std::fs::remove_dir_all(&layout.target_dir).expect("the next job starts empty");
    std::fs::remove_dir_all(&layout.cargo_home).expect("the next job starts empty");

    // An archive made in another environment is refused.
    let other = unpack(&archive, &scratch.0.join("other"), "there", LIMITS, &stop);
    assert!(other.is_err());

    let staging = scratch.0.join("staging");
    unpack(&archive, &staging, "here", LIMITS, &stop).expect("unpacked");
    install(&staging, &layout).expect("installed");

    // An uploaded tree can carry old file times. A stored unit of `mine` would then look fresh
    // and hide this error.
    write(&lib, "pub fn text(n: u8) -> String { n }\n");
    std::fs::File::options()
        .write(true)
        .open(&lib)
        .and_then(|file| file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1)))
        .expect("an old file time");
    let broken = cargo(&check, &source, &layout);
    let text = stderr(&broken);
    assert!(text.contains("Fresh itoa"), "{text}");
    assert!(!broken.status.success(), "{text}");
    assert!(text.contains("E0308"), "{text}");

    write(&lib, "pub fn text(n: u8) -> String { n.to_string() }\n");
    let fixed = cargo(&check, &source, &layout);
    assert!(fixed.status.success(), "{}", stderr(&fixed));
}

#[test]
fn an_archive_cannot_write_outside_the_two_directories() {
    let scratch = Scratch::new("escape");
    let stop = Arc::new(AtomicBool::new(false));
    let manifest = serde_json::to_vec(&Manifest::new("here", 0)).expect("json");
    for name in ["../escaped", "elsewhere/file", "target/../../escaped"] {
        let archive = scratch.0.join("archive");
        let file = std::fs::File::create(&archive).expect("create");
        let gzip = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        let mut tar = tar::Builder::new(gzip);
        for (name, data) in [("manifest.json", manifest.as_slice()), (name, b"x")] {
            let mut header = tar::Header::new_gnu();
            header.set_size(u64::try_from(data.len()).expect("small"));
            header.set_mode(0o644);
            // `set_path` refuses `..`, so a hostile name is written into the field itself.
            header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
            header.set_cksum();
            tar.append(&header, data).expect("append");
        }
        tar.into_inner()
            .and_then(flate2::write::GzEncoder::finish)
            .expect("finish");
        let staging = scratch.0.join("staging/inner");
        assert!(
            unpack(&archive, &staging, "here", LIMITS, &stop).is_err(),
            "{name}"
        );
        assert!(!scratch.0.join("staging/escaped").exists(), "{name}");
        assert!(!scratch.0.join("escaped").exists(), "{name}");
    }
}
