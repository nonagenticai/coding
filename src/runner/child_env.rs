//! The environment a runner child process receives.
//!
//! Builds, tests and bounded commands execute repository-controlled code. Every such child is
//! spawned with an explicitly constructed environment: the runner's non-secret toolchain settings
//! plus the variables the step needs. Credentials, per-job tokens, the job spec and the
//! compilation-cache backend configuration never enter a child's environment. The runner starts
//! the cache server with its own credentials; children receive only the non-secret client setting
//! that names the server's local port.

use std::ffi::OsString;

/// `SCCACHE_SERVER_PORT`: the local port on which the runner-owned sccache server listens.
pub const SCCACHE_SERVER_PORT_ENV: &str = "SCCACHE_SERVER_PORT";
/// The loopback port the runner-owned sccache server listens on. Every Pod has its own network
/// namespace, and the server and its clients are given this value explicitly.
pub const SCCACHE_SERVER_PORT: u16 = 4226;

/// The non-secret process variables a child may inherit from the runner image when they are set.
/// Everything else is absent from a child's environment.
pub const INHERITED_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "CARGO_HOME",
    "CARGO_NET_GIT_FETCH_WITH_CLI",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "GOTOOLCHAIN",
    "UV_PYTHON_INSTALL_DIR",
    "UV_TOOL_DIR",
    "JAVA_HOME",
    "DOTNET_CLI_TELEMETRY_OPTOUT",
    "DOTNET_SKIP_FIRST_TIME_EXPERIENCE",
    "CHROME_BIN",
    "LD_LIBRARY_PATH",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "PKG_CONFIG_PATH",
];

/// The allowed inherited variables present in `lookup`, in [`INHERITED_ENV`] order.
#[must_use]
pub fn inherited<F>(lookup: &F) -> Vec<(String, OsString)>
where
    F: Fn(&str) -> Option<OsString>,
{
    INHERITED_ENV
        .iter()
        .filter_map(|name| lookup(name).map(|value| ((*name).to_owned(), value)))
        .collect()
}

/// The base child environment: [`INHERITED_ENV`] read from this process.
#[must_use]
pub fn base_environment() -> Vec<(String, OsString)> {
    inherited(&|name| std::env::var_os(name))
}

/// The environment of the runner-owned sccache server: the base allowlist plus the cache backend
/// configuration (`SCCACHE_*`) and credentials (`AWS_*`). Never passed to a child process.
#[must_use]
pub fn sccache_server_environment() -> Vec<(String, OsString)> {
    let mut env = base_environment();
    for (key, value) in std::env::vars_os() {
        let Some(name) = key.to_str() else {
            continue;
        };
        if name.starts_with("SCCACHE_") || name.starts_with("AWS_") {
            env.push((name.to_owned(), value));
        }
    }
    // One explicit listener: the same local port every child is told to use.
    env.retain(|(key, _)| {
        key.as_str() != SCCACHE_SERVER_PORT_ENV && key.as_str() != "SCCACHE_SERVER_UDS"
    });
    env.push((
        SCCACHE_SERVER_PORT_ENV.to_owned(),
        OsString::from(SCCACHE_SERVER_PORT.to_string()),
    ));
    env
}

/// The environment of an sccache client: the base allowlist and the local server port only.
#[must_use]
pub fn sccache_client_environment() -> Vec<(String, OsString)> {
    let mut env = base_environment();
    env.push((
        SCCACHE_SERVER_PORT_ENV.to_owned(),
        OsString::from(SCCACHE_SERVER_PORT.to_string()),
    ));
    env
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn a_child_inherits_only_the_allowlist_and_no_secret_names() {
        let fake: BTreeMap<&str, &str> = BTreeMap::from([
            ("PATH", "/usr/bin"),
            ("HOME", "/tmp"),
            ("CARGO_HOME", "/tmp/cargo"),
            ("AWS_ACCESS_KEY_ID", "dummy"),
            ("AWS_SECRET_ACCESS_KEY", "dummy"),
            ("AWS_SESSION_TOKEN", "dummy"),
            ("AWS_EC2_METADATA_DISABLED", "true"),
            ("CODING_JOB_SPEC", "{}"),
            ("SCCACHE_BUCKET", "bucket"),
            ("SCCACHE_ENDPOINT", "http://127.0.0.1:9000"),
            ("SCCACHE_REGION", "us-east-1"),
            ("SCCACHE_S3_USE_SSL", "false"),
            ("SCCACHE_S3_KEY_PREFIX", "coding/git/"),
            ("GITHUB_TOKEN", "dummy"),
            ("SOME_API_TOKEN", "dummy"),
        ]);
        let env = inherited(&|name| fake.get(name).map(|value| OsString::from(*value)));
        let names: Vec<&str> = env.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["PATH", "HOME", "CARGO_HOME"]);
        for forbidden in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_EC2_METADATA_DISABLED",
            "CODING_JOB_SPEC",
            "SCCACHE_BUCKET",
            "SCCACHE_ENDPOINT",
            "SCCACHE_REGION",
            "SCCACHE_S3_USE_SSL",
            "SCCACHE_S3_KEY_PREFIX",
            "GITHUB_TOKEN",
            "SOME_API_TOKEN",
        ] {
            assert!(
                !names.contains(&forbidden),
                "{forbidden} must not reach a child"
            );
        }
    }

    #[test]
    fn the_client_environment_names_the_server_port_and_no_backend_settings() {
        let env = sccache_client_environment();
        let names: Vec<&str> = env.iter().map(|(name, _)| name.as_str()).collect();
        assert!(names.contains(&SCCACHE_SERVER_PORT_ENV));
        for forbidden in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "SCCACHE_BUCKET",
            "SCCACHE_ENDPOINT",
            "SCCACHE_REGION",
            "SCCACHE_S3_USE_SSL",
            "SCCACHE_S3_KEY_PREFIX",
            "CODING_JOB_SPEC",
        ] {
            assert!(
                !names.contains(&forbidden),
                "{forbidden} must not reach a client"
            );
        }
    }
}
