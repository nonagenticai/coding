//! Sandbox behaviour without a cluster: the local axum stub (`tests/support/mod.rs`) speaks the
//! five Kubernetes API calls the client makes (`create`, `state`, `logs`, `delete`, `reap`).
//! Nothing here needs `kube`, a service account, or a running Pod.

mod support;

use std::collections::BTreeSet;
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};

use coding::cache_sts::{CacheSession, StsConfig};
use coding::config::SccacheDisabledTenants;
use coding::domain::JobKind;
use coding::sandbox::{
    API_URL_ENV, CACHE_PROXY_STS_ACCESS_KEY_ENV, CACHE_PROXY_STS_ENDPOINT_ENV,
    CACHE_PROXY_STS_ROLE_ENV, CACHE_PROXY_STS_SECRET_KEY_ENV, CREATED_AT_ANNOTATION, CacheConfig,
    IMAGE_ANNOTATION, LOG_BYTE_CAP, LOG_TRUNCATION_MARKER, NAMESPACE_ENV, PodState,
    REAP_AT_ANNOTATION, REAP_SLACK_SECONDS, RUNNER_IMAGE_ENV, SPEC_FINGERPRINT_ANNOTATION, Sandbox,
    SandboxConfig, SandboxError, TOKEN_ENV, spec_fingerprint,
};
use coding::store::{JobClaim, LeaseOwner};
use coding::worker::execute_sandbox;
use support::*;

// ─────────────────────────────────────────────────────────────────────────────
/// executor carries on. These tests are about the Pod lifecycle, not about Postgres.
fn detached_pool() -> sqlx::PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("lazy pool")
}

/// [`execute_sandbox`] with the pool these tests do not exercise.
async fn run_job(
    sandbox: &Sandbox,
    claim: JobClaim,
) -> Result<serde_json::Value, coding::domain::JobError> {
    execute_sandbox(sandbox, &detached_pool(), None, None, claim).await
}

fn claim(id: &str, kind: JobKind, timeout_seconds: i64) -> JobClaim {
    JobClaim {
        id: id.to_owned(),
        tenant_id: "tenant-a".to_owned(),
        kind,
        workspace_id: None,
        input: json!({ "repo": "example" }),
        timeout_seconds,
        attempts: 1,
        shutdowns: 0,
        tier: coding::job_tier::JobTier::Heavy,
        escalated: false,
        lease_owner: LeaseOwner::new("test-worker/unit"),
    }
}

fn env<'a>(pairs: &'a [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        pairs
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| (*value).to_owned())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Configuration is fail-closed
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn config_is_fail_closed() {
    // No namespace: never fall back to "default".
    let no_namespace = SandboxConfig::from_lookup(env(&[(RUNNER_IMAGE_ENV, IMAGE)]), |_| None);
    assert!(matches!(
        no_namespace,
        Err(SandboxError::Missing("CODING_RUNS_NAMESPACE"))
    ));

    // A tag is not a digest.
    let tag_only = SandboxConfig::from_lookup(
        env(&[
            (NAMESPACE_ENV, "coding-runs"),
            (RUNNER_IMAGE_ENV, "example.com/coding/runner:latest"),
            (API_URL_ENV, "http://127.0.0.1:1"),
            (TOKEN_ENV, "token"),
        ]),
        |_| None,
    );
    assert!(matches!(
        tag_only,
        Err(SandboxError::Invalid {
            name: "CODING_RUNNER_IMAGE",
            ..
        })
    ));

    // An https API with no readable CA is refused; the client never trusts public roots.
    let no_ca = SandboxConfig::from_lookup(
        env(&[
            (NAMESPACE_ENV, "coding-runs"),
            (RUNNER_IMAGE_ENV, IMAGE),
            (API_URL_ENV, "https://10.43.0.1:443"),
            (TOKEN_ENV, "token"),
        ]),
        |_| None,
    );
    assert!(matches!(no_ca, Err(SandboxError::Credential(_))));

    // The happy path supplies the documented defaults.
    let config = SandboxConfig::from_lookup(
        env(&[
            (NAMESPACE_ENV, "coding-runs"),
            (RUNNER_IMAGE_ENV, IMAGE),
            (API_URL_ENV, "http://127.0.0.1:1"),
            (TOKEN_ENV, "token"),
        ]),
        |_| None,
    )
    .expect("valid configuration");
    assert_eq!(config.runtime_class, "coding-kata");
    // Unset means "no large profile configured": compile kinds fall back to `runtime_class`
    // rather than naming a RuntimeClass the node may not carry.
    assert!(config.runtime_class_large.is_none());
    assert!(config.ca_pem.is_none());
    // Every image capability is off unless the deployment names the image that carries it, so a
    // worker rolled ahead of its runner refuses the kind before a Pod instead of inside one.
    assert!(!config.scan);
    assert!(!config.analyze);
    assert!(!config.crate_map);
    assert!(!config.dependency_upgrade);
    assert!(!config.sbom);
    assert!(!config.image_scan);
    assert!(!config.js);
    assert!(!config.go);
    assert!(!config.c);
    assert!(!config.command);
}

// ─────────────────────────────────────────────────────────────────────────────
// The manifest carries the Restricted-PSS fields for real
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn manifest_is_restricted_and_carries_the_spec() {
    let sandbox = Sandbox::new(config("http://127.0.0.1:1")).expect("client");
    let manifest = sandbox
        .pod_manifest(
            "job-1",
            "tenant-a",
            JobKind::Test,
            &json!({ "kind": "test" }),
        )
        .expect("manifest");

    assert_eq!(manifest["metadata"]["namespace"], "coding-runs");
    assert_eq!(manifest["metadata"]["labels"]["coding.io/job"], "job-1");
    let created_at = manifest["metadata"]["annotations"][CREATED_AT_ANNOTATION]
        .as_str()
        .expect("created-at annotation");
    assert!(
        created_at.parse::<u64>().is_ok(),
        "created-at is unix seconds"
    );
    // A test fixture carries no job deadline, so there is nothing to mint a reap time from; the
    // reaper's age fallback covers it.
    assert!(
        manifest["metadata"]["annotations"][REAP_AT_ANNOTATION].is_null(),
        "no reap-at without a deadline"
    );

    let spec = &manifest["spec"];
    // Compile kinds need the VM *booted* with their memory; the small profile is the default.
    assert_eq!(spec["runtimeClassName"], "coding-kata-large");
    assert_eq!(spec["restartPolicy"], "Never");
    // Cancel deletes the Pod, and the runner needs this window to write its final result.
    assert_eq!(spec["terminationGracePeriodSeconds"], 10);
    assert_eq!(spec["automountServiceAccountToken"], false);
    assert_eq!(spec["enableServiceLinks"], false);
    // The runner image is private and the Pod uses the default ServiceAccount: without a pull
    // secret it never leaves ImagePullBackOff.
    assert_eq!(
        spec["imagePullSecrets"],
        json!([{ "name": "registry-pull-secret" }])
    );

    let pod_security = &spec["securityContext"];
    assert_eq!(pod_security["runAsNonRoot"], true);
    assert_eq!(pod_security["runAsUser"], 65532);
    assert_eq!(pod_security["runAsGroup"], 65532);
    assert_eq!(pod_security["seccompProfile"]["type"], "RuntimeDefault");

    let container = &spec["containers"][0];
    assert_eq!(container["image"], IMAGE);
    let job_spec: Value =
        serde_json::from_str(container["env"][0]["value"].as_str().expect("spec env"))
            .expect("spec json");
    assert_eq!(container["env"][0]["name"], "CODING_JOB_SPEC");
    assert_eq!(job_spec, json!({ "kind": "test" }));

    let security = &container["securityContext"];
    assert_eq!(security["runAsNonRoot"], true);
    assert_eq!(security["runAsUser"], 65532);
    assert_eq!(security["runAsGroup"], 65532);
    assert_eq!(security["allowPrivilegeEscalation"], false);
    assert_eq!(security["readOnlyRootFilesystem"], true);
    assert_eq!(security["capabilities"]["drop"], json!(["ALL"]));
    assert_eq!(security["seccompProfile"]["type"], "RuntimeDefault");

    // A read-only root filesystem needs a bounded writable scratch: 8 GiB, because a cargo
    // target dir does not fit in 1 GiB.
    assert_eq!(container["volumeMounts"][0]["mountPath"], "/tmp");
    assert_eq!(spec["volumes"][0]["emptyDir"]["sizeLimit"], "8Gi");

    // Per-kind resources: build/test/check/analyze and lint/command share the 19 GiB tier
    // (all compile for clippy), and scan is the single-tool default.
    //
    // The CPU *limit* is what cargo actually sees: `available_parallelism()` reports the cgroup
    // quota, so 2 ran at most ~2 rustc jobs on any node. It is raised without raising the
    // request, because `requests.cpu` is quota-capped at 8 in `coding-runs` (8 concurrent jobs)
    // while `limits.cpu` is not capped at all. The LimitRange ceiling there is 6 CPU.
    //
    // Memory is 19Gi for the compile kinds and lint because a large Rust workspace OOM-killed the
    // compiler at the old 10 GiB / 7168 Mi tiers and then lost the kata guest at 16 GiB during
    // codegen (conveyor tree, 2026-12-29). That tier only exists because the Pod runs under the
    // large kata profile, whose VM *boots* at 18 GiB: measured on worker3 2026-11-19, a Pod above
    // ~6 GiB never had its memory hot-plugged at all (an 8 GiB Pod ran in a 162 MiB guest). The
    // namespace quota's `limits.memory` (160Gi) is then the concurrency ceiling.
    assert_eq!(container["resources"]["requests"]["cpu"], "1");
    assert_eq!(container["resources"]["requests"]["memory"], "2Gi");
    assert_eq!(container["resources"]["limits"]["cpu"], "4");
    assert_eq!(container["resources"]["limits"]["memory"], "19456Mi");

    // `lint` shares the large profile: the gate lints generated code, and `agent`'s lint plan
    // peaks at ~6.1 GiB — the small VM's ~6 GiB boot size kills that Pod whatever its limit says.
    let lint = sandbox
        .pod_manifest("job-lint", "tenant-a", JobKind::Lint, &json!({}))
        .expect("lint manifest");
    assert_eq!(lint["spec"]["runtimeClassName"], "coding-kata-large");
    let lint = &lint["spec"]["containers"][0]["resources"];
    assert_eq!(lint["requests"]["memory"], "2Gi");
    assert_eq!(lint["limits"]["cpu"], "4");
    assert_eq!(lint["limits"]["memory"], "19456Mi");

    // `analyze` compiles for clippy and runs exhaustive duplication discovery; it needs the
    // compile tier's 19 GiB so a large tree is not OOM-killed during exhaustive verification.
    let analyze = sandbox
        .pod_manifest("job-analyze", "tenant-a", JobKind::Analyze, &json!({}))
        .expect("analyze manifest");
    assert_eq!(analyze["spec"]["runtimeClassName"], "coding-kata-large");
    let analyze = &analyze["spec"]["containers"][0]["resources"];
    assert_eq!(analyze["requests"]["memory"], "2Gi");
    assert_eq!(analyze["limits"]["cpu"], "4");
    assert_eq!(analyze["limits"]["memory"], "19456Mi");

    // Only the single-tool kinds take the small profile, so an isolated 5 ms tool run does not
    // pay for an 18 GiB boot.
    let scan = sandbox
        .pod_manifest("job-scan", "tenant-a", JobKind::Scan, &json!({}))
        .expect("scan manifest");
    assert_eq!(scan["spec"]["runtimeClassName"], "coding-kata");
    let scan = &scan["spec"]["containers"][0]["resources"];
    assert_eq!(scan["requests"]["cpu"], "500m");
    assert_eq!(scan["requests"]["memory"], "1Gi");
    assert_eq!(scan["limits"]["cpu"], "1");
    assert_eq!(scan["limits"]["memory"], "2048Mi");
}

fn test_sts_config(endpoint: &str) -> StsConfig {
    StsConfig::new(
        endpoint,
        "us-east-1",
        "arn:aws:iam::000000000000:role/coding-cache-proxy",
        "parent-access-sentinel",
        "parent-secret-sentinel",
    )
    .expect("test STS config")
}

fn test_session() -> CacheSession {
    CacheSession::new(
        "stsa-access-sentinel",
        "stsa-secret-sentinel",
        "stsa-token-sentinel",
    )
}

fn cache_config_with_sts(endpoint: &str, write_repos: Vec<&str>) -> CacheConfig {
    CacheConfig {
        bucket: "test-bucket".to_owned(),
        endpoint: "http://127.0.0.1:9000".to_owned(),
        region: coding::sandbox::DEFAULT_SCCACHE_REGION.to_owned(),
        use_ssl: false,
        key_prefix: "coding/".to_owned(),
        sts: Some(test_sts_config(endpoint)),
        write_repos: write_repos.into_iter().map(str::to_owned).collect(),
        default_branch: "main".to_owned(),
        max_object_bytes: coding::cache_proxy::DEFAULT_MAX_OBJECT_BYTES,
    }
}

fn cached_config() -> SandboxConfig {
    let mut cfg = config("http://127.0.0.1:1");
    cfg.cache = Some(cache_config_with_sts(
        "http://127.0.0.1:1",
        vec!["https://github.com/nonagenticai/coding"],
    ));
    cfg
}

fn env_names(container: &Value) -> Vec<String> {
    container["env"]
        .as_array()
        .expect("env array")
        .iter()
        .map(|entry| entry["name"].as_str().expect("env name").to_owned())
        .collect()
}

fn env_value<'a>(container: &'a Value, name: &str) -> Option<&'a str> {
    container["env"]
        .as_array()
        .expect("env array")
        .iter()
        .find(|entry| entry["name"] == name)
        .and_then(|entry| entry["value"].as_str())
}

/// @verify=U1.1: the runner container carries only non-secret client settings pointing at the
/// loopback proxy; the native sidecar holds the credential reference and the worker-fixed
/// prefixes; a cache-disabled or cache-off Pod has no sidecar at all.
#[test]
#[allow(clippy::too_many_lines)] // reason: one complete fixture with its assertions.
fn cache_proxy_sidecar_holds_storage_credential_and_runner_has_none() {
    let cfg = cached_config();
    let scope = cfg
        .cache
        .as_ref()
        .expect("cache")
        .scope_for("tenant-a", "job-1", &json!({
            "input": { "source": { "kind": "git", "url": "https://github.com/nonagenticai/coding", "ref": "main" } }
        }));
    let sandbox = Sandbox::new(cfg).expect("client");
    let session = test_session();
    let manifest = sandbox
        .pod_manifest_with_session(
            "job-1",
            "tenant-a",
            JobKind::Check,
            &json!({
                "deadline_seconds": 60,
                "input": { "source": { "kind": "git", "url": "https://github.com/nonagenticai/coding.git", "ref": "main" } }
            }),
            Some(&session),
        )
        .expect("manifest");

    let runner = &manifest["spec"]["containers"][0];
    assert_eq!(runner["name"], "runner");
    let runner_names = env_names(runner);
    assert_eq!(runner_names[0], "CODING_JOB_SPEC");
    for expected in [
        "RUSTC_WRAPPER",
        "SCCACHE_BUCKET",
        "SCCACHE_ENDPOINT",
        "SCCACHE_REGION",
        "SCCACHE_S3_USE_SSL",
        "SCCACHE_S3_KEY_PREFIX",
        "SCCACHE_S3_NO_CREDENTIALS",
    ] {
        assert!(
            runner_names.contains(&expected.to_owned()),
            "runner keeps {expected}"
        );
    }
    assert_eq!(
        env_value(runner, "SCCACHE_ENDPOINT"),
        Some("http://127.0.0.1:4227")
    );
    assert_eq!(env_value(runner, "SCCACHE_S3_NO_CREDENTIALS"), Some("true"));
    assert_eq!(env_value(runner, "SCCACHE_S3_USE_SSL"), Some("false"));
    assert_eq!(env_value(runner, "SCCACHE_BUCKET"), Some("test-bucket"));
    assert_eq!(
        env_value(runner, "SCCACHE_S3_KEY_PREFIX"),
        Some(scope.write_prefix.as_str())
    );
    for forbidden in [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_EC2_METADATA_DISABLED",
    ] {
        assert!(
            !runner_names.contains(&forbidden.to_owned()),
            "{forbidden} must not be in the runner"
        );
    }
    assert!(
        runner["env"]
            .as_array()
            .expect("env")
            .iter()
            .all(|entry| entry.get("valueFrom").is_none()),
        "the runner has no Secret reference: {runner}"
    );

    let sidecars = manifest["spec"]["initContainers"]
        .as_array()
        .expect("native sidecar init container");
    assert_eq!(sidecars.len(), 1);
    let proxy = &sidecars[0];
    assert_eq!(proxy["name"], "cache-proxy");
    assert_eq!(proxy["image"], IMAGE);
    assert_eq!(proxy["restartPolicy"], "Always");
    let proxy_names = env_names(proxy);
    assert!(proxy_names.contains(&"CODING_CACHE_PROXY_READ_PREFIXES".to_owned()));
    assert!(proxy_names.contains(&"CODING_CACHE_PROXY_WRITE_PREFIX".to_owned()));
    assert!(!proxy_names.contains(&"CODING_JOB_SPEC".to_owned()));
    assert!(!proxy_names.contains(&"RUSTC_WRAPPER".to_owned()));
    assert_eq!(
        env_value(proxy, "CODING_CACHE_PROXY_WRITE_PREFIX"),
        Some(scope.write_prefix.as_str())
    );
    let read_prefixes = scope.read_prefixes.join(",");
    assert_eq!(
        env_value(proxy, "CODING_CACHE_PROXY_READ_PREFIXES"),
        Some(read_prefixes.as_str())
    );
    assert_eq!(
        env_value(proxy, "CODING_CACHE_PROXY_ACCESS_KEY_ID"),
        Some("stsa-access-sentinel"),
        "the sidecar carries the per-job session access key"
    );
    assert_eq!(
        env_value(proxy, "CODING_CACHE_PROXY_SECRET_ACCESS_KEY"),
        Some("stsa-secret-sentinel"),
        "the sidecar carries the per-job session secret key"
    );
    assert_eq!(
        env_value(proxy, "CODING_CACHE_PROXY_SESSION_TOKEN"),
        Some("stsa-token-sentinel"),
        "the sidecar carries the per-job session token"
    );
    for name in [
        "CODING_CACHE_PROXY_ACCESS_KEY_ID",
        "CODING_CACHE_PROXY_SECRET_ACCESS_KEY",
        "CODING_CACHE_PROXY_SESSION_TOKEN",
    ] {
        let entry = proxy["env"]
            .as_array()
            .expect("proxy env")
            .iter()
            .find(|entry| entry["name"] == name)
            .expect("proxy credential entry");
        assert!(
            entry.get("valueFrom").is_none(),
            "{name} is a literal value"
        );
    }
    let serialised = serde_json::to_string(&manifest).expect("manifest json");
    assert!(
        !serialised.contains("secretKeyRef") && !serialised.contains("valueFrom"),
        "the Pod has no Secret reference: {serialised}"
    );
    assert!(!serialised.contains("parent-access-sentinel"));
    assert!(!serialised.contains("parent-secret-sentinel"));
    assert!(!serialised.contains("CODING_CACHE_PROXY_STS_"));
    for forbidden in [
        "stsa-access-sentinel",
        "stsa-secret-sentinel",
        "stsa-token-sentinel",
        "CODING_CACHE_PROXY_ACCESS_KEY_ID",
        "CODING_CACHE_PROXY_SECRET_ACCESS_KEY",
        "CODING_CACHE_PROXY_SESSION_TOKEN",
    ] {
        assert!(
            !serde_json::to_string(runner)
                .expect("runner json")
                .contains(forbidden),
            "the runner never receives {forbidden}"
        );
    }
    assert!(
        env_names(&manifest["spec"]["initContainers"][0])
            .iter()
            .all(|name| name != "AWS_ACCESS_KEY_ID" && name != "AWS_SESSION_TOKEN"),
        "the sidecar uses the proxy's own session env names"
    );

    let security = &proxy["securityContext"];
    assert_eq!(security["runAsNonRoot"], true);
    assert_eq!(security["runAsUser"], 65532);
    assert_eq!(security["readOnlyRootFilesystem"], true);
    assert_eq!(security["allowPrivilegeEscalation"], false);
    assert_eq!(security["capabilities"]["drop"], json!(["ALL"]));
    assert_eq!(security["seccompProfile"]["type"], "RuntimeDefault");
    assert_eq!(
        proxy["volumeMounts"],
        json!([{ "name": "cache-proxy-tmp", "mountPath": "/tmp" }]),
        "the proxy gets only its private temp volume, never the runner scratch or job files"
    );
    assert_eq!(
        proxy["livenessProbe"]["exec"]["command"],
        json!(["/usr/local/bin/coding-cache-proxy", "--healthcheck"])
    );
    assert!(
        manifest["spec"]["volumes"]
            .as_array()
            .expect("volumes")
            .iter()
            .any(|volume| volume["name"] == "cache-proxy-tmp"
                && volume["emptyDir"]["sizeLimit"] == "256Mi")
    );
    assert_eq!(
        coding::cache_proxy::MAX_ALLOWED_OBJECT_BYTES * 2,
        256 * 1024 * 1024,
        "the proxy's two concurrent PUT buffers fit the sidecar tmp volume"
    );

    // Cache off: no sidecar and no cache env.
    let plain = Sandbox::new(config("http://127.0.0.1:1")).expect("client");
    let plain_manifest = plain
        .pod_manifest("job-2", "tenant-a", JobKind::Check, &json!({}))
        .expect("manifest");
    assert!(plain_manifest["spec"].get("initContainers").is_none());
    assert!(
        env_names(&plain_manifest["spec"]["containers"][0])
            .iter()
            .all(|name| name != "RUSTC_WRAPPER")
    );

    // Cache configured but no minted session: no sidecar, no cache env, no credential.
    let no_session = sandbox
        .pod_manifest("job-3", "tenant-a", JobKind::Check, &json!({}))
        .expect("manifest");
    assert!(
        no_session["spec"].get("initContainers").is_none(),
        "a Pod without a minted session gets no proxy sidecar"
    );
    assert!(
        env_names(&no_session["spec"]["containers"][0])
            .iter()
            .all(|name| name != "RUSTC_WRAPPER" && name != "SCCACHE_BUCKET")
    );
    assert!(
        !serde_json::to_string(&no_session)
            .expect("json")
            .contains("stsa-")
    );
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0_usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = u8::try_from(
                char::from(bytes[index + 1])
                    .to_digit(16)
                    .expect("hex digit"),
            )
            .expect("hex digit fits u8");
            let low = u8::try_from(
                char::from(bytes[index + 2])
                    .to_digit(16)
                    .expect("hex digit"),
            )
            .expect("hex digit fits u8");
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).expect("decoded utf8")
}

fn form_field(body: &str, name: &str) -> Option<String> {
    body.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then(|| percent_decode(value))
    })
}

fn sts_policy_from_request(body: &str) -> Value {
    let policy_text = form_field(body, "Policy").expect("Policy form field");
    serde_json::from_str(&policy_text).expect("session policy json")
}

/// @verify=U2.1 / U2.3: the worker mints one session per job Pod with an inline policy scoped to
/// the job's exact prefixes, an expiry beyond the job deadline, and places the session credential
/// only on the cache-proxy sidecar; no parent credential appears in the Pod.
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one end-to-end mint fixture for branch and main jobs.
async fn sts_success_for_job_mints_session_policy_scoped_to_job_prefix() {
    let sts = sts_success_mock(
        "stsa-access-sentinel",
        "stsa-secret-sentinel",
        "stsa-token-sentinel",
    )
    .await;
    let stub = stub(StubInner::default());
    let endpoint = sts.endpoint.clone();
    let sandbox = sandbox_with(&stub, move |cfg| {
        cfg.cache = Some(cache_config_with_sts(
            &endpoint,
            vec!["https://github.com/nonagenticai/coding"],
        ));
    })
    .await;
    let branch_spec = json!({
        "deadline_seconds": 600,
        "input": { "source": {
            "kind": "git",
            "url": "https://github.com/nonagenticai/coding.git",
            "ref": "feature/x"
        } }
    });
    sandbox
        .create_run("job-branch", "tenant-a", JobKind::Check, &branch_spec)
        .await
        .expect("branch pod created");
    let created = stub.inner.lock().expect("stub lock").created.clone();
    assert_eq!(created.len(), 1);
    let pod = &created[0];
    let runner = &pod["spec"]["containers"][0];
    let proxy = &pod["spec"]["initContainers"][0];
    assert_eq!(
        env_value(proxy, "CODING_CACHE_PROXY_ACCESS_KEY_ID"),
        Some("stsa-access-sentinel")
    );
    assert_eq!(
        env_value(proxy, "CODING_CACHE_PROXY_SECRET_ACCESS_KEY"),
        Some("stsa-secret-sentinel")
    );
    assert_eq!(
        env_value(proxy, "CODING_CACHE_PROXY_SESSION_TOKEN"),
        Some("stsa-token-sentinel")
    );
    let pod_json = serde_json::to_string(pod).expect("pod json");
    assert!(!pod_json.contains("parent-access-sentinel"));
    assert!(!pod_json.contains("parent-secret-sentinel"));
    assert!(!pod_json.contains("secretKeyRef"));
    let runner_json = serde_json::to_string(runner).expect("runner json");
    assert!(!runner_json.contains("stsa-"));
    assert!(!runner_json.contains("CODING_CACHE_PROXY_"));

    let requests = sts.requests.lock().expect("sts requests").clone();
    assert_eq!(requests.len(), 1, "one AssumeRole call per job Pod");
    let request = &requests[0];
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/");
    let header = |name: &str| {
        request
            .headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    };
    assert_eq!(
        header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    let authorization = header("authorization").expect("authorization header");
    assert!(
        authorization.starts_with("AWS4-HMAC-SHA256 Credential=parent-access-sentinel/"),
        "{authorization}"
    );
    assert!(
        authorization.contains("/us-east-1/sts/aws4_request"),
        "{authorization}"
    );
    assert!(
        authorization.contains("SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date"),
        "{authorization}"
    );
    assert_eq!(
        form_field(&request.body, "Action").as_deref(),
        Some("AssumeRole")
    );
    assert_eq!(
        form_field(&request.body, "Version").as_deref(),
        Some("2011-06-15")
    );
    assert_eq!(
        form_field(&request.body, "RoleArn").as_deref(),
        Some("arn:aws:iam::000000000000:role/coding-cache-proxy")
    );
    let duration: u64 = form_field(&request.body, "DurationSeconds")
        .expect("duration")
        .parse()
        .expect("duration number");
    assert_eq!(duration, 1500);
    assert!(duration > 600, "the session outlives the job deadline");

    let policy = sts_policy_from_request(&request.body);
    let statements = policy["Statement"].as_array().expect("statements");
    assert_eq!(statements.len(), 3);
    let read_resources: Vec<String> =
        serde_json::from_value(statements[0]["Resource"].clone()).expect("read resources");
    assert_eq!(
        read_resources.len(),
        2,
        "branch reads own prefix and main fallback"
    );
    let branch_arn = read_resources
        .iter()
        .find(|resource| resource.contains("/branches/"))
        .expect("branch resource");
    let main_arn = read_resources
        .iter()
        .find(|resource| resource.ends_with("/main/*"))
        .expect("main resource");
    let strip_arn = |arn: &str| {
        arn.strip_prefix("arn:aws:s3:::test-bucket/")
            .expect("test bucket arn")
            .strip_suffix('*')
            .expect("wildcard suffix")
            .to_owned()
    };
    let branch_prefix = strip_arn(branch_arn);
    let main_prefix = strip_arn(main_arn);
    assert!(branch_prefix.starts_with("coding/tenant-a/"));
    assert!(branch_prefix.ends_with('/'));
    assert!(main_prefix.starts_with("coding/tenant-a/"));
    assert!(main_prefix.ends_with("/main/"));
    assert_ne!(branch_prefix, main_prefix);
    let write_resources: Vec<String> =
        serde_json::from_value(statements[1]["Resource"].clone()).expect("write resources");
    assert_eq!(
        write_resources,
        vec![format!("arn:aws:s3:::test-bucket/{branch_prefix}*")],
        "a branch writes only its own prefix, never main"
    );
    assert_eq!(
        statements[2]["Condition"]["Null"]["s3:x-amz-copy-source"],
        "false"
    );
    let actions: Vec<String> = statements
        .iter()
        .flat_map(|statement| {
            statement["Action"]
                .as_array()
                .expect("action array")
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    assert!(
        actions
            .iter()
            .all(|action| action == "s3:GetObject" || action == "s3:PutObject")
    );
    assert_eq!(
        env_value(runner, "SCCACHE_S3_KEY_PREFIX"),
        Some(branch_prefix.as_str()),
        "the runner's anonymous prefix matches the session write prefix"
    );

    let main_spec = json!({
        "deadline_seconds": 300,
        "input": { "source": {
            "kind": "git",
            "url": "https://github.com/nonagenticai/coding.git",
            "ref": "main"
        } }
    });
    sandbox
        .create_run("job-main", "tenant-a", JobKind::Check, &main_spec)
        .await
        .expect("main pod created");
    let requests = sts.requests.lock().expect("sts requests").clone();
    assert_eq!(requests.len(), 2);
    let main_request = &requests[1];
    let main_duration: u64 = form_field(&main_request.body, "DurationSeconds")
        .expect("main duration")
        .parse()
        .expect("number");
    assert_eq!(main_duration, 1200);
    assert!(main_duration > 300);
    let main_policy = sts_policy_from_request(&main_request.body);
    let main_statements = main_policy["Statement"].as_array().expect("statements");
    let expected_main = format!("arn:aws:s3:::test-bucket/{main_prefix}*");
    let main_read: Vec<String> =
        serde_json::from_value(main_statements[0]["Resource"].clone()).expect("main read");
    let main_write: Vec<String> =
        serde_json::from_value(main_statements[1]["Resource"].clone()).expect("main write");
    assert_eq!(main_read, vec![expected_main.clone()]);
    assert_eq!(main_write, vec![expected_main]);
    let created = stub.inner.lock().expect("stub lock").created.clone();
    let main_pod = created.last().expect("main pod");
    assert_eq!(
        env_value(&main_pod["spec"]["containers"][0], "SCCACHE_S3_KEY_PREFIX"),
        Some(main_prefix.as_str())
    );
}

/// @verify=U2.4: an STS rejection or an unusable response leaves the Pod without any cache
/// sidecar, cache environment or credential, and the job still reaches its real verdict.
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one failure fixture asserting the Pod and the verdict.
async fn sts_failure_runs_uncached_and_job_still_succeeds() {
    let sts = sts_mock(403, "AccessDenied".to_owned()).await;
    let stub = stub(StubInner {
        pod: Some(json!({ "status": { "phase": "Succeeded" } })),
        log: "{\"coding_result\":{\"status\":\"succeeded\",\"summary\":\"ok\"}}\n".to_owned(),
        ..Default::default()
    });
    let endpoint = sts.endpoint.clone();
    let sandbox = sandbox_with(&stub, move |cfg| {
        cfg.cache = Some(cache_config_with_sts(
            &endpoint,
            vec!["https://github.com/nonagenticai/coding"],
        ));
    })
    .await;
    let mut job = claim("job-fallback", JobKind::Test, 30);
    job.input = json!({
        "source": { "kind": "inline", "files": [{ "path": "a.txt", "text": "hi" }] }
    });
    let result = run_job(&sandbox, job)
        .await
        .expect("cache failure must never fail the job");
    assert_eq!(result["status"], "succeeded");
    assert_eq!(sts.requests.lock().expect("sts requests").len(), 1);
    let created = stub.inner.lock().expect("stub lock").created.clone();
    assert_eq!(created.len(), 1);
    let pod = &created[0];
    assert!(
        pod["spec"].get("initContainers").is_none(),
        "an STS failure means no cache proxy sidecar"
    );
    let runner = &pod["spec"]["containers"][0];
    let names = env_names(runner);
    assert_eq!(names, vec!["CODING_JOB_SPEC".to_owned()]);
    assert!(!serde_json::to_string(pod).expect("json").contains("stsa-"));
}

/// @verify=U2.4: a 200 STS response without credentials also runs uncached.
#[tokio::test]
async fn sts_invalid_response_runs_uncached() {
    let sts = sts_mock(200, "<AssumeRoleResponse></AssumeRoleResponse>".to_owned()).await;
    let stub = stub(StubInner::default());
    let endpoint = sts.endpoint.clone();
    let sandbox = sandbox_with(&stub, move |cfg| {
        cfg.cache = Some(cache_config_with_sts(
            &endpoint,
            vec!["https://github.com/nonagenticai/coding"],
        ));
    })
    .await;
    sandbox
        .create_run(
            "job-bad-sts",
            "tenant-a",
            JobKind::Check,
            &json!({ "deadline_seconds": 60 }),
        )
        .await
        .expect("the Pod is still created");
    assert_eq!(sts.requests.lock().expect("sts requests").len(), 1);
    let created = stub.inner.lock().expect("stub lock").created.clone();
    let pod = created.last().expect("pod");
    assert!(pod["spec"].get("initContainers").is_none());
    assert!(
        env_names(&pod["spec"]["containers"][0])
            .iter()
            .all(|name| name != "RUSTC_WRAPPER" && name != "SCCACHE_BUCKET")
    );
}

/// @verify=U2.4: cache configuration without an STS parent identity runs uncached.
#[tokio::test]
async fn sts_not_configured_runs_uncached() {
    let stub = stub(StubInner::default());
    let mut cache = cache_config_with_sts("http://127.0.0.1:1", Vec::new());
    cache.sts = None;
    let sandbox = sandbox_with(&stub, move |cfg| {
        cfg.cache = Some(cache);
    })
    .await;
    sandbox
        .create_run(
            "job-no-sts",
            "tenant-a",
            JobKind::Check,
            &json!({ "deadline_seconds": 60 }),
        )
        .await
        .expect("the Pod is still created");
    let created = stub.inner.lock().expect("stub lock").created.clone();
    let pod = created.last().expect("pod");
    assert!(pod["spec"].get("initContainers").is_none());
    let names = env_names(&pod["spec"]["containers"][0]);
    assert_eq!(names, vec!["CODING_JOB_SPEC".to_owned()]);
}

/// @verify=U1.3: worker-fixed prefixes isolate tenants, repositories and branches; a branch reads
/// its own prefix first with a main-prefix read fallback and writes only its own prefix; uploads,
/// foreign and inline sources are isolated to a per-job uploads prefix.
#[test]
#[allow(clippy::too_many_lines)] // reason: one complete fixture with its assertions.
fn cache_scope_isolates_tenants_repositories_and_branches() {
    let mut cfg = cached_config();
    let cache = cfg.cache.as_ref().expect("cache").clone();
    let git = |url: &str, git_ref: &str| json!({ "input": { "source": { "kind": "git", "url": url, "ref": git_ref } } });
    let main_scope = cache.scope_for(
        "tenant-a",
        "job-main",
        &git("https://github.com/nonagenticai/coding", "main"),
    );
    assert!(main_scope.write_prefix.starts_with("coding/tenant-a/"));
    assert!(main_scope.write_prefix.ends_with("/main/"));
    assert_eq!(
        main_scope.read_prefixes,
        vec![main_scope.write_prefix.clone()]
    );

    let branch_scope = cache.scope_for(
        "tenant-a",
        "job-branch",
        &git("https://github.com/nonagenticai/coding", "feature/x"),
    );
    assert!(branch_scope.write_prefix.contains("/branches/"));
    assert_ne!(branch_scope.write_prefix, main_scope.write_prefix);
    assert_eq!(
        branch_scope.read_prefixes,
        vec![
            branch_scope.write_prefix.clone(),
            main_scope.write_prefix.clone()
        ],
        "a branch reads its own prefix first then the repository main prefix"
    );
    assert!(
        !branch_scope
            .write_prefix
            .starts_with(&main_scope.write_prefix),
        "a branch can never write the main prefix"
    );
    // A GitHub git source reaches the Pod as an upload with a worker-set origin; the scope
    // follows that origin exactly as it follows a direct git source.
    let prepared = |git_ref: &str| {
        json!({ "input": { "source": {
            "kind": "upload",
            "id": "up-1",
            "url": "http://api.test/api/sources/up-1/blob",
            "token": "not-a-real-token",
            "sha256": "abc",
            "origin": { "kind": "git", "repo": "nonagenticai/coding", "ref": git_ref }
        } } })
    };
    let prepared_main = cache.scope_for("tenant-a", "job-prepared-main", &prepared("main"));
    assert_eq!(prepared_main.write_prefix, main_scope.write_prefix);
    let prepared_branch =
        cache.scope_for("tenant-a", "job-prepared-branch", &prepared("feature/x"));
    assert_eq!(prepared_branch.write_prefix, branch_scope.write_prefix);
    assert_eq!(prepared_branch.read_prefixes, branch_scope.read_prefixes);
    let forged_origin = cache.scope_for(
        "tenant-a",
        "job-forged-origin",
        &json!({ "input": { "source": {
            "kind": "upload",
            "id": "up-1",
            "origin": { "kind": "git", "repo": "someone/else", "ref": "main" }
        } } }),
    );
    assert!(
        forged_origin
            .write_prefix
            .starts_with("coding/tenant-a/uploads/"),
        "a non-allowlisted origin never gets a repository prefix"
    );
    // `refs/heads/main` is the same protected default branch.
    let refs_main = cache.scope_for(
        "tenant-a",
        "job-refs-main",
        &git("https://github.com/nonagenticai/coding", "refs/heads/main"),
    );
    assert_eq!(refs_main.write_prefix, main_scope.write_prefix);
    // A different ref gets a different, deterministic branch prefix.
    let other_branch = cache.scope_for(
        "tenant-a",
        "job-other-branch",
        &git("https://github.com/nonagenticai/coding", "feature/y"),
    );
    assert_ne!(other_branch.write_prefix, branch_scope.write_prefix);
    assert_eq!(
        other_branch.write_prefix,
        cache
            .scope_for(
                "tenant-a",
                "job-other-branch-2",
                &git("https://github.com/nonagenticai/coding", "feature/y"),
            )
            .write_prefix
    );

    // Tenant and repository separation.
    let other_tenant = cache.scope_for(
        "tenant-b",
        "job-main",
        &git("https://github.com/nonagenticai/coding", "main"),
    );
    assert_ne!(other_tenant.write_prefix, main_scope.write_prefix);
    let mut two_repos = cache.clone();
    two_repos
        .write_repos
        .push("https://github.com/nonagenticai/other".to_owned());
    let other_repo = two_repos.scope_for(
        "tenant-a",
        "job-other",
        &git("https://github.com/nonagenticai/other", "main"),
    );
    assert_ne!(other_repo.write_prefix, main_scope.write_prefix);

    // Uploaded, inline, foreign and mixed sources are isolated per job under uploads/.
    let upload_scope = cache.scope_for(
        "tenant-a",
        "job-upload",
        &json!({ "input": { "source": { "kind": "upload", "id": "up-1" } } }),
    );
    assert!(
        upload_scope
            .write_prefix
            .starts_with("coding/tenant-a/uploads/")
    );
    assert_eq!(
        upload_scope.read_prefixes,
        vec![upload_scope.write_prefix.clone()]
    );
    let inline_scope = cache.scope_for(
        "tenant-a",
        "job-inline",
        &json!({ "input": { "source": { "kind": "inline", "files": [] } } }),
    );
    assert!(
        inline_scope
            .write_prefix
            .starts_with("coding/tenant-a/uploads/")
    );
    assert_ne!(inline_scope.write_prefix, upload_scope.write_prefix);
    let foreign_scope = cache.scope_for(
        "tenant-a",
        "job-foreign",
        &git("https://github.com/someone/else", "main"),
    );
    assert!(
        foreign_scope
            .write_prefix
            .starts_with("coding/tenant-a/uploads/")
    );
    assert!(!foreign_scope.write_prefix.contains("/main/"));
    let mixed_scope = cache.scope_for(
        "tenant-a",
        "job-mixed",
        &json!({ "input": { "sources": [
            { "name": "target", "profile": "rust",
              "source": { "kind": "git", "url": "https://github.com/nonagenticai/coding", "ref": "main" } },
            { "name": "other", "profile": "rust", "source": { "kind": "upload", "id": "abc" } }
        ] } }),
    );
    assert!(
        mixed_scope
            .write_prefix
            .starts_with("coding/tenant-a/uploads/")
    );
    let two_source_branches = cache.scope_for(
        "tenant-a",
        "job-two-refs",
        &json!({ "input": { "sources": [
            { "name": "a", "profile": "rust",
              "source": { "kind": "git", "url": "https://github.com/nonagenticai/coding", "ref": "main" } },
            { "name": "b", "profile": "rust",
              "source": { "kind": "git", "url": "https://github.com/nonagenticai/coding", "ref": "feature/x" } }
        ] } }),
    );
    assert!(
        two_source_branches
            .write_prefix
            .starts_with("coding/tenant-a/uploads/")
    );

    // A configured protected branch other than `main` changes which ref gets the main scope.
    cfg.cache.as_mut().expect("cache").default_branch = "trunk".to_owned();
    let trunk = cfg.cache.as_ref().expect("cache");
    assert_eq!(
        trunk
            .scope_for(
                "tenant-a",
                "j",
                &git("https://github.com/nonagenticai/coding", "trunk")
            )
            .write_prefix,
        main_scope.write_prefix
    );
    assert!(
        trunk
            .scope_for(
                "tenant-a",
                "j",
                &git("https://github.com/nonagenticai/coding", "main")
            )
            .write_prefix
            .contains("/branches/")
    );
}

/// @verify=U1.5: sidecar lifecycle/resources keep the Pod limit totals unchanged and meet the
/// namespace `LimitRange` request minimums, the sidecar is a native init container with a liveness
/// probe, and sidecar failure does not change the Pod phase.
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one complete fixture with its assertions.
async fn sidecar_lifecycle_and_resource_totals() {
    let millicores = |value: &Value| -> u64 {
        value
            .as_str()
            .expect("cpu string")
            .strip_suffix('m')
            .expect("millicores suffix")
            .parse()
            .expect("cpu millicores")
    };
    let mebibytes = |value: &Value| -> u64 {
        value
            .as_str()
            .expect("memory string")
            .strip_suffix("Mi")
            .expect("Mi suffix")
            .parse()
            .expect("memory Mi")
    };
    let check_limit_range = |resources: &Value| {
        // The coding-runs LimitRange min Container is 10m CPU / 32Mi memory and the max is
        // 6 CPU / 20Gi.
        assert!(millicores(&resources["requests"]["cpu"]) >= 10);
        assert!(mebibytes(&resources["requests"]["memory"]) >= 32);
        assert!(millicores(&resources["limits"]["cpu"]) <= 6000);
        assert!(mebibytes(&resources["limits"]["memory"]) <= 20 * 1024);
    };
    let sandbox = Sandbox::new(cached_config()).expect("client");
    let session = test_session();
    let heavy = sandbox
        .pod_manifest_with_session(
            "job-heavy",
            "tenant-a",
            JobKind::Check,
            &json!({ "input": { "source": { "kind": "upload", "id": "u" } } }),
            Some(&session),
        )
        .expect("manifest");
    let runner = &heavy["spec"]["containers"][0]["resources"];
    let proxy = &heavy["spec"]["initContainers"][0]["resources"];
    assert_eq!(runner["requests"]["cpu"], "990m");
    assert_eq!(runner["requests"]["memory"], "2032Mi");
    assert_eq!(runner["limits"]["cpu"], "3900m");
    assert_eq!(runner["limits"]["memory"], "19392Mi");
    assert_eq!(proxy["requests"]["cpu"], "10m");
    assert_eq!(proxy["requests"]["memory"], "32Mi");
    assert_eq!(proxy["limits"]["cpu"], "100m");
    assert_eq!(proxy["limits"]["memory"], "64Mi");
    check_limit_range(runner);
    check_limit_range(proxy);
    assert_eq!(
        millicores(&runner["requests"]["cpu"]) + millicores(&proxy["requests"]["cpu"]),
        1000,
        "heavy Pod CPU request total stays 1 CPU"
    );
    assert_eq!(
        mebibytes(&runner["requests"]["memory"]) + mebibytes(&proxy["requests"]["memory"]),
        2064,
        "heavy Pod memory request total rises 16Mi above 2Gi to meet the 32Mi sidecar minimum"
    );
    assert_eq!(
        millicores(&runner["limits"]["cpu"]) + millicores(&proxy["limits"]["cpu"]),
        4000,
        "heavy Pod CPU limit total stays 4 CPU"
    );
    assert_eq!(
        mebibytes(&runner["limits"]["memory"]) + mebibytes(&proxy["limits"]["memory"]),
        19 * 1024,
        "heavy Pod memory limit total stays 19Gi"
    );

    let light = sandbox
        .pod_manifest_with_session(
            "job-light",
            "tenant-a",
            JobKind::Scan,
            &json!({ "input": { "source": { "kind": "upload", "id": "u" } } }),
            Some(&session),
        )
        .expect("manifest");
    let runner = &light["spec"]["containers"][0]["resources"];
    let proxy = &light["spec"]["initContainers"][0]["resources"];
    assert_eq!(runner["requests"]["cpu"], "490m");
    assert_eq!(runner["requests"]["memory"], "1008Mi");
    assert_eq!(runner["limits"]["cpu"], "900m");
    assert_eq!(runner["limits"]["memory"], "1984Mi");
    assert_eq!(proxy["requests"]["cpu"], "10m");
    assert_eq!(proxy["requests"]["memory"], "32Mi");
    assert_eq!(proxy["limits"]["memory"], "64Mi");
    check_limit_range(runner);
    check_limit_range(proxy);
    assert_eq!(
        millicores(&runner["requests"]["cpu"]) + millicores(&proxy["requests"]["cpu"]),
        500,
        "light Pod CPU request total stays 500m"
    );
    assert_eq!(
        mebibytes(&runner["requests"]["memory"]) + mebibytes(&proxy["requests"]["memory"]),
        1040,
        "light Pod memory request total rises 16Mi above 1Gi to meet the 32Mi sidecar minimum"
    );
    assert_eq!(
        millicores(&runner["limits"]["cpu"]) + millicores(&proxy["limits"]["cpu"]),
        1000,
        "light Pod CPU limit total stays 1 CPU"
    );
    assert_eq!(
        mebibytes(&runner["limits"]["memory"]) + mebibytes(&proxy["limits"]["memory"]),
        2048,
        "light Pod memory limit total stays 2Gi"
    );

    // Builder Pods are unchanged: no cache sidecar.
    let builder = sandbox
        .pod_manifest("job-builder", "tenant-a", JobKind::DevEnvBuild, &json!({}))
        .expect("manifest");
    assert!(builder["spec"].get("initContainers").is_none());

    // A sidecar OOM/restart never changes the Pod phase or the main container's exit code.
    let sidecar_failed = stub(StubInner {
        pod: Some(json!({
            "status": {
                "phase": "Running",
                "initContainerStatuses": [{
                    "name": "cache-proxy",
                    "restartCount": 4,
                    "state": { "terminated": { "exitCode": 137, "reason": "OOMKilled" } }
                }],
                "containerStatuses": [{ "name": "runner", "state": { "running": {} } }]
            }
        })),
        ..Default::default()
    });
    let client = sandbox_for(&sidecar_failed).await;
    assert_eq!(
        client.state("coding-run-job-1").await.expect("state"),
        PodState::Running
    );
    let sidecar_failed_success = stub(StubInner {
        pod: Some(json!({
            "status": {
                "phase": "Succeeded",
                "initContainerStatuses": [{
                    "name": "cache-proxy",
                    "state": { "waiting": { "reason": "CrashLoopBackOff" } }
                }],
                "containerStatuses": [{
                    "name": "runner",
                    "state": { "terminated": { "exitCode": 0 } }
                }]
            }
        })),
        ..Default::default()
    });
    let client = sandbox_for(&sidecar_failed_success).await;
    assert_eq!(
        client.state("coding-run-job-1").await.expect("state"),
        PodState::Succeeded { exit_code: Some(0) }
    );
}

/// @verify=U1.5: every log read names the runner container (or the builder for builder Pods).
#[tokio::test]
async fn log_read_requests_runner_container() {
    let log_stub = stub(StubInner {
        log: "{\"coding_result\":{\"status\":\"succeeded\"}}\n".to_owned(),
        ..Default::default()
    });
    let sandbox = sandbox_for(&log_stub).await;
    let _ = sandbox.logs("coding-run-job-1", 1000).await.expect("log");
    let _ = sandbox
        .logs_all_capped_in("coding-runs", "coding-run-job-1", LOG_BYTE_CAP)
        .await
        .expect("full log");
    let _ = sandbox
        .logs_container_in("coding-runs", "coding-run-job-1", "builder", 10)
        .await
        .expect("builder log");
    let queries = log_stub
        .inner
        .lock()
        .expect("stub lock")
        .log_queries
        .clone();
    assert_eq!(queries.len(), 3);
    assert!(queries[0].contains("container=runner"), "{queries:?}");
    assert!(queries[0].contains("tailLines=1000"), "{queries:?}");
    assert!(queries[1].contains("container=runner"), "{queries:?}");
    assert!(queries[2].contains("container=builder"), "{queries:?}");

    // The worker's success path reads the runner container too.
    let worker_stub = stub(StubInner {
        pod: Some(json!({ "status": { "phase": "Succeeded" } })),
        log: "{\"coding_result\":{\"status\":\"succeeded\",\"summary\":\"ok\"}}\n".to_owned(),
        ..Default::default()
    });
    let worker_sandbox = sandbox_for(&worker_stub).await;
    run_job(&worker_sandbox, claim("job-log", JobKind::Test, 30))
        .await
        .expect("job succeeds");
    let queries = worker_stub
        .inner
        .lock()
        .expect("stub lock")
        .log_queries
        .clone();
    assert!(
        queries
            .iter()
            .all(|query| query.contains("container=runner")),
        "{queries:?}"
    );
    assert_ne!(queries.len(), 0, "worker success path must read logs");
}

fn cached_config_with_disabled(disabled: SccacheDisabledTenants) -> SandboxConfig {
    let mut cfg = cached_config();
    cfg.sccache_disabled_tenants = disabled;
    cfg
}

/// CC-NC-02: a Pod for a listed tenant carries no cache environment, no cache Secret reference,
/// no cache volume and no envFrom, while an unlisted tenant's Pod is unchanged.
#[test]
#[allow(clippy::too_many_lines)] // reason: one complete Pod inventory assertion for a listed and an unlisted tenant.
fn a_cache_disabled_tenant_pod_carries_nothing_cache_related() {
    let disabled = SccacheDisabledTenants::Listed(BTreeSet::from([
        "tenant-disabled".to_owned(),
        "11111111-1111-4111-8111-111111111111".to_owned(),
    ]));
    let sandbox = Sandbox::new(cached_config_with_disabled(disabled)).expect("client");
    let spec = json!({
        "job_id": "job-1",
        "tenant_id": "tenant-disabled",
        "kind": "check",
        "deadline_seconds": 300,
        "input": {
            "source": {
                "kind": "upload",
                "id": "up-1",
                "url": "http://api.test/api/sources/up-1/blob",
                "token": "not-a-real-token",
                "sha256": "abc"
            }
        }
    });
    let session = test_session();
    let manifest = sandbox
        .pod_manifest_with_session(
            "job-disabled",
            "tenant-disabled",
            JobKind::Check,
            &spec,
            Some(&session),
        )
        .expect("manifest");
    let container = &manifest["spec"]["containers"][0];
    // The COMPLETE environment of a cache-disabled Pod: only the job spec. No SCCACHE_*,
    // RUSTC_WRAPPER, CARGO_INCREMENTAL, AWS_EC2_METADATA_DISABLED or AWS credential references.
    let env = container["env"].as_array().expect("env array");
    let names: Vec<&str> = env
        .iter()
        .map(|entry| entry["name"].as_str().expect("env name"))
        .collect();
    assert_eq!(names, vec!["CODING_JOB_SPEC"]);
    for forbidden in [
        "SCCACHE_BUCKET",
        "SCCACHE_ENDPOINT",
        "SCCACHE_REGION",
        "SCCACHE_S3_USE_SSL",
        "SCCACHE_S3_KEY_PREFIX",
        "SCCACHE_IDLE_TIMEOUT",
        "SCCACHE_LOG",
        "RUSTC_WRAPPER",
        "CARGO_INCREMENTAL",
        "AWS_EC2_METADATA_DISABLED",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
    ] {
        assert!(
            !names.contains(&forbidden),
            "{forbidden} must not be in a cache-disabled Pod"
        );
    }
    assert!(
        env.iter().all(|entry| entry.get("valueFrom").is_none()),
        "no Secret reference in the environment: {env:?}"
    );
    assert!(container.get("envFrom").is_none(), "no envFrom Secret");
    let serialised = serde_json::to_string(&manifest).expect("manifest json");
    assert!(
        !serialised.contains("secretKeyRef"),
        "no Secret reference anywhere in the Pod spec: {serialised}"
    );
    assert!(!serialised.contains("coding-sccache"));
    assert!(
        !serialised.contains("coding-cache-proxy"),
        "no proxy secret reference in a cache-disabled Pod"
    );
    assert!(
        manifest["spec"].get("initContainers").is_none(),
        "a cache-disabled tenant gets no cache proxy sidecar"
    );
    assert_eq!(
        manifest["spec"]["containers"]
            .as_array()
            .expect("containers")
            .len(),
        1
    );
    // No cache volume; only the writable scratch emptyDir.
    assert_eq!(
        manifest["spec"]["volumes"],
        json!([{ "name": "scratch", "emptyDir": { "sizeLimit": "8Gi" } }])
    );
    assert_eq!(
        container["volumeMounts"],
        json!([{ "name": "scratch", "mountPath": "/tmp" }])
    );
    assert_eq!(manifest["spec"]["automountServiceAccountToken"], false);
    assert_eq!(manifest["spec"]["enableServiceLinks"], false);
    // The image pull secret is the kubelet's credential, never mounted into the container.
    assert_eq!(
        manifest["spec"]["imagePullSecrets"],
        json!([{ "name": "registry-pull-secret" }])
    );
    let annotations = manifest["metadata"]["annotations"]
        .as_object()
        .expect("annotations");
    let annotation_keys: BTreeSet<&str> = annotations.keys().map(String::as_str).collect();
    assert_eq!(
        annotation_keys,
        BTreeSet::from([
            CREATED_AT_ANNOTATION,
            SPEC_FINGERPRINT_ANNOTATION,
            IMAGE_ANNOTATION,
            REAP_AT_ANNOTATION,
            "coding.io/tenant",
            "coding.io/kind",
        ])
    );

    // An unlisted tenant's Pod still carries the cache environment and session sidecar.
    let other = sandbox
        .pod_manifest_with_session(
            "job-other",
            "tenant-other",
            JobKind::Check,
            &spec,
            Some(&session),
        )
        .expect("manifest");
    let other_env = other["spec"]["containers"][0]["env"]
        .as_array()
        .expect("env array");
    let other_names: BTreeSet<&str> = other_env
        .iter()
        .map(|entry| entry["name"].as_str().expect("env name"))
        .collect();
    for expected in [
        "SCCACHE_BUCKET",
        "SCCACHE_S3_KEY_PREFIX",
        "SCCACHE_S3_NO_CREDENTIALS",
        "RUSTC_WRAPPER",
    ] {
        assert!(
            other_names.contains(expected),
            "unlisted tenant keeps {expected}"
        );
    }
    for forbidden in ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"] {
        assert!(
            !other_names.contains(forbidden),
            "the runner never receives {forbidden}"
        );
    }
    assert!(
        other_env
            .iter()
            .all(|entry| entry.get("valueFrom").is_none()),
        "no Secret reference in the unlisted tenant's runner env"
    );
    let other_sidecars = other["spec"]["initContainers"].as_array().expect("sidecar");
    assert_eq!(
        env_value(&other_sidecars[0], "CODING_CACHE_PROXY_ACCESS_KEY_ID"),
        Some("stsa-access-sentinel")
    );
    assert_eq!(
        env_value(&other_sidecars[0], "CODING_CACHE_PROXY_SESSION_TOKEN"),
        Some("stsa-token-sentinel")
    );
    let other_serialised = serde_json::to_string(&other).expect("json");
    assert!(!other_serialised.contains("secretKeyRef"));
    assert!(!other_serialised.contains("parent-access-sentinel"));
    assert!(!other_serialised.contains("parent-secret-sentinel"));

    // The uuid spelling in the list matches too.
    let uuid = sandbox
        .pod_manifest_with_session(
            "job-uuid",
            "11111111-1111-4111-8111-111111111111",
            JobKind::Check,
            &spec,
            Some(&session),
        )
        .expect("manifest");
    let uuid_env = uuid["spec"]["containers"][0]["env"]
        .as_array()
        .expect("env array");
    assert_eq!(uuid_env.len(), 1);
    assert_eq!(uuid_env[0]["name"], "CODING_JOB_SPEC");
}

/// CC-NC-04: a present but empty, blank or malformed value disables the cache for every tenant;
/// an absent value leaves it on; a valid list logs only via its listed ids.
#[test]
fn cache_disabled_tenants_config_is_fail_safe() {
    let build = |disabled: Option<&str>| {
        let pairs: Vec<(String, String)> = [
            ("CODING_RUNS_NAMESPACE", "coding-runs"),
            ("CODING_RUNNER_IMAGE", IMAGE),
            ("SANDBOX_API_URL", "http://127.0.0.1:1"),
            ("SANDBOX_TOKEN", "test-token"),
            ("CODING_SCCACHE_BUCKET", "ci-sccache"),
            ("CODING_SCCACHE_ENDPOINT", "http://127.0.0.1:9000"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .chain(disabled.map(|value| {
            (
                "CODING_SCCACHE_DISABLED_TENANTS".to_owned(),
                value.to_owned(),
            )
        }))
        .collect();
        SandboxConfig::from_lookup(
            |key| {
                pairs
                    .iter()
                    .find(|(name, _)| name == key)
                    .map(|(_, value)| value.clone())
            },
            |_| None,
        )
        .expect("valid configuration")
    };
    let has_wrapper = |cfg: SandboxConfig, tenant: &str| {
        let sandbox = Sandbox::new(cfg).expect("client");
        let session = test_session();
        let manifest = sandbox
            .pod_manifest_with_session("job-1", tenant, JobKind::Check, &json!({}), Some(&session))
            .expect("manifest");
        manifest["spec"]["containers"][0]["env"]
            .as_array()
            .expect("env array")
            .iter()
            .any(|entry| entry["name"] == "RUSTC_WRAPPER")
    };

    // Absent: unchanged, cache on for every tenant.
    let unset = build(None);
    assert_eq!(
        unset.sccache_disabled_tenants,
        SccacheDisabledTenants::Unset
    );
    assert!(has_wrapper(unset, "tenant-a"));

    // Present but unusable: cache off for every tenant, never cache-on.
    for raw in ["", "   ", "tenant-a,", "tenant a", "tenant/a"] {
        let cfg = build(Some(raw));
        assert_eq!(
            cfg.sccache_disabled_tenants,
            SccacheDisabledTenants::All,
            "{raw:?}"
        );
        assert!(!has_wrapper(cfg, "tenant-a"), "{raw:?}");
    }

    // A valid list disables only the listed tenants, trimming around commas.
    let listed = build(Some(" tenant-a , tenant-b "));
    assert_eq!(
        listed.sccache_disabled_tenants,
        SccacheDisabledTenants::Listed(BTreeSet::from([
            "tenant-a".to_owned(),
            "tenant-b".to_owned(),
        ]))
    );
    assert!(!has_wrapper(listed, "tenant-a"));
    let other = build(Some(" tenant-a , tenant-b "));
    assert!(has_wrapper(other, "tenant-c"));
}

#[test]
#[allow(clippy::too_many_lines)] // reason: one complete config fixture with its assertions.
fn cache_config_defaults_and_normalises_the_write_allowlist() {
    let build = |pairs: &[(&str, &str)]| {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        SandboxConfig::from_lookup(
            |key| {
                pairs
                    .iter()
                    .find(|(name, _)| name == key)
                    .map(|(_, value)| value.clone())
            },
            |_| None,
        )
    };
    let base = [
        ("CODING_RUNS_NAMESPACE", "coding-runs"),
        ("CODING_RUNNER_IMAGE", IMAGE),
        ("SANDBOX_API_URL", "http://127.0.0.1:1"),
        ("SANDBOX_TOKEN", "test-token"),
        ("CODING_SCCACHE_BUCKET", "test-bucket"),
        ("CODING_SCCACHE_ENDPOINT", "http://127.0.0.1:9000"),
    ];
    let mut pairs = base.to_vec();
    pairs.push((
        "CODING_SCCACHE_WRITE_REPOS",
        "https://github.com/o/a.git, https://github.com/o/b/",
    ));
    pairs.push(("CODING_SCCACHE_KEY_PREFIX", "coding"));
    pairs.push(("CODING_SCCACHE_DEFAULT_BRANCH", "refs/heads/trunk"));
    pairs.push((CACHE_PROXY_STS_ENDPOINT_ENV, "http://127.0.0.1:9100"));
    pairs.push((
        CACHE_PROXY_STS_ROLE_ENV,
        "arn:aws:iam::000000000000:role/coding-cache-proxy",
    ));
    pairs.push((CACHE_PROXY_STS_ACCESS_KEY_ENV, "parent-access"));
    pairs.push((CACHE_PROXY_STS_SECRET_KEY_ENV, "parent-secret"));
    pairs.push(("CODING_CACHE_PROXY_MAX_OBJECT_BYTES", "1048576"));
    let cache = build(&pairs).expect("config").cache.expect("cache");
    assert_eq!(cache.endpoint, "http://127.0.0.1:9000");
    assert_eq!(cache.region, coding::sandbox::DEFAULT_SCCACHE_REGION);
    assert!(!cache.use_ssl, "a plaintext endpoint is not TLS");
    assert_eq!(cache.key_prefix, "coding/", "the prefix always ends in /");
    assert!(cache.sts.is_some(), "the STS identity is parsed");
    let debug = format!("{cache:?}");
    assert!(!debug.contains("parent-secret"));
    assert!(!debug.contains("parent-access"));
    assert_eq!(cache.default_branch, "trunk");
    assert_eq!(cache.max_object_bytes, 1_048_576);
    assert_eq!(
        cache.write_repos,
        vec!["https://github.com/o/a", "https://github.com/o/b"]
    );

    let defaults = build(&base).expect("config").cache.expect("cache");
    assert!(defaults.sts.is_none(), "STS is off unless configured");
    assert_eq!(defaults.default_branch, "main");
    assert_eq!(
        defaults.max_object_bytes,
        coding::cache_proxy::DEFAULT_MAX_OBJECT_BYTES
    );

    // An unset bucket is the off switch — and then no endpoint is needed either.
    let none = build(&base[..4]).expect("config");
    assert!(none.cache.is_none());

    // A bucket without an endpoint is a deploy-time error, not a Pod that silently cannot reach
    // its cache (this repository is public; no private address is baked in).
    assert!(
        build(&base[..5]).is_err(),
        "an endpoint is required with a bucket"
    );

    // A typo in the boolean is a startup failure, not a silently misleading client.
    let mut broken = base.to_vec();
    broken.push(("CODING_SCCACHE_USE_SSL", "maybe"));
    assert!(build(&broken).is_err());

    // An out-of-range max object size fails closed.
    let mut bad_max = base.to_vec();
    bad_max.push(("CODING_CACHE_PROXY_MAX_OBJECT_BYTES", "0"));
    assert!(build(&bad_max).is_err());

    // Partial STS configuration, a bad endpoint and a bad role fail closed.
    let mut partial = base.to_vec();
    partial.push((CACHE_PROXY_STS_ENDPOINT_ENV, "http://127.0.0.1:9100"));
    assert!(build(&partial).is_err(), "partial STS config is refused");
    for (name, value) in [
        (CACHE_PROXY_STS_ENDPOINT_ENV, "ftp://127.0.0.1:9100"),
        (CACHE_PROXY_STS_ROLE_ENV, "not-an-arn"),
        (CACHE_PROXY_STS_ACCESS_KEY_ENV, "with space"),
        (CACHE_PROXY_STS_SECRET_KEY_ENV, ""),
    ] {
        let mut bad = base.to_vec();
        bad.push((CACHE_PROXY_STS_ENDPOINT_ENV, "http://127.0.0.1:9100"));
        bad.push((CACHE_PROXY_STS_ROLE_ENV, "arn:aws:iam::000000000000:role/x"));
        bad.push((CACHE_PROXY_STS_ACCESS_KEY_ENV, "parent-access"));
        bad.push((CACHE_PROXY_STS_SECRET_KEY_ENV, "parent-secret"));
        if let Some(entry) = bad.iter_mut().find(|(key, _)| *key == name) {
            entry.1 = value;
        } else {
            bad.push((name, value));
        }
        assert!(build(&bad).is_err(), "{name}={value:?} must be refused");
    }
}

#[test]
fn manifest_mints_a_reap_at_from_the_job_deadline() {
    let sandbox = Sandbox::new(config("http://127.0.0.1:1")).expect("client");
    let manifest = sandbox
        .pod_manifest(
            "job-1",
            "tenant-a",
            JobKind::Test,
            &json!({ "kind": "test", "deadline_seconds": 1200 }),
        )
        .expect("manifest");
    let annotations = &manifest["metadata"]["annotations"];
    let created: u64 = annotations[CREATED_AT_ANNOTATION]
        .as_str()
        .expect("created-at")
        .parse()
        .expect("unix seconds");
    let reap: u64 = annotations[REAP_AT_ANNOTATION]
        .as_str()
        .expect("reap-at")
        .parse()
        .expect("unix seconds");
    assert_eq!(
        reap,
        created + 1200 + REAP_SLACK_SECONDS,
        "a job's Pod lives for its own deadline plus the pull/exit slack"
    );
}

#[test]
fn oversized_spec_is_refused() {
    let sandbox = Sandbox::new(config("http://127.0.0.1:1")).expect("client");
    let oversized = json!({ "payload": "a".repeat(64 * 1024) });
    let error = sandbox
        .pod_manifest("job-1", "tenant-a", JobKind::Test, &oversized)
        .expect_err("a spec over 64 KiB must be refused");
    assert!(matches!(error, SandboxError::SpecTooLarge { .. }));
}

// ─────────────────────────────────────────────────────────────────────────────
// The reaper honours each Pod's own deadline
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
// reason: `deleted` is the reap count and `deletes` is the stub's request log; both are earned.
#[allow(clippy::similar_names)]
async fn reap_uses_the_pods_own_deadline_not_the_fixed_age() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let pod = |name: &str, job: &str, created: u64, reap_at: Option<u64>| {
        let mut annotations = json!({ (CREATED_AT_ANNOTATION): created.to_string() });
        if let Some(reap_at) = reap_at {
            annotations[REAP_AT_ANNOTATION] = json!(reap_at.to_string());
        }
        json!({
            "metadata": {
                "name": name,
                "labels": { "coding.io/job": job },
                "annotations": annotations,
            }
        })
    };
    let stub = stub(StubInner {
        pods: vec![
            // Older than the 900 s fallback, but the job's own deadline is still ahead: a
            // healthy long job. This is the regression the fixed age used to kill.
            pod("long-job", "j1", now - 1000, Some(now + 600)),
            // Its own deadline has passed.
            pod("expired", "j2", now, Some(now - 1)),
            // No reap-at (a Pod from an older build): the age fallback decides.
            pod("legacy", "j3", now - 1000, None),
            // No reap-at and young: keep.
            pod("young", "j4", now, None),
        ],
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;

    let deleted = sandbox.reap(Duration::from_mins(15)).await.expect("reap");
    assert_eq!(
        deleted, 2,
        "only the expired and the un-annotated aged Pod go"
    );
    let deletes = stub.inner.lock().expect("stub lock").deletes.clone();
    assert!(deletes.contains(&"expired".to_owned()));
    assert!(deletes.contains(&"legacy".to_owned()));
    assert!(
        !deletes.contains(&"long-job".to_owned()),
        "a long job must never be reaped at the fixed age"
    );
    assert!(!deletes.contains(&"young".to_owned()));
}

// ─────────────────────────────────────────────────────────────────────────────
// Reattach is only ever to our own Pod
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn conflict_reattaches_only_to_our_own_pod() {
    let own = stub(StubInner {
        create_status: StatusCode::CONFLICT.as_u16(),
        pod: Some(json!({
            "metadata": {
                "name": "coding-run-job-1",
                "labels": { "coding.io/job": "job-1" },
                "annotations": {
                    (SPEC_FINGERPRINT_ANNOTATION):
                        spec_fingerprint(JobKind::Test, &json!({})),
                    (IMAGE_ANNOTATION): IMAGE,
                },
            }
        })),
        ..Default::default()
    });
    let sandbox = sandbox_for(&own).await;
    let name = sandbox
        .create_run("job-1", "tenant-a", JobKind::Test, &json!({}))
        .await
        .expect("a 409 with our label is our own retry");
    assert_eq!(name, "coding-run-job-1");

    let foreign = stub(StubInner {
        create_status: StatusCode::CONFLICT.as_u16(),
        pod: Some(json!({
            "metadata": {
                "name": "coding-run-job-2",
                "labels": { "coding.io/job": "someone-else" },
            }
        })),
        ..Default::default()
    });
    let sandbox = sandbox_for(&foreign).await;
    let error = sandbox
        .create_run("job-2", "tenant-a", JobKind::Test, &json!({}))
        .await
        .expect_err("a 409 for another job's pod must be refused");
    assert!(matches!(error, SandboxError::ForeignPod { .. }));
}

#[tokio::test]
async fn adoptable_pod_probe_accepts_only_a_finished_matching_pod_of_this_job() {
    let spec = json!({ "kind": "test" });
    let fingerprint = spec_fingerprint(JobKind::Test, &spec);
    let pod = |job: &str, phase: Option<&str>, fp: &str, terminating: bool| {
        let mut metadata = json!({
            "name": "coding-run-job-1",
            "labels": { "coding.io/job": job },
            "annotations": { (SPEC_FINGERPRINT_ANNOTATION): fp, (IMAGE_ANNOTATION): IMAGE },
        });
        if terminating {
            metadata["deletionTimestamp"] = json!("2026-12-29T00:00:00Z");
        }
        let mut pod = json!({ "metadata": metadata });
        if let Some(phase) = phase {
            pod["status"] = json!({ "phase": phase });
        }
        pod
    };

    // A finished Pod of this job with the same fingerprint is adoptable: the retry needs no
    // re-published archive.
    for phase in ["Succeeded", "Failed"] {
        let started = stub(StubInner {
            pod: Some(pod("job-1", Some(phase), &fingerprint, false)),
            ..Default::default()
        });
        let sandbox = sandbox_for(&started).await;
        assert_eq!(
            sandbox
                .adoptable_pod("job-1", JobKind::Test, &spec)
                .await
                .expect("probe"),
            Some("coding-run-job-1".to_owned()),
            "{phase}"
        );
    }

    // A Running Pod may still have to fetch its archive, and a Pending one (or one with no status
    // yet) surely has: not reported, so the caller publishes the archive for it.
    for phase in [Some("Running"), Some("Pending"), None] {
        let not_started = stub(StubInner {
            pod: Some(pod("job-1", phase, &fingerprint, false)),
            ..Default::default()
        });
        let sandbox = sandbox_for(&not_started).await;
        assert_eq!(
            sandbox
                .adoptable_pod("job-1", JobKind::Test, &spec)
                .await
                .expect("probe"),
            None,
            "{phase:?}"
        );
    }

    // Mismatched fingerprint, terminating, another job's Pod and an absent Pod are all "no
    // adoptable Pod": the ordinary publish-and-create path decides what happens next.
    for (case, fixture) in [
        (
            "mismatch",
            pod("job-1", Some("Succeeded"), "0000000000000000", false),
        ),
        (
            "terminating",
            pod("job-1", Some("Succeeded"), &fingerprint, true),
        ),
        (
            "foreign",
            pod("someone-else", Some("Succeeded"), &fingerprint, false),
        ),
    ] {
        let probe_stub = stub(StubInner {
            pod: Some(fixture),
            ..Default::default()
        });
        let sandbox = sandbox_for(&probe_stub).await;
        assert_eq!(
            sandbox
                .adoptable_pod("job-1", JobKind::Test, &spec)
                .await
                .expect("probe"),
            None,
            "{case}"
        );
    }
    let absent = stub(StubInner::default());
    let sandbox = sandbox_for(&absent).await;
    assert_eq!(
        sandbox
            .adoptable_pod("job-1", JobKind::Test, &spec)
            .await
            .expect("probe"),
        None
    );
}

#[tokio::test]
async fn conflict_replaces_a_pod_with_a_different_spec_fingerprint() {
    let stub = stub(StubInner {
        pod: Some(json!({
            "metadata": {
                "name": "coding-run-job-1",
                "labels": { "coding.io/job": "job-1" },
                "annotations": {
                    (SPEC_FINGERPRINT_ANNOTATION): "0000000000000000",
                },
            }
        })),
        pod_on_create: Some(json!({ "status": { "phase": "Pending" } })),
        gone_after_reads: Some(1),
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;
    let name = sandbox
        .create_run("job-1", "tenant-a", JobKind::Test, &json!({}))
        .await
        .expect("a pod with a different fingerprint is deleted and recreated");
    assert_eq!(name, "coding-run-job-1");
    let inner = stub.inner.lock().expect("stub lock");
    assert!(
        !inner.deletes.is_empty(),
        "the mismatched pod must be deleted before recreating"
    );
    assert_eq!(inner.created.len(), 1, "the pod is recreated once");
}

/// The decision table for a Pod an earlier worker left, through both paths that read it: the probe
/// before the archive is published, and the `409` of a create.
#[tokio::test]
async fn an_existing_pod_is_kept_or_replaced_by_what_it_carries() {
    const OLD_IMAGE: &str = "registry.example.com:5000/coding-runner@sha256:old";
    let spec = json!({ "kind": "test" });
    let same = spec_fingerprint(JobKind::Test, &spec);
    let differs = "0000000000000000";
    let cases = [
        // (phase, spec fingerprint, image, kept)
        ("Running", None, None, true),
        ("Succeeded", None, None, true),
        ("Failed", None, None, true),
        ("Running", Some(same.as_str()), Some(IMAGE), true),
        ("Running", Some(same.as_str()), Some(OLD_IMAGE), true),
        ("Succeeded", Some(same.as_str()), Some(OLD_IMAGE), true),
        ("Running", Some(differs), Some(IMAGE), false),
        ("Running", Some(differs), Some(OLD_IMAGE), false),
        ("Running", Some(differs), None, false),
        ("Pending", Some(same.as_str()), Some(IMAGE), true),
        ("Pending", Some(same.as_str()), Some(OLD_IMAGE), false),
        ("Pending", Some(differs), Some(IMAGE), false),
        ("Pending", None, None, false),
    ];
    for (phase, fingerprint, image, kept) in cases {
        let case = format!("{phase} fingerprint={fingerprint:?} image={image:?}");
        let mut annotations = json!({});
        if let Some(fingerprint) = fingerprint {
            annotations[SPEC_FINGERPRINT_ANNOTATION] = json!(fingerprint);
        }
        if let Some(image) = image {
            annotations[IMAGE_ANNOTATION] = json!(image);
        }
        let stub = stub(StubInner {
            pod: Some(json!({
                "metadata": {
                    "name": "coding-run-job-1",
                    "labels": { "coding.io/job": "job-1" },
                    "annotations": annotations,
                },
                "status": { "phase": phase },
            })),
            pod_on_create: Some(json!({ "status": { "phase": "Pending" } })),
            gone_after_reads: Some(1),
            ..Default::default()
        });
        let sandbox = sandbox_for(&stub).await;

        let probed = sandbox
            .adoptable_pod("job-1", JobKind::Test, &spec)
            .await
            .expect("probe");
        assert_eq!(
            probed.is_some(),
            kept && matches!(phase, "Succeeded" | "Failed"),
            "{case}: only a kept Pod that has finished needs no new archive"
        );

        let name = sandbox
            .create_run("job-1", "tenant-a", JobKind::Test, &spec)
            .await
            .expect("adopted or recreated");
        assert_eq!(name, "coding-run-job-1", "{case}");
        let inner = stub.inner.lock().expect("stub lock");
        assert_eq!(inner.deletes.is_empty(), kept, "{case}");
        assert_eq!(inner.created.len(), usize::from(!kept), "{case}");
        if let Some(created) = inner.created.first() {
            let stamped = &created["metadata"]["annotations"];
            assert_eq!(stamped[SPEC_FINGERPRINT_ANNOTATION], json!(same), "{case}");
            assert_eq!(stamped[IMAGE_ANNOTATION], json!(IMAGE), "{case}");
        }
    }
}

#[tokio::test]
async fn a_pod_that_is_being_deleted_is_replaced_and_not_reattached() {
    let stub = stub(StubInner {
        pod: Some(json!({
            "metadata": {
                "name": "coding-run-job-1",
                "labels": { "coding.io/job": "job-1" },
                "deletionTimestamp": "2026-12-29T00:00:00Z",
            }
        })),
        terminating: Some(1),
        pod_on_create: Some(json!({ "status": { "phase": "Pending" } })),
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;
    let name = sandbox
        .create_run("job-1", "tenant-a", JobKind::Test, &json!({}))
        .await
        .expect("a new pod once the old one is gone");
    assert_eq!(name, "coding-run-job-1");
    assert_eq!(stub.inner.lock().expect("stub lock").created.len(), 1);
}

#[tokio::test]
async fn a_success_naming_another_pod_is_refused() {
    let stub = stub(StubInner {
        create_status: StatusCode::OK.as_u16(),
        create_body: Some(json!({ "metadata": { "name": "someone-elses-pod" } })),
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;
    let error = sandbox
        .create_run("job-1", "tenant-a", JobKind::Test, &json!({}))
        .await
        .expect_err("the API returned a pod we did not ask for");
    assert!(matches!(error, SandboxError::ForeignPodName { .. }));
}

// ─────────────────────────────────────────────────────────────────────────────
// The executor: terminal states, bounded logs, and always a delete
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn timeout_deletes_the_pod() {
    let stub = stub(StubInner {
        pod: Some(json!({ "status": { "phase": "Pending" } })),
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;

    let error = run_job(&sandbox, claim("job-1", JobKind::Test, 1))
        .await
        .expect_err("a pending pod past its deadline is a timeout");
    assert_eq!(error.code, "timeout");
    assert!(error.retryable, "a timeout may succeed on a retry");
    assert_eq!(
        stub.inner.lock().expect("stub lock").deletes,
        vec!["coding-run-job-1".to_owned()],
        "the timed-out pod is deleted before returning"
    );
}

#[tokio::test]
async fn oversized_log_is_truncated_below_the_cap() {
    let stub = stub(StubInner {
        log: "x".repeat(LOG_BYTE_CAP * 2),
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;
    let log = sandbox.logs("coding-run-job-1", 1000).await.expect("log");
    assert!(
        log.len() <= LOG_BYTE_CAP,
        "the log read returned {} bytes, over the {LOG_BYTE_CAP}-byte cap",
        log.len()
    );
    assert!(
        log.contains(LOG_TRUNCATION_MARKER),
        "the truncation is marked"
    );
}

#[tokio::test]
async fn succeeded_returns_the_last_coding_result() {
    let stub = stub(StubInner {
        pod: Some(json!({ "status": { "phase": "Succeeded" } })),
        log: concat!(
            "{\"coding_result\":{\"tests\":1}}\n",
            "{\"coding_result\":{\"tests\":3,\"passed\":3}}\n",
        )
        .to_owned(),
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;

    let result = run_job(&sandbox, claim("job-1", JobKind::Test, 30))
        .await
        .expect("a succeeded pod is a job success");
    assert_eq!(result, json!({ "tests": 3, "passed": 3 }));
    assert_eq!(
        stub.inner.lock().expect("stub lock").deletes,
        vec!["coding-run-job-1".to_owned()],
        "the pod is deleted before returning"
    );
}

/// CC-NC-05: the worker marks a listed tenant's job spec no-cache, omits any dependency-cache
/// offer and creates a Pod with only the job-spec env; an unlisted tenant's spec is unchanged.
#[tokio::test]
async fn the_worker_marks_a_listed_tenants_spec_no_cache_and_omits_the_dependency_offer() {
    let stub = stub(StubInner {
        pod: Some(json!({ "status": { "phase": "Succeeded" } })),
        log: "{\"coding_result\":{\"status\":\"succeeded\",\"summary\":\"ok\"}}\n".to_owned(),
        ..Default::default()
    });
    let sts = sts_success_mock(
        "stsa-access-sentinel",
        "stsa-secret-sentinel",
        "stsa-token-sentinel",
    )
    .await;
    let disabled = SccacheDisabledTenants::Listed(BTreeSet::from(["tenant-disabled".to_owned()]));
    let sts_endpoint = sts.endpoint.clone();
    let sandbox = sandbox_with(&stub, move |cfg| {
        cfg.cache = Some(cache_config_with_sts(&sts_endpoint, Vec::new()));
        cfg.sccache_disabled_tenants = disabled;
    })
    .await;

    let inline = json!({
        "source": { "kind": "inline", "files": [{ "path": "a.txt", "text": "hi" }] }
    });
    for (id, tenant) in [
        ("job-disabled", "tenant-disabled"),
        ("job-other", "tenant-other"),
    ] {
        let mut job = claim(id, JobKind::Test, 30);
        job.tenant_id = tenant.to_owned();
        job.input = inline.clone();
        run_job(&sandbox, job).await.expect("stub pod succeeds");
        let created = stub.inner.lock().expect("stub lock").created.clone();
        let pod = created.last().expect("a Pod was created");
        let env = pod["spec"]["containers"][0]["env"]
            .as_array()
            .expect("env array");
        let spec_text = env[0]["value"].as_str().expect("job spec");
        let spec: Value = serde_json::from_str(spec_text).expect("spec json");
        if tenant == "tenant-disabled" {
            assert_eq!(env.len(), 1, "only CODING_JOB_SPEC: {env:?}");
            assert_eq!(env[0]["name"], "CODING_JOB_SPEC");
            assert_eq!(spec["no_cache"], json!(true));
            assert!(
                spec.get("dependency_cache").is_none(),
                "no dependency-cache offer for a listed tenant: {spec}"
            );
            assert!(
                pod["spec"].get("initContainers").is_none(),
                "no cache sidecar for a listed tenant"
            );
        } else {
            assert_eq!(spec.get("no_cache"), None, "unlisted tenant unchanged");
            assert!(
                env.iter().any(|entry| entry["name"] == "RUSTC_WRAPPER"),
                "unlisted tenant keeps the cache environment"
            );
            assert!(
                pod["spec"]["initContainers"]
                    .as_array()
                    .is_some_and(|items| items.len() == 1),
                "unlisted tenant gets the cache proxy sidecar"
            );
            let proxy = &pod["spec"]["initContainers"][0];
            assert_eq!(
                env_value(proxy, "CODING_CACHE_PROXY_ACCESS_KEY_ID"),
                Some("stsa-access-sentinel")
            );
            assert_eq!(
                env_value(proxy, "CODING_CACHE_PROXY_SESSION_TOKEN"),
                Some("stsa-token-sentinel")
            );
        }
    }
    assert_eq!(
        sts.requests.lock().expect("sts requests").len(),
        1,
        "only the cache-enabled tenant's job minted a session"
    );
}

#[tokio::test]
async fn state_reports_the_success_exit_code() {
    let terminated = stub(StubInner {
        pod: Some(json!({
            "status": {
                "phase": "Succeeded",
                "containerStatuses": [{
                    "state": { "terminated": { "exitCode": 0 } }
                }]
            }
        })),
        ..Default::default()
    });
    let sandbox = sandbox_for(&terminated).await;
    assert_eq!(
        sandbox.state("coding-run-job-1").await.expect("state"),
        PodState::Succeeded { exit_code: Some(0) },
        "the success path must not throw the container exit code away"
    );

    // A Pod that flipped to Succeeded without publishing containerStatuses parses as `None`,
    // never as a fabricated 0.
    let unpublished = stub(StubInner {
        pod: Some(json!({ "status": { "phase": "Succeeded" } })),
        ..Default::default()
    });
    let sandbox = sandbox_for(&unpublished).await;
    assert_eq!(
        sandbox.state("coding-run-job-1").await.expect("state"),
        PodState::Succeeded { exit_code: None }
    );
}

#[tokio::test]
async fn state_reports_a_pod_that_cannot_start_as_stuck() {
    // A pinned image the registry cannot serve is not a slow pull to wait out: polling it for the
    // whole job timeout would report a generic timeout and hide the real reason.
    let pull = stub(StubInner {
        pod: Some(json!({
            "status": {
                "phase": "Pending",
                "containerStatuses": [{
                    "state": {"waiting": {
                        "reason": "ImagePullBackOff",
                        "message": "manifest unknown"
                    }}
                }]
            }
        })),
        ..Default::default()
    });
    let sandbox = sandbox_for(&pull).await;
    assert_eq!(
        sandbox.state("coding-run-job-1").await.expect("state"),
        PodState::Stuck {
            reason: "ImagePullBackOff: manifest unknown".to_owned()
        }
    );

    let unschedulable = stub(StubInner {
        pod: Some(json!({
            "status": {
                "phase": "Pending",
                "conditions": [{
                    "type": "PodScheduled",
                    "status": "False",
                    "reason": "Unschedulable",
                    "message": "0/5 nodes are available"
                }]
            }
        })),
        ..Default::default()
    });
    let sandbox = sandbox_for(&unschedulable).await;
    assert_eq!(
        sandbox.state("coding-run-job-1").await.expect("state"),
        PodState::Stuck {
            reason: "Unschedulable: 0/5 nodes are available".to_owned()
        }
    );

    // A container that is merely being created is a normal Pending, not a stuck Pod.
    let creating = stub(StubInner {
        pod: Some(json!({
            "status": {
                "phase": "Pending",
                "containerStatuses": [{
                    "state": {"waiting": {"reason": "ContainerCreating"}}
                }]
            }
        })),
        ..Default::default()
    });
    let sandbox = sandbox_for(&creating).await;
    assert_eq!(
        sandbox.state("coding-run-job-1").await.expect("state"),
        PodState::Pending
    );
}

#[tokio::test]
async fn succeeded_without_a_result_line_is_a_runner_failure_not_a_pass() {
    // A Pod that exits 0 without the runner's verdict is not evidence about the code. The old
    // fallback invented `{"exit":"succeeded"}`, which a gate read as green.
    let stub = stub(StubInner {
        pod: Some(json!({
            "status": {
                "phase": "Succeeded",
                "containerStatuses": [{
                    "state": { "terminated": { "exitCode": 0 } }
                }]
            }
        })),
        log: "build ok\n".to_owned(),
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;

    let error = run_job(&sandbox, claim("job-1", JobKind::Test, 30))
        .await
        .expect_err("no verdict line is not a pass");
    assert_eq!(error.code, "runner_failed");
    assert!(!error.retryable);
    assert_eq!(error.details, Some(json!("build ok\n")));
}

#[tokio::test]
async fn a_log_read_failure_after_success_is_infrastructure_not_a_runner_failure() {
    // The Pod exited 0, but without its log the verdict line cannot be read. The old path
    // degraded the read to "", which then looked exactly like a runner that wrote no verdict:
    // a non-retryable `runner_failed`. The class matters — a hook fails open on infrastructure
    // and blocks on a runner failure.
    let stub = stub(StubInner {
        pod: Some(json!({ "status": { "phase": "Succeeded" } })),
        log_status: 500,
        gone_after_reads: Some(0),
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;

    let error = run_job(&sandbox, claim("job-1", JobKind::Test, 30))
        .await
        .expect_err("a verdict that cannot be read is not a verdict");
    assert_eq!(error.code, "log_unavailable");
    assert!(error.retryable, "the log read is infrastructure");
}

#[tokio::test]
async fn failed_reports_the_reason_and_the_log_tail() {
    let stub = stub(StubInner {
        pod: Some(json!({
            "metadata": { "uid": "pod-uid-1" },
            "spec": { "nodeName": "worker3" },
            "status": {
                "phase": "Failed",
                "containerStatuses": [{
                    "name": "runner",
                    "state": { "terminated": {
                        "reason": "Error",
                        "exitCode": 101,
                        "startedAt": "2026-12-28T10:00:00Z",
                        "finishedAt": "2026-12-28T10:01:00Z"
                    } }
                }],
                "conditions": [{
                    "type": "Ready",
                    "status": "False",
                    "reason": "ContainersNotReady",
                    "message": "containers with unready status: [runner]"
                }]
            }
        })),
        log: "boom\n".to_owned(),
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;

    let error = run_job(&sandbox, claim("job-1", JobKind::Build, 30))
        .await
        .expect_err("a failed pod is a failed job");
    assert_eq!(error.code, "runner_failed");
    assert!(!error.retryable, "a runner failure is not retryable");
    assert_eq!(error.message, "Error (exit 101)");
    let details = error.details.expect("failed pod details");
    assert_eq!(details["log_tail"], "boom\n");
    // The log does not show the runner's start line, so nobody can say it is complete.
    assert_eq!(details["log_truncated"], Value::Null);
    let status = &details["pod_status"];
    assert_eq!(status["reason"], "Error (exit 101)");
    assert_eq!(status["exit_code"], 101);
    assert_eq!(status["terminated_reason"], "Error");
    assert_eq!(status["started_at"], "2026-12-28T10:00:00Z");
    assert_eq!(status["finished_at"], "2026-12-28T10:01:00Z");
    assert_eq!(status["container"], "runner");
    assert_eq!(status["node_name"], "worker3");
    assert_eq!(status["pod_uid"], "pod-uid-1");
    assert_eq!(status["conditions"][0]["type"], "Ready");
    assert_eq!(status["conditions"][0]["status"], "False");
    assert_eq!(
        stub.inner.lock().expect("stub lock").deletes,
        vec!["coding-run-job-1".to_owned()],
        "the pod is deleted before returning"
    );
}

/// The kata shim dying (`Error (exit 255)`, `Dead agent`), a SIGKILL (137) or a SIGTERM (143)
/// says nothing about the code: the failure is retryable infrastructure, not terminal
/// `runner_failed`, and the last pod status is persisted with the log tail.
#[tokio::test]
async fn infrastructure_pod_failures_are_retryable_and_persist_the_pod_status() {
    for (name, pod, log) in [
        (
            "kata exit 255",
            json!({
                "metadata": { "uid": "uid-255" },
                "spec": { "nodeName": "mf1" },
                "status": {
                    "phase": "Failed",
                    "containerStatuses": [{
                        "state": { "terminated": {
                            "reason": "Error", "exitCode": 255,
                            "startedAt": "2026-12-28T21:47:00Z",
                            "finishedAt": "2026-12-28T21:47:29Z"
                        } }
                    }]
                }
            }),
            "cargo build ...\n",
        ),
        (
            "killed 137",
            json!({
                "status": {
                    "phase": "Failed",
                    "containerStatuses": [{
                        "state": { "terminated": { "reason": "OOMKilled", "exitCode": 137 } }
                    }]
                }
            }),
            "",
        ),
        (
            "terminated 143",
            json!({
                "status": {
                    "phase": "Failed",
                    "containerStatuses": [{
                        "state": { "terminated": { "reason": "Error", "exitCode": 143 } }
                    }]
                }
            }),
            "",
        ),
        (
            "kata dead agent message",
            json!({
                "status": {
                    "phase": "Failed",
                    "reason": "Error",
                    "message": "failed to ping agent: DeadlineExceeded: context deadline exceeded; Dead agent",
                    "containerStatuses": [{
                        "state": { "terminated": { "reason": "Error", "exitCode": 255 } }
                    }]
                }
            }),
            "",
        ),
    ] {
        let stub = stub(StubInner {
            pod: Some(pod),
            log: log.to_owned(),
            gone_after_reads: Some(0),
            ..Default::default()
        });
        let sandbox = sandbox_for(&stub).await;
        let error = run_job(&sandbox, claim("job-1", JobKind::Build, 30))
            .await
            .expect_err("a failed pod is a failed job");
        assert_eq!(error.code, "runner_infrastructure", "{name}");
        assert!(error.retryable, "{name}: infrastructure is retryable");
        let details = error.details.expect("details");
        assert!(
            details["pod_status"]["exit_code"].is_number(),
            "{name}: the terminated exit code is persisted: {details}"
        );
        assert_eq!(details["log_tail"], log, "{name}");
    }
}

/// A dead-agent message in the pod status alone (without an exit code) is infrastructure too.
#[tokio::test]
async fn a_dead_agent_status_without_an_exit_code_is_retryable_infrastructure() {
    let stub = stub(StubInner {
        pod: Some(json!({
            "status": {
                "phase": "Failed",
                "message": "failed to ping agent: DeadlineExceeded: Dead agent"
            }
        })),
        gone_after_reads: Some(0),
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;
    let error = run_job(&sandbox, claim("job-1", JobKind::Build, 30))
        .await
        .expect_err("a failed pod is a failed job");
    assert_eq!(error.code, "runner_infrastructure");
    assert!(error.retryable);
}

/// The full-log read has no `tailLines` limit and still honours an explicit byte cap. The line the
/// cut goes through is dropped as a whole, so that redaction never sees half a secret.
#[tokio::test]
async fn the_full_log_read_keeps_the_tail_and_marks_truncation() {
    let cap = LOG_TRUNCATION_MARKER.len() + 32;
    let stub = stub(StubInner {
        log: format!("{}\ntail\n", "x".repeat(cap * 2)),
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;
    let log = sandbox
        .logs_all_capped_in("coding-runs", "coding-run-job-1", cap)
        .await
        .expect("full log");
    assert!(log.len() <= cap, "cap enforced: {}", log.len());
    assert_eq!(log, format!("{LOG_TRUNCATION_MARKER}tail\n"));
}

/// Every upload source of a multi-source job is prepared with its own fetch URL, capability
/// token and hash before the Pod exists. Without a test here the loop could silently skip the
/// upload branch and every job would fail later, after a 202 — fail-open in the wrong direction.
#[tokio::test]
// reason: one linear arrange/act/assert narrative for the multi-source upload path.
#[allow(clippy::too_many_lines)]
async fn every_named_upload_source_is_prepared_with_its_own_capability() {
    async fn store(pool: &sqlx::PgPool, tenant: &str, marker: &str) -> String {
        let blob = coding::source_archive::pack(&[
            coding::source_archive::PackFile {
                path: "Cargo.toml".to_owned(),
                data: b"[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
                    .to_vec(),
                executable: false,

                symlink: false,
            },
            coding::source_archive::PackFile {
                path: "src/lib.rs".to_owned(),
                data: marker.as_bytes().to_vec(),
                executable: false,

                symlink: false,
            },
        ])
        .expect("pack");
        coding::store::create_source(
            pool,
            tenant,
            &coding::source_archive::sha256_hex(&blob),
            i64::try_from(blob.len()).expect("the sample archive fits in i64"),
            2,
            &blob,
        )
        .await
        .expect("store")
    }

    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point at a real Postgres 18: this test never skips");
    let pool = coding::db::connect(&url)
        .await
        .expect("connect TEST_DATABASE_URL");
    coding::db::migrate(&pool).await.expect("migrate");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let tenant = format!("sandbox-sources-{}-{nanos}", std::process::id());

    let first = store(&pool, &tenant, "pub fn one() {}").await;
    let second = store(&pool, &tenant, "pub fn two() {}").await;

    let stub = stub(StubInner {
        pod: Some(json!({ "status": { "phase": "Succeeded" } })),
        log:
            "{\"coding_result\":{\"status\":\"succeeded\",\"summary\":\"2 of 2 checks passed\"}}\n"
                .to_owned(),
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;

    // The mint casts the job id to uuid (token_job_id) and is scoped to the claim's tenant, so
    // both must match what the store holds.
    let mut claim = claim("11111111-1111-4111-8111-111111111111", JobKind::Test, 60);
    claim.tenant_id = tenant.clone();
    claim.input = json!({"sources": [
        {"name": "one", "profile": "rust", "source": {"kind": "upload", "id": first}},
        {"name": "two", "profile": "rust", "source": {"kind": "upload", "id": second}}
    ]});
    // An upload source needs the API base the Pod fetches from; `run_job` passes none.
    let result = execute_sandbox(
        &sandbox,
        &pool,
        Some("http://coding.example.test:8687"),
        None,
        claim,
    )
    .await
    .expect("the stub pod succeeds");
    assert_eq!(result["status"], "succeeded");

    let created = stub.inner.lock().expect("stub lock").created.clone();
    assert_eq!(created.len(), 1, "exactly one Pod was created");
    let spec_text = created[0]["spec"]["containers"][0]["env"][0]["value"]
        .as_str()
        .expect("the spec rides in CODING_JOB_SPEC");
    let spec: Value = serde_json::from_str(spec_text).expect("spec json");
    let sources = spec["input"]["sources"].as_array().expect("sources");
    assert_eq!(sources.len(), 2);
    for (index, id) in [&first, &second].iter().enumerate() {
        let source = &sources[index]["source"];
        let url = source["url"].as_str().expect("a fetch url");
        assert!(
            url.ends_with(&format!("/api/sources/{id}/blob")),
            "source {index} url {url}"
        );
        assert!(
            source["sha256"]
                .as_str()
                .is_some_and(|hash| hash.len() == 64),
            "source {index} carries the recorded hash"
        );
        assert!(
            source["token"]
                .as_str()
                .is_some_and(|token| !token.is_empty()),
            "source {index} carries its capability"
        );
    }
    assert_ne!(
        sources[0]["source"]["token"], sources[1]["source"]["token"],
        "each upload gets its own capability, not one shared by the job"
    );

    sqlx::query("DELETE FROM sources WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    pool.close().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// The report kinds are refused before a Pod unless the image implements them
// ─────────────────────────────────────────────────────────────────────────────

/// `test_filter` is refused before any Pod unless the image understands it.
#[tokio::test]
async fn test_filter_is_refused_before_any_pod_when_the_image_lacks_it() {
    let spec = json!({
        "input": {
            "source": {"kind": "git", "url": "https://x/y"},
            "options": {"test_filter": "test(needle)"}
        }
    });
    let stub = stub(StubInner::default());
    let sandbox = sandbox_with(&stub, |config| config.test_filter = false).await;
    let error = sandbox
        .create_run("job-1", "tenant-a", JobKind::Test, &spec)
        .await
        .expect_err("test_filter the image does not understand must be refused");
    assert!(
        matches!(error, SandboxError::TestFilterNotEnabled),
        "unexpected refusal {error:?}"
    );
    assert!(
        error.to_string().contains(coding::sandbox::TEST_FILTER_ENV),
        "the refusal must name the flag: {error}"
    );
    assert!(
        stub.inner.lock().expect("stub lock").created.is_empty(),
        "no Pod may be created before the refusal"
    );
}

/// `no_fail_fast`, `partition` and `test_threads` are refused before any Pod unless the image
/// understands them: an older runner denies the unknown field.
#[tokio::test]
async fn test_run_options_are_refused_before_any_pod_when_the_image_lacks_them() {
    for options in [
        json!({"no_fail_fast": true}),
        json!({"partition": "count:1/2"}),
        json!({"test_threads": 2}),
    ] {
        let spec = json!({
            "input": {"source": {"kind": "git", "url": "https://x/y"}, "options": options}
        });
        let stub = stub(StubInner::default());
        let sandbox = sandbox_with(&stub, |config| config.test_run_options = false).await;
        let error = sandbox
            .create_run("job-1", "tenant-a", JobKind::Test, &spec)
            .await
            .expect_err("options the image does not understand must be refused");
        assert!(
            matches!(error, SandboxError::TestRunOptionsNotEnabled),
            "unexpected refusal {error:?}"
        );
        assert!(
            error
                .to_string()
                .contains(coding::sandbox::TEST_RUN_OPTIONS_ENV),
            "the refusal must name the flag: {error}"
        );
        assert!(
            stub.inner.lock().expect("stub lock").created.is_empty(),
            "no Pod may be created before the refusal"
        );
    }
}

/// `packages`, `features` and `test_targets` are refused before any Pod unless the image
/// understands them: an older runner denies the unknown field.
#[tokio::test]
async fn ps5_a_build_selection_is_refused_before_any_pod_when_the_image_lacks_it() {
    for field in ["packages", "features", "test_targets"] {
        let spec = json!({
            "input": {
                "source": {"kind": "git", "url": "https://x/y"},
                "options": {field: ["alpha"]}
            }
        });
        let stub = stub(StubInner::default());
        let sandbox = sandbox_with(&stub, |config| config.build_selection = false).await;
        let error = sandbox
            .create_run("job-1", "tenant-a", JobKind::Test, &spec)
            .await
            .expect_err("a selection the image does not understand must be refused");
        assert!(
            matches!(error, SandboxError::BuildSelectionNotEnabled),
            "unexpected refusal {error:?}"
        );
        assert!(
            error
                .to_string()
                .contains(coding::sandbox::BUILD_SELECTION_ENV),
            "the refusal must name the flag: {error}"
        );
        assert!(
            stub.inner.lock().expect("stub lock").created.is_empty(),
            "no Pod may be created before the refusal"
        );
    }
}

/// `dependency_upgrade` with `apply: true` is refused before any Pod without the mutate flag.
#[tokio::test]
async fn dependency_upgrade_apply_is_refused_before_any_pod_without_mutate() {
    let spec = json!({
        "input": {
            "source": {"kind": "git", "url": "https://x/y"},
            "upgrade": {"apply": true}
        }
    });
    let stub = stub(StubInner::default());
    let sandbox = sandbox_with(&stub, |config| config.mutate = false).await;
    let error = sandbox
        .create_run("job-1", "tenant-a", JobKind::DependencyUpgrade, &spec)
        .await
        .expect_err("an upgrade apply the image cannot perform must be refused");
    assert!(
        matches!(error, SandboxError::MutateNotEnabled),
        "unexpected refusal {error:?}"
    );
    assert!(
        stub.inner.lock().expect("stub lock").created.is_empty(),
        "no Pod may be created before the refusal"
    );
}

/// `format` and `lock` are refused before any Pod unless the image implements them.
#[tokio::test]
async fn mutate_kinds_are_refused_before_any_pod_when_the_image_lacks_them() {
    let spec = json!({"input": {"source": {"kind": "git", "url": "https://x/y"}}});
    for kind in [JobKind::Format, JobKind::Lock] {
        let stub = stub(StubInner::default());
        let sandbox = sandbox_with(&stub, |config| config.mutate = false).await;
        let error = sandbox
            .create_run("job-1", "tenant-a", kind, &spec)
            .await
            .expect_err("a mutating kind the image does not implement must be refused");
        assert!(
            matches!(error, SandboxError::MutateNotEnabled),
            "{kind:?}: unexpected refusal {error:?}"
        );
        assert!(
            error.to_string().contains(coding::sandbox::MUTATE_ENV),
            "{kind:?}: the refusal must name the flag: {error}"
        );
        assert!(
            stub.inner.lock().expect("stub lock").created.is_empty(),
            "{kind:?}: no Pod may be created before the refusal"
        );
    }
}

/// The four report kinds and the flag each one is gated on. Turning the flag off must refuse the
/// kind before any Pod is created — an older image would answer it `unsupported` from inside the
/// Pod, which reads like a verdict about the tree instead of a deployment mistake.
#[tokio::test]
async fn report_kinds_are_refused_before_any_pod_when_the_image_lacks_them() {
    let spec = json!({"input": {"source": {"kind": "git", "url": "https://x/y"}}});
    for (kind, env_name) in [
        (JobKind::CrateMap, coding::sandbox::CRATE_MAP_ENV),
        (
            JobKind::DependencyUpgrade,
            coding::sandbox::DEPENDENCY_UPGRADE_ENV,
        ),
        (JobKind::Sbom, coding::sandbox::SBOM_ENV),
        (JobKind::ImageScan, coding::sandbox::IMAGE_SCAN_ENV),
    ] {
        let stub = stub(StubInner::default());
        let sandbox = sandbox_with(&stub, |config| match kind {
            JobKind::CrateMap => config.crate_map = false,
            JobKind::DependencyUpgrade => config.dependency_upgrade = false,
            JobKind::Sbom => config.sbom = false,
            JobKind::ImageScan => config.image_scan = false,
            other => panic!("{other:?} is not a report kind"),
        })
        .await;

        let error = sandbox
            .create_run("job-1", "tenant-a", kind, &spec)
            .await
            .expect_err("a kind the image does not implement must be refused");
        let refused = match kind {
            JobKind::CrateMap => matches!(error, SandboxError::CrateMapNotEnabled),
            JobKind::DependencyUpgrade => {
                matches!(error, SandboxError::DependencyUpgradeNotEnabled)
            }
            JobKind::Sbom => matches!(error, SandboxError::SbomNotEnabled),
            JobKind::ImageScan => matches!(error, SandboxError::ImageScanNotEnabled),
            other => panic!("{other:?} is not a report kind"),
        };
        assert!(refused, "{kind:?}: unexpected refusal {error:?}");
        assert!(
            error.to_string().contains(env_name),
            "{kind:?}: the refusal must name {env_name}: {error}"
        );
        assert!(
            stub.inner.lock().expect("stub lock").created.is_empty(),
            "{kind:?}: no Pod may be created before the refusal"
        );
    }
}

/// The positive half of the same contract: with the flag on, the kind passes the refusal and the
/// Pod is created (the stub answers `201 Created`).
#[tokio::test]
async fn report_kinds_create_a_pod_when_the_image_implements_them() {
    let spec = json!({"input": {"source": {"kind": "git", "url": "https://x/y"}}});
    for kind in [
        JobKind::CrateMap,
        JobKind::DependencyUpgrade,
        JobKind::Sbom,
        JobKind::ImageScan,
    ] {
        let stub = stub(StubInner::default());
        let sandbox = sandbox_for(&stub).await;

        let name = sandbox
            .create_run("job-1", "tenant-a", kind, &spec)
            .await
            .unwrap_or_else(|error| panic!("{kind:?} must pass with the flag on: {error}"));
        let created = stub.inner.lock().expect("stub lock").created.clone();
        assert_eq!(created.len(), 1, "{kind:?}: exactly one Pod is created");
        assert_eq!(
            created[0]["metadata"]["name"], name,
            "{kind:?}: the created Pod is the one the client asked for"
        );
    }
}

/// The new language profile flags and the shared mutate flag each refuse before any Pod.
#[tokio::test]
async fn l7_profile_capabilities_are_refused_before_any_pod() {
    for (profile, env_name) in [
        ("js", coding::sandbox::JS_ENV),
        ("go", coding::sandbox::GO_ENV),
        ("c", coding::sandbox::C_ENV),
        ("java", coding::sandbox::JAVA_ENV),
        ("csharp", coding::sandbox::CSHARP_ENV),
    ] {
        let stub = stub(StubInner::default());
        let sandbox = sandbox_with(&stub, |config| match profile {
            "js" => config.js = false,
            "go" => config.go = false,
            "c" => config.c = false,
            "java" => config.java = false,
            "csharp" => config.csharp = false,
            other => panic!("unexpected profile {other}"),
        })
        .await;
        let spec = json!({
            "input": {
                "profile": profile,
                "source": {"kind": "git", "url": "https://x/y"}
            }
        });
        let error = sandbox
            .create_run("job-1", "tenant-a", JobKind::Lint, &spec)
            .await
            .expect_err("a language capability the image lacks must be refused");
        let refused = match profile {
            "js" => matches!(error, SandboxError::JsNotEnabled),
            "go" => matches!(error, SandboxError::GoNotEnabled),
            "c" => matches!(error, SandboxError::CNotEnabled),
            "java" => matches!(error, SandboxError::JavaNotEnabled),
            "csharp" => matches!(error, SandboxError::CSharpNotEnabled),
            other => panic!("unexpected profile {other}"),
        };
        assert!(refused, "{profile}: unexpected refusal {error:?}");
        assert!(
            error.to_string().contains(env_name),
            "{profile}: refusal must name {env_name}: {error}"
        );
        assert!(
            stub.inner.lock().expect("stub lock").created.is_empty(),
            "{profile}: no Pod may be created before the refusal"
        );

        // Positive half: with every flag on, the same job creates its Pod.
        let stub = support::stub(StubInner::default());
        let sandbox = sandbox_for(&stub).await;
        sandbox
            .create_run("job-1", "tenant-a", JobKind::Lint, &spec)
            .await
            .unwrap_or_else(|error| panic!("{profile}: enabled profile refused: {error}"));
        assert_eq!(
            stub.inner.lock().expect("stub lock").created.len(),
            1,
            "{profile}: one Pod is created when the capability is enabled"
        );
    }

    // format/lock on a new profile still require CODING_RUNNER_MUTATE.
    for kind in [JobKind::Format, JobKind::Lock] {
        let stub = stub(StubInner::default());
        let sandbox = sandbox_with(&stub, |config| config.mutate = false).await;
        let spec = json!({
            "input": {
                "profile": "js",
                "source": {"kind": "git", "url": "https://x/y"}
            }
        });
        let error = sandbox
            .create_run("job-1", "tenant-a", kind, &spec)
            .await
            .expect_err("mutating kind without MUTATE must be refused");
        assert!(
            matches!(error, SandboxError::MutateNotEnabled),
            "{kind:?}: unexpected refusal {error:?}"
        );
        assert!(
            error.to_string().contains(coding::sandbox::MUTATE_ENV),
            "{kind:?}: the refusal must name the mutate flag: {error}"
        );
        assert_eq!(
            stub.inner.lock().expect("stub lock").created.len(),
            0,
            "no Pod may be created before the refusal"
        );
    }
}

/// `command` is refused before any Pod unless the image carries the bounded command executor;
/// with the flag on, its Pod keeps the Restricted-PSS isolation and carries no extra credentials.
#[tokio::test]
async fn l10_8_command_capability_is_gated_before_a_pod() {
    let spec = json!({
        "input": {
            "source": {"kind": "git", "url": "https://x/y"},
            "command": {"argv": ["cargo", "test", "--locked"]}
        }
    });
    let stub_off = stub(StubInner::default());
    let sandbox = sandbox_with(&stub_off, |config| config.command = false).await;
    let error = sandbox
        .create_run("job-1", "tenant-a", JobKind::Command, &spec)
        .await
        .expect_err("a command job the image does not implement must be refused");
    assert!(
        matches!(error, SandboxError::CommandNotEnabled),
        "unexpected refusal {error:?}"
    );
    assert!(
        error.to_string().contains(coding::sandbox::COMMAND_ENV),
        "the refusal must name the flag: {error}"
    );
    assert!(
        stub_off.inner.lock().expect("stub lock").created.is_empty(),
        "no Pod may be created before the refusal"
    );

    let stub_on = stub(StubInner::default());
    let sandbox = sandbox_for(&stub_on).await;
    let name = sandbox
        .create_run("job-1", "tenant-a", JobKind::Command, &spec)
        .await
        .expect("command with the flag on must create a Pod");
    let created = stub_on.inner.lock().expect("stub lock").created.clone();
    assert_eq!(created.len(), 1, "exactly one Pod is created");
    let manifest = &created[0];
    assert_eq!(manifest["metadata"]["name"], name);
    let pod = &manifest["spec"];
    assert_eq!(pod["automountServiceAccountToken"], false);
    assert_eq!(pod["enableServiceLinks"], false);
    assert_eq!(
        pod["securityContext"]["seccompProfile"]["type"],
        "RuntimeDefault"
    );
    let container = &pod["containers"][0];
    assert_eq!(
        container["securityContext"]["allowPrivilegeEscalation"],
        false
    );
    assert_eq!(container["securityContext"]["readOnlyRootFilesystem"], true);
    assert_eq!(
        container["securityContext"]["capabilities"]["drop"],
        json!(["ALL"])
    );
    let env = container["env"].as_array().expect("env array");
    assert_eq!(env.len(), 1, "no extra credentials in the command Pod env");
    assert_eq!(env[0]["name"], "CODING_JOB_SPEC");
    assert_eq!(pod["runtimeClassName"], "coding-kata-large");
}
