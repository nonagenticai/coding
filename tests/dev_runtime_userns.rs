//! Dev-container and dev-env-builder Pods in the dedicated dev namespace with the capabilities
//! rootless Docker/BuildKit need (U28, `@verify=CC-U28-01..03`). No database.

use coding::domain::JobKind;
use coding::sandbox::{
    DevContainerPodInput, DevContainerPodSettings, Sandbox, SandboxConfig,
    dev_container_pod_manifest,
};
use serde_json::{Value, json};

fn sandbox_with(dev_namespace: Option<&str>) -> Sandbox {
    let mut pairs = vec![
        ("CODING_RUNS_NAMESPACE", "coding-runs".to_owned()),
        ("CODING_RUNNER_IMAGE", "example@sha256:abc".to_owned()),
        ("CODING_BUILDER_IMAGE", "builder@sha256:def".to_owned()),
        ("SANDBOX_API_URL", "http://127.0.0.1:1".to_owned()),
        ("SANDBOX_TOKEN", "test-token".to_owned()),
    ];
    if let Some(dev) = dev_namespace {
        pairs.push(("CODING_DEV_NAMESPACE", dev.to_owned()));
    }
    let config = SandboxConfig::from_lookup(
        |key| {
            pairs
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value.clone())
        },
        |_| None,
    )
    .expect("valid sandbox config");
    Sandbox::new(config).expect("sandbox client")
}

// @verify=CC-U28-01
#[test]
fn builder_pod_runs_in_dev_namespace_with_setuid_for_rootlesskit() {
    let sandbox = sandbox_with(Some("coding-dev"));
    let builder = sandbox
        .pod_manifest(
            "job-builder",
            "tenant-a",
            JobKind::DevEnvBuild,
            &json!({"kind": "dev_env_build"}),
        )
        .expect("builder manifest");
    assert_eq!(builder["metadata"]["namespace"], "coding-dev");
    let container = &builder["spec"]["containers"][0];
    assert_eq!(container["name"], "builder");
    assert_eq!(
        container["securityContext"]["allowPrivilegeEscalation"],
        true
    );
    assert_eq!(
        container["securityContext"]["capabilities"]["drop"],
        json!(["ALL"])
    );
    assert_eq!(
        container["securityContext"]["capabilities"]["add"],
        json!(["SETUID", "SETGID", "DAC_OVERRIDE", "SYS_ADMIN"])
    );
    assert_eq!(container["securityContext"]["readOnlyRootFilesystem"], true);
    assert_eq!(
        builder["spec"]["securityContext"]["runAsNonRoot"], true,
        "still non-root inside the kata VM"
    );
    let env_names: Vec<&str> = container["env"]
        .as_array()
        .expect("env")
        .iter()
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    assert_eq!(
        env_names,
        vec!["CODING_JOB_SPEC"],
        "the builder Pod carries no credential env; USER=app comes from the image"
    );

    // Every other job kind keeps the Restricted profile in coding-runs.
    let job = sandbox
        .pod_manifest(
            "job-check",
            "tenant-a",
            JobKind::Check,
            &json!({"kind": "check"}),
        )
        .expect("check manifest");
    assert_eq!(job["metadata"]["namespace"], "coding-runs");
    let job_security = &job["spec"]["containers"][0]["securityContext"];
    assert_eq!(job_security["allowPrivilegeEscalation"], false);
    assert_eq!(job_security["capabilities"], json!({"drop": ["ALL"]}));
}

// @verify=CC-U28-02
#[test]
fn dev_container_pod_allows_setuid_setgid_for_rootless_docker() {
    let settings = DevContainerPodSettings {
        namespace: "coding-dev".to_owned(),
        runtime_class: "coding-kata".to_owned(),
        pull_secret: None,
        http_proxy: None,
        https_proxy: None,
        no_proxy: None,
    };
    let input = DevContainerPodInput {
        dev_env_id: "01234567-89ab-cdef-0123-456789abcdef",
        tenant: "8ab28c8e-6fe6-49e4-905a-164c122e9640",
        workspace_id: "11111111-2222-4333-8444-555555555555",
        revision: 1,
        image: "ghcr.io/example/dev@sha256:abc",
        workdir: ".",
        cpu: 2,
        memory_mi: 2048,
        disk_gi: 10,
        env: &[],
        created_at: 1_700_000_000,
        max_expires_at: 1_700_604_800,
    };
    let manifest = dev_container_pod_manifest(&settings, &input);
    assert_eq!(manifest["metadata"]["namespace"], "coding-dev");
    let security = &manifest["spec"]["containers"][0]["securityContext"];
    assert_eq!(security["runAsNonRoot"], true);
    assert_eq!(security["readOnlyRootFilesystem"], true);
    assert_eq!(security["allowPrivilegeEscalation"], true);
    assert_eq!(security["capabilities"]["drop"], json!(["ALL"]));
    assert_eq!(
        security["capabilities"]["add"],
        json!(["SETUID", "SETGID", "DAC_OVERRIDE", "SYS_ADMIN"])
    );
    assert_ne!(
        manifest["spec"]["containers"][0]["privileged"],
        Value::Bool(true)
    );
}

// @verify=CC-U28-03
#[test]
fn dev_namespace_config_routes_only_dev_workloads_and_defaults_to_runs() {
    let configured = sandbox_with(Some("coding-dev"));
    assert_eq!(configured.namespace_for(JobKind::DevEnvBuild), "coding-dev");
    assert_eq!(configured.namespace_for(JobKind::Check), "coding-runs");
    assert_eq!(configured.namespace_for(JobKind::Analyze), "coding-runs");

    let fallback = sandbox_with(None);
    assert_eq!(fallback.namespace_for(JobKind::DevEnvBuild), "coding-runs");
    assert_eq!(fallback.namespace_for(JobKind::Check), "coding-runs");
}
