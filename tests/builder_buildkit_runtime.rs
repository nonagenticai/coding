//! Builder rootless `BuildKit` runtime (U31, `@verify=CC-U31-01..02`). No database: the Pod
//! capabilities come from the manifest and the process arguments from pure helpers.

use coding::dev_env_build::{oci_output_spec, rootless_buildkitd_args, rootlesskit_buildkit_args};
use coding::domain::JobKind;
use coding::sandbox::{Sandbox, SandboxConfig};
use serde_json::json;

fn sandbox() -> Sandbox {
    let pairs = [
        ("CODING_RUNS_NAMESPACE", "coding-runs"),
        ("CODING_DEV_NAMESPACE", "coding-dev"),
        ("CODING_RUNNER_IMAGE", "example@sha256:abc"),
        ("CODING_BUILDER_IMAGE", "builder@sha256:def"),
        ("SANDBOX_API_URL", "http://127.0.0.1:1"),
        ("SANDBOX_TOKEN", "test-token"),
    ];
    let config = SandboxConfig::from_lookup(
        |key| {
            pairs
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
        },
        |_| None,
    )
    .expect("valid sandbox config");
    Sandbox::new(config).expect("sandbox client")
}

// @verify=CC-U31-01
#[test]
fn builder_pod_adds_kernel_required_capabilities() {
    let sandbox = sandbox();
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
    let security = &container["securityContext"];
    assert_eq!(security["allowPrivilegeEscalation"], true);
    assert_eq!(security["readOnlyRootFilesystem"], true);
    assert_eq!(security["capabilities"]["drop"], json!(["ALL"]));
    assert_eq!(
        security["capabilities"]["add"],
        json!(["SETUID", "SETGID", "DAC_OVERRIDE", "SYS_ADMIN"]),
        "kernel 6.18.28 requires DAC_OVERRIDE and SYS_ADMIN for newuidmap's uid_map write"
    );
    assert_eq!(builder["spec"]["securityContext"]["runAsNonRoot"], true);
    assert_ne!(container["privileged"], json!(true));
    assert_ne!(builder["spec"]["securityContext"]["runAsUser"], json!(0));

    let job = sandbox
        .pod_manifest(
            "job-check",
            "tenant-a",
            JobKind::Check,
            &json!({"kind": "check"}),
        )
        .expect("check manifest");
    assert_eq!(job["metadata"]["namespace"], "coding-runs");
    assert_eq!(
        job["spec"]["containers"][0]["securityContext"]["capabilities"],
        json!({"drop": ["ALL"]})
    );
}

// @verify=CC-U31-02
#[test]
fn rootless_buildkit_args_use_host_network_and_supported_flags() {
    let addr = "unix:///tmp/run/buildkit/buildkitd.sock";
    let root = "/tmp/buildkit/root";
    let args = rootlesskit_buildkit_args(addr, root);
    assert!(args.contains(&"--net=host".to_owned()), "args: {args:?}");
    assert!(
        !args.iter().any(|arg| arg.contains("slirp4netns")),
        "the kata guest has no tap device or ip binary; args: {args:?}"
    );
    assert!(
        !args.iter().any(|arg| arg == "--state"),
        "buildkitd v0.35.2 has no --state flag; args: {args:?}"
    );
    assert!(
        args.iter()
            .any(|arg| arg == "--oci-worker-no-process-sandbox")
    );
    let pos = |needle: &str| args.iter().position(|arg| arg == needle);
    let addr_at = pos("--addr").expect("--addr");
    assert_eq!(args.get(addr_at + 1).map(String::as_str), Some(addr));
    let root_at = pos("--root").expect("--root");
    assert_eq!(args.get(root_at + 1).map(String::as_str), Some(root));
    assert!(
        pos("/usr/local/bin/buildkitd").is_some_and(|bin| bin < addr_at),
        "rootlesskit must wrap buildkitd: {args:?}"
    );

    let fallback = rootless_buildkitd_args(addr, root);
    assert!(fallback.iter().any(|arg| arg == "--rootless"));
    assert!(!fallback.iter().any(|arg| arg == "--state"));
    assert_eq!(fallback.len(), 5, "fallback args: {fallback:?}");
}

// @verify=CC-U33-01
#[test]
fn oci_output_spec_uses_accepted_buildkit_syntax() {
    let dest = std::path::Path::new("/tmp/builder/oci-raw.tar");
    let spec = oci_output_spec(dest);
    assert_eq!(spec, "type=oci,dest=/tmp/builder/oci-raw.tar");
    assert!(
        !spec.split(',').any(|attribute| attribute == "tar"),
        "BuildKit v0.35.2 rejects the bare tar attribute: {spec}"
    );
}
