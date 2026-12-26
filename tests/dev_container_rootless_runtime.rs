//! Dev-container rootless `Docker`/`BuildKit` runtime (U32, `@verify=CC-U32-01..03`). No database:
//! the Pod manifest, keep-alive script and image definitions are inspected directly.

use coding::sandbox::{
    DEV_CONTAINER_KEEPALIVE_SCRIPT, DevContainerPodInput, DevContainerPodSettings,
    dev_container_pod_manifest,
};
use serde_json::{Value, json};

fn repo_file(path: &str) -> String {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(root.join(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn manifest() -> Value {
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
    dev_container_pod_manifest(&settings, &input)
}

// @verify=CC-U32-01
#[test]
fn dev_container_pod_adds_kernel_capabilities_without_privileged() {
    let manifest = manifest();
    assert_eq!(manifest["metadata"]["namespace"], "coding-dev");
    let container = &manifest["spec"]["containers"][0];
    let security = &container["securityContext"];
    assert_eq!(security["runAsNonRoot"], true);
    assert_eq!(security["readOnlyRootFilesystem"], true);
    assert_eq!(security["allowPrivilegeEscalation"], true);
    assert_eq!(security["capabilities"]["drop"], json!(["ALL"]));
    assert_eq!(
        security["capabilities"]["add"],
        json!(["SETUID", "SETGID", "DAC_OVERRIDE", "SYS_ADMIN"])
    );
    assert_ne!(container["privileged"], Value::Bool(true));
    assert_ne!(manifest["spec"]["securityContext"]["runAsUser"], json!(0));
}

// @verify=CC-U32-02
#[test]
fn keepalive_unmasks_proc_and_prepares_the_runtime_dirs() {
    let manifest = manifest();
    let keepalive = manifest["spec"]["containers"][0]["command"][2]
        .as_str()
        .expect("keepalive script");
    assert_eq!(keepalive, DEV_CONTAINER_KEEPALIVE_SCRIPT);
    assert!(keepalive.contains("/tmp/run/docker/libnetwork"));
    let unmask = keepalive
        .find("/usr/local/libexec/coding-proc-unmask")
        .expect("proc-unmask helper is invoked");
    let docker = keepalive
        .find("dockerd-rootless.sh")
        .expect("rootless Docker init is present");
    let buildkit = keepalive
        .find("buildkitd-rootless")
        .expect("rootless BuildKit init is present");
    assert!(
        unmask < docker && unmask < buildkit,
        "the unmask helper runs before the daemons start"
    );
}

// @verify=CC-U32-03
#[test]
fn dev_env_image_definitions_are_kata_compatible() {
    let dockerfile = repo_file("images/dev-env/Dockerfile");
    let helper = repo_file("images/dev-env/coding-proc-unmask.c");
    let workflow = repo_file(".github/workflows/dev-env-image.yml");

    assert!(
        helper.contains("mountinfo"),
        "helper enumerates /proc submounts"
    );
    assert!(
        helper.contains("umount2"),
        "helper detaches /proc submounts"
    );
    assert!(dockerfile.contains("FROM ${RUNNER_BASE_IMAGE} AS proc-unmask"));
    assert!(dockerfile.contains("images/dev-env/coding-proc-unmask.c"));
    assert!(dockerfile.contains(
        "COPY --from=proc-unmask /out/coding-proc-unmask /usr/local/libexec/coding-proc-unmask"
    ));
    assert!(dockerfile.contains("chmod 4755 /usr/local/libexec/coding-proc-unmask"));
    assert!(
        !dockerfile.contains("ln -sf /usr/share/docker.io/contrib/dockerd-rootless.sh"),
        "upstream dockerd-rootless.sh rejects --net=host via --port-driver=builtin"
    );
    let active: String = dockerfile
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(active.contains("--net=host"));
    assert!(
        !active.contains("--port-driver=builtin"),
        "rootlesskit rejects any port driver with --net=host"
    );
    let bare_state = active
        .split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ',' | '\\'))
        .any(|token| token == "--state");
    assert!(
        !bare_state,
        "buildkitd v0.35.2 has no --state flag (rootlesskit's --state-dir is fine)"
    );
    assert!(dockerfile.contains(
        "--storage-driver=vfs --iptables=false --ip6tables=false --bridge=none --ip-forward=false --ip-masq=false"
    ));
    assert!(dockerfile.contains("--oci-worker-no-process-sandbox"));
    assert!(dockerfile.contains("test -u /usr/local/libexec/coding-proc-unmask"));
    assert!(workflow.contains("test -u /usr/local/libexec/coding-proc-unmask"));
    assert!(workflow.contains("/usr/local/libexec/coding-proc-unmask --version"));
}

// @verify=CC-U35-01
#[test]
fn dev_env_image_wires_the_rootlesskit_info_shim() {
    let dockerfile = repo_file("images/dev-env/Dockerfile");
    let shim = repo_file("images/dev-env/coding-rk-info.c");
    let workflow = repo_file(".github/workflows/dev-env-image.yml");
    assert!(shim.contains("networkDriver"));
    assert!(
        shim.contains("\"driver\":\"host\""),
        "reports the real host network driver"
    );
    assert!(shim.contains("AF_UNIX"));
    assert!(shim.contains("/info") || shim.contains("networkDriver"));
    assert!(dockerfile.contains("images/dev-env/coding-rk-info.c"));
    assert!(
        dockerfile
            .contains("cc -O2 -Wall -Wextra -Werror -o /out/coding-rk-info /src/coding-rk-info.c")
    );
    assert!(
        dockerfile.contains(
            "COPY --from=proc-unmask /out/coding-rk-info /usr/local/libexec/coding-rk-info"
        )
    );
    assert!(dockerfile.contains("chmod 0755 /usr/local/libexec/coding-rk-info"));
    assert!(dockerfile.contains("export ROOTLESSKIT_STATE_DIR=\"$XDG_RUNTIME_DIR/rk-info\""));
    assert!(
        dockerfile
            .contains("/usr/local/libexec/coding-rk-info \"$ROOTLESSKIT_STATE_DIR/api.sock\"")
    );
    let active: String = dockerfile
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    let shim_at = active
        .find("coding-rk-info \"$ROOTLESSKIT_STATE_DIR/api.sock\"")
        .expect("shim starts in wrapper");
    let daemon_at = active.find("exec \"$dockerd\"").expect("dockerd exec");
    assert!(shim_at < daemon_at, "shim starts before dockerd execs");
    assert!(workflow.contains("test -x /usr/local/libexec/coding-rk-info"));
    assert!(workflow.contains("/usr/local/libexec/coding-rk-info --version"));
}
