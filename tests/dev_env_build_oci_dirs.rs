//! Builder OCI layout archive directory entries (U34, `@verify=CC-U34-01..02`). No database.

use coding::dev_env_build::{BuildError, finalize_oci_archive, parse_oci_archive};
use coding::source_archive::sha256_hex;
use serde_json::json;

const BASE_IMAGE: &str = "docker.io/library/debian:12-slim";
const BASE_DIGEST: &str = "sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979";

/// One tar entry block sequence (512-byte ustar header + padded data) built by hand so unsafe
/// names (which `tar::Builder` refuses to write) can be exercised.
fn tar_entry(name: &str, is_dir: bool, data: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    assert!(name_bytes.len() < 100, "name fits ustar: {name}");
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size = if is_dir { 0 } else { data.len() };
    let size_field = format!("{size:011o}\0");
    header[124..136].copy_from_slice(size_field.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = if is_dir { b'5' } else { b'0' };
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    let checksum_field = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(checksum_field.as_bytes());
    let mut block = header.to_vec();
    if !is_dir && !data.is_empty() {
        block.extend_from_slice(data);
        let pad = (512 - data.len() % 512) % 512;
        block.extend(std::iter::repeat_n(0u8, pad));
    }
    block
}

fn layout_tar(entries: &[(String, bool, Vec<u8>)]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (name, is_dir, data) in entries {
        tar.extend(tar_entry(name, *is_dir, data));
    }
    tar.extend(std::iter::repeat_n(0u8, 1024));
    tar
}

/// Minimal valid raw OCI layout (no base digest annotation yet) holding one layer; optional
/// extra directory entries mimic `BuildKit`'s `blobs/` and `blobs/sha256/` directories, and
/// `extra` appends caller-chosen entries `(name, is_dir, data)`.
fn raw_oci_layout(
    with_buildkit_dirs: bool,
    extra: &[(&str, bool, &[u8])],
) -> Result<Vec<u8>, String> {
    let mut layer_tar = Vec::new();
    layer_tar.extend(tar_entry("hello.txt", false, b"hello-u34"));
    layer_tar.extend(std::iter::repeat_n(0u8, 1024));
    let layer_hex = sha256_hex(&layer_tar);
    let config = json!({
        "architecture": "amd64",
        "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [format!("sha256:{layer_hex}")]},
        "config": {},
    });
    let config_bytes = serde_json::to_vec(&config).map_err(|error| error.to_string())?;
    let config_hex = sha256_hex(&config_bytes);
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{config_hex}"),
            "size": config_bytes.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": format!("sha256:{layer_hex}"),
            "size": layer_tar.len(),
        }],
    });
    let manifest_bytes = serde_json::to_vec(&manifest).map_err(|error| error.to_string())?;
    let manifest_hex = sha256_hex(&manifest_bytes);
    let index = json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{manifest_hex}"),
            "size": manifest_bytes.len(),
        }],
    });
    let index_bytes = serde_json::to_vec(&index).map_err(|error| error.to_string())?;
    let mut entries: Vec<(String, bool, Vec<u8>)> = Vec::new();
    if with_buildkit_dirs {
        entries.push(("blobs/".to_owned(), true, Vec::new()));
        entries.push(("blobs/sha256/".to_owned(), true, Vec::new()));
    }
    for (name, is_dir, data) in extra {
        entries.push(((*name).to_owned(), *is_dir, (*data).to_vec()));
    }
    entries.push((
        "oci-layout".to_owned(),
        false,
        br#"{"imageLayoutVersion":"1.0.0"}"#.to_vec(),
    ));
    entries.push(("index.json".to_owned(), false, index_bytes));
    entries.push((format!("blobs/sha256/{config_hex}"), false, config_bytes));
    entries.push((format!("blobs/sha256/{layer_hex}"), false, layer_tar));
    entries.push((
        format!("blobs/sha256/{manifest_hex}"),
        false,
        manifest_bytes,
    ));
    Ok(layout_tar(&entries))
}

// @verify=CC-U34-01
#[test]
fn oci_layout_with_buildkit_directory_entries_finalises_and_parses() {
    let raw = raw_oci_layout(true, &[]).expect("raw OCI layout");
    let finalized = finalize_oci_archive(&raw, BASE_IMAGE, BASE_DIGEST)
        .expect("BuildKit's blobs/ directory entries must be accepted");
    let parsed = parse_oci_archive(&finalized, Some(BASE_DIGEST)).expect("final archive parses");
    assert_eq!(
        parsed.manifest_digest,
        format!("sha256:{}", sha256_hex(&parsed.manifest_bytes))
    );
    assert_eq!(parsed.layers.len(), 1);
}

// @verify=CC-U34-02
#[test]
fn unsafe_and_outside_layout_entries_are_still_rejected() {
    let outside_dir = raw_oci_layout(true, &[("evil/", true, b"")]).expect("raw layout");
    match finalize_oci_archive(&outside_dir, BASE_IMAGE, BASE_DIGEST) {
        Err(BuildError::Invalid(message)) => {
            assert!(message.contains("outside the OCI layout"), "{message}");
        }
        other => panic!("evil/ directory entry must be rejected, got {other:?}"),
    }

    let outside_file = raw_oci_layout(true, &[("evil.txt", false, b"x")]).expect("raw layout");
    match finalize_oci_archive(&outside_file, BASE_IMAGE, BASE_DIGEST) {
        Err(BuildError::Invalid(message)) => {
            assert!(message.contains("outside the OCI layout"), "{message}");
        }
        other => panic!("evil.txt entry must be rejected, got {other:?}"),
    }

    let traversal = raw_oci_layout(true, &[("../escape", false, b"x")]).expect("raw layout");
    match finalize_oci_archive(&traversal, BASE_IMAGE, BASE_DIGEST) {
        Err(BuildError::Invalid(message)) => {
            assert!(message.contains("not a safe relative path"), "{message}");
        }
        other => panic!("traversal entry must be rejected, got {other:?}"),
    }
}
