//! Shared integration-test helper: seed rows-only tenant GitHub configuration (active App with a
//! generated test key plus allowlists) so the strict U21 resolver has rows to read.
#![allow(dead_code, clippy::too_many_arguments)]

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sqlx::PgPool;

/// A private temporary directory standing in for `CODING_GITHUB_TENANT_KEY_ROOT`.
pub struct SeedKeyRoot(PathBuf);

impl SeedKeyRoot {
    /// Create a fresh unique directory under the system temp directory.
    pub fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("coding-seed-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create seed key root");
        Self(path)
    }

    /// The directory path.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for SeedKeyRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Generate a fresh RSA-2048 PKCS#8 test key at `<root>/<tenant>/<file>` and return the
/// tenant-relative reference.
pub fn write_test_key(root: &Path, tenant: &str, file: &str) -> String {
    use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
    let key = aws_lc_rs::signature::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
        .expect("generate test key");
    let der: Pkcs8V1Der<'static> = key.as_der().expect("pkcs8 der");
    let bytes: &[u8] = AsRef::<[u8]>::as_ref(&*der);
    let body = coding::workspace::base64_encode(bytes);
    let marker = "PRIVATE KEY";
    let pem = format!("-----BEGIN {marker}-----\n{body}\n-----END {marker}-----\n");
    let path = root.join(tenant).join(file);
    std::fs::create_dir_all(path.parent().expect("key parent")).expect("create tenant key dir");
    std::fs::write(&path, pem).expect("write test key");
    file.to_owned()
}

/// Upsert an active App row for `tenant` referencing `key_ref` (relative to `key_root`).
pub async fn seed_tenant_app(
    pool: &PgPool,
    tenant: &str,
    app_id: &str,
    installation_id: &str,
    key_ref: &str,
) {
    sqlx::query(
        r"
        INSERT INTO tenant_github_apps
            (tenant_id, app_id, installation_id, private_key_ref, user_token_ref, state)
        VALUES ($1, $2, $3, $4, NULL, 'active')
        ON CONFLICT (tenant_id) DO UPDATE SET
            app_id = EXCLUDED.app_id,
            installation_id = EXCLUDED.installation_id,
            private_key_ref = EXCLUDED.private_key_ref,
            user_token_ref = NULL,
            state = 'active',
            updated_at = now()
        ",
    )
    .bind(tenant)
    .bind(app_id)
    .bind(installation_id)
    .bind(key_ref)
    .execute(pool)
    .await
    .expect("seed tenant app");
}

/// Upsert allowlist rows for `tenant`. `admin` `None` stores NULL (inherit output), `Some(&[])`
/// stores an explicit empty array (deny elevated writes).
pub async fn seed_tenant_allowlists(
    pool: &PgPool,
    tenant: &str,
    source: &[&str],
    output: &[&str],
    admin: Option<&[&str]>,
    create_orgs: &[&str],
) {
    let source: Vec<String> = source.iter().map(|value| (*value).to_owned()).collect();
    let output: Vec<String> = output.iter().map(|value| (*value).to_owned()).collect();
    let admin: Option<Vec<String>> = admin.map(|entries| {
        entries
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>()
    });
    let create_orgs: Vec<String> = create_orgs
        .iter()
        .map(|value| (*value).to_owned())
        .collect();
    sqlx::query(
        r"
        INSERT INTO tenant_github_allowlists
            (tenant_id, source_repos, output_repos, admin_repos, create_orgs)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (tenant_id) DO UPDATE SET
            source_repos = EXCLUDED.source_repos,
            output_repos = EXCLUDED.output_repos,
            admin_repos = EXCLUDED.admin_repos,
            create_orgs = EXCLUDED.create_orgs,
            updated_at = now()
        ",
    )
    .bind(tenant)
    .bind(&source)
    .bind(&output)
    .bind(admin)
    .bind(&create_orgs)
    .execute(pool)
    .await
    .expect("seed tenant allowlists");
}

/// Remove one tenant's GitHub configuration and audit rows (test cleanup).
pub async fn cleanup_config(pool: &PgPool, tenant: &str) {
    for statement in [
        "DELETE FROM tenant_github_apps WHERE tenant_id = $1",
        "DELETE FROM tenant_github_allowlists WHERE tenant_id = $1",
        "DELETE FROM github_access_audit WHERE tenant_id = $1",
    ] {
        sqlx::query(statement)
            .bind(tenant)
            .execute(pool)
            .await
            .expect("cleanup tenant github config");
    }
}

/// Seed a full active tenant (generated key under `key_root` + allowlists), returning the key
/// root path so the caller can set `AppState.github_key_root`.
pub async fn seed_tenant(
    pool: &PgPool,
    tenant: &str,
    app_id: &str,
    installation_id: &str,
    source: &[&str],
    output: &[&str],
    admin: Option<&[&str]>,
    create_orgs: &[&str],
) -> SeedKeyRoot {
    let root = SeedKeyRoot::new(tenant);
    let key_ref = write_test_key(root.path(), tenant, "private-key.pem");
    seed_tenant_app(pool, tenant, app_id, installation_id, &key_ref).await;
    seed_tenant_allowlists(pool, tenant, source, output, admin, create_orgs).await;
    root
}
