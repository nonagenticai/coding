//! Per-job temporary storage credentials for the cache proxy.
//!
//! The worker mints one short-lived storage session per job Pod with the storage backend's
//! `STS` `AssumeRole` API. The request is signed with the parent identity, which stays in the
//! worker's environment and is never placed in a job Pod. The inline session policy is built
//! here from the worker-fixed [`crate::sandbox::CacheScope`] only: it grants `GetObject` on the
//! job's exact read prefixes and `PutObject` on its exact write prefix, and denies copy requests
//! carrying `x-amz-copy-source`. Listing, deletion, copy actions and every out-of-scope resource
//! are not granted. The returned session credential is handed to the cache-proxy sidecar only.

use std::fmt;
use std::time::SystemTime;

use serde_json::{Value, json};

use crate::cache_proxy::{
    hex, hmac_sha256, sha256_hex, signing_key, utc_stamp_from, valid_bucket, valid_prefix,
};

/// The shortest session the storage backend accepts.
pub const STS_DURATION_MIN_SECONDS: u64 = 900;
/// The longest session the storage backend accepts (seven days).
pub const STS_DURATION_MAX_SECONDS: u64 = 604_800;
/// Extra lifetime added to a job deadline so the session outlives the job even with clock skew.
pub const STS_EXPIRY_MARGIN_SECONDS: u64 = 900;
/// Session lifetime when a job spec carries no deadline.
pub const STS_DEFAULT_DURATION_SECONDS: u64 = 3600;
/// The storage backend's maximum inline session policy size, after re-serialization.
pub const MAX_SESSION_POLICY_BYTES: usize = 2048;
/// The largest STS response body the worker reads.
const MAX_STS_RESPONSE_BYTES: usize = 64 * 1024;
const STS_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
const STS_SIGNED_HEADERS: &str = "content-type;host;x-amz-content-sha256;x-amz-date";

/// The worker-only parent identity and endpoint used to mint per-job storage sessions.
///
/// The secret key is accessible only through this type's fields inside this crate and is never
/// formatted: [`fmt::Debug`] prints a placeholder.
#[derive(Clone, PartialEq, Eq)]
pub struct StsConfig {
    endpoint: String,
    host_header: String,
    region: String,
    role_arn: String,
    access_key: String,
    secret_key: String,
}

impl StsConfig {
    /// Validate and build the parent `STS` configuration.
    ///
    /// # Errors
    ///
    /// A reason string when the endpoint is not an `http(s)` origin, the region or role is
    /// malformed, or a credential value is empty or contains control characters.
    pub fn new(
        endpoint: &str,
        region: &str,
        role_arn: &str,
        access_key: &str,
        secret_key: &str,
    ) -> Result<Self, String> {
        let endpoint = endpoint.trim();
        let url =
            reqwest::Url::parse(endpoint).map_err(|_| "STS endpoint is not a URL".to_owned())?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err("STS endpoint scheme is invalid".to_owned());
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !matches!(url.path(), "" | "/")
        {
            return Err("STS endpoint must be an origin".to_owned());
        }
        let host = url
            .host_str()
            .ok_or_else(|| "STS endpoint has no host".to_owned())?;
        let host_header = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        if host_header.is_empty()
            || host_header
                .bytes()
                .any(|byte| !(0x21..=0x7e).contains(&byte))
        {
            return Err("STS endpoint host is invalid".to_owned());
        }
        let endpoint = endpoint.trim_end_matches('/').to_owned();
        let region = region.trim();
        if region.is_empty()
            || region.len() > 64
            || !region
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("STS region is invalid".to_owned());
        }
        let region = region.to_owned();
        let role_arn = role_arn.trim();
        if !role_arn.starts_with("arn:")
            || role_arn.len() > 512
            || role_arn.bytes().any(|byte| !(0x21..=0x7e).contains(&byte))
        {
            return Err("STS role ARN is invalid".to_owned());
        }
        let role_arn = role_arn.to_owned();
        let access_key = validate_visible_credential(access_key, "STS access key is invalid")?;
        let secret_key = validate_visible_credential(secret_key, "STS secret key is invalid")?;
        Ok(Self {
            endpoint,
            host_header,
            region,
            role_arn,
            access_key,
            secret_key,
        })
    }
}

impl fmt::Debug for StsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StsConfig")
            .field("endpoint", &self.endpoint)
            .field("host_header", &self.host_header)
            .field("region", &self.region)
            .field("role_arn", &self.role_arn)
            .field("access_key", &"<redacted>")
            .field("secret_key", &"<redacted>")
            .finish()
    }
}

fn validate_visible_credential(raw: &str, error: &'static str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty()
        || value.len() > 512
        || value.bytes().any(|byte| !(0x21..=0x7e).contains(&byte))
    {
        return Err(error.to_owned());
    }
    Ok(value.to_owned())
}

/// One job Pod's temporary storage session credential. Never formatted or logged.
#[derive(Clone, PartialEq, Eq)]
pub struct CacheSession {
    access_key: String,
    secret_key: String,
    session_token: String,
}

impl CacheSession {
    /// Construct a session credential for a worker-rendered Pod or a test.
    #[must_use]
    pub fn new(access_key: &str, secret_key: &str, session_token: &str) -> Self {
        Self {
            access_key: access_key.to_owned(),
            secret_key: secret_key.to_owned(),
            session_token: session_token.to_owned(),
        }
    }

    pub(crate) fn access_key(&self) -> &str {
        &self.access_key
    }

    pub(crate) fn secret_key(&self) -> &str {
        &self.secret_key
    }

    pub(crate) fn session_token(&self) -> &str {
        &self.session_token
    }
}

impl fmt::Debug for CacheSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CacheSession(<redacted>)")
    }
}

/// The session lifetime for a job with the given runner deadline.
///
/// Returns `None` when the required lifetime would exceed the storage backend's maximum; the
/// caller then creates the Pod without cache access instead of requesting a shorter session than
/// the job could outlive.
#[must_use]
pub fn session_duration(deadline_seconds: Option<u64>) -> Option<u64> {
    let wanted = deadline_seconds.map_or(STS_DEFAULT_DURATION_SECONDS, |deadline| {
        deadline.saturating_add(STS_EXPIRY_MARGIN_SECONDS)
    });
    let duration = wanted.max(STS_DURATION_MIN_SECONDS);
    (duration <= STS_DURATION_MAX_SECONDS).then_some(duration)
}

/// Build the inline session policy for one job's exact read and write prefixes.
///
/// The document grants `s3:GetObject` on the read prefixes and `s3:PutObject` on the write
/// prefix only, and denies `s3:PutObject` requests that carry `x-amz-copy-source`. There is no
/// list, delete or copy action grant.
///
/// # Errors
///
/// A reason string when the bucket or a prefix is malformed, the read prefixes are empty or
/// duplicated, the write prefix is not one of the read prefixes, or the compact policy exceeds
/// the storage backend's inline policy limit.
pub fn session_policy(
    bucket: &str,
    read_prefixes: &[String],
    write_prefix: &str,
) -> Result<String, String> {
    if !valid_bucket(bucket) {
        return Err("cache bucket is invalid".to_owned());
    }
    if read_prefixes.is_empty() {
        return Err("cache read prefixes are missing".to_owned());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut read_resources = Vec::with_capacity(read_prefixes.len());
    for prefix in read_prefixes {
        if !valid_prefix(prefix) {
            return Err("cache read prefix is invalid".to_owned());
        }
        if !seen.insert(prefix.as_str()) {
            return Err("cache read prefixes are duplicated".to_owned());
        }
        read_resources.push(object_arn(bucket, prefix));
    }
    if !valid_prefix(write_prefix) || !read_prefixes.iter().any(|prefix| prefix == write_prefix) {
        return Err("cache write prefix is invalid".to_owned());
    }
    let write_resource = Value::Array(vec![Value::String(object_arn(bucket, write_prefix))]);
    let policy = json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": read_resources,
            },
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject"],
                "Resource": write_resource.clone(),
            },
            {
                "Effect": "Deny",
                "Action": ["s3:PutObject"],
                "Resource": write_resource,
                "Condition": {
                    "Null": { "s3:x-amz-copy-source": "false" }
                },
            },
        ],
    });
    let text = serde_json::to_string(&policy)
        .map_err(|_| "session policy serialization failed".to_owned())?;
    if text.len() > MAX_SESSION_POLICY_BYTES {
        return Err("session policy is too large".to_owned());
    }
    Ok(text)
}

fn object_arn(bucket: &str, prefix: &str) -> String {
    format!("arn:aws:s3:::{bucket}/{prefix}*")
}

fn form_encode(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Encode the `AssumeRole` form body for one session policy and duration.
#[must_use]
pub fn assume_role_form(policy: &str, duration_seconds: u64, role_arn: &str) -> String {
    format!(
        "Action=AssumeRole&Version=2011-06-15&DurationSeconds={duration_seconds}&Policy={}&RoleArn={}",
        form_encode(policy),
        form_encode(role_arn)
    )
}

struct StsSignedRequest {
    url: String,
    body: String,
    amz_date: String,
    payload_hash: String,
    authorization: String,
}

fn build_signed_request(config: &StsConfig, body: String, now: SystemTime) -> StsSignedRequest {
    let (amz_date, datestamp) = utc_stamp_from(now);
    let payload_hash = sha256_hex(body.as_bytes());
    let canonical_headers = format!(
        "content-type:{STS_CONTENT_TYPE}\nhost:{}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n",
        config.host_header
    );
    let canonical_request =
        format!("POST\n/\n\n{canonical_headers}\n{STS_SIGNED_HEADERS}\n{payload_hash}");
    let scope = format!("{datestamp}/{}/sts/aws4_request", config.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let key = signing_key(&config.secret_key, &datestamp, &config.region, "sts");
    let signature = hex(&hmac_sha256(&key, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={STS_SIGNED_HEADERS}, Signature={signature}",
        config.access_key,
    );
    StsSignedRequest {
        url: format!("{}/", config.endpoint),
        body,
        amz_date,
        payload_hash,
        authorization,
    }
}

/// Mint one short-lived storage session for a job's cache scope.
///
/// The request is signed with the parent identity in `config`; the inline session policy is
/// built from the given bucket and prefixes only. Errors are generic and never contain a
/// credential or response body.
///
/// # Errors
///
/// A reason string when the duration is out of range, the policy is invalid, the `STS` endpoint
/// is unreachable or rejects the request, or the response lacks a valid session credential.
pub async fn assume_role(
    client: &reqwest::Client,
    config: &StsConfig,
    bucket: &str,
    read_prefixes: &[String],
    write_prefix: &str,
    duration_seconds: u64,
) -> Result<CacheSession, String> {
    if !(STS_DURATION_MIN_SECONDS..=STS_DURATION_MAX_SECONDS).contains(&duration_seconds) {
        return Err("STS session duration is out of range".to_owned());
    }
    let policy = session_policy(bucket, read_prefixes, write_prefix)?;
    let body = assume_role_form(&policy, duration_seconds, &config.role_arn);
    let signed = build_signed_request(config, body, SystemTime::now());
    let response = client
        .post(&signed.url)
        .header("content-type", STS_CONTENT_TYPE)
        .header("x-amz-content-sha256", &signed.payload_hash)
        .header("x-amz-date", &signed.amz_date)
        .header("authorization", &signed.authorization)
        .body(signed.body)
        .send()
        .await
        .map_err(|_| "STS request failed".to_owned())?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!(
            "STS request was rejected (HTTP {})",
            status.as_u16()
        ));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|_| "STS response could not be read".to_owned())?;
    if bytes.len() > MAX_STS_RESPONSE_BYTES {
        return Err("STS response is too large".to_owned());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "STS response is not UTF-8".to_owned())?;
    parse_session_response(text)
}

/// Parse the storage backend's `AssumeRole` XML response into a session credential.
///
/// # Errors
///
/// A reason string when a credential field is missing or is not a visible ASCII value. The
/// message never repeats the response body.
pub fn parse_session_response(xml: &str) -> Result<CacheSession, String> {
    let access_key = extract_tag(xml, "AccessKeyId")
        .ok_or_else(|| "STS response is missing the access key".to_owned())?;
    let secret_key = extract_tag(xml, "SecretAccessKey")
        .ok_or_else(|| "STS response is missing the secret key".to_owned())?;
    let session_token = extract_tag(xml, "SessionToken")
        .ok_or_else(|| "STS response is missing the session token".to_owned())?;
    for value in [&access_key, &secret_key, &session_token] {
        if value.is_empty()
            || value.len() > 4096
            || value.bytes().any(|byte| !(0x21..=0x7e).contains(&byte))
        {
            return Err("STS response contains an invalid credential".to_owned());
        }
    }
    Ok(CacheSession::new(&access_key, &secret_key, &session_token))
}

fn extract_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(decode_xml_entities(xml[start..end].trim()))
}

fn decode_xml_entities(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    const BUCKET: &str = "test-bucket";

    fn config() -> StsConfig {
        StsConfig::new(
            "http://127.0.0.1:9000",
            "us-east-1",
            "arn:aws:iam::000000000000:role/coding-cache-proxy",
            "test-access-key",
            "test-secret-key-sentinel",
        )
        .expect("valid STS config")
    }

    #[test]
    fn sts_config_validates_and_redacts_credentials() {
        let config = config();
        let debug = format!("{config:?}");
        assert!(!debug.contains("test-secret-key-sentinel"));
        assert!(!debug.contains("test-access-key"));
        assert!(debug.contains("<redacted>"));

        assert!(
            StsConfig::new(
                "http://127.0.0.1:9000/path",
                "us-east-1",
                "arn:aws:iam::1:role/x",
                "a",
                "b"
            )
            .is_err()
        );
        assert!(
            StsConfig::new(
                "http://user:pass@127.0.0.1:9000",
                "us-east-1",
                "arn:aws:iam::1:role/x",
                "a",
                "b"
            )
            .is_err()
        );
        assert!(
            StsConfig::new(
                "ftp://127.0.0.1:9000",
                "us-east-1",
                "arn:aws:iam::1:role/x",
                "a",
                "b"
            )
            .is_err()
        );
        assert!(
            StsConfig::new(
                "http://127.0.0.1:9000",
                "bad region",
                "arn:aws:iam::1:role/x",
                "a",
                "b"
            )
            .is_err()
        );
        assert!(
            StsConfig::new("http://127.0.0.1:9000", "us-east-1", "not-an-arn", "a", "b").is_err()
        );
        assert!(StsConfig::new("http://127.0.0.1:9000", "us-east-1", "arn:x", "", "b").is_err());
        assert!(
            StsConfig::new(
                "http://127.0.0.1:9000",
                "us-east-1",
                "arn:x",
                "a",
                "with space"
            )
            .is_err()
        );
    }

    #[test]
    fn session_duration_outlives_the_job_deadline() {
        assert_eq!(session_duration(None), Some(STS_DEFAULT_DURATION_SECONDS));
        let sixty = session_duration(Some(60)).expect("duration");
        assert!(sixty > 60, "expiry must exceed the job timeout");
        assert_eq!(sixty, 960);
        assert_eq!(session_duration(Some(0)), Some(STS_DURATION_MIN_SECONDS));
        assert_eq!(session_duration(Some(300)), Some(1200));
        assert_eq!(session_duration(Some(86_400)), Some(87_300));
        assert_eq!(session_duration(Some(700_000)), None);
        assert_eq!(
            session_duration(Some(STS_DURATION_MAX_SECONDS)),
            None,
            "a session longer than the backend maximum is not clamped below the job"
        );
        assert_eq!(STS_EXPIRY_MARGIN_SECONDS, 900);
    }

    fn parse_policy(policy: &str) -> Value {
        serde_json::from_str(policy).expect("policy json")
    }

    fn actions(policy: &Value, effect: &str) -> Vec<String> {
        policy["Statement"]
            .as_array()
            .expect("statements")
            .iter()
            .filter(|statement| statement["Effect"] == effect)
            .flat_map(|statement| {
                let action = &statement["Action"];
                match action {
                    Value::String(single) => vec![single.clone()],
                    Value::Array(items) => items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect(),
                    _ => Vec::new(),
                }
            })
            .collect()
    }

    fn resources(policy: &Value, effect: &str) -> Vec<String> {
        policy["Statement"]
            .as_array()
            .expect("statements")
            .iter()
            .filter(|statement| statement["Effect"] == effect)
            .flat_map(|statement| {
                let resource = &statement["Resource"];
                match resource {
                    Value::String(single) => vec![single.clone()],
                    Value::Array(items) => items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect(),
                    _ => Vec::new(),
                }
            })
            .collect()
    }

    #[test]
    fn session_policy_scopes_each_kind_exactly() {
        let main = "coding/tenant-a/repo-1234/main/";
        let branch = "coding/tenant-a/repo-1234/branches/abcd/";
        let upload = "coding/tenant-a/uploads/job-1/";

        let main_policy =
            parse_policy(&session_policy(BUCKET, &[main.to_owned()], main).expect("main policy"));
        assert_eq!(main_policy["Version"], "2012-10-17");
        assert_eq!(
            resources(&main_policy, "Allow"),
            vec![
                format!("arn:aws:s3:::{BUCKET}/{main}*"),
                format!("arn:aws:s3:::{BUCKET}/{main}*")
            ]
        );

        let branch_policy = parse_policy(
            &session_policy(BUCKET, &[branch.to_owned(), main.to_owned()], branch)
                .expect("branch policy"),
        );
        // The first Allow statement is the read statement; the second is the write statement.
        let statements = branch_policy["Statement"].as_array().expect("statements");
        let read_resources: Vec<String> =
            serde_json::from_value(statements[0]["Resource"].clone()).expect("read resources");
        assert_eq!(
            read_resources,
            vec![
                format!("arn:aws:s3:::{BUCKET}/{branch}*"),
                format!("arn:aws:s3:::{BUCKET}/{main}*")
            ]
        );
        assert_eq!(statements[0]["Action"], json!(["s3:GetObject"]));
        let write_resources: Vec<String> =
            serde_json::from_value(statements[1]["Resource"].clone()).expect("write resource");
        assert_eq!(
            write_resources,
            vec![format!("arn:aws:s3:::{BUCKET}/{branch}*")],
            "branch writes only its own prefix"
        );
        assert_eq!(statements[1]["Action"], json!(["s3:PutObject"]));
        assert_eq!(statements[2]["Effect"], "Deny");
        assert_eq!(statements[2]["Action"], json!(["s3:PutObject"]));
        assert_eq!(
            statements[2]["Condition"]["Null"]["s3:x-amz-copy-source"],
            "false"
        );

        let upload_policy = parse_policy(
            &session_policy(BUCKET, &[upload.to_owned()], upload).expect("upload policy"),
        );
        let statements = upload_policy["Statement"].as_array().expect("statements");
        let read_resources: Vec<String> =
            serde_json::from_value(statements[0]["Resource"].clone()).expect("read resources");
        assert_eq!(
            read_resources,
            vec![format!("arn:aws:s3:::{BUCKET}/{upload}*")]
        );

        for policy in [&main_policy, &branch_policy, &upload_policy] {
            let mut all_actions = actions(policy, "Allow");
            all_actions.extend(actions(policy, "Deny"));
            all_actions.sort();
            all_actions.dedup();
            assert_eq!(all_actions, vec!["s3:GetObject", "s3:PutObject"]);
            for forbidden in [
                "s3:ListBucket",
                "s3:ListBucketMultipartUploads",
                "s3:DeleteObject",
                "s3:AbortMultipartUpload",
                "s3:CopyObject",
            ] {
                assert!(
                    !all_actions.iter().any(|action| action == forbidden),
                    "{forbidden} must not be granted"
                );
            }
            let serialized = serde_json::to_string(policy).expect("serialize");
            assert!(
                serialized.len() <= MAX_SESSION_POLICY_BYTES,
                "policy is {} bytes",
                serialized.len()
            );
        }
    }

    #[test]
    fn session_policy_rejects_malformed_shapes() {
        let prefix = "coding/tenant-a/repo/main/";
        let other = "coding/tenant-a/repo/main2/";
        assert!(session_policy("", &[prefix.to_owned()], prefix).is_err());
        assert!(session_policy("bad bucket", &[prefix.to_owned()], prefix).is_err());
        assert!(session_policy(BUCKET, &[], prefix).is_err());
        assert!(session_policy(BUCKET, &[prefix.to_owned()], other).is_err());
        assert!(
            session_policy(
                BUCKET,
                &[prefix.to_owned(), other.to_owned()],
                "coding/tenant-a/repo/other/"
            )
            .is_err(),
            "write must be one of the read prefixes"
        );
        assert!(
            session_policy(BUCKET, &[prefix.to_owned()], "coding/tenant-a/repo/main").is_err(),
            "a prefix must end in /"
        );
        assert!(
            session_policy(BUCKET, &[prefix.to_owned(), prefix.to_owned()], prefix).is_err(),
            "duplicate read prefixes are refused"
        );
        assert!(
            session_policy(BUCKET, &["coding/../main/".to_owned()], "coding/../main/").is_err()
        );
        let long_prefixes: Vec<String> = (0..4)
            .map(|index| format!("coding/{}/main/", "a".repeat(480 + index)))
            .collect();
        assert!(long_prefixes.iter().all(|value| valid_prefix(value)));
        assert!(
            session_policy(BUCKET, &long_prefixes, &long_prefixes[0]).is_err(),
            "a policy over the inline size limit is refused"
        );
    }

    /// A minimal, independent evaluator of the subset of IAM policy syntax the session policy
    /// uses: exact/wildcard resources, Allow/Deny precedence, and the `Null` copy-source
    /// condition. It models storage-side authorization; the live backend check remains a
    /// separate verification step.
    fn evaluate(policy: &Value, action: &str, resource: &str, copy_source: bool) -> bool {
        let statements = policy["Statement"].as_array().expect("statements");
        let mut allowed = false;
        for statement in statements {
            if !statement_matches(statement, action, resource, copy_source) {
                continue;
            }
            match statement["Effect"].as_str() {
                Some("Deny") => return false,
                Some("Allow") => allowed = true,
                _ => {}
            }
        }
        allowed
    }

    fn statement_matches(
        statement: &Value,
        action: &str,
        resource: &str,
        copy_source: bool,
    ) -> bool {
        let action_matches = match &statement["Action"] {
            Value::String(single) => single == action || single == "*",
            Value::Array(items) => items
                .iter()
                .filter_map(Value::as_str)
                .any(|item| item == action || item == "*"),
            _ => false,
        };
        if !action_matches {
            return false;
        }
        let resource_matches = match &statement["Resource"] {
            Value::String(single) => resource_matches_pattern(single, resource),
            Value::Array(items) => items
                .iter()
                .filter_map(Value::as_str)
                .any(|item| resource_matches_pattern(item, resource)),
            _ => false,
        };
        if !resource_matches {
            return false;
        }
        match statement.get("Condition") {
            None => true,
            Some(condition) => condition_matches(condition, copy_source),
        }
    }

    fn resource_matches_pattern(pattern: &str, resource: &str) -> bool {
        pattern.strip_suffix('*').map_or_else(
            || pattern == resource,
            |prefix| resource.starts_with(prefix),
        )
    }

    fn condition_matches(condition: &Value, copy_source: bool) -> bool {
        let Some(nulls) = condition.get("Null").and_then(Value::as_object) else {
            return false;
        };
        nulls.iter().all(|(key, expected)| {
            if key != "s3:x-amz-copy-source" {
                return false;
            }
            match expected.as_str() {
                Some("false") => copy_source,
                Some("true") => !copy_source,
                _ => false,
            }
        })
    }

    fn parent_policy(bucket: &str) -> Value {
        json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": [format!("arn:aws:s3:::{bucket}/coding/*")],
            }],
        })
    }

    fn effective_allowed(
        parent: &Value,
        session: &Value,
        action: &str,
        bucket: &str,
        key: &str,
        copy_source: bool,
    ) -> bool {
        let resource = format!("arn:aws:s3:::{bucket}/{key}");
        evaluate(parent, action, &resource, copy_source)
            && evaluate(session, action, &resource, copy_source)
    }

    #[test]
    #[allow(clippy::too_many_lines)] // reason: one exhaustive cross-prefix authorization matrix.
    fn policy_matrix_denies_every_out_of_scope_operation() {
        let tenant_a = "coding/tenant-a";
        let tenant_b = "coding/tenant-b";
        let repo_a = format!("{tenant_a}/repo-1111");
        let repo_a2 = format!("{tenant_a}/repo-2222");
        let repo_b = format!("{tenant_b}/repo-1111");
        let main_a = format!("{repo_a}/main/");
        let branch_a = format!("{repo_a}/branches/aaaa/");
        let branch_a2 = format!("{repo_a}/branches/bbbb/");
        let upload_a = format!("{tenant_a}/uploads/job-1/");
        let main_b = format!("{repo_b}/main/");
        let main_a2 = format!("{repo_a2}/main/");
        let parent = parent_policy(BUCKET);

        let main_scope =
            parse_policy(&session_policy(BUCKET, std::slice::from_ref(&main_a), &main_a).unwrap());
        let branch_scope = parse_policy(
            &session_policy(BUCKET, &[branch_a.clone(), main_a.clone()], &branch_a).unwrap(),
        );
        let upload_scope = parse_policy(
            &session_policy(BUCKET, std::slice::from_ref(&upload_a), &upload_a).unwrap(),
        );
        let main_b_scope =
            parse_policy(&session_policy(BUCKET, std::slice::from_ref(&main_b), &main_b).unwrap());

        let allows = |policy: &Value, action: &str, key: &str, copy_source: bool| {
            effective_allowed(&parent, policy, action, BUCKET, key, copy_source)
        };

        // Own-scope operations work.
        assert!(allows(
            &main_scope,
            "s3:GetObject",
            &format!("{main_a}obj"),
            false
        ));
        assert!(allows(
            &main_scope,
            "s3:PutObject",
            &format!("{main_a}obj"),
            false
        ));
        assert!(allows(
            &branch_scope,
            "s3:GetObject",
            &format!("{branch_a}obj"),
            false
        ));
        assert!(allows(
            &branch_scope,
            "s3:PutObject",
            &format!("{branch_a}obj"),
            false
        ));
        assert!(allows(
            &branch_scope,
            "s3:GetObject",
            &format!("{main_a}shared"),
            false
        ));
        assert!(allows(
            &upload_scope,
            "s3:GetObject",
            &format!("{upload_a}obj"),
            false
        ));
        assert!(allows(
            &upload_scope,
            "s3:PutObject",
            &format!("{upload_a}obj"),
            false
        ));
        assert!(allows(
            &main_b_scope,
            "s3:GetObject",
            &format!("{main_b}obj"),
            false
        ));

        // Cross-tenant, cross-repository, cross-branch and cross-kind reads/writes are refused.
        for (scope, key) in [
            (&main_scope, format!("{tenant_b}/repo-1111/main/x")),
            (&main_scope, format!("{main_a2}x")),
            (&main_scope, format!("{branch_a}x")),
            (&main_scope, format!("{upload_a}x")),
            (&branch_scope, format!("{branch_a2}x")),
            (&branch_scope, format!("{main_b}x")),
            (&branch_scope, format!("{upload_a}x")),
            (&upload_scope, format!("{main_a}x")),
            (&upload_scope, format!("{tenant_b}/uploads/job-1/x")),
            (&main_b_scope, format!("{main_a}x")),
        ] {
            assert!(
                !allows(scope, "s3:GetObject", &key, false),
                "GET {key} must be denied"
            );
            assert!(
                !allows(scope, "s3:PutObject", &key, false),
                "PUT {key} must be denied"
            );
        }
        // A branch cannot write main even though it reads main.
        assert!(!allows(
            &branch_scope,
            "s3:PutObject",
            &format!("{main_a}x"),
            false
        ));
        // Other buckets are outside every resource ARN.
        assert!(!effective_allowed(
            &parent,
            &main_scope,
            "s3:PutObject",
            "other-bucket",
            &format!("{main_a}obj"),
            false
        ));

        // List, delete, multipart abort/list and copy actions are not granted.
        for action in [
            "s3:ListBucket",
            "s3:ListBucketMultipartUploads",
            "s3:DeleteObject",
            "s3:AbortMultipartUpload",
            "s3:ListMultipartUploadParts",
            "s3:CopyObject",
        ] {
            for scope in [&main_scope, &branch_scope, &upload_scope] {
                assert!(
                    !allows(scope, action, "", false),
                    "{action} on the bucket must be denied"
                );
            }
            assert!(!allows(
                &branch_scope,
                action,
                &format!("{branch_a}x"),
                false
            ));
            assert!(!allows(&branch_scope, action, &format!("{main_a}x"), false));
        }

        // Copy requests are denied by the copy-source condition, including from a readable
        // main prefix into the branch's own write prefix, and multipart copy is the same
        // PutObject action with a copy-source header.
        for (scope, key) in [
            (&main_scope, format!("{main_a}copy")),
            (&branch_scope, format!("{branch_a}copy")),
            (&upload_scope, format!("{upload_a}copy")),
        ] {
            assert!(
                !allows(scope, "s3:PutObject", &key, true),
                "copy to {key} denied"
            );
        }
        assert!(
            !allows(
                &branch_scope,
                "s3:PutObject",
                &format!("{branch_a}copy"),
                true
            ),
            "copy from a readable prefix is denied by the copy-source condition"
        );
        // Own-scope non-copy writes remain allowed.
        assert!(allows(
            &branch_scope,
            "s3:PutObject",
            &format!("{branch_a}obj"),
            false
        ));
    }

    #[test]
    fn assume_role_form_encodes_policy_and_role() {
        let policy = r#"{"Version":"2012-10-17","Statement":[]}"#;
        let form = assume_role_form(policy, 960, "arn:aws:iam::1:role/a b");
        assert!(
            form.starts_with("Action=AssumeRole&Version=2011-06-15&DurationSeconds=960&Policy=")
        );
        assert!(form.contains("&RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Fa%20b"));
        assert!(
            form.contains(
                "Policy=%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%5D%7D"
            )
        );
        assert!(!form.contains('{'));
        assert!(!form.contains('"'));
        assert_eq!(form_encode("a-b.c_d~e f"), "a-b.c_d~e%20f");
        assert_eq!(form_encode("a+b/c="), "a%2Bb%2Fc%3D");
    }

    #[test]
    #[allow(clippy::duration_suboptimal_units)] // reason: epoch-seconds test vector for a known date.
    fn signed_request_is_a_post_form_with_sts_scope() {
        let config = config();
        let policy = session_policy(BUCKET, &["coding/t/r/main/".to_owned()], "coding/t/r/main/")
            .expect("policy");
        let body = assume_role_form(&policy, 960, "arn:aws:iam::1:role/x");
        // 2027-01-01T00:00:00Z
        let now = UNIX_EPOCH + Duration::from_secs(1_798_761_600);
        let signed = build_signed_request(&config, body.clone(), now);
        assert_eq!(signed.url, "http://127.0.0.1:9000/");
        assert_eq!(signed.body, body);
        assert_eq!(signed.amz_date, "20270101T000000Z");
        assert_eq!(signed.payload_hash, sha256_hex(body.as_bytes()));
        assert!(signed.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=test-access-key/20270101/us-east-1/sts/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature="
        ));
        let signature = signed
            .authorization
            .rsplit("Signature=")
            .next()
            .expect("signature");
        assert_eq!(signature.len(), 64);
        assert!(signature.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(!signed.authorization.contains("test-secret-key-sentinel"));
        assert!(!signed.body.contains("test-secret-key-sentinel"));

        let other_policy = session_policy(
            BUCKET,
            &["coding/t/r/branches/a/".to_owned()],
            "coding/t/r/branches/a/",
        )
        .expect("other policy");
        let other_body = assume_role_form(&other_policy, 960, "arn:aws:iam::1:role/x");
        let other = build_signed_request(&config, other_body, now);
        assert_ne!(signed.authorization, other.authorization);

        // The fixed-time signature is a reference vector computed independently of this
        // implementation (Python hashlib/hmac over the same SigV4 canonical form).
        assert_eq!(
            signature,
            "a39e7e70b27774d6162896e8b942367ec49ba5c9c9f0cdb323cd34eff4328468"
        );
    }

    #[test]
    fn parse_session_response_extracts_credentials_and_hides_errors() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>session-access</AccessKeyId>
      <SecretAccessKey>session-secret-sentinel</SecretAccessKey>
      <Expiration>2027-01-01T01:00:00Z</Expiration>
      <SessionToken>session-token+x</SessionToken>
    </Credentials>
  </AssumeRoleResult>
</AssumeRoleResponse>"#;
        let session = parse_session_response(xml).expect("parsed");
        assert_eq!(
            session,
            CacheSession::new(
                "session-access",
                "session-secret-sentinel",
                "session-token+x"
            )
        );
        assert_eq!(format!("{session:?}"), "CacheSession(<redacted>)");

        let missing = parse_session_response("<AssumeRoleResponse></AssumeRoleResponse>")
            .expect_err("missing credentials");
        assert!(!missing.contains("AssumeRoleResponse"));
        let blank = parse_session_response(
            "<AccessKeyId> </AccessKeyId><SecretAccessKey>x</SecretAccessKey><SessionToken>y</SessionToken>",
        );
        assert!(blank.is_err());
        let control = parse_session_response(
            "<AccessKeyId>a\nb</AccessKeyId><SecretAccessKey>x</SecretAccessKey><SessionToken>y</SessionToken>",
        );
        assert!(control.is_err());
    }
}
