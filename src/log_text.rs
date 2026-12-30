//! What the worker does to a job Pod's log before it stores any of it.

use std::sync::LazyLock;

use regex::Regex;

use crate::routes::security::engine::filters::PROVIDER_SHAPE;

/// What a removed value is replaced with.
const REDACTED: &str = "[redacted]";

/// The runner prints this before each step; the text after it is the step's name.
pub const STEP_MARKER: &str = "== step: ";

/// A private key block, to its end or to the end of the text.
static PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?s)-----BEGIN (?:[A-Z0-9]{1,20} ){0,3}PRIVATE KEY-----.*?(?:-----END (?:[A-Z0-9]{1,20} ){0,3}PRIVATE KEY-----|\z)",
    )
    .expect("private key regex compiles")
});
/// `scheme://user:password@host`
static URL_PASSWORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(://[^/\s:@]*:)[^@\s/]+@").expect("url password regex compiles"));
/// Values whose surroundings say they are a credential; group 1 is kept.
static NAMED_VALUE: LazyLock<[Regex; 3]> = LazyLock::new(|| {
    [
        r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=\-]{16,}",
        // A capability token in a job spec, also when the JSON is escaped inside a string.
        r#"(\\?"token\\?"\s*:\s*\\?")[^"\\]+"#,
        // An environment dump. Upper case only, so source code in a compiler error stays readable.
        r"(\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|ACCESS_KEY)[A-Z0-9_]*=)\S+",
    ]
    .map(|pattern| Regex::new(pattern).expect("named value regex compiles"))
});

/// Remove credentials from log text: private keys, provider tokens (the shapes the secret scanner
/// knows), URL passwords, bearer tokens, job capability tokens and secrets in an environment dump.
///
/// It recognises shapes, so a secret with no recognisable shape or name stays in the text.
#[must_use]
pub fn redact(text: &str) -> String {
    let mut text = PRIVATE_KEY.replace_all(text, REDACTED).into_owned();
    text = PROVIDER_SHAPE.replace_all(&text, REDACTED).into_owned();
    text = URL_PASSWORD
        .replace_all(&text, format!("${{1}}{REDACTED}@"))
        .into_owned();
    for pattern in NAMED_VALUE.iter() {
        text = pattern
            .replace_all(&text, format!("${{1}}{REDACTED}"))
            .into_owned();
    }
    text
}

/// The step the runner started last, if this part of the log names one.
#[must_use]
pub fn current_step(log: &str) -> Option<&str> {
    log.lines()
        .rev()
        .find_map(|line| line.strip_prefix(STEP_MARKER))
        .map(str::trim)
        .filter(|step| !step.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_removed_and_the_rest_is_kept() {
        let hex = "0123456789abcdef".repeat(4);
        for (secret, line) in [
            (
                "hunter2pass",
                "connecting to postgres://app:hunter2pass@db:5432/x".to_owned(),
            ),
            (hex.as_str(), format!("authorization: Bearer {hex}")),
            (
                hex.as_str(),
                format!(r#"spec {{"token":"{hex}","url":"http://api"}}"#),
            ),
            (hex.as_str(), format!(r#"spec "{{\"token\":\"{hex}\"}}""#)),
            (
                "wJalrXUtnFEMI",
                "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI".to_owned(),
            ),
            (
                "MIIEow",
                format!(
                    "-----BEGIN RSA {} KEY-----\nMIIEow\nlast line of a cut log",
                    "PRIVATE"
                ),
            ),
        ] {
            let text = format!("before\n{line}");
            let redacted = redact(&text);
            assert!(!redacted.contains(secret), "{redacted}");
            assert!(redacted.contains(REDACTED), "{redacted}");
            assert!(redacted.starts_with("before\n"), "{redacted}");
        }
        assert!(!redact(&format!("ghp_{}", "a1B2".repeat(9))).contains("a1B2"));
        assert_eq!(
            redact("postgres://app:pw@db/x"),
            "postgres://app:[redacted]@db/x"
        );
    }

    #[test]
    fn ordinary_build_output_is_unchanged() {
        let log = "== step: cargo nextest\n   Compiling coding v0.1.0 (/tmp/src)\n\
            error[E0308]: expected `access_token: Option<String>`, found `token: String`\n\
            PASS [   0.012s] coding::http tokens::refresh_token=ok\n\
            see https://doc.rust-lang.org/error_codes/E0308.html and http://127.0.0.1:5432/x\n";
        assert_eq!(redact(log), log);
    }

    #[test]
    fn the_last_step_marker_names_the_phase() {
        assert_eq!(current_step("compiling\n"), None);
        assert_eq!(
            current_step("== step: cargo fmt\nok\n== step: cargo nextest\nPASS a\n"),
            Some("cargo nextest")
        );
        assert_eq!(current_step("a test printed == step: nothing\n"), None);
    }
}
