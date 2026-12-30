//! What the worker does to a job Pod's log before it stores any of it.

use std::sync::LazyLock;

use regex::Regex;

/// What a removed value is replaced with.
const REDACTED: &str = "[redacted]";

/// Tokens a provider issues, as an alternation without capture groups. Both log redactions use it:
/// this module for runner logs and `github_gateway::job_log` for Actions logs. It is wider than the
/// secret scanner's own shapes, because a log loses little by one redaction too many while the
/// scanner would report a finding.
pub(crate) const PROVIDER_TOKENS: &str = concat!(
    // An installation token can be `ghs_<app id>_<JWT>`, with dots and dashes.
    r"\bgh[pousr]_[A-Za-z0-9_.-]{15,}[A-Za-z0-9_-]",
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}",
    r"|\bnpm_[A-Za-z0-9]{30,}",
    r"|\bsk-[A-Za-z0-9_-]{20,}",
    r"|\b[sr]k_live_[A-Za-z0-9]{16,}",
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}",
    r"|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    r"|\bAIza[A-Za-z0-9_-]{35}",
    r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
);
static PROVIDER_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(PROVIDER_TOKENS).expect("provider token regex compiles"));

/// The runner prints this before each step; the text after it is the step's name.
pub const STEP_MARKER: &str = "== step: ";

/// The runner prints this and its job id before anything else, so a log that lacks it has lost its
/// beginning.
const START_MARKER: &str = "== coding job ";

/// How far into a log the end of a private key block without a beginning is looked for. A key is
/// far smaller.
const MAX_KEY_BLOCK: usize = 64 * 1024;

static PRIVATE_KEY_EDGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----(BEGIN|END) (?:[A-Z0-9]{1,20} ){0,3}PRIVATE KEY-----")
        .expect("private key edge regex compiles")
});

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

/// Remove credentials from log text: private keys, provider tokens
/// ([`PROVIDER_TOKENS`]), URL passwords, bearer tokens, job capability tokens and secrets in an environment dump.
///
/// It recognises shapes, so a secret with no recognisable shape or name stays in the text. The
/// text may be the tail of a longer log: a private key block whose beginning was cut off is
/// removed as well.
#[must_use]
pub fn redact(text: &str) -> String {
    let orphan = PRIVATE_KEY_EDGE
        .captures(text)
        .filter(|edge| &edge[1] == "END")
        .and_then(|edge| Some(edge.get(0)?.end()))
        .filter(|end| *end <= MAX_KEY_BLOCK);
    let text = match orphan {
        Some(end) => format!("{REDACTED}{}", &text[end..]),
        None => text.to_owned(),
    };
    let mut text = PRIVATE_KEY.replace_all(&text, REDACTED).into_owned();
    text = PROVIDER_TOKEN.replace_all(&text, REDACTED).into_owned();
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

/// The first line of the log of `job_id`.
#[must_use]
pub fn start_line(job_id: &str) -> String {
    format!("{START_MARKER}{job_id}")
}

/// Whether `log` still has its beginning. The cluster returns only the newest file of a rotated
/// container log, without saying so.
#[must_use]
pub fn has_start(log: &str, job_id: &str) -> bool {
    let start = start_line(job_id);
    // Something else in the container may print a line or two first.
    log.lines().take(5).any(|line| line == start)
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
    fn a_dotted_installation_token_is_removed_whole() {
        // `ghs_<app id>_<header>.<payload>.<signature>`, built here so it is no credential.
        let parts = ["hEad-1".repeat(6), "pAy_2".repeat(20), "sIg-3".repeat(12)];
        let token = format!("ghs_12345_eyJ{}.{}.{}", parts[0], parts[1], parts[2]);
        assert_eq!(redact(&format!("use {token} now")), "use [redacted] now");
        assert_eq!(redact(&format!("use {token}.")), "use [redacted].");
        assert_eq!(
            redact(&format!("https://x-access-token:{token}@github.com/o/r")),
            "https://x-access-token:[redacted]@github.com/o/r"
        );
    }

    #[test]
    fn a_key_block_without_its_beginning_is_removed() {
        let end = format!("-----END RSA {} KEY-----", "PRIVATE");
        assert_eq!(
            redact(&format!("MIIEow\nIBAAKC\n{end}\nPASS a\n")),
            format!("{REDACTED}\nPASS a\n")
        );
        // Too far from the start to belong to a block the cut went through.
        let far = format!("{}{end}\n", "PASS a\n".repeat(MAX_KEY_BLOCK / 7 + 1));
        assert_eq!(redact(&far), far);
    }

    #[test]
    fn a_log_has_its_beginning_only_with_the_start_line_of_its_job() {
        assert!(has_start("== coding job j-1\nPASS a\n", "j-1"));
        assert!(!has_start("== coding job j-10\nPASS a\n", "j-1"));
        assert!(!has_start("PASS a\nPASS b\n", "j-1"));
        assert!(!has_start(
            &format!("{}== coding job j-1\n", "x\n".repeat(9)),
            "j-1"
        ));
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
