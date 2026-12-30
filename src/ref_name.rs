//! The one rule for ref names from a caller, before they enter a GitHub URL.
//!
//! A URL is normalised on its way out: `./main` and `main/.` reach GitHub as `main`. A name must
//! therefore be one that git itself accepts before it is compared with a protected branch.

/// Why `name` is not a valid git ref name (`git check-ref-format`), or `None` when it is. The
/// caller limits the length and may allow fewer characters.
pub(crate) fn problem(name: &str) -> Option<&'static str> {
    if name.is_empty() || name == "@" {
        return Some("it is empty or only '@'");
    }
    if name.starts_with('-') {
        return Some("it starts with '-'");
    }
    if name.ends_with('.') || name.contains("..") {
        return Some("it ends with '.' or contains '..'");
    }
    if name.contains("@{")
        || name.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        })
    {
        return Some("it has whitespace or a character that git does not allow in a ref");
    }
    // Git allows it, but a second decoding on the way would turn it into another name.
    let encoded = name
        .as_bytes()
        .windows(3)
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit());
    if encoded {
        return Some("it contains a percent-encoded character");
    }
    for segment in name.split('/') {
        if segment.is_empty() || segment.starts_with('.') {
            return Some("a part between slashes is empty or starts with '.'");
        }
        let bytes = segment.as_bytes();
        if bytes.len() >= 5 && bytes[bytes.len() - 5..].eq_ignore_ascii_case(b".lock") {
            return Some("a part between slashes ends with '.lock'");
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::problem;

    #[test]
    fn names_follow_git_check_ref_format() {
        for good in [
            "main",
            "HEAD",
            "lane/unit",
            "refs/heads/release-1.2",
            "fix/#12-50%-off",
            "user@host",
            "0123456789abcdef0123456789abcdef01234567",
        ] {
            assert_eq!(problem(good), None, "{good}");
        }
        for bad in [
            "",
            "@",
            "./main",
            ".",
            "lane/./main",
            "lane/../main",
            "main/.",
            "/main",
            "main/",
            "lane//main",
            ".hidden",
            "lane/.x",
            "main.lock",
            "a.lock/b",
            "A.LOCK",
            "main.",
            "a..b",
            "-x",
            "a@{b",
            "a b",
            "a\tb",
            "a~1",
            "a^",
            "a:b",
            "a?b",
            "a*",
            "a[b",
            "a\\b",
            "%2e/main",
            "lane%2Fmain",
        ] {
            assert!(problem(bad).is_some(), "{bad:?} must be refused");
        }
    }
}
