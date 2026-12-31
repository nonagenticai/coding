//! C and C++ tests: `GoogleTest`, Catch2, Boost.Test and Check.
//!
//! These frameworks define tests with macros the parsers cannot expand, so this file reads the
//! macros from the text, with comments and literals blanked out.

use std::sync::LazyLock;

use regex::Regex;

use super::lexer::{Syntax, blank, equality_sides, matching, split_args};
use super::{
    Assertion, Checks, FileScan, Helper, Kind, TestCase, compact, looks_asserting, path_stem,
    row_line, same_operand, starts_with_word,
};

static TEST_MACRO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]*(TEST_F|TEST_P|TEST_CASE_METHOD|TEST_CASE|SCENARIO|BOOST_FIXTURE_TEST_CASE|BOOST_AUTO_TEST_CASE|TYPED_TEST_P|TYPED_TEST|START_TEST|TEST)\s*\(",
    )
    .expect("c test macro")
});
static CHECK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b((?:EXPECT|ASSERT)_\w+|(?:STATIC_)?(?:REQUIRE|CHECK)(?:_\w+)?|BOOST_(?:CHECK|REQUIRE|TEST|WARN)\w*|BOOST_(?:ERROR|FAIL)|ADD_FAILURE\w*|FAIL_CHECK|FAIL|GTEST_FAIL|ck_assert\w*|ck_abort\w*|fail_unless|fail_if|TEST_ASSERT\w*|static_assert|assert|abort)\s*\(",
    )
    .expect("c check")
});
static SKIP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:GTEST_SKIP|SKIP)\s*\(").expect("c skip"));
static THROW: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bthrow\b").expect("c throw"));
static RETURN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\breturn\s*;").expect("c return"));
static CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*\(").expect("c call"));
static INCLUDE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*#\s*include\s*"([^"]+)""#).expect("c include"));
/// A function definition, also inside a class: a line that starts a declaration and opens a body.
static FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*[A-Za-z_][\w \t:<>*&,]*?[ \t*&]([A-Za-z_]\w*)\s*\([^;{}]*\)[^;{}()]*\{")
        .expect("c function")
});
static TRUE_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:true|TRUE|0*[1-9]\d*)$").expect("c true"));

/// Words that stand where a function's name would.
const KEYWORDS: &[&str] = &["if", "for", "while", "switch", "catch", "return", "sizeof"];
const EQUALITY_CHECKS: &[&str] = &[
    "EXPECT_EQ",
    "ASSERT_EQ",
    "EXPECT_STREQ",
    "ASSERT_STREQ",
    "BOOST_CHECK_EQUAL",
    "BOOST_REQUIRE_EQUAL",
    "ck_assert_int_eq",
    "ck_assert_str_eq",
    "ck_assert_ptr_eq",
];
const TRUTH_CHECKS: &[&str] = &[
    "EXPECT_TRUE",
    "ASSERT_TRUE",
    "REQUIRE",
    "CHECK",
    "STATIC_REQUIRE",
    "BOOST_CHECK",
    "BOOST_REQUIRE",
    "BOOST_TEST",
    "ck_assert",
    "TEST_ASSERT",
    "TEST_ASSERT_TRUE",
    "assert",
];
const FALSE_CHECKS: &[&str] = &[
    "EXPECT_FALSE",
    "ASSERT_FALSE",
    "REQUIRE_FALSE",
    "CHECK_FALSE",
];

/// Source text beside its blanked form; offsets are the same in both.
struct Text<'a> {
    source: &'a str,
    blanked: String,
    /// The offset of each line's first byte.
    lines: Vec<usize>,
}

impl Text<'_> {
    fn line(&self, offset: usize) -> u32 {
        row_line(self.lines.partition_point(|start| *start <= offset) - 1)
    }
}

pub(super) fn scan(source: &str, scan: &mut FileScan) {
    let text = Text {
        source,
        blanked: blank(source, Syntax::C),
        lines: std::iter::once(0)
            .chain(source.match_indices('\n').map(|(offset, _)| offset + 1))
            .collect(),
    };
    for found in INCLUDE.captures_iter(source) {
        if let Some(file) = found.get(1) {
            let stem = path_stem(file.as_str()).trim_start_matches("../");
            scan.import(stem.to_owned(), false, "*");
        }
    }
    let mut at = 0;
    while let Some(found) = TEST_MACRO.captures_at(&text.blanked, at) {
        let (Some(whole), Some(name)) = (found.get(0), found.get(1)) else {
            break;
        };
        at = whole.end();
        let Some(close) = matching(&text.blanked, whole.end() - 1) else {
            continue;
        };
        let Some(body) = body_after(&text, close) else {
            continue;
        };
        at = body.1;
        test(
            &text,
            name.start(),
            name.as_str(),
            whole.end()..close,
            body,
            scan,
        );
    }
    for found in FUNCTION.captures_iter(&text.blanked) {
        let (Some(whole), Some(name)) = (found.get(0), found.get(1)) else {
            continue;
        };
        if KEYWORDS.contains(&name.as_str()) {
            continue;
        }
        let open = whole.end() - 1;
        if let Some(close) = matching(&text.blanked, open) {
            scan.helpers.push(Helper {
                name: name.as_str().to_owned(),
                checks: checks(&text, open + 1, close),
            });
        }
    }
}

/// The body that follows a test macro: between its braces, or up to Check's `END_TEST`.
fn body_after(text: &Text<'_>, close: usize) -> Option<(usize, usize)> {
    let rest = &text.blanked[close + 1..];
    let start = close + 1 + (rest.len() - rest.trim_start().len());
    if text.blanked[start..].starts_with('{') {
        return matching(&text.blanked, start).map(|end| (start + 1, end));
    }
    let end = text.blanked[start..].find("END_TEST")?;
    Some((start, start + end))
}

fn test_name(macro_name: &str, args: &str) -> String {
    if macro_name.starts_with("TEST") && !macro_name.starts_with("TEST_CASE")
        || macro_name.starts_with("TYPED")
    {
        return args.rsplit(',').next().unwrap_or(args).trim().to_owned();
    }
    args.split('"').nth(1).unwrap_or(args).trim().to_owned()
}

fn test(
    text: &Text<'_>,
    start: usize,
    macro_name: &str,
    args: std::ops::Range<usize>,
    (body_start, body_end): (usize, usize),
    scan: &mut FileScan,
) {
    let args = &text.source[args];
    let name = test_name(macro_name, args);
    let start_line = text.line(start);
    let disabled = name.starts_with("DISABLED_") || args.contains("[.");
    if disabled {
        scan.marker(start_line, text.source);
    }
    let body = &text.blanked[body_start..body_end];
    for skip in SKIP.find_iter(body) {
        let line = text.line(body_start + skip.start());
        scan.skip(line, text.source, !is_top_level(&body[..skip.start()]));
    }
    scan.tests.push(TestCase {
        name,
        start_line,
        end_line: text.line(body_end),
        skipped: disabled,
        empty: body.trim().is_empty(),
        checks: checks(text, body_start, body_end),
    });
}

/// Whether a statement runs whenever the body does, by the text before it.
fn is_top_level(before: &str) -> bool {
    let before = before.trim_end();
    before.matches('{').count() == before.matches('}').count()
        && !before.ends_with(')')
        && !before.ends_with("else")
}

fn checks(text: &Text<'_>, start: usize, end: usize) -> Checks {
    let mut checks = Checks::default();
    let body = &text.blanked[start..end];
    let mut push = |kind: Kind, from: usize, to: usize| {
        checks.assertions.push(Assertion {
            kind,
            pos: from,
            line: text.line(from),
            end_line: text.line(to),
            text: text.source[from..to].to_owned(),
            discarded: true,
        });
    };
    for found in CHECK.captures_iter(body) {
        let (Some(whole), Some(name)) = (found.get(0), found.get(1)) else {
            continue;
        };
        let open = start + whole.end() - 1;
        let close = matching(&text.blanked, open).unwrap_or(end).min(end);
        let args = split_args(
            &text.source[open + 1..close],
            &text.blanked[open + 1..close],
        );
        let to = (close + 1).min(end);
        push(kind(name.as_str(), &args), start + whole.start(), to);
    }
    for found in THROW.find_iter(body) {
        push(Kind::Real, start + found.start(), start + found.end());
    }
    for found in RETURN.find_iter(body) {
        let pos = start + found.start();
        checks.returns.push((pos, text.line(pos)));
    }
    for found in CALL.captures_iter(body) {
        if let Some(name) = found.get(1)
            && !CHECK.is_match(&format!("{}(", name.as_str()))
            && !KEYWORDS.contains(&name.as_str())
        {
            let name_says_so =
                looks_asserting(name.as_str()) || starts_with_word(name.as_str(), &["check"]);
            checks.call(name.as_str(), start + name.start(), name_says_so);
        }
    }
    checks
}

fn kind(name: &str, args: &[&str]) -> Kind {
    let first = args.first().copied().unwrap_or("");
    let always = if TRUTH_CHECKS.contains(&name) {
        TRUE_LITERAL.is_match(&compact(first))
            || equality_sides(first, Syntax::C)
                .is_some_and(|(left, right)| same_operand(left, right))
    } else if FALSE_CHECKS.contains(&name) {
        matches!(first, "false" | "0")
    } else {
        EQUALITY_CHECKS.contains(&name)
            && args
                .get(1)
                .is_some_and(|second| same_operand(first, second))
    };
    if always { Kind::AlwaysTrue } else { Kind::Real }
}
