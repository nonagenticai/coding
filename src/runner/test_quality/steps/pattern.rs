//! Step patterns: Cucumber expressions, regular expressions and `parse` format strings.

use std::collections::HashMap;

use regex::{Regex, RegexBuilder};

/// Longest pattern that is read.
const MAX_PATTERN_CHARS: usize = 2_000;
/// Longest regular expression a pattern may turn into.
const MAX_REGEX_CHARS: usize = 32_000;
/// Compiled size limit of one pattern.
const MAX_REGEX_BYTES: usize = 1 << 20;
/// What a parameter matches when its own expression is unknown.
const LOOSE: &str = "(?:.*)";

/// A pattern in the notation its framework reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Written {
    /// The step text itself.
    Exact(String),
    Cucumber(String),
    Regex {
        text: String,
        /// `i`, `m`, `s` and `x`; other letters do not change what matches.
        flags: String,
        bounds: Bounds,
    },
    /// Python's `parse` and `cfparse` format strings.
    Parse(String),
    /// Computed at run time, or in a notation that is not supported.
    Unread,
}

impl Written {
    /// The pattern without its quotes; `None` when it cannot be read.
    pub(super) fn text(&self) -> Option<&str> {
        match self {
            Self::Exact(text)
            | Self::Cucumber(text)
            | Self::Regex { text, .. }
            | Self::Parse(text) => Some(text),
            Self::Unread => None,
        }
    }
}

/// How much of the step a regular expression has to cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Bounds {
    Anywhere,
    Start,
    Whole,
}

/// Regular expressions of custom parameter types by name; `None` when one cannot be read.
pub(super) type Parameters = HashMap<String, Vec<Option<String>>>;

#[derive(Debug)]
pub(super) enum Matcher {
    Exact(String),
    Regex(Regex, Bounds),
}

impl Matcher {
    /// `None` when the pattern cannot be read.
    pub(super) fn new(written: &Written, parameters: &Parameters) -> Option<Self> {
        if written.text()?.chars().count() > MAX_PATTERN_CHARS {
            return None;
        }
        match written {
            Written::Exact(text) => Some(Self::Exact(text.clone())),
            Written::Cucumber(text) => {
                let regex = compile(&cucumber(text, parameters)?, "", Bounds::Whole)?;
                Some(Self::Regex(regex, Bounds::Whole))
            }
            Written::Regex {
                text,
                flags,
                bounds,
            } => {
                let regex = compile(&portable(text), flags, *bounds)?;
                Some(Self::Regex(regex, *bounds))
            }
            Written::Parse(text) => {
                let regex = compile(&parse_format(text)?, "i", Bounds::Whole)?;
                Some(Self::Regex(regex, Bounds::Whole))
            }
            Written::Unread => None,
        }
    }

    pub(super) fn matches(&self, step: &str) -> bool {
        match self {
            Self::Exact(text) => text == step,
            Self::Regex(regex, Bounds::Start) => {
                regex.find(step).is_some_and(|found| found.start() == 0)
            }
            Self::Regex(regex, _) => regex.is_match(step),
        }
    }
}

fn compile(text: &str, flags: &str, bounds: Bounds) -> Option<Regex> {
    if text.len() > MAX_REGEX_CHARS {
        return None;
    }
    let build = |text: &str| {
        RegexBuilder::new(text)
            .case_insensitive(flags.contains('i'))
            .multi_line(flags.contains('m'))
            .dot_matches_new_line(flags.contains('s'))
            .ignore_whitespace(flags.contains('x'))
            .size_limit(MAX_REGEX_BYTES)
            .build()
            .ok()
    };
    // Checked alone first, so that an unbalanced pattern cannot close the group around it.
    let alone = build(text)?;
    if bounds != Bounds::Whole {
        return Some(alone);
    }
    // The line break ends a comment in a verbose pattern.
    let end = if flags.contains('x') { "\n" } else { "" };
    build(&format!(r"\A(?:{text}{end})\z"))
}

/// Python's `\Z` in the notation of the `regex` crate.
fn portable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        out.push(ch);
        if ch == '\\'
            && let Some(escaped) = chars.next()
        {
            out.push(if escaped == 'Z' { 'z' } else { escaped });
        }
    }
    out
}

fn push_literal(out: &mut String, ch: char) {
    out.push_str(&regex::escape(ch.encode_utf8(&mut [0; 4])));
}

// ── Cucumber expressions ────────────────────────────────────────────────────────────────────

/// The regular expression for a Cucumber expression; `None` when it is not a valid one.
fn cucumber(text: &str, parameters: &Parameters) -> Option<String> {
    let mut out = String::new();
    // The alternatives of the current word: `a/b`.
    let mut word = vec![String::new()];
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '/' {
            word.push(String::new());
            continue;
        }
        if ch.is_whitespace() {
            end_word(&mut out, &mut word)?;
            push_literal(&mut out, ch);
            continue;
        }
        let current = word.last_mut()?;
        match ch {
            '\\' => push_literal(current, chars.next()?),
            '{' => {
                let name = until(&mut chars, '{', '}')?;
                current.push_str(&parameter(&name, parameters));
            }
            '(' => {
                let optional = until(&mut chars, '(', ')')?;
                if optional.is_empty() || optional.contains(['{', '}']) {
                    return None;
                }
                current.push_str("(?:");
                current.push_str(&regex::escape(&optional));
                current.push_str(")?");
            }
            _ => push_literal(current, ch),
        }
    }
    end_word(&mut out, &mut word)?;
    Some(out)
}

fn end_word(out: &mut String, word: &mut Vec<String>) -> Option<()> {
    let alternatives = std::mem::replace(word, vec![String::new()]);
    if let [only] = &alternatives[..] {
        out.push_str(only);
        return Some(());
    }
    if alternatives.iter().any(String::is_empty) {
        return None;
    }
    out.push_str("(?:");
    out.push_str(&alternatives.join("|"));
    out.push(')');
    Some(())
}

/// The text up to the unescaped `close`, without its escapes. Nesting is not allowed.
fn until(chars: &mut std::str::Chars<'_>, open: char, close: char) -> Option<String> {
    let mut text = String::new();
    loop {
        match chars.next()? {
            '\\' => text.push(chars.next()?),
            ch if ch == close => return Some(text),
            ch if ch == open => return None,
            ch => text.push(ch),
        }
    }
}

fn parameter(name: &str, parameters: &Parameters) -> String {
    if let Some(known) = parameters.get(name) {
        return custom_parameter(known);
    }
    match name {
        "int" | "byte" | "short" | "long" | "biginteger" => r"(?:-?\d+)",
        "float" | "double" | "bigdecimal" => r"(?:[-+]?\d*\.?\d+(?:[Ee][-+]?\d+)?)",
        "word" => r"(?:\S+)",
        "string" => r#"(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*')"#,
        _ => LOOSE,
    }
    .to_owned()
}

fn custom_parameter(expressions: &[Option<String>]) -> String {
    let mut readable = Vec::with_capacity(expressions.len());
    for expression in expressions {
        let usable = expression
            .as_deref()
            .map(portable)
            .filter(|text| !text.is_empty() && !text.contains(['^', '$']))
            .filter(|text| text.len() <= MAX_PATTERN_CHARS)
            .filter(|text| compile(text, "", Bounds::Anywhere).is_some());
        let Some(text) = usable else {
            return LOOSE.to_owned();
        };
        readable.push(format!("(?:{text})"));
    }
    if readable.is_empty() {
        return LOOSE.to_owned();
    }
    format!("(?:{})", readable.join("|"))
}

// ── Python format strings ───────────────────────────────────────────────────────────────────

/// The regular expression for a `parse` format; `None` when its braces do not balance.
fn parse_format(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                push_literal(&mut out, '{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                push_literal(&mut out, '}');
            }
            '{' => {
                let mut field = String::new();
                loop {
                    match chars.next()? {
                        '}' => break,
                        '{' => return None,
                        other => field.push(other),
                    }
                }
                let format = field.split_once(':').map_or("", |(_, format)| format);
                out.push_str(&format_field(format));
            }
            _ => push_literal(&mut out, ch),
        }
    }
    Some(out)
}

/// What one field matches, by its format such as `d`, `>5d` or a custom type name.
fn format_field(format: &str) -> String {
    let mut before = format.chars();
    let kind = before.next_back();
    let layout = before.as_str();
    if layout.chars().any(char::is_alphabetic) {
        return LOOSE.to_owned();
    }
    let expression = match kind {
        Some('d') => r"[-+]?(?:0[xX][0-9a-fA-F]+|0[bB][01]+|0[oO][0-7]+|\d+)",
        Some('n') => r"[-+]?\d[\d.,]*",
        Some('f' | 'F' | 'g' | 'G' | 'e' | 'E' | '%') => {
            r"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?%?"
        }
        Some('w') => r"\w+",
        Some('W') => r"\W+",
        Some('l') => r"[A-Za-z]+",
        Some('D') => r"\D+",
        Some('s') => r"\s+",
        Some('S') => r"\S+",
        // No type, only a width or alignment, a date type or a custom one.
        _ => return LOOSE.to_owned(),
    };
    if layout.is_empty() {
        format!("(?:{expression})")
    } else {
        format!("(?: *(?:{expression}) *)")
    }
}

#[cfg(test)]
mod tests {
    use super::{Bounds, Matcher, Parameters, Written};

    fn matches(written: &Written, step: &str) -> bool {
        Matcher::new(written, &Parameters::new())
            .expect("a readable pattern")
            .matches(step)
    }

    fn cucumber(pattern: &str, step: &str) -> bool {
        matches(&Written::Cucumber(pattern.to_owned()), step)
    }

    fn format(pattern: &str, step: &str) -> bool {
        matches(&Written::Parse(pattern.to_owned()), step)
    }

    fn regex(pattern: &str, flags: &str, bounds: Bounds) -> Written {
        Written::Regex {
            text: pattern.to_owned(),
            flags: flags.to_owned(),
            bounds,
        }
    }

    #[test]
    fn cucumber_expressions_match_whole_steps_by_type() {
        assert!(cucumber(
            "the page {string} shows",
            r#"the page "a \" b" shows"#
        ));
        assert!(cucumber("the page {string} shows", "the page 'a' shows"));
        assert!(!cucumber("the page {string} shows", "the page a shows"));
        assert!(cucumber("{int} items", "-3 items"));
        assert!(!cucumber("{int} items", "3.5 items"));
        assert!(!cucumber("{int} items", "3 items left"));
        assert!(cucumber("a price of {float}", "a price of 3.50"));
        assert!(cucumber("a {word} door", "a red door"));
        assert!(!cucumber("a {word} door", "a dark red door"));
        assert!(cucumber("a {} door", "a dark red door"));
        assert!(!cucumber("costs 5.0", "costs 510"));
    }

    #[test]
    fn cucumber_expressions_have_options_alternatives_and_escapes() {
        for step in ["1 cucumber in my belly", "2 cucumbers in my tummy"] {
            assert!(cucumber("{int} cucumber(s) in my belly/tummy", step));
        }
        assert!(!cucumber("in my belly/tummy", "in my belly/tummy"));
        assert!(cucumber(r"open \/admin \(beta)", "open /admin (beta)"));
        assert!(cucumber(r"a \{int}", "a {int}"));
    }

    #[test]
    fn invalid_or_oversized_patterns_are_unread() {
        let long = "a".repeat(5_000);
        for pattern in ["an {int", "an (option", "an ()", "a /b", &long] {
            let written = Written::Cucumber(pattern.to_owned());
            assert!(
                Matcher::new(&written, &Parameters::new()).is_none(),
                "{pattern}"
            );
        }
        for pattern in ["(?=ahead)", "a)(b", &"(".repeat(1_500)] {
            let written = regex(pattern, "", Bounds::Whole);
            assert!(
                Matcher::new(&written, &Parameters::new()).is_none(),
                "{pattern}"
            );
        }
        assert!(Matcher::new(&Written::Unread, &Parameters::new()).is_none());
    }

    #[test]
    fn custom_parameters_use_their_expression_or_match_loosely() {
        let mut parameters = Parameters::new();
        parameters.insert(
            "color".to_owned(),
            vec![Some("red|blue".to_owned()), Some("green".to_owned())],
        );
        parameters.insert("day".to_owned(), vec![None]);
        parameters.insert("ahead".to_owned(), vec![Some("(?=x)x".to_owned())]);
        let matcher = |pattern: &str| {
            Matcher::new(&Written::Cucumber(pattern.to_owned()), &parameters).expect("readable")
        };
        assert!(matcher("a {color} door").matches("a green door"));
        assert!(!matcher("a {color} door").matches("a pink door"));
        assert!(matcher("on {day}").matches("on the first of May"));
        assert!(matcher("on {ahead}").matches("on anything"));
        assert!(matcher("on {undeclared}").matches("on anything"));
    }

    #[test]
    fn regular_expressions_follow_the_bounds_of_their_framework() {
        assert!(matches(&regex("b+", "", Bounds::Anywhere), "a bbb c"));
        assert!(!matches(&regex("b+", "", Bounds::Start), "a bbb c"));
        assert!(matches(&regex("a b+", "", Bounds::Start), "a bbb c"));
        assert!(!matches(&regex("a b+", "", Bounds::Whole), "a bbb c"));
        assert!(matches(&regex(r"a|a b\Z", "", Bounds::Whole), "a b"));
        assert!(matches(
            &regex("^THE page$", "i", Bounds::Anywhere),
            "the page"
        ));
        assert!(matches(
            &regex(r"^open \/(?<page>\w+)$", "", Bounds::Anywhere),
            "open /home"
        ));
        assert!(matches(&regex("a \\s b # why", "x", Bounds::Whole), "a b"));
    }

    #[test]
    fn format_strings_match_by_field_type() {
        assert!(format("there are {count:d} items", "there are 12 items"));
        assert!(format("there are {count:d} items", "There are 12 items"));
        assert!(!format("there are {count:d} items", "there are many items"));
        assert!(format("a {name} door", "a dark red door"));
        assert!(format("a {:w} door", "a red door"));
        assert!(!format("a {:w} door", "a dark red door"));
        assert!(format("costs {price:.2f}", "costs 3.50"));
        assert!(format("costs {price:>8.2f}", "costs    3.50"));
        assert!(format("set {{x}} to {value:Color}", "set {x} to dark red"));
        assert!(format("for {names:Name+}", "for a, b and c"));
        assert!(Matcher::new(&Written::Parse("a {b".to_owned()), &Parameters::new()).is_none());
    }

    #[test]
    fn exact_patterns_match_only_themselves() {
        let written = Written::Exact("a {name}".to_owned());
        assert!(matches(&written, "a {name}"));
        assert!(!matches(&written, "a b"));
    }
}
