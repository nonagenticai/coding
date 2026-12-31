//! Text helpers for code the parsers leave as raw tokens: Rust macro arguments and C/C++ macros.

use std::ops::Range;

/// Which comment and literal syntax [`blank`] follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Syntax {
    Rust,
    C,
}

/// Replace comments and the contents of string and character literals with spaces.
///
/// The result has the same length and the same line breaks, so an offset into it is an offset
/// into `text`. Quote characters are kept.
pub(super) fn blank(text: &str, syntax: Syntax) -> String {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let mut at = 0;
    while at < bytes.len() {
        let end = match bytes[at] {
            b'/' if bytes.get(at + 1) == Some(&b'/') => {
                let end = find_from(bytes, at, b"\n").unwrap_or(bytes.len());
                erase(&mut out, at..end);
                end
            }
            b'/' if bytes.get(at + 1) == Some(&b'*') => {
                let end = block_comment_end(bytes, at, syntax);
                erase(&mut out, at..end);
                end
            }
            b'"' => {
                let (content, end) = string_bounds(bytes, at, syntax);
                erase(&mut out, content);
                end
            }
            b'\'' => match char_literal_end(text, at, syntax) {
                Some(end) => {
                    erase(&mut out, at + 1..end - 1);
                    end
                }
                None => at + 1,
            },
            _ => at + 1,
        };
        at = end;
    }
    String::from_utf8(out).unwrap_or_else(|_| " ".repeat(text.len()))
}

fn erase(out: &mut [u8], range: Range<usize>) {
    for byte in out.get_mut(range).into_iter().flatten() {
        if *byte != b'\n' {
            *byte = b' ';
        }
    }
}

fn find_from(bytes: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    bytes
        .get(start..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| start + offset)
}

fn block_comment_end(bytes: &[u8], start: usize, syntax: Syntax) -> usize {
    let mut depth = 1_u32;
    let mut at = start + 2;
    while at < bytes.len() {
        if bytes[at..].starts_with(b"*/") {
            depth -= 1;
            at += 2;
            if depth == 0 {
                return at;
            }
        } else if syntax == Syntax::Rust && bytes[at..].starts_with(b"/*") {
            depth += 1;
            at += 2;
        } else {
            at += 1;
        }
    }
    bytes.len()
}

/// The content range and the end offset of the string literal whose opening quote is at `quote`.
fn string_bounds(bytes: &[u8], quote: usize, syntax: Syntax) -> (Range<usize>, usize) {
    let closing = match syntax {
        Syntax::Rust => {
            let hashes = bytes[..quote]
                .iter()
                .rev()
                .take_while(|byte| **byte == b'#')
                .count();
            let raw = quote
                .checked_sub(hashes + 1)
                .is_some_and(|index| bytes[index] == b'r');
            raw.then(|| {
                let mut closing = vec![b'"'];
                closing.resize(hashes + 1, b'#');
                closing
            })
        }
        Syntax::C => is_raw_prefix(&bytes[..quote])
            .then(|| find_from(bytes, quote, b"("))
            .flatten()
            .map(|open| {
                let mut closing = vec![b')'];
                closing.extend_from_slice(&bytes[quote + 1..open]);
                closing.push(b'"');
                closing
            }),
    };
    if let Some(closing) = closing {
        let content_end = find_from(bytes, quote + 1, &closing).unwrap_or(bytes.len());
        let end = (content_end + closing.len()).min(bytes.len());
        return (quote + 1..content_end, end);
    }
    let mut at = quote + 1;
    while at < bytes.len() && bytes[at] != b'"' {
        at += if bytes[at] == b'\\' { 2 } else { 1 };
    }
    let content_end = at.min(bytes.len());
    (quote + 1..content_end, (content_end + 1).min(bytes.len()))
}

/// Whether the word right before a C++ quote makes it a raw string. `PRIxPTR"\n"` is a macro
/// beside a plain string.
fn is_raw_prefix(before: &[u8]) -> bool {
    let word = before
        .iter()
        .rposition(|byte| !byte.is_ascii_alphanumeric() && *byte != b'_')
        .map_or(0, |index| index + 1);
    matches!(&before[word..], b"R" | b"LR" | b"uR" | b"UR" | b"u8R")
}

/// The end of the character literal at `quote`, or `None` for a Rust lifetime or a C++ digit
/// separator.
fn char_literal_end(text: &str, quote: usize, syntax: Syntax) -> Option<usize> {
    let bytes = text.as_bytes();
    let first = text.get(quote + 1..)?.chars().next()?;
    if first == '\\' {
        return find_from(bytes, quote + 3, b"'").map(|end| end + 1);
    }
    let after = quote + 1 + first.len_utf8();
    if bytes.get(after) == Some(&b'\'') {
        return Some(after + 1);
    }
    let separator = quote > 0 && bytes[quote - 1].is_ascii_hexdigit() && first.is_ascii_hexdigit();
    if syntax == Syntax::Rust || separator {
        return None;
    }
    let line_end = find_from(bytes, quote, b"\n").unwrap_or(bytes.len());
    find_from(bytes, after, b"'")
        .filter(|end| *end < line_end)
        .map(|end| end + 1)
}

/// The offset of the bracket that closes the one at `open` in blanked text.
pub(super) fn matching(blanked: &str, open: usize) -> Option<usize> {
    let mut depth = 0_u32;
    for (offset, byte) in blanked.bytes().enumerate().skip(open) {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(offset);
                }
            }
            _ => {}
        }
    }
    None
}

/// The macro or call arguments in `text`, trimmed, split at the commas outside any bracket.
pub(super) fn split_args<'a>(text: &'a str, blanked: &str) -> Vec<&'a str> {
    let mut args = Vec::new();
    let mut depth = 0_i32;
    let mut start = 0;
    for (offset, byte) in blanked.bytes().enumerate() {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                args.push(text.get(start..offset).unwrap_or("").trim());
                start = offset + 1;
            }
            _ => {}
        }
    }
    let last = text.get(start..).unwrap_or("").trim();
    if !last.is_empty() {
        args.push(last);
    }
    args
}

/// Both sides of `left == right`, when that is the whole expression.
pub(super) fn equality_sides(text: &str, syntax: Syntax) -> Option<(&str, &str)> {
    let blanked = blank(text, syntax);
    let bytes = blanked.as_bytes();
    let mut depth = 0_i32;
    let mut split = None;
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth != 0 => {}
            b'&' | b'|' if bytes.get(at + 1) == Some(&bytes[at]) => return None,
            b'!' | b'<' | b'>' if bytes.get(at + 1) == Some(&b'=') => return None,
            b'=' if bytes.get(at + 1) == Some(&b'=') => {
                if split.is_some() {
                    return None;
                }
                split = Some(at);
                at += 1;
            }
            _ => {}
        }
        at += 1;
    }
    let split = split?;
    Some((text.get(..split)?.trim(), text.get(split + 2..)?.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_and_literals_are_blanked_in_place() {
        let source = "a(\"x // y\", 'z'); // assert!(b)\n/* c /* d */ e */ f::<'a>()";
        let blanked = blank(source, Syntax::Rust);
        assert_eq!(blanked.len(), source.len());
        assert_eq!(blanked.lines().count(), 2);
        assert!(!blanked.contains("assert"));
        assert!(!blanked.contains('e'));
        assert!(blanked.ends_with("f::<'a>()"));
        let raw = blank("r#\"a \" b\"# + c", Syntax::Rust);
        assert!(raw.ends_with("\"# + c") && !raw.contains('b'), "{raw}");
        let cpp = blank("R\"x(a)\" b)x\" + 1'000 + 'c'", Syntax::C);
        assert!(cpp.ends_with("+ 1'000 + ' '"), "{cpp}");
        let format = blank("printf(\"%\" PRIxPTR\"(x\", p); REQUIRE(p);", Syntax::C);
        assert!(format.ends_with(", p); REQUIRE(p);"), "{format}");
    }

    #[test]
    fn arguments_split_outside_brackets_and_strings() {
        let text = "f(a, b), \"c, d\", [e, g]";
        assert_eq!(
            split_args(text, &blank(text, Syntax::Rust)),
            vec!["f(a, b)", "\"c, d\"", "[e, g]"]
        );
        assert_eq!(
            equality_sides("a.b == a.b", Syntax::C),
            Some(("a.b", "a.b"))
        );
        assert_eq!(equality_sides("a == b && c == c", Syntax::C), None);
        assert_eq!(equality_sides("a != b", Syntax::C), None);
    }
}
