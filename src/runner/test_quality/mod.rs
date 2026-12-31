//! Finds tests that cannot fail, with one implementation per language.
//!
//! Each language file locates its tests and classifies what they check from syntax nodes (C and
//! C++ from macros, with comments and strings removed). The rules, their severity and the lookup
//! of asserting helpers are shared and live here.
//!
//! A test gets at most one finding besides skips. It is a `warning` when nothing in the test can
//! fail and `low` when it also makes a real check.
//!
//! [`bdd`] judges the scenarios of Gherkin feature files.

pub(crate) mod bdd;
pub(crate) mod bdd_config;
mod c_family;
mod csharp;
mod go;
mod java;
mod javascript;
mod lexer;
mod python;
mod rust;
mod steps;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use tree_sitter::{Language, Node, Parser, Tree};

use crate::intelligence::gherkin::{self, VerifyTag};
use crate::runner::result::{FamilyFinding, TestsMetrics};

/// Maximum evidence characters kept on one finding.
const MAX_EVIDENCE_CHARS: usize = 160;
/// How many levels of helper-calls-helper are followed.
const MAX_HELPER_DEPTH: usize = 12;

/// A language whose tests are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum TestLang {
    Rust,
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Go,
    C,
    Cpp,
    Java,
    CSharp,
}

impl TestLang {
    /// Languages that can call each other's helpers share a name here.
    fn family(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::Python => "Python",
            Self::JavaScript | Self::TypeScript | Self::Tsx => "JavaScript/TypeScript",
            Self::Go => "Go",
            Self::C | Self::Cpp => "C/C++",
            Self::Java => "Java",
            Self::CSharp => "C#",
        }
    }

    /// Whether `self_referential_source` is implemented for this language.
    fn checks_own_source(self) -> bool {
        matches!(
            self,
            Self::Rust | Self::Python | Self::JavaScript | Self::TypeScript | Self::Tsx
        )
    }
}

/// The language of a source path, by extension.
pub(crate) fn source_lang(path: &str) -> Option<TestLang> {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let extension = name
        .rsplit_once('.')
        .map_or("", |(_, ext)| ext)
        .to_ascii_lowercase();
    Some(match extension.as_str() {
        "rs" => TestLang::Rust,
        "py" => TestLang::Python,
        "js" | "jsx" | "mjs" | "cjs" => TestLang::JavaScript,
        "ts" | "mts" | "cts" => TestLang::TypeScript,
        "tsx" => TestLang::Tsx,
        "go" => TestLang::Go,
        "c" | "h" => TestLang::C,
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => TestLang::Cpp,
        "java" => TestLang::Java,
        "cs" => TestLang::CSharp,
        _ => return None,
    })
}

/// Whether a path is a test file by its directory or name.
pub(crate) fn is_test_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').collect();
    let directory = segments.len() > 1
        && segments[..segments.len() - 1]
            .iter()
            .any(|segment| matches!(*segment, "tests" | "test" | "__tests__"));
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    directory
        || name.starts_with("test_")
        || name.contains("_test.")
        || name.contains(".test.")
        || name.contains(".spec.")
}

/// Whether a path holds test support code: helpers a test may import.
fn is_support_path(path: &str) -> bool {
    const DIRECTORIES: &[&str] = &[
        "e2e",
        "spec",
        "specs",
        "testing",
        "testutil",
        "testutils",
        "test_utils",
        "helpers",
        "support",
        "fixtures",
        "steps",
        "bdd",
        "proof",
    ];
    let lower = path.to_ascii_lowercase();
    let (directory, name) = lower.rsplit_once('/').unwrap_or(("", lower.as_str()));
    is_test_path(path)
        || directory.split('/').any(|part| DIRECTORIES.contains(&part))
        || name.starts_with("conftest.")
        || name.contains("test")
        || name.contains("helper")
}

/// The support files worth reading beside `path` when only that file is checked: same language
/// family, not themselves test files, nearest directory first.
pub(crate) fn helper_paths<'a>(
    path: &str,
    files: impl Iterator<Item = (&'a str, u64)>,
    max_files: usize,
    max_bytes: u64,
) -> BTreeSet<String> {
    let Some(family) = source_lang(path).map(TestLang::family) else {
        return BTreeSet::new();
    };
    let mut candidates: Vec<(usize, &str, u64)> = files
        .filter(|(candidate, _)| {
            let name = candidate.rsplit('/').next().unwrap_or(candidate);
            *candidate != path
                && source_lang(candidate).map(TestLang::family) == Some(family)
                && is_support_path(candidate)
                && !name.starts_with("test_")
                && !name.contains("_test.")
                && !name.contains(".test.")
                && !name.contains(".spec.")
        })
        .map(|(candidate, size)| (common_segments(path, candidate), candidate, size))
        .collect();
    candidates.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(right.1)));
    let mut total = 0_u64;
    candidates
        .into_iter()
        .take(max_files)
        .take_while(|(_, _, size)| {
            total = total.saturating_add(*size);
            total <= max_bytes
        })
        .map(|(_, candidate, _)| candidate.to_owned())
        .collect()
}

/// How many leading path segments two paths share.
fn common_segments(left: &str, right: &str) -> usize {
    left.split('/')
        .zip(right.split('/'))
        .take_while(|(left, right)| left == right)
        .count()
}

/// What one check in a test is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// An explicit check that can fail.
    Real,
    /// A step that fails the test on an error, such as Rust's `unwrap`.
    Implicit,
    /// Always passes.
    AlwaysTrue,
    /// Searches the test's own source for a literal the test itself contains.
    OwnSource,
    /// A promise assertion nothing waits for.
    Unawaited,
}

#[derive(Debug)]
struct Assertion {
    kind: Kind,
    pos: usize,
    line: u32,
    end_line: u32,
    text: String,
}

/// A call that may lead to an asserting helper.
#[derive(Debug)]
struct Call {
    name: String,
    pos: usize,
    /// Whether the call counts as a check when no scanned file defines it.
    asserts_if_unknown: bool,
}

/// Everything in a test or helper body that bears on whether it can fail.
#[derive(Debug, Default)]
struct Checks {
    assertions: Vec<Assertion>,
    calls: Vec<Call>,
    /// Position and line of each plain return.
    returns: Vec<(usize, u32)>,
}

impl Checks {
    fn push(&mut self, kind: Kind, node: Node<'_>, source: &str) {
        self.assertions.push(Assertion {
            kind,
            pos: node.start_byte(),
            line: node_start_line(node),
            end_line: node_end_line(node),
            text: node_text(node, source).to_owned(),
        });
    }

    fn plain_return(&mut self, node: Node<'_>) {
        self.returns
            .push((node.start_byte(), node_start_line(node)));
    }

    /// A check declared outside the body, such as an expected-exception attribute.
    fn declared(&mut self, line: u32) {
        self.assertions.push(Assertion {
            kind: Kind::Real,
            pos: 0,
            line,
            end_line: line,
            text: String::new(),
        });
    }

    fn call(&mut self, name: &str, pos: usize, asserts_if_unknown: bool) {
        self.calls.push(Call {
            name: name.to_owned(),
            pos,
            asserts_if_unknown,
        });
    }
}

#[derive(Debug)]
struct TestCase {
    name: String,
    start_line: u32,
    end_line: u32,
    skipped: bool,
    empty: bool,
    checks: Checks,
}

#[derive(Debug)]
struct Helper {
    name: String,
    checks: Checks,
}

#[derive(Debug)]
struct SkippedMarker {
    line: u32,
    snippet: String,
}

/// What one language file reports about one source file.
#[derive(Debug, Default)]
struct FileScan {
    tests: Vec<TestCase>,
    helpers: Vec<Helper>,
    skipped: Vec<SkippedMarker>,
    skip_ranges: Vec<(u32, u32)>,
}

impl FileScan {
    fn marker(&mut self, line: u32, source: &str) {
        if self.skipped.iter().all(|existing| existing.line != line) {
            let snippet = usize::try_from(line.saturating_sub(1))
                .ok()
                .and_then(|index| source.lines().nth(index))
                .map_or_else(String::new, |text| text.trim().to_owned());
            self.skipped.push(SkippedMarker { line, snippet });
        }
    }

    fn skip_range(&mut self, node: Node<'_>) {
        self.skip_ranges
            .push((node_start_line(node), node_end_line(node)));
    }

    fn is_skipped(&self, test: &TestCase) -> bool {
        test.skipped
            || self
                .skipped
                .iter()
                .any(|marker| marker.line >= test.start_line && marker.line <= test.end_line)
            || self
                .skip_ranges
                .iter()
                .any(|(start, end)| test.start_line >= *start && test.start_line <= *end)
    }
}

/// Names in one scope that hold the test file's own path, open handle or text.
#[derive(Debug, Clone, Default)]
struct OwnNames(HashMap<String, Own>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Own {
    Path,
    Handle,
    Source,
}

impl OwnNames {
    fn assign(&mut self, name: &str, value: Option<Own>) {
        match value {
            Some(own) => {
                self.0.insert(name.to_owned(), own);
            }
            None => {
                self.0.remove(name);
            }
        }
    }

    fn get(&self, name: &str) -> Option<Own> {
        self.0.get(name).copied()
    }
}

// ── Syntax-node helpers ─────────────────────────────────────────────────────────────────────

fn row_line(row: usize) -> u32 {
    u32::try_from(row).unwrap_or(u32::MAX - 1).saturating_add(1)
}

fn node_start_line(node: Node<'_>) -> u32 {
    row_line(node.start_position().row)
}

fn node_end_line(node: Node<'_>) -> u32 {
    row_line(node.end_position().row)
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or("")
}

fn field_text<'a>(node: Node<'_>, source: &'a str, field: &str) -> &'a str {
    node.child_by_field_name(field)
        .map_or("", |child| node_text(child, source))
}

/// Named children without comments.
fn children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| !child.kind().contains("comment"))
        .collect()
}

/// Visit `node` and its named descendants; `enter` says whether to go below a node.
fn visit<'t>(node: Node<'t>, enter: &mut dyn FnMut(Node<'t>) -> bool) {
    if enter(node) {
        for child in children(node) {
            visit(child, enter);
        }
    }
}

/// Whether the nearest enclosing function of `node` is `owner`.
fn belongs_to(node: Node<'_>, owner: Node<'_>, function_kinds: &[&str]) -> bool {
    let mut current = node.parent();
    while let Some(ancestor) = current {
        if ancestor == owner {
            return true;
        }
        if function_kinds.contains(&ancestor.kind()) {
            return false;
        }
        current = ancestor.parent();
    }
    false
}

/// `text` without whitespace.
fn compact(text: &str) -> String {
    text.chars().filter(|ch| !ch.is_whitespace()).collect()
}

/// Whether two operands are the same expression and reading it twice gives the same value.
/// An expression with a call is never "the same": `f() == f()` can be a determinism test.
fn same_operand(left: &str, right: &str) -> bool {
    let left = compact(left);
    !left.is_empty()
        && left == compact(right)
        && !["(", "!", "await", "++", "--"]
            .iter()
            .any(|marker| left.contains(marker))
}

/// Whether a function name says that it checks something: `assert_ok`, `expectVisible`.
fn looks_asserting(name: &str) -> bool {
    starts_with_word(name, &["assert", "expect", "verify", "should"])
}

fn starts_with_word(name: &str, words: &[&str]) -> bool {
    let name = name.trim_start_matches('_');
    words.iter().any(|word| {
        name.get(..word.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(word))
            && name[word.len()..]
                .chars()
                .next()
                .is_none_or(|next| !next.is_ascii_lowercase())
    })
}

/// `literal` resolved against the directory of `own`, in the tree's path form.
fn resolve_beside(own: &str, literal: &str) -> Option<String> {
    let directory = own.rsplit_once('/').map_or("", |(directory, _)| directory);
    let mut parts: Vec<&str> = directory
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    for part in literal.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn language(lang: TestLang) -> Language {
    match lang {
        TestLang::Rust => Language::new(tree_sitter_rust::LANGUAGE),
        TestLang::Python => Language::new(tree_sitter_python::LANGUAGE),
        TestLang::JavaScript => Language::new(tree_sitter_javascript::LANGUAGE),
        TestLang::TypeScript => Language::new(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
        TestLang::Tsx => Language::new(tree_sitter_typescript::LANGUAGE_TSX),
        TestLang::Go => Language::new(tree_sitter_go::LANGUAGE),
        TestLang::C => Language::new(tree_sitter_c::LANGUAGE),
        TestLang::Cpp => Language::new(tree_sitter_cpp::LANGUAGE),
        TestLang::Java => Language::new(tree_sitter_java::LANGUAGE),
        TestLang::CSharp => Language::new(tree_sitter_c_sharp::LANGUAGE),
    }
}

fn parse(lang: TestLang, text: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    parser.set_language(&language(lang)).ok()?;
    parser.parse(text, None)
}

fn scan_file(path: &str, lang: TestLang, text: &str) -> FileScan {
    let mut scan = FileScan::default();
    if matches!(lang, TestLang::C | TestLang::Cpp) {
        c_family::scan(text, &mut scan);
        return scan;
    }
    let Some(tree) = parse(lang, text) else {
        return scan;
    };
    let root = tree.root_node();
    match lang {
        TestLang::Python => python::scan(path, text, root, &mut scan),
        TestLang::Rust => rust::scan(path, text, root, &mut scan),
        TestLang::Go => go::scan(text, root, &mut scan),
        TestLang::JavaScript | TestLang::TypeScript | TestLang::Tsx => {
            javascript::scan(path, text, root, &mut scan);
        }
        TestLang::Java => java::scan(text, root, &mut scan),
        TestLang::CSharp => csharp::scan(text, root, &mut scan),
        TestLang::C | TestLang::Cpp => {}
    }
    scan
}

// ── Asserting helpers ───────────────────────────────────────────────────────────────────────

struct ScannedFile<'a> {
    path: &'a str,
    text: &'a str,
    lang: TestLang,
    scan: FileScan,
}

/// Which functions of the scanned files make a check that can fail, directly or through another
/// helper.
struct HelperIndex<'a> {
    /// Per file: does the function of this name assert?
    local: Vec<HashMap<&'a str, bool>>,
    /// Per language family: support-code functions any test of that family may import.
    shared: HashMap<(&'static str, &'a str), bool>,
}

impl<'a> HelperIndex<'a> {
    fn build(files: &'a [ScannedFile<'a>]) -> Self {
        let mut index = Self {
            local: vec![HashMap::new(); files.len()],
            shared: HashMap::new(),
        };
        // Every name is known before any call is resolved, so the file order does not matter.
        for (file_index, file) in files.iter().enumerate() {
            for helper in &file.scan.helpers {
                let name = helper.name.as_str();
                index.local[file_index].insert(name, false);
                if is_shared(file.path, name) {
                    index.shared.insert((file.lang.family(), name), false);
                }
            }
        }
        for _ in 0..MAX_HELPER_DEPTH {
            let mut changed = false;
            for (file_index, file) in files.iter().enumerate() {
                for helper in &file.scan.helpers {
                    let asserts = helper
                        .checks
                        .assertions
                        .iter()
                        .any(|assertion| assertion.kind == Kind::Real)
                        || helper
                            .checks
                            .calls
                            .iter()
                            .any(|call| index.asserts(file_index, file.lang, call));
                    let name = helper.name.as_str();
                    if !asserts {
                        continue;
                    }
                    changed |= index.local[file_index].insert(name, true) == Some(false);
                    if is_shared(file.path, name) {
                        let key = (file.lang.family(), name);
                        changed |= index.shared.insert(key, true) == Some(false);
                    }
                }
            }
            if !changed {
                break;
            }
        }
        index
    }

    fn asserts(&self, file: usize, lang: TestLang, call: &Call) -> bool {
        let name = call.name.as_str();
        self.local[file]
            .get(name)
            .or_else(|| self.shared.get(&(lang.family(), name)))
            .copied()
            .unwrap_or(call.asserts_if_unknown)
    }
}

/// Whether tests in other files may import this function as a helper.
fn is_shared(path: &str, name: &str) -> bool {
    is_support_path(path) || names_a_check(name)
}

fn names_a_check(name: &str) -> bool {
    looks_asserting(name) || starts_with_word(name, &["check", "require", "ensure", "must"])
}

// ── Rules ───────────────────────────────────────────────────────────────────────────────────

/// Test-quality findings and counters over a set of files.
#[derive(Debug, Default)]
pub(crate) struct Quality {
    pub(crate) findings: Vec<FamilyFinding>,
    pub(crate) metrics: TestsMetrics,
    /// Languages with tests for which `self_referential_source` is not implemented.
    pub(crate) own_source_unchecked: BTreeSet<&'static str>,
}

/// Apply every rule to the tests in `files` (path and text). With `only`, the other files are
/// read for their helpers but not reported.
pub(crate) fn check<'a>(
    files: impl Iterator<Item = (&'a str, &'a str)>,
    only: Option<&str>,
) -> Quality {
    let scanned: Vec<ScannedFile<'a>> = files
        .filter_map(|(path, text)| {
            let lang = source_lang(path)?;
            let mut scan = scan_file(path, lang, text);
            if scan.tests.is_empty() && !is_support_path(path) {
                scan.helpers.retain(|helper| names_a_check(&helper.name));
            }
            Some(ScannedFile {
                path,
                text,
                lang,
                scan,
            })
        })
        .collect();
    let index = HelperIndex::build(&scanned);
    let mut quality = Quality::default();
    for (file_index, file) in scanned.iter().enumerate() {
        if only.is_some_and(|path| path != file.path) {
            continue;
        }
        if !file.scan.tests.is_empty() && !file.lang.checks_own_source() {
            quality.own_source_unchecked.insert(file.lang.family());
        }
        let criteria = Criteria::read(file);
        for marker in &file.scan.skipped {
            let mut finding = skipped_finding(file.path, marker);
            name_ids(&mut finding, criteria.at_line(marker.line));
            quality.findings.push(finding);
        }
        for test in &file.scan.tests {
            quality.metrics.tests_found += 1;
            if file.scan.is_skipped(test) {
                continue;
            }
            let asserts = |call: &Call| index.asserts(file_index, file.lang, call);
            if let Some(mut finding) = judge(file.path, test, &asserts) {
                name_ids(&mut finding, criteria.at_line(test.start_line));
                quality.findings.push(finding);
            }
        }
    }
    count_rules(&quality.findings, &mut quality.metrics);
    quality
}

/// How many tests before a line are searched for the one that holds it.
const MAX_OWNER_SEARCH: usize = 64;

/// The acceptance criteria (`@verify` ids) that the tests of one file prove.
struct Criteria {
    /// Start and end line of each test, sorted.
    tests: Vec<(u32, u32)>,
    /// Lines without any text, sorted.
    blank: Vec<u32>,
    /// Test, as an index into `tests`, to its ids.
    ids: BTreeMap<usize, Vec<String>>,
}

impl Criteria {
    fn read(file: &ScannedFile<'_>) -> Self {
        let mut criteria = Self {
            tests: Vec::new(),
            blank: Vec::new(),
            ids: BTreeMap::new(),
        };
        if file.scan.tests.is_empty() {
            return criteria;
        }
        let tags = gherkin::verify_tags(file.path, file.text);
        if tags.is_empty() {
            return criteria;
        }
        criteria.tests = file
            .scan
            .tests
            .iter()
            .map(|test| (test.start_line, test.end_line))
            .collect();
        criteria.tests.sort_unstable();
        criteria.blank = file
            .text
            .lines()
            .enumerate()
            .filter(|(_, line)| line.trim().is_empty())
            .map(|(row, _)| row_line(row))
            .collect();
        for VerifyTag { id, line } in tags {
            if let Some(test) = criteria.owner(line) {
                let ids = criteria.ids.entry(test).or_default();
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        criteria
    }

    /// The test a line belongs to: the innermost one around it, or the one whose comments and
    /// attributes it is in, which are the lines directly above a test up to a blank one.
    fn owner(&self, line: u32) -> Option<usize> {
        let next = self.tests.partition_point(|(start, _)| *start <= line);
        let around = (0..next)
            .rev()
            .take(MAX_OWNER_SEARCH)
            .find(|index| self.tests[*index].1 >= line);
        around.or_else(|| {
            let (start, _) = self.tests.get(next)?;
            let blank = self.blank.partition_point(|blank| *blank <= line);
            self.blank
                .get(blank)
                .is_none_or(|blank| blank > start)
                .then_some(next)
        })
    }

    fn at_line(&self, line: u32) -> &[String] {
        self.owner(line)
            .and_then(|test| self.ids.get(&test))
            .map_or(&[], Vec::as_slice)
    }
}

/// Say in a finding which acceptance criteria it leaves without proof.
fn name_ids(finding: &mut FamilyFinding, ids: &[String]) {
    if ids.is_empty() {
        return;
    }
    finding.message = format!("{} (@verify: {})", finding.message, ids.join(", "));
    finding.verify_ids = ids.to_vec();
}

fn count_rules(findings: &[FamilyFinding], metrics: &mut TestsMetrics) {
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    for finding in findings {
        *counts.entry(finding.rule.as_str()).or_default() += 1;
    }
    let count = |rule: &str| counts.get(rule).copied().unwrap_or(0);
    metrics.skipped_tests = count("skipped_test");
    metrics.assertion_free_tests = count("assertion_free");
    metrics.empty_tests = count("empty_test");
    metrics.tautological_tests = count("tautological_assertion");
    metrics.self_referential_tests = count("self_referential_source");
    metrics.unawaited_tests = count("unawaited_assertion");
    metrics.silent_return_tests = count("silent_return");
}

fn skipped_finding(path: &str, marker: &SkippedMarker) -> FamilyFinding {
    FamilyFinding {
        rule: "skipped_test".to_owned(),
        severity: "low".to_owned(),
        message: format!(
            "Test is skipped or ignored ({})",
            marker.snippet.chars().take(60).collect::<String>()
        ),
        path: path.to_owned(),
        start_line: marker.line,
        end_line: marker.line,
        evidence: Some(clamp_evidence(&marker.snippet)),
        heuristic: false,
        hint: "Enable the test or delete it with a reason instead of skipping.".to_owned(),
        verify_ids: Vec::new(),
    }
}

/// The one finding a test that is not skipped may get.
fn judge(path: &str, test: &TestCase, asserts: &dyn Fn(&Call) -> bool) -> Option<FamilyFinding> {
    let name = &test.name;
    let whole_test = |rule: &str, message: String, hint: String| FamilyFinding {
        rule: rule.to_owned(),
        severity: "warning".to_owned(),
        message,
        path: path.to_owned(),
        start_line: test.start_line,
        end_line: test.end_line,
        evidence: Some(clamp_evidence(&format!(
            "{name}: {} lines",
            test.end_line.saturating_sub(test.start_line) + 1
        ))),
        heuristic: false,
        hint,
        verify_ids: Vec::new(),
    };
    let checks = &test.checks;
    let of_kind = |kind: Kind| {
        checks
            .assertions
            .iter()
            .filter(move |assertion| assertion.kind == kind)
            .map(|assertion| assertion.pos)
    };
    let explicit: Vec<usize> = of_kind(Kind::Real)
        .chain(
            checks
                .calls
                .iter()
                .filter(|call| asserts(call))
                .map(|call| call.pos),
        )
        .collect();
    let implicit: Vec<usize> = of_kind(Kind::Implicit).collect();
    if test.empty && explicit.is_empty() {
        return Some(whole_test(
            "empty_test",
            format!("Test `{name}` has no code, so it always passes"),
            format!("Write `{name}` or delete it."),
        ));
    }
    let can_fail = !explicit.is_empty() || !implicit.is_empty();
    let vacuous = checks
        .assertions
        .iter()
        .filter(|assertion| !matches!(assertion.kind, Kind::Real | Kind::Implicit))
        .min_by_key(|assertion| assertion.pos);
    if let Some(assertion) = vacuous {
        return Some(vacuous_finding(path, name, assertion, can_fail));
    }
    if !can_fail {
        return Some(whole_test(
            "assertion_free",
            format!("Test function `{name}` makes no assertion"),
            format!("Add an assertion to `{name}` so the test can fail."),
        ));
    }
    let first_check = explicit.iter().min().copied().unwrap_or(usize::MAX);
    let (_, line) = checks.returns.iter().find(|(pos, _)| {
        *pos < first_check && explicit.iter().chain(&implicit).any(|check| check > pos)
    })?;
    Some(FamilyFinding {
        rule: "silent_return".to_owned(),
        severity: "low".to_owned(),
        message: format!("Test `{name}` can return before its first assertion and still pass"),
        path: path.to_owned(),
        start_line: *line,
        end_line: *line,
        evidence: None,
        heuristic: true,
        hint: "Fail or mark the test as skipped when its precondition is missing.".to_owned(),
        verify_ids: Vec::new(),
    })
}

fn vacuous_finding(path: &str, name: &str, assertion: &Assertion, can_fail: bool) -> FamilyFinding {
    let (rule, message, hint) = match assertion.kind {
        Kind::OwnSource => (
            "self_referential_source",
            format!("Test `{name}` searches its own source for text the assertion itself contains"),
            "Check the behaviour, or read the file that is meant to contain the text.",
        ),
        Kind::Unawaited => (
            "unawaited_assertion",
            format!("Test `{name}` does not wait for a promise assertion"),
            "Await or return the assertion so that its failure reaches the test.",
        ),
        Kind::AlwaysTrue | Kind::Real | Kind::Implicit => (
            "tautological_assertion",
            format!("Test `{name}` has an assertion that is always true"),
            "Compare a value the code under test produced with the expected result.",
        ),
    };
    FamilyFinding {
        rule: rule.to_owned(),
        severity: if can_fail { "low" } else { "warning" }.to_owned(),
        message,
        path: path.to_owned(),
        start_line: assertion.line,
        end_line: assertion.end_line,
        evidence: Some(clamp_evidence(&assertion.text)),
        heuristic: assertion.kind == Kind::Unawaited,
        hint: hint.to_owned(),
        verify_ids: Vec::new(),
    }
}

/// Bound the evidence text of one finding.
pub(crate) fn clamp_evidence(text: &str) -> String {
    text.chars().take(MAX_EVIDENCE_CHARS).collect()
}
