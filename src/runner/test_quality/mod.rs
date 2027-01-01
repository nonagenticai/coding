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
mod bdd_unread;
mod c_family;
mod csharp;
mod go;
mod java;
mod javascript;
mod lexer;
mod python;
mod rust;
mod steps;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::{Language, Node, Parser, Tree};

use crate::intelligence::verify_tags;
use crate::runner::result::{FamilyFinding, TestsMetrics};

/// Maximum evidence characters kept on one finding.
const MAX_EVIDENCE_CHARS: usize = 160;
/// How many levels of helper-calls-helper are followed.
const MAX_HELPER_DEPTH: usize = 12;
/// Nested expressions deeper than this are not looked into: the classifiers recurse.
const MAX_EXPRESSION_DEPTH: usize = 100;
/// Most support files read beside the one file of [`check_one`].
const MAX_HELPER_FILES: usize = 200;
/// The most files whose functions one file is taken to import, directly and through others.
const MAX_IMPORTED_FILES: usize = 200;
/// The most text of its checks that is kept for one function, in bytes.
const MAX_CHECK_TEXT: usize = 1024 * 1024;
/// Most bytes of support files read beside the one file of [`check_one`].
const MAX_HELPER_BYTES: u64 = 4 * 1024 * 1024;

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

    /// Whether a file sees what the other files in its directory define, without an import.
    fn sees_its_package(self) -> bool {
        matches!(self, Self::Go | Self::Java | Self::CSharp)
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

/// The files to read beside one file whose tests are judged.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct HelperPlan {
    pub(crate) paths: BTreeSet<String>,
    /// Whether a cap left out a file that may define a helper.
    pub(crate) cut: bool,
}

/// Plan the files that may define what the tests in `path` call: the files it imports first, then
/// the support files that are not test files themselves, nearest directory first. `files` lists the
/// tree's paths and sizes.
pub(crate) fn plan_helpers<'a>(
    path: &str,
    text: &str,
    files: impl Iterator<Item = (&'a str, u64)>,
) -> HelperPlan {
    let Some(lang) = source_lang(path) else {
        return HelperPlan::default();
    };
    let imports = scan_file(path, lang, text).imports;
    let mut candidates: Vec<(bool, usize, &str, u64)> = files
        .filter(|(candidate, _)| {
            *candidate != path
                && source_lang(candidate).map(TestLang::family) == Some(lang.family())
        })
        .filter_map(|(candidate, size)| {
            let imported = lang.sees_its_package() && directory(candidate) == directory(path)
                || imports.iter().any(|import| import.is_file(candidate));
            let name = candidate.rsplit('/').next().unwrap_or(candidate);
            let support = is_support_path(candidate) && !is_test_name(name);
            (imported || support)
                .then(|| (!imported, common_segments(path, candidate), candidate, size))
        })
        .collect();
    candidates.sort_by(|left, right| (left.0, right.1, left.2).cmp(&(right.0, left.1, right.2)));
    let mut plan = HelperPlan::default();
    let mut total = 0_u64;
    for (_, _, candidate, size) in candidates {
        let with = total.saturating_add(size);
        if plan.paths.len() >= MAX_HELPER_FILES || with > MAX_HELPER_BYTES {
            plan.cut = true;
            continue;
        }
        total = with;
        plan.paths.insert(candidate.to_owned());
    }
    plan
}

/// A file of this repository that a source file imports.
#[derive(Debug)]
struct Import {
    /// Its path without extension, or the end of that path.
    stem: String,
    /// Whether `stem` is the whole path.
    whole: bool,
    /// The import statement, which names what it brings into scope.
    clause: String,
}

impl Import {
    fn is_file(&self, path: &str) -> bool {
        let stem = path_stem(path);
        stem == self.stem
            || !self.whole
                && stem
                    .strip_suffix(self.stem.as_str())
                    .is_some_and(|before| before.ends_with('/'))
    }

    /// Whether the statement brings `name` into scope.
    fn brings(&self, name: &str) -> bool {
        self.clause.contains('*')
            || self
                .clause
                .split(|ch: char| !ch.is_alphanumeric() && ch != '_' && ch != '$')
                .any(|word| word == name)
    }
}

fn directory(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

/// A path without its extension; a file that stands for its directory gives the directory.
fn path_stem(path: &str) -> &str {
    let stem = match path.rsplit_once('.') {
        Some((stem, extension)) if !extension.contains('/') => stem,
        _ => path,
    };
    ["/index", "/mod", "/__init__"]
        .iter()
        .find_map(|name| stem.strip_suffix(name))
        .unwrap_or(stem)
}

/// Whether a file is named after the tests in it, so that no other file takes helpers from it.
fn is_test_name(name: &str) -> bool {
    name.starts_with("test_")
        || ["_test.", ".test.", ".spec."]
            .iter()
            .any(|part| name.contains(part))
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
    /// Nothing uses its value.
    discarded: bool,
}

/// A call that may lead to an asserting helper.
#[derive(Debug)]
struct Call {
    name: String,
    pos: usize,
    /// Whether the call counts as a check when no scanned file defines it.
    asserts_if_unknown: bool,
    target: Target,
}

/// What a [`Call`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Function,
    /// A method of a value whose type is not known, so that a function of the same name in an
    /// unrelated file says nothing about it.
    Member,
    /// A method of the browser driver, which checks nothing.
    Driver,
    /// A value passed to another function. When it is itself a function, the code of that other
    /// function says whether it is called.
    Argument,
}

impl Call {
    fn is_member(&self) -> bool {
        matches!(self.target, Target::Member | Target::Driver)
    }
}

/// Everything in a test or helper body that bears on whether it can fail.
#[derive(Debug, Default)]
struct Checks {
    assertions: Vec<Assertion>,
    calls: Vec<Call>,
    /// Position and line of each plain return.
    returns: Vec<(usize, u32)>,
    /// How much text `assertions` holds.
    kept: usize,
    /// It can also fail in a way of which it is not known whether that is a check.
    undecided: bool,
}

impl Checks {
    fn push(&mut self, kind: Kind, node: Node<'_>, source: &str) {
        // In a chain such as `a.unwrap().b().unwrap()` each check holds the ones before it.
        let mut text = node_text(node, source);
        if self.kept.saturating_add(text.len()) > MAX_CHECK_TEXT {
            text = &text[..text.floor_char_boundary(MAX_EVIDENCE_CHARS)];
        }
        self.kept = self.kept.saturating_add(text.len());
        self.assertions.push(Assertion {
            kind,
            pos: node.start_byte(),
            line: node_start_line(node),
            end_line: node_end_line(node),
            text: text.to_owned(),
            discarded: steps::is_discarded(node),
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
            discarded: true,
        });
    }

    fn call(&mut self, name: &str, pos: usize, asserts_if_unknown: bool) {
        self.record(name, pos, asserts_if_unknown, Target::Function);
    }

    fn member(&mut self, name: &str, pos: usize, asserts_if_unknown: bool) {
        self.record(name, pos, asserts_if_unknown, Target::Member);
    }

    fn argument(&mut self, name: &str, pos: usize) {
        self.record(name, pos, false, Target::Argument);
    }

    fn record(&mut self, name: &str, pos: usize, asserts_if_unknown: bool, target: Target) {
        self.calls.push(Call {
            name: name.to_owned(),
            pos,
            asserts_if_unknown,
            target,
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

/// A failure that is kept for the end of the run: `failures.append(message)`, `failed += 1`.
static RECORDS_FAILURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b\w*(?:fail|error)\w*(?:\(\))?\s*(?:\.\s*(?:append|push|add|insert)\b|\+=|\+\+)",
    )
    .expect("recorded failure")
});

/// A function that is not a test. One that does nothing but fail is a stub or a fake, not a check.
/// One whose name says that it checks may record the failure instead of raising it.
fn helper_from(name: &str, body: Node<'_>, source: &str, mut checks: Checks) -> Helper {
    if names_a_check(name)
        && let Some(record) = RECORDS_FAILURE.find(node_text(body, source))
    {
        let position = body.start_byte() + record.start();
        checks.assertions.push(Assertion {
            kind: Kind::Real,
            pos: position,
            line: node_start_line(body),
            end_line: node_end_line(body),
            text: record.as_str().to_owned(),
            discarded: true,
        });
    }
    let statements = children(body);
    let only_fails = matches!(statements[..], [only] if fails_outright(node_text(only, source)));
    Helper {
        name: name.to_owned(),
        checks: if only_fails {
            Checks::default()
        } else {
            checks
        },
    }
}

/// Whether a statement or macro fails without comparing anything.
fn fails_outright(text: &str) -> bool {
    [
        "throw",
        "raise",
        "panic!",
        "unreachable!",
        "todo!",
        "unimplemented!",
    ]
    .iter()
    .any(|word| {
        text.strip_prefix(word)
            .is_some_and(|rest| !rest.starts_with(|ch: char| ch.is_alphanumeric()))
    })
}

#[derive(Debug)]
struct SkippedMarker {
    line: u32,
    snippet: String,
    /// The test still runs when the condition does not hold, so it is judged as well.
    conditional: bool,
}

/// A function `pytest-bdd` binds to a scenario. It is not judged itself: its feature file is.
#[derive(Debug)]
struct ScenarioFunction {
    line: u32,
    /// The feature file as the source names it.
    feature: Option<String>,
}

/// What one language file reports about one source file.
#[derive(Debug, Default)]
struct FileScan {
    tests: Vec<TestCase>,
    helpers: Vec<Helper>,
    skipped: Vec<SkippedMarker>,
    skip_ranges: Vec<(u32, u32)>,
    imports: Vec<Import>,
    criteria: Criteria,
    scenarios: Vec<ScenarioFunction>,
}

impl FileScan {
    fn import(&mut self, stem: String, whole: bool, clause: &str) {
        self.imports.push(Import {
            stem,
            whole,
            clause: clause.to_owned(),
        });
    }

    fn marker(&mut self, line: u32, source: &str) {
        self.skip(line, source, false);
    }

    fn skip(&mut self, line: u32, source: &str, conditional: bool) {
        if self.skipped.iter().all(|existing| existing.line != line) {
            let snippet = usize::try_from(line.saturating_sub(1))
                .ok()
                .and_then(|index| source.lines().nth(index))
                .map_or_else(String::new, |text| text.trim().to_owned());
            self.skipped.push(SkippedMarker {
                line,
                snippet,
                conditional,
            });
        }
    }

    fn skip_range(&mut self, node: Node<'_>) {
        self.skip_ranges
            .push((node_start_line(node), node_end_line(node)));
    }

    fn is_skipped(&self, test: &TestCase) -> bool {
        test.skipped
            || self.skipped.iter().any(|marker| {
                !marker.conditional
                    && marker.line >= test.start_line
                    && marker.line <= test.end_line
            })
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
    /// What a component test's `render(...)` returned; its queries throw.
    Rendered,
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

/// Visit `node` and its named descendants in source order; `enter` says whether to go below a
/// node. It keeps its own stack, because generated code can nest thousands of levels.
fn visit<'t>(node: Node<'t>, enter: &mut dyn FnMut(Node<'t>) -> bool) {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        if enter(node) {
            pending.extend(children(node).into_iter().rev());
        }
    }
}

/// As [`visit`], for the body of a function: `enter` is also told whether the node belongs to that
/// function itself and not to one inside it. Asking a node for its parent instead searches the
/// tree from the root each time.
fn visit_own<'t>(
    body: Node<'t>,
    function_kinds: &[&str],
    enter: &mut dyn FnMut(Node<'t>, bool) -> bool,
) {
    let mut pending = vec![(body, true)];
    while let Some((node, own)) = pending.pop() {
        if enter(node, own) {
            let own = own && !function_kinds.contains(&node.kind());
            pending.extend(children(node).into_iter().rev().map(|child| (child, own)));
        }
    }
}

/// Whether an expression nests deeper than the recursive classifiers may follow.
fn too_deep(node: Node<'_>) -> bool {
    let mut pending = vec![(node, 0)];
    while let Some((node, depth)) = pending.pop() {
        if depth > MAX_EXPRESSION_DEPTH {
            return true;
        }
        pending.extend(children(node).into_iter().map(|child| (child, depth + 1)));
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
    lang: TestLang,
    scan: FileScan,
}

impl<'a> ScannedFile<'a> {
    /// The tests that are functions, which another test may call. In the other languages the name
    /// of a test is only a label.
    fn callable_tests(&'a self) -> impl Iterator<Item = (&'a str, &'a Checks)> {
        let are_functions = matches!(
            self.lang,
            TestLang::Rust | TestLang::Python | TestLang::Go | TestLang::Java | TestLang::CSharp
        );
        let tests = self.scan.tests.iter().filter(move |_| are_functions);
        tests.map(|test| (test.name.as_str(), &test.checks))
    }
}

/// What is known about a function.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Verdict {
    /// It makes a check that can fail, directly or through another function.
    asserts: bool,
    /// It may make a check: it calls something whose definition was not read, or see
    /// [`Checks::undecided`].
    open: bool,
}

impl Verdict {
    fn or(self, other: Self) -> Self {
        Self {
            asserts: self.asserts || other.asserts,
            open: self.open || other.open,
        }
    }
}

/// Which functions of the scanned files make a check that can fail, directly or through another
/// helper.
struct HelperIndex<'a> {
    /// Per file: what the function of this name does.
    local: Vec<HashMap<&'a str, Verdict>>,
    /// Per file: the scanned files it imports.
    imported: Vec<Vec<usize>>,
    /// The files that import more than [`MAX_IMPORTED_FILES`].
    imports_cut: BTreeSet<usize>,
    /// Per file: its imports of files that exist but were not read.
    unread: Vec<Vec<&'a Import>>,
    /// Per directory, for languages where files of a package see each other.
    package: HashMap<(&'a str, &'a str), Verdict>,
    /// Per language family: support-code functions any test of that family may import.
    shared: HashMap<(&'static str, &'a str), Verdict>,
    /// Whether files are missing, so that a call that is not resolved may be a check.
    partial: bool,
    /// The language families of which support files are missing.
    cut: BTreeSet<&'static str>,
}

impl<'a> HelperIndex<'a> {
    fn build(
        files: &'a [ScannedFile<'a>],
        unread: &[&str],
        partial: bool,
        cut: BTreeSet<&'static str>,
    ) -> Self {
        let (imported, imports_cut) = imported_files(files);
        let mut index = Self {
            local: vec![HashMap::new(); files.len()],
            imported,
            imports_cut,
            unread: unread_imports(files, unread),
            package: HashMap::new(),
            shared: HashMap::new(),
            partial,
            cut,
        };
        // Every name is known before any call is resolved, so the file order does not matter.
        for (file_index, file) in files.iter().enumerate() {
            for helper in &file.scan.helpers {
                index.record(file_index, file, &helper.name, Verdict::default());
            }
            for (name, _) in file.callable_tests() {
                index.record(file_index, file, name, Verdict::default());
            }
        }
        for _ in 0..MAX_HELPER_DEPTH {
            let mut changed = false;
            for (file_index, file) in files.iter().enumerate() {
                let helpers = file.scan.helpers.iter();
                let functions = helpers.map(|helper| (helper.name.as_str(), &helper.checks));
                for (name, checks) in functions.chain(file.callable_tests()) {
                    let own = Verdict {
                        asserts: asserts_itself(file, name, checks),
                        open: checks.undecided,
                    };
                    let verdict = checks
                        .calls
                        .iter()
                        .map(|call| index.verdict(file_index, file, call))
                        .fold(own, Verdict::or);
                    changed |= index.record(file_index, file, name, verdict);
                }
            }
            if !changed {
                break;
            }
        }
        index
    }

    /// Add what is known about a function; whether that is news.
    fn record(
        &mut self,
        file_index: usize,
        file: &ScannedFile<'a>,
        name: &'a str,
        verdict: Verdict,
    ) -> bool {
        let mut changed = false;
        let mut merge = |known: &mut Verdict| {
            let merged = known.or(verdict);
            changed |= merged != *known;
            *known = merged;
        };
        merge(self.local[file_index].entry(name).or_default());
        if file.lang.sees_its_package() {
            let key = (directory(file.path), name);
            merge(self.package.entry(key).or_default());
        }
        if is_shared(file.path, name) {
            let key = (file.lang.family(), name);
            merge(self.shared.entry(key).or_default());
        }
        changed
    }

    /// The definition a call most likely reaches: in the same file, in an imported one or in the
    /// same package. A plain call, or a method whose name says that it checks, may also reach any
    /// support file.
    fn verdict(&self, file_index: usize, file: &ScannedFile<'_>, call: &Call) -> Verdict {
        let name = call.name.as_str();
        let imported = || {
            self.imported[file_index]
                .iter()
                .filter_map(|index| self.local[*index].get(name).copied())
                .reduce(Verdict::or)
        };
        let package = || {
            self.package
                .get(&(directory(file.path), name))
                .filter(|_| file.lang.sees_its_package())
                .copied()
        };
        let shared = || {
            self.shared
                .get(&(file.lang.family(), name))
                .filter(|_| !call.is_member() || names_a_check(name))
                .copied()
        };
        self.local[file_index]
            .get(name)
            .copied()
            .or_else(imported)
            .or_else(package)
            .or_else(shared)
            .unwrap_or_else(|| Verdict {
                asserts: call.asserts_if_unknown,
                open: call.target != Target::Driver
                    && (self.imports_cut.contains(&file_index)
                        || self.partial
                            && (call.target != Target::Argument
                                && self.cut.contains(file.lang.family())
                                || names_a_check(name)
                                || self.unread[file_index]
                                    .iter()
                                    .any(|import| call.is_member() || import.brings(name)))),
            })
    }
}

/// Whether a function checks something itself. In production code a plain failure is an error
/// path, not a check, unless the name says otherwise.
fn asserts_itself(file: &ScannedFile<'_>, name: &str, checks: &Checks) -> bool {
    let failure_counts = !file.scan.tests.is_empty() || is_shared(file.path, name);
    checks.assertions.iter().any(|assertion| {
        assertion.kind == Kind::Real && (failure_counts || !fails_outright(&assertion.text))
    })
}

/// The position of each path in `paths`, by the last part of its stem.
fn by_name<'p>(paths: impl Iterator<Item = &'p str>) -> HashMap<&'p str, Vec<usize>> {
    let mut names: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, path) in paths.enumerate() {
        let stem = path_stem(path);
        let name = stem.rsplit('/').next().unwrap_or(stem);
        names.entry(name).or_default().push(index);
    }
    names
}

fn named<'n>(names: &'n HashMap<&str, Vec<usize>>, import: &Import) -> &'n [usize] {
    let name = import.stem.rsplit('/').next().unwrap_or("");
    names.get(name).map_or(&[], Vec::as_slice)
}

/// For each file the files it imports, with those that imported support files import in turn,
/// the nearest first and at most [`MAX_IMPORTED_FILES`]. Also the files that import more.
fn imported_files(files: &[ScannedFile<'_>]) -> (Vec<Vec<usize>>, BTreeSet<usize>) {
    let names = by_name(files.iter().map(|file| file.path));
    let direct: Vec<Vec<usize>> = files
        .iter()
        .enumerate()
        .map(|(own, file)| {
            let found: BTreeSet<usize> = file
                .scan
                .imports
                .iter()
                .flat_map(|import| {
                    named(&names, import)
                        .iter()
                        .copied()
                        .filter(move |index| import.is_file(files[*index].path))
                })
                .filter(|index| *index != own && files[*index].lang.family() == file.lang.family())
                .collect();
            found.into_iter().collect()
        })
        .collect();
    let support: Vec<bool> = files
        .iter()
        .map(|file| is_support_path(file.path))
        .collect();
    let mut cut = BTreeSet::new();
    let imported = direct
        .iter()
        .enumerate()
        .map(|(own, first)| {
            let mut reached: Vec<usize> = Vec::new();
            let mut seen = HashSet::from([own]);
            let mut pending: VecDeque<&[usize]> = VecDeque::from([first.as_slice()]);
            while let Some(next) = pending.pop_front() {
                for index in next.iter().copied() {
                    if !seen.insert(index) {
                        continue;
                    }
                    if reached.len() == MAX_IMPORTED_FILES {
                        cut.insert(own);
                        return reached;
                    }
                    reached.push(index);
                    if support[index] {
                        pending.push_back(&direct[index]);
                    }
                }
            }
            reached
        })
        .collect();
    (imported, cut)
}

fn unread_imports<'a>(files: &'a [ScannedFile<'a>], unread: &[&str]) -> Vec<Vec<&'a Import>> {
    let names = by_name(unread.iter().copied());
    files
        .iter()
        .map(|file| {
            let imports = file.scan.imports.iter();
            imports
                .filter(|import| {
                    named(&names, import)
                        .iter()
                        .any(|index| import.is_file(unread[*index]))
                })
                .collect()
        })
        .collect()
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
    /// Tests in which no assertion was found, but which call something that may be one and whose
    /// definition was not read.
    pub(crate) undecided: Vec<FamilyFinding>,
    /// Path, line and feature file of the functions `pytest-bdd` binds to a scenario.
    pub(crate) scenario_functions: Vec<(String, u32, Option<String>)>,
}

/// Why the family reads a file. When a limit cuts a tree off, the first group is read first. Files
/// of another kind that define tests belong to [`ReadGroup::Tests`], and what they need to
/// [`ReadGroup::Support`]; [`read_group`] is the one place that decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ReadGroup {
    /// Files that hold tests.
    Tests,
    /// Files in test directories that tests take their helpers from.
    Support,
    /// Other source, which may define a helper and is checked for a mapped test.
    Other,
}

impl ReadGroup {
    pub(crate) const ALL: [Self; 3] = [Self::Tests, Self::Support, Self::Other];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Tests => "files with tests",
            Self::Support => "test support files",
            Self::Other => "other source files",
        }
    }
}

/// How each language writes a test, to find the tests outside test directories.
static HOLDS_TESTS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?m)#\[(?:\w+::)*test\b|#\[(?:cfg\(test|rstest|test_case)|\bproptest!",
        r"|^\s*(?:import|from)\s+(?:pytest|unittest)\b",
        r"|^\s*(?:describe|it|test)(?:\.\w+)*\(",
        r"|@(?:Test|ParameterizedTest|RepeatedTest|Property)\b",
        r"|\[(?:Fact|Theory|Test|TestCase|TestMethod)\b",
        r"|^\s*(?:TYPED_TEST|TEST|SCENARIO|BOOST_AUTO_TEST_CASE)\w*\s*\(",
    ))
    .expect("test forms")
});

/// The group of a file, or `None` for one the family does not read. `text` is only asked for when
/// the path does not tell.
pub(crate) fn read_group(path: &str, text: impl FnOnce() -> String) -> Option<ReadGroup> {
    if bdd::is_feature(path) {
        return Some(ReadGroup::Tests);
    }
    source_lang(path)?;
    let group = if is_test_path(path) || HOLDS_TESTS.is_match(&text()) {
        ReadGroup::Tests
    } else if is_support_path(path) {
        ReadGroup::Support
    } else {
        ReadGroup::Other
    };
    Some(group)
}

/// Scans a tree one file at a time, so that neither its text nor its syntax trees are held at once.
#[derive(Default)]
pub(crate) struct Scanner<'a>(Vec<ScannedFile<'a>>);

impl<'a> Scanner<'a> {
    pub(crate) fn add(&mut self, path: &'a str, text: &str) {
        self.0.extend(scan_one(path, text));
    }

    /// Apply every rule to the tests found. `unread` lists the source files of the tree that were
    /// not read; `listed` is false when that list itself is incomplete.
    pub(crate) fn finish(mut self, unread: &[&str], listed: bool) -> Quality {
        self.0.sort_by_key(|file| file.path);
        check(&self.0, unread, listed)
    }
}

fn check(scanned: &[ScannedFile<'_>], unread: &[&str], listed: bool) -> Quality {
    let cut = if listed {
        let support = unread.iter().filter(|path| is_support_path(path));
        support
            .filter_map(|path| source_lang(path))
            .map(TestLang::family)
            .collect()
    } else {
        scanned.iter().map(|file| file.lang.family()).collect()
    };
    let partial = !listed || !unread.is_empty();
    let index = HelperIndex::build(scanned, unread, partial, cut);
    let mut quality = Quality::default();
    for (file_index, file) in scanned.iter().enumerate() {
        judge_file(file_index, file, &index, &mut quality);
    }
    count_rules(&quality.findings, &mut quality.metrics);
    quality
}

/// The verdict on the tests of one file.
#[derive(Debug, Default)]
pub(crate) struct FileQuality {
    pub(crate) findings: Vec<FamilyFinding>,
    /// As [`Quality::undecided`].
    pub(crate) undecided: Vec<FamilyFinding>,
    pub(crate) tests_found: u64,
    /// Functions bound to a scenario, which is judged with its feature file.
    pub(crate) scenario_functions: usize,
}

/// Apply every rule to the tests of the file at `path`. `files` lists the whole tree with the text
/// of each file that was read; of those, only the ones [`plan_helpers`] names are looked into.
pub(crate) fn check_one(path: &str, files: &BTreeMap<&str, Option<&str>>) -> FileQuality {
    let text = files.get(path).copied().flatten().unwrap_or("");
    let sizes = files.iter().map(|(path, text)| {
        let size = text.map_or(0, |text| u64::try_from(text.len()).unwrap_or(u64::MAX));
        (*path, size)
    });
    let plan = plan_helpers(path, text, sizes);
    let planned = |candidate: &str| candidate == path || plan.paths.contains(candidate);
    let read = files
        .iter()
        .filter(|(path, _)| planned(path))
        .filter_map(|(path, text)| Some((*path, (*text)?)));
    let scanned = scan_files(read);
    let unread: Vec<&str> = files
        .iter()
        .filter(|(path, text)| source_lang(path).is_some() && !(planned(path) && text.is_some()))
        .map(|(path, _)| *path)
        .collect();
    let cut = plan.cut || plan.paths.iter().any(|path| files[path.as_str()].is_none());
    let cut = scanned
        .iter()
        .filter(|_| cut)
        .map(|file| file.lang.family())
        .collect();
    let index = HelperIndex::build(&scanned, &unread, true, cut);
    let Some((file_index, file)) = scanned
        .iter()
        .enumerate()
        .find(|(_, file)| file.path == path)
    else {
        return FileQuality::default();
    };
    let mut quality = Quality::default();
    judge_file(file_index, file, &index, &mut quality);
    FileQuality {
        findings: quality.findings,
        undecided: quality.undecided,
        tests_found: quality.metrics.tests_found,
        scenario_functions: quality.scenario_functions.len(),
    }
}

fn scan_files<'a>(files: impl Iterator<Item = (&'a str, &'a str)>) -> Vec<ScannedFile<'a>> {
    files
        .filter_map(|(path, text)| scan_one(path, text))
        .collect()
}

fn scan_one<'a>(path: &'a str, text: &str) -> Option<ScannedFile<'a>> {
    let lang = source_lang(path)?;
    let mut scan = scan_file(path, lang, text);
    scan.criteria = Criteria::read(path, text, &scan.tests);
    // Only how a check fails matters for a helper, not its text.
    for helper in &mut scan.helpers {
        for assertion in &mut helper.checks.assertions {
            let end = assertion.text.floor_char_boundary(16);
            assertion.text.truncate(end);
            assertion.text.shrink_to_fit();
        }
    }
    Some(ScannedFile { path, lang, scan })
}

fn judge_file(
    file_index: usize,
    file: &ScannedFile<'_>,
    index: &HelperIndex<'_>,
    quality: &mut Quality,
) {
    if !file.scan.tests.is_empty() && !file.lang.checks_own_source() {
        quality.own_source_unchecked.insert(file.lang.family());
    }
    let bound = file.scan.scenarios.iter();
    quality.scenario_functions.extend(bound.map(|function| {
        (
            file.path.to_owned(),
            function.line,
            function.feature.clone(),
        )
    }));
    let criteria = &file.scan.criteria;
    for marker in &file.scan.skipped {
        let mut finding = skipped_finding(file.path, marker);
        name_ids(&mut finding, criteria.of_marker(marker));
        quality.findings.push(finding);
    }
    let asserts = |call: &Call| index.verdict(file_index, file, call).asserts;
    for test in &file.scan.tests {
        quality.metrics.tests_found += 1;
        if file.scan.is_skipped(test) {
            continue;
        }
        let Some(mut finding) = judge(file.path, test, &asserts) else {
            continue;
        };
        name_ids(&mut finding, criteria.of_test(test.start_line));
        let mut calls = test.checks.calls.iter();
        if finding.rule == "assertion_free"
            && calls.any(|call| index.verdict(file_index, file, call).open)
        {
            quality.undecided.push(finding);
        } else {
            quality.findings.push(finding);
        }
    }
}

/// The acceptance criteria (`@verify` ids) that single tests of one file prove. A tag on the whole
/// file is left out: it does not say which test it is about.
#[derive(Debug, Default)]
struct Criteria {
    /// Start and end line of each test, sorted.
    tests: Vec<(u32, u32)>,
    /// Test, as an index into `tests`, to its ids.
    ids: BTreeMap<usize, Vec<String>>,
}

impl Criteria {
    fn read(path: &str, text: &str, tests: &[TestCase]) -> Self {
        let mut tests: Vec<(u32, u32)> = tests
            .iter()
            .map(|test| (test.start_line, test.end_line))
            .collect();
        tests.sort_unstable();
        let mut ids: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        if !tests.is_empty() {
            for (id, test) in verify_tags::owners(path, text, &tests) {
                let known = ids.entry(test).or_default();
                if !known.contains(&id) {
                    known.push(id);
                }
            }
        }
        Self { tests, ids }
    }

    /// The ids of the test that starts on `line`.
    fn of_test(&self, line: u32) -> &[String] {
        let test = self.tests.partition_point(|(start, _)| *start < line);
        self.ids.get(&test).map_or(&[], Vec::as_slice)
    }

    /// The ids of the test a skip marker belongs to: the one it is in, or the one right below an
    /// attribute or decorator.
    fn of_marker(&self, marker: &SkippedMarker) -> &[String] {
        let next = self
            .tests
            .partition_point(|(start, _)| *start <= marker.line);
        let is_above = marker.snippet.starts_with(['#', '@']);
        let test = if is_above {
            Some(next)
        } else {
            next.checked_sub(1)
                .filter(|test| self.tests[*test].1 >= marker.line)
        };
        test.and_then(|test| self.ids.get(&test))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(text: &str, files: &[(&str, u64)]) -> HelperPlan {
        plan_helpers("tests/shop/test_cart.py", text, files.iter().copied())
    }

    /// Support files that all import each other would else be listed for every file.
    #[test]
    fn the_files_reached_through_imports_are_bounded() {
        let names: Vec<String> = (0..300).map(|n| format!("tests/helpers/h{n}.py")).collect();
        let all: Vec<String> = (0..300).map(|n| format!("from .h{n} import a\n")).collect();
        let all = all.concat();
        let few = "from tests.helpers.h1 import a\n";
        let mut files: Vec<(&str, &str)> = names
            .iter()
            .map(|name| (name.as_str(), all.as_str()))
            .collect();
        files.push(("src/app.py", "from src.other import a\n"));
        files.push(("src/other.py", few));
        let (imported, cut) = imported_files(&scan_files(files.into_iter()));
        assert!(
            imported[..300]
                .iter()
                .all(|reached| reached.len() == MAX_IMPORTED_FILES)
        );
        assert_eq!(imported[300], [301]);
        // The file named in the import comes before what that file imports.
        assert_eq!(imported[301][0], 1);
        assert_eq!(cut.len(), 301);
        assert!(!cut.contains(&300));
    }

    #[test]
    fn imported_files_are_planned_before_the_nearest_support_files() {
        let text = "from .steps import pay\nfrom shop.money import total\n";
        let files = [
            ("tests/shop/test_cart.py", 10),
            ("tests/shop/steps.py", 10),
            ("src/shop/money.py", 10),
            ("src/shop/other.py", 10),
            ("tests/helpers.py", 10),
            ("tests/helpers.ts", 10),
            ("tests/test_other.py", 10),
        ];
        let found = plan(text, &files);
        assert!(!found.cut);
        assert_eq!(
            found.paths.iter().map(String::as_str).collect::<Vec<_>>(),
            [
                "src/shop/money.py",
                "tests/helpers.py",
                "tests/shop/steps.py"
            ]
        );
        // The byte cap leaves out the support file, not the imported ones.
        let mut large = files;
        large[4].1 = MAX_HELPER_BYTES;
        let found = plan(text, &large);
        assert!(found.cut);
        assert!(!found.paths.contains("tests/helpers.py"));
        assert_eq!(found.paths.len(), 2);
    }

    #[test]
    fn at_most_the_capped_number_of_files_is_planned() {
        let names: Vec<String> = (0..=MAX_HELPER_FILES)
            .map(|index| format!("tests/helpers/h{index:04}.py"))
            .collect();
        let files: Vec<(&str, u64)> = names.iter().map(|name| (name.as_str(), 1)).collect();
        let found = plan("", &files);
        assert!(found.cut);
        assert_eq!(found.paths.len(), MAX_HELPER_FILES);
        assert!(!plan("", &files[1..]).cut);
        assert_eq!(
            plan_helpers("README.md", "", files.iter().copied()),
            HelperPlan::default()
        );
    }
}
