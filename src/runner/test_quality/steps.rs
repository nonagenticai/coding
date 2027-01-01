//! Step definitions of BDD frameworks and what each one checks.
//!
//! A wrong "this step checks nothing" costs more than a missed one. So a step whose helper
//! cannot be found, but whose name could mean a check, counts as checking.
//!
//! A wait that names a condition (`waitForURL`, `waitForSelector`, `locator.waitFor()`, `until`,
//! `getBy...`, `findBy...`) fails without it, so it is a check. A timeout, a wait for a load state
//! and a click are not. In Rust, `expect(..)` or `?` on a lookup or such a wait is a check. On an
//! action it is not, and on anything else, such as a plain field, a `Then` step is undecided.

mod absence;
mod javascript;
mod pattern;
mod python;
mod rust;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::Node;

use super::{
    Assertion, Call, Checks, HelperIndex, Import, Kind, ScannedFile, Target, TestLang, compact,
    is_support_path, names_a_check, node_text, parse, scan_file, source_lang, starts_with_word,
    visit,
};
use crate::intelligence::gherkin::StepRole;
use absence::called_name;
use pattern::{Matcher, Parameters, Written};

/// Most step definitions that are read; more count as unread patterns. Each keeps a compiled
/// pattern in memory.
const MAX_DEFINITIONS: usize = 5_000;
/// How many levels of `+` or constant are followed to read one pattern.
const MAX_LITERAL_PARTS: usize = 16;
/// How many levels of helper-calls-helper are followed for a status check.
const MAX_STATUS_DEPTH: usize = 12;
/// How much of a helper's assertion is kept: how it fails, not what it says.
const MAX_HELPER_TEXT: usize = 16;
/// How far before a `throw` its condition is looked for.
const MAX_GUARD_BYTES: usize = 300;
/// How far the method of a call is looked for from the start of the call, in bytes.
const MAX_RECEIVER_BYTES: usize = 1_024;

/// A check on a response status.
static STATUS_CHECK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\.status\b|status_?code|\.ok\(\)|\bres(?:p|ponse)?\??\.ok\b|to_?be_?ok\b|tohavestatus|is_success\(|assert(?:not)?contains\b|^(?:if|expect(?:\.soft)?|assert\w*!?)\W+\w*status\b",
    )
    .expect("status check")
});
/// A wait that fails when a named state does not come, or a query that fails without a match.
/// Waiting for time, the network or a page load says nothing about the outcome.
static CONDITION_WAIT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\bwaitFor(?:URL|Selector|Function|Response|Request|Event)?\s*\(|\bwait_for(?:_url|_selector|_function|_response|_event)?\s*\(|\.until(?:_not)?\(|^(?:\w+\.)?(?:get|find)(?:All)?By\w+\(",
    )
    .expect("condition wait")
});
static ABSENCE_WAIT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bstate['"]?\s*[:=]\s*['"](?:hidden|detached)['"]|\.until_not\(|invisibility_of"#)
        .expect("absence wait")
});

/// Browser-driver methods. They act, wait or only return a value, whatever their name suggests.
const DRIVER_METHODS: &[&str] = &[
    "check",
    "clear",
    "click",
    "close",
    "count",
    "dblclick",
    "evaluate",
    "fill",
    "find_element",
    "find_elements",
    "focus",
    "getAttribute",
    "get_attribute",
    "goto",
    "hover",
    "innerText",
    "inner_text",
    "isChecked",
    "isDisabled",
    "isEditable",
    "isEnabled",
    "isHidden",
    "isVisible",
    "is_checked",
    "is_disabled",
    "is_displayed",
    "is_editable",
    "is_enabled",
    "is_hidden",
    "is_selected",
    "is_visible",
    "locator",
    "press",
    "reload",
    "screenshot",
    "selectOption",
    "select_option",
    "send_keys",
    "setChecked",
    "set_checked",
    "tap",
    "textContent",
    "text_content",
    "title",
    "type",
    "uncheck",
    "url",
];
/// Waits that name no outcome.
const BARE_WAITS: &[&str] = &[
    "waitForLoadState",
    "waitForNavigation",
    "waitForNetworkIdle",
    "waitForTimeout",
    "wait_for_load_state",
    "wait_for_timeout",
];

/// What running a step definition can prove.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct StepChecks {
    /// The definition, or a helper it calls, has an explicit check that can fail.
    pub(crate) asserts: bool,
    /// Every explicit check only says that something is not there.
    pub(crate) absence_only: bool,
    /// It checks a response status, which rules out an error page.
    pub(crate) checks_status: bool,
}

/// One step definition.
#[derive(Debug, Clone)]
pub(crate) struct StepDefinition {
    pub(crate) path: String,
    pub(crate) line: u32,
    /// The keyword it is declared with; `None` for `Step`, `@step` and similar. Whether the
    /// keyword also limits what it matches depends on the framework, see
    /// [`StepIndex::matching`].
    pub(crate) role: Option<StepRole>,
    /// The pattern without its quotes, or its source text when it cannot be read.
    pub(crate) pattern: String,
    pub(crate) checks: StepChecks,
    /// `checks` is what it is only because a file that was not read may hold a check, or because
    /// it is not known whether something in the step is one.
    pub(crate) assumed: bool,
}

#[derive(Debug)]
struct Binding {
    /// `None` when the pattern cannot be read.
    matcher: Option<Matcher>,
    by_keyword: bool,
}

/// Every step definition of a tree.
#[derive(Debug, Default)]
pub(crate) struct StepIndex {
    definitions: Vec<StepDefinition>,
    /// How each definition is matched, in the same order.
    bindings: Vec<Binding>,
    truncated: bool,
}

impl StepIndex {
    /// Read the step definitions of `files` (path to text), the whole tree.
    #[cfg(test)]
    pub(crate) fn build(files: &BTreeMap<&str, &str>) -> Self {
        Self::build_partial(files, &[], true)
    }

    /// Read the step definitions of `files` when others are missing: `unread` lists them, and
    /// `listed` is false when that list is incomplete. A step that may check through one counts
    /// as checking, see [`StepDefinition::assumed`]. Whether one of them defines steps is for the
    /// caller to know.
    pub(crate) fn build_partial(
        files: &BTreeMap<&str, &str>,
        unread: &[&str],
        listed: bool,
    ) -> Self {
        let read = read_files(files, unread);
        let families: BTreeSet<&'static str> = read
            .iter()
            .filter(|(_, _, file)| !file.found.is_empty())
            .map(|(_, lang, _)| lang.family())
            .collect();
        let mut index = Self::default();
        if families.is_empty() {
            return index;
        }
        let (scanned, status) = scan_helpers(files, &families);
        let cut = if listed {
            unread
                .iter()
                .filter(|path| is_support_path(path))
                .filter_map(|path| source_lang(path))
                .map(TestLang::family)
                .collect()
        } else {
            families
        };
        let partial = !listed || !unread.is_empty();
        let helpers = Helpers {
            index: HelperIndex::build(&scanned, unread, partial, cut),
            scanned: &scanned,
            files: scanned
                .iter()
                .enumerate()
                .map(|(position, file)| (file.path, position))
                .collect(),
            page_objects: page_objects(&scanned, &read),
            status: status_helpers(&scanned, &status),
        };
        let mut parameters: HashMap<&str, Parameters> = HashMap::new();
        for (_, lang, file) in &read {
            let family = parameters.entry(lang.family()).or_default();
            for (name, expressions) in &file.parameters {
                family
                    .entry(name.clone())
                    .or_default()
                    .extend(expressions.iter().cloned());
            }
        }
        let none = Parameters::new();
        for (path, lang, file) in read {
            let parameters = parameters.get(lang.family()).unwrap_or(&none);
            for found in file.found {
                if index.definitions.len() == MAX_DEFINITIONS {
                    index.truncated = true;
                    return index;
                }
                index.bindings.push(Binding {
                    matcher: Matcher::new(&found.written, parameters),
                    by_keyword: found.by_keyword,
                });
                let (checks, assumed) = helpers.judge(path, lang, &found.body);
                index.definitions.push(StepDefinition {
                    path: path.to_owned(),
                    line: found.line,
                    role: found.role,
                    pattern: found.text,
                    checks,
                    assumed,
                });
            }
        }
        index
    }

    /// Whether the tree has no step definitions, so nothing can be said about its steps.
    pub(crate) fn is_empty(&self) -> bool {
        self.definitions.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.definitions.len()
    }

    /// Which definition's pattern could not be read. An unmatched step is then not proof that the
    /// step is unbound.
    pub(crate) fn unread_pattern(&self) -> Option<String> {
        let first = self
            .definitions
            .iter()
            .zip(&self.bindings)
            .find(|(_, binding)| binding.matcher.is_none())
            .map(|(definition, _)| {
                format!(
                    "the pattern of the step definition at {}:{} cannot be read",
                    definition.path, definition.line
                )
            });
        let more = self
            .truncated
            .then(|| format!("only the first {MAX_DEFINITIONS} step definitions were read"));
        first
            .or(more)
            .map(|reason| format!("{reason}, so no step of the tree is called unbound"))
    }

    /// Every definition that matches a step, with outline placeholders already filled in.
    ///
    /// `pytest-bdd`, `behave` and Rust `cucumber` bind by keyword. `cucumber-js` does not, and
    /// `playwright-bdd` only with its `matchKeywords` option, which is not read.
    pub(crate) fn matching(&self, role: StepRole, text: &str) -> Vec<&StepDefinition> {
        self.definitions
            .iter()
            .zip(&self.bindings)
            .filter(|(definition, binding)| {
                (!binding.by_keyword || definition.role.is_none_or(|own| own == role))
                    && binding
                        .matcher
                        .as_ref()
                        .is_some_and(|matcher| matcher.matches(text))
            })
            .map(|(definition, _)| definition)
            .collect()
    }
}

// ── Reading files ───────────────────────────────────────────────────────────────────────────

/// What one source file defines.
#[derive(Debug, Default)]
struct FileSteps {
    found: Vec<Found>,
    /// Custom parameter types with their regular expressions.
    parameters: Vec<(String, Vec<Option<String>>)>,
}

/// What a step function's name says about the definitions it makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keyword {
    Role(StepRole),
    /// `Step`, `@step` and similar.
    Any,
}

impl Keyword {
    fn role(self) -> Option<StepRole> {
        match self {
            Self::Role(role) => Some(role),
            Self::Any => None,
        }
    }
}

/// A step definition before its helpers are looked up.
#[derive(Debug)]
struct Found {
    line: u32,
    role: Option<StepRole>,
    by_keyword: bool,
    text: String,
    written: Written,
    body: Body,
}

/// The names of their own that files give to the step functions of `createBdd()`.
fn renamed(files: &BTreeMap<&str, &str>) -> javascript::Renamed {
    let mut renamed = javascript::Renamed::new();
    for (path, text) in files {
        if let Some(lang) = source_lang(path)
            && lang.family() == TestLang::JavaScript.family()
            && text.contains("createBdd")
            && let Some(tree) = parse(lang, text)
        {
            javascript::renamed(text, tree.root_node(), &mut renamed);
        }
    }
    renamed
}

/// Whether a file gives a step function or decorator a name of its own, by which other files can
/// use it.
pub(crate) fn renames_steps(files: &BTreeMap<&str, &str>) -> bool {
    let python = files.iter().filter_map(|(path, text)| {
        let lang = source_lang(path).filter(|lang| *lang == TestLang::Python)?;
        Some((*path, lang, *text))
    });
    !renamed(files).is_empty() || python::Shared::read(python, &[]).renames()
}

fn read_files<'a>(
    files: &BTreeMap<&'a str, &'a str>,
    unread: &[&str],
) -> Vec<(&'a str, TestLang, FileSteps)> {
    let of_family = |family: &'static str| {
        files.iter().filter_map(move |(path, text)| {
            let lang = source_lang(path).filter(|lang| lang.family() == family)?;
            Some((*path, lang, *text))
        })
    };
    let script = TestLang::JavaScript.family();
    let renamed = renamed(files);
    let mut read = Vec::new();
    for (path, lang, text) in of_family(script) {
        let names = ["Given", "When", "Then", "Step", "defineParameterType"];
        if (contains_any(text, &names) || renamed.keys().any(|name| text.contains(name.as_str())))
            && let Some(tree) = parse(lang, text)
        {
            let file = javascript::read(path, text, tree.root_node(), &renamed);
            read.push((path, lang, file));
        }
    }
    let default_matcher = of_family(TestLang::Python.family())
        .filter(|(path, _, _)| path.ends_with("environment.py"))
        .find_map(|(_, _, text)| python::default_matcher(text))
        .unwrap_or("parse");
    let shared = python::Shared::read(of_family(TestLang::Python.family()), unread);
    for (path, lang, text) in of_family(TestLang::Python.family()) {
        let names = [
            "pytest_bdd",
            "behave",
            "@given",
            "@when",
            "@then",
            "@step",
            "@Given",
            "@When",
            "@Then",
            "@Step",
            ".given(",
            ".when(",
            ".then(",
        ];
        if (contains_any(text, &names) || shared.is_used(path, text))
            && let Some(tree) = parse(lang, text)
        {
            let file = python::read(path, text, tree.root_node(), default_matcher, &shared);
            read.push((path, lang, file));
        }
    }
    for (path, lang, text) in of_family(TestLang::Rust.family()) {
        let names = ["given(", "when(", "then(", "param("];
        if contains_any(text, &names)
            && let Some(tree) = parse(lang, text)
        {
            read.push((path, lang, rust::read(path, text, tree.root_node())));
        }
    }
    read
}

/// The functions of every file of these language families, and which of them check a status
/// themselves, by file and position.
fn scan_helpers<'a>(
    files: &BTreeMap<&'a str, &'a str>,
    families: &BTreeSet<&'static str>,
) -> (Vec<ScannedFile<'a>>, Vec<(usize, usize)>) {
    let mut scanned = Vec::new();
    let mut status = Vec::new();
    for (path, text) in files {
        let Some(lang) = source_lang(path).filter(|lang| families.contains(lang.family())) else {
            continue;
        };
        let mut scan = scan_file(path, lang, text);
        for (position, helper) in scan.helpers.iter_mut().enumerate() {
            count_waits(&mut helper.checks);
            mark_driver_calls(&mut helper.checks, text, &scan.imports);
            if lang == TestLang::Rust {
                rust::count_helper_failures(&mut helper.checks);
            }
            if checks_status(&helper.checks, text) {
                status.push((scanned.len(), position));
            }
            for assertion in &mut helper.checks.assertions {
                let short = assertion.text.floor_char_boundary(MAX_HELPER_TEXT);
                assertion.text.truncate(short);
                assertion.text.shrink_to_fit();
            }
        }
        scanned.push(ScannedFile { path, lang, scan });
    }
    (scanned, status)
}

fn contains_any(text: &str, names: &[&str]) -> bool {
    names.iter().any(|name| text.contains(name))
}

/// The value of a string literal's contents. Python keeps the backslash of an escape it does
/// not know; JavaScript drops it.
fn unescape(text: &str, keep_unknown: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(escaped) = chars.next() else {
            break;
        };
        match escaped {
            'n' => out.push('\n'),
            't' => out.push('\t'),
            'r' => out.push('\r'),
            '\n' => {}
            'x' | 'u' => {
                let rest = chars.as_str();
                let (digits, width) = if let Some(braced) = rest.strip_prefix('{') {
                    let digits = braced.split('}').next().unwrap_or("");
                    (digits, digits.len() + 2)
                } else {
                    let width = if escaped == 'x' { 2 } else { 4 };
                    (rest.get(..width).unwrap_or(""), width)
                };
                let value = u32::from_str_radix(digits, 16)
                    .ok()
                    .and_then(char::from_u32);
                if let (Some(value), Some(after)) = (value, rest.get(width..)) {
                    out.push(value);
                    chars = after.chars();
                } else {
                    out.push('\\');
                    out.push(escaped);
                }
            }
            '\\' | '\'' | '"' | '`' => out.push(escaped),
            _ => {
                if keep_unknown {
                    out.push('\\');
                }
                out.push(escaped);
            }
        }
    }
    out
}

// ── What a step checks ──────────────────────────────────────────────────────────────────────

/// What a step's own code says about its checks.
#[derive(Debug, Default)]
struct Body {
    checks: Checks,
    called: Vec<Called>,
    absence_only: bool,
    checks_status: bool,
    /// Its code, or what decides its result, cannot be read or is not known to be a check.
    unknown: bool,
    /// The function that is the step's code, when it is only named.
    handler: Option<String>,
}

/// A call in a step, with what tells a browser-driver action from a project's own method.
#[derive(Debug)]
struct Called {
    name: String,
    /// Where the call starts, as in [`Call::pos`].
    pos: usize,
    /// It is called on an object.
    method: bool,
    /// A method of the browser driver, not of a page object.
    driver: bool,
    /// Nothing uses the result, so the call only matters if it can fail.
    discarded: bool,
}

impl Body {
    fn unknown() -> Self {
        Self {
            unknown: true,
            ..Self::default()
        }
    }

    /// A step whose code is the function `name`.
    fn named(name: &str) -> Self {
        Self {
            handler: Some(name.to_owned()),
            ..Self::default()
        }
    }

    fn read(
        mut checks: Checks,
        function: Node<'_>,
        root: Node<'_>,
        source: &str,
        is_absence: fn(Node<'_>, &str) -> bool,
    ) -> Self {
        count_waits(&mut checks);
        let explicit: Vec<&Assertion> = checks
            .assertions
            .iter()
            .filter(|assertion| is_explicit(assertion))
            .collect();
        let absence_only = !explicit.is_empty()
            && explicit.iter().all(|assertion| {
                let end = assertion.pos + assertion.text.len();
                root.descendant_for_byte_range(assertion.pos, end)
                    .is_some_and(|node| is_absence(node, source))
            });
        let checks_status = checks_status(&checks, source);
        let called = calls(function, source, &checks);
        Self {
            checks,
            called,
            absence_only,
            checks_status,
            unknown: false,
            handler: None,
        }
    }
}

/// Count a wait for a named state as an explicit check: a step can prove its outcome that way.
fn count_waits(checks: &mut Checks) {
    for assertion in &mut checks.assertions {
        if assertion.kind == Kind::Implicit && CONDITION_WAIT.is_match(&assertion.text) {
            assertion.kind = Kind::Real;
        }
    }
}

/// Whether a wait is for something to go away.
fn waits_for_absence(node: Node<'_>, source: &str) -> bool {
    ABSENCE_WAIT.is_match(node_text(node, source))
}

fn is_explicit(assertion: &Assertion) -> bool {
    matches!(assertion.kind, Kind::Real | Kind::Unawaited)
}

fn is_status_check(assertion: &Assertion, source: &str) -> bool {
    STATUS_CHECK.is_match(&assertion.text)
        || guard(assertion, source).is_some_and(|guard| STATUS_CHECK.is_match(guard))
}

/// The text from the last `if` before a `throw`, `raise` or `panic!`.
fn guard<'a>(assertion: &Assertion, source: &'a str) -> Option<&'a str> {
    if !["throw", "raise", "panic", "Err("]
        .iter()
        .any(|word| assertion.text.starts_with(word))
    {
        return None;
    }
    let mut start = assertion.pos.saturating_sub(MAX_GUARD_BYTES);
    while !source.is_char_boundary(start) {
        start += 1;
    }
    let before = source.get(start..assertion.pos)?;
    before.rfind("if").and_then(|at| before.get(at..))
}

/// The calls in a function that the shared classification did not already judge.
fn calls(function: Node<'_>, source: &str, checks: &Checks) -> Vec<Called> {
    let judged: HashSet<usize> = checks
        .assertions
        .iter()
        .filter(|assertion| assertion.kind != Kind::Implicit)
        .map(|assertion| assertion.pos)
        .collect();
    let mut called = Vec::new();
    visit(function, &mut |node| {
        if matches!(node.kind(), "call_expression" | "call") && !judged.contains(&node.start_byte())
        {
            let name = called_name(node, source);
            let receiver = receiver(node, source);
            // `expect(x)` without a matcher checks nothing.
            let expect = name == "expect" || receiver.as_deref() == Some("expect");
            if !name.is_empty() && !expect {
                let driver = DRIVER_METHODS.contains(&name)
                    && receiver
                        .as_deref()
                        .is_some_and(|name| !is_page_object(name));
                called.push(Called {
                    name: name.to_owned(),
                    pos: node.start_byte(),
                    method: receiver.is_some(),
                    driver,
                    discarded: is_discarded(node),
                });
            }
        }
        true
    });
    called
}

/// Mark the browser-driver methods a helper calls. `check` is left out, because it may be a
/// project's own method, and so is a call on something the file imports from the repository.
fn mark_driver_calls(checks: &mut Checks, source: &str, imports: &[Import]) {
    for call in &mut checks.calls {
        let name = call.name.as_str();
        if call.target != Target::Member || names_a_check(name) || !DRIVER_METHODS.contains(&name) {
            continue;
        }
        let end = source.floor_char_boundary(call.pos.saturating_add(MAX_RECEIVER_BYTES));
        let driver = source
            .get(call.pos..end)
            .and_then(|text| text.split_once(&format!(".{name}(")))
            .is_some_and(|(receiver, _)| {
                let receiver = compact(receiver);
                let object = receiver.split(['.', '(', '[']).next().unwrap_or_default();
                let imported =
                    !object.is_empty() && imports.iter().any(|import| import.brings(object));
                !is_page_object(&receiver) && !imported
            });
        if driver {
            call.target = Target::Driver;
        }
    }
}

/// What a method is called on, without whitespace.
fn receiver(call: Node<'_>, source: &str) -> Option<String> {
    let function = call.child_by_field_name("function")?;
    ["object", "value"]
        .iter()
        .find_map(|field| function.child_by_field_name(field))
        .map(|object| compact(node_text(object, source)))
}

/// Whether a receiver is named like a page object: `loginPage`, `world.login_page`.
fn is_page_object(receiver: &str) -> bool {
    let name = receiver.rsplit('.').next().unwrap_or(receiver);
    name != "page"
        && !name.contains('(')
        && ["page", "screen", "dialog", "form", "component", "world"]
            .iter()
            .any(|end| name.to_ascii_lowercase().ends_with(end))
}

pub(super) fn is_discarded(call: Node<'_>) -> bool {
    let mut current = call.parent();
    while let Some(parent) = current {
        match parent.kind() {
            "await_expression" | "await" | "try_expression" => current = parent.parent(),
            kind => return kind == "expression_statement",
        }
    }
    false
}

/// The helpers steps can call, and what they check.
struct Helpers<'a> {
    index: HelperIndex<'a>,
    scanned: &'a [ScannedFile<'a>],
    /// Position of each scanned file.
    files: HashMap<&'a str, usize>,
    /// Files that may hold page objects, which steps often receive as a fixture instead of
    /// importing them.
    page_objects: Vec<usize>,
    /// Functions that check a response status, by language family.
    status: HashSet<(&'static str, &'a str)>,
}

impl Helpers<'_> {
    /// What a step checks, and whether that is only assumed.
    fn judge(&self, path: &str, lang: TestLang, body: &Body) -> (StepChecks, bool) {
        let explicit = body.checks.assertions.iter().any(is_explicit);
        let through = |assume| {
            assume && body.unknown
                || self
                    .files
                    .get(path)
                    .is_none_or(|file| self.checks_through_helper(*file, body, assume))
        };
        let through_read = through(false);
        let through_helper = through_read || through(true);
        let checks_status = body.checks_status
            || body.called.iter().any(|called| {
                !called.driver
                    && (is_status_call(&called.name)
                        || self.status.contains(&(lang.family(), called.name.as_str())))
            });
        let checks = StepChecks {
            asserts: explicit || through_helper,
            absence_only: body.absence_only && !through_helper,
            checks_status,
        };
        let assumed = through_helper && !through_read && (!explicit || body.absence_only);
        (checks, assumed)
    }

    /// `assume` says whether what is not known to be a check counts as one.
    fn checks_through_helper(&self, file: usize, body: &Body, assume: bool) -> bool {
        let driver: HashSet<(usize, &str)> = body
            .called
            .iter()
            .filter(|called| called.driver)
            .map(|called| (called.pos, called.name.as_str()))
            .collect();
        // `expect(..).toBe(..)` is judged as a whole, so its matcher is not a helper.
        let judged: HashSet<usize> = body
            .checks
            .assertions
            .iter()
            .filter(|assertion| is_explicit(assertion))
            .map(|assertion| assertion.pos)
            .collect();
        body.handler
            .as_deref()
            .is_some_and(|name| self.asserts(file, name, false, true, assume))
            || body
                .checks
                .calls
                .iter()
                .filter(|call| {
                    !judged.contains(&call.pos) && !driver.contains(&(call.pos, call.name.as_str()))
                })
                .any(|call| self.call_asserts(file, call, assume))
            || body
                .called
                .iter()
                .any(|called| self.may_check(file, called, assume))
    }

    /// Whether a call checks something, or could: its target is unknown and its name says so.
    fn may_check(&self, file: usize, called: &Called, assume: bool) -> bool {
        if called.driver {
            return false;
        }
        let name = called.name.as_str();
        if self.asserts(file, name, called.method, false, assume) {
            return true;
        }
        // The answer only depends on the default when no scanned function has this name.
        let unknown = self.asserts(file, name, called.method, true, assume);
        let family = self.scanned[file].lang.family();
        unknown
            && (could_check(called)
                || called.method
                    && self.page_objects.iter().any(|other| {
                        self.scanned[*other].lang.family() == family
                            && self.asserts(*other, name, false, false, assume)
                    }))
    }

    fn asserts(
        &self,
        file: usize,
        name: &str,
        method: bool,
        if_unknown: bool,
        assume: bool,
    ) -> bool {
        let mut checks = Checks::default();
        if method {
            checks.member(name, 0, if_unknown);
        } else {
            checks.call(name, 0, if_unknown);
        }
        checks
            .calls
            .iter()
            .any(|call| self.call_asserts(file, call, assume))
    }

    /// Whether a call reaches a check or, with `assume`, something that may be one.
    fn call_asserts(&self, file: usize, call: &Call, assume: bool) -> bool {
        let verdict = self.index.verdict(file, &self.scanned[file], call);
        verdict.asserts || assume && verdict.open
    }
}

fn page_objects(scanned: &[ScannedFile<'_>], read: &[(&str, TestLang, FileSteps)]) -> Vec<usize> {
    let step_files: BTreeSet<&str> = read
        .iter()
        .filter(|(_, _, file)| !file.found.is_empty())
        .map(|(path, _, _)| *path)
        .collect();
    scanned
        .iter()
        .enumerate()
        .filter(|(_, file)| {
            let path = file.path.to_ascii_lowercase();
            step_files.contains(file.path)
                || is_support_path(file.path)
                || contains_any(&path, &["page", "screen", "component", "world"])
        })
        .map(|(position, _)| position)
        .collect()
}

/// Calls that fail on an error status.
fn is_status_call(name: &str) -> bool {
    matches!(name, "raise_for_status" | "error_for_status")
}

/// Whether the name of an unknown function could mean that it checks something.
fn could_check(called: &Called) -> bool {
    let name = called.name.as_str();
    if BARE_WAITS.contains(&name) || matches!(name, "require" | "expect_err") {
        return false;
    }
    names_a_check(name)
        || is_status_call(name)
        // behave: runs other steps, which can check.
        || name == "execute_steps"
        || name.starts_with("waitFor")
        || name.starts_with("wait_for")
        || starts_with_word(name, &["validate", "see"])
        || called.discarded
            && starts_with_word(name, &["is", "has", "have", "contains", "matches", "shows"])
}

/// Whether a function checks a response status itself.
fn checks_status(checks: &Checks, source: &str) -> bool {
    checks
        .assertions
        .iter()
        .any(|assertion| is_explicit(assertion) && is_status_check(assertion, source))
        || checks.calls.iter().any(|call| is_status_call(&call.name))
}

/// Functions that check a response status, `direct`ly or through another one. Matched by name
/// only: a wrong match can hide a finding but not cause one.
fn status_helpers<'a>(
    scanned: &'a [ScannedFile<'a>],
    direct: &[(usize, usize)],
) -> HashSet<(&'static str, &'a str)> {
    let mut status: HashSet<(&'static str, &'a str)> = direct
        .iter()
        .map(|(file, helper)| {
            let file = &scanned[*file];
            (file.lang.family(), file.scan.helpers[*helper].name.as_str())
        })
        .collect();
    for _ in 0..MAX_STATUS_DEPTH {
        let before = status.len();
        for file in scanned {
            let family = file.lang.family();
            for helper in &file.scan.helpers {
                if helper
                    .checks
                    .calls
                    .iter()
                    .any(|call| status.contains(&(family, call.name.as_str())))
                {
                    status.insert((family, helper.name.as_str()));
                }
            }
        }
        if status.len() == before {
            break;
        }
    }
    status
}

#[cfg(test)]
mod tests;
