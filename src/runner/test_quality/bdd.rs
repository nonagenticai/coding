//! Finds BDD scenarios that promise a check their steps never make.
//!
//! What a step does comes from the step definitions of the tree and from `.coding-bdd.json` (see
//! [`super::bdd_config`]); when both exist, both apply. A step nothing is known about is never
//! taken for a step without a check: its scenario is counted as not judged. The same holds when a
//! file the verdict rests on was not read (see [`Unread`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;
use std::sync::LazyLock;

use regex::Regex;

use super::bdd_config::{self, CONFIG_NAME, StepList};
use super::steps::{StepChecks, StepDefinition, StepIndex};
use super::{
    TestLang, clamp_evidence, common_segments, is_support_path, is_test_name, name_ids, source_lang,
};
use crate::intelligence::gherkin::{self, FeatureScenario, Step, StepRole};
use crate::runner::result::{FamilyCheck, FamilyCheckStatus, FamilyFinding, TestsMetrics};

/// Rules with a check entry of their own. `empty_test` and `skipped_test` share theirs with the
/// code tests.
const RULES: [&str; 5] = [
    "scenario_without_check",
    "step_without_check",
    "absence_only",
    "unbound_step",
    "unverified_scenario",
];
/// Where the ids that tests carry are read.
const TAG_LANGUAGES: &str =
    "@verify ids of tests are read in Rust, Python, JavaScript and TypeScript files only";
/// Tags that keep a scenario from running.
const SKIP_TAGS: &[&str] = &["@skip", "@fixme", "@ignore", "@wip"];
/// The longest step matched after its placeholders are filled in, in bytes.
const MAX_STEP_BYTES: usize = 4_096;
/// The most steps looked up in one run, counting each example row.
const MAX_STEP_LOOKUPS: usize = 200_000;
/// The most different steps matched against the definitions in one run.
const MAX_DISTINCT_STEPS: usize = 20_000;

/// The most comparisons of a step with a pattern in one run.
const MAX_COMPARISONS: usize = 20_000_000;
/// The largest file that is searched for step definitions and `@verify` ids.
const MAX_SEARCHED_BYTES: u64 = 8 * 1024 * 1024;
/// The most bytes of files that the scan left out and that are searched, one at a time.
const MAX_SEARCHED_TOTAL: u64 = 1024 * 1024 * 1024;
/// The largest source file kept to read step definitions or their helpers from.
const MAX_SOURCE_FILE_BYTES: u64 = 1024 * 1024;
/// The most bytes of such files kept at once.
const MAX_SOURCE_BYTES: u64 = 32 * 1024 * 1024;

/// How step definitions are written, by language family.
static PYTHON_STEPS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bpytest_bdd\b|\bbehave\b|@(?:[Gg]iven|[Ww]hen|[Tt]hen|[Ss]tep)\s*\(")
        .expect("python steps")
});
static SCRIPT_STEPS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bcreateBdd\b|\b(?:Given|When|Then|Step|defineStep|defineParameterType)\s*\(")
        .expect("script steps")
});
static RUST_STEPS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"#\[\s*(?:\w+\s*::\s*)*(?:given|when|then)\s*\(").expect("rust steps")
});

/// Whether a path is a Gherkin feature file.
pub(crate) fn is_feature(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("feature"))
}

/// Whether a file may hold step definitions of a supported framework.
pub(crate) fn may_define_steps(path: &str) -> bool {
    matches!(
        source_lang(path),
        Some(
            TestLang::Python
                | TestLang::JavaScript
                | TestLang::TypeScript
                | TestLang::Tsx
                | TestLang::Rust
        )
    )
}

fn defines_steps(path: &str, text: &str) -> bool {
    match source_lang(path) {
        Some(TestLang::Python) => PYTHON_STEPS.is_match(text),
        Some(TestLang::Rust) => RUST_STEPS.is_match(text),
        Some(TestLang::JavaScript | TestLang::TypeScript | TestLang::Tsx) => {
            SCRIPT_STEPS.is_match(text)
        }
        _ => false,
    }
}

/// Whether a path names step definitions.
fn names_steps(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    ["step", "bdd", "cucumber", "features/"]
        .iter()
        .any(|word| lower.contains(word))
}

/// The files to read beside `feature` when only that file is checked: the step list and the
/// sources that may define its steps, the likeliest and nearest first.
pub(crate) fn definition_paths<'a>(
    feature: &str,
    files: impl Iterator<Item = (&'a str, u64)>,
    max_files: usize,
    max_bytes: u64,
) -> BTreeSet<String> {
    let rank = |path: &str| {
        if names_steps(path) {
            0
        } else if is_support_path(path) {
            1
        } else {
            2
        }
    };
    let mut paths = BTreeSet::new();
    let mut candidates: Vec<(u8, usize, &str, u64)> = Vec::new();
    for (path, size) in files {
        if path == CONFIG_NAME {
            paths.insert(path.to_owned());
        } else if may_define_steps(path) {
            let distance = usize::MAX - common_segments(feature, path);
            candidates.push((rank(path), distance, path, size));
        }
    }
    candidates.sort_unstable();
    let mut total = 0_u64;
    paths.extend(
        candidates
            .into_iter()
            .take(max_files)
            .take_while(|(_, _, _, size)| {
                total = total.saturating_add(*size);
                total <= max_bytes
            })
            .map(|(_, _, path, _)| path.to_owned()),
    );
    paths
}

/// What was not read, by what depends on it. Each holds the reason.
#[derive(Debug, Default)]
pub(crate) struct Unread<'a> {
    /// Feature files.
    pub(crate) features: Option<String>,
    /// Files known to define steps.
    pub(crate) definitions: Option<String>,
    /// Files that may define steps.
    pub(crate) sources: Option<String>,
    /// Files that may carry `@verify` ids.
    pub(crate) tags: Option<String>,
    /// Source files that may hold helpers of the steps.
    pub(crate) helpers: Vec<&'a str>,
    /// Whether the tree has more files than `helpers` can name.
    pub(crate) unlisted: bool,
}

impl Unread<'_> {
    /// Note that source files nothing is known about were not read.
    pub(crate) fn add_sources(&mut self, reason: &str) {
        self.sources.get_or_insert_with(|| reason.to_owned());
        self.tags.get_or_insert_with(|| reason.to_owned());
    }

    /// Why the step definitions in `index` may not be all there are.
    fn steps(&self, index: &StepIndex) -> Option<String> {
        let sources = self.sources.as_ref().filter(|_| !index.is_empty());
        self.definitions.as_ref().or(sources).cloned()
    }

    /// Why a step may count as checking without proof.
    fn helpers(&self, index: &StepIndex) -> Option<String> {
        let families = index.families();
        let count = self
            .helpers
            .iter()
            .filter_map(|path| source_lang(path))
            .filter(|lang| families.contains(lang.family()))
            .count();
        (count > 0).then(|| {
            format!(
                "source files not read: {count}; a step that may check through one of them counts \
                 as checking"
            )
        })
    }
}

/// Collects what the rules need while a tree is read. It keeps the text of feature files only.
#[derive(Debug, Default)]
pub(crate) struct Collector {
    /// Whether the tree has a feature file. Without one nothing is collected.
    active: bool,
    features: BTreeMap<String, String>,
    /// Files that define steps.
    defining: Vec<String>,
    /// Other files that may hold helpers of the steps. A file named after its tests does not.
    others: Vec<String>,
    /// The `@verify` ids tests carry.
    verified: BTreeSet<String>,
    unread_features: usize,
    unsearched: usize,
    searched_bytes: u64,
}

impl Collector {
    pub(crate) fn new(active: bool) -> Self {
        Self {
            active,
            ..Self::default()
        }
    }

    /// Take what is needed from a file the scan read.
    pub(crate) fn add(&mut self, path: &str, text: &str) {
        if !self.active {
            return;
        }
        if is_feature(path) {
            self.features.insert(path.to_owned(), text.to_owned());
        } else if may_define_steps(path) {
            let ids = gherkin::verify_tags(path, text);
            self.verified.extend(ids.into_iter().map(|tag| tag.id));
            if defines_steps(path, text) {
                self.defining.push(path.to_owned());
            } else if !is_test_name(path.rsplit('/').next().unwrap_or(path)) {
                self.others.push(path.to_owned());
            }
        }
    }

    /// Search a file below `dir` that the scan left out.
    pub(crate) fn add_left_out(&mut self, dir: &Path, path: &str) {
        if !self.active {
            return;
        }
        if is_feature(path) {
            self.unread_features += 1;
        } else if may_define_steps(path) {
            let left = MAX_SEARCHED_TOTAL.saturating_sub(self.searched_bytes);
            if let Some(bytes) = read_up_to(&dir.join(path), MAX_SEARCHED_BYTES.min(left)) {
                self.searched_bytes += to_u64(bytes.len());
                self.add(path, &String::from_utf8_lossy(&bytes));
            } else {
                self.unsearched += 1;
            }
        }
    }

    /// Apply the rules to the tree below `dir`. `outside` lists its source files outside the
    /// requested scope; `listed` is false when the tree has more files than were walked. `bound`
    /// is [`super::Quality::scenario_functions`].
    pub(crate) fn finish(
        self,
        dir: &Path,
        outside: &[&str],
        listed: bool,
        bound: &[(String, u32, Option<String>)],
    ) -> Report {
        let mut unread = Unread {
            unlisted: !listed,
            ..Unread::default()
        };
        let defining: BTreeSet<&str> = self.defining.iter().map(String::as_str).collect();
        let families: BTreeSet<&str> = defining
            .iter()
            .filter_map(|path| source_lang(path))
            .map(TestLang::family)
            .collect();
        let mut wanted: Vec<&str> = self
            .defining
            .iter()
            .chain(&self.others)
            .map(String::as_str)
            .filter(|path| source_lang(path).is_some_and(|lang| families.contains(lang.family())))
            .collect();
        wanted.sort_by_key(|path| (!defining.contains(path), !is_support_path(path), *path));
        let mut texts: BTreeMap<&str, String> = BTreeMap::new();
        let mut kept = 0_u64;
        let mut cut_off = 0_usize;
        for path in wanted {
            let left = MAX_SOURCE_BYTES - kept;
            let text = read_up_to(&dir.join(path), MAX_SOURCE_FILE_BYTES.min(left))
                .and_then(|bytes| String::from_utf8(bytes).ok());
            if let Some(text) = text {
                kept += to_u64(text.len());
                texts.insert(path, text);
            } else {
                cut_off += usize::from(defining.contains(path));
                unread.helpers.push(path);
            }
        }
        let reason = |count: usize, what: &str| (count > 0).then(|| format!("{what}: {count}"));
        unread.features = reason(self.unread_features, "feature files not read")
            .or_else(|| self.unread_scenarios(bound));
        unread.definitions = reason(cut_off, "files with step definitions not read");
        if !listed {
            let more = "the tree has more files than one run walks";
            unread.features = Some(more.to_owned());
            unread.add_sources(more);
        }
        let outside: Vec<&str> = outside
            .iter()
            .copied()
            .filter(|path| may_define_steps(path))
            .collect();
        if let Some(outside) = reason(
            outside.len(),
            "source files outside the requested scope, not read",
        ) {
            unread.add_sources(&outside);
        }
        if let Some(unsearched) = reason(
            self.unsearched,
            "source files not searched for step definitions",
        ) {
            unread.add_sources(&unsearched);
        }
        unread.helpers.extend(outside);
        check(&Input {
            features: self
                .features
                .iter()
                .map(|(path, text)| (path.as_str(), text.as_str()))
                .collect(),
            sources: texts
                .iter()
                .map(|(path, text)| (*path, text.as_str()))
                .collect(),
            step_list: bdd_config::read(dir),
            verified: self.verified,
            unread,
        })
    }
}

impl Collector {
    /// Says which functions run a scenario of a feature file that was not read.
    fn unread_scenarios(&self, bound: &[(String, u32, Option<String>)]) -> Option<String> {
        let mut unread = bound.iter().filter(|(_, _, feature)| {
            !feature.as_deref().is_some_and(|feature| {
                let name = feature.trim_start_matches(['.', '/']);
                self.features.keys().any(|path| {
                    path.strip_suffix(name)
                        .is_some_and(|before| before.is_empty() || before.ends_with('/'))
                })
            })
        });
        let (path, line, _) = unread.next()?;
        Some(format!(
            "functions bound to a scenario whose feature file was not read: {}; the first is \
             {path}:{line}",
            unread.count() + 1
        ))
    }
}

/// A file's bytes, or `None` when it is larger than `limit` or cannot be read.
fn read_up_to(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let size = std::fs::metadata(path).ok()?.len();
    (size <= limit).then(|| std::fs::read(path).ok()).flatten()
}

fn to_u64(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// What the BDD rules read.
pub(crate) struct Input<'a> {
    /// Path and text of the feature files to judge.
    pub(crate) features: Vec<(&'a str, &'a str)>,
    /// Path to text of the source files that may define steps or hold their helpers.
    pub(crate) sources: BTreeMap<&'a str, &'a str>,
    /// `.coding-bdd.json`, or why it cannot be used.
    pub(crate) step_list: Result<Option<StepList>, String>,
    /// `@verify` ids of tests, besides those in `sources`.
    pub(crate) verified: BTreeSet<String>,
    pub(crate) unread: Unread<'a>,
}

/// What the BDD rules found.
#[derive(Debug, Default)]
pub(crate) struct Report {
    pub(crate) findings: Vec<FamilyFinding>,
    pub(crate) scenarios_found: u64,
    pub(crate) checks: Vec<FamilyCheck>,
    /// Why some scenarios could not be judged.
    pub(crate) not_judged: Option<String>,
}

impl Report {
    /// Add the counters of this report to those of the code tests.
    pub(crate) fn add_to(&self, metrics: &mut TestsMetrics) {
        metrics.scenarios_found += self.scenarios_found;
        for finding in &self.findings {
            let counter = match finding.rule.as_str() {
                "skipped_test" => &mut metrics.skipped_tests,
                "empty_test" => &mut metrics.empty_tests,
                "scenario_without_check" => &mut metrics.scenarios_without_check,
                "step_without_check" => &mut metrics.steps_without_check,
                "absence_only" => &mut metrics.absence_only_scenarios,
                "unbound_step" => &mut metrics.unbound_steps,
                "unverified_scenario" => &mut metrics.unverified_scenarios,
                _ => continue,
            };
            *counter += 1;
        }
    }
}

/// The report when no feature file can be judged.
fn nothing_read(reason: &str) -> Report {
    Report {
        checks: RULES
            .iter()
            .map(|rule| not_computed(rule, reason))
            .collect(),
        ..Report::default()
    }
}

/// Apply the BDD rules.
pub(crate) fn check(input: &Input<'_>) -> Report {
    if input.features.is_empty() {
        let cut_off = input.unread.features.as_deref();
        return nothing_read(cut_off.unwrap_or("no feature files were read"));
    }
    let (features, foreign): (Vec<_>, Vec<_>) = input
        .features
        .iter()
        .map(|(path, text)| (*path, gherkin::parse(path, text)))
        .partition(|(_, feature)| gherkin::reads_language(&feature.language));
    let foreign = (!foreign.is_empty()).then(|| {
        format!(
            "feature files whose language is not English or Dutch: {}",
            foreign.len()
        )
    });
    if features.is_empty() {
        let reason = foreign.unwrap_or_default();
        return Report {
            not_judged: Some(reason.clone()),
            ..nothing_read(&reason)
        };
    }
    let unread = &input.unread;
    let index = StepIndex::build_partial(&input.sources, &unread.helpers, !unread.unlisted);
    let list = match &input.step_list {
        Ok(list) => list.as_ref().filter(|list| !list.is_empty()),
        Err(_) => None,
    };
    let partial = unread.steps(&index);
    let helpers = unread.helpers(&index);
    let gap = match &input.step_list {
        Err(reason) => Some(reason.clone()),
        Ok(_) if index.is_empty() && list.is_none() => Some(partial.clone().unwrap_or_else(|| {
            format!(
                "no step definitions of a supported framework and no {CONFIG_NAME} step list were \
                 read"
            )
        })),
        Ok(_) => None,
    };
    // Whether an executor runs the scenario has to be known as well.
    let unverified_gap = input
        .step_list
        .as_ref()
        .err()
        .or(partial.as_ref())
        .or(unread.tags.as_ref())
        .cloned();
    let verified = input
        .sources
        .iter()
        .flat_map(|(path, text)| gherkin::verify_tags(path, text))
        .map(|tag| tag.id)
        .chain(input.verified.iter().cloned())
        .collect();
    let mut rules = Rules {
        steps: Steps {
            index: &index,
            list,
            known: BTreeMap::new(),
            lookups: 0,
            comparisons: 0,
            unread_patterns: index.has_unread_patterns(),
        },
        judges_steps: gap.is_none(),
        partial: partial.is_some(),
        reports_unbound: !index.is_empty() && !index.has_unread_patterns() && partial.is_none(),
        verified: unverified_gap.is_none().then_some(verified),
        reported: BTreeSet::new(),
        undecided: 0,
        report: Report::default(),
    };
    for (path, feature) in &features {
        for scenario in &feature.scenarios {
            rules.scenario(path, scenario);
        }
    }
    let undecided = (rules.undecided > 0).then(|| {
        format!(
            "scenarios not judged because nothing is known about one of their steps: {}",
            rules.undecided
        )
    });
    let mut report = rules.report;
    report.checks = checks(
        &index,
        &Gaps {
            steps: gap.as_deref(),
            partial: partial.as_deref(),
            features: foreign.as_deref().or(unread.features.as_deref()),
            helpers: helpers.as_deref(),
            undecided: undecided.as_deref(),
            unverified: unverified_gap.as_deref(),
        },
    );
    let undecided = undecided.map(|undecided| match partial {
        Some(partial) => format!("{partial}; {undecided}"),
        None => undecided,
    });
    report.not_judged = gap.or(foreign).or(undecided).or(helpers);
    report
}

/// Why the rules could not be applied to everything.
struct Gaps<'a> {
    /// Nothing is known about any step.
    steps: Option<&'a str>,
    /// Not every file that says what the steps do was read.
    partial: Option<&'a str>,
    /// Feature files that were not judged.
    features: Option<&'a str>,
    /// Files that may hold helpers were not read.
    helpers: Option<&'a str>,
    /// Scenarios that were not judged.
    undecided: Option<&'a str>,
    /// `unverified_scenario` cannot be decided.
    unverified: Option<&'a str>,
}

fn not_computed(name: &str, reason: &str) -> FamilyCheck {
    FamilyCheck {
        name: name.to_owned(),
        status: FamilyCheckStatus::NotComputed,
        reason: Some(reason.to_owned()),
    }
}

/// `computed` without a reason, `unverified` with one.
fn computed(name: &str, reason: Option<&str>) -> FamilyCheck {
    FamilyCheck {
        name: name.to_owned(),
        status: if reason.is_some() {
            FamilyCheckStatus::Unverified
        } else {
            FamilyCheckStatus::Computed
        },
        reason: reason.map(str::to_owned),
    }
}

/// How far each rule could be applied, so that a missing finding does not read as a clean result.
fn checks(index: &StepIndex, gaps: &Gaps<'_>) -> Vec<FamilyCheck> {
    let unread_pattern = index.unread_pattern();
    let unread_pattern = unread_pattern.as_deref();
    let no_definitions =
        format!("the steps come from {CONFIG_NAME}; there are no step definitions");
    let rule = |name: &str, gap: Option<&str>, reason: Option<&str>| match gap {
        Some(gap) => not_computed(name, gap),
        None => computed(name, gaps.features.or(reason)),
    };
    let scenario = if let Some(gap) = gaps.steps {
        not_computed(
            "scenario_without_check",
            &format!("{gap}; only scenarios without a Then step are reported"),
        )
    } else {
        rule(
            "scenario_without_check",
            None,
            gaps.partial.or(gaps.helpers).or(gaps.undecided),
        )
    };
    let steps = gaps.steps.or(gaps.partial);
    let unbound = steps.or(index.is_empty().then_some(no_definitions.as_str()));
    // With an unread pattern, an executor may run a scenario that seems to have an unknown step.
    let may_run = unread_pattern.filter(|_| gaps.undecided.is_some());
    let mut unverified = rule("unverified_scenario", gaps.unverified, may_run);
    // A limit, not a failure: a tag in another language must not look like missing proof.
    unverified
        .reason
        .get_or_insert_with(|| TAG_LANGUAGES.to_owned());
    vec![
        scenario,
        rule("step_without_check", steps, gaps.helpers),
        rule("absence_only", steps, gaps.helpers.or(gaps.undecided)),
        rule("unbound_step", unbound, unread_pattern),
        unverified,
    ]
}

/// What is known about one step.
enum Meaning<'i> {
    /// The step was not matched because a bound was reached.
    Unread,
    /// Nothing matches the step.
    Unbound,
    Bound {
        checks: StepChecks,
        definitions: Vec<&'i StepDefinition>,
    },
}

/// Looks steps up in the step definitions and the step list.
struct Steps<'i> {
    index: &'i StepIndex,
    list: Option<&'i StepList>,
    known: BTreeMap<(StepRole, String), Rc<Meaning<'i>>>,
    lookups: usize,
    comparisons: usize,
    unread_patterns: bool,
}

impl<'i> Steps<'i> {
    fn exhausted(&self) -> bool {
        self.lookups >= MAX_STEP_LOOKUPS || self.comparisons >= MAX_COMPARISONS
    }

    fn meaning(&mut self, step: &Step, row: Option<&BTreeMap<String, String>>) -> Rc<Meaning<'i>> {
        self.lookups += 1;
        let text = match row {
            Some(row) => fill(&step.text, row),
            None => step.text.clone(),
        };
        if text.len() > MAX_STEP_BYTES || self.exhausted() {
            return Rc::new(Meaning::Unread);
        }
        let key = (step.role, text);
        if let Some(known) = self.known.get(&key) {
            return Rc::clone(known);
        }
        if self.known.len() >= MAX_DISTINCT_STEPS {
            return Rc::new(Meaning::Unread);
        }
        self.comparisons += self.index.len() + self.list.map_or(0, StepList::len);
        let definitions = self.index.matching(step.role, &key.1);
        let mut matches: Vec<StepChecks> = definitions
            .iter()
            .map(|definition| definition.checks)
            .collect();
        if let Some(list) = self.list {
            matches.extend(list.matching(&key.1));
        }
        let meaning = Rc::new(if matches.is_empty() {
            Meaning::Unbound
        } else {
            Meaning::Bound {
                checks: combine(&matches),
                definitions,
            }
        });
        self.known.insert(key, Rc::clone(&meaning));
        meaning
    }
}

/// What a step proves when any of `matches` may be the one that runs: the best of them.
fn combine(matches: &[StepChecks]) -> StepChecks {
    let asserting = || {
        matches
            .iter()
            .filter(|checks| checks.asserts || checks.checks_status)
    };
    let asserts = asserting().next().is_some();
    let checks_status = asserting().any(|checks| checks.checks_status);
    StepChecks {
        asserts,
        absence_only: asserts && !checks_status && asserting().all(|checks| checks.absence_only),
        checks_status,
    }
}

/// `text` with each `<column>` replaced by the cell of that column. Filling stops once the
/// result is over [`MAX_STEP_BYTES`].
fn fill(text: &str, row: &BTreeMap<String, String>) -> String {
    let mut filled = String::new();
    let mut rest = text;
    while filled.len() <= MAX_STEP_BYTES {
        let Some((before, after)) = rest.split_once('<') else {
            break;
        };
        filled.push_str(before);
        let cell = after
            .split_once('>')
            .and_then(|(column, tail)| Some((row.get(column.trim())?, tail)));
        if let Some((cell, tail)) = cell {
            filled.push_str(cell);
            rest = tail;
        } else {
            filled.push('<');
            rest = after;
        }
    }
    filled.push_str(rest);
    filled
}

/// What the steps of one scenario add up to.
#[derive(Clone, Copy)]
enum Verdict {
    Checks,
    AbsenceOnly,
    WithoutCheck,
    /// Nothing is known about a step the verdict depends on.
    Undecided,
}

struct Rules<'i> {
    steps: Steps<'i>,
    judges_steps: bool,
    /// Something unread may say that a step does check something.
    partial: bool,
    reports_unbound: bool,
    /// The `@verify` ids tests carry; `None` when they are not all known.
    verified: Option<BTreeSet<String>>,
    /// What has been reported about definitions and steps that scenarios share.
    reported: BTreeSet<(String, String)>,
    undecided: u64,
    report: Report,
}

impl Rules<'_> {
    fn scenario(&mut self, path: &str, scenario: &FeatureScenario) {
        self.report.scenarios_found += 1;
        let name = &scenario.name;
        let ids: Vec<String> = scenario
            .tags
            .iter()
            .filter_map(|tag| tag.strip_prefix("@verify="))
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .collect();
        let mut found = Vec::new();
        let mut add = |rule: &str, severity: &str, message: String, hint: &str| {
            let mut finding = finding(rule, severity, message, path, scenario.line, hint);
            finding.end_line = scenario.end_line.max(scenario.line);
            name_ids(&mut finding, &ids);
            found.push(finding);
        };
        if let Some((rule, severity, message, hint)) = not_running(scenario) {
            add(rule, severity, message, hint);
            self.report.findings.extend(found);
            return;
        }
        let steps: Vec<&Step> = scenario.background.iter().chain(&scenario.steps).collect();
        let has_then = steps.iter().any(|step| step.role == StepRole::Then);
        let (verdict, runs) = if self.judges_steps {
            self.judge(path, &steps, scenario)
        } else {
            // `not_judged` already says that no step could be judged.
            (Verdict::Checks, false)
        };
        let verdict = match verdict {
            Verdict::AbsenceOnly | Verdict::WithoutCheck if self.partial => Verdict::Undecided,
            verdict => verdict,
        };
        match verdict {
            _ if !has_then => add(
                "scenario_without_check",
                "warning",
                format!("Scenario `{name}` has no Then step"),
                "Add a Then step that checks the result.",
            ),
            Verdict::WithoutCheck => add(
                "scenario_without_check",
                "warning",
                format!("No Then step of scenario `{name}` checks anything"),
                "Make a Then step assert the result it describes.",
            ),
            Verdict::AbsenceOnly => add(
                "absence_only",
                "warning",
                format!(
                    "Scenario `{name}` only checks that something is absent, which also holds on \
                     an error page"
                ),
                "Also check something that must be there, or the response status.",
            ),
            Verdict::Undecided => self.undecided += 1,
            Verdict::Checks => {}
        }
        // An executor that knows every step runs the scenario, which is then its own test.
        if let Some(verified) = self.verified.as_ref().filter(|_| !runs) {
            for id in ids.iter().filter(|id| !verified.contains(*id)) {
                add(
                    "unverified_scenario",
                    "low",
                    format!("No test carries the @verify id of scenario `{name}`, `{id}`"),
                    "Tag the test that proves the scenario with this id.",
                );
            }
        }
        self.report.findings.extend(found);
    }

    /// The verdict over all example rows, and whether an executor may run the scenario. Reports
    /// what is wrong with single steps.
    ///
    /// The best row counts, because the tags of an Examples block are not read: a row without a
    /// check may be one that is skipped.
    fn judge(
        &mut self,
        path: &str,
        steps: &[&Step],
        scenario: &FeatureScenario,
    ) -> (Verdict, bool) {
        if scenario.examples.is_empty() {
            return self.judge_row(path, steps, None);
        }
        let mut best = Verdict::WithoutCheck;
        let mut runs = true;
        for row in &scenario.examples {
            if self.steps.exhausted() {
                return (Verdict::Undecided, true);
            }
            let (verdict, known) = self.judge_row(path, steps, Some(row));
            best = better(best, verdict);
            runs &= known;
        }
        (best, runs)
    }

    fn judge_row(
        &mut self,
        path: &str,
        steps: &[&Step],
        row: Option<&BTreeMap<String, String>>,
    ) -> (Verdict, bool) {
        let mut then_checks = false;
        let mut then_unknown = false;
        let mut unknown = false;
        let mut unbound = false;
        // Whether any step makes a check that fails on an error page.
        let mut presence = false;
        for step in steps {
            let then = step.role == StepRole::Then;
            let meaning = self.steps.meaning(step, row);
            self.step(path, step, &meaning);
            if let Meaning::Bound { checks, .. } = &*meaning {
                then_checks |= then && checks.asserts;
                presence |= checks.asserts && !checks.absence_only;
            } else {
                unknown = true;
                unbound |= matches!(*meaning, Meaning::Unbound);
                then_unknown |= then;
            }
        }
        let verdict = match (then_checks, presence) {
            (true, true) => Verdict::Checks,
            (true, false) if unknown => Verdict::Undecided,
            (true, false) => Verdict::AbsenceOnly,
            (false, _) if then_unknown => Verdict::Undecided,
            (false, _) => Verdict::WithoutCheck,
        };
        (verdict, !unbound || self.steps.unread_patterns)
    }

    /// Report a step nothing matches, or the definition of a Then step without a check, once.
    fn step(&mut self, path: &str, step: &Step, meaning: &Meaning<'_>) {
        let text = clamp_evidence(&step.text);
        let unchecked = |path: &str, line: u32| {
            finding(
                "step_without_check",
                "warning",
                format!("Then step `{text}` checks nothing"),
                path,
                line,
                "Assert the result the step describes.",
            )
        };
        let mut found: Vec<(String, FamilyFinding)> = Vec::new();
        match meaning {
            Meaning::Unbound if self.reports_unbound => found.push((
                format!("unbound {}", step.text),
                finding(
                    "unbound_step",
                    "warning",
                    format!("No step definition matches `{text}`"),
                    path,
                    step.line,
                    "Define the step or correct its text.",
                ),
            )),
            Meaning::Bound {
                checks,
                definitions,
            } if step.role == StepRole::Then && !checks.asserts && !self.partial => {
                if definitions.is_empty() {
                    found.push((format!("step {}", step.line), unchecked(path, step.line)));
                }
                // A Given or When definition is not at fault when a Then step uses it.
                for definition in definitions
                    .iter()
                    .filter(|definition| definition.role.is_none_or(|role| role == StepRole::Then))
                {
                    let mut finding = unchecked(&definition.path, definition.line);
                    finding.evidence = Some(clamp_evidence(&definition.pattern));
                    found.push((format!("definition {}", definition.line), finding));
                }
            }
            Meaning::Unread | Meaning::Unbound | Meaning::Bound { .. } => {}
        }
        for (key, finding) in found {
            if self.reported.insert((finding.path.clone(), key)) {
                self.report.findings.push(finding);
            }
        }
    }
}

/// The verdict that accuses the scenario least.
fn better(left: Verdict, right: Verdict) -> Verdict {
    let rank = |verdict: Verdict| match verdict {
        Verdict::Undecided => 0,
        Verdict::Checks => 1,
        Verdict::AbsenceOnly => 2,
        Verdict::WithoutCheck => 3,
    };
    if rank(right) < rank(left) {
        right
    } else {
        left
    }
}

/// The finding (rule, severity, message, hint) of a scenario that runs nothing.
fn not_running(
    scenario: &FeatureScenario,
) -> Option<(&'static str, &'static str, String, &'static str)> {
    let name = &scenario.name;
    let skip = scenario
        .tags
        .iter()
        .find(|tag| SKIP_TAGS.iter().any(|skip| tag.eq_ignore_ascii_case(skip)));
    if let Some(tag) = skip {
        return Some((
            "skipped_test",
            "low",
            format!("Scenario `{name}` is skipped ({tag})"),
            "Enable the scenario or delete it with a reason instead of skipping.",
        ));
    }
    if scenario.steps.is_empty() {
        return Some((
            "empty_test",
            "warning",
            format!("Scenario `{name}` has no steps, so it always passes"),
            "Write the steps or delete the scenario.",
        ));
    }
    (scenario.outline && scenario.examples.is_empty()).then(|| {
        (
            "empty_test",
            "warning",
            format!("Scenario outline `{name}` has no example rows, so it never runs"),
            "Add example rows or delete the outline.",
        )
    })
}

fn finding(
    rule: &str,
    severity: &str,
    message: String,
    path: &str,
    line: u32,
    hint: &str,
) -> FamilyFinding {
    FamilyFinding {
        rule: rule.to_owned(),
        severity: severity.to_owned(),
        message,
        path: path.to_owned(),
        start_line: line,
        end_line: line,
        evidence: None,
        heuristic: matches!(rule, "absence_only" | "unverified_scenario"),
        hint: hint.to_owned(),
        verify_ids: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_filled_once() {
        let row = BTreeMap::from([
            ("name".to_owned(), "<count>".to_owned()),
            ("count".to_owned(), "3".to_owned()),
        ]);
        assert_eq!(
            fill("<name> has < <count> of <other>", &row),
            "<count> has < 3 of <other>"
        );
        let long = BTreeMap::from([("x".to_owned(), "y".repeat(MAX_STEP_BYTES))]);
        let filled = fill(&"<x>".repeat(1_000), &long);
        assert!(filled.len() > MAX_STEP_BYTES && filled.len() < 4 * MAX_STEP_BYTES);
    }

    #[test]
    fn the_best_matching_definition_counts() {
        let acts = StepChecks::default();
        let absence = StepChecks {
            asserts: true,
            absence_only: true,
            checks_status: false,
        };
        let present = StepChecks {
            asserts: true,
            ..acts
        };
        assert!(!combine(&[acts, acts]).asserts);
        assert!(combine(&[acts, absence]).absence_only);
        assert!(!combine(&[absence, present]).absence_only);
    }

    #[test]
    fn a_file_that_cannot_be_kept_or_searched_is_unread() {
        let dir = std::env::temp_dir().join(format!("coding-bdd-unread-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let feature = "Feature: a\n  @verify=A-1\n  Scenario: b\n    Then it opens\n";
        let large = format!(
            "#[then(\"it opens\")]\nfn a() {{}}\n{}",
            " ".repeat(1 << 20)
        );
        std::fs::write(dir.join("large.rs"), large).expect("file");
        let run = |left_out: &[&str]| {
            let mut collector = Collector::new(true);
            collector.add("a.feature", feature);
            collector.add("b.rs", "#[then(\"it opens\")]\nfn b() {}\n");
            for path in left_out {
                collector.add_left_out(&dir, path);
            }
            let report = collector.finish(&dir, &[], true, &[]);
            (report.findings.len(), report.not_judged, report.checks)
        };
        std::fs::write(dir.join("b.rs"), "#[then(\"it opens\")]\nfn b() {}\n").expect("file");
        // Not checked, no check in the definition and no test with the id.
        let (findings, not_judged, _) = run(&[]);
        assert_eq!((findings, not_judged), (2, None));
        for path in ["large.rs", "gone.rs"] {
            let (findings, not_judged, checks) = run(&[path]);
            assert_eq!(findings, 0, "{path}");
            assert!(not_judged.is_some(), "{path}");
            assert!(
                checks
                    .iter()
                    .all(|check| check.status != FamilyCheckStatus::Computed),
                "{path}"
            );
        }
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn definitions_are_told_from_ordinary_calls() {
        assert!(defines_steps("a.rs", "#[cucumber::then(expr = \"x\")]"));
        assert!(!defines_steps("a.rs", "ready.then(|| 1)"));
        assert!(!defines_steps("a.rs", "#[param(minimum = 1)]"));
        assert!(defines_steps("a.ts", "Given('a cart', open)"));
        assert!(!defines_steps("a.ts", "load().then(open)"));
        assert!(defines_steps("a.py", "from behave import given"));
    }

    #[test]
    fn the_likeliest_definition_files_are_read_first() {
        let files = [
            ("src/app.py", 10),
            ("e2e/helpers/page.ts", 10),
            ("other/steps/login.ts", 10),
            ("e2e/steps/cart.ts", 10),
            ("docs/readme.md", 10),
            (CONFIG_NAME, 10),
        ];
        let paths = |max_files, max_bytes| {
            definition_paths("e2e/cart.feature", files.into_iter(), max_files, max_bytes)
                .into_iter()
                .collect::<Vec<_>>()
        };
        assert_eq!(paths(1, 100), [CONFIG_NAME, "e2e/steps/cart.ts"]);
        assert_eq!(
            paths(9, 20),
            [CONFIG_NAME, "e2e/steps/cart.ts", "other/steps/login.ts"]
        );
        assert_eq!(paths(9, 100).len(), 5);
    }
}
