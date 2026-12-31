//! Finds BDD scenarios that promise a check their steps never make.
//!
//! What a step does comes from the step definitions of the tree and from `.coding-bdd.json` (see
//! [`super::bdd_config`]); when both exist, both apply. A step nothing is known about is never
//! taken for a step without a check: its scenario is counted as not judged. The same holds when a
//! file the verdict rests on was not read (see [`Unread`]).
//!
//! A tree can hold the features of several runners, of which some are not read. So each feature
//! file is judged on its own (see [`Standing`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;
use std::sync::LazyLock;

use regex::Regex;

use super::bdd_config::{self, CONFIG_NAME, StepList};
pub(crate) use super::steps::renames_steps;
use super::steps::{StepChecks, StepDefinition, StepIndex};
use super::{
    Import, TestLang, clamp_evidence, common_segments, is_support_path, is_test_name, name_ids,
    path_stem, scan_file, source_lang,
};
use crate::intelligence::gherkin::{self, FeatureFile, FeatureScenario, Step, StepRole};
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

/// The languages in which step definitions are read.
const STEP_LANGUAGES: [TestLang; 3] = [TestLang::JavaScript, TestLang::Python, TestLang::Rust];
/// Directories of build output and of copies of other projects.
const GENERATED_DIRECTORIES: &[&str] = &[
    "build",
    "dist",
    "generated",
    "node_modules",
    "third_party",
    "vendor",
];
/// A file of at least this many bytes is minified when its lines are longer than
/// [`MINIFIED_LINE_BYTES`] on average.
const MINIFIED_BYTES: usize = 32 * 1024;
const MINIFIED_LINE_BYTES: usize = 500;

/// The family of a language in which step definitions are read.
fn step_family(path: &str) -> Option<&'static str> {
    let family = source_lang(path)?.family();
    STEP_LANGUAGES
        .iter()
        .any(|lang| lang.family() == family)
        .then_some(family)
}

/// Whether a file may hold step definitions of a supported framework, or their helpers.
pub(crate) fn may_define_steps(path: &str) -> bool {
    let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
    step_family(path).is_some()
        && !name.contains(".min.")
        && !directory
            .split('/')
            .any(|part| GENERATED_DIRECTORIES.contains(&part))
}

fn is_minified(text: &str) -> bool {
    text.len() >= MINIFIED_BYTES && text.len() / text.lines().count().max(1) > MINIFIED_LINE_BYTES
}

/// Texts of which every file with step definitions holds at least one, for each group of file
/// extensions. A file that uses the step functions under a name another file gave them is the
/// exception, see [`renames_steps`].
pub(crate) const STEP_MARKS: [(&[&str], &[&str]); 3] = [
    (
        &["js", "jsx", "mjs", "cjs", "ts", "mts", "cts", "tsx"],
        &[
            "Given",
            "When",
            "Then",
            "Step(",
            "Step<",
            "Step as",
            "Step:",
            "createBdd",
            "defineParameterType",
        ],
    ),
    (
        &["py"],
        &[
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
        ],
    ),
    (&["rs"], &["cucumber", "#[given", "#[when", "#[then"]),
];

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

/// What is known about the step definitions of a tree of which few files are read.
#[derive(Debug, Default)]
pub(crate) struct StepFiles {
    /// The files that may define steps; `None` when they were not looked for.
    defining: Option<BTreeSet<String>>,
    /// What those files import, by the last part of its path.
    imports: BTreeMap<String, Vec<Import>>,
}

impl StepFiles {
    pub(crate) fn new(defining: Option<BTreeSet<String>>) -> Self {
        Self {
            defining,
            imports: BTreeMap::new(),
        }
    }

    /// Add what a file that defines steps imports.
    pub(crate) fn add_imports(&mut self, path: &str, text: &str) {
        let Some(lang) = source_lang(path).filter(|_| may_define_steps(path)) else {
            return;
        };
        for import in scan_file(path, lang, text).imports {
            let name = import.stem.rsplit('/').next().unwrap_or("").to_owned();
            self.imports.entry(name).or_default().push(import);
        }
    }

    pub(crate) fn defines(&self, path: &str) -> bool {
        self.defining
            .as_ref()
            .map_or_else(|| names_steps(path), |defining| defining.contains(path))
    }

    fn imports(&self, path: &str) -> bool {
        let stem = path_stem(path);
        self.imports
            .get(stem.rsplit('/').next().unwrap_or(stem))
            .is_some_and(|imports| imports.iter().any(|import| import.is_file(path)))
    }

    /// How likely a file is to matter for the steps, the likeliest first.
    fn rank(&self, path: &str) -> u8 {
        if self.defines(path) {
            0
        } else if self.imports(path) {
            1
        } else if is_support_path(path) {
            2
        } else {
            3
        }
    }
}

/// The files to read beside `feature` when only that file is checked: the step list, the sources
/// that define steps and their helpers, the likeliest and nearest first.
pub(crate) fn definition_paths<'a>(
    feature: &str,
    files: impl Iterator<Item = (&'a str, u64)>,
    known: &StepFiles,
    max_files: usize,
    max_bytes: u64,
) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    let mut candidates: Vec<(u8, usize, &str, u64)> = Vec::new();
    for (path, size) in files {
        if path == CONFIG_NAME {
            paths.insert(path.to_owned());
        } else if may_define_steps(path) {
            let distance = usize::MAX - common_segments(feature, path);
            candidates.push((known.rank(path), distance, path, size));
        }
    }
    candidates.sort_unstable();
    let mut total = 0_u64;
    let mut count = 0;
    for (_, _, path, size) in candidates {
        let with = total.saturating_add(size);
        if count < max_files && with <= max_bytes {
            total = with;
            count += 1;
            paths.insert(path.to_owned());
        }
    }
    paths
}

/// What was not read, by what depends on it.
#[derive(Debug, Default)]
pub(crate) struct Unread<'a> {
    /// Why feature files were not read.
    pub(crate) features: Option<String>,
    /// Why files known to define steps were not read, by language family.
    definitions: BTreeMap<&'static str, String>,
    /// Why files that may define steps were not read, by language family.
    sources: BTreeMap<&'static str, String>,
    /// Why files that may carry `@verify` ids were not read.
    pub(crate) tags: Option<String>,
    /// Source files that may hold helpers of the steps.
    pub(crate) helpers: Vec<&'a str>,
    /// Whether the tree has more files than `helpers` can name.
    pub(crate) unlisted: bool,
}

impl Unread<'_> {
    /// Note that these files, which define steps, were not read.
    pub(crate) fn add_definitions<'p>(&mut self, paths: impl IntoIterator<Item = &'p str>) {
        for (family, count) in by_family(paths) {
            self.definitions.entry(family).or_insert_with(|| {
                format!("files with step definitions not read: {count} ({family})")
            });
        }
    }

    /// Note that these files, about which nothing is known, were not read.
    pub(crate) fn add_sources<'p>(&mut self, what: &str, paths: impl IntoIterator<Item = &'p str>) {
        for (family, count) in by_family(paths) {
            let reason = format!("{what}: {count} ({family})");
            self.tags.get_or_insert_with(|| reason.clone());
            self.sources.entry(family).or_insert(reason);
        }
    }

    /// By language family, why the step definitions in `index` may not be all there are.
    fn steps(&self, index: &StepIndex) -> BTreeMap<&'static str, String> {
        let mut reasons = if index.is_empty() {
            BTreeMap::new()
        } else {
            self.sources.clone()
        };
        reasons.extend(self.definitions.clone());
        reasons
    }
}

/// How many of `paths` belong to each language family in which steps can be defined.
fn by_family<'p>(paths: impl IntoIterator<Item = &'p str>) -> BTreeMap<&'static str, usize> {
    let mut families = BTreeMap::new();
    for family in paths.into_iter().filter_map(step_family) {
        *families.entry(family).or_default() += 1;
    }
    families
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
    unsearched: Vec<String>,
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
        } else if step_family(path).is_some() {
            let ids = gherkin::verify_tags(path, text);
            self.verified.extend(ids.into_iter().map(|tag| tag.id));
            if !may_define_steps(path) || is_minified(text) {
                return;
            }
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
        } else if step_family(path).is_some() {
            let left = MAX_SEARCHED_TOTAL.saturating_sub(self.searched_bytes);
            if let Some(bytes) = read_up_to(&dir.join(path), MAX_SEARCHED_BYTES.min(left)) {
                self.searched_bytes += to_u64(bytes.len());
                self.add(path, &String::from_utf8_lossy(&bytes));
            } else if may_define_steps(path) {
                self.unsearched.push(path.to_owned());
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
        let families = by_family(defining.iter().copied());
        let mut wanted: Vec<&str> = self
            .defining
            .iter()
            .chain(&self.others)
            .map(String::as_str)
            .filter(|path| step_family(path).is_some_and(|family| families.contains_key(family)))
            .collect();
        wanted.sort_by_key(|path| (!defining.contains(path), !is_support_path(path), *path));
        let mut texts: BTreeMap<&str, String> = BTreeMap::new();
        let mut kept = 0_u64;
        let mut cut_off: Vec<&str> = Vec::new();
        for path in wanted {
            let left = MAX_SOURCE_BYTES - kept;
            let text = read_up_to(&dir.join(path), MAX_SOURCE_FILE_BYTES.min(left))
                .and_then(|bytes| String::from_utf8(bytes).ok());
            if let Some(text) = text {
                kept += to_u64(text.len());
                texts.insert(path, text);
            } else {
                if defining.contains(path) {
                    cut_off.push(path);
                }
                unread.helpers.push(path);
            }
        }
        unread.features = (self.unread_features > 0)
            .then(|| format!("feature files not read: {}", self.unread_features))
            .or_else(|| self.unread_scenarios(bound));
        unread.add_definitions(cut_off);
        if !listed {
            let more = "the tree has more files than one run walks";
            unread.features = Some(more.to_owned());
            for lang in STEP_LANGUAGES {
                unread.sources.insert(lang.family(), more.to_owned());
            }
            unread.tags = Some(more.to_owned());
        }
        let outside: Vec<&str> = outside
            .iter()
            .copied()
            .filter(|path| may_define_steps(path))
            .collect();
        unread.add_sources(
            "source files outside the requested scope, not read",
            outside.iter().copied(),
        );
        unread.add_sources(
            "source files not searched for step definitions",
            self.unsearched.iter().map(String::as_str),
        );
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
    /// Why some feature files were not read, not even for empty and skipped scenarios.
    pub(crate) unread_features: Option<String>,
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
    let unread = &input.unread;
    if input.features.is_empty() {
        let cut_off = unread.features.as_deref();
        return Report {
            unread_features: unread.features.clone(),
            ..nothing_read(cut_off.unwrap_or("no feature files were read"))
        };
    }
    let (features, foreign): (Vec<_>, Vec<_>) = input
        .features
        .iter()
        .map(|(path, text)| (*path, gherkin::parse(path, text)))
        .partition(|(_, feature)| gherkin::reads_language(&feature.language));
    let language = (!foreign.is_empty()).then(|| {
        format!(
            "feature files whose language is not English or Dutch: {}",
            foreign.len()
        )
    });
    let unread_features = language.clone().or_else(|| unread.features.clone());
    if features.is_empty() {
        return Report {
            unread_features,
            not_judged: language.clone(),
            ..nothing_read(language.as_deref().unwrap_or_default())
        };
    }
    let index = StepIndex::build_partial(&input.sources, &unread.helpers, !unread.unlisted);
    let partial = unread.steps(&index);
    let list = match &input.step_list {
        Ok(list) => list.as_ref().filter(|list| !list.is_empty()),
        Err(_) => None,
    };
    let gap = no_steps(input, &index, &partial);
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
        reports_unbound: !index.is_empty() && !index.has_unread_patterns(),
        partial: &partial,
        standing: Standing::Judged,
        judged: 0,
        cut_off: BTreeSet::new(),
        foreign: Vec::new(),
        verified: verified_ids(input, &partial, gap.as_deref()),
        reported: BTreeSet::new(),
        undecided: 0,
        assumed: BTreeSet::new(),
        report: Report::default(),
    };
    for (path, feature) in &features {
        rules.feature(path, feature);
    }
    let gaps = rules.gaps(gap, unread_features.clone());
    let mut report = rules.report;
    report.checks = checks(&index, &gaps);
    report.not_judged = gaps.not_judged(language);
    report.unread_features = unread_features;
    report
}

/// Why nothing is known about any step.
fn no_steps(
    input: &Input<'_>,
    index: &StepIndex,
    partial: &BTreeMap<&'static str, String>,
) -> Option<String> {
    match &input.step_list {
        Err(reason) => Some(reason.clone()),
        Ok(list) if index.is_empty() && list.as_ref().is_none_or(StepList::is_empty) => {
            Some(partial.values().next().cloned().unwrap_or_else(|| {
                format!(
                    "no step definitions of a supported framework and no {CONFIG_NAME} step list \
                     were read"
                )
            }))
        }
        Ok(_) => None,
    }
}

/// The `@verify` ids tests carry, or why they are not all known. Whether an executor runs a
/// scenario has to be known as well.
fn verified_ids(
    input: &Input<'_>,
    partial: &BTreeMap<&'static str, String>,
    gap: Option<&str>,
) -> Result<BTreeSet<String>, String> {
    let list = input.step_list.as_ref().err().map(String::as_str);
    let steps = gap.filter(|_| !partial.is_empty());
    if let Some(reason) = list.or(input.unread.tags.as_deref()).or(steps) {
        return Err(reason.to_owned());
    }
    Ok(input
        .sources
        .iter()
        .flat_map(|(path, text)| gherkin::verify_tags(path, text))
        .map(|tag| tag.id)
        .chain(input.verified.iter().cloned())
        .collect())
}

/// Why the rules could not be applied to everything.
#[derive(Debug, Default)]
struct Gaps {
    /// Nothing is known about any step.
    steps: Option<String>,
    /// For some feature files, not every file that says what the steps do was read.
    partial: Option<String>,
    /// Some feature files belong to a runner that is not read.
    foreign: Option<String>,
    /// Neither of those two holds for some feature file.
    some_judged: bool,
    /// Feature files that were not judged.
    features: Option<String>,
    /// Steps count as checking because of a file that was not read.
    assumed: Option<String>,
    /// Scenarios that were not judged.
    undecided: Option<String>,
    /// `unverified_scenario` cannot be decided.
    unverified: Option<String>,
}

impl Gaps {
    /// Why a verdict on the scenarios is missing, for a caller that shows one reason.
    fn not_judged(&self, language: Option<String>) -> Option<String> {
        let undecided = self
            .undecided
            .as_ref()
            .map(|undecided| match &self.partial {
                Some(partial) => format!("{partial}; {undecided}"),
                None => undecided.clone(),
            });
        self.steps
            .clone()
            .or_else(|| self.foreign.clone())
            .or(language)
            .or(undecided)
            .or_else(|| self.assumed.clone())
    }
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
fn checks(index: &StepIndex, gaps: &Gaps) -> Vec<FamilyCheck> {
    let unread_pattern = index.unread_pattern();
    let unread_pattern = unread_pattern.as_deref();
    let no_definitions =
        format!("the steps come from {CONFIG_NAME}; there are no step definitions");
    let partial = gaps.partial.as_deref();
    let foreign = gaps.foreign.as_deref();
    let assumed = gaps.assumed.as_deref();
    let undecided = gaps.undecided.as_deref();
    let features = gaps.features.as_deref();
    let rule = |name: &str, gap: Option<&str>, reason: Option<&str>| match gap {
        Some(gap) => not_computed(name, gap),
        None => computed(name, features.or(reason)),
    };
    let scenario = if let Some(gap) = &gaps.steps {
        not_computed(
            "scenario_without_check",
            &format!("{gap}; only scenarios without a Then step are reported"),
        )
    } else {
        rule(
            "scenario_without_check",
            None,
            partial.or(foreign).or(assumed).or(undecided),
        )
    };
    let all_partial = partial.filter(|_| !gaps.some_judged);
    let steps = gaps.steps.as_deref().or(all_partial);
    let some = partial.or(foreign);
    let unbound = steps.or(index.is_empty().then_some(no_definitions.as_str()));
    // With an unread pattern, an executor may run a scenario that seems to have an unknown step.
    let may_run = unread_pattern.filter(|_| undecided.is_some());
    let mut unverified = rule(
        "unverified_scenario",
        gaps.unverified.as_deref().or(all_partial),
        partial.or(may_run),
    );
    // A limit, not a failure: a tag in another language must not look like missing proof.
    unverified
        .reason
        .get_or_insert_with(|| TAG_LANGUAGES.to_owned());
    vec![
        scenario,
        rule("step_without_check", steps, some.or(assumed)),
        rule("absence_only", steps, some.or(assumed).or(undecided)),
        rule("unbound_step", unbound, some.or(unread_pattern)),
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

/// Whether it is only assumed that a step checks what it does.
fn is_assumed(definitions: &[&StepDefinition]) -> bool {
    definitions.iter().any(|definition| definition.assumed)
        && !definitions
            .iter()
            .any(|definition| definition.checks.asserts && !definition.assumed)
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

/// What can be said about the steps of one feature file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    Judged,
    /// A file that was not read may define its steps, or define them otherwise.
    Partial,
    /// Nothing defines any of its steps, so it belongs to a runner that is not read.
    Foreign,
}

struct Rules<'i> {
    steps: Steps<'i>,
    judges_steps: bool,
    reports_unbound: bool,
    /// By language family, why not every step definition was read.
    partial: &'i BTreeMap<&'static str, String>,
    /// Of the feature file being judged.
    standing: Standing,
    /// How many feature files have [`Standing::Judged`].
    judged: usize,
    /// The reasons for the feature files with [`Standing::Partial`].
    cut_off: BTreeSet<&'i str>,
    /// The feature files with [`Standing::Foreign`].
    foreign: Vec<String>,
    /// The `@verify` ids tests carry, or why they are not all known.
    verified: Result<BTreeSet<String>, String>,
    /// What has been reported about definitions and steps that scenarios share.
    reported: BTreeSet<(String, String)>,
    undecided: u64,
    /// Path and line of the steps that count as checking because a file was not read.
    assumed: BTreeSet<(String, u32)>,
    report: Report,
}

impl<'i> Rules<'i> {
    fn feature(&mut self, path: &str, feature: &FeatureFile) {
        self.standing = if self.judges_steps {
            self.standing(feature)
        } else {
            Standing::Judged
        };
        match self.standing {
            Standing::Judged => self.judged += 1,
            Standing::Partial => {}
            Standing::Foreign => self.foreign.push(path.to_owned()),
        }
        for scenario in &feature.scenarios {
            self.scenario(path, scenario);
        }
    }

    /// One runner reads one language, so only the unread files in the language of the
    /// definitions a feature file uses can matter for it. Without such a definition any of them
    /// can, unless every step is a configured one.
    fn standing(&mut self, feature: &FeatureFile) -> Standing {
        let mut bound = false;
        let mut in_code = false;
        let mut unbound = false;
        let mut unread = false;
        for scenario in &feature.scenarios {
            let rows: Vec<Option<&BTreeMap<String, String>>> = if scenario.examples.is_empty() {
                vec![None]
            } else {
                scenario.examples.iter().map(Some).collect()
            };
            for row in rows {
                if bound && self.partial.is_empty() || self.steps.exhausted() {
                    return Standing::Judged;
                }
                for step in scenario.background.iter().chain(&scenario.steps) {
                    let meaning = self.steps.meaning(step, row);
                    let definitions = match &*meaning {
                        Meaning::Bound { definitions, .. } => definitions,
                        Meaning::Unbound => {
                            unbound = true;
                            continue;
                        }
                        Meaning::Unread => {
                            unread = true;
                            continue;
                        }
                    };
                    bound = true;
                    for family in definitions
                        .iter()
                        .filter_map(|definition| step_family(&definition.path))
                    {
                        in_code = true;
                        if let Some(reason) = self.partial.get(family) {
                            self.cut_off.insert(reason);
                            return Standing::Partial;
                        }
                    }
                }
            }
        }
        if !in_code
            && (unbound || unread)
            && let Some(reason) = self.partial.values().next()
        {
            self.cut_off.insert(reason);
            return Standing::Partial;
        }
        let runs = feature
            .scenarios
            .iter()
            .any(|scenario| not_running(scenario).is_none());
        if bound || unread || !runs || self.steps.unread_patterns {
            Standing::Judged
        } else {
            Standing::Foreign
        }
    }

    /// Why the rules could not be applied to everything. `steps` says why nothing is known about
    /// any step.
    fn gaps(&self, steps: Option<String>, features: Option<String>) -> Gaps {
        let foreign = self.foreign.first().map(|first| {
            format!(
                "feature files of which no step matches a step definition or configured step, so \
                 that they belong to a runner that is not read: {}; the first is {first}",
                self.foreign.len()
            )
        });
        let partial = self.cut_off.first().map(|reason| (*reason).to_owned());
        let all_foreign = self.judged == 0 && partial.is_none();
        let undecided = (self.undecided > 0).then(|| {
            format!(
                "scenarios not judged because nothing is known about one of their steps: {}",
                self.undecided
            )
        });
        let assumed = self.assumed.first().map(|(path, line)| {
            format!(
                "steps that count as checking because they may check through a source file that \
                 was not read: {}; the first is {path}:{line}",
                self.assumed.len()
            )
        });
        Gaps {
            steps: steps.or_else(|| foreign.clone().filter(|_| all_foreign)),
            partial,
            foreign,
            some_judged: self.judged > 0,
            features,
            assumed,
            undecided,
            unverified: self.verified.as_ref().err().cloned(),
        }
    }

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
        let (verdict, runs) = if self.judges_steps && self.standing != Standing::Foreign {
            self.judge(path, &steps, scenario)
        } else {
            // The checks already say that no step could be judged.
            (Verdict::Checks, false)
        };
        let verdict = match verdict {
            Verdict::AbsenceOnly | Verdict::WithoutCheck if self.standing == Standing::Partial => {
                Verdict::Undecided
            }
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
        if let Ok(verified) = &self.verified
            && !runs
            && self.standing != Standing::Partial
        {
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
        // The same two, by what was read alone.
        let mut then_read = false;
        let mut presence_read = false;
        let mut assumed: Vec<(StepRole, u32)> = Vec::new();
        for step in steps {
            let then = step.role == StepRole::Then;
            let meaning = self.steps.meaning(step, row);
            self.step(path, step, &meaning);
            if let Meaning::Bound {
                checks,
                definitions,
            } = &*meaning
            {
                let present = checks.asserts && !checks.absence_only;
                then_checks |= then && checks.asserts;
                presence |= present;
                if checks.asserts && is_assumed(definitions) {
                    assumed.push((step.role, step.line));
                } else {
                    then_read |= then && checks.asserts;
                    presence_read |= present;
                }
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
        let all = !(then_read && presence_read);
        let assumed = assumed
            .into_iter()
            .filter(|(role, _)| all || *role == StepRole::Then)
            .map(|(_, line)| (path.to_owned(), line));
        self.assumed.extend(assumed);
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
            Meaning::Unbound if self.reports_unbound && self.standing == Standing::Judged => found
                .push((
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
            } if step.role == StepRole::Then
                && !checks.asserts
                && self.standing != Standing::Partial =>
            {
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
            "// filler\n".repeat(120_000)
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
            let known = StepFiles::default();
            definition_paths(
                "e2e/cart.feature",
                files.into_iter(),
                &known,
                max_files,
                max_bytes,
            )
            .into_iter()
            .collect::<Vec<_>>()
        };
        assert_eq!(paths(1, 100), [CONFIG_NAME, "e2e/steps/cart.ts"]);
        assert_eq!(
            paths(9, 20),
            [CONFIG_NAME, "e2e/steps/cart.ts", "other/steps/login.ts"]
        );
        assert_eq!(paths(9, 100).len(), 5);

        // Once the defining files are known, their names no longer matter and their helpers follow.
        let mut known = StepFiles::new(Some(BTreeSet::from(["src/app.py".to_owned()])));
        known.add_imports("src/app.py", "from other.money import total\n");
        let files = files.into_iter().chain([("lib/other/money.py", 10)]);
        assert_eq!(
            definition_paths("e2e/cart.feature", files, &known, 2, 100)
                .into_iter()
                .collect::<Vec<_>>(),
            [CONFIG_NAME, "lib/other/money.py", "src/app.py"]
        );
    }

    /// @verify=VB-07
    #[test]
    fn an_unread_file_matters_only_where_it_can() {
        let dir = std::env::temp_dir().join(format!("coding-bdd-reach-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("dist")).expect("dir");
        let steps = "from pytest_bdd import then\n\n\n@then('it opens')\ndef opens(client):\n    \
                     client.look()\n";
        std::fs::write(dir.join("steps.py"), steps).expect("file");
        let large = "Then('it opens', () => {});\n".repeat(50_000);
        for path in ["client.ts", "dist/client.ts"] {
            std::fs::write(dir.join(path), &large).expect("file");
        }
        let minified = format!("Then('it opens',e);{}", "a();".repeat(20_000));
        let run = |feature: &str, left_out: &str, min: bool| {
            let mut collector = Collector::new(true);
            collector.add("a.feature", feature);
            collector.add("steps.py", steps);
            if min {
                collector.add("bundle.js", &minified);
            }
            collector.add_left_out(&dir, left_out);
            let report = collector.finish(&dir, &[], true, &[]);
            let rules: Vec<String> = report
                .findings
                .into_iter()
                .map(|found| found.rule)
                .collect();
            (rules, report.not_judged)
        };
        let feature = "Feature: a\n  Scenario: b\n    Then it opens\n";
        let expected = ["step_without_check", "scenario_without_check"].map(str::to_owned);
        for (path, min) in [("client.ts", false), ("dist/client.ts", true)] {
            assert_eq!(run(feature, path, min), (expected.to_vec(), None), "{path}");
        }
        // The unread file may be the one that defines the steps of this feature.
        let unknown = feature.replace("opens", "closes");
        let (rules, not_judged) = run(&unknown, "client.ts", false);
        assert_eq!(rules, [] as [String; 0]);
        assert!(not_judged.is_some_and(|reason| reason.contains("step definitions not read")),);
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn generated_and_copied_files_define_no_steps() {
        assert!(may_define_steps("e2e/steps/cart.ts"));
        assert!(may_define_steps("src/builder.ts"));
        for path in [
            "web/dist/steps.js",
            "node_modules/a/steps.js",
            "vendor/a/steps.py",
            "build/steps.js",
            "public/steps.min.js",
            "src/Steps.java",
        ] {
            assert!(!may_define_steps(path), "{path}");
        }
    }
}
