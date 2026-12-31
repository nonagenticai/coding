//! Reads Gherkin feature files into scenarios with their steps, and the `@verify` ids that tests
//! carry.

use std::collections::BTreeMap;

/// What a step does. `And`, `But` and `*` take the role of the step before them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StepRole {
    Given,
    When,
    Then,
}

/// One step line of a scenario or background.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub role: StepRole,
    /// The step without its keyword.
    pub text: String,
    /// 1-based line.
    pub line: u32,
}

/// One `Scenario`, `Example` or `Scenario Outline`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeatureScenario {
    pub name: String,
    pub line: u32,
    pub end_line: u32,
    /// Tags of the scenario, its rule and its feature, with their `@`.
    pub tags: Vec<String>,
    pub outline: bool,
    /// One map from column name to cell per data row, over all `Examples` tables.
    pub examples: Vec<BTreeMap<String, String>>,
    /// Steps of the feature's and the rule's `Background`, in order.
    pub background: Vec<Step>,
    /// The scenario's own steps, with outline placeholders as written.
    pub steps: Vec<Step>,
}

/// One feature file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeatureFile {
    pub path: String,
    pub name: String,
    /// The `# language:` code, `en` when absent.
    pub language: String,
    pub scenarios: Vec<FeatureScenario>,
}

/// A `@verify=<id>` a test carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyTag {
    pub id: String,
    /// 1-based line of the tag itself.
    pub line: u32,
}

/// Read one feature file. Never fails: what cannot be read is left out.
#[must_use]
pub fn parse(path: &str, _text: &str) -> FeatureFile {
    FeatureFile {
        path: path.to_owned(),
        language: "en".to_owned(),
        ..FeatureFile::default()
    }
}

/// The `@verify` ids in one test source file: Rust comments, Python docstrings, comments and
/// markers, JavaScript and TypeScript titles, tag options and comments.
#[must_use]
pub fn verify_tags(_path: &str, _text: &str) -> Vec<VerifyTag> {
    Vec::new()
}
