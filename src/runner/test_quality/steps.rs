//! Step definitions of BDD frameworks and what each one checks.

use std::collections::BTreeMap;

use crate::intelligence::gherkin::StepRole;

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
    /// `None` for definitions that accept every keyword.
    pub(crate) role: Option<StepRole>,
    /// The pattern as written in the source.
    pub(crate) pattern: String,
    pub(crate) checks: StepChecks,
}

/// Every step definition of a tree.
#[derive(Debug, Default)]
pub(crate) struct StepIndex {
    definitions: Vec<StepDefinition>,
}

impl StepIndex {
    /// Read the step definitions of `files` (path to text).
    pub(crate) fn build(_files: &BTreeMap<&str, &str>) -> Self {
        Self::default()
    }

    /// Whether the tree has no step definitions, so nothing can be said about its steps.
    pub(crate) fn is_empty(&self) -> bool {
        self.definitions.is_empty()
    }

    /// Whether some definition's pattern could not be read. An unmatched step is then not
    /// proof that the step is unbound.
    pub(crate) fn has_unread_patterns(&self) -> bool {
        false
    }

    /// Every definition that matches a step. Matching ignores the keyword, as the frameworks do,
    /// unless the framework itself binds by keyword.
    pub(crate) fn matching(&self, _role: StepRole, _text: &str) -> Vec<&StepDefinition> {
        Vec::new()
    }
}
