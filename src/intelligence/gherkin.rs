//! Reads Gherkin feature files into scenarios with their steps, and the `@verify` ids that tests
//! carry.

use std::collections::{BTreeMap, BTreeSet};

use super::truncate;

/// The most bytes of inherited tags and background steps one file may copy into its scenarios.
/// Reading stops there.
const MAX_INHERITED_BYTES: usize = 16 * 1024 * 1024;
/// The most `Examples` cells kept per file. Every scenario keeps at least its first row.
const MAX_EXAMPLE_CELLS: usize = 20_000;
/// The longest column name kept, in bytes: it is copied into every row.
const MAX_COLUMN_BYTES: usize = 200;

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

/// Whether `parse` knows the keywords of a `# language:` code. The scenarios of a file in any
/// other language are read only as far as they use English keywords.
#[must_use]
pub fn reads_language(code: &str) -> bool {
    matches!(code, "en" | "nl")
}

/// Read one feature file. Never fails: what cannot be read is left out.
#[must_use]
pub fn parse(path: &str, text: &str) -> FeatureFile {
    let mut documents = documents(path, text).into_iter();
    let mut file = documents.next().unwrap_or_default();
    for document in documents {
        file.scenarios.extend(document.scenarios);
    }
    file
}

/// The `@verify` ids in one test source file: Rust comments, Python docstrings, comments and
/// markers, JavaScript and TypeScript titles, tag options and comments.
///
/// An id in any other string is test data, not a tag.
#[must_use]
pub fn verify_tags(path: &str, text: &str) -> Vec<VerifyTag> {
    let mut tags: Vec<VerifyTag> = super::verify_tags::scan(path, text)
        .tags
        .into_iter()
        .map(|placed| placed.tag)
        .collect();
    tags.sort_by(|a, b| (a.line, &a.id).cmp(&(b.line, &b.id)));
    tags.dedup();
    tags
}

/// The features of one file. Gherkin allows one; each further `Feature:` line starts another.
pub(super) fn documents(path: &str, text: &str) -> Vec<FeatureFile> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut last_delimiter = [None; DOC_STRING_DELIMITERS.len()];
    for (index, line) in text.lines().enumerate() {
        if let Some(delimiter) = delimiter_of(line.trim()) {
            last_delimiter[delimiter] = Some(index);
        }
    }
    let mut reader = Reader::new(path);
    for (index, line) in text.lines().enumerate() {
        reader.line(index, line.trim(), &last_delimiter);
        if reader.inherited > MAX_INHERITED_BYTES {
            break;
        }
    }
    reader.finish()
}

// ── Keywords ────────────────────────────────────────────────────────────────────────────────

const DOC_STRING_DELIMITERS: [&str; 2] = ["\"\"\"", "```"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header {
    Feature,
    Rule,
    Background,
    Scenario,
    Outline,
    Examples,
}

/// The keywords of one language. A step keyword without a role takes the role before it.
struct Dialect {
    headers: &'static [(&'static str, Header)],
    steps: &'static [(&'static str, Option<StepRole>)],
}

static ENGLISH: Dialect = Dialect {
    headers: &[
        ("Feature", Header::Feature),
        ("Business Need", Header::Feature),
        ("Ability", Header::Feature),
        ("Rule", Header::Rule),
        ("Background", Header::Background),
        ("Scenario Outline", Header::Outline),
        ("Scenario Template", Header::Outline),
        ("Scenario", Header::Scenario),
        ("Example", Header::Scenario),
        ("Examples", Header::Examples),
        ("Scenarios", Header::Examples),
    ],
    steps: &[
        ("Given ", Some(StepRole::Given)),
        ("When ", Some(StepRole::When)),
        ("Then ", Some(StepRole::Then)),
        ("And ", None),
        ("But ", None),
        ("* ", None),
    ],
};

static DUTCH: Dialect = Dialect {
    headers: &[
        ("Functionaliteit", Header::Feature),
        ("Regel", Header::Rule),
        ("Achtergrond", Header::Background),
        ("Abstract Scenario", Header::Outline),
        ("Scenario", Header::Scenario),
        ("Voorbeeld", Header::Scenario),
        ("Voorbeelden", Header::Examples),
    ],
    steps: &[
        ("Gegeven ", Some(StepRole::Given)),
        ("Stel ", Some(StepRole::Given)),
        ("Als ", Some(StepRole::When)),
        ("Wanneer ", Some(StepRole::When)),
        ("Dan ", Some(StepRole::Then)),
        ("En ", None),
        ("Maar ", None),
    ],
};

static ENGLISH_ONLY: &[&Dialect] = &[&ENGLISH];
static WITH_DUTCH: &[&Dialect] = &[&DUTCH, &ENGLISH];

/// The code in a `# language: nl` comment.
fn language_code(comment: &str) -> Option<&str> {
    let code = comment
        .strip_prefix('#')?
        .trim_start()
        .strip_prefix("language")?
        .trim_start()
        .strip_prefix(':')?
        .trim();
    let valid = !code.is_empty()
        && code.len() <= 20
        && code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    valid.then_some(code)
}

fn delimiter_of(line: &str) -> Option<usize> {
    DOC_STRING_DELIMITERS
        .iter()
        .position(|delimiter| line.starts_with(delimiter))
}

/// The cells of one table row, with `\|`, `\\` and `\n` unescaped.
fn table_cells(line: &str) -> Vec<String> {
    let mut cells = Vec::new();
    let mut cell = String::new();
    let mut chars = line.strip_prefix('|').unwrap_or(line).chars();
    while let Some(ch) = chars.next() {
        match ch {
            '|' => cells.push(std::mem::take(&mut cell).trim().to_owned()),
            '\\' => match chars.next() {
                Some('n') => cell.push('\n'),
                Some(escaped @ ('|' | '\\')) => cell.push(escaped),
                Some(other) => cell.extend(['\\', other]),
                None => cell.push('\\'),
            },
            other => cell.push(other),
        }
    }
    cells
}

// ── Reader ──────────────────────────────────────────────────────────────────────────────────

/// What the steps and tables of the current line belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Description,
    Background,
    Scenario,
    Examples,
}

struct Reader {
    documents: Vec<FeatureFile>,
    feature: FeatureFile,
    /// Whether a header was read, after which a language comment no longer counts.
    started: bool,
    section: Section,
    scenario: Option<FeatureScenario>,
    pending_tags: Vec<String>,
    feature_tags: Vec<String>,
    rule_tags: Vec<String>,
    in_rule: bool,
    feature_background: Vec<Step>,
    rule_background: Vec<Step>,
    role: StepRole,
    /// Whether a doc string can start here: only below a step.
    after_step: bool,
    doc_string: Option<usize>,
    columns: Option<Vec<String>>,
    inherited: usize,
    cells: usize,
}

impl Reader {
    fn new(path: &str) -> Self {
        Self {
            documents: Vec::new(),
            feature: FeatureFile {
                path: path.to_owned(),
                language: "en".to_owned(),
                ..FeatureFile::default()
            },
            started: false,
            section: Section::Description,
            scenario: None,
            pending_tags: Vec::new(),
            feature_tags: Vec::new(),
            rule_tags: Vec::new(),
            in_rule: false,
            feature_background: Vec::new(),
            rule_background: Vec::new(),
            role: StepRole::Given,
            after_step: false,
            doc_string: None,
            columns: None,
            inherited: 0,
            cells: 0,
        }
    }

    fn line(&mut self, index: usize, line: &str, last_delimiter: &[Option<usize>]) {
        let number = u32::try_from(index)
            .unwrap_or(u32::MAX - 1)
            .saturating_add(1);
        if let Some(delimiter) = self.doc_string {
            if line.starts_with(DOC_STRING_DELIMITERS[delimiter]) {
                self.doc_string = None;
                self.extend_to(number);
            }
            return;
        }
        if line.is_empty() {
            return;
        }
        if line.starts_with('#') {
            if !self.started
                && let Some(code) = language_code(line)
            {
                code.clone_into(&mut self.feature.language);
            }
            return;
        }
        if line.starts_with('@') {
            self.pending_tags.extend(
                line.split_whitespace()
                    .take_while(|token| !token.starts_with('#'))
                    .filter(|token| token.starts_with('@'))
                    .map(str::to_owned),
            );
            return;
        }
        if let Some((header, name)) = self.header(line) {
            self.open(header, name, number);
            return;
        }
        if line.starts_with('|') {
            self.after_step = false;
            if self.section == Section::Examples {
                self.example_row(line);
            }
            self.extend_to(number);
            return;
        }
        if self.after_step
            && let Some(delimiter) = delimiter_of(line)
            // An unclosed doc string would hide the rest of the file.
            && last_delimiter[delimiter].is_some_and(|last| last > index)
        {
            self.after_step = false;
            self.doc_string = Some(delimiter);
            return;
        }
        self.step(line, number);
    }

    fn dialects(&self) -> &'static [&'static Dialect] {
        if self.feature.language == "nl" {
            WITH_DUTCH
        } else {
            ENGLISH_ONLY
        }
    }

    fn header<'l>(&self, line: &'l str) -> Option<(Header, &'l str)> {
        self.dialects()
            .iter()
            .flat_map(|dialect| dialect.headers)
            .find_map(|(keyword, header)| {
                let name = line.strip_prefix(keyword)?.strip_prefix(':')?;
                Some((*header, name.trim()))
            })
    }

    fn open(&mut self, header: Header, name: &str, line: u32) {
        self.started = true;
        self.after_step = false;
        self.role = StepRole::Given;
        if header != Header::Examples {
            self.close_scenario();
        }
        match header {
            Header::Feature => {
                self.close_feature();
                name.clone_into(&mut self.feature.name);
                self.feature_tags = std::mem::take(&mut self.pending_tags);
                self.section = Section::Description;
            }
            Header::Rule => {
                self.in_rule = true;
                self.rule_tags = std::mem::take(&mut self.pending_tags);
                self.rule_background.clear();
                self.section = Section::Description;
            }
            Header::Background => self.section = Section::Background,
            Header::Scenario | Header::Outline => {
                self.open_scenario(name, line, header == Header::Outline);
            }
            Header::Examples => {
                self.pending_tags.clear();
                self.columns = None;
                self.section = Section::Examples;
                if let Some(scenario) = &mut self.scenario {
                    scenario.outline = true;
                }
                self.extend_to(line);
            }
        }
    }

    fn open_scenario(&mut self, name: &str, line: u32, outline: bool) {
        let own = std::mem::take(&mut self.pending_tags);
        let mut seen = BTreeSet::new();
        let tags: Vec<String> = self
            .feature_tags
            .iter()
            .chain(&self.rule_tags)
            .chain(&own)
            .filter(|tag| seen.insert(tag.as_str()))
            .cloned()
            .collect();
        let background: Vec<Step> = self
            .feature_background
            .iter()
            .chain(&self.rule_background)
            .cloned()
            .collect();
        self.inherited += tags.iter().map(|tag| tag.len() + 32).sum::<usize>()
            + background
                .iter()
                .map(|step| step.text.len() + 32)
                .sum::<usize>();
        self.scenario = Some(FeatureScenario {
            name: name.to_owned(),
            line,
            end_line: line,
            tags,
            outline,
            background,
            ..FeatureScenario::default()
        });
        self.section = Section::Scenario;
    }

    fn step(&mut self, line: &str, number: u32) {
        let found = self
            .dialects()
            .iter()
            .flat_map(|dialect| dialect.steps)
            .find_map(|(keyword, role)| Some((*role, line.strip_prefix(keyword)?)));
        let Some((role, text)) = found else {
            return;
        };
        let role = role.unwrap_or(self.role);
        let step = Step {
            role,
            text: text.trim().to_owned(),
            line: number,
        };
        match (self.section, &mut self.scenario) {
            (Section::Background, _) if self.in_rule => self.rule_background.push(step),
            (Section::Background, _) => self.feature_background.push(step),
            (Section::Scenario, Some(scenario)) => scenario.steps.push(step),
            _ => return,
        }
        self.role = role;
        self.after_step = true;
        self.extend_to(number);
    }

    fn example_row(&mut self, line: &str) {
        let Some(scenario) = &mut self.scenario else {
            return;
        };
        let cells = table_cells(line);
        let Some(columns) = &self.columns else {
            self.columns = Some(
                cells
                    .iter()
                    .map(|name| truncate(name, MAX_COLUMN_BYTES))
                    .collect(),
            );
            return;
        };
        if self.cells >= MAX_EXAMPLE_CELLS && !scenario.examples.is_empty() {
            return;
        }
        self.cells += cells.len();
        scenario
            .examples
            .push(columns.iter().cloned().zip(cells).collect());
    }

    fn extend_to(&mut self, line: u32) {
        if let Some(scenario) = &mut self.scenario {
            scenario.end_line = line;
        }
    }

    fn close_scenario(&mut self) {
        self.feature.scenarios.extend(self.scenario.take());
        self.columns = None;
    }

    /// End the feature read so far, unless nothing of it was read yet.
    fn close_feature(&mut self) {
        let next = FeatureFile {
            path: self.feature.path.clone(),
            language: self.feature.language.clone(),
            ..FeatureFile::default()
        };
        if !self.feature.name.is_empty() || !self.feature.scenarios.is_empty() {
            self.documents
                .push(std::mem::replace(&mut self.feature, next));
        }
        self.in_rule = false;
        self.rule_tags.clear();
        self.feature_background.clear();
        self.rule_background.clear();
    }

    fn finish(mut self) -> Vec<FeatureFile> {
        self.close_scenario();
        self.documents.push(self.feature);
        self.documents
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn steps(steps: &[Step]) -> Vec<(StepRole, &str, u32)> {
        steps
            .iter()
            .map(|step| (step.role, step.text.as_str(), step.line))
            .collect()
    }

    #[test]
    fn rules_backgrounds_and_tags_are_inherited() {
        let text = "\
@area # not @a-tag
Feature: Orders

  Prose with a Given in it.
  * and a bullet

  Background:
    Given a shop
    And a customer

  @verify=ORD.1 @smoke
  Scenario: Place an order
    When an order is placed
    Then it is stored
    But it is not paid
    * it has a number

  @paid
  Rule: Payment

    Background:
      Given a bank

    # @verify=NOT.1
    @verify=ORD.2
    Example: Pay
      And a card
      When it is paid

  Rule: Returns
    Scenario: Return
      Then it is returned
";
        let file = parse("specs/orders.feature", text);
        assert_eq!(file.path, "specs/orders.feature");
        assert_eq!(
            (file.name.as_str(), file.language.as_str()),
            ("Orders", "en")
        );
        assert_eq!(file.scenarios.len(), 3);

        let place = &file.scenarios[0];
        assert_eq!(place.name, "Place an order");
        assert_eq!((place.line, place.end_line), (12, 16));
        assert_eq!(place.tags, ["@area", "@verify=ORD.1", "@smoke"]);
        assert!(!place.outline);
        assert_eq!(
            steps(&place.background),
            [
                (StepRole::Given, "a shop", 8),
                (StepRole::Given, "a customer", 9)
            ]
        );
        assert_eq!(
            steps(&place.steps),
            [
                (StepRole::When, "an order is placed", 13),
                (StepRole::Then, "it is stored", 14),
                (StepRole::Then, "it is not paid", 15),
                (StepRole::Then, "it has a number", 16),
            ]
        );

        let pay = &file.scenarios[1];
        assert_eq!(pay.tags, ["@area", "@paid", "@verify=ORD.2"]);
        let background: Vec<&str> = pay.background.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(background, ["a shop", "a customer", "a bank"]);
        assert_eq!(pay.steps[0].role, StepRole::Given);
        assert_eq!(pay.steps[1].role, StepRole::When);

        let returned = &file.scenarios[2];
        assert_eq!(returned.tags, ["@area"]);
        assert_eq!(returned.background.len(), 2);
    }

    #[test]
    fn outlines_collect_every_examples_table() {
        let text = r"Feature: Sums
  Scenario Outline: Add <a>
    When I add <a> and <b>
      | not | an example |

    @fast
    Examples: small
      | a | b      |
      | 1 | x \| y |
      # a comment
      | 2 | \\ \n. |

    Scenarios: more
      | a |
      | 3 |
      | 4 | 5 |

  Scenario Template: No rows
    Then nothing
    Examples:
      | a |

  Scenario: Plain
    Then nothing
";
        let file = parse("a.feature", text);
        let add = &file.scenarios[0];
        assert!(add.outline);
        assert_eq!(add.steps.len(), 1);
        assert_eq!(add.steps[0].text, "I add <a> and <b>");
        assert_eq!(add.end_line, 16);
        let rows: Vec<Vec<(&str, &str)>> = add
            .examples
            .iter()
            .map(|row| row.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect())
            .collect();
        assert_eq!(
            rows,
            [
                vec![("a", "1"), ("b", "x | y")],
                vec![("a", "2"), ("b", "\\ \n.")],
                vec![("a", "3")],
                vec![("a", "4")],
            ]
        );
        assert!(file.scenarios[1].outline);
        assert_eq!(file.scenarios[1].examples, Vec::new());
        assert!(!file.scenarios[2].outline);
        assert_eq!(file.scenarios[2].tags, Vec::<String>::new());
    }

    #[test]
    fn doc_strings_are_not_steps() {
        let text = "Feature: Docs\n  Scenario: a\n    Given a text\n\n      \"\"\"json\n      Given not a step\n      ```\n      Scenario: not one\n      \"\"\"\n    And another\n      ```\n      Then not a step\n      ```\n    Then done\n  Scenario: b\n    Then an open one\n      \"\"\"\n    And still read\n";
        let file = parse("a.feature", text);
        assert_eq!(file.scenarios.len(), 2);
        assert_eq!(
            steps(&file.scenarios[0].steps),
            [
                (StepRole::Given, "a text", 3),
                (StepRole::Given, "another", 10),
                (StepRole::Then, "done", 14),
            ]
        );
        assert_eq!(file.scenarios[1].steps.len(), 2);
    }

    #[test]
    fn dutch_keywords_need_the_language_header() {
        let text = "\
# language: nl
@verify=NL.1
Functionaliteit: Bestellen
  Achtergrond:
    Gegeven een winkel
  Regel: Betalen
    Abstract Scenario: Betaal <bedrag>
      Stel een klant
      En een kaart
      Als de klant <bedrag> betaalt
      Wanneer de bank antwoordt
      Dan is er een bon
      Maar geen fout
      * een nummer
      Voorbeelden:
        | bedrag |
        | 10     |
    Voorbeeld: Weiger
      Dan is er een fout
";
        let file = parse("a.feature", text);
        assert_eq!(
            (file.name.as_str(), file.language.as_str()),
            ("Bestellen", "nl")
        );
        assert_eq!(file.scenarios.len(), 2);
        let pay = &file.scenarios[0];
        assert!(pay.outline);
        assert_eq!(pay.tags, ["@verify=NL.1"]);
        assert_eq!(steps(&pay.background), [(StepRole::Given, "een winkel", 5)]);
        assert_eq!(
            steps(&pay.steps),
            [
                (StepRole::Given, "een klant", 8),
                (StepRole::Given, "een kaart", 9),
                (StepRole::When, "de klant <bedrag> betaalt", 10),
                (StepRole::When, "de bank antwoordt", 11),
                (StepRole::Then, "is er een bon", 12),
                (StepRole::Then, "geen fout", 13),
                (StepRole::Then, "een nummer", 14),
            ]
        );
        assert_eq!(pay.examples[0]["bedrag"], "10");
        assert_eq!(file.scenarios[1].name, "Weiger");

        let without = parse("a.feature", text.split_once('\n').expect("two lines").1);
        assert_eq!(without.scenarios, Vec::new());
        assert!(reads_language("nl") && reads_language("en") && !reads_language("de"));
    }

    #[test]
    fn line_endings_and_a_byte_order_mark_do_not_matter() {
        let text = "\u{feff}Feature: a\r\n\r\n  Scenario: b\r\n    Given c\r\n    Then d\r\n";
        let file = parse("a.feature", text);
        assert_eq!(file.name, "a");
        assert_eq!(
            steps(&file.scenarios[0].steps),
            [(StepRole::Given, "c", 4), (StepRole::Then, "d", 5)]
        );
        assert_eq!(parse("a.feature", "").scenarios, Vec::new());
        assert_eq!(parse("a.feature", "| \\").name, "");
    }

    #[test]
    fn copies_of_inherited_text_are_bounded() {
        let long = "x".repeat(64 * 1024);
        let mut text = format!("@{long}\nFeature: a\n");
        text.push_str(&"Scenario: b\n".repeat(2_000));
        let file = parse("a.feature", &text);
        assert_ne!(file.scenarios.len(), 0);
        assert!(file.scenarios.len() <= MAX_INHERITED_BYTES / long.len() + 1);

        let row = "| 1 | 2 |\n";
        let text = format!(
            "Feature: a\nScenario Outline: b\nExamples:\n| a | b |\n{}Scenario Outline: c\nExamples:\n| a | b |\n{row}{row}",
            row.repeat(MAX_EXAMPLE_CELLS)
        );
        let file = parse("a.feature", &text);
        assert_eq!(file.scenarios[0].examples.len(), MAX_EXAMPLE_CELLS / 2);
        assert_eq!(file.scenarios[1].examples.len(), 1);
    }
}
