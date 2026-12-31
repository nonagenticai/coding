//! Tests and step definitions in languages whose steps and `@verify` ids are not read. Only that
//! they are there is recognised, so that nothing is concluded from what they may hold.

use super::{HOLDS_TESTS, is_test_path};

type Marks = &'static [&'static str];

/// Texts of which every file with step definitions of another runner holds at least one, by file
/// extension.
const RUNNERS: &[(&[&str], Marks)] = &[
    (
        &["java", "kt", "kts", "scala", "groovy"],
        &[
            "io.cucumber",
            "cucumber.api",
            "org.jbehave",
            "intuit.karate",
            "io.karatelabs",
        ],
    ),
    (&["go"], &["cucumber/godog", "DATA-DOG/godog", "gobdd"]),
    (
        &["cs", "fs", "vb"],
        &["TechTalk.SpecFlow", "Reqnroll", "Gherkin.Quick"],
    ),
    (
        &["rb"],
        &[
            "Given(", "When(", "Then(", "Given /", "When /", "Then /", "Given \"", "When \"",
            "Then \"", "Given '", "When '", "Then '",
        ],
    ),
    (&["php"], &["Behat\\"]),
    (&["swift"], &["Cucumberish", "CucumberSwift"]),
    (&["dart"], &["gherkin"]),
    (&["ex", "exs"], &["Cabbage", "WhiteBread"]),
    (
        &["c", "h", "cc", "cpp", "cxx", "hpp", "hh", "hxx"],
        &["cucumber-cpp"],
    ),
];
/// The same for runners in JavaScript and TypeScript, whose other step definitions are read.
pub(super) const SCRIPT_RUNNERS: Marks = &["jest-cucumber", "vitest-cucumber"];

fn extension(path: &str) -> String {
    path.rsplit_once('.')
        .map_or_else(String::new, |(_, extension)| extension.to_ascii_lowercase())
}

/// What a file of one of these languages holds when it defines steps; `None` for any other file.
pub(super) fn marks(path: &str) -> Option<Marks> {
    if path.split('/').any(|part| part == "node_modules") {
        return None;
    }
    let extension = extension(path);
    RUNNERS
        .iter()
        .find(|(extensions, _)| extensions.contains(&extension.as_str()))
        .map(|(_, marks)| *marks)
}

/// Whether a file defines steps for a runner that is not read.
pub(super) fn defines_steps(path: &str, text: &str) -> bool {
    let script = matches!(
        extension(path).as_str(),
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "tsx"
    );
    marks(path)
        .or(script.then_some(SCRIPT_RUNNERS))
        .is_some_and(|marks| marks.iter().any(|mark| text.contains(mark)))
}

/// Whether a file holds tests whose `@verify` ids are not read. `text` is empty when the file was
/// not read.
pub(super) fn hides_ids(path: &str, text: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let stem = name.split('.').next().unwrap_or(name).to_ascii_lowercase();
    marks(path).is_some()
        && (is_test_path(path)
            || ["test", "tests", "spec", "specs"]
                .iter()
                .any(|end| stem.ends_with(end))
            || HOLDS_TESTS.is_match(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_runners_are_recognised_by_their_text() {
        for (path, text) in [
            ("a/Steps.java", "import io.cucumber.java.en.Given;"),
            ("a/Steps.kt", "import io.cucumber.java8.En"),
            ("a/steps_test.go", "import \"github.com/cucumber/godog\""),
            ("a/Steps.cs", "using Reqnroll;"),
            ("a/steps.rb", "Given(/^a cart$/) do\nend\n"),
            (
                "a/cart.steps.ts",
                "import { loadFeature } from 'jest-cucumber';",
            ),
        ] {
            assert!(defines_steps(path, text), "{path}");
        }
        for (path, text) in [
            (
                "a/Cart.java",
                "// Given a cart, Then it is empty\nclass Cart {}",
            ),
            ("a/cart.ts", "import { createBdd } from 'playwright-bdd';"),
            ("a/cart.py", "import io.cucumber"),
            ("node_modules/a/steps.rb", "Given(/^a cart$/) do\nend\n"),
        ] {
            assert!(!defines_steps(path, text), "{path}");
        }
    }

    #[test]
    fn tests_whose_ids_are_not_read_are_recognised() {
        for (path, text) in [
            ("src/test/java/Cart.java", ""),
            ("Shop.Tests/CartTests.cs", ""),
            ("cart_test.go", ""),
            ("spec/cart_spec.rb", ""),
            ("src/Cart.java", "  @Test\n  void adds() {}"),
        ] {
            assert!(hides_ids(path, text), "{path}");
        }
        for path in ["src/Cart.java", "tests/cart.rs", "tests/cart.py", "a.md"] {
            assert!(!hides_ids(path, ""), "{path}");
        }
    }
}
