//! BDD scenarios that cannot fail (#331): the Gherkin rules of the `tests` analysis family and
//! the `tests` type of composite code validation for feature files.
//!
//! Verify tags: VB-01 (Then steps that check nothing), VB-02 (imported helpers), VB-03 (absence
//! only), VB-04 (findings name the acceptance criterion), VB-05 (`.coding-bdd.json`), VB-06
//! (outlines and Dutch keywords).

use std::collections::BTreeSet;

use coding::domain::{
    AnalyzeFamily, AnalyzeScope, AnalyzeSpec, InlineFile, JobInput, JobKind, Source,
};
use coding::intelligence::validation::{validate_code, validate_code_with};
use coding::runner::exec::{self, Cancellation};
use coding::runner::result::{FamilyCheckStatus, TestsReport};
use coding::runner::spec::RunnerSpec;
use coding::workspace::{Tree, TreeFile};

const STEP_CHECKS: [&str; 3] = [
    "scenario_without_check",
    "step_without_check",
    "absence_only",
];

async fn analyze_scoped(name: &str, files: &[(&str, &str)], scope: AnalyzeScope) -> TestsReport {
    let work = std::env::temp_dir().join(format!("coding-bdd-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    let files = files
        .iter()
        .map(|(path, text)| InlineFile {
            path: (*path).to_owned(),
            text: (*text).to_owned(),
        })
        .collect();
    let spec = RunnerSpec {
        job_id: "job-bdd".to_owned(),
        tenant_id: "tenant-test".to_owned(),
        kind: JobKind::Analyze,
        attempt: 1,
        workspace_id: None,
        deadline_seconds: 300,
        input: JobInput {
            source: Some(Source::Inline { files }),
            analyze: Some(AnalyzeSpec {
                families: vec![AnalyzeFamily::Tests],
                scope,
                ..AnalyzeSpec::default()
            }),
            ..JobInput::default()
        },
        files_upload: None,
        artifact_upload: None,
        build_upload: None,
        dependency_cache: None,
        no_cache: false,
    };
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, &work).await;
    let _ = std::fs::remove_dir_all(&work);
    result.analysis[0].families[0]
        .tests
        .clone()
        .expect("tests report")
}

async fn analyze(name: &str, files: &[(&str, &str)]) -> TestsReport {
    analyze_scoped(name, files, AnalyzeScope::default()).await
}

/// `path: rule severity line` of every finding.
fn verdicts(report: &TestsReport) -> Vec<String> {
    let mut lines: Vec<String> = report
        .findings
        .iter()
        .map(|finding| {
            format!(
                "{}: {} {} {}",
                finding.path, finding.rule, finding.severity, finding.start_line
            )
        })
        .collect();
    lines.sort();
    lines
}

fn check<'a>(report: &'a TestsReport, name: &str) -> (FamilyCheckStatus, &'a str) {
    let check = report
        .checks
        .iter()
        .find(|check| check.name == name)
        .unwrap_or_else(|| panic!("no check {name}"));
    (check.status, check.reason.as_deref().unwrap_or(""))
}

const CART_FEATURE: &str = "Feature: cart
  Scenario: total
    Given an empty cart
    When I add an apple
    Then I see the total 3
";

const PLAYWRIGHT_ACTS: &str = "import { createBdd } from 'playwright-bdd';
const { Given, When, Then } = createBdd();

Given('an empty cart', async ({ page }) => {
  await page.goto('/cart');
});
When('I add an apple', async ({ page }) => {
  await page.click('#apple');
});
Then('I see the total {int}', async ({ page }, total) => {
  // expect(page.locator('#total')).toHaveText(total)
  await page.click('#total');
});
";

const PYTEST_ACTS: &str = "from pytest_bdd import given, parsers, then, when


@given('an empty cart')
def empty_cart(client):
    client.open('/cart')


@when('I add an apple')
def add_apple(client):
    client.click('apple')


@then(parsers.parse('I see the total {total:d}'))
def see_total(client, total):
    client.click('total')
";

const CUCUMBER_ACTS: &str = "use cucumber::{given, then, when};

#[given(\"an empty cart\")]
async fn empty_cart(world: &mut World) {
    world.open(\"/cart\").await;
}

#[when(\"I add an apple\")]
async fn add_apple(world: &mut World) {
    world.click(\"apple\").await;
}

#[then(expr = \"I see the total {int}\")]
async fn see_total(world: &mut World, total: u32) {
    world.click(\"total\").await;
}
";

/// @verify=VB-01
#[tokio::test]
async fn a_then_step_that_checks_nothing_is_reported_with_its_scenario() {
    for (name, path, steps, line) in [
        ("playwright", "e2e/steps/cart.ts", PLAYWRIGHT_ACTS, 10..=10),
        ("pytest", "tests/steps/test_cart.py", PYTEST_ACTS, 14..=15),
        ("cucumber", "tests/steps/cart.rs", CUCUMBER_ACTS, 13..=14),
    ] {
        let files = [("features/cart.feature", CART_FEATURE), (path, steps)];
        let report = analyze(name, &files).await;
        let mut rules: Vec<(&str, &str)> = report
            .findings
            .iter()
            .map(|finding| (finding.rule.as_str(), finding.path.as_str()))
            .collect();
        rules.sort_unstable();
        assert_eq!(
            rules,
            [
                ("scenario_without_check", "features/cart.feature"),
                ("step_without_check", path),
            ],
            "{name}: {:?}",
            report.findings
        );
        for finding in &report.findings {
            assert_eq!(finding.severity, "warning");
            if finding.path == path {
                assert!(line.contains(&finding.start_line), "{name}: {finding:?}");
            } else {
                assert_eq!((finding.start_line, finding.end_line), (2, 5));
            }
        }
        assert_eq!(report.metrics.scenarios_found, 1);
        assert_eq!(report.metrics.scenarios_without_check, 1);
        assert_eq!(report.metrics.steps_without_check, 1);
        for rule in STEP_CHECKS {
            assert_eq!(check(&report, rule), (FamilyCheckStatus::Computed, ""));
        }
    }
}

/// @verify=VB-01
#[tokio::test]
async fn a_shared_definition_is_reported_once_and_a_scenario_needs_a_then() {
    let feature = "Feature: cart
  Background:
    Given an empty cart

  Scenario: one
    Then I see the total 1

  Scenario: two
    When I add an apple
    Then I see the total 2

  Scenario: no check at all
    When I add an apple
";
    let files = [
        ("features/cart.feature", feature),
        ("e2e/steps/cart.ts", PLAYWRIGHT_ACTS),
    ];
    let report = analyze("shared", &files).await;
    assert_eq!(
        verdicts(&report),
        [
            "e2e/steps/cart.ts: step_without_check warning 10",
            "features/cart.feature: scenario_without_check warning 12",
            "features/cart.feature: scenario_without_check warning 5",
            "features/cart.feature: scenario_without_check warning 8",
        ]
    );
}

/// @verify=VB-02
#[tokio::test]
async fn a_then_step_that_asserts_is_a_check() {
    let files = [
        ("features/cart.feature", CART_FEATURE),
        (
            "e2e/steps/cart.ts",
            "import { createBdd } from 'playwright-bdd';
import { checkTotal } from '../helpers/cart';
const { Given, When, Then } = createBdd();

Given('an empty cart', async ({ page }) => { await page.goto('/cart'); });
When('I add an apple', async ({ page }) => { await page.click('#apple'); });
Then('I see the total {int}', async ({ page }, total: number) => {
  await checkTotal(page, total);
});
",
        ),
        (
            "e2e/helpers/cart.ts",
            "import { expect } from '@playwright/test';
export async function checkTotal(page, total) {
  await expect(page.locator('#total')).toHaveText(String(total));
}
",
        ),
    ];
    let report = analyze("helper", &files).await;
    assert_eq!(verdicts(&report), [] as [String; 0]);
    assert_eq!(report.metrics.scenarios_found, 1);
}

/// @verify=VB-02
#[tokio::test]
async fn a_step_with_one_asserting_definition_and_a_background_check_count() {
    let feature = "Feature: roles
  Background:
    Given I am logged in
    Then I see the menu

  Scenario: background checks
    When I open the page

  Scenario: two definitions
    Then I see my name
";
    let files = [
        ("features/roles.feature", feature),
        (
            "e2e/steps/roles.ts",
            "import { createBdd } from 'playwright-bdd';
const { Given, When, Then } = createBdd();

Given('I am logged in', async ({ page }) => { await page.goto('/login'); });
When('I open the page', async ({ page }) => { await page.goto('/'); });
Then('I see the menu', async ({ page }) => { await expect(page.locator('nav')).toBeVisible(); });
Then('I see my name', async ({ page }) => { await expect(page.locator('b')).toHaveText('A'); });
",
        ),
        (
            "e2e/steps/admin.ts",
            "import { createBdd } from 'playwright-bdd';
const { Then } = createBdd();

Then('I see my name', async ({ page }) => { await page.click('#name'); });
",
        ),
    ];
    let report = analyze("several", &files).await;
    assert_eq!(verdicts(&report), [] as [String; 0]);
}

/// @verify=VB-03
#[tokio::test]
async fn a_scenario_that_only_checks_absence_is_reported() {
    let feature = "Feature: errors
  Scenario: only absence
    When I open the page
    Then I do not see an error

  Scenario: absence and status
    When I open the page
    Then the page loads
    And I do not see an error
";
    let files = [
        ("features/errors.feature", feature),
        (
            "e2e/steps/errors.ts",
            "import { createBdd } from 'playwright-bdd';
const { When, Then } = createBdd();

When('I open the page', async ({ page }) => { await page.goto('/'); });
Then('I do not see an error', async ({ page }) => {
  await expect(page.locator('body')).not.toContainText('error');
});
Then('the page loads', async ({ page }) => {
  const response = await page.goto('/');
  expect(response.status()).toBe(200);
});
",
        ),
    ];
    let report = analyze("absence", &files).await;
    assert_eq!(
        verdicts(&report),
        ["features/errors.feature: absence_only warning 2"]
    );
    assert_eq!(report.metrics.absence_only_scenarios, 1);
}

/// @verify=VB-04
#[tokio::test]
async fn a_finding_names_the_acceptance_criterion() {
    let files = [
        (
            "tests/cart.rs",
            "//! Cart tests, @verify=CART-9.

fn helper() {}

/// Adds up.
///
/// @verify=CART-1
#[test]
fn total() {
    add(1, 2);
}

#[test]
fn untagged() {
    add(1, 2);
}
",
        ),
        (
            "e2e/cart.spec.ts",
            "test('shows the total @verify=CART-2', async ({ page }) => {
  await page.goto('/cart');
});
",
        ),
        (
            "features/cart.feature",
            "Feature: cart

  @verify=CART-1
  Scenario: total
    Then the total is right

  @verify=CART-9
  Scenario: proved by a whole file
    Then the total is right

  @verify=CART-3
  Scenario: nobody proves this
    Then the total is right
",
        ),
    ];
    let report = analyze("criteria", &files).await;
    let named: Vec<String> = report
        .findings
        .iter()
        .map(|finding| {
            let ids = finding.verify_ids.join(",");
            format!(
                "{}:{} {} [{ids}]",
                finding.path, finding.start_line, finding.rule
            )
        })
        .collect();
    assert_eq!(
        named,
        [
            "e2e/cart.spec.ts:1 assertion_free [CART-2]",
            "tests/cart.rs:9 assertion_free [CART-1]",
            "tests/cart.rs:14 assertion_free []",
            "features/cart.feature:12 unverified_scenario [CART-3]",
        ]
    );
    for finding in &report.findings {
        for id in &finding.verify_ids {
            assert!(finding.message.contains(id.as_str()), "{finding:?}");
        }
    }
    assert_eq!(report.findings[3].severity, "low");
    assert_eq!(report.metrics.unverified_scenarios, 1);
}

const WALK_FEATURE: &str = "Feature: walk
  Scenario: a real check
    Given I open \"/start\"
    Then I expect to see \"Welcome\"

  Scenario: only absence
    Given I open \"/start\"
    Then I expect not to see \"error\"

  Scenario: absence and status
    Given I open \"/start\"
    Then I expect not to see \"error\"
    And the response status is 200

  Scenario: only acts
    Given I open \"/start\"
    Then I click \"#next\"
";

const STEP_LIST: &str = r#"{
  "$comment": "steps of the fixed executor",
  "act": ["I open {string}", "I click {string}"],
  "check": ["I expect to see {string}"],
  "checkAbsence": ["I expect not to see {string}"],
  "checkStatus": ["^the response status is \\d+$"]
}"#;

/// @verify=VB-05
#[tokio::test]
async fn a_fixed_step_list_is_read_from_configuration() {
    let feature = ("walk/start.feature", WALK_FEATURE);
    let with = analyze("list", &[feature, (".coding-bdd.json", STEP_LIST)]).await;
    assert_eq!(
        verdicts(&with),
        [
            "walk/start.feature: absence_only warning 6",
            "walk/start.feature: scenario_without_check warning 15",
            "walk/start.feature: step_without_check warning 17",
        ]
    );
    for rule in STEP_CHECKS {
        assert_eq!(check(&with, rule), (FamilyCheckStatus::Computed, ""));
    }
    assert_eq!(
        check(&with, "unbound_step").0,
        FamilyCheckStatus::NotComputed
    );

    let without = analyze("no-list", &[feature]).await;
    assert_eq!(verdicts(&without), [] as [String; 0]);
    assert_eq!(without.metrics.scenarios_found, 4);
    for rule in STEP_CHECKS.into_iter().chain(["unbound_step"]) {
        let (status, reason) = check(&without, rule);
        assert_eq!(status, FamilyCheckStatus::NotComputed, "{rule}");
        assert!(reason.contains("no step definitions"), "{rule}: {reason}");
    }
}

/// @verify=VB-05
#[tokio::test]
async fn an_invalid_or_incomplete_step_list_never_reads_as_clean() {
    let feature = ("walk/start.feature", WALK_FEATURE);
    for (name, text, expected) in [
        ("syntax", "{", "not valid JSON"),
        ("key", r#"{"checks": []}"#, "unknown key"),
        ("pattern", r#"{"check": ["^("]}"#, "not usable"),
    ] {
        let report = analyze(name, &[feature, (".coding-bdd.json", text)]).await;
        assert_eq!(verdicts(&report), [] as [String; 0], "{name}");
        for rule in STEP_CHECKS {
            let (status, reason) = check(&report, rule);
            assert_eq!(status, FamilyCheckStatus::NotComputed, "{name} {rule}");
            assert!(reason.contains(expected), "{name}: {reason}");
        }
    }
    let partial = r#"{"act": ["I open {string}"], "check": ["I expect to see {string}"]}"#;
    let report = analyze("partial", &[feature, (".coding-bdd.json", partial)]).await;
    assert_eq!(verdicts(&report), [] as [String; 0]);
    let (status, reason) = check(&report, "scenario_without_check");
    assert_eq!(status, FamilyCheckStatus::Unverified);
    assert!(reason.ends_with(": 3"), "{reason}");
}

const DUTCH_FEATURE: &str = "# language: nl
Functionaliteit: winkelwagen

  Scenario: totaal
    Gegeven een lege wagen
    Als ik een appel toevoeg
    Dan zie ik het totaal 1
    En klik ik op betalen
";

const OUTLINE_FEATURE: &str = "Feature: outline
  Scenario Outline: no rows
    Given an empty cart
    Then I see the total <total>

    Examples:
      | total |

  Scenario Outline: rows
    Given an empty cart
    Then I see <what>

    Examples:
      | what        |
      | the total 1 |
      | a discount  |

  Scenario: no steps

  @wip
  Scenario: later
    Given an empty cart
";

const CART_STEPS: &str = "from pytest_bdd import given, parsers, then, when


@given('een lege wagen')
@given('an empty cart')
def empty_cart(client):
    client.open('/cart')


@when('ik een appel toevoeg')
def add_apple(client):
    client.click('apple')


@then(parsers.parse('zie ik het totaal {total:d}'))
@then(parsers.parse('I see the total {total:d}'))
def see_total(client, total):
    assert client.total() == total


@then('klik ik op betalen')
def pay(client):
    client.click('pay')


@then('I see a discount')
def see_discount(client):
    assert client.discount()
";

/// @verify=VB-06
#[tokio::test]
async fn outlines_and_dutch_keywords_are_read() {
    let files = [
        ("features/totaal.feature", DUTCH_FEATURE),
        ("features/outline.feature", OUTLINE_FEATURE),
        ("tests/steps/test_cart.py", CART_STEPS),
    ];
    let report = analyze("outline", &files).await;
    let found = verdicts(&report);
    assert_eq!(found.len(), 4, "{found:?}");
    assert_eq!(
        found[..3],
        [
            "features/outline.feature: empty_test warning 18",
            "features/outline.feature: empty_test warning 2",
            "features/outline.feature: skipped_test low 21",
        ]
    );
    // The Dutch "En" takes the role of the Dan step before it.
    assert!(
        found[3].starts_with("tests/steps/test_cart.py: step_without_check"),
        "{found:?}"
    );
    assert_eq!(report.metrics.scenarios_found, 5);
    assert_eq!(report.metrics.empty_tests, 2);
    assert_eq!(report.metrics.skipped_tests, 1);
}

#[tokio::test]
async fn an_unbound_step_is_reported_only_when_all_definitions_were_read() {
    let feature = "Feature: cart
  Scenario: total
    Given an empty cart
    When I add a pear
    Then I see the total 3
";
    let steps = PLAYWRIGHT_ACTS.replace("page.click('#total')", "expect(page).toHaveText(total)");
    let files = [
        ("features/cart.feature", feature),
        ("e2e/steps/cart.ts", steps.as_str()),
        ("other/steps/fruit.ts", "export const fruit = 1;\n"),
    ];
    let expected = ["features/cart.feature: unbound_step warning 4"];
    let report = analyze("unbound", &files).await;
    assert_eq!(verdicts(&report), expected);
    assert_eq!(report.metrics.unbound_steps, 1);

    // A file outside the scope matters only when it defines steps.
    let scope = AnalyzeScope {
        exclude: vec!["other/**".to_owned()],
        ..AnalyzeScope::default()
    };
    let scoped = analyze_scoped("scoped-other", &files, scope.clone()).await;
    assert_eq!(verdicts(&scoped), expected);
    assert_eq!(
        check(&scoped, "unbound_step"),
        (FamilyCheckStatus::Computed, "")
    );
    let mut files = files;
    files[2].1 = "import { createBdd } from 'playwright-bdd';\nconst { When } = createBdd();\n\
                  When('I add a pear', async ({ page }) => { await page.click('#pear'); });\n";
    let scoped = analyze_scoped("scoped", &files, scope).await;
    assert_eq!(verdicts(&scoped), [] as [String; 0]);
    let (status, reason) = check(&scoped, "unbound_step");
    assert_eq!(status, FamilyCheckStatus::NotComputed);
    assert!(reason.contains("scope"), "{reason}");
    assert!(reason.contains("other/steps/fruit.ts"), "{reason}");

    // A pattern built at run time may be the one that matches.
    let dynamic = steps.replace("'I add an apple'", "buildPattern('apple')");
    let files = [
        ("features/cart.feature", feature),
        ("e2e/steps/cart.ts", dynamic.as_str()),
    ];
    let unread = analyze("dynamic", &files).await;
    assert_eq!(verdicts(&unread), [] as [String; 0]);
    let (status, reason) = check(&unread, "unbound_step");
    assert_eq!(status, FamilyCheckStatus::Unverified);
    assert!(reason.contains("e2e/steps/cart.ts:7"), "{reason}");
}

const PYTHON_ORDERS: [(&str, &str); 3] = [
    (
        "api/tests/orders.feature",
        "Feature: orders\n  Scenario: open\n    When I open the orders\n    \
         Then I get 2 orders\n",
    ),
    (
        "api/tests/steps/test_orders.py",
        "from pytest_bdd import parsers, then, when\n\n\n\
         @when('I open the orders', target_fixture='orders')\n\
         def orders(client):\n    return client.orders()\n\n\n\
         @then(parsers.parse('I get {count:d} orders'))\n\
         def count(orders, count):\n    assert len(orders) == count\n",
    ),
    (
        "jobs/pipeline.py",
        "from zenml import step\n\n\n@step(name='load')\ndef load():\n    pass\n",
    ),
];
/// Its first step is one of another suite in the tree as well.
const INVOICE_FEATURE: &str = "Feature: invoice
  Scenario: send
    Given an empty cart
    When the invoice is sent
    Then the customer owes 3
";
const INVOICE_STEPS: &str = "import io.cucumber.java.en.Then;

class InvoiceSteps {
  @Then(\"the customer owes {int}\")
  void owes(int total) { assertEquals(total, customer.debt()); }
}
";

/// The Java suite is not read, so a step without a definition may be one of its steps.
///
/// @verify=VB-06
#[tokio::test]
async fn no_step_is_called_unbound_next_to_a_runner_that_is_not_read() {
    let cart = PLAYWRIGHT_ACTS.replace("page.click('#total')", "expect(page).toHaveText(total)");
    let steps = "billing/src/main/java/InvoiceSteps.java";
    let feature = "billing/features/invoice.feature";
    let mut files = PYTHON_ORDERS.to_vec();
    files.extend([
        ("web/features/cart.feature", CART_FEATURE),
        ("web/e2e/steps/cart.ts", cart.as_str()),
        (feature, INVOICE_FEATURE),
        (steps, INVOICE_STEPS),
        (
            "billing/features/new.feature",
            "Feature: new\n  Scenario: a\n    Then it is new\n",
        ),
    ]);
    let report = analyze("java", &files).await;
    assert_eq!(verdicts(&report), [] as [String; 0]);
    assert_eq!(report.metrics.scenarios_found, 4);
    let (status, reason) = check(&report, "unbound_step");
    assert_eq!(status, FamilyCheckStatus::NotComputed);
    assert!(reason.contains(steps), "{reason}");
    let (status, reason) = check(&report, "scenario_without_check");
    assert_eq!(status, FamilyCheckStatus::Unverified);
    assert!(reason.contains("new.feature"), "{reason}");

    // Kotlin is a language the family does not read at all, and a scope reads no other file.
    for (name, path, exclude) in [
        ("kotlin", "billing/InvoiceSteps.kt", None),
        ("java-scope", steps, Some(steps.to_owned())),
    ] {
        let files = [
            ("web/e2e/steps/cart.ts", cart.as_str()),
            (feature, INVOICE_FEATURE),
            (path, INVOICE_STEPS),
        ];
        let scope = AnalyzeScope {
            exclude: exclude.into_iter().collect(),
            ..AnalyzeScope::default()
        };
        let report = analyze_scoped(name, &files, scope).await;
        assert_eq!(verdicts(&report), [] as [String; 0], "{name}");
        let (status, reason) = check(&report, "unbound_step");
        assert_eq!(status, FamilyCheckStatus::NotComputed, "{name}");
        assert!(reason.contains(path), "{name}: {reason}");
    }

    // One feature file on its own says why it is not judged.
    let tree = tree_of(&[
        (feature, INVOICE_FEATURE.as_bytes()),
        ("web/e2e/steps/cart.ts", cart.as_bytes()),
        (steps, INVOICE_STEPS.as_bytes()),
    ]);
    let report = validate_code(&tree, "ws", feature, "tests").expect("report");
    let result = &report.results["tests"];
    assert_eq!(
        (result.status.as_str(), result.issues.len()),
        ("not_computed", 0)
    );
    let reason = result.reason.as_deref().unwrap_or_default();
    assert!(reason.contains(steps), "{reason}");
}

/// @verify=VB-06
#[tokio::test]
async fn a_feature_without_any_definition_is_one_low_finding() {
    let cart = PLAYWRIGHT_ACTS.replace("page.click('#total')", "expect(page).toHaveText(total)");
    let typo = CART_FEATURE.replace("an apple", "a pear");
    let mut files = PYTHON_ORDERS.to_vec();
    files.extend([
        ("web/features/cart.feature", typo.as_str()),
        ("web/e2e/steps/cart.ts", cart.as_str()),
        (
            "web/features/new.feature",
            "Feature: new\n  Scenario: a\n    Given a thing\n    Then it is new\n\n  \
             Scenario: b\n    Then it is old\n",
        ),
    ]);
    let report = analyze("unmatched", &files).await;
    assert_eq!(
        verdicts(&report),
        [
            "web/features/cart.feature: unbound_step warning 4",
            "web/features/new.feature: unbound_step low 2",
        ]
    );
    let low = report
        .findings
        .iter()
        .find(|finding| finding.severity == "low");
    let message = &low.expect("finding").message;
    assert!(
        message.contains("something else runs the feature"),
        "{message}"
    );
    assert_eq!(
        check(&report, "unbound_step"),
        (FamilyCheckStatus::Computed, "")
    );
    for rule in STEP_CHECKS {
        let (status, reason) = check(&report, rule);
        assert_eq!(status, FamilyCheckStatus::Unverified, "{rule}");
        assert!(
            reason.contains("web/features/new.feature"),
            "{rule}: {reason}"
        );
    }

    let alone = analyze("unmatched-alone", &files[4..]).await;
    assert_eq!(
        verdicts(&alone),
        ["web/features/new.feature: unbound_step low 2"]
    );
    for rule in STEP_CHECKS {
        let (status, reason) = check(&alone, rule);
        assert_eq!(status, FamilyCheckStatus::NotComputed, "{rule}");
        assert!(reason.contains("new.feature"), "{rule}: {reason}");
    }
}

/// @verify=VB-06
#[tokio::test]
async fn step_definitions_in_a_build_directory_are_read() {
    let feature = "Feature: job
  Scenario: run
    Given I am logged in
    When I start the job
    Then the job is done
";
    let common = "import { createBdd } from 'playwright-bdd';
const { Given } = createBdd();
Given('I am logged in', async ({ page }) => { await page.goto('/login'); });
";
    let job = "import { createBdd } from 'playwright-bdd';
const { When, Then } = createBdd();
When('I start the job', async ({ page }) => { await page.click('#start'); });
Then('the job is done', async ({ page }) => { await expect(page).toHaveTitle('Done'); });
";
    for directory in ["build", "dist", "generated", "vendor", "third_party"] {
        let path = format!("steps/{directory}/job.ts");
        let files = [
            ("features/job.feature", feature),
            ("steps/common.ts", common),
            (path.as_str(), job),
        ];
        let report = analyze(directory, &files).await;
        assert_eq!(verdicts(&report), [] as [String; 0], "{directory}");
        for rule in STEP_CHECKS.into_iter().chain(["unbound_step"]) {
            let expected = (FamilyCheckStatus::Computed, "");
            assert_eq!(check(&report, rule), expected, "{directory} {rule}");
        }
    }
}

/// @verify=VB-01
#[tokio::test]
async fn a_rust_step_that_may_fail_in_an_unknown_way_is_undecided() {
    let steps = |body: &str| {
        CUCUMBER_ACTS.replace(
            "async fn see_total(world: &mut World, total: u32) {",
            &format!("async fn see_total(world: &mut World, total: u32) {{\n    {body}"),
        )
    };
    let run = async |name: &str, body: &str| {
        let steps = steps(body);
        let files = [
            ("features/cart.feature", CART_FEATURE),
            ("tests/steps/cart.rs", steps.as_str()),
        ];
        analyze(name, &files).await
    };
    // It only clicks.
    let report = run("clicks", "").await;
    assert_eq!(report.metrics.steps_without_check, 1);
    assert_eq!(report.metrics.scenarios_without_check, 1);

    for (name, body) in [
        ("parse", "world.text.parse::<u32>().unwrap();"),
        ("field", "world.result.as_ref().expect(\"success\");"),
        (
            "dropped",
            "let client = world.client.as_ref().unwrap();\n    let _ = client.find(css).await;",
        ),
    ] {
        let report = run(name, body).await;
        assert_eq!(verdicts(&report), [] as [String; 0], "{name}");
        for rule in STEP_CHECKS {
            let (status, reason) = check(&report, rule);
            assert_eq!(status, FamilyCheckStatus::Unverified, "{name} {rule}");
            assert!(
                reason.ends_with(": 1; the first is features/cart.feature:5"),
                "{name} {rule}: {reason}"
            );
        }
    }
}

/// An unresolved `then` may define any step.
///
/// @verify=VB-06
#[tokio::test]
async fn a_step_decorator_that_cannot_be_resolved_leaves_unbound_steps_undecided() {
    let mut files = PYTHON_ORDERS.to_vec();
    let feature = files[0].1.replace("I get 2 orders", "I see 2 orders");
    files[0].1 = feature.as_str();
    let report = analyze("resolved", &files).await;
    assert_eq!(
        verdicts(&report),
        ["api/tests/orders.feature: unbound_step warning 4"]
    );
    files.push((
        "api/tests/steps/test_more.py",
        "from acme.testing import then\n\n\n@then('I see 2 orders')\ndef see():\n    pass\n",
    ));
    let report = analyze("unresolved", &files).await;
    assert_eq!(verdicts(&report), [] as [String; 0]);
    let (status, reason) = check(&report, "unbound_step");
    assert_eq!(status, FamilyCheckStatus::Unverified);
    assert!(
        reason.contains("api/tests/steps/test_more.py:4"),
        "{reason}"
    );
}

/// @verify=VB-04
#[tokio::test]
async fn an_id_that_a_test_in_an_unread_language_may_carry_is_not_missing() {
    let feature = "Feature: cart\n  @verify=CART-1\n  Scenario: total\n    Then it is right\n";
    let files = [
        ("proof/cart.feature", feature),
        ("src/Cart.java", "class Cart {}\n"),
        (
            "src/test/java/CartTest.java",
            "class CartTest {\n  /** @verify=CART-1 */\n  @Test\n  \
             void total() { assertEquals(1, sum()); }\n}\n",
        ),
    ];
    let report = analyze("java-ids", &files).await;
    assert_eq!(verdicts(&report), [] as [String; 0]);
    let (status, reason) = check(&report, "unverified_scenario");
    assert_eq!(status, FamilyCheckStatus::NotComputed);
    assert!(reason.contains("src/test/java/CartTest.java"), "{reason}");

    let report = analyze("no-java-tests", &files[..2]).await;
    assert_eq!(
        verdicts(&report),
        ["proof/cart.feature: unverified_scenario low 3"]
    );
}

/// @verify=VB-06
#[tokio::test]
async fn a_function_bound_to_a_scenario_is_judged_through_its_feature() {
    let feature = "Feature: cart
  Scenario: total
    Given an empty cart
    Then I see nothing
";
    let steps = "from pytest_bdd import given, scenario, then


@scenario('features/cart.feature', 'total')
def test_total():
    pass


@given('an empty cart')
def empty_cart(client):
    client.open('/cart')


@then('I see nothing')
def see_nothing(client):
    client.look()
";
    let files = [
        ("tests/test_cart.py", steps),
        ("tests/features/cart.feature", feature),
    ];
    let report = analyze("bound", &files).await;
    assert_eq!(
        verdicts(&report),
        [
            "tests/features/cart.feature: scenario_without_check warning 2",
            "tests/test_cart.py: step_without_check warning 14",
        ]
    );
    let alone = analyze("bound-alone", &files[..1]).await;
    assert_eq!(verdicts(&alone), [] as [String; 0]);
    let (status, reason) = check(&alone, "scenario_without_check");
    assert_eq!(status, FamilyCheckStatus::NotComputed);
    assert!(reason.contains("tests/test_cart.py:"), "{reason}");
}

#[tokio::test]
async fn a_feature_in_an_unread_language_is_not_judged() {
    let feature = "# language: de
Funktionalit\u{e4}t: Warenkorb

  Scenario: Summe
    Gegeben sei ein leerer Warenkorb
    Dann sehe ich die Summe 1
";
    let files = [
        ("features/korb.feature", feature),
        ("e2e/steps/cart.ts", PLAYWRIGHT_ACTS),
    ];
    let report = analyze("language", &files).await;
    assert_eq!(verdicts(&report), [] as [String; 0]);
    let (status, reason) = check(&report, "scenario_without_check");
    assert_eq!(status, FamilyCheckStatus::NotComputed);
    assert!(reason.contains("language"), "{reason}");
}

#[tokio::test]
async fn a_tree_without_feature_files_says_so() {
    let files = [("tests/test_a.py", "def test_a():\n    assert run() == 1\n")];
    let report = analyze("none", &files).await;
    assert_eq!(
        check(&report, "scenario_without_check"),
        (FamilyCheckStatus::NotComputed, "no feature files were read")
    );
}

fn tree_of(files: &[(&str, &[u8])]) -> Tree {
    files
        .iter()
        .map(|(path, data)| ((*path).to_owned(), TreeFile::regular(data.to_vec(), false)))
        .collect()
}

#[test]
fn validation_code_judges_one_feature_file() {
    let status = |files: &[(&str, &[u8])]| {
        let report = validate_code(&tree_of(files), "ws", files[0].0, "tests").expect("report");
        let result = report.results["tests"].clone();
        assert_eq!(report.status, result.status);
        (result.status, result.issues, result.reason, result.note)
    };
    let cart = ("features/cart.feature", CART_FEATURE.as_bytes());
    let steps = ("e2e/steps/cart.ts", PLAYWRIGHT_ACTS.as_bytes());

    let (state, issues, _, note) = status(&[cart, steps]);
    assert_eq!(state, "invalid");
    assert_eq!(issues.len(), 2, "{issues:?}");
    assert!(
        issues
            .iter()
            .any(|issue| issue.starts_with("warning step_without_check")
                && issue.contains("(e2e/steps/cart.ts line 10)")),
        "{issues:?}"
    );
    assert_eq!(note.as_deref(), Some("scenarios found: 1"));

    let (state, issues, reason, _) = status(&[cart]);
    assert_eq!((state.as_str(), issues.len()), ("not_computed", 0));
    assert!(reason.is_some_and(|reason| reason.contains("no step definitions")));

    let walk = ("walk/start.feature", WALK_FEATURE.as_bytes());
    let (state, issues, ..) = status(&[walk, (".coding-bdd.json", STEP_LIST.as_bytes())]);
    assert_eq!((state.as_str(), issues.len()), ("invalid", 3));

    let (state, _, reason, _) = status(&[walk, (".coding-bdd.json", b"[]".as_slice())]);
    assert_eq!(state, "not_computed");
    assert!(reason.is_some_and(|reason| reason.contains("JSON object")));
}

/// A file the route did not load holds bytes that are not UTF-8.
#[test]
fn validation_code_does_not_call_a_step_unbound_when_definitions_were_cut_off() {
    let feature = CART_FEATURE.replace("an apple", "a pear");
    let steps = PLAYWRIGHT_ACTS.replace("page.click('#total')", "expect(page).toHaveText(total)");
    let judge = |other: &[u8]| {
        let tree = tree_of(&[
            ("features/cart.feature", feature.as_bytes()),
            ("e2e/steps/cart.ts", steps.as_bytes()),
            ("e2e/steps/other.ts", other),
        ]);
        let report = validate_code(&tree, "ws", "features/cart.feature", "tests").expect("report");
        report.results["tests"].clone()
    };
    let all = judge(b"export {};\n");
    assert_eq!(all.issues.len(), 1, "{all:?}");
    assert!(all.issues[0].starts_with("warning unbound_step"), "{all:?}");

    let cut = judge(&[0xFF]);
    assert_eq!(cut.issues, [] as [String; 0]);
    assert_eq!(cut.status, "not_computed");
    assert!(
        cut.note
            .is_some_and(|note| note.contains("1 source files that may define steps were not read"))
    );

    // Nor does a step count as checking nothing: the file may hold what makes it check.
    let tree = tree_of(&[
        ("features/cart.feature", CART_FEATURE.as_bytes()),
        ("e2e/steps/cart.ts", PLAYWRIGHT_ACTS.as_bytes()),
        ("e2e/steps/other.ts", &[0xFF]),
    ]);
    let report = validate_code(&tree, "ws", "features/cart.feature", "tests").expect("report");
    let result = &report.results["tests"];
    assert_eq!(
        (result.status.as_str(), result.issues.len()),
        ("not_computed", 0)
    );
}

/// In a large tree most files are not loaded. When it is known which files define steps, the
/// others do not stand in the way of a verdict.
#[test]
fn validation_code_judges_a_feature_file_in_a_large_tree() {
    let judge = |steps: &str, defining: Option<&[&str]>| {
        let mut tree = tree_of(&[
            ("features/cart.feature", CART_FEATURE.as_bytes()),
            ("app/cart/actions.ts", steps.as_bytes()),
        ]);
        for number in 0..500 {
            let file = TreeFile::regular(vec![0xFF], false);
            tree.insert(format!("e2e/helpers/h{number}.ts"), file);
        }
        let defining: Option<BTreeSet<String>> =
            defining.map(|paths| paths.iter().map(|path| (*path).to_owned()).collect());
        let path = "features/cart.feature";
        let report = validate_code_with(&tree, "ws", path, "tests", defining.as_ref());
        report.expect("report").results["tests"].clone()
    };
    let known: &[&str] = &["app/cart/actions.ts"];
    let checks = PLAYWRIGHT_ACTS.replace("page.click('#total')", "expect(page).toHaveText(total)");
    let good = judge(&checks, Some(known));
    assert_eq!((good.status.as_str(), good.reason), ("valid", None));
    let acts = judge(PLAYWRIGHT_ACTS, Some(known));
    assert_eq!(
        (acts.status.as_str(), acts.issues.len()),
        ("invalid", 2),
        "{acts:?}"
    );

    // A step that may check through an unread file is not called unchecked, nor checked.
    let helper = format!(
        "import {{ openTotal }} from '../../e2e/helpers/h7';\n{}",
        PLAYWRIGHT_ACTS.replace("page.click('#total')", "openTotal(page, total)")
    );
    let open = judge(&helper, Some(known));
    assert_eq!(
        (open.status.as_str(), open.issues.len()),
        ("not_computed", 0),
        "{open:?}"
    );
    assert!(
        open.reason
            .is_some_and(|reason| reason.contains("features/cart.feature:5"))
    );

    let more = judge(
        PLAYWRIGHT_ACTS,
        Some(&["app/cart/actions.ts", "e2e/helpers/h7.ts"]),
    );
    let unknown = judge(PLAYWRIGHT_ACTS, None);
    for result in [more, unknown] {
        assert_eq!(
            (result.status.as_str(), result.issues.len()),
            ("not_computed", 0)
        );
    }
}
