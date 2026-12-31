use std::collections::BTreeMap;

use super::{StepChecks, StepDefinition, StepIndex};
use crate::intelligence::gherkin::StepRole::{self, Given, Then, When};

const ASSERTS: StepChecks = StepChecks {
    asserts: true,
    absence_only: false,
    checks_status: false,
};
const NOTHING: StepChecks = StepChecks {
    asserts: false,
    absence_only: false,
    checks_status: false,
};
const ABSENCE: StepChecks = StepChecks {
    asserts: true,
    absence_only: true,
    checks_status: false,
};
const STATUS: StepChecks = StepChecks {
    asserts: true,
    absence_only: false,
    checks_status: true,
};

fn index(files: &[(&str, &str)]) -> StepIndex {
    StepIndex::build(&files.iter().copied().collect::<BTreeMap<_, _>>())
}

/// The one definition that matches a step.
#[track_caller]
fn only<'a>(index: &'a StepIndex, role: StepRole, text: &str) -> &'a StepDefinition {
    let found = index.matching(role, text);
    assert_eq!(found.len(), 1, "definitions for `{text}`: {found:?}");
    found[0]
}

/// What a `Then` step with this TypeScript body checks.
fn script(body: &str) -> StepChecks {
    let text = format!(
        "import {{ createBdd }} from 'playwright-bdd';\n\
         const {{ Then }} = createBdd();\n\
         Then('it is so', async ({{ page, request }}, name: string) => {{\n{body}\n}});\n"
    );
    only(&index(&[("e2e/steps/a.ts", &text)]), Then, "it is so").checks
}

/// What a `then` step with this Python body checks.
fn python(body: &str) -> StepChecks {
    let text =
        format!("from pytest_bdd import then\n\n@then(\"it is so\")\ndef so(page):\n    {body}\n");
    only(&index(&[("tests/steps.py", &text)]), Then, "it is so").checks
}

/// What a `then` step with this Rust body checks.
fn rust(body: &str) -> StepChecks {
    let (checks, assumed) = rust_step(body);
    assert!(!assumed, "{body}");
    checks
}

/// What a `then` step with this Rust body checks, and whether that is only assumed.
fn rust_step(body: &str) -> (StepChecks, bool) {
    let text = format!(
        "use cucumber::then;\n\n#[then(\"it is so\")]\nasync fn so(world: &mut World) {{\n{body}\n}}\n"
    );
    let index = index(&[("tests/steps.rs", &text)]);
    let step = only(&index, Then, "it is so");
    (step.checks, step.assumed)
}

// ── Finding definitions ─────────────────────────────────────────────────────────────────────

#[test]
fn a_tree_without_step_definitions_is_empty() {
    let index = index(&[
        ("src/a.ts", "// Given a comment\nexport const a = 1;"),
        (
            "tests/test_a.py",
            "from hypothesis import given\n\n@given(\"x\")\ndef test_a(x):\n    assert x\n",
        ),
        ("src/a.rs", "fn given() {}\nfn a() { given(); }"),
    ]);
    assert!(index.is_empty());
    assert!(index.unread_pattern().is_none());
    assert!(index.matching(Given, "a comment").is_empty());
}

#[test]
fn playwright_bdd_definitions_are_found_in_every_form() {
    let index = index(&[
        (
            "e2e/fixtures.ts",
            "import { test as base, createBdd } from 'playwright-bdd';\n\
             export const test = base.extend({});\n\
             export const { Given, When, Then: Dan } = createBdd(test);\n",
        ),
        (
            "e2e/steps/a.ts",
            "import { Given, When as Als, Dan } from '../fixtures';\n\
             Given('a visitor', async () => {});\n\
             Als('they open {string}', { tags: '@web' }, async ({ page }, path: string) => {});\n\
             Dan(/^they see (\\d+) items?$/i, async ({ page }, count: string) => {});\n",
        ),
        (
            "e2e/steps/b.ts",
            "import { createBdd } from 'playwright-bdd';\n\
             const bdd = createBdd();\n\
             bdd.Step('anything goes', async () => {});\n",
        ),
        (
            "e2e/pages/todo.ts",
            "import { When, Then } from 'playwright-bdd/decorators';\n\
             export class Todo {\n\
               @When('they add {string}')\n\
               async add(text: string) { await this.page.click(text); }\n\
               @Then('there are {int} todos')\n\
               async count(n: number) { await expect(this.items).toHaveCount(n); }\n\
             }\n",
        ),
    ]);
    assert!(index.unread_pattern().is_none());
    let visitor = only(&index, Given, "a visitor");
    assert_eq!((visitor.role, visitor.line), (Some(Given), 2));
    assert_eq!(visitor.path, "e2e/steps/a.ts");
    assert_eq!(visitor.pattern, "a visitor");
    assert_eq!(only(&index, When, "they open \"/a\"").role, Some(When));
    assert_eq!(only(&index, Then, "They see 1 item").role, Some(Then));
    assert_eq!(only(&index, Given, "anything goes").role, None);
    assert_eq!(only(&index, When, "they add 'milk'").checks, NOTHING);
    assert_eq!(only(&index, Then, "there are 2 todos").checks, ASSERTS);
    // The keyword does not limit what a definition matches.
    assert_eq!(only(&index, Then, "a visitor").role, Some(Given));
    assert!(index.matching(Given, "a visitor and more").is_empty());
}

#[test]
fn cucumber_js_definitions_are_found_with_their_parameter_types() {
    let index = index(&[
        (
            "features/support/types.js",
            "const { defineParameterType } = require('@cucumber/cucumber');\n\
             defineParameterType({ name: 'color', regexp: /red|blue/, transformer: (s) => s });\n",
        ),
        (
            "features/steps/a.js",
            "const { Given, Then, defineStep } = require('@cucumber/cucumber');\n\
             const DOOR = 'the ' + 'door is open';\n\
             Given('a {color} door', function (color) { this.color = color; });\n\
             Then(DOOR, function () { assert.equal(this.open, true); });\n\
             defineStep(new RegExp('^wait (\\\\d+)s$'), function () {});\n",
        ),
    ]);
    assert!(index.unread_pattern().is_none());
    assert_eq!(only(&index, Given, "a red door").role, Some(Given));
    assert!(index.matching(Given, "a pink door").is_empty());
    assert_eq!(only(&index, Then, "the door is open").checks, ASSERTS);
    assert_eq!(only(&index, When, "wait 10s").role, None);
}

#[test]
fn a_pattern_that_cannot_be_read_is_reported_as_such() {
    let index = index(&[(
        "e2e/steps/a.ts",
        "import { Given, Then } from './fixtures';\n\
         Given(`the ${kind} page`, async () => {});\n\
         Then('it works', async () => {});\n",
    )]);
    assert!(index.unread_pattern().is_some());
    assert!(index.matching(Given, "the home page").is_empty());
    assert_eq!(only(&index, Then, "it works").checks, NOTHING);
}

#[test]
fn a_file_with_its_own_given_function_defines_no_steps() {
    let index = index(&[(
        "src/a.test.ts",
        "function Given(name: string, run: () => void) { run(); }\n\
         Given('a visitor', () => {});\n",
    )]);
    assert!(index.is_empty());
}

#[test]
fn pytest_bdd_definitions_bind_by_keyword() {
    let index = index(&[(
        "tests/steps.py",
        r#"import re
from pytest_bdd import given, parsers, step, then, when as als

NAME = "a named step"

@given("a {literal} user")
@given(NAME)
def user():
    pass

@als(parsers.parse("they buy {count:d} items"))
def buy(count):
    pass

@then(parsers.cfparse("they own {names:Name+}", extra_types={"Name": str}))
def own(names):
    assert names

@then(parsers.re(r"they pay (?P<total>\d+) EUROS", flags=re.IGNORECASE))
def pay(total):
    assert total == "3"

@step("anywhere")
def anywhere():
    pass
"#,
    )]);
    assert!(index.unread_pattern().is_none());
    assert_eq!(only(&index, Given, "a {literal} user").role, Some(Given));
    assert!(index.matching(Given, "a new user").is_empty());
    assert_eq!(only(&index, Given, "a named step").line, 7);
    assert!(index.matching(Then, "a named step").is_empty());
    assert_eq!(only(&index, When, "they buy 3 items").checks, NOTHING);
    assert!(index.matching(When, "they buy some items").is_empty());
    assert_eq!(only(&index, Then, "they own a, b").checks, ASSERTS);
    assert_eq!(only(&index, Then, "they pay 3 euros").checks, ASSERTS);
    assert!(index.matching(Then, "they pay 3 euros now").is_empty());
    assert_eq!(only(&index, When, "anywhere").role, None);
}

/// Other packages have a `given` or a `step` too.
#[test]
fn python_step_decorators_come_from_a_bdd_framework() {
    let other = |text: &str| index(&[("src/pipeline.py", text)]).is_empty();
    for text in [
        "from zenml import step\n\n@step(\"load\")\ndef load():\n    pass\n",
        "from hypothesis import given\n\n@given(\"load\")\ndef load():\n    pass\n",
        "import allure\n\n@allure.step(\"load\")\ndef load():\n    pass\n",
        "def step(name):\n    return name\n\n@step(\"load\")\ndef load():\n    pass\n",
        "@step(\"load\")\ndef load():\n    pass\n",
    ] {
        assert!(other(text), "{text}");
    }

    // These may be step decorators, so a step nothing matches may have a definition.
    for text in [
        "from acme.testing import then\n\n@then(\"it loads\")\ndef load():\n    pass\n",
        "from .decorators import step\n\n@step(\"it loads\")\ndef load():\n    pass\n",
        "import acme\n\n@acme.when(\"it loads\")\ndef load():\n    pass\n",
        "import pytest_bdd\n\ndef then(text):\n    return pytest_bdd.then(text + \"!\")\n\n\
         @then(\"it loads\")\ndef load():\n    pass\n",
    ] {
        let index = index(&[("tests/test_load.py", text)]);
        assert!(index.unread_pattern().is_some(), "{text}");
        let reason = index.unread_pattern().expect("reason");
        assert!(reason.contains("tests/test_load.py:"), "{reason}");
    }

    let index = index(&[
        (
            "tests/common/bdd.py",
            "from pytest_bdd import given, parsers, then as so\n",
        ),
        ("tests/common/__init__.py", "from .bdd import *\n"),
        (
            "tests/steps/cart.py",
            "from tests.common import given as g, so\n\n\
             @g(\"a {literal} cart\")\ndef cart():\n    pass\n\n\
             @so(\"it is full\")\ndef full(cart):\n    assert cart\n",
        ),
        // behave provides the names itself.
        (
            "features/steps/a.py",
            "@when(\"it is {state}\")\ndef a(context, state):\n    pass\n",
        ),
    ]);
    assert_eq!(only(&index, Given, "a {literal} cart").checks, NOTHING);
    assert_eq!(only(&index, Then, "it is full").checks, ASSERTS);
    assert_eq!(only(&index, When, "it is late").checks, NOTHING);
}

#[test]
fn a_function_bound_to_a_pytest_bdd_scenario_is_not_an_empty_test() {
    let text = "from pytest_bdd import scenario\n\n\
                @scenario(\"a.feature\", \"Opens\")\ndef test_opens():\n    pass\n\n\
                def test_nothing():\n    pass\n";
    let mut scanner = super::super::Scanner::default();
    scanner.add("tests/test_a.py", text);
    let quality = scanner.finish(&[], true);
    let rules: Vec<(&str, u32)> = quality
        .findings
        .iter()
        .map(|finding| (finding.rule.as_str(), finding.start_line))
        .collect();
    assert_eq!(rules, [("empty_test", 7)]);
}

#[test]
fn behave_definitions_follow_the_selected_matcher() {
    let index = index(&[
        (
            "features/environment.py",
            "from behave import use_step_matcher\nuse_step_matcher(\"re\")\n",
        ),
        (
            "features/steps/a.py",
            r#"from behave import *

@given("(one|two) users?")
def users(context, count):
    pass

use_step_matcher("parse")

@Then('the total is {total:d}')
def total(context, total):
    context.test.assertEqual(context.total, total)

@step("it is {thing}")
def anything(context, thing):
    pass
"#,
        ),
    ]);
    assert!(index.unread_pattern().is_none());
    assert_eq!(only(&index, Given, "two users").role, Some(Given));
    assert!(index.matching(When, "two users").is_empty());
    assert_eq!(only(&index, Then, "the total is 5").checks, ASSERTS);
    assert_eq!(only(&index, When, "it is late").role, None);
}

#[test]
fn rust_cucumber_definitions_are_found_in_every_form() {
    let index = index(&[(
        "tests/cucumber.rs",
        r##"
use cucumber::{given, then, when, Parameter};

#[derive(Parameter)]
#[param(name = "color", regex = "red|blue")]
enum Color { Red, Blue }

#[derive(Parameter)]
#[param(regex = "big|small")]
enum Size { Big, Small }

#[given("a door (closed)")]
#[given(expr = "a {color} {size} door")]
async fn door(world: &mut World) {
    world.door = Some(Door::default());
}

/// Opens it.
#[when(regex = r"^they (open|close) it$")]
fn push(world: &mut World, action: String) {
    world.door.as_mut().unwrap().push(action);
}

#[cucumber::then(regex = r#"^the sign says "(.*)"$"#)]
fn sign(world: &mut World, text: String) {
    assert_eq!(world.sign, text);
}
"##,
    )]);
    assert!(index.unread_pattern().is_none());
    assert_eq!(only(&index, Given, "a door (closed)").line, 12);
    assert_eq!(only(&index, Given, "a red small door").line, 13);
    assert!(index.matching(Given, "a pink small door").is_empty());
    assert!(index.matching(When, "a red small door").is_empty());
    assert_eq!(only(&index, When, "they open it").checks, NOTHING);
    assert_eq!(only(&index, Then, "the sign says \"Hi\"").checks, ASSERTS);
}

// ── What a step checks ──────────────────────────────────────────────────────────────────────

#[test]
fn acting_and_waiting_for_time_check_nothing() {
    for body in [
        "",
        "await page.getByRole('button', { name }).click();",
        "await page.check('#agree');",
        "await page.getByText(name).isVisible();",
        "await page.waitForTimeout(500);",
        "await page.waitForLoadState('networkidle');",
        "expect(page.getByText(name));",
        "expect(true).toBe(true);",
        "// expect(page).toHaveTitle(name)",
    ] {
        assert_eq!(script(body), NOTHING, "{body}");
    }
    for body in ["pass", "page.click(\"#go\")", "page.is_visible(\"#ok\")"] {
        assert_eq!(python(body), NOTHING, "{body}");
    }
    for body in [
        "",
        "world.click(1).await;",
        "world.client.goto(\"/cart\").await.unwrap();",
        "world.client.click(\"#total (all)\").await.context(\"click\").expect(\"a click\");",
        "world.client.wait_for_timeout(500).await.unwrap();",
        "world.page.get_or_insert(page).title();",
        // The result of the lookup is dropped.
        "let _ = world.client.find(Css(\"#total\")).await;",
    ] {
        assert_eq!(rust(body), NOTHING, "{body}");
    }
}

#[test]
fn explicit_checks_and_waits_for_a_state_are_checks() {
    for body in [
        "await expect(page.getByText(name)).toBeVisible();",
        "if (!name) throw new Error('no name');",
        "await page.waitForURL('**/done');",
        "await page.getByText(name).waitFor();",
        "await helpers.verifyTotal(page);",
    ] {
        assert_eq!(script(body), ASSERTS, "{body}");
    }
    for body in [
        "assert page.title() == \"Done\"",
        "raise AssertionError(\"no\")",
        "page.wait_for_selector(\"#ok\")",
        "expect(page.locator(\"#ok\")).to_be_visible()",
    ] {
        assert_eq!(python(body), ASSERTS, "{body}");
    }
    for body in [
        "assert!(world.ready);",
        "if world.total != 3 { panic!(\"wrong\"); }",
        "world.verify_total().unwrap();",
        "world.client.find(Css(\"#total\")).await.expect(\"the total\");",
        "world.client.wait().for_element(Css(\"#total\")).await.unwrap();",
        "world.client.find(css).await.unwrap().click().await.unwrap();",
    ] {
        assert_eq!(rust(body), ASSERTS, "{body}");
    }
}

/// What the failure of another call means is not known.
#[test]
fn a_rust_step_that_may_fail_otherwise_is_undecided() {
    for body in [
        "world.last.take().unwrap();",
        // The field may hold the result or only what the step needs.
        "world.last.unwrap();",
        "world.result.as_ref().expect(\"success\");",
        "world.page.as_mut().unwrap().scroll();",
        "let client = world.client.as_ref().unwrap();\nlet _ = client.find(Css(\"#total\")).await;",
        "let total: u32 = world.text.parse().expect(\"a number\");",
        // It may hold the result of a lookup.
        "let found = world.client.find(css).await;\nfound.unwrap();",
        "let found = world.client.lookup(css).await;\nfound.as_ref().unwrap();",
    ] {
        assert_eq!(rust_step(body), (ASSERTS, true), "{body}");
    }
    let index = index(&[
        (
            "tests/steps.rs",
            "mod support;\nuse cucumber::{then, when};\nuse support::{load, open};\n\n\
             #[then(\"it loads\")]\nfn a(world: &mut World) { load(world); }\n\n\
             #[then(\"it opens\")]\nfn b(world: &mut World) { open(world); }\n\n\
             #[then(\"it succeeds\")]\nfn d(world: &mut World) { support::succeeded(world); }\n\n\
             #[when(\"it reloads\")]\nfn c(world: &mut World) { world.page.as_ref().unwrap().reload(); }\n",
        ),
        (
            "tests/support.rs",
            "pub fn load(world: &World) { world.text.parse::<u32>().unwrap(); }\n\
             pub fn open(world: &World) { world.page.as_ref().unwrap().open(); }\n\
             pub fn succeeded(world: &World) { world.result.as_ref().expect(\"success\"); }\n",
        ),
    ]);
    let load = only(&index, Then, "it loads");
    assert_eq!((load.checks, load.assumed), (ASSERTS, true));
    let succeeds = only(&index, Then, "it succeeds");
    assert_eq!((succeeds.checks, succeeds.assumed), (ASSERTS, true));
    let open = only(&index, Then, "it opens");
    assert_eq!((open.checks, open.assumed), (NOTHING, false));
    let reload = only(&index, When, "it reloads");
    assert_eq!((reload.checks, reload.assumed), (NOTHING, false));
}

#[test]
fn expect_is_recognised_under_another_name() {
    let steps = "import { createBdd } from 'playwright-bdd';\n\
         import { expect as baseExpect } from '@playwright/test';\n\
         import { soon, slowExpect } from '../support/fixtures';\n\
         const { Then } = createBdd();\n\
         const quick = baseExpect.configure({ timeout: 100 });\n\
         const own = quick.extend({ showsTotal() {} });\n\
         Then('renamed', async ({ page }) => { await baseExpect(page).toHaveTitle('a'); });\n\
         Then('configured', async ({ page }) => { await quick(page).toHaveTitle('a'); });\n\
         Then('extended', async ({ page }) => { await own(page).showsTotal(3); });\n\
         Then('soft', async ({ page }) => { await quick.soft(page).toHaveTitle('a'); });\n\
         Then('imported', async ({ page }) => { await soon(page).toHaveTitle('a'); });\n\
         Then('with its own matcher', async ({ page }) => { await slowExpect(page).toShow(3); });\n\
         Then('gone', async ({ page }) => { await soon(page.locator('b')).not.toBeVisible(); });\n\
         Then('no matcher', async ({ page }) => { quick(page); });\n\
         Then('converts', async ({ page }) => { soon(page).toString(); });\n";
    let index = index(&[("e2e/steps/a.ts", steps)]);
    for (text, expected) in [
        ("renamed", ASSERTS),
        ("configured", ASSERTS),
        ("extended", ASSERTS),
        ("soft", ASSERTS),
        ("imported", ASSERTS),
        ("with its own matcher", ASSERTS),
        ("gone", ABSENCE),
        ("no matcher", NOTHING),
        ("converts", NOTHING),
    ] {
        assert_eq!(only(&index, Then, text).checks, expected, "{text}");
    }
}

#[test]
fn checks_that_something_is_not_there_are_absence_only() {
    for body in [
        "await expect(page.getByText(name)).toHaveCount(0);",
        "await expect(page.getByText(name)).not.toBeVisible();",
        "await expect(page.getByText(name)).toBeHidden();",
        "expect(await page.content()).not.toContain(name);",
        "expect((await page.content()).includes(name)).toBe(false);",
        "await expect.poll(() => page.getByText(name).count()).toBe(0);",
        "if (await page.getByText(name).isVisible()) { throw new Error('there'); }",
        "await page.getByText(name).waitFor({ state: 'hidden' });",
        "assert(!text.includes(name));",
    ] {
        assert_eq!(script(body), ABSENCE, "{body}");
    }
    for body in [
        "assert \"x\" not in page.content()",
        "assert not page.is_visible(\"#x\")",
        "assert page.query_selector(\"#x\") is None",
        "assert len(page.items) == 0",
        "page.case.assertNotIn(\"x\", page.content())",
        "expect(page.locator(\"#x\")).to_have_count(0)",
        "expect(page.locator(\"#x\")).not_to_be_visible()",
    ] {
        assert_eq!(python(body), ABSENCE, "{body}");
    }
    for body in [
        "assert!(!world.body.contains(\"x\"));",
        "assert!(world.error.is_none(), \"no error\");",
        "assert_eq!(world.error, None);",
        "assert_eq!(world.items.len(), 0);",
        "if world.body.contains(\"x\") { panic!(\"there\"); }",
    ] {
        assert_eq!(rust(body), ABSENCE, "{body}");
    }
}

#[test]
fn one_positive_check_or_a_check_of_the_address_is_not_absence_only() {
    for body in [
        "await expect(page.getByText(name)).toHaveCount(0);\nawait expect(page).toHaveTitle('Home');",
        "expect(page.url()).not.toContain('/login');",
        "await expect(page.getByText(name)).not.toBeHidden();",
        "await expect(page.getByText(name)).toHaveCount(2);",
        "if (!(await page.getByText(name).isVisible())) { throw new Error('gone'); }",
    ] {
        assert_eq!(script(body), ASSERTS, "{body}");
    }
    assert_eq!(python("assert not (\"x\" not in page.items)"), ASSERTS);
    assert_eq!(rust("assert!(!world.items.is_empty());"), ASSERTS);
}

#[test]
fn a_check_of_the_response_status_is_recognised() {
    for body in [
        "const response = await page.goto(name);\nexpect(response?.status()).toBe(200);",
        "const response = await request.get(name);\nawait expect(response).toBeOK();",
        "const response = await request.get(name);\nexpect(response.ok()).toBeTruthy();",
        "const response = await request.get(name);\nif (!response.ok()) throw new Error('refused');",
    ] {
        assert_eq!(script(body), STATUS, "{body}");
    }
    assert_eq!(python("assert page.response.status_code == 200"), STATUS);
    assert_eq!(rust("assert_eq!(world.response.status(), 200);"), STATUS);
}

#[test]
fn checks_in_imported_helpers_count() {
    let steps = "import { createBdd } from 'playwright-bdd';\n\
         import { loggedIn, openWithStatus, press } from '../support/session';\n\
         const { When, Then } = createBdd();\n\
         Then('they are logged in', async ({ page }) => { await loggedIn(page); });\n\
         Then('they press', async ({ page }) => { await press(page); });\n\
         When('they open it', async ({ page }) => { await openWithStatus(page, 200); });\n\
         Then('the list is loaded', async ({ listPage }) => { await listPage.loaded(); });\n\
         Then('they press again', press);\n\
         Then('they do something', somethingElse);\n";
    let session = "import { expect } from '@playwright/test';\n\
         export async function loggedIn(page) { await banner(page); }\n\
         async function banner(page) { await expect(page.getByRole('banner')).toBeVisible(); }\n\
         export async function press(page) { await page.click('#go'); }\n\
         export const openWithStatus = async (page, status) => {\n\
           const response = await page.goto('/');\n\
           expect(response.status()).toBe(status);\n\
         };\n";
    let list = "export class ListPage {\n\
           async loaded() { await this.page.waitForSelector('li'); }\n\
         }\n";
    let index = index(&[
        ("e2e/steps/a.ts", steps),
        ("e2e/support/session.ts", session),
        ("e2e/pages/list.ts", list),
    ]);
    assert_eq!(only(&index, Then, "they are logged in").checks, ASSERTS);
    assert_eq!(only(&index, Then, "they press").checks, NOTHING);
    assert_eq!(only(&index, When, "they open it").checks, STATUS);
    assert_eq!(only(&index, Then, "the list is loaded").checks, ASSERTS);
    assert_eq!(only(&index, Then, "they press again").checks, NOTHING);
    // A handler that is not in the tree may check anything.
    assert_eq!(only(&index, Then, "they do something").checks, ASSERTS);

    // Neither may a helper in a file that was not read.
    let files = BTreeMap::from([("e2e/steps/a.ts", steps)]);
    let unread = ["e2e/support/session.ts", "e2e/pages/list.ts"];
    let index = StepIndex::build_partial(&files, &unread, true);
    let press = only(&index, Then, "they press");
    assert_eq!((press.checks, press.assumed), (ASSERTS, true));
    let steps = "import { createBdd } from 'playwright-bdd';\n\
                 const { Then } = createBdd();\n\
                 Then('they click', async ({ page }) => { await page.click('#go'); });\n";
    let files = BTreeMap::from([("e2e/steps/a.ts", steps)]);
    let index = StepIndex::build_partial(&files, &unread, true);
    let click = only(&index, Then, "they click");
    assert_eq!((click.checks, click.assumed), (NOTHING, false));
}

/// Unread files do not make a helper undecided that was read and only drives the browser.
#[test]
fn a_helper_that_only_drives_the_browser_checks_nothing_in_a_partial_tree() {
    let steps = "import { Then } from './bdd';\nimport { sum } from './sum';\n\
                 Then('it is so', async ({ page }) => { await sum(page); });\n";
    let judge = |body: &str| {
        let sum = format!("export async function sum(page) {{\n  {body}\n}}\n");
        let files = BTreeMap::from([("zz/total.ts", steps), ("zz/sum.ts", sum.as_str())]);
        let index = StepIndex::build_partial(&files, &["e2e/steps/s0.ts"], true);
        let step = only(&index, Then, "it is so");
        (step.checks, step.assumed)
    };
    for body in [
        "await page.click('#sum');",
        "await page.locator(ID).click();",
    ] {
        assert_eq!(judge(body), (NOTHING, false), "{body}");
    }
    assert_eq!(
        judge("await expect(page).toHaveText('3');"),
        (ASSERTS, false)
    );
    // Each of these may be defined in the file that was not read.
    for body in [
        "await loginPage.click('#sum');",
        "await cart.check('3');",
        "await total(page);",
        "await run(page, checkTotal);",
    ] {
        assert_eq!(judge(body), (ASSERTS, true), "{body}");
    }
}

/// A method with the name of a driver method may be the project's own when its object is.
#[test]
fn a_helper_that_calls_an_unread_object_is_undecided() {
    let steps = "import { Then } from './bdd';\nimport { sum } from './sum';\n\
                 Then('it is so', async ({ page }) => { await sum(page); });\n";
    let sum = "import { cartTotals } from '../e2e/steps/s0';\n\
               export async function sum(page) {\n  await cartTotals.evaluate('3');\n}\n";
    let files = BTreeMap::from([("zz/total.ts", steps), ("zz/sum.ts", sum)]);
    let index = StepIndex::build_partial(&files, &["e2e/steps/s0.ts"], true);
    let step = only(&index, Then, "it is so");
    assert_eq!((step.checks, step.assumed), (ASSERTS, true));
}

#[test]
fn a_rust_step_that_returns_an_error_checks() {
    let index = index(&[(
        "tests/steps.rs",
        r#"use cucumber::then;

#[then("it is ready")]
fn ready(world: &mut World) -> Result<(), String> {
    if !world.ready {
        return Err("not ready".to_owned());
    }
    Ok(())
}

#[then("it is stored")]
fn stored(world: &mut World) -> Result<(), String> {
    world.count += 1;
    Ok(())
}

#[then("it compares")]
fn compares(world: &mut World) -> Result<(), String> {
    world.compare()
}

#[then("it shows")]
async fn shows(world: &mut World) -> WebDriverResult<()> {
    world.driver.find(By::Id("total")).await?;
    Ok(())
}

#[then("it is pressed")]
async fn pressed(world: &mut World) -> WebDriverResult<()> {
    world.driver.goto("/").await?;
    world.button.click().await
}

#[then("it only lacks an error")]
async fn lacks(world: &mut World) -> WebDriverResult<()> {
    let source = world.driver.source().await?;
    assert!(!source.contains("error"));
    Ok(())
}
"#,
    )]);
    assert_eq!(only(&index, Then, "it shows").checks, ASSERTS);
    assert_eq!(only(&index, Then, "it is pressed").checks, NOTHING);
    assert_eq!(only(&index, Then, "it only lacks an error").checks, ABSENCE);
    assert_eq!(only(&index, Then, "it is ready").checks, ASSERTS);
    assert_eq!(only(&index, Then, "it is stored").checks, NOTHING);
    assert_eq!(only(&index, Then, "it compares").checks, ASSERTS);
}

#[test]
fn deep_and_long_input_is_read_without_failing() {
    let deep = format!(
        "import {{ createBdd }} from 'playwright-bdd';\nconst {{ Then }} = createBdd();\n\
         Then('deep', async () => {{ expect({}x{}).toBe(false); }});\n\
         Then('{}', async () => {{}});\n",
        "!".repeat(200),
        "",
        "a".repeat(10_000),
    );
    let index = index(&[("e2e/steps/a.ts", &deep)]);
    assert!(only(&index, Then, "deep").checks.asserts);
    assert!(index.unread_pattern().is_some());
}
