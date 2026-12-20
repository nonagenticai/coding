//! Pure tests for the security/dependency wave: rule catalog, validation, scan grading,
//! dependency inventory, sandbox recommendations, `OpenAPI` registration and action catalog entries.
//! No database is needed; HTTP routes over Postgres are covered in `tests/security_http.rs`.

use serde_json::json;

use coding::action_catalog;
use coding::domain::JobKind;
use coding::routes::security::engine::deps;
use coding::routes::security::engine::rules::{self, RuleGroup, Severity};
use coding::routes::security::engine::sandbox::{self, SecurityLevel};
use coding::routes::security::engine::scan::{self, ScanOptions, ScanType};
use coding::routes::security::{DependencyRequest, ScanRequest};
use coding::workspace::{Tree, TreeFile};

fn tree(files: &[(&str, &str)]) -> Tree {
    let mut tree = Tree::new();
    for (path, text) in files {
        tree.insert(
            (*path).to_owned(),
            TreeFile::regular(text.as_bytes().to_vec(), false),
        );
    }
    tree
}

const SECURITY_ROUTES: &[&str] = &[
    "/api/security/patterns",
    "/api/security/validate",
    "/api/security/sandbox-config",
    "/api/security/scan",
    "/api/security/scan/async",
    "/api/security/scan/quick",
    "/api/security/scan/results",
    "/api/security/scan/stored",
    "/api/security/report",
    "/api/dependencies/inventory",
    "/api/dependencies/outdated",
    "/api/dependencies/vulnerable",
    "/api/dependencies/report",
];

#[test]
fn security_routes_are_registered_in_openapi() {
    let spec = serde_json::to_value(coding::openapi()).expect("openapi");
    for path in SECURITY_ROUTES {
        assert!(
            spec["paths"][path]["post"].is_object(),
            "POST {path} is missing from the OpenAPI document"
        );
    }
}

#[test]
fn catalog_has_one_honest_scan_entry_and_one_route_entry_per_new_security_route() {
    let catalog = action_catalog::catalog();
    let security: Vec<_> = catalog
        .actions
        .iter()
        .filter(|entry| entry.group == action_catalog::ActionGroup::Security)
        .collect();
    // 1 honest scan-run entry + 13 route entries.
    assert_eq!(security.len(), 14);
    let scan_run = security
        .iter()
        .find(|entry| entry.id == "scan.run")
        .expect("missing scan.run entry");
    assert_eq!(
        scan_run.binding,
        action_catalog::ActionBinding::Job(JobKind::Scan)
    );
    assert_eq!(scan_run.target, action_catalog::ExecutionTarget::Job);
    for old in ["scan.secret", "scan.dependencies", "scan.iac"] {
        assert!(
            !security.iter().any(|entry| entry.id == old),
            "obsolete per-check entry {old} must not be catalogued"
        );
    }
    for path in SECURITY_ROUTES {
        let entry = security
            .iter()
            .find(|entry| entry.endpoint.path == *path)
            .unwrap_or_else(|| panic!("no catalog entry for {path}"));
        assert_eq!(entry.endpoint.method, "POST");
        assert_eq!(
            entry.binding,
            action_catalog::ActionBinding::Route {
                method: "POST",
                path
            },
            "{} binding mismatch",
            entry.id
        );
        assert_eq!(
            entry.target,
            action_catalog::ExecutionTarget::Workspace,
            "{} target",
            entry.id
        );
    }
}

#[test]
fn catalog_route_builders_construct_real_request_structs() {
    let scan_entry = action_catalog::find("security.scan").expect("scan entry");
    let built = scan_entry
        .build_request(&serde_json::Map::from_iter([
            ("workspace_id".to_owned(), json!("ws-1")),
            ("scan_type".to_owned(), json!("quick")),
            ("max_files".to_owned(), json!(50)),
            ("severity_filter".to_owned(), json!(["critical", "high"])),
        ]))
        .expect("scan builder");
    assert_eq!(built.path, "/api/security/scan");
    let parsed: ScanRequest = serde_json::from_value(built.body).expect("real ScanRequest");
    assert_eq!(parsed.workspace_id, "ws-1");
    assert_eq!(parsed.scan_type, ScanType::Quick);
    assert_eq!(parsed.max_files, Some(50));
    assert_eq!(
        parsed.severity_filter,
        Some(vec![Severity::Critical, Severity::High])
    );

    let dep_entry = action_catalog::find("security.dependencies_report").expect("deps entry");
    let built = dep_entry
        .build_request(&serde_json::Map::from_iter([(
            "workspace_id".to_owned(),
            json!("ws-2"),
        )]))
        .expect("deps builder");
    assert_eq!(built.path, "/api/dependencies/report");
    let parsed: DependencyRequest =
        serde_json::from_value(built.body).expect("real DependencyRequest");
    assert_eq!(parsed.workspace_id, "ws-2");

    let validate_entry = action_catalog::find("security.validate").expect("validate entry");
    let built = validate_entry
        .build_request(&serde_json::Map::from_iter([
            ("code".to_owned(), json!("os.system('x')")),
            ("language".to_owned(), json!("python")),
            ("security_level".to_owned(), json!("strict")),
        ]))
        .expect("validate builder");
    assert_eq!(built.path, "/api/security/validate");
    assert_eq!(built.body["language"], "python");
    assert_eq!(built.body["security_level"], "strict");

    let sandbox_entry = action_catalog::find("security.sandbox_config").expect("sandbox entry");
    let built = sandbox_entry
        .build_request(&serde_json::Map::from_iter([(
            "language".to_owned(),
            json!("python"),
        )]))
        .expect("sandbox builder");
    assert_eq!(built.body["language"], "python");
    assert_eq!(built.body["security_level"], "standard");

    let patterns_entry = action_catalog::find("security.patterns").expect("patterns entry");
    let built = patterns_entry
        .build_request(&serde_json::Map::new())
        .expect("patterns builder");
    assert_eq!(built.path, "/api/security/patterns");
    assert_eq!(built.body, json!({}));
}

#[test]
fn catalog_rule_catalog_lists_cwes_and_engines() {
    let catalog = rules::catalog();
    assert!(!catalog.is_empty());
    assert!(catalog.iter().all(|rule| rule.cwe.starts_with("CWE-")));
    assert!(catalog.iter().all(|rule| rule.engine == "in-process-regex"));
    assert_eq!(rules::compiled_rule_count(), rules::RULES.len());
}

#[test]
fn validation_flags_vulnerable_snippet_and_never_leaks_secret() {
    let code = "import hashlib\ncursor.execute(f\"SELECT * FROM t WHERE id={uid}\")\nkey = \"AKIAIOSFODNN7EXAMPLE\"\n";
    let scanned = rules::scan_text(
        "<snippet>",
        code,
        Some("python"),
        rules::ALL_GROUPS,
        None,
        true,
        rules::MAX_FINDINGS,
    );
    let ids: Vec<&str> = scanned
        .findings
        .iter()
        .map(|finding| finding.rule_id.as_str())
        .collect();
    assert!(ids.contains(&"SEC001"), "{ids:?}");
    assert!(ids.contains(&"SEC012"), "{ids:?}");
    assert!(scanned.findings.iter().all(|finding| finding.line >= 1));
    let serialized = serde_json::to_string(&scanned.findings).expect("json");
    assert!(!serialized.contains("AKIAIOSFODNN7EXAMPLE"));
}

#[test]
fn snippet_validation_is_safe_only_for_complete_rule_outcome() {
    let clean = rules::scan_text(
        "<snippet>",
        "def add(a, b):\n    return a + b\n",
        Some("python"),
        rules::ALL_GROUPS,
        None,
        true,
        rules::MAX_FINDINGS,
    );
    assert_eq!(
        clean.findings,
        [] as [coding::routes::security::engine::rules::ScanFinding; 0]
    );
    let bad = rules::scan_text(
        "<snippet>",
        "eval(user_input)\n",
        Some("python"),
        rules::ALL_GROUPS,
        None,
        true,
        rules::MAX_FINDINGS,
    );
    assert!(bad.findings.iter().any(|f| f.rule_id == "SEC008"));
}

#[test]
fn scan_grades_and_degrades_honestly() {
    let tree = tree(&[
        (
            "app.py",
            "cursor.execute(f\"SELECT * FROM u WHERE id={uid}\")\n",
        ),
        (
            "Cargo.toml",
            "[package]\nname = \"app\"\n[dependencies]\nserde = \"1\"\n",
        ),
    ]);
    let full = scan::run_scan(&tree, &ScanOptions::default(), "ws-1");
    assert!(full.scan_degraded);
    assert_eq!(full.status, "degraded");
    assert_eq!(full.finding_grade, "D");
    assert_eq!(full.security_grade, "D");
    assert!(
        full.checks.iter().any(
            |check| check.name == "dependencies" && check.status == scan::CheckStatus::Degraded
        )
    );
    assert!(full.hotspots.iter().any(|hotspot| hotspot.path == "app.py"));
    assert!(
        full.recommendations
            .iter()
            .any(|rec| rec.rule_id.as_deref() == Some("SEC001"))
    );

    let quick = scan::run_scan(
        &tree,
        &ScanOptions {
            scan_type: ScanType::Quick,
            max_files: scan::QUICK_SCAN_MAX_FILES,
            ..ScanOptions::default()
        },
        "ws-1",
    );
    assert!(!quick.scan_degraded, "{:?}", quick.degraded_reasons);
    assert_eq!(quick.status, "success");
    assert!(quick.findings.iter().all(|f| f.severity >= Severity::High));
    assert!(
        !quick
            .checks
            .iter()
            .any(|check| check.name == "dependencies")
    );
    assert!(
        quick
            .does_not_prove
            .iter()
            .any(|line| line.contains("Quick mode"))
    );
}

#[test]
fn scan_truncation_and_empty_tree_are_bounded() {
    let tree = tree(&[("a.py", "eval(x)\n"), ("b.py", "eval(y)\n")]);
    let options = ScanOptions {
        include_dependencies: false,
        max_files: 1,
        ..ScanOptions::default()
    };
    let result = scan::run_scan(&tree, &options, "ws-2");
    assert!(result.truncated);
    assert!(result.scan_degraded);
    assert_eq!(result.security_grade, "D");

    let empty = Tree::new();
    let empty_result = scan::run_scan(
        &empty,
        &ScanOptions {
            include_dependencies: false,
            ..ScanOptions::default()
        },
        "ws-3",
    );
    assert_eq!(empty_result.total_findings, 0);
    assert_eq!(empty_result.finding_grade, "A");
}

#[test]
fn sandbox_recommendation_is_advisory_never_enforced() {
    let strict = sandbox::recommend("python", SecurityLevel::Strict);
    assert!(!strict.config.network_access);
    assert!(strict.recommendation_only);
    assert!(!strict.enforced);
    assert!(
        strict
            .does_not_prove
            .iter()
            .any(|line| line.contains("enforce"))
    );
    let relaxed = sandbox::recommend("python", SecurityLevel::Relaxed);
    assert!(relaxed.config.network_access);
}

#[test]
fn dependency_inventory_parses_lockfiles_and_reports_degraded_lookups() {
    let tree = tree(&[
        (
            "Cargo.lock",
            "[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n",
        ),
        (
            "web/package.json",
            r#"{"dependencies":{"svelte":"^5.0.0"}}"#,
        ),
    ]);
    let inventory = deps::inventory(&tree, "ws-dep", "2026-01-01T00:00:00Z");
    assert_eq!(inventory.status, "complete");
    assert_eq!(inventory.package_count, 2);
    assert!(inventory.packages.iter().any(|p| p.name == "serde"));
    assert!(inventory.packages.iter().any(|p| p.name == "svelte"));

    let outdated = deps::outdated(&inventory, "ws-dep", "2026-01-01T00:00:00Z");
    assert!(outdated.degraded);
    assert!(!outdated.lookup_available);
    assert!(outdated.degraded_reasons[0].contains("unavailable"));
    assert_eq!(
        outdated.packages,
        [] as [coding::routes::security::engine::deps::OutdatedPackage; 0]
    );

    let vulnerable = deps::vulnerable(&inventory, "ws-dep", "2026-01-01T00:00:00Z");
    assert!(vulnerable.degraded);
    assert!(!vulnerable.advisory_lookup_available);
    assert_eq!(
        vulnerable.packages,
        [] as [coding::routes::security::engine::deps::VulnerablePackage; 0]
    );

    let report = deps::report(&tree, "ws-dep", "2026-01-01T00:00:00Z");
    assert!(report.degraded);
    assert_eq!(report.status, "degraded");
    assert_eq!(report.inventory.package_count, 2);
    assert!(
        report
            .scanners
            .iter()
            .any(|scanner| scanner.name == "vulnerability_lookup" && !scanner.available)
    );
}

#[test]
fn malformed_manifest_is_reported_degraded_not_clean() {
    let tree = tree(&[("Cargo.lock", "this is not toml [")]);
    let inventory = deps::inventory(&tree, "ws-bad", "2026-01-01T00:00:00Z");
    assert!(inventory.degraded);
    assert_eq!(inventory.status, "degraded");
    assert_ne!(inventory.degraded_reasons, [] as [std::string::String; 0]);
    assert_eq!(inventory.package_count, 0);
}

#[test]
fn rule_groups_and_severity_order_are_stable() {
    assert_eq!(RuleGroup::Patterns.as_str(), "patterns");
    assert!(Severity::Critical > Severity::High);
    assert_eq!(Severity::parse("Critical"), Some(Severity::Critical));
    assert_eq!(rules::normalize_language("py"), Some("python"));
    assert_eq!(rules::language_for_path("Dockerfile"), Some("dockerfile"));
}

// ─────────────────────────────────────────────────────────────────────────────
// WS2-A2: security detector parity (filters, inline rules, entropy, grading)
// ─────────────────────────────────────────────────────────────────────────────

fn scan_python(path: &str, code: &str) -> coding::routes::security::engine::rules::TextScan {
    rules::scan_text(
        path,
        code,
        Some("python"),
        rules::ALL_GROUPS,
        None,
        true,
        rules::MAX_FINDINGS,
    )
}

#[test]
fn inline_markers_suppress_and_are_counted_with_reasons() {
    let code =
        "db.execute(f\"DELETE FROM {table}\")  # noqa: S608  # nosec B608 - registry names\n";
    let scanned = scan_python("app.py", code);
    assert!(
        scanned
            .findings
            .iter()
            .all(|finding| finding.rule_id != "SEC001"),
        "{:?}",
        scanned.findings
    );
    assert!(
        scanned
            .suppressed
            .get("inline_suppression")
            .copied()
            .unwrap_or(0)
            >= 1,
        "{:?}",
        scanned.suppressed
    );

    let bare = scan_python("app.py", "eval(x)  # nosec\n");
    assert!(bare.findings.is_empty(), "{:?}", bare.findings);
    assert!(bare.suppressed.contains_key("inline_suppression"));

    let wrong_category = scan_python("app.py", "eval(x)  # noqa: S105\n");
    assert!(
        wrong_category
            .findings
            .iter()
            .any(|finding| finding.rule_id == "SEC008"),
        "{:?}",
        wrong_category.findings
    );
    assert!(!wrong_category.suppressed.contains_key("inline_suppression"));
}

#[test]
fn credential_label_and_dotenv_placeholders_are_suppressed_but_real_secrets_kept() {
    let label = scan_python("app.py", "password = \"${DB_PASSWORD}\"\n");
    assert!(label.findings.is_empty(), "{:?}", label.findings);
    assert_eq!(label.suppressed.get("credential_label").copied(), Some(1));

    let provider = scan_python(
        "app.py",
        "password = \"ghp_abcdefghijklmnopqrstuvwxyz0123456789\"\n",
    );
    assert!(
        provider
            .findings
            .iter()
            .any(|finding| finding.rule_id == "SEC014"),
        "{:?}",
        provider.findings
    );
    assert!(!provider.suppressed.contains_key("credential_label"));

    let kept = scan_python("app.py", "password = \"${A}hunter2\"\n");
    assert!(
        kept.findings
            .iter()
            .any(|finding| finding.rule_id == "SEC011"),
        "{:?}",
        kept.findings
    );
    assert!(!kept.suppressed.contains_key("credential_label"));
}

#[test]
fn sql_constant_interpolation_is_proven_from_the_module_ast() {
    let code = "META_TABLE = \"configuration_package\"\nLIMIT = 50\nCOLS = (\"id\", \"name\")\nKINDS = frozenset({\"a\", \"b\"})\nrows = db.execute(f\"SELECT * FROM {META_TABLE} LIMIT {LIMIT}\").fetchall()\n";
    let scanned = scan_python("app.py", code);
    assert!(
        scanned
            .findings
            .iter()
            .all(|finding| finding.rule_id != "SEC001"),
        "{:?}",
        scanned.findings
    );
    assert!(
        scanned
            .suppressed
            .get("sql_constant_interpolation")
            .copied()
            .unwrap_or(0)
            >= 1,
        "{:?}",
        scanned.suppressed
    );

    let dynamic = scan_python(
        "app.py",
        "T = input()\ncur.execute(f\"SELECT * FROM {T}\")\n",
    );
    assert!(
        dynamic
            .findings
            .iter()
            .any(|finding| finding.rule_id == "SEC001" || finding.category == "sql_injection"),
        "{:?}",
        dynamic.findings
    );
    assert!(
        !dynamic
            .suppressed
            .contains_key("sql_constant_interpolation")
    );
}

#[test]
fn test_paths_downgrade_findings_but_keep_provider_secrets() {
    let downgraded = scan_python("tests/test_app.py", "eval(x)\n");
    assert_ne!(downgraded.findings.len(), 0);
    assert!(
        downgraded
            .findings
            .iter()
            .all(|finding| finding.severity == Severity::Low),
        "{:?}",
        downgraded.findings
    );
    assert!(
        downgraded
            .suppressed
            .get("test_path_downgraded")
            .copied()
            .unwrap_or(0)
            >= 1
    );

    let provider = scan_python(
        "tests/test_app.py",
        "x = \"ghp_abcdefghijklmnopqrstuvwxyz0123456789\"\n",
    );
    let finding = provider
        .findings
        .iter()
        .find(|finding| finding.rule_id == "SEC014")
        .expect("provider token finding");
    assert_eq!(finding.severity, Severity::High);
    assert!(!provider.suppressed.contains_key("test_path_downgraded"));
}

#[test]
fn object_id_filter_suppresses_only_named_object_ids() {
    use coding::routes::security::engine::filters::{REASON_OBJECT_ID, apply_filters};
    use coding::routes::security::engine::rules::{Candidate, Category, Confidence};

    let candidate = |_line: &str, value: &str| Candidate {
        rule_id: "generic_high_entropy_secret".to_owned(),
        name: "High-entropy hardcoded secret".to_owned(),
        group: "secrets".to_owned(),
        category: Category::HardcodedCredentials,
        severity: Severity::High,
        confidence: Confidence::Medium,
        cwe: "CWE-798".to_owned(),
        owasp: None,
        path: "app.py".to_owned(),
        line: 1,
        column: 1,
        message: "High-entropy literal".to_owned(),
        remediation: "load from env".to_owned(),
        engine: "in-process-inline".to_owned(),
        matched: value.to_owned(),
        secret_value: Some(value.to_owned()),
    };

    let mut suppressed = std::collections::BTreeMap::new();
    let kept = apply_filters(
        vec![candidate(
            "\"id\": \"5eff0e2eb10162499bc9f932\",",
            "5eff0e2eb10162499bc9f932",
        )],
        "\"id\": \"5eff0e2eb10162499bc9f932\",\n",
        "app.py",
        &mut suppressed,
    );
    assert_eq!(kept.len(), 0);
    assert_eq!(suppressed.get(REASON_OBJECT_ID).copied(), Some(1));

    let mut suppressed = std::collections::BTreeMap::new();
    let kept = apply_filters(
        vec![candidate(
            "API_SECRET = \"5f2b8c1d9e3a4b7c6d8e9f01\"",
            "5f2b8c1d9e3a4b7c6d8e9f01",
        )],
        "API_SECRET = \"5f2b8c1d9e3a4b7c6d8e9f01\"\n",
        "app.py",
        &mut suppressed,
    );
    assert_eq!(kept.len(), 1);
    assert_eq!(suppressed.len(), 0);
}

#[test]
fn inline_python_rules_resolve_aliases_and_flag_dangerous_calls() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "import os as o\no.execvp('sh', ['sh', '-c', cmd])\n",
            "process_execution",
            "critical",
        ),
        (
            "from subprocess import Popen as P\nP(cmd, shell=True)\n",
            "process_execution",
            "critical",
        ),
        (
            "import subprocess as sp\nsp.run(cmd)\n",
            "process_execution",
            "high",
        ),
        ("e = eval\ne(x)\n", "code_execution", "critical"),
        ("m = __import__(name)\n", "dynamic_import", "high"),
        (
            "import pickle as pk\nobj = pk.loads(blob)\n",
            "insecure_deserialization",
            "high",
        ),
        ("import ctypes\nctypes.CDLL(None)\n", "native_code", "high"),
        (
            "from shutil import rmtree\nrmtree(user_path)\n",
            "destructive_os_call",
            "high",
        ),
        (
            "import socket, os\ns = socket.socket()\nos.dup2(s.fileno(), 0)\n",
            "reverse_shell",
            "critical",
        ),
        (
            "import os\ngetattr(os, \"sys\" + \"tem\")(user)\n",
            "dynamic_dangerous_access",
            "critical",
        ),
        (
            "import os\ns, = (os.system,)\n",
            "dynamic_dangerous_access",
            "critical",
        ),
        (
            "from os import *\nsystem(cmd)\n",
            "dynamic_dangerous_access",
            "high",
        ),
        (
            "import os\nos.__dict__['system'](cmd)\n",
            "dynamic_dangerous_access",
            "critical",
        ),
        (
            "import sys\nsys.modules['os'].system(cmd)\n",
            "dynamic_dangerous_access",
            "critical",
        ),
    ];
    for (code, category, severity) in cases {
        let scanned = scan_python("app.py", code);
        assert!(
            scanned
                .findings
                .iter()
                .any(|finding| finding.category == *category
                    && finding.severity.as_str() == *severity
                    && finding.engine == "in-process-inline"),
            "missing {category}/{severity} in {code:?}: {:?}",
            scanned.findings
        );
    }

    let sql = scan_python(
        "app.py",
        "q = f\"DELETE FROM t WHERE id={uid}\"\ncursor.execute(q)\n",
    );
    assert!(
        sql.findings
            .iter()
            .any(|finding| finding.category == "sql_injection"
                && finding.severity == Severity::High
                && finding.engine == "in-process-inline"),
        "{:?}",
        sql.findings
    );

    let clean = scan_python(
        "app.py",
        "import yaml\ncfg = yaml.safe_load(text)\nimport importlib\nm = importlib.import_module(\"json\")\nx = getattr(obj, \"name\", None)\nfrom os import path as pj\np = pj.join(a, b)\n",
    );
    assert!(clean.findings.is_empty(), "{:?}", clean.findings);
}

#[test]
fn ast_budget_degrades_and_never_claims_clean() {
    let code = "f(a)\n".repeat(30_000);
    assert!(code.len() <= rules::MAX_SNIPPET_BYTES);
    let scanned = scan_python("big.py", &code);
    assert!(
        scanned
            .findings
            .iter()
            .any(|finding| finding.rule_id == "ast_budget_exceeded"
                && finding.category == "analysis_incomplete"),
        "{:?}",
        scanned.findings.iter().take(3).collect::<Vec<_>>()
    );
    assert!(
        scanned
            .degraded_reasons
            .iter()
            .any(|reason| reason.contains("budget")),
        "{:?}",
        scanned.degraded_reasons
    );
}

#[test]
fn generic_high_entropy_secret_rule_is_bounded_and_redacted() {
    let secret = "q8Zr2LxP0vN7kT4wB9mC";
    let code = format!("MY_API_TOKEN = \"{secret}\"\n");
    let scanned = rules::scan_text(
        "config.js",
        &code,
        Some("javascript"),
        rules::ALL_GROUPS,
        None,
        true,
        rules::MAX_FINDINGS,
    );
    let finding = scanned
        .findings
        .iter()
        .find(|finding| finding.rule_id == "generic_high_entropy_secret")
        .expect("generic secret finding");
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.engine, "in-process-inline");
    let serialized = serde_json::to_string(finding).expect("json");
    assert!(!serialized.contains(secret), "leaked secret: {serialized}");

    let low = rules::scan_text(
        "config.js",
        "cache_key = \"user_profile_settings\"\n",
        Some("javascript"),
        rules::ALL_GROUPS,
        None,
        true,
        rules::MAX_FINDINGS,
    );
    assert!(
        low.findings
            .iter()
            .all(|finding| finding.rule_id != "generic_high_entropy_secret"),
        "{:?}",
        low.findings
    );
}

#[test]
fn new_python_pattern_classes_cover_cves_injection_and_web_races() {
    let java_log4shell = rules::scan_text(
        "App.java",
        "import org.apache.logging.log4j.Logger;\n",
        Some("java"),
        rules::ALL_GROUPS,
        None,
        true,
        rules::MAX_FINDINGS,
    );
    assert!(
        java_log4shell
            .findings
            .iter()
            .any(|f| f.rule_id == "SEC040")
    );
    assert_eq!(java_log4shell.findings[0].severity, Severity::Critical);

    let java_spring = rules::scan_text(
        "Ctrl.java",
        "@Controller\nclass Ctrl {}\n",
        Some("java"),
        rules::ALL_GROUPS,
        None,
        true,
        rules::MAX_FINDINGS,
    );
    assert!(java_spring.findings.iter().any(|f| f.rule_id == "SEC041"));

    let java_ldap = rules::scan_text(
        "Ldap.java",
        "DirContext.search(base + filter);\n",
        Some("java"),
        rules::ALL_GROUPS,
        None,
        true,
        rules::MAX_FINDINGS,
    );
    assert!(java_ldap.findings.iter().any(|f| f.rule_id == "SEC042"));

    let java_xxe = rules::scan_text(
        "Xml.java",
        "DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n",
        Some("java"),
        rules::ALL_GROUPS,
        None,
        true,
        rules::MAX_FINDINGS,
    );
    assert!(java_xxe.findings.iter().any(|f| f.rule_id == "SEC043"));

    let race = scan_python("app.py", "if os.path.exists(p):\n    open(p)\n");
    assert!(race.findings.iter().any(|f| f.rule_id == "SEC044"));

    let csrf = scan_python("app.py", "@csrf_exempt\ndef view(request):\n    return x\n");
    assert!(csrf.findings.iter().any(|f| f.rule_id == "SEC045"));

    let timing = scan_python("app.py", "if password == expected:\n    pass\n");
    assert!(timing.findings.iter().any(|f| f.rule_id == "SEC046"));
}

#[test]
fn security_level_thresholds_and_blocking_categories_are_honest() {
    use coding::routes::security::engine::rules::ScanFinding;
    use coding::routes::security::engine::rules::{
        ALWAYS_BLOCKING_CATEGORIES, BLOCKING_HIGH_CATEGORIES, blocking_category, blocking_reasons,
        risk_threshold,
    };

    fn finding(rule_id: &str, category: &str, severity: Severity) -> ScanFinding {
        ScanFinding {
            rule_id: rule_id.to_owned(),
            name: rule_id.to_owned(),
            group: "patterns".to_owned(),
            category: category.to_owned(),
            severity,
            confidence: rules::Confidence::High,
            cwe: "CWE-1".to_owned(),
            owasp: None,
            path: "app.py".to_owned(),
            line: 1,
            column: 1,
            message: "msg".to_owned(),
            remediation: "fix".to_owned(),
            engine: "in-process-regex".to_owned(),
        }
    }

    assert_eq!(risk_threshold(SecurityLevel::Relaxed), 80);
    assert_eq!(risk_threshold(SecurityLevel::Standard), 50);
    assert_eq!(risk_threshold(SecurityLevel::Strict), 20);
    assert!(ALWAYS_BLOCKING_CATEGORIES.contains(&"hardcoded_credentials"));
    assert!(BLOCKING_HIGH_CATEGORIES.contains(&"process_execution"));

    let sql = finding("SEC001", "injection", Severity::High);
    assert_eq!(blocking_category(&sql), "sql_injection");
    assert!(
        blocking_reasons(
            std::slice::from_ref(&sql),
            10,
            SecurityLevel::Relaxed,
            false
        )
        .iter()
        .any(|reason| reason == "always_blocking_category:sql_injection")
    );

    let process = finding("SEC006", "process_execution", Severity::High);
    let at_relaxed = blocking_reasons(
        std::slice::from_ref(&process),
        10,
        SecurityLevel::Relaxed,
        false,
    );
    assert!(!at_relaxed.iter().any(|r| r.contains("high_blocking")));
    let at_standard = blocking_reasons(&[process], 10, SecurityLevel::Standard, false);
    assert!(
        at_standard
            .iter()
            .any(|r| r == "high_blocking_category:process_execution")
    );

    let critical = finding("SEC013", "secrets", Severity::Critical);
    let reasons = blocking_reasons(&[critical], 25, SecurityLevel::Relaxed, false);
    assert!(reasons.iter().any(|r| r == "critical_finding"));

    let benign = finding("SEC038", "configuration", Severity::Low);
    assert_eq!(
        blocking_reasons(
            std::slice::from_ref(&benign),
            1,
            SecurityLevel::Strict,
            false
        )
        .len(),
        0
    );

    let high_without_blocking_category = finding("SEC031", "configuration", Severity::High);
    let strict = blocking_reasons(
        &[
            high_without_blocking_category.clone(),
            high_without_blocking_category.clone(),
            high_without_blocking_category.clone(),
        ],
        30,
        SecurityLevel::Strict,
        false,
    );
    assert!(strict.iter().any(|r| r == "risk_score_above_threshold"));
    let standard = blocking_reasons(
        &[
            high_without_blocking_category.clone(),
            high_without_blocking_category.clone(),
            high_without_blocking_category,
        ],
        30,
        SecurityLevel::Standard,
        false,
    );
    assert!(!standard.iter().any(|r| r == "risk_score_above_threshold"));

    let degraded = blocking_reasons(&[], 0, SecurityLevel::Standard, true);
    assert_eq!(degraded, vec!["analysis_degraded".to_owned()]);
}
