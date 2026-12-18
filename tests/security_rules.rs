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
