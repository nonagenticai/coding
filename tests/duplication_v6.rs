//! Contract tests for `coding.duplication/6` (engine `coding-duplication` 6.0.0):
//! additive request options (`mode`, `budget`, `cursor`), validation rules, the discovery /
//! delivery / gate result contract, and `/5` bounded compatibility.
//!
//! Verify tags: DUP6.4 (resumable budget partial), DUP6.5 (discovery vs delivery separation),
//! DUP6.6 (`/6` advertised, legacy contracts accepted).

use coding::domain::{
    AnalyzeFamily, AnalyzeSpec, DuplicationBudget, DuplicationMode, DuplicationOptions, JobInput,
    JobKind, Source, duplication_cursor, parse_duplication_cursor,
};
use coding::runner::result::{
    DUPLICATION_CONTRACT, DUPLICATION_ENGINE_NAME, DUPLICATION_ENGINE_VERSION,
    DuplicationArtifactManifest, DuplicationCluster, DuplicationEngine, DuplicationReport,
    DuplicationTruncationDetail, DuplicationTruncationReason, DuplicationTruncationScope,
};
use coding::runner::spec::{RunnerSpec, SpecError};

fn inline_source() -> Source {
    Source::Inline {
        files: vec![coding::domain::InlineFile {
            path: "a.py".to_owned(),
            text: "def add(left, right):\n    return left + right\n".to_owned(),
        }],
    }
}

fn input(duplication: DuplicationOptions) -> JobInput {
    JobInput {
        source: Some(inline_source()),
        analyze: Some(AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            duplication,
            ..AnalyzeSpec::default()
        }),
        ..JobInput::default()
    }
}

#[test]
fn coding_duplication_v6_request_options_are_additive_and_defaulted() {
    // Bounded defaults omit the new fields so a pre-/6 runner never sees unknown keys.
    let default = DuplicationOptions::default();
    assert_eq!(default.mode, DuplicationMode::Bounded);
    assert!(default.budget.is_none());
    assert!(default.cursor.is_none());
    assert!(default.is_default());
    let value = serde_json::to_value(&default).expect("serialises");
    assert!(value.get("mode").is_none(), "{value}");
    assert!(value.get("budget").is_none(), "{value}");
    assert!(value.get("cursor").is_none(), "{value}");
    assert_eq!(
        serde_json::to_string(&AnalyzeSpec::default()).expect("wire"),
        "{}"
    );

    // Exhaustive options parse from JSON exactly as the frozen interface specifies.
    let parsed: JobInput = serde_json::from_str(
        r#"{"analyze":{"families":["duplication"],"duplication":{"mode":"exhaustive","budget":{"max_pairs_verified":1000},"cursor":"pairs:1000"}}}"#,
    )
    .expect("exhaustive request parses");
    let duplication = parsed.analyze.expect("analyze").duplication;
    assert_eq!(duplication.mode, DuplicationMode::Exhaustive);
    assert_eq!(
        duplication.budget,
        Some(DuplicationBudget {
            max_pairs_verified: 1000
        })
    );
    assert_eq!(duplication.cursor.as_deref(), Some("pairs:1000"));
    assert!(!duplication.is_default());

    let value = serde_json::to_value(&duplication).expect("serialises");
    assert_eq!(value["mode"], "exhaustive");
    assert_eq!(value["budget"]["max_pairs_verified"], 1000);
    assert_eq!(value["cursor"], "pairs:1000");

    // Closed schema: unknown mode, budget field or duplication field is refused.
    for bad in [
        r#"{"analyze":{"families":["duplication"],"duplication":{"mode":"deep"}}}"#,
        r#"{"analyze":{"families":["duplication"],"duplication":{"mode":"exhaustive","budget":{"max_pairs_verified":1,"extra":true}}}}"#,
        r#"{"analyze":{"families":["duplication"],"duplication":{"mode":"exhaustive","unknown":1}}}"#,
    ] {
        assert!(
            serde_json::from_str::<JobInput>(bad).is_err(),
            "{bad} must be refused by the closed schema"
        );
    }
}

#[test]
fn coding_duplication_v6_cursor_format_is_canonical() {
    assert_eq!(duplication_cursor(0), "pairs:0");
    assert_eq!(duplication_cursor(1), "pairs:1");
    assert_eq!(parse_duplication_cursor("pairs:0"), Some(0));
    assert_eq!(parse_duplication_cursor("pairs:42"), Some(42));
    assert_eq!(
        parse_duplication_cursor("pairs:18446744073709551615"),
        Some(u64::MAX)
    );
    for bad in [
        "",
        "pairs:",
        "pairs:01",
        "pairs:-1",
        "pairs:x",
        "pairs: 1",
        " pairs:1",
        "pairs:1 ",
        "pairs:18446744073709551616",
        "pairs:1\u{0}",
        "1",
    ] {
        assert!(
            parse_duplication_cursor(bad).is_none(),
            "{bad:?} must be malformed"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)] // reason: one assertion table covering every validation rule.
fn coding_duplication_v6_validation_rules_match_the_interface() {
    // Exhaustive accepts an optional positive budget and a well-formed cursor.
    for duplication in [
        DuplicationOptions {
            mode: DuplicationMode::Exhaustive,
            ..DuplicationOptions::default()
        },
        DuplicationOptions {
            mode: DuplicationMode::Exhaustive,
            budget: Some(DuplicationBudget {
                max_pairs_verified: 1,
            }),
            ..DuplicationOptions::default()
        },
        DuplicationOptions {
            mode: DuplicationMode::Exhaustive,
            cursor: Some(duplication_cursor(0)),
            ..DuplicationOptions::default()
        },
        DuplicationOptions {
            mode: DuplicationMode::Exhaustive,
            budget: Some(DuplicationBudget {
                max_pairs_verified: 1_000,
            }),
            cursor: Some(duplication_cursor(17)),
            ..DuplicationOptions::default()
        },
    ] {
        assert_eq!(
            input(duplication.clone()).validate(JobKind::Analyze),
            Ok(()),
            "{duplication:?}"
        );
    }

    // `bounded` rejects budget and cursor (the /5 default is unchanged).
    for (duplication, needle) in [
        (
            DuplicationOptions {
                budget: Some(DuplicationBudget {
                    max_pairs_verified: 10,
                }),
                ..DuplicationOptions::default()
            },
            "budget is only valid",
        ),
        (
            DuplicationOptions {
                cursor: Some(duplication_cursor(1)),
                ..DuplicationOptions::default()
            },
            "cursor is only valid",
        ),
        (
            DuplicationOptions {
                mode: DuplicationMode::Bounded,
                budget: Some(DuplicationBudget {
                    max_pairs_verified: 10,
                }),
                ..DuplicationOptions::default()
            },
            "budget is only valid",
        ),
    ] {
        let error = input(duplication)
            .validate(JobKind::Analyze)
            .expect_err("bounded mode must reject exhaustive-only fields");
        assert!(error.message.contains(needle), "{error:?}");
    }

    // Exhaustive rejects a zero budget and malformed cursors.
    let zero = input(DuplicationOptions {
        mode: DuplicationMode::Exhaustive,
        budget: Some(DuplicationBudget {
            max_pairs_verified: 0,
        }),
        ..DuplicationOptions::default()
    })
    .validate(JobKind::Analyze)
    .expect_err("zero budget");
    assert!(zero.message.contains("max_pairs_verified"), "{zero:?}");
    for bad in [
        "",
        "pairs:",
        "pairs:01",
        "pairs:-1",
        "pairs:x",
        "not-a-cursor",
        "pairs:1\n",
    ] {
        let error = input(DuplicationOptions {
            mode: DuplicationMode::Exhaustive,
            cursor: Some(bad.to_owned()),
            ..DuplicationOptions::default()
        })
        .validate(JobKind::Analyze)
        .expect_err("malformed cursor");
        assert!(
            error.message.contains("cursor is malformed"),
            "{bad:?}: {error:?}"
        );
    }

    // The runner spec validator (worker-prepared sources) enforces the same rules.
    let valid = r#"{"job_id":"j","kind":"analyze","input":{"source":{"kind":"inline","files":[{"path":"a.py","text":"x"}]},"analyze":{"families":["duplication"],"duplication":{"mode":"exhaustive","budget":{"max_pairs_verified":5},"cursor":"pairs:2"}}}}"#;
    let spec = RunnerSpec::from_json(valid).expect("valid exhaustive spec");
    assert_eq!(spec.kind, JobKind::Analyze);
    let bad_cursor = r#"{"job_id":"j","kind":"analyze","input":{"source":{"kind":"inline","files":[{"path":"a.py","text":"x"}]},"analyze":{"families":["duplication"],"duplication":{"mode":"exhaustive","cursor":"oops"}}}}"#;
    match RunnerSpec::from_json(bad_cursor) {
        Err(SpecError::Invalid(message)) => {
            assert!(message.contains("cursor is malformed"), "{message}");
        }
        other => panic!("expected Invalid cursor, got {other:?}"),
    }
    let bounded_cursor = r#"{"job_id":"j","kind":"analyze","input":{"source":{"kind":"inline","files":[{"path":"a.py","text":"x"}]},"analyze":{"families":["duplication"],"duplication":{"cursor":"pairs:1"}}}}"#;
    assert!(matches!(
        RunnerSpec::from_json(bounded_cursor),
        Err(SpecError::Invalid(_))
    ));

    // A worker-prepared upload source validates the same additive options.
    let prepared = JobInput {
        source: Some(Source::Upload {
            id: "11111111-1111-4111-8111-111111111111".to_owned(),
            url: Some(
                "https://api.example/api/sources/11111111-1111-4111-8111-111111111111/blob"
                    .to_owned(),
            ),
            token: Some("ab".repeat(16)),
            sha256: Some("a".repeat(64)),
        }),
        analyze: Some(AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            duplication: DuplicationOptions {
                mode: DuplicationMode::Exhaustive,
                budget: Some(DuplicationBudget {
                    max_pairs_verified: 25,
                }),
                cursor: Some(duplication_cursor(3)),
                ..DuplicationOptions::default()
            },
            ..AnalyzeSpec::default()
        }),
        ..JobInput::default()
    };
    assert_eq!(prepared.validate_analyze_options(), Ok(()));
}

#[test]
#[allow(clippy::too_many_lines)] // reason: one assertion table covering the full /6 contract shape.
fn coding_duplication_v6_result_contract_carries_mode_discovery_and_delivery() {
    assert_eq!(DUPLICATION_ENGINE_NAME, "coding-duplication");
    assert_eq!(DUPLICATION_ENGINE_VERSION, "6.0.0");
    assert_eq!(DUPLICATION_CONTRACT, "coding.duplication/6");
    let engine = DuplicationEngine::default();
    assert_eq!(engine.version, "6.0.0");
    assert_eq!(engine.contract, "coding.duplication/6");

    let report = DuplicationReport::default();
    let value = serde_json::to_value(&report).expect("serialises");
    assert_eq!(value["engine"]["name"], "coding-duplication");
    assert_eq!(value["engine"]["version"], "6.0.0");
    assert_eq!(value["engine"]["contract"], "coding.duplication/6");
    assert_eq!(value["mode"], "bounded");
    let discovery = &value["discovery"];
    assert_eq!(discovery["complete"], true);
    assert_eq!(discovery["budget_exhausted"], false);
    assert!(discovery["cursor"].is_null());
    for (stage, keys) in [
        (
            "enumeration",
            &[
                "complete",
                "units_total",
                "units_eligible",
                "units_represented",
                "units_unrepresentable",
            ][..],
        ),
        (
            "representation",
            &["complete", "units_with_complete_shingles", "shingles_total"],
        ),
        ("candidates", &["complete", "candidate_pairs"]),
        (
            "verification",
            &["complete", "pairs_verified", "pairs_remaining"],
        ),
        ("clustering", &["complete", "clusters_derived"]),
    ] {
        assert_eq!(discovery[stage]["complete"], true, "{stage}");
        for key in keys {
            assert!(
                !discovery[stage][key].is_null(),
                "discovery.{stage}.{key} must be serialized"
            );
        }
    }
    let delivery = &value["delivery"];
    for key in [
        "clusters_retained",
        "clusters_omitted",
        "items_returned",
        "items_omitted",
        "complete",
    ] {
        assert!(
            !delivery[key].is_null(),
            "delivery.{key} must be serialized"
        );
    }
    assert_eq!(delivery["complete"], true);

    // An exhaustive budget-exhausted discovery reports its cursor and stage counters.
    let mut paused = DuplicationReport {
        mode: DuplicationMode::Exhaustive,
        discovery: coding::runner::result::DuplicationDiscovery {
            complete: false,
            budget_exhausted: true,
            cursor: Some(duplication_cursor(1000)),
            verification: coding::runner::result::DuplicationDiscoveryVerification {
                complete: false,
                pairs_verified: 1000,
                pairs_remaining: 250,
            },
            ..coding::runner::result::DuplicationDiscovery::default()
        },
        sampling: coding::runner::result::DuplicationSampling {
            exhaustive: false,
            seeds_total: 500,
            seeds_attempted: 500,
            seeds_unattempted: 0,
        },
        ..DuplicationReport::default()
    };
    paused.add_truncation_reason(DuplicationTruncationReason::BudgetExhausted);
    paused.refresh_counts();
    assert!(!paused.sampling.exhaustive);
    assert!(paused.discovery_incomplete());
    let value = serde_json::to_value(&paused).expect("serialises");
    assert_eq!(value["mode"], "exhaustive");
    assert_eq!(value["discovery"]["complete"], false);
    assert_eq!(value["discovery"]["budget_exhausted"], true);
    assert_eq!(value["discovery"]["cursor"], "pairs:1000");
    assert_eq!(value["discovery"]["verification"]["pairs_verified"], 1000);
    assert_eq!(value["discovery"]["verification"]["pairs_remaining"], 250);
    let detail = &value["truncation_details"][0];
    assert_eq!(detail["reason"], "budget_exhausted");
    assert_eq!(detail["scope"], "discovery");

    // Artifact manifest carries the /6 identity.
    let manifest = DuplicationArtifactManifest {
        format: DUPLICATION_CONTRACT.to_owned(),
        encoding: "gzip+json".to_owned(),
        sha256: "a".repeat(64),
        compressed_bytes: 1,
        uncompressed_bytes: 2,
        clusters: 0,
        locations: 0,
        engine: DuplicationEngine::default(),
        complete: true,
    };
    let value = serde_json::to_value(&manifest).expect("serialises");
    assert_eq!(value["format"], "coding.duplication/6");
    assert_eq!(value["engine"]["version"], "6.0.0");
    assert_eq!(value["engine"]["contract"], "coding.duplication/6");
}

#[test]
fn coding_duplication_v6_discovery_and_delivery_completeness_are_separate() {
    let cluster = DuplicationCluster {
        cluster_id: "cluster".to_owned(),
        kind: "exact".to_owned(),
        language: "Python".to_owned(),
        tokens: 20,
        lines: 3,
        similarity: 10_000,
        similarity_metric: "content_identity".to_owned(),
        granularity: "symbol".to_owned(),
        same_file: false,
        overlap_lines: 0,
        min_pairwise_similarity_bp: 10_000,
        actionable: true,
        locations_total: 2,
        locations_omitted: 0,
        locations: Vec::new(),
    };
    let mut report = DuplicationReport {
        mode: DuplicationMode::Exhaustive,
        clusters: 2,
        clusters_retained: 2,
        items: vec![cluster],
        ..DuplicationReport::default()
    };
    report.refresh_counts();
    // Inline item omission is delivery-only: discovery stays complete.
    assert_eq!(report.items_returned, 1);
    assert_eq!(report.items_omitted, 1);
    assert!(report.discovery.complete);
    assert!(!report.discovery_incomplete());
    assert!(!report.delivery.complete);
    assert_eq!(report.delivery.items_omitted, 1);
    assert_eq!(report.delivery.clusters_retained, 2);

    // Delivery-scoped reasons (cluster/location/item/line/artifact) never clear discovery.
    for reason in [
        DuplicationTruncationReason::ClusterCap,
        DuplicationTruncationReason::LocationCap,
        DuplicationTruncationReason::ItemCap,
        DuplicationTruncationReason::ResultLineBudget,
        DuplicationTruncationReason::ArtifactCap,
    ] {
        let mut delivery_only = report.clone();
        delivery_only.add_truncation_reason(reason);
        delivery_only.refresh_counts();
        assert!(
            delivery_only.discovery.complete,
            "{reason:?} is delivery-only"
        );
        assert!(!delivery_only.discovery_incomplete(), "{reason:?}");
        assert!(!delivery_only.delivery.complete, "{reason:?}");
        let detail = DuplicationTruncationDetail::bare(reason);
        assert_eq!(detail.scope, DuplicationTruncationScope::Delivery);
    }

    // Discovery-scoped reasons clear discovery completeness.
    for reason in [
        DuplicationTruncationReason::WalkCap,
        DuplicationTruncationReason::FileCap,
        DuplicationTruncationReason::FileTooLarge,
        DuplicationTruncationReason::Unreadable,
        DuplicationTruncationReason::SymbolsCap,
        DuplicationTruncationReason::UnitCap,
        DuplicationTruncationReason::BlockCap,
        DuplicationTruncationReason::ShingleCap,
        DuplicationTruncationReason::NearCandidateCap,
        DuplicationTruncationReason::BudgetExhausted,
    ] {
        let mut discovery_cut = report.clone();
        discovery_cut.add_truncation_reason(reason);
        discovery_cut.refresh_counts();
        assert!(
            !discovery_cut.discovery.complete,
            "{reason:?} is discovery-scoped"
        );
        assert!(discovery_cut.discovery_incomplete(), "{reason:?}");
        assert_eq!(
            DuplicationTruncationDetail::bare(reason).scope,
            DuplicationTruncationScope::Discovery
        );
    }
}
