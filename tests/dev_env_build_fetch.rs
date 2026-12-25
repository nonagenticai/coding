//! Builder build-context fetch retry (U27, `@verify=CC-U27-01..02`).
//!
//! No database: the retry policy is a pure async helper with scripted attempts.

use std::time::Duration;

use coding::dev_env_build::{FetchAttemptError, fetch_build_context_with_retry};

fn transient(message: &str) -> FetchAttemptError {
    FetchAttemptError {
        message: message.to_owned(),
        retryable: true,
    }
}

// @verify=CC-U27-01
#[tokio::test]
async fn fetch_retry_succeeds_after_transient_refusals() {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut seen: Vec<u32> = Vec::new();
    let fetched: Result<Vec<u8>, String> =
        fetch_build_context_with_retry(6, Duration::from_millis(5), deadline, |attempt| {
            seen.push(attempt);
            async move {
                if attempt < 3 {
                    Err(transient("error sending request"))
                } else {
                    Ok(b"oci-archive".to_vec())
                }
            }
        })
        .await;
    assert_eq!(fetched, Ok(b"oci-archive".to_vec()));
    assert_eq!(seen, vec![1, 2, 3]);
}

// @verify=CC-U27-02
#[tokio::test]
async fn fetch_does_not_retry_non_retryable_or_past_deadline() {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut seen = 0u32;
    let failed: Result<Vec<u8>, String> =
        fetch_build_context_with_retry(6, Duration::from_millis(5), deadline, |attempt| {
            seen = attempt;
            async move {
                Err::<Vec<u8>, FetchAttemptError>(FetchAttemptError {
                    message: "build context fetch answered 404".to_owned(),
                    retryable: false,
                })
            }
        })
        .await;
    let message = failed.expect_err("non-retryable failure");
    assert!(message.contains("answered 404"), "{message}");
    assert!(message.contains("after 1 attempts"), "{message}");
    assert_eq!(seen, 1, "a non-retryable failure stops after one attempt");

    // A deadline sooner than the first backoff returns the failure without sleeping past it.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(10);
    let started = std::time::Instant::now();
    let mut made = 0u32;
    let failed: Result<Vec<u8>, String> =
        fetch_build_context_with_retry(6, Duration::from_secs(1), deadline, |attempt| {
            made = attempt;
            async move { Err::<Vec<u8>, FetchAttemptError>(transient("connection refused")) }
        })
        .await;
    let message = failed.expect_err("deadline failure");
    assert!(message.contains("connection refused"), "{message}");
    assert!(message.contains("after 1 attempts"), "{message}");
    assert_eq!(made, 1);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "must not sleep past the deadline: {:?}",
        started.elapsed()
    );
}
