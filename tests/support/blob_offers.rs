//! Which file contents a write sends to `workspace_blobs`.
//!
//! A `BEFORE INSERT` row trigger also runs for a row that `ON CONFLICT DO NOTHING` then drops, so
//! it sees every content that crossed the connection, stored or not.

use sqlx::PgPool;

/// Record every content that is offered from now on.
pub async fn watch(pool: &PgPool) {
    sqlx::raw_sql(
        r"
        CREATE TABLE offered_blobs (content bytea NOT NULL);
        CREATE FUNCTION record_offered_blob() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO offered_blobs (content) VALUES (NEW.bytes);
            RETURN NEW;
        END
        $$;
        CREATE TRIGGER record_offered_blob BEFORE INSERT ON workspace_blobs
            FOR EACH ROW EXECUTE FUNCTION record_offered_blob();
        ",
    )
    .execute(pool)
    .await
    .expect("watch workspace_blobs");
}

/// The contents offered since the last call, sorted.
pub async fn take(pool: &PgPool) -> Vec<String> {
    let mut offered: Vec<String> =
        sqlx::query_scalar::<_, Vec<u8>>("DELETE FROM offered_blobs RETURNING content")
            .fetch_all(pool)
            .await
            .expect("read the offered contents")
            .into_iter()
            .map(|content| String::from_utf8(content).expect("text content"))
            .collect();
    offered.sort();
    offered
}
