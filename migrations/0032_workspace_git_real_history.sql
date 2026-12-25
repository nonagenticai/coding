-- Real git commit history (U18): workspace commits carry the canonical git commit object SHA-1
-- (40 hex) so the dev-container checkout, the workspace graph and the pushed remote head agree.
-- Legacy rows keep their 64-character local ids.

DO $$
DECLARE
    existing record;
BEGIN
    FOR existing IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'workspace_git_commits'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%char_length(commit_id) = 64%'
    LOOP
        EXECUTE format('ALTER TABLE workspace_git_commits DROP CONSTRAINT %I', existing.conname);
    END LOOP;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'workspace_git_commits_commit_id_check'
          AND conrelid = 'workspace_git_commits'::regclass
    ) THEN
        ALTER TABLE workspace_git_commits
            ADD CONSTRAINT workspace_git_commits_commit_id_check
            CHECK (char_length(commit_id) BETWEEN 40 AND 64);
    END IF;
END $$;
