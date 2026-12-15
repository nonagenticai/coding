-- Symlink entries in a workspace carry git mode 120000 as the stored POSIX file type
-- (0o120000 = 40960). The regular modes stay 420 (0644) and 493 (0755).
ALTER TABLE workspace_files DROP CONSTRAINT IF EXISTS workspace_files_mode_check;
ALTER TABLE workspace_files
    ADD CONSTRAINT workspace_files_mode_check CHECK (mode IN (420, 493, 40960));

ALTER TABLE workspace_base_files DROP CONSTRAINT IF EXISTS workspace_base_files_mode_check;
ALTER TABLE workspace_base_files
    ADD CONSTRAINT workspace_base_files_mode_check CHECK (mode IN (420, 493, 40960));
