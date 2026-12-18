-- Projects: tenant-scoped groups of repositories.
--
-- A repository is an ordinary workspace (one tree, its own revisions and edit history). A project
-- only groups workspaces and gives combined graph/statistics/architecture views; deleting a
-- project or detaching a repository never deletes the workspace.

CREATE TABLE projects (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  text NOT NULL,
    name       text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX projects_tenant_created_idx ON projects (tenant_id, created_at DESC);

CREATE TABLE project_repos (
    project_id   uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    tenant_id    text NOT NULL,
    name         text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    position     integer NOT NULL DEFAULT 0,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, workspace_id),
    UNIQUE (project_id, name)
);

CREATE INDEX project_repos_workspace_idx ON project_repos (workspace_id);
CREATE INDEX project_repos_tenant_idx ON project_repos (tenant_id, project_id);
