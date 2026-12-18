-- Testing and quality: durable suites (bounded job DAGs), test-run history with case rows,
-- and persisted quality-score history. Every table is tenant-scoped with an explicit tenant_id;
-- every read/write query carries the tenant predicate.

CREATE TABLE test_suites (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    seq          bigserial NOT NULL,
    tenant_id    text NOT NULL,
    name         text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    description  text,
    workspace_id uuid REFERENCES workspaces (id) ON DELETE SET NULL,
    steps        jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX test_suites_tenant_created_idx ON test_suites (tenant_id, created_at DESC);

CREATE TABLE test_suite_runs (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    seq         bigserial NOT NULL,
    tenant_id   text NOT NULL,
    suite_id    uuid NOT NULL REFERENCES test_suites (id) ON DELETE CASCADE,
    status      text NOT NULL DEFAULT 'running'
                CHECK (status IN ('running', 'succeeded', 'failed', 'cancelled')),
    steps       jsonb NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz
);

CREATE INDEX test_suite_runs_tenant_suite_idx
    ON test_suite_runs (tenant_id, suite_id, created_at DESC);

CREATE TABLE test_suite_run_steps (
    run_id     uuid NOT NULL REFERENCES test_suite_runs (id) ON DELETE CASCADE,
    tenant_id  text NOT NULL,
    step_id    text NOT NULL,
    job_id     uuid REFERENCES jobs (id) ON DELETE SET NULL,
    status     text NOT NULL DEFAULT 'pending'
               CHECK (status IN (
                   'pending', 'queued', 'running', 'succeeded', 'failed', 'cancelled', 'blocked'
               )),
    error      text,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, step_id)
);

CREATE INDEX test_suite_run_steps_tenant_idx
    ON test_suite_run_steps (tenant_id, run_id);

CREATE TABLE test_runs (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    seq               bigserial NOT NULL,
    tenant_id         text NOT NULL,
    workspace_id      uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    job_id            uuid REFERENCES jobs (id) ON DELETE SET NULL,
    source            text NOT NULL CHECK (source IN ('job', 'recorded')),
    label             text,
    status            text NOT NULL CHECK (status IN ('passed', 'failed', 'cancelled')),
    total             integer NOT NULL DEFAULT 0 CHECK (total >= 0),
    passed            integer NOT NULL DEFAULT 0 CHECK (passed >= 0),
    failed            integer NOT NULL DEFAULT 0 CHECK (failed >= 0),
    skipped           integer NOT NULL DEFAULT 0 CHECK (skipped >= 0),
    duration_ms       bigint CHECK (duration_ms IS NULL OR duration_ms >= 0),
    reported          boolean NOT NULL DEFAULT false,
    cases_complete    boolean NOT NULL DEFAULT false,
    coverage_percent  double precision
                      CHECK (coverage_percent IS NULL OR (coverage_percent >= 0 AND coverage_percent <= 100)),
    meta              jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at        timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX test_runs_tenant_ws_idx
    ON test_runs (tenant_id, workspace_id, created_at DESC);

CREATE UNIQUE INDEX test_runs_tenant_job_uniq
    ON test_runs (tenant_id, job_id)
    WHERE job_id IS NOT NULL;

CREATE TABLE test_cases (
    id           bigserial PRIMARY KEY,
    run_id       uuid NOT NULL REFERENCES test_runs (id) ON DELETE CASCADE,
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    name         text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 500),
    status       text NOT NULL CHECK (status IN ('passed', 'failed', 'skipped')),
    duration_ms  bigint CHECK (duration_ms IS NULL OR duration_ms >= 0),
    message      text,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX test_cases_tenant_ws_name_idx
    ON test_cases (tenant_id, workspace_id, name);

CREATE INDEX test_cases_run_idx ON test_cases (run_id);

CREATE TABLE quality_scores (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    seq               bigserial NOT NULL,
    tenant_id         text NOT NULL,
    workspace_id      uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    score             double precision
                      CHECK (score IS NULL OR (score >= 0 AND score <= 100)),
    grade             text NOT NULL,
    weight_lint       bigint NOT NULL CHECK (weight_lint >= 0),
    weight_complexity bigint NOT NULL CHECK (weight_complexity >= 0),
    weight_duplication bigint NOT NULL CHECK (weight_duplication >= 0),
    weight_coverage   bigint NOT NULL CHECK (weight_coverage >= 0),
    available_weight  bigint NOT NULL CHECK (available_weight >= 0),
    signals           jsonb NOT NULL,
    missing_signals   text[] NOT NULL DEFAULT '{}',
    created_at        timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX quality_scores_tenant_ws_idx
    ON quality_scores (tenant_id, workspace_id, created_at DESC);
