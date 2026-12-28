-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-License-Identifier: Apache-2.0

CREATE SCHEMA IF NOT EXISTS command;

CREATE TABLE IF NOT EXISTS command.conversations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_sub TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    deployment TEXT NOT NULL,
    org_id UUID NOT NULL,
    target_env_id UUID NOT NULL,
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'archived')),
    env_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS command.messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    conversation_id UUID NOT NULL REFERENCES command.conversations(id) ON DELETE CASCADE,
    seq BIGINT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant', 'system')),
    content JSONB NOT NULL,
    env_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (conversation_id, seq)
);

CREATE TABLE IF NOT EXISTS command.drafts (
    conversation_id UUID PRIMARY KEY REFERENCES command.conversations(id) ON DELETE CASCADE,
    owner_sub TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0),
    blueprint JSONB NOT NULL CHECK (jsonb_typeof(blueprint) = 'object'),
    open_questions JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(open_questions) = 'array'),
    env_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS command.plans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    conversation_id UUID REFERENCES command.conversations(id) ON DELETE SET NULL,
    owner_sub TEXT NOT NULL,
    target_org_id UUID NOT NULL,
    target_env_id UUID NOT NULL,
    digest TEXT NOT NULL,
    blueprint JSONB NOT NULL,
    steps JSONB NOT NULL CHECK (jsonb_typeof(steps) = 'array'),
    state TEXT NOT NULL DEFAULT 'planned' CHECK (state IN ('planned', 'approved', 'rejected', 'stale', 'applying', 'configured', 'verified', 'blocked', 'cancelled')),
    expires_at TIMESTAMPTZ NOT NULL,
    env_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (digest, env_id)
);

CREATE TABLE IF NOT EXISTS command.plan_decisions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    plan_id UUID NOT NULL REFERENCES command.plans(id) ON DELETE CASCADE,
    actor_sub TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
    plan_digest TEXT NOT NULL,
    env_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (plan_id, actor_sub, decision)
);

CREATE TABLE IF NOT EXISTS command.runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    plan_id UUID NOT NULL REFERENCES command.plans(id),
    actor_sub TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'applying', 'blocked', 'configured', 'verified', 'cancelled')),
    lease_actor TEXT,
    lease_expires_at TIMESTAMPTZ,
    env_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS command.run_steps (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID NOT NULL REFERENCES command.runs(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    operation_id TEXT NOT NULL,
    owner_service TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    request JSONB NOT NULL,
    expected_revision TEXT,
    replay_key TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'claimed', 'completed', 'blocked', 'unknown')),
    owner_receipt JSONB,
    attempts INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    env_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (run_id, position),
    UNIQUE (run_id, replay_key)
);

CREATE TABLE IF NOT EXISTS command.evidence (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_step_id UUID NOT NULL REFERENCES command.run_steps(id) ON DELETE CASCADE,
    owner_service TEXT NOT NULL,
    receipt JSONB NOT NULL,
    verified BOOLEAN NOT NULL DEFAULT false,
    env_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (run_step_id, owner_service)
);

-- Local audit journal (DBX §6.8). Canonical DDL:
-- sentin8_audit::audit_journal_sql("command") - the shell's boot-step-8c
-- pusher drains it to Sys POST /v1/audit (see
-- design/sentin8-audit-journal-provisioning-design.md §2.3).
CREATE TABLE IF NOT EXISTS command.audit_journal (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    action          TEXT NOT NULL,
    target_resource_type TEXT,
    target_resource_id    TEXT,
    actor_user_id   TEXT,
    actor_subject_type TEXT,
    severity        TEXT NOT NULL DEFAULT 'info',
    correlation_id  TEXT,
    before_state    JSONB,
    after_state     JSONB,
    details         JSONB,
    pushed          BOOLEAN NOT NULL DEFAULT false,
    pushed_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_command_audit_journal_unpushed
    ON command.audit_journal (created_at) WHERE pushed = false;
ALTER TABLE command.audit_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE command.audit_journal FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_journal_dml ON command.audit_journal;
CREATE POLICY audit_journal_dml ON command.audit_journal
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- Local outbox (DBX §6.7). Canonical DDL:
-- sentin8_outbox::outbox_table_sql("command") - the shell's boot-step-8b
-- relay drains it to Bus POST /v1/produce on command_outbox_changed.
CREATE TABLE IF NOT EXISTS command.outbox (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    event_type      TEXT NOT NULL,
    stream_family   TEXT NOT NULL,
    payload         JSONB NOT NULL,
    publisher_id_token  TEXT,
    publisher_subject   TEXT,
    relayed         BOOLEAN NOT NULL DEFAULT false,
    relayed_at      TIMESTAMPTZ,
    relay_attempts  INT NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_command_outbox_unrelayed
    ON command.outbox (created_at) WHERE relayed = false;
ALTER TABLE command.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE command.outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_select ON command.outbox;
CREATE POLICY outbox_select ON command.outbox FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_insert ON command.outbox;
CREATE POLICY outbox_insert ON command.outbox FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_update ON command.outbox;
CREATE POLICY outbox_update ON command.outbox FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
CREATE OR REPLACE FUNCTION command.command_notify_outbox() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM pg_notify('command_outbox_changed', '');
    RETURN NEW;
END;
$fn$;
DROP TRIGGER IF EXISTS outbox_notify_trigger ON command.outbox;
CREATE TRIGGER outbox_notify_trigger
    AFTER INSERT ON command.outbox
    FOR EACH ROW
    EXECUTE FUNCTION command.command_notify_outbox();

CREATE INDEX IF NOT EXISTS idx_command_conversations_owner
    ON command.conversations (env_id, owner_sub, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_command_messages_conversation
    ON command.messages (conversation_id, seq);
CREATE INDEX IF NOT EXISTS idx_command_plans_target
    ON command.plans (env_id, target_env_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_command_run_steps_pending
    ON command.run_steps (env_id, run_id, state, position);

DO $block$
DECLARE table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'conversations', 'messages', 'drafts', 'plans', 'plan_decisions',
        'runs', 'run_steps', 'evidence'
    ] LOOP
        EXECUTE format('ALTER TABLE command.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE command.%I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format('DROP POLICY IF EXISTS command_%I_env ON command.%I', table_name, table_name);
        EXECUTE format(
            'CREATE POLICY command_%I_env ON command.%I USING (sentin8_context_initialized() AND sentin8_current_env_id() = env_id) WITH CHECK (sentin8_context_initialized() AND sentin8_current_env_id() = env_id)',
            table_name, table_name
        );
    END LOOP;
END
$block$;

DROP POLICY IF EXISTS command_conversations_env ON command.conversations;
CREATE POLICY command_conversations_env ON command.conversations
    USING (sentin8_context_initialized() AND sentin8_current_env_id() = env_id AND (owner_sub = sentin8_current_subject_id() OR sentin8_is_env_admin()))
    WITH CHECK (sentin8_context_initialized() AND sentin8_current_env_id() = env_id AND (owner_sub = sentin8_current_subject_id() OR sentin8_is_env_admin()));

DROP POLICY IF EXISTS command_drafts_env ON command.drafts;
CREATE POLICY command_drafts_env ON command.drafts
    USING (sentin8_context_initialized() AND sentin8_current_env_id() = env_id AND (owner_sub = sentin8_current_subject_id() OR sentin8_is_env_admin()))
    WITH CHECK (sentin8_context_initialized() AND sentin8_current_env_id() = env_id AND (owner_sub = sentin8_current_subject_id() OR sentin8_is_env_admin()));

DROP POLICY IF EXISTS command_messages_env ON command.messages;
CREATE POLICY command_messages_env ON command.messages
    USING (sentin8_context_initialized() AND sentin8_current_env_id() = env_id AND EXISTS (
        SELECT 1 FROM command.conversations c
        WHERE c.id = conversation_id
          AND (c.owner_sub = sentin8_current_subject_id() OR sentin8_is_env_admin())
    ))
    WITH CHECK (sentin8_context_initialized() AND sentin8_current_env_id() = env_id AND EXISTS (
        SELECT 1 FROM command.conversations c
        WHERE c.id = conversation_id
          AND (c.owner_sub = sentin8_current_subject_id() OR sentin8_is_env_admin())
    ));

DROP POLICY IF EXISTS command_plans_env ON command.plans;
CREATE POLICY command_plans_env ON command.plans
    USING (
        sentin8_context_initialized()
        AND sentin8_current_env_id() = env_id
        AND (
            owner_sub = sentin8_current_subject_id()
            OR sentin8_has_scope('sentin8:command:plan:approve')
            OR sentin8_is_env_admin()
        )
    )
    WITH CHECK (
        sentin8_context_initialized()
        AND sentin8_current_env_id() = env_id
        AND (
            owner_sub = sentin8_current_subject_id()
            OR sentin8_has_scope('sentin8:command:plan:approve')
            OR sentin8_is_env_admin()
        )
    );

DROP POLICY IF EXISTS command_plan_decisions_env ON command.plan_decisions;
CREATE POLICY command_plan_decisions_env ON command.plan_decisions
    USING (
        sentin8_context_initialized()
        AND sentin8_current_env_id() = env_id
        AND EXISTS (
            SELECT 1 FROM command.plans p
            WHERE p.id = plan_id
              AND (
                  p.owner_sub = sentin8_current_subject_id()
                  OR actor_sub = sentin8_current_subject_id()
                  OR sentin8_has_scope('sentin8:command:plan:approve')
                  OR sentin8_is_env_admin()
              )
        )
    )
    WITH CHECK (
        sentin8_context_initialized()
        AND sentin8_current_env_id() = env_id
        AND actor_sub = sentin8_current_subject_id()
        AND sentin8_has_scope('sentin8:command:plan:approve')
        AND EXISTS (SELECT 1 FROM command.plans p WHERE p.id = plan_id)
    );

DROP POLICY IF EXISTS command_runs_env ON command.runs;
CREATE POLICY command_runs_env ON command.runs
    USING (sentin8_context_initialized() AND sentin8_current_env_id() = env_id AND (actor_sub = sentin8_current_subject_id() OR sentin8_is_env_admin()))
    WITH CHECK (sentin8_context_initialized() AND sentin8_current_env_id() = env_id AND (actor_sub = sentin8_current_subject_id() OR sentin8_is_env_admin()));

DROP POLICY IF EXISTS command_run_steps_env ON command.run_steps;
CREATE POLICY command_run_steps_env ON command.run_steps
    USING (sentin8_context_initialized() AND sentin8_current_env_id() = env_id AND EXISTS (
        SELECT 1 FROM command.runs r WHERE r.id = run_id
          AND (r.actor_sub = sentin8_current_subject_id() OR sentin8_is_env_admin())
    ))
    WITH CHECK (sentin8_context_initialized() AND sentin8_current_env_id() = env_id AND EXISTS (
        SELECT 1 FROM command.runs r WHERE r.id = run_id
          AND (r.actor_sub = sentin8_current_subject_id() OR sentin8_is_env_admin())
    ));

DROP POLICY IF EXISTS command_evidence_env ON command.evidence;
CREATE POLICY command_evidence_env ON command.evidence
    USING (sentin8_context_initialized() AND sentin8_current_env_id() = env_id AND EXISTS (
        SELECT 1 FROM command.run_steps s JOIN command.runs r ON r.id = s.run_id
        WHERE s.id = run_step_id AND (r.actor_sub = sentin8_current_subject_id() OR sentin8_is_env_admin())
    ))
    WITH CHECK (sentin8_context_initialized() AND sentin8_current_env_id() = env_id AND EXISTS (
        SELECT 1 FROM command.run_steps s JOIN command.runs r ON r.id = s.run_id
        WHERE s.id = run_step_id AND (r.actor_sub = sentin8_current_subject_id() OR sentin8_is_env_admin())
    ));

GRANT USAGE ON SCHEMA command TO sentin8_command_service;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA command TO sentin8_command_service;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA command TO sentin8_command_service;
