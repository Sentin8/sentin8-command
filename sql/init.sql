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

CREATE TABLE IF NOT EXISTS command.audit_journal (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_sub TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}',
    delivered BOOLEAN NOT NULL DEFAULT false,
    env_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS command.outbox (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    delivered BOOLEAN NOT NULL DEFAULT false,
    env_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_command_conversations_owner
    ON command.conversations (env_id, owner_sub, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_command_messages_conversation
    ON command.messages (conversation_id, seq);
CREATE INDEX IF NOT EXISTS idx_command_plans_target
    ON command.plans (env_id, target_env_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_command_run_steps_pending
    ON command.run_steps (env_id, run_id, state, position);
CREATE INDEX IF NOT EXISTS idx_command_outbox_pending
    ON command.outbox (env_id, created_at) WHERE NOT delivered;
CREATE INDEX IF NOT EXISTS idx_command_audit_pending
    ON command.audit_journal (env_id, created_at) WHERE NOT delivered;

DO $block$
DECLARE table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'conversations', 'messages', 'drafts', 'plans', 'plan_decisions',
        'runs', 'run_steps', 'evidence', 'audit_journal', 'outbox'
    ] LOOP
        EXECUTE format('ALTER TABLE command.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE command.%I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format('DROP POLICY IF EXISTS command_%I_env ON command.%I', table_name, table_name);
        EXECUTE format(
            'CREATE POLICY command_%I_env ON command.%I USING (sentin8_current_env_id() = env_id) WITH CHECK (sentin8_current_env_id() = env_id)',
            table_name, table_name
        );
    END LOOP;
END
$block$;

DROP POLICY IF EXISTS command_conversations_env ON command.conversations;
CREATE POLICY command_conversations_env ON command.conversations
    USING (sentin8_current_env_id() = env_id AND (owner_sub = sentin8_current_subject_id() OR sentin8_is_env_admin()))
    WITH CHECK (sentin8_current_env_id() = env_id AND (owner_sub = sentin8_current_subject_id() OR sentin8_is_env_admin()));

DROP POLICY IF EXISTS command_drafts_env ON command.drafts;
CREATE POLICY command_drafts_env ON command.drafts
    USING (sentin8_current_env_id() = env_id AND (owner_sub = sentin8_current_subject_id() OR sentin8_is_env_admin()))
    WITH CHECK (sentin8_current_env_id() = env_id AND (owner_sub = sentin8_current_subject_id() OR sentin8_is_env_admin()));

DROP POLICY IF EXISTS command_messages_env ON command.messages;
CREATE POLICY command_messages_env ON command.messages
    USING (sentin8_current_env_id() = env_id AND EXISTS (
        SELECT 1 FROM command.conversations c
        WHERE c.id = conversation_id
          AND (c.owner_sub = sentin8_current_subject_id() OR sentin8_is_env_admin())
    ))
    WITH CHECK (sentin8_current_env_id() = env_id AND EXISTS (
        SELECT 1 FROM command.conversations c
        WHERE c.id = conversation_id
          AND (c.owner_sub = sentin8_current_subject_id() OR sentin8_is_env_admin())
    ));

DROP POLICY IF EXISTS command_plans_env ON command.plans;
CREATE POLICY command_plans_env ON command.plans
    USING (
        sentin8_current_env_id() = env_id
        AND (
            owner_sub = sentin8_current_subject_id()
            OR sentin8_has_scope('sentin8:command:plan:approve')
            OR sentin8_is_env_admin()
        )
    )
    WITH CHECK (
        sentin8_current_env_id() = env_id
        AND (
            owner_sub = sentin8_current_subject_id()
            OR sentin8_has_scope('sentin8:command:plan:approve')
            OR sentin8_is_env_admin()
        )
    );

DROP POLICY IF EXISTS command_plan_decisions_env ON command.plan_decisions;
CREATE POLICY command_plan_decisions_env ON command.plan_decisions
    USING (
        sentin8_current_env_id() = env_id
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
        sentin8_current_env_id() = env_id
        AND actor_sub = sentin8_current_subject_id()
        AND sentin8_has_scope('sentin8:command:plan:approve')
        AND EXISTS (SELECT 1 FROM command.plans p WHERE p.id = plan_id)
    );

DROP POLICY IF EXISTS command_runs_env ON command.runs;
CREATE POLICY command_runs_env ON command.runs
    USING (sentin8_current_env_id() = env_id AND (actor_sub = sentin8_current_subject_id() OR sentin8_is_env_admin()))
    WITH CHECK (sentin8_current_env_id() = env_id AND (actor_sub = sentin8_current_subject_id() OR sentin8_is_env_admin()));

DROP POLICY IF EXISTS command_run_steps_env ON command.run_steps;
CREATE POLICY command_run_steps_env ON command.run_steps
    USING (sentin8_current_env_id() = env_id AND EXISTS (
        SELECT 1 FROM command.runs r WHERE r.id = run_id
          AND (r.actor_sub = sentin8_current_subject_id() OR sentin8_is_env_admin())
    ))
    WITH CHECK (sentin8_current_env_id() = env_id AND EXISTS (
        SELECT 1 FROM command.runs r WHERE r.id = run_id
          AND (r.actor_sub = sentin8_current_subject_id() OR sentin8_is_env_admin())
    ));

DROP POLICY IF EXISTS command_evidence_env ON command.evidence;
CREATE POLICY command_evidence_env ON command.evidence
    USING (sentin8_current_env_id() = env_id AND EXISTS (
        SELECT 1 FROM command.run_steps s JOIN command.runs r ON r.id = s.run_id
        WHERE s.id = run_step_id AND (r.actor_sub = sentin8_current_subject_id() OR sentin8_is_env_admin())
    ))
    WITH CHECK (sentin8_current_env_id() = env_id AND EXISTS (
        SELECT 1 FROM command.run_steps s JOIN command.runs r ON r.id = s.run_id
        WHERE s.id = run_step_id AND (r.actor_sub = sentin8_current_subject_id() OR sentin8_is_env_admin())
    ));

GRANT USAGE ON SCHEMA command TO sentin8_command_service;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA command TO sentin8_command_service;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA command TO sentin8_command_service;
