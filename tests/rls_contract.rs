// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Command
// SPDX-License-Identifier: Apache-2.0

//! Static contract guards for Command tenant isolation and RLS.

const SQL: &str = include_str!("../sql/init.sql");
const HANDLERS: &str = include_str!("../src/handlers.rs");

#[test]
fn every_tenant_table_is_enabled_and_forced_through_shared_rls_setup() {
    for table in [
        "conversations",
        "messages",
        "drafts",
        "plans",
        "plan_decisions",
        "runs",
        "run_steps",
        "evidence",
        "audit_journal",
        "outbox",
    ] {
        assert!(
            SQL.contains(&format!("'{table}'")),
            "missing {table} in RLS table set"
        );
    }
    assert!(SQL.contains("ENABLE ROW LEVEL SECURITY"));
    assert!(SQL.contains("FORCE ROW LEVEL SECURITY"));
    assert!(SQL.contains("sentin8_current_env_id() = env_id"));
}

#[test]
fn holder_scoped_records_have_subject_checks_and_approval_scope_is_narrow() {
    for policy in [
        "command_conversations_env",
        "command_drafts_env",
        "command_messages_env",
        "command_plans_env",
        "command_runs_env",
        "command_run_steps_env",
        "command_evidence_env",
    ] {
        assert!(SQL.contains(policy), "missing {policy}");
    }
    assert!(SQL.contains("owner_sub = sentin8_current_subject_id()"));
    assert!(SQL.contains("sentin8_has_scope('sentin8:command:plan:approve')"));
    assert!(SQL.contains("actor_sub = sentin8_current_subject_id()"));
    let plan_policy = SQL.split("CREATE POLICY command_plans_env").nth(1).unwrap();
    let plan_policy = plan_policy
        .split("DROP POLICY IF EXISTS command_plan_decisions_env")
        .next()
        .unwrap();
    assert!(
        plan_policy
            .matches("sentin8_has_scope('sentin8:command:plan:approve')")
            .count()
            >= 2
    );
}

#[test]
fn handlers_set_full_context_in_same_transaction_and_filter_env_on_queries() {
    assert!(HANDLERS.contains("sentin8_set_tenant_context($1, $2, $3, $4, $5, FALSE, $6, $7)"));
    assert!(HANDLERS.contains(".bind(&caller.claims.scope)"));
    assert!(HANDLERS.contains(".bind(caller.claims.acting_user_uuid())"));
    for query in [
        "c.env_id = $2",
        "id = $1 AND env_id = $2",
        "run_id = $1 AND s.position = $2",
    ] {
        assert!(
            HANDLERS.contains(query),
            "missing explicit tenant filter {query}"
        );
    }
}
