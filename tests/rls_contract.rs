// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Command
// SPDX-License-Identifier: Apache-2.0

//! Static contract guards for Command tenant isolation and RLS.

const SQL: &str = include_str!("../sql/init.sql");
const HANDLERS: &str = include_str!("../src/handlers.rs");
const SERVER: &str = include_str!("../src/server.rs");

#[test]
fn health_reports_captain_build_and_drain_fields() {
    assert!(SERVER.contains("sentin8::build_info::id()"));
    assert!(SERVER.contains("sentin8::build_info::build_hash()"));
    assert!(SERVER.contains("process_active_connections()"));
}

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

/// The two shell journal tables mirror the canonical SDK DDL
/// (`sentin8_audit::audit_journal_sql("command")` and
/// `sentin8_outbox::outbox_table_sql("command")`) and keep their own
/// canonical policies rather than the generic env-loop policy
/// (design/sentin8-audit-journal-provisioning-design.md §2.2a/§2.3).
///
/// The one allowed variance is the outbox partial index name: the SDK
/// template spells it `idx_outbox_unrelayed`, while every platform service
/// prefixes it with its schema (17 of 19 repos, this one included). The
/// test normalizes that name before comparing so the rest of the block
/// stays a verbatim mirror.
#[test]
fn audit_journal_and_outbox_mirror_the_canonical_sdk_ddl() {
    let audit = sentin8::audit::audit_journal_sql("command");
    let outbox = sentin8::bus::outbox::outbox_table_sql("command")
        .replace("idx_outbox_unrelayed", "idx_command_outbox_unrelayed");
    for (label, expected) in [("audit_journal", audit), ("outbox", outbox)] {
        for line in expected.lines().map(str::trim).filter(|l| !l.is_empty()) {
            assert!(
                SQL.contains(line),
                "init.sql drifts from the canonical {label} DDL: missing line: {line}"
            );
        }
    }
    for stale in [
        "actor_sub TEXT NOT NULL,\n    action TEXT NOT NULL,",
        "idempotency_key TEXT NOT NULL UNIQUE",
        "delivered BOOLEAN NOT NULL DEFAULT false",
        "WHERE NOT delivered",
    ] {
        assert!(
            !SQL.contains(stale),
            "stale pre-canonical journal shape still present: {stale}"
        );
    }
    for policy in [
        "audit_journal_dml",
        "outbox_select",
        "outbox_insert",
        "outbox_update",
    ] {
        assert!(SQL.contains(policy), "missing canonical policy {policy}");
    }
    assert!(SQL.contains("command_outbox_changed"));
}

/// The shell spawns two workloads for this service (boot step 8c audit push,
/// boot step 8b outbox relay); both scopes must be self-declared so
/// `vertical enroll` provisions their `auth.m2m_scope_grants` rows.
#[test]
fn shell_audit_and_outbox_workloads_are_declared_in_m2m_grants() {
    let grants = sentin8_command_server::registration::m2m_grants();
    let has = |workload: &str, scope: &str| {
        grants
            .iter()
            .any(|g| g.workload == workload && g.scopes.contains(&scope))
    };
    assert!(
        has("command-audit", "sentin8:sys:audit:write"),
        "missing command-audit audit:write grant"
    );
    assert!(
        has("sentin8:command", "sentin8:bus:produce"),
        "missing sentin8:command bus:produce grant"
    );
}

/// Handlers write the journal through the SDK contract, never a hand-rolled
/// column list (the drifted column set was the live WARN loop).
#[test]
fn handlers_write_the_audit_journal_through_the_sdk_contract() {
    assert!(
        HANDLERS.contains("sentin8::audit::journal_insert"),
        "handlers must write through sentin8::audit::journal_insert"
    );
    assert!(
        !HANDLERS.contains("INSERT INTO command.audit_journal"),
        "hand-rolled audit_journal INSERT must not remain in handlers"
    );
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
