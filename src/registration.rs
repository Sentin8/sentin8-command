// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Command
// SPDX-License-Identifier: Apache-2.0

//! Self-registration for Sentin8:Command.

use sentin8::registration::{
    AdminScope, AdminUi, AdminUiPage, PgRole, PolicySetDecl, Registration, SqlMigration,
};

const SQL_INIT: &str = include_str!("../sql/init.sql");

const ADMIN_UI_PAGES: &[AdminUiPage] = &[AdminUiPage {
    route: "command-center",
    label: "Command Center",
    ui_endpoint: "/v1/admin/ui/command-center",
    data_endpoint: "/v1/environment-chats",
    icon: "0xe86f",
}];

const PG_ROLES: &[PgRole] = &[PgRole {
    scope: "sentin8:command:operation:read,sentin8:command:operation:run,sentin8:command:chat:read,sentin8:command:chat:write,sentin8:command:plan:read,sentin8:command:plan:write,sentin8:command:plan:approve,sentin8:command:run:read,sentin8:command:run:write",
    role: "sentin8_command_service",
    bypass_rls: false,
    database: "sentin8",
    cross_schema_grants: &[],
}];

const POLICIES: &[PolicySetDecl] = &[PolicySetDecl {
    policy_set_name: "scope-mirror",
    description: "Command action permits from the live effective scope set.",
    policies: "permit(principal, action == Action::\"sentin8:command:operation:read\", resource) when { principal.scopes.contains(\"sentin8:command:operation:read\") };\npermit(principal, action == Action::\"sentin8:command:operation:run\", resource) when { principal.scopes.contains(\"sentin8:command:operation:run\") };\npermit(principal, action == Action::\"sentin8:command:chat:read\", resource) when { principal.scopes.contains(\"sentin8:command:chat:read\") };\npermit(principal, action == Action::\"sentin8:command:chat:write\", resource) when { principal.scopes.contains(\"sentin8:command:chat:write\") };\npermit(principal, action == Action::\"sentin8:command:plan:read\", resource) when { principal.scopes.contains(\"sentin8:command:plan:read\") };\npermit(principal, action == Action::\"sentin8:command:plan:write\", resource) when { principal.scopes.contains(\"sentin8:command:plan:write\") };\npermit(principal, action == Action::\"sentin8:command:plan:approve\", resource) when { principal.scopes.contains(\"sentin8:command:plan:approve\") };\npermit(principal, action == Action::\"sentin8:command:run:read\", resource) when { principal.scopes.contains(\"sentin8:command:run:read\") };\npermit(principal, action == Action::\"sentin8:command:run:write\", resource) when { principal.scopes.contains(\"sentin8:command:run:write\") };",
    schema: None,
    mode: "enforced",
    default_enabled: true,
}];

const M2M_GRANTS: &[sentin8::registration::M2mGrant] = &[
    // Shell boot step 8c: the `{leaf}-audit` pusher drains
    // `command.audit_journal` to Sys POST /v1/audit
    // (design/sentin8-audit-journal-provisioning-design.md §2.4).
    sentin8::registration::M2mGrant {
        workload: "command-audit",
        scopes: &["sentin8:sys:audit:write"],
    },
    // Shell boot step 8b: the outbox relay presents the service workload
    // (`sentin8:command`) to Bus POST /v1/produce.
    sentin8::registration::M2mGrant {
        workload: "sentin8:command",
        scopes: &["sentin8:bus:produce"],
    },
    sentin8::registration::M2mGrant {
        workload: "sentin8:command-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    sentin8::registration::M2mGrant {
        workload: "command-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    // (design/sentin8-vertical-data-plane-contract.md §VDC.7): the database-free
    // HostContextResolver's resolve workload - cache miss calls Sys
    // `GET /v1/resolve/hostname`. Every service declares its own; without it
    // auth refuses the resolver identity (401) and the handler identity
    // resolution fails closed with empty scopes (DESIGN.md §5, §8 invariant 7).
    sentin8::registration::M2mGrant {
        workload: "sentin8-command-tls",
        scopes: &["sentin8:sys:instances:read"],
    },
];

/// The M2M workload grants this service self-declares at enroll.
///
/// Exposed so the registration contract test validates the same rows
/// `vertical enroll` provisions into `auth.m2m_scope_grants`
/// (design/sentin8-audit-journal-provisioning-design.md §2.4).
pub fn m2m_grants() -> &'static [sentin8::registration::M2mGrant] {
    M2M_GRANTS
}

/// Print the registration section requested by `vertical enroll`.
///
/// # Errors
///
/// Cross-service actions the Command Center pipeline exposes to the BFF
/// action proxy and the Sentin8:AI `http_action` tool dispatch
/// (`sentin8-command` DESIGN.md §4.5, "Agent tool dispatch").
///
/// The agent loop names an ACTION; the gateway resolves the URL from the
/// `sys.service_actions` row and forwards the CALLER's bearer, so Command
/// re-authorizes every call exactly as it does for a human caller. Path
/// parameters are declared with braces so the gateway's `expand_endpoint`
/// requires the model to supply them (missing = a correctable error, never
/// a malformed URL).
const SERVICE_ACTIONS: &[sentin8::registration::ServiceActionEntry] = &[
    sentin8::registration::ServiceActionEntry {
        action: "command.chat.create",
        service_type: "sentin8:command",
        platform_domain_key: "command",
        method: "POST",
        endpoint: "/v1/environment-chats",
        scope: "sentin8:command:chat:write",
    },
    sentin8::registration::ServiceActionEntry {
        action: "command.chat.turn",
        service_type: "sentin8:command",
        platform_domain_key: "command",
        method: "POST",
        endpoint: "/v1/environment-chats/{id}/turns",
        scope: "sentin8:command:chat:write",
    },
    sentin8::registration::ServiceActionEntry {
        action: "command.plan.create",
        service_type: "sentin8:command",
        platform_domain_key: "command",
        method: "POST",
        endpoint: "/v1/environment-change-plans",
        scope: "sentin8:command:plan:write",
    },
    sentin8::registration::ServiceActionEntry {
        action: "command.plan.decide",
        service_type: "sentin8:command",
        platform_domain_key: "command",
        method: "POST",
        endpoint: "/v1/environment-change-plans/{id}/decisions",
        scope: "sentin8:command:plan:approve",
    },
    sentin8::registration::ServiceActionEntry {
        action: "command.run.create",
        service_type: "sentin8:command",
        platform_domain_key: "command",
        method: "POST",
        endpoint: "/v1/environment-change-runs",
        scope: "sentin8:command:run:write",
    },
    sentin8::registration::ServiceActionEntry {
        action: "command.run.step",
        service_type: "sentin8:command",
        platform_domain_key: "command",
        method: "POST",
        endpoint: "/v1/environment-change-runs/{id}/steps/{position}/execute",
        scope: "sentin8:command:run:write",
    },
    sentin8::registration::ServiceActionEntry {
        action: "command.run.verify",
        service_type: "sentin8:command",
        platform_domain_key: "command",
        method: "POST",
        endpoint: "/v1/environment-change-runs/{id}/verify",
        scope: "sentin8:command:run:read",
    },
];

/// Returns an error when the registration serializer cannot emit the section.
pub fn print(section: Option<String>) -> anyhow::Result<()> {
    #[cfg(not(test))]
    let dump: fn() -> serde_json::Value = crate::OPENAPI_DUMP;
    #[cfg(test)]
    let dump: fn() -> serde_json::Value = || serde_json::Value::Null;
    let registration = Registration {
        service_type: "sentin8:command",
        subdomain: "command",
        health_path: "/v1/health",
        exposure: "",
        admin_scopes: &[
            AdminScope::Tuple(
                "sentin8:command:operation:read",
                "sentin8:command:operation:read",
            ),
            AdminScope::Tuple(
                "sentin8:command:operation:run",
                "sentin8:command:operation:run",
            ),
            AdminScope::Tuple("sentin8:command:chat:read", "sentin8:command:chat:read"),
            AdminScope::Tuple("sentin8:command:chat:write", "sentin8:command:chat:write"),
            AdminScope::Tuple("sentin8:command:plan:read", "sentin8:command:plan:read"),
            AdminScope::Tuple("sentin8:command:plan:write", "sentin8:command:plan:write"),
            AdminScope::Tuple(
                "sentin8:command:plan:approve",
                "sentin8:command:plan:approve",
            ),
            AdminScope::Tuple("sentin8:command:run:read", "sentin8:command:run:read"),
            AdminScope::Tuple("sentin8:command:run:write", "sentin8:command:run:write"),
        ],
        error_codes: &[],
        consent_providers: &[],
        consent_flows: &[],
        admin_ui: Some(AdminUi {
            label: "Command Center",
            icon: "0xe86f",
            service_flag: "command",
            pages: ADMIN_UI_PAGES,
        }),
        sql_migrations: vec![SqlMigration {
            version: 1,
            name: "init",
            sql: SQL_INIT,
        }],
        pg_roles: PG_ROLES,
        policies: POLICIES,
        relations: &[],
        event_triggers: &[],
        schedules: &[],
        audit_findings: None,
        service_actions: Some(SERVICE_ACTIONS),
        m2m_grants: Some(m2m_grants()),
        openapi_url: "/openapi.json",
        openapi: dump,
    };
    sentin8::registration::print_registration(section, &registration, dump)
}
