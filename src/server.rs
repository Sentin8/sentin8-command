// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Command
// SPDX-License-Identifier: Apache-2.0

//! Axum state and route setup for Sentin8:Command.

use std::sync::Arc;

use axum::routing::{get, post, put};
use axum::Json;

use crate::config::CommandConfig;
use crate::handlers;

/// Shared server state for command-center requests.
#[derive(Clone)]
pub struct AppState {
    /// Validating configuration and shared Auth client.
    pub config: Arc<CommandConfig>,
    /// Command-owned capped database pool.
    pub pool: sqlx::PgPool,
    /// Live Shield policy engine.
    pub policy: Arc<sentin8::shield::PolicyEngine>,
}

/// Build command state from the shell-provided service core.
///
/// # Errors
///
/// Returns an error when the workload registry cannot be initialized safely.
pub async fn build_state(core: sentin8::shell::ServiceCore) -> anyhow::Result<AppState> {
    let config = CommandConfig::from_env();
    Ok(AppState {
        config: Arc::new(config),
        pool: core.pool,
        policy: core.admin.policy,
    })
}

async fn health() -> Json<serde_json::Value> {
    let Json(response) = crate::handlers::health().await;
    let mut payload = serde_json::json!({
        "service": response.service,
        "status": response.status,
        "version": sentin8::build_info::id(),
        "build": sentin8::build_info::build_hash(),
    });
    if let Some(count) = sentin8::middleware::traffic_counter::process_active_connections() {
        payload["active_connections"] = serde_json::json!(count);
    }
    Json(payload)
}

/// Add Command routes to the shell-owned router.
pub fn routes(router: axum::Router<AppState>) -> axum::Router<AppState> {
    router
        .route("/v1/health", get(health))
        .route("/v1/admin/ui/{page}", get(crate::admin_ui::get_admin_ui))
        .route(
            "/v1/admin/command/chats",
            post(crate::admin_ui::create_chat),
        )
        .route("/v1/admin/command/turns", post(crate::admin_ui::chat_turn))
        .route(
            "/v1/admin/command/plans",
            post(crate::admin_ui::create_plan),
        )
        .route(
            "/v1/admin/command/decisions",
            post(crate::admin_ui::decide_plan),
        )
        .route("/v1/admin/command/runs", post(crate::admin_ui::create_run))
        .route(
            "/v1/admin/command/execute",
            post(crate::admin_ui::execute_step),
        )
        .route(
            "/v1/admin/command/resume",
            post(crate::admin_ui::resume_step),
        )
        .route(
            "/v1/admin/command/verify",
            post(crate::admin_ui::verify_run),
        )
        .route("/v1/readiness", get(handlers::readiness))
        .route(
            "/v1/environment-operations",
            get(handlers::discover_operations),
        )
        .route(
            "/v1/environment-operations/{operation_id}/execute",
            post(handlers::execute_operation),
        )
        .route("/v1/environment-chats", post(handlers::create_chat))
        .route("/v1/environment-chats/{id}", get(handlers::get_chat))
        .route(
            "/v1/environment-chats/{id}/draft",
            put(handlers::update_draft),
        )
        .route(
            "/v1/environment-chats/{id}/turns",
            post(handlers::chat_turn),
        )
        .route(
            "/v1/environment-chats/{id}/export",
            get(handlers::export_blueprint),
        )
        .route(
            "/v1/environment-promotions",
            post(handlers::promote_blueprint),
        )
        .route(
            "/v1/environment-builds",
            post(handlers::create_lifecycle_plan),
        )
        .route("/v1/environment-change-plans", post(handlers::create_plan))
        .route("/v1/environment-change-plans/{id}", get(handlers::get_plan))
        .route(
            "/v1/environment-change-plans/{id}/decisions",
            post(handlers::decide_plan),
        )
        .route("/v1/environment-change-runs", post(handlers::create_run))
        .route("/v1/environment-change-runs/{id}", get(handlers::get_run))
        .route(
            "/v1/environment-change-runs/{id}/steps/{position}/execute",
            post(handlers::execute_run_step),
        )
        .route(
            "/v1/environment-change-runs/{id}/steps/{position}/resume",
            post(handlers::resume_run_step),
        )
        .route(
            "/v1/environment-change-runs/{id}/verify",
            post(handlers::verify_run),
        )
        .route(
            "/v1/environment-change-runs/{id}/cancel",
            post(handlers::cancel_run),
        )
}
