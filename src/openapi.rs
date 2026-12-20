// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Command
// SPDX-License-Identifier: Apache-2.0

//! OpenAPI assembly for Sentin8:Command.

use utoipa::OpenApi;

use crate::admin_ui;
use crate::handlers;

/// Generated command-center OpenAPI contract.
#[derive(OpenApi)]
#[openapi(
    paths(
        admin_ui::get_admin_ui,
        admin_ui::create_chat,
        admin_ui::chat_turn,
        admin_ui::create_plan,
        admin_ui::decide_plan,
        admin_ui::create_run,
        admin_ui::execute_step,
        admin_ui::resume_step,
        admin_ui::verify_run,
        handlers::health,
        handlers::readiness,
        handlers::discover_operations,
        handlers::execute_operation,
        handlers::create_chat,
        handlers::get_chat,
        handlers::update_draft,
        handlers::chat_turn,
        handlers::export_blueprint,
        handlers::promote_blueprint,
        handlers::create_lifecycle_plan,
        handlers::create_plan,
        handlers::get_plan,
        handlers::decide_plan,
        handlers::create_run,
        handlers::get_run,
        handlers::execute_run_step,
        handlers::resume_run_step,
        handlers::verify_run,
        handlers::cancel_run,
    ),
    components(schemas(
        admin_ui::AdminCreateChatRequest,
        admin_ui::AdminChatTurnRequest,
        admin_ui::AdminCreatePlanRequest,
        admin_ui::AdminPlanDecisionRequest,
        admin_ui::AdminCreateRunRequest,
        admin_ui::AdminResumeStepRequest,
        admin_ui::AdminVerifyRunRequest,
        handlers::HealthResponse,
        handlers::ExecuteOperationRequest,
        handlers::CreateChatRequest,
        handlers::ChatRecord,
        handlers::UpdateDraftRequest,
        handlers::ChatTurnRequest,
        handlers::ChatTurnRecord,
        handlers::BlueprintExport,
        handlers::PromoteBlueprintRequest,
        handlers::CreateLifecyclePlanRequest,
        handlers::CreatePlanRequest,
        handlers::PlanRecord,
        handlers::PlanDecisionRequest,
        handlers::CreateRunRequest,
        handlers::RunRecord,
        handlers::RunStepRecord,
    )),
    tags((name = "command", description = "Tenant environment command center"))
)]
pub struct CommandOpenApi;
