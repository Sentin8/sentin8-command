// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Command
// SPDX-License-Identifier: Apache-2.0

//! Command-owned SDUI definitions consumed by any host app.

use axum::extract::Path;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use sentin8::sdui::page::AdminPage;
use sentin8::sdui::response::AdminUiResponse;
use sentin8::sdui::widget::{
    FormFieldType, FormMethod, SduiWidget, WidgetForm, WidgetFormField, WidgetText,
};

use crate::auth;
use crate::handlers;
use crate::server::AppState;

/// Return the Command-owned SDUI command-center page.
#[utoipa::path(get, path = "/v1/admin/ui/{page}", params(("page" = String, Path)), responses((status = 200, description = "SDUI page")), tag = "command")]
pub async fn get_admin_ui(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(page): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let _ = auth::verify(&state.config, &headers).await?;
    let definition = match page.as_str() {
        "command-center" => AdminPage::new("Command Center")
            .widget(SduiWidget::Text(WidgetText {
                text: "Target-bound tenant configuration".into(),
                text_type: Default::default(),
                align: Default::default(),
                max_lines: None,
            }))
            .widget(SduiWidget::Form(WidgetForm {
                fields: vec![
                    field_text("title", "Conversation", true),
                    field_text("deployment", "Deployment", true),
                    field_text("org_id", "Organization UUID", true),
                    field_text("target_env_id", "Environment UUID", true),
                    field_textarea("blueprint_json", "Initial Blueprint", true),
                ],
                submit_endpoint: "/v1/admin/command/chats".into(),
                submit_label: "Start Chat".into(),
                cancel_label: "Clear".into(),
                method: FormMethod::Post,
            }))
            .widget(SduiWidget::Form(WidgetForm {
                fields: vec![
                    field_text("conversation_id", "Conversation UUID", true),
                    field_number("expected_revision", "Expected Revision", true),
                    field_text("model", "Model", true),
                    field_textarea("input", "Message", true),
                ],
                submit_endpoint: "/v1/admin/command/turns".into(),
                submit_label: "Send".into(),
                cancel_label: "Clear".into(),
                method: FormMethod::Post,
            }))
            .widget(SduiWidget::Form(WidgetForm {
                fields: vec![
                    field_text("conversation_id", "Conversation UUID", true),
                    field_number("draft_revision", "Draft Revision", true),
                ],
                submit_endpoint: "/v1/admin/command/plans".into(),
                submit_label: "Review Plan".into(),
                cancel_label: "Clear".into(),
                method: FormMethod::Post,
            }))
            .widget(SduiWidget::Form(WidgetForm {
                fields: vec![
                    field_text("plan_id", "Plan UUID", true),
                    field_text("digest", "Plan Digest", true),
                    field_text("decision", "approved or rejected", true),
                ],
                submit_endpoint: "/v1/admin/command/decisions".into(),
                submit_label: "Record Decision".into(),
                cancel_label: "Clear".into(),
                method: FormMethod::Post,
            }))
            .widget(SduiWidget::Form(WidgetForm {
                fields: vec![
                    field_text("plan_id", "Plan UUID", true),
                    field_text("digest", "Plan Digest", true),
                ],
                submit_endpoint: "/v1/admin/command/runs".into(),
                submit_label: "Start Apply".into(),
                cancel_label: "Clear".into(),
                method: FormMethod::Post,
            }))
            .widget(SduiWidget::Form(WidgetForm {
                fields: vec![
                    field_text("run_id", "Run UUID", true),
                    field_number("position", "Step Position", true),
                ],
                submit_endpoint: "/v1/admin/command/execute".into(),
                submit_label: "Execute Step".into(),
                cancel_label: "Clear".into(),
                method: FormMethod::Post,
            }))
            .widget(SduiWidget::Form(WidgetForm {
                fields: vec![
                    field_text("run_id", "Run UUID", true),
                    field_number("position", "Step Position", true),
                ],
                submit_endpoint: "/v1/admin/command/resume".into(),
                submit_label: "Resume Step".into(),
                cancel_label: "Clear".into(),
                method: FormMethod::Post,
            }))
            .widget(SduiWidget::Form(WidgetForm {
                fields: vec![field_text("run_id", "Run UUID", true)],
                submit_endpoint: "/v1/admin/command/verify".into(),
                submit_label: "Verify Run".into(),
                cancel_label: "Clear".into(),
                method: FormMethod::Post,
            }))
            .build(),
        _ => return Err((StatusCode::NOT_FOUND, "command UI page not found".into())),
    };
    Ok(Json(
        serde_json::to_value(AdminUiResponse::Page { page: definition }).unwrap_or_default(),
    ))
}

fn field_text(key: &str, label: &str, required: bool) -> WidgetFormField {
    WidgetFormField {
        key: key.into(),
        label: label.into(),
        field_type: FormFieldType::Text,
        required,
        placeholder: None,
        default_value: None,
        options: None,
        validation: None,
        width: None,
        help_text: None,
        visible_if: None,
    }
}

fn field_number(key: &str, label: &str, required: bool) -> WidgetFormField {
    WidgetFormField {
        field_type: FormFieldType::Number,
        ..field_text(key, label, required)
    }
}

fn field_textarea(key: &str, label: &str, required: bool) -> WidgetFormField {
    WidgetFormField {
        field_type: FormFieldType::Textarea,
        ..field_text(key, label, required)
    }
}

/// SDUI start-chat form adapter.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct AdminCreateChatRequest {
    title: String,
    deployment: String,
    org_id: String,
    target_env_id: String,
    blueprint_json: String,
}

/// Adapt an SDUI form to the typed Command create-chat API.
#[utoipa::path(post, path = "/v1/admin/command/chats", request_body = AdminCreateChatRequest, responses((status = 200, body = handlers::ChatRecord)), security(("sentin8:command:chat:write" = [])), tag = "command")]
pub async fn create_chat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AdminCreateChatRequest>,
) -> Result<Json<handlers::ChatRecord>, (StatusCode, String)> {
    let org_id = body
        .org_id
        .parse()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid org_id".into()))?;
    let target_env_id = body
        .target_env_id
        .parse()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid target_env_id".into()))?;
    let blueprint = serde_json::from_str(&body.blueprint_json).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("invalid blueprint JSON: {e}"),
        )
    })?;
    handlers::create_chat(
        State(state),
        headers,
        Json(handlers::CreateChatRequest {
            title: body.title,
            deployment: body.deployment,
            org_id,
            target_env_id,
            blueprint,
        }),
    )
    .await
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
/// SDUI chat-turn form adapter.
pub struct AdminChatTurnRequest {
    conversation_id: String,
    expected_revision: i64,
    model: String,
    input: String,
}

/// Adapt an SDUI form to the typed Command turn API.
#[utoipa::path(post, path = "/v1/admin/command/turns", request_body = AdminChatTurnRequest, responses((status = 200, body = handlers::ChatTurnRecord)), security(("sentin8:command:chat:write" = [])), tag = "command")]
pub async fn chat_turn(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AdminChatTurnRequest>,
) -> Result<Json<handlers::ChatTurnRecord>, (StatusCode, String)> {
    let id = body
        .conversation_id
        .parse()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid conversation_id".into()))?;
    handlers::chat_turn(
        State(state),
        headers,
        Path(id),
        Json(handlers::ChatTurnRequest {
            expected_revision: body.expected_revision,
            input: body.input,
            model: body.model,
        }),
    )
    .await
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
/// SDUI plan form adapter.
pub struct AdminCreatePlanRequest {
    conversation_id: String,
    draft_revision: i64,
}

/// Adapt an SDUI form to the typed Command plan API.
#[utoipa::path(post, path = "/v1/admin/command/plans", request_body = AdminCreatePlanRequest, responses((status = 200, body = handlers::PlanRecord)), security(("sentin8:command:plan:write" = [])), tag = "command")]
pub async fn create_plan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AdminCreatePlanRequest>,
) -> Result<Json<handlers::PlanRecord>, (StatusCode, String)> {
    let conversation_id = body
        .conversation_id
        .parse()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid conversation_id".into()))?;
    handlers::create_plan(
        State(state),
        headers,
        Json(handlers::CreatePlanRequest {
            conversation_id,
            draft_revision: body.draft_revision,
        }),
    )
    .await
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
/// SDUI plan decision form.
pub struct AdminPlanDecisionRequest {
    plan_id: String,
    digest: String,
    decision: String,
}

/// Adapt an SDUI decision form.
#[utoipa::path(post, path = "/v1/admin/command/decisions", request_body = AdminPlanDecisionRequest, responses((status = 200, body = handlers::PlanRecord)), security(("sentin8:command:plan:approve" = [])), tag = "command")]
pub async fn decide_plan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AdminPlanDecisionRequest>,
) -> Result<Json<handlers::PlanRecord>, (StatusCode, String)> {
    let id = body
        .plan_id
        .parse()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid plan_id".into()))?;
    handlers::decide_plan(
        State(state),
        headers,
        Path(id),
        Json(handlers::PlanDecisionRequest {
            digest: body.digest,
            decision: body.decision,
        }),
    )
    .await
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
/// SDUI apply form.
pub struct AdminCreateRunRequest {
    plan_id: String,
    digest: String,
}

/// Adapt an SDUI apply form.
#[utoipa::path(post, path = "/v1/admin/command/runs", request_body = AdminCreateRunRequest, responses((status = 200, body = handlers::RunRecord)), security(("sentin8:command:run:write" = [])), tag = "command")]
pub async fn create_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AdminCreateRunRequest>,
) -> Result<Json<handlers::RunRecord>, (StatusCode, String)> {
    let plan_id = body
        .plan_id
        .parse()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid plan_id".into()))?;
    handlers::create_run(
        State(state),
        headers,
        Json(handlers::CreateRunRequest {
            plan_id,
            digest: body.digest,
        }),
    )
    .await
}

/// Adapt an SDUI concrete step execution form.
#[utoipa::path(post, path = "/v1/admin/command/execute", request_body = AdminResumeStepRequest, responses((status = 200, body = handlers::RunStepRecord)), security(("sentin8:command:run:write" = [])), tag = "command")]
pub async fn execute_step(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AdminResumeStepRequest>,
) -> Result<Json<handlers::RunStepRecord>, (StatusCode, String)> {
    let run_id = body
        .run_id
        .parse()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid run_id".into()))?;
    handlers::execute_run_step(State(state), headers, Path((run_id, body.position))).await
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
/// SDUI unknown-step reconciliation form.
pub struct AdminResumeStepRequest {
    run_id: String,
    position: i32,
}

/// Adapt an SDUI reconciliation form.
#[utoipa::path(post, path = "/v1/admin/command/resume", request_body = AdminResumeStepRequest, responses((status = 200, body = handlers::RunStepRecord)), security(("sentin8:command:run:write" = [])), tag = "command")]
pub async fn resume_step(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AdminResumeStepRequest>,
) -> Result<Json<handlers::RunStepRecord>, (StatusCode, String)> {
    let run_id = body
        .run_id
        .parse()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid run_id".into()))?;
    handlers::resume_run_step(State(state), headers, Path((run_id, body.position))).await
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
/// SDUI run verification form.
pub struct AdminVerifyRunRequest {
    run_id: String,
}

/// Adapt an SDUI verification form.
#[utoipa::path(post, path = "/v1/admin/command/verify", request_body = AdminVerifyRunRequest, responses((status = 200, body = handlers::RunRecord)), security(("sentin8:command:run:read" = [])), tag = "command")]
pub async fn verify_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AdminVerifyRunRequest>,
) -> Result<Json<handlers::RunRecord>, (StatusCode, String)> {
    let run_id = body
        .run_id
        .parse()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid run_id".into()))?;
    handlers::verify_run(State(state), headers, Path(run_id)).await
}
