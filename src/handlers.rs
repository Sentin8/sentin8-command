// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Command
// SPDX-License-Identifier: Apache-2.0

//! HTTP handlers for conversations, blueprints, plans, approvals, and runs.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth;
use crate::blueprint::{BlueprintDraft, EnvironmentBlueprint};
use crate::server::AppState;

fn err_db(error: sqlx::Error) -> (StatusCode, String) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("db error: {error}"),
    )
}

fn holding_env(caller: &auth::AuthContext) -> Result<Uuid, (StatusCode, String)> {
    caller
        .claims
        .env_id
        .as_deref()
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or((
            StatusCode::FORBIDDEN,
            "token is not environment-bound".into(),
        ))
}

fn is_env_admin(scope: &str) -> bool {
    scope
        .split_whitespace()
        .any(|item| matches!(item, "sys:admin" | "sys:org:admin" | "sys:env:admin"))
}

/// Write one audit journal row on the caller's transaction through the SDK
/// contract (`sentin8::audit::journal_insert`) - the platform owns the
/// canonical column list and the unqualified `audit_journal` name
/// (design/sentin8-audit-journal-provisioning-design.md §2.3).
#[allow(clippy::too_many_arguments)]
async fn write_audit(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    caller: &auth::AuthContext,
    headers: &HeaderMap,
    env_id: Uuid,
    action: sentin8::audit::AuditAction,
    resource_type: &str,
    resource_id: &str,
    message: &str,
    details: serde_json::Value,
) -> Result<(), (StatusCode, String)> {
    let correlation_id = headers
        .get(sentin8::middleware::context::HEADER_CORRELATION_ID)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let event = sentin8::audit::AuditEvent::builder()
        .service("sentin8:command")
        .action(action)
        .resource(resource_type, resource_id)
        .actor(caller.holding_subject(), caller.claims.token_tp.clone())
        .tenant(Uuid::nil(), env_id)
        .correlation_id(correlation_id)
        .message(message)
        .details(details)
        .build();
    sentin8::audit::journal_insert(&mut **tx, &event)
        .await
        .map_err(err_db)
}

async fn begin_tx(
    state: &AppState,
    caller: &auth::AuthContext,
    env_id: Uuid,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, (StatusCode, String)> {
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    sqlx::query("SELECT sentin8_set_tenant_context($1, $2, $3, $4, $5, FALSE, $6, $7)")
        .bind(env_id)
        .bind(caller.holding_subject())
        .bind(&caller.claims.token_tp)
        .bind(&caller.claims.scope)
        .bind(
            caller
                .claims
                .scope
                .split_whitespace()
                .any(|scope| scope == "sys:admin"),
        )
        .bind(is_env_admin(&caller.claims.scope))
        .bind(caller.claims.acting_user_uuid())
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
    Ok(tx)
}

async fn authorize(
    state: &AppState,
    headers: &HeaderMap,
    action: &str,
) -> Result<auth::AuthContext, (StatusCode, String)> {
    let caller = auth::verify(&state.config, headers).await?;
    sentin8::shield::runtime::require_policy(
        &state.policy,
        &caller,
        headers,
        sentin8::shield::EvalTarget::new(action),
    )
    .await?;
    Ok(caller)
}

/// Health response.
#[derive(Serialize, ToSchema)]
pub struct HealthResponse {
    /// Stable service identity.
    pub service: &'static str,
    /// Health status.
    pub status: &'static str,
}

/// Return the custom Command health response.
#[utoipa::path(get, path = "/v1/health", tag = "command", responses((status = 200, body = HealthResponse)))]
pub async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        service: "sentin8:command",
        status: "ok",
    })
}

/// Return readiness without issuing a side-effecting owner request.
#[utoipa::path(get, path = "/v1/readiness", tag = "command", responses((status = 200, body = HealthResponse)))]
pub async fn readiness(
    State(state): State<AppState>,
) -> Result<Json<HealthResponse>, (StatusCode, String)> {
    sqlx::query("SELECT 1")
        .execute(&state.pool)
        .await
        .map_err(err_db)?;
    Ok(Json(HealthResponse {
        service: "sentin8:command",
        status: "ready",
    }))
}

/// Explicit environment query for the shared operation catalog.
#[derive(Deserialize, ToSchema)]
pub struct EnvironmentOperationsQuery {
    /// Exact environment UUID.
    pub env_id: Uuid,
}

/// Return the same target-bound operation catalog to every client surface.
#[utoipa::path(
    get,
    path = "/v1/environment-operations",
    params(("env_id" = Uuid, Query)),
    responses((status = 200, description = "Target-bound operation catalog")),
    security(("sentin8:command:operation:read" = [])),
    tag = "command"
)]
pub async fn discover_operations(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EnvironmentOperationsQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:operation:read").await?;
    if query.env_id.is_nil() || holding_env(&caller)? != query.env_id {
        return Err((StatusCode::FORBIDDEN, "target environment mismatch".into()));
    }
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    let catalog = reqwest::Client::builder()
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .get(format!(
            "{}/v1/environment-operations",
            state.config.sys_url
        ))
        .query(&[("env_id", query.env_id)])
        .header(axum::http::header::AUTHORIZATION, bearer)
        .send()
        .await
        .and_then(|response| response.error_for_status())
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("Sys discovery failed: {e}"),
            )
        })?
        .json::<serde_json::Value>()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("invalid Sys catalog: {e}")))?;
    let response_env = catalog
        .get("env_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok());
    if response_env != Some(query.env_id)
        || catalog
            .get("org_id")
            .and_then(serde_json::Value::as_str)
            .is_none()
        || !catalog
            .get("operations")
            .is_some_and(serde_json::Value::is_array)
    {
        return Err((
            StatusCode::BAD_GATEWAY,
            "Sys catalog target is invalid".into(),
        ));
    }
    Ok(Json(catalog))
}

/// Request to execute one explicitly exposed owner operation.
#[derive(Deserialize, ToSchema)]
pub struct ExecuteOperationRequest {
    /// Exact target environment.
    pub env_id: Uuid,
    /// Owner request body and scalar path bindings.
    #[serde(default)]
    pub request: serde_json::Value,
}

/// Execute an enrolled `human_invocable` operation through its exact owner path.
#[utoipa::path(post, path = "/v1/environment-operations/{operation_id}/execute", params(("operation_id" = String, Path)), request_body = ExecuteOperationRequest, responses((status = 200, description = "Owner response")), security(("sentin8:command:operation:run" = [])), tag = "command")]
pub async fn execute_operation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(operation_id): Path<String>,
    Json(body): Json<ExecuteOperationRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:operation:run").await?;
    if holding_env(&caller)? != body.env_id {
        return Err((StatusCode::FORBIDDEN, "target environment mismatch".into()));
    }
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    let contracts = fetch_owner_contracts(&state, bearer, body.env_id).await?;
    let contract = contracts
        .iter()
        .find(|contract| contract.operation_id == operation_id)
        .ok_or((
            StatusCode::NOT_FOUND,
            "operation is not enabled or visible".into(),
        ))?;
    if contract
        .declaration
        .get("exposure")
        .and_then(serde_json::Value::as_str)
        != Some("human_invocable")
    {
        return Err((
            StatusCode::FORBIDDEN,
            "operation is not human-invocable".into(),
        ));
    }
    let path = bind_owner_path(&contract.path, &body.request)?;
    let owner = sentin8::config::Sentin8Config::from_env().platform_domain(&contract.service_type);
    let client = reqwest::Client::builder()
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let url = format!("https://{owner}{path}");
    let request = match contract.method.to_ascii_uppercase().as_str() {
        "GET" => client.get(url),
        "POST" => client.post(url),
        "PUT" => client.put(url),
        "PATCH" => client.patch(url),
        "DELETE" => client.delete(url),
        _ => return Err((StatusCode::CONFLICT, "owner method is unsupported".into())),
    };
    let response = request
        .header(axum::http::header::AUTHORIZATION, bearer)
        // The platform tenancy contract: the owner resolves the tenant from
        // the request, not from its platform-plane hostname (which the TLS
        // mapping pins to the SYSTEM env). `x-sentin8-env-id` is stripped by
        // the receiver's TLS middleware and cannot carry it.
        .header("x-sentin8-target-env-id", body.env_id.to_string())
        .json(&body.request)
        .send()
        .await
        .and_then(|response| response.error_for_status())
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("owner operation failed: {e}"),
            )
        })?
        .json::<serde_json::Value>()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("invalid owner response: {e}"),
            )
        })?;
    Ok(Json(response))
}

fn bind_owner_path(
    path: &str,
    request: &serde_json::Value,
) -> Result<String, (StatusCode, String)> {
    let mut bound = path.to_string();
    while let Some(start) = bound.find('{') {
        let end = bound[start + 1..]
            .find('}')
            .map(|offset| start + 1 + offset)
            .ok_or((
                StatusCode::CONFLICT,
                "owner path has an unclosed placeholder".into(),
            ))?;
        let key = &bound[start + 1..end];
        let value = request
            .get(key)
            .and_then(|value| match value {
                serde_json::Value::String(value) => Some(value.as_str().to_string()),
                serde_json::Value::Number(value) => Some(value.to_string()),
                serde_json::Value::Bool(value) => Some(value.to_string()),
                _ => None,
            })
            .ok_or((
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("missing scalar path binding: {key}"),
            ))?;
        let encoded: String = value
            .bytes()
            .map(|byte| {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                    char::from(byte).to_string()
                } else {
                    format!("%{byte:02X}")
                }
            })
            .collect();
        bound.replace_range(start..=end, &encoded);
    }
    if bound.contains("//")
        || bound
            .split('/')
            .any(|segment| matches!(segment, "." | ".."))
    {
        return Err((StatusCode::CONFLICT, "bound owner path is invalid".into()));
    }
    Ok(bound)
}

/// Request to create one target-bound command conversation.
#[derive(Deserialize, ToSchema)]
pub struct CreateChatRequest {
    /// Operator-visible title.
    pub title: String,
    /// Deployment name bound to the conversation.
    pub deployment: String,
    /// Target organization UUID.
    pub org_id: Uuid,
    /// Target environment UUID.
    pub target_env_id: Uuid,
    /// Initial validated blueprint envelope.
    pub blueprint: serde_json::Value,
}

/// Command-owned target and accepted draft state.
#[derive(Serialize, ToSchema)]
pub struct ChatRecord {
    /// Conversation UUID.
    pub id: Uuid,
    /// Server-held owner subject.
    pub owner_sub: String,
    /// Display title.
    pub title: String,
    /// Deployment binding.
    pub deployment: String,
    /// Target organization.
    pub org_id: Uuid,
    /// Target environment.
    pub target_env_id: Uuid,
    /// Accepted draft revision.
    pub revision: i64,
    /// Accepted blueprint.
    pub blueprint: serde_json::Value,
    /// Unresolved questions.
    pub open_questions: serde_json::Value,
    /// Ordered authoritative Command-owned transcript.
    pub messages: serde_json::Value,
    /// Conversation state.
    pub state: String,
}

/// Create a target-bound conversation and accepted draft.
#[utoipa::path(
    post,
    path = "/v1/environment-chats",
    request_body = CreateChatRequest,
    responses((status = 200, body = ChatRecord), (status = 403, description = "Target denied"), (status = 422, description = "Invalid blueprint")),
    security(("sentin8:command:chat:write" = [])),
    tag = "command"
)]
pub async fn create_chat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateChatRequest>,
) -> Result<Json<ChatRecord>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:chat:write").await?;
    let env_id = holding_env(&caller)?;
    if env_id != body.target_env_id {
        return Err((StatusCode::FORBIDDEN, "target environment mismatch".into()));
    }
    let blueprint_text = serde_json::to_string(&body.blueprint)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    let parsed = EnvironmentBlueprint::parse_json(&blueprint_text)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    let draft = BlueprintDraft::new(parsed);
    let canonical = serde_json::to_value(draft.accepted())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let revision = i64::try_from(draft.revision()).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "draft revision exceeds API range".into(),
        )
    })?;
    let target = canonical
        .get("target")
        .ok_or((StatusCode::UNPROCESSABLE_ENTITY, "missing target".into()))?;
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    fetch_sys_environment(&state, bearer, body.org_id, body.target_env_id).await?;
    if target.get("deployment").and_then(serde_json::Value::as_str)
        != Some(body.deployment.as_str())
        || target
            .get("environment")
            .and_then(serde_json::Value::as_str)
            .is_none()
    {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "blueprint target differs from request".into(),
        ));
    }
    let mut tx = begin_tx(&state, &caller, env_id).await?;
    let conversation_id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO command.conversations
            (owner_sub, title, deployment, org_id, target_env_id, env_id)
           VALUES ($1, $2, $3, $4, $5, $6) RETURNING id"#,
    )
    .bind(caller.holding_subject())
    .bind(body.title.trim())
    .bind(body.deployment.as_str())
    .bind(body.org_id)
    .bind(body.target_env_id)
    .bind(env_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;
    sqlx::query(
        r#"INSERT INTO command.drafts (conversation_id, owner_sub, revision, blueprint, env_id)
           VALUES ($1, $2, 0, $3, $4)"#,
    )
    .bind(conversation_id)
    .bind(caller.holding_subject())
    .bind(&canonical)
    .bind(env_id)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;
    write_audit(
        &mut tx,
        &caller,
        &headers,
        env_id,
        sentin8::audit::AuditAction::Create,
        "conversation",
        &conversation_id.to_string(),
        "environment chat created",
        serde_json::json!({"target_env_id": body.target_env_id, "org_id": body.org_id}),
    )
    .await?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(ChatRecord {
        id: conversation_id,
        owner_sub: caller.holding_subject().to_string(),
        title: body.title,
        deployment: body.deployment,
        org_id: body.org_id,
        target_env_id: body.target_env_id,
        revision,
        blueprint: canonical,
        open_questions: serde_json::json!([]),
        messages: serde_json::json!([]),
        state: "active".into(),
    }))
}

/// Resume a conversation and its accepted draft.
#[utoipa::path(get, path = "/v1/environment-chats/{id}", params(("id" = Uuid, Path)), responses((status = 200, body = ChatRecord), (status = 404, description = "Not visible")), security(("sentin8:command:chat:read" = [])), tag = "command")]
pub async fn get_chat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<ChatRecord>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:chat:read").await?;
    let env_id = holding_env(&caller)?;
    let mut tx = begin_tx(&state, &caller, env_id).await?;
    let row = load_chat(&mut tx, id, env_id).await?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(chat_from_row(row)))
}

/// Request to atomically accept a full draft candidate.
#[derive(Deserialize, ToSchema)]
pub struct UpdateDraftRequest {
    /// Revision expected by the client.
    pub expected_revision: i64,
    /// Full candidate envelope, including accepted declarations.
    pub blueprint: serde_json::Value,
    /// Open questions after this accepted transition.
    #[serde(default)]
    pub open_questions: serde_json::Value,
}

/// Update an accepted draft using compare-and-set revision semantics.
#[utoipa::path(put, path = "/v1/environment-chats/{id}/draft", params(("id" = Uuid, Path)), request_body = UpdateDraftRequest, responses((status = 200, body = ChatRecord), (status = 409, description = "Stale revision or target")), security(("sentin8:command:chat:write" = [])), tag = "command")]
pub async fn update_draft(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateDraftRequest>,
) -> Result<Json<ChatRecord>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:chat:write").await?;
    let env_id = holding_env(&caller)?;
    let blueprint_text = serde_json::to_string(&body.blueprint)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    let parsed = EnvironmentBlueprint::parse_json(&blueprint_text)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    let canonical = serde_json::to_value(&parsed)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if !body.open_questions.is_array() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "open_questions must be an array".into(),
        ));
    }
    let mut tx = begin_tx(&state, &caller, env_id).await?;
    let existing = load_chat(&mut tx, id, env_id).await?;
    let current_revision: i64 = existing.get("revision");
    let accepted: serde_json::Value = existing.get("blueprint");
    let accepted_blueprint = EnvironmentBlueprint::parse_json(
        &serde_json::to_string(&accepted)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut draft = BlueprintDraft::restore(
        current_revision.try_into().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "negative draft revision".into(),
            )
        })?,
        accepted_blueprint,
    );
    draft
        .accept(
            body.expected_revision
                .try_into()
                .map_err(|_| (StatusCode::CONFLICT, "negative draft revision".into()))?,
            &blueprint_text,
        )
        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
    let accepted_deployment: &str = existing.get("deployment");
    if canonical
        .get("target")
        .and_then(|v| v.get("deployment"))
        .and_then(serde_json::Value::as_str)
        != Some(accepted_deployment)
    {
        return Err((StatusCode::CONFLICT, "draft target cannot change".into()));
    }
    let updated = sqlx::query(
        r#"UPDATE command.drafts SET revision = revision + 1, blueprint = $3,
              open_questions = $4, updated_at = now()
           WHERE conversation_id = $1 AND env_id = $2 AND revision = $5"#,
    )
    .bind(id)
    .bind(env_id)
    .bind(&canonical)
    .bind(&body.open_questions)
    .bind(body.expected_revision)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;
    if updated.rows_affected() != 1 {
        return Err((StatusCode::CONFLICT, "stale draft revision".into()));
    }
    let row = load_chat(&mut tx, id, env_id).await?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(chat_from_row(row)))
}

/// One multi-turn input to the Command-owned conversation.
#[derive(Deserialize, ToSchema)]
pub struct ChatTurnRequest {
    /// Expected accepted revision.
    pub expected_revision: i64,
    /// Operator message.
    pub input: String,
    /// Explicit model selected by the caller.
    pub model: String,
}

/// A validated response from optional AI-assisted drafting.
#[derive(Serialize, ToSchema)]
pub struct ChatTurnRecord {
    /// The accepted conversation draft after the turn.
    pub chat: ChatRecord,
    /// Human-readable explanation or clarification.
    pub explanation: String,
}

/// Ask AI for an untrusted structured proposal and commit it under Command CAS.
#[utoipa::path(
    post,
    path = "/v1/environment-chats/{id}/turns",
    params(("id" = Uuid, Path)),
    request_body = ChatTurnRequest,
    responses((status = 200, body = ChatTurnRecord), (status = 409, description = "Stale revision")),
    security(("sentin8:command:chat:write" = [])),
    tag = "command"
)]
pub async fn chat_turn(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<ChatTurnRequest>,
) -> Result<Json<ChatTurnRecord>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:chat:write").await?;
    let env_id = holding_env(&caller)?;
    if body.input.trim().is_empty() || body.input.len() > 32_768 || body.model.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "input and model are required".into(),
        ));
    }
    let mut read_tx = begin_tx(&state, &caller, env_id).await?;
    let row = load_chat(&mut read_tx, id, env_id).await?;
    let revision: i64 = row.get("revision");
    if revision != body.expected_revision {
        return Err((StatusCode::CONFLICT, "stale draft revision".into()));
    }
    let accepted: serde_json::Value = row.get("blueprint");
    let accepted_deployment: &str = row.get("deployment");
    read_tx.commit().await.map_err(err_db)?;

    let projection = draft_projection(&accepted);
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    let response = reqwest::Client::builder().build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .post(format!("{}/v1/responses", state.config.ai_url))
        .query(&[("target_env_id", env_id)])
        .header(axum::http::header::AUTHORIZATION, bearer)
        .header("X-Sentin8-Env-Id", env_id.to_string())
        .json(&serde_json::json!({
            "model": body.model,
            "instructions": CHAT_TURN_INSTRUCTIONS,
            "input": serde_json::json!({
                "operator": body.input,
                "accepted_revision": revision,
                "draft_projection": projection
            }).to_string(),
            "text": {"format": {"type": "json_object"}},
            "max_output_tokens": 2048,
            "store": false
        }))
        .send().await
        .and_then(|response| response.error_for_status())
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("AI structured proposal failed: {e}")))?
        .json::<serde_json::Value>().await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("invalid AI response: {e}")))?;
    let output = response
        .get("output_text")
        .and_then(serde_json::Value::as_str)
        .ok_or((
            StatusCode::BAD_GATEWAY,
            "AI response omitted output_text".into(),
        ))?;
    let proposal: serde_json::Value = parse_proposal_json(output).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("AI proposal is not JSON: {e}"),
        )
    })?;
    let questions = proposal
        .get("open_questions")
        .cloned()
        .unwrap_or_else(|| serde_json::json!([]));
    if !questions.is_array() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "AI questions must be an array".into(),
        ));
    }
    let explanation = proposal
        .get("explanation")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("Draft updated")
        .to_string();
    // A proposal without a `blueprint` is a clarification (sentin8-command
    // DESIGN §4.1): the draft stays exactly as accepted and the revision
    // does NOT advance. A present blueprint is validated through the same
    // draft transition; an invalid one is still a 422.
    let accepted_blueprint = EnvironmentBlueprint::parse_json(
        &serde_json::to_string(&accepted)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut draft = BlueprintDraft::restore(
        body.expected_revision
            .try_into()
            .map_err(|_| (StatusCode::CONFLICT, "negative draft revision".into()))?,
        accepted_blueprint,
    );
    let mut next_revision = body.expected_revision;
    let canonical = match proposal.get("blueprint") {
        Some(candidate) => {
            let candidate_text = serde_json::to_string(candidate)
                .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
            draft
                .accept(
                    body.expected_revision.try_into().unwrap_or(0),
                    &candidate_text,
                )
                .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
            let canonical = serde_json::to_value(draft.accepted())
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            if canonical
                .get("target")
                .and_then(|v| v.get("deployment"))
                .and_then(serde_json::Value::as_str)
                != Some(accepted_deployment)
            {
                return Err((
                    StatusCode::CONFLICT,
                    "AI proposal changed target deployment".into(),
                ));
            }
            next_revision = body.expected_revision + 1;
            canonical
        }
        None => accepted,
    };

    let mut tx = begin_tx(&state, &caller, env_id).await?;
    let next_sequence: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM command.messages WHERE conversation_id = $1 AND env_id = $2",
    ).bind(id).bind(env_id).fetch_one(&mut *tx).await.map_err(err_db)?;
    sqlx::query("INSERT INTO command.messages (conversation_id, seq, role, content, env_id) VALUES ($1,$2,'user',$3,$4)")
        .bind(id).bind(next_sequence).bind(serde_json::json!({"text": body.input})).bind(env_id)
        .execute(&mut *tx).await.map_err(err_db)?;
    sqlx::query("INSERT INTO command.messages (conversation_id, seq, role, content, env_id) VALUES ($1,$2,'assistant',$3,$4)")
        .bind(id).bind(next_sequence + 1).bind(serde_json::json!({"text": explanation, "proposal": proposal})).bind(env_id)
        .execute(&mut *tx).await.map_err(err_db)?;
    // Compare-and-set at the expected revision: advance to `next_revision`
    // only when the row is still at the caller's expected revision. A
    // blueprint-less clarification writes `next_revision == expected` so the
    // draft is untouched.
    let updated = sqlx::query(
        r#"UPDATE command.drafts SET revision = $3, blueprint = $4,
              open_questions = $5, updated_at = now()
           WHERE conversation_id = $1 AND env_id = $2 AND revision = $6"#,
    )
    .bind(id)
    .bind(env_id)
    .bind(next_revision)
    .bind(&canonical)
    .bind(&questions)
    .bind(body.expected_revision)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;
    if updated.rows_affected() != 1 {
        return Err((StatusCode::CONFLICT, "stale draft revision".into()));
    }
    let chat = chat_from_row(load_chat(&mut tx, id, env_id).await?);
    tx.commit().await.map_err(err_db)?;
    Ok(Json(ChatTurnRecord { chat, explanation }))
}

/// The structured-proposal instruction sent to Sentin8:AI.
///
/// It names the exact JSON object the parser reads (`explanation`,
/// `open_questions`, `blueprint`) and that `blueprint` is the
/// EnvironmentBlueprint object itself, copied from the accepted target - a
/// small local instruct model otherwise echoes the request envelope
/// (`operator` / `accepted_revision` / `draft_projection`) as the blueprint.
const CHAT_TURN_INSTRUCTIONS: &str = "Return only a JSON object with keys explanation (string), open_questions (array of strings), and blueprint. \
blueprint MUST be the environment blueprint object itself: {\"apiVersion\":\"sentin8.io/environment/v1\",\"kind\":\"EnvironmentBlueprint\",\"target\":{\"deployment\":...,\"organization\":...,\"environment\":...}}. \
Copy the accepted target from draft_projection.target exactly, and retain every accepted declaration. Do not echo operator, accepted_revision, or draft_projection keys. \
Never include secrets, credentials, URLs, shell, SQL, approval, or execution requests.";

/// Parse the model's structured proposal, tolerating markdown code fences
/// some local instruct models wrap JSON in (```` ```json ... ``` ````).
fn parse_proposal_json(output: &str) -> Result<serde_json::Value, serde_json::Error> {
    let trimmed = output.trim();
    if let Ok(value) = serde_json::from_str(trimmed) {
        return Ok(value);
    }
    // Strip a leading ```json / ``` fence and its closing fence, then parse
    // the enclosed object.
    let stripped = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .map(str::trim)
        .map(|s| s.strip_suffix("```").unwrap_or(s).trim());
    match stripped {
        Some(body) => serde_json::from_str(body),
        None => serde_json::from_str(trimmed),
    }
}

fn draft_projection(blueprint: &serde_json::Value) -> serde_json::Value {
    let mut projection = blueprint.clone();
    if let Some(services) = projection
        .get_mut("services")
        .and_then(serde_json::Value::as_object_mut)
    {
        for service in services.values_mut() {
            if let Some(settings) = service
                .get_mut("settings")
                .and_then(serde_json::Value::as_object_mut)
            {
                for value in settings.values_mut() {
                    *value = serde_json::json!("<omitted>");
                }
            }
        }
    }
    projection
}

/// A redacted, digest-bound configuration export.
#[derive(Serialize, ToSchema)]
pub struct BlueprintExport {
    /// Blueprint with every owner setting value omitted.
    pub blueprint: serde_json::Value,
    /// Canonical digest of the exact exported artifact.
    pub digest: String,
    /// JSON Pointer paths requiring destination-specific values.
    pub bindings: Vec<String>,
}

/// Export configuration without secrets or owner-specific setting values.
#[utoipa::path(get, path = "/v1/environment-chats/{id}/export", params(("id" = Uuid, Path)), responses((status = 200, body = BlueprintExport)), security(("sentin8:command:chat:read" = [])), tag = "command")]
pub async fn export_blueprint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<BlueprintExport>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:chat:read").await?;
    let env_id = holding_env(&caller)?;
    let mut tx = begin_tx(&state, &caller, env_id).await?;
    let row = load_chat(&mut tx, id, env_id).await?;
    let blueprint = draft_projection(&row.get::<serde_json::Value, _>("blueprint"));
    tx.commit().await.map_err(err_db)?;
    let mut bindings = Vec::new();
    if let Some(services) = blueprint
        .get("services")
        .and_then(serde_json::Value::as_object)
    {
        for (service, value) in services {
            if let Some(settings) = value.get("settings").and_then(serde_json::Value::as_object) {
                for setting in settings.keys() {
                    bindings.push(format!("/services/{}/{setting}", pointer_escape(service)));
                }
            }
        }
    }
    bindings.sort();
    let encoded = serde_json::to_vec(&blueprint)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(BlueprintExport {
        blueprint,
        digest: blake3::hash(&encoded).to_hex().to_string(),
        bindings,
    }))
}

/// Explicit target and destination bindings for a configuration promotion.
#[derive(Deserialize, ToSchema)]
pub struct PromoteBlueprintRequest {
    /// Exact redacted export.
    pub blueprint: serde_json::Value,
    /// Digest returned by export.
    pub digest: String,
    /// JSON Pointer to destination value mapping for omitted settings.
    pub bindings: serde_json::Value,
    /// Destination deployment.
    pub deployment: String,
    /// Destination organization slug.
    pub organization: String,
    /// Destination environment slug.
    pub environment: String,
    /// Destination organization UUID.
    pub org_id: Uuid,
    /// Destination environment UUID bound to the current bearer.
    pub env_id: Uuid,
}

/// Create a fresh draft in the target environment from an exact bound export.
#[utoipa::path(post, path = "/v1/environment-promotions", request_body = PromoteBlueprintRequest, responses((status = 200, body = ChatRecord)), security(("sentin8:command:chat:write" = [])), tag = "command")]
pub async fn promote_blueprint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PromoteBlueprintRequest>,
) -> Result<Json<ChatRecord>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:chat:write").await?;
    let holding_env_id = holding_env(&caller)?;
    if body.env_id != holding_env_id {
        return Err((
            StatusCode::FORBIDDEN,
            "promotion target environment mismatch".into(),
        ));
    }
    let encoded = serde_json::to_vec(&body.blueprint)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if blake3::hash(&encoded).to_hex().as_str() != body.digest {
        return Err((
            StatusCode::CONFLICT,
            "promotion export digest changed".into(),
        ));
    }
    let bindings = body
        .bindings
        .as_object()
        .ok_or((StatusCode::BAD_REQUEST, "bindings must be an object".into()))?;
    let mut blueprint = body.blueprint;
    let expected: std::collections::HashSet<_> = omitted_pointers(&blueprint).into_iter().collect();
    let supplied: std::collections::HashSet<_> = bindings.keys().cloned().collect();
    if expected != supplied {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "bindings do not exactly match omitted settings".into(),
        ));
    }
    for (pointer, value) in bindings {
        let slot = json_pointer_mut(&mut blueprint, pointer).ok_or((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("invalid binding path: {pointer}"),
        ))?;
        if slot != &serde_json::json!("<omitted>") {
            return Err((
                StatusCode::CONFLICT,
                format!("binding path is not omitted: {pointer}"),
            ));
        }
        *slot = value.clone();
    }
    let target = blueprint
        .get_mut("target")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or((
            StatusCode::UNPROCESSABLE_ENTITY,
            "blueprint target is missing".into(),
        ))?;
    target.insert("deployment".into(), serde_json::json!(body.deployment));
    target.insert("organization".into(), serde_json::json!(body.organization));
    target.insert("environment".into(), serde_json::json!(body.environment));
    let validated = EnvironmentBlueprint::parse_json(&serde_json::to_string(&blueprint).unwrap())
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    let canonical = serde_json::to_value(validated)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    fetch_sys_environment(&state, bearer, body.org_id, holding_env_id).await?;
    let mut tx = begin_tx(&state, &caller, holding_env_id).await?;
    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO command.conversations
           (owner_sub, title, deployment, org_id, target_env_id, env_id)
           VALUES ($1,$2,$3,$4,$5,$6) RETURNING id"#,
    )
    .bind(caller.holding_subject())
    .bind("Promoted environment configuration")
    .bind(body.deployment.as_str())
    .bind(body.org_id)
    .bind(holding_env_id)
    .bind(holding_env_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;
    sqlx::query("INSERT INTO command.drafts (conversation_id, owner_sub, revision, blueprint, env_id) VALUES ($1,$2,0,$3,$4)")
        .bind(id).bind(caller.holding_subject()).bind(&canonical).bind(holding_env_id).execute(&mut *tx).await.map_err(err_db)?;
    write_audit(
        &mut tx,
        &caller,
        &headers,
        holding_env_id,
        sentin8::audit::AuditAction::Create,
        "conversation",
        &id.to_string(),
        "environment blueprint promoted into a new chat",
        serde_json::json!({"export_digest": body.digest, "target_org_id": body.org_id, "target_env_id": holding_env_id}),
    )
    .await?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(ChatRecord {
        id,
        owner_sub: caller.holding_subject().to_string(),
        title: "Promoted environment configuration".into(),
        deployment: body.deployment,
        org_id: body.org_id,
        target_env_id: holding_env_id,
        revision: 0,
        blueprint: canonical,
        open_questions: serde_json::json!([]),
        messages: serde_json::json!([]),
        state: "active".into(),
    }))
}

fn pointer_escape(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}

fn omitted_pointers(value: &serde_json::Value) -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(services) = value.get("services").and_then(serde_json::Value::as_object) {
        for (service, service_value) in services {
            if let Some(settings) = service_value
                .get("settings")
                .and_then(serde_json::Value::as_object)
            {
                for (setting, setting_value) in settings {
                    if setting_value == &serde_json::json!("<omitted>") {
                        paths.push(format!("/services/{}/{setting}", pointer_escape(service)));
                    }
                }
            }
        }
    }
    paths.sort();
    paths
}

fn json_pointer_mut<'a>(
    value: &'a mut serde_json::Value,
    pointer: &str,
) -> Option<&'a mut serde_json::Value> {
    if !pointer.starts_with('/') {
        return None;
    }
    let mut current = value;
    for token in pointer[1..].split('/') {
        let key = token.replace("~1", "/").replace("~0", "~");
        current = current.get_mut(&key)?;
    }
    Some(current)
}

async fn load_chat(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    id: Uuid,
    env_id: Uuid,
) -> Result<sqlx::postgres::PgRow, (StatusCode, String)> {
    sqlx::query(
        r#"SELECT c.id, c.owner_sub, c.title, c.deployment, c.org_id, c.target_env_id,
                  d.revision, d.blueprint, d.open_questions, c.state,
                  COALESCE((SELECT jsonb_agg(jsonb_build_object(
                      'seq', m.seq, 'role', m.role, 'content', m.content, 'created_at', m.created_at
                  ) ORDER BY m.seq)
                    FROM command.messages m
                   WHERE m.conversation_id = c.id AND m.env_id = c.env_id), '[]'::jsonb) AS messages
           FROM command.conversations c
           JOIN command.drafts d ON d.conversation_id = c.id AND d.env_id = c.env_id
           WHERE c.id = $1 AND c.env_id = $2"#,
    )
    .bind(id)
    .bind(env_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(err_db)?
    .ok_or((StatusCode::NOT_FOUND, "conversation not found".into()))
}

fn chat_from_row(row: sqlx::postgres::PgRow) -> ChatRecord {
    ChatRecord {
        id: row.get("id"),
        owner_sub: row.get("owner_sub"),
        title: row.get("title"),
        deployment: row.get("deployment"),
        org_id: row.get("org_id"),
        target_env_id: row.get("target_env_id"),
        revision: row.get("revision"),
        blueprint: row.get("blueprint"),
        open_questions: row.get("open_questions"),
        messages: row.get("messages"),
        state: row.get("state"),
    }
}

#[derive(Deserialize)]
struct SysEnvironment {
    org_id: Uuid,
}

#[derive(Deserialize)]
struct SysServiceState {
    #[serde(rename = "service_type")]
    service: String,
    enabled: Option<bool>,
    config: serde_json::Value,
}

async fn fetch_sys_service_state(
    state: &AppState,
    bearer: &str,
    org_id: Uuid,
    env_id: Uuid,
) -> Result<Vec<SysServiceState>, (StatusCode, String)> {
    let client = reqwest::Client::builder()
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    fetch_sys_environment(state, bearer, org_id, env_id).await?;
    client
        .get(format!(
            "{}/v1/environment-registered-services",
            state.config.sys_url
        ))
        .query(&[("env_id", env_id)])
        .header(axum::http::header::AUTHORIZATION, bearer)
        .send()
        .await
        .and_then(|response| response.error_for_status())
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("Sys service preflight failed: {e}"),
            )
        })?
        .json()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("invalid Sys service response: {e}"),
            )
        })
}

async fn fetch_sys_environment(
    state: &AppState,
    bearer: &str,
    org_id: Uuid,
    env_id: Uuid,
) -> Result<(), (StatusCode, String)> {
    let environment: SysEnvironment = reqwest::Client::builder()
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .get(format!("{}/v1/env/{env_id}", state.config.sys_url))
        .header(axum::http::header::AUTHORIZATION, bearer)
        .send()
        .await
        .and_then(|response| response.error_for_status())
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("Sys environment preflight failed: {e}"),
            )
        })?
        .json()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("invalid Sys environment response: {e}"),
            )
        })?;
    if environment.org_id != org_id {
        return Err((
            StatusCode::CONFLICT,
            "target environment does not belong to the organization".into(),
        ));
    }
    Ok(())
}

fn deployment_org_slug(blueprint: &serde_json::Value) -> Result<String, (StatusCode, String)> {
    target_slug(blueprint, "organization")
}

fn deployment_env_slug(blueprint: &serde_json::Value) -> Result<String, (StatusCode, String)> {
    target_slug(blueprint, "environment")
}

fn target_slug(blueprint: &serde_json::Value, field: &str) -> Result<String, (StatusCode, String)> {
    blueprint
        .get("target")
        .and_then(|target| target.get(field))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .ok_or((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("missing blueprint target {field}"),
        ))
}

#[derive(Deserialize)]
struct OwnerOperationContract {
    operation_id: String,
    service_type: String,
    method: String,
    path: String,
    declaration: serde_json::Value,
}

async fn fetch_owner_contracts(
    state: &AppState,
    bearer: &str,
    env_id: Uuid,
) -> Result<Vec<OwnerOperationContract>, (StatusCode, String)> {
    reqwest::Client::builder()
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .get(format!(
            "{}/v1/environment-operation-contracts",
            state.config.sys_url
        ))
        .query(&[("env_id", env_id)])
        .header(axum::http::header::AUTHORIZATION, bearer)
        .send()
        .await
        .and_then(|response| response.error_for_status())
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("Sys contract discovery failed: {e}"),
            )
        })?
        .json()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("invalid owner contract response: {e}"),
            )
        })
}

fn topological_steps(
    mut steps: Vec<serde_json::Value>,
) -> Result<Vec<serde_json::Value>, (StatusCode, String)> {
    steps.sort_by(|left, right| {
        let left_key = (
            left["operation_id"].as_str().unwrap_or(""),
            left["request"].to_string(),
        );
        let right_key = (
            right["operation_id"].as_str().unwrap_or(""),
            right["request"].to_string(),
        );
        left_key.cmp(&right_key)
    });
    let mut indegree = vec![0usize; steps.len()];
    let mut dependants = vec![Vec::new(); steps.len()];
    let mut operation_nodes: std::collections::BTreeMap<String, Vec<usize>> =
        std::collections::BTreeMap::new();
    for (index, step) in steps.iter().enumerate() {
        let operation = step
            .get("operation_id")
            .and_then(serde_json::Value::as_str)
            .ok_or((
                StatusCode::CONFLICT,
                "plan step omitted operation_id".into(),
            ))?;
        operation_nodes
            .entry(operation.to_string())
            .or_default()
            .push(index);
    }
    for (index, step) in steps.iter().enumerate() {
        let dependencies = step
            .get("dependencies")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        for dependency in dependencies {
            let dependency = dependency.as_str().ok_or((
                StatusCode::CONFLICT,
                "plan dependency must be a string".into(),
            ))?;
            let predecessors = operation_nodes.get(dependency).ok_or((
                StatusCode::CONFLICT,
                format!("plan dependency is absent: {dependency}"),
            ))?;
            indegree[index] += predecessors.len();
            for predecessor in predecessors {
                dependants[*predecessor].push(index);
            }
        }
    }
    let mut ready: std::collections::BTreeSet<_> = indegree
        .iter()
        .enumerate()
        .filter(|(_, degree)| **degree == 0)
        .map(|(index, _)| index)
        .collect();
    let mut ordered = Vec::with_capacity(steps.len());
    while let Some(index) = ready.pop_first() {
        ordered.push(steps[index].clone());
        for dependant in &dependants[index] {
            indegree[*dependant] -= 1;
            if indegree[*dependant] == 0 {
                ready.insert(*dependant);
            }
        }
    }
    if ordered.len() != steps.len() {
        return Err((
            StatusCode::CONFLICT,
            "owner contract dependencies contain a cycle".into(),
        ));
    }
    Ok(ordered)
}

fn operation_service(operation: &str) -> Result<String, (StatusCode, String)> {
    let segments: Vec<_> = operation.split(':').collect();
    if segments.len() != 4 || segments.iter().any(|segment| segment.is_empty()) {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("invalid operation key: {operation}"),
        ));
    }
    Ok(format!("{}:{}", segments[0], segments[1]))
}

fn planning_contract<'a>(
    contracts: &'a [OwnerOperationContract],
    resource_identity: &str,
    service: Option<&str>,
) -> Option<&'a OwnerOperationContract> {
    contracts.iter().find(|contract| {
        contract
            .declaration
            .get("exposure")
            .and_then(serde_json::Value::as_str)
            == Some("configuration_plannable")
            && contract
                .declaration
                .get("planning")
                .and_then(|planning| planning.get("resource_identity"))
                .and_then(serde_json::Value::as_str)
                == Some(resource_identity)
            && service.is_none_or(|service| contract.service_type == service)
    })
}

async fn owner_step_from_preflight(
    bearer: &str,
    target_env_id: Uuid,
    contract: &OwnerOperationContract,
    proposal: serde_json::Value,
) -> Result<serde_json::Value, (StatusCode, String)> {
    let preflight = preflight_owner_step(bearer, contract, target_env_id, proposal).await?;
    let request = preflight.get("request").cloned().ok_or((
        StatusCode::BAD_GATEWAY,
        "owner preflight omitted request".into(),
    ))?;
    let expected_revision = preflight.get("expected_revision").cloned();
    let bound_path = bind_owner_path(&contract.path, &request)?;
    let resource_identity = contract
        .declaration
        .get("planning")
        .and_then(|planning| planning.get("resource_identity"))
        .and_then(serde_json::Value::as_str);
    if matches!(resource_identity, Some("role" | "rule")) {
        let access = preflight
            .get("access")
            .and_then(serde_json::Value::as_object)
            .ok_or((
                StatusCode::BAD_GATEWAY,
                "owner preflight omitted access evidence".into(),
            ))?;
        if !access.get("allow").is_some_and(serde_json::Value::is_array)
            || !access.get("deny").is_some_and(serde_json::Value::is_array)
        {
            return Err((
                StatusCode::BAD_GATEWAY,
                "owner access evidence requires allow and deny checks".into(),
            ));
        }
    }
    Ok(serde_json::json!({
        "operation_id": contract.operation_id,
        "owner_service": contract.service_type,
        "method": contract.method.to_ascii_uppercase(),
        "path": bound_path,
        "request": request,
        "before": preflight.get("before").cloned().unwrap_or(serde_json::json!({})),
        "after": preflight.get("after").cloned().unwrap_or(serde_json::Value::Null),
        "access": preflight.get("access").cloned().unwrap_or(serde_json::Value::Null),
        "expected_revision": expected_revision.unwrap_or(serde_json::Value::Null),
        "verification": contract.declaration.get("planning")
            .and_then(|value| value.get("verification"))
            .and_then(serde_json::Value::as_str),
        "dependencies": contract.declaration.get("planning")
            .and_then(|value| value.get("dependencies"))
            .cloned()
            .unwrap_or(serde_json::json!([])),
    }))
}

async fn preflight_owner_step(
    bearer: &str,
    contract: &OwnerOperationContract,
    target_env_id: Uuid,
    proposal: serde_json::Value,
) -> Result<serde_json::Value, (StatusCode, String)> {
    let planning = contract.declaration.get("planning").ok_or((
        StatusCode::UNPROCESSABLE_ENTITY,
        "owner planning declaration is missing".into(),
    ))?;
    let preflight_path = planning
        .get("preflight_path")
        .and_then(serde_json::Value::as_str)
        .ok_or((
            StatusCode::UNPROCESSABLE_ENTITY,
            "resolved owner preflight path is missing".into(),
        ))?;
    let preflight_method = planning
        .get("preflight_method")
        .and_then(serde_json::Value::as_str)
        .ok_or((
            StatusCode::UNPROCESSABLE_ENTITY,
            "resolved owner preflight method is missing".into(),
        ))?;
    let owner_url =
        sentin8::config::Sentin8Config::from_env().platform_domain(&contract.service_type);
    let client = reqwest::Client::builder()
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let preflight = match preflight_method {
        "get" => client.get(format!("https://{owner_url}{preflight_path}")),
        "post" => client.post(format!("https://{owner_url}{preflight_path}")),
        _ => {
            return Err((
                StatusCode::CONFLICT,
                "owner preflight method is unsupported".into(),
            ))
        }
    };
    preflight
        .header(axum::http::header::AUTHORIZATION, bearer)
        .header("X-Sentin8-Env-Id", target_env_id.to_string())
        .query(&[("target_env_id", target_env_id)])
        .json(&serde_json::json!({"operation_id": contract.operation_id, "proposal": proposal}))
        .send()
        .await
        .and_then(|response| response.error_for_status())
        .map_err(|e| {
            (
                StatusCode::CONFLICT,
                format!("owner preflight rejected proposal: {e}"),
            )
        })?
        .json()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("invalid owner preflight result: {e}"),
            )
        })
}

/// Reviewed organization plus first-environment build request.
#[derive(Deserialize, ToSchema)]
pub struct CreateLifecyclePlanRequest {
    /// Organization slug.
    pub org_slug: String,
    /// Organization display name.
    pub org_name: String,
    /// First environment slug.
    pub env_slug: String,
    /// First environment display name.
    pub env_name: String,
}

/// Create a lifecycle plan without mutating Sys.
#[utoipa::path(post, path = "/v1/environment-builds", request_body = CreateLifecyclePlanRequest, responses((status = 200, body = PlanRecord)), security(("sentin8:command:plan:write" = [])), tag = "command")]
pub async fn create_lifecycle_plan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateLifecyclePlanRequest>,
) -> Result<Json<PlanRecord>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:plan:write").await?;
    let env_id = holding_env(&caller)?;
    if env_id != sentin8::config::SYSTEM_ENV_ID {
        return Err((
            StatusCode::FORBIDDEN,
            "lifecycle build plans require the system environment".into(),
        ));
    }
    if body.org_slug.trim().is_empty()
        || body.org_name.trim().is_empty()
        || body.env_slug.trim().is_empty()
        || body.env_name.trim().is_empty()
    {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "organization and environment identity fields are required".into(),
        ));
    }
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    let contracts = fetch_owner_contracts(&state, bearer, env_id).await?;
    let organization = contracts
        .iter()
        .find(|contract| contract.operation_id == "sentin8:sys:organization:create")
        .ok_or((
            StatusCode::CONFLICT,
            "organization lifecycle contract is unavailable".into(),
        ))?;
    let environment = contracts
        .iter()
        .find(|contract| contract.operation_id == "sentin8:sys:environment:create")
        .ok_or((
            StatusCode::CONFLICT,
            "environment lifecycle contract is unavailable".into(),
        ))?;
    let organization_step = owner_step_from_preflight(
        bearer,
        env_id,
        organization,
        serde_json::json!({"slug": body.org_slug, "display_name": body.org_name}),
    )
    .await?;
    let environment_step = owner_step_from_preflight(
        bearer,
        env_id,
        environment,
        serde_json::json!({
            "org_id": "$output:0:id",
            "org_slug": body.org_slug,
            "slug": body.env_slug,
            "display_name": body.env_name
        }),
    )
    .await?;
    let steps = serde_json::Value::Array(topological_steps(vec![
        organization_step,
        environment_step,
    ])?);
    let blueprint = serde_json::json!({
        "kind": "TenantLifecycleBuild",
        "organization": {"slug": body.org_slug, "display_name": body.org_name},
        "environment": {"slug": body.env_slug, "display_name": body.env_name}
    });
    let canonical = serde_json::to_string(&serde_json::json!({
        "hosting_env_id": env_id,
        "blueprint": blueprint,
        "steps": steps,
    }))
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let digest = blake3::hash(canonical.as_bytes()).to_hex().to_string();
    let mut tx = begin_tx(&state, &caller, env_id).await?;
    // Content-addressed like every other plan (DESIGN.md §8 invariant 8):
    // a retried lifecycle build returns the existing plan.
    let existing = sqlx::query(
        "SELECT id, target_env_id, digest, state, steps FROM command.plans WHERE digest = $1 AND env_id = $2",
    )
    .bind(&digest)
    .bind(env_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;
    if let Some(row) = existing {
        let state: String = row.get("state");
        tx.commit().await.map_err(err_db)?;
        if !plan_state_is_reusable(&state) {
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "a plan for this build digest already reached state {state}; change the build request before planning again"
                ),
            ));
        }
        return Ok(Json(PlanRecord {
            id: row.get("id"),
            target_env_id: row.get("target_env_id"),
            digest: row.get("digest"),
            state,
            steps: row.get("steps"),
        }));
    }
    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO command.plans
           (conversation_id, owner_sub, target_org_id, target_env_id, digest, blueprint, steps, expires_at, env_id)
           VALUES (NULL, $1, $2, $3, $4, $5, $6, now() + interval '24 hours', $7)
           RETURNING id"#,
    ).bind(caller.holding_subject())
        .bind(sentin8::config::SYSTEM_ORG_ID)
        .bind(sentin8::config::SYSTEM_ENV_ID)
        .bind(&digest).bind(&blueprint).bind(&steps).bind(env_id)
        .fetch_one(&mut *tx).await.map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(PlanRecord {
        id,
        target_env_id: env_id,
        digest,
        state: "planned".into(),
        steps,
    }))
}

/// Request to create a plan from an accepted draft revision.
#[derive(Deserialize, ToSchema)]
pub struct CreatePlanRequest {
    /// Conversation and draft revision to freeze.
    pub conversation_id: Uuid,
    /// Expected accepted revision.
    pub draft_revision: i64,
}

/// Immutable plan summary.
#[derive(Serialize, ToSchema)]
pub struct PlanRecord {
    /// Plan UUID.
    pub id: Uuid,
    /// Bound target environment.
    pub target_env_id: Uuid,
    /// Canonical digest.
    pub digest: String,
    /// Plan state.
    pub state: String,
    /// Typed steps.
    pub steps: serde_json::Value,
}

/// Create an immutable plan from an accepted draft.
#[utoipa::path(post, path = "/v1/environment-change-plans", request_body = CreatePlanRequest, responses((status = 200, body = PlanRecord)), security(("sentin8:command:plan:write" = [])), tag = "command")]
pub async fn create_plan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreatePlanRequest>,
) -> Result<Json<PlanRecord>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:plan:write").await?;
    let env_id = holding_env(&caller)?;
    let mut read_tx = begin_tx(&state, &caller, env_id).await?;
    let chat = load_chat(&mut read_tx, body.conversation_id, env_id).await?;
    if chat.get::<i64, _>("revision") != body.draft_revision {
        return Err((StatusCode::CONFLICT, "draft revision changed".into()));
    }
    let blueprint: serde_json::Value = chat.get("blueprint");
    let target_org_id: Uuid = chat.get("org_id");
    let target_env_id: Uuid = chat.get("target_env_id");
    let deployment: String = chat.get("deployment");
    read_tx.commit().await.map_err(err_db)?;

    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    let current = fetch_sys_service_state(&state, bearer, target_org_id, target_env_id).await?;
    let parsed = EnvironmentBlueprint::parse_json(
        &serde_json::to_string(&blueprint)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
    )
    .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    let flags: std::collections::BTreeMap<String, bool> = current
        .iter()
        .map(|service| (service.service.clone(), service.enabled.unwrap_or(false)))
        .collect();
    let diffs = parsed
        .service_flag_diff(
            &deployment,
            &deployment_org_slug(&blueprint)?,
            &deployment_env_slug(&blueprint)?,
            &flags,
        )
        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
    let contracts = fetch_owner_contracts(&state, bearer, env_id).await?;
    let mut compiled_steps: Vec<serde_json::Value> = diffs
        .into_iter()
        .map(|(service, previous, desired)| {
            let config = current
                .iter()
                .find(|item| item.service == service)
                .map(|item| item.config.clone())
                .unwrap_or(serde_json::json!({}));
            serde_json::json!({
                "operation_id": "sentin8:sys:service:configure",
                "owner_service": "sentin8:sys",
                "method": "PUT",
                "path": format!("/v1/env/{target_env_id}/services"),
                "request": {"service": service, "enabled": desired, "config": config},
                "before": {"enabled": previous},
                "expected_revision": null
            })
        })
        .collect();
    for (service, settings) in &parsed.services_view() {
        if settings.is_empty() {
            continue;
        }
        let contract = planning_contract(&contracts, "service", Some(service)).ok_or((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("no plannable service-settings contract for {service}"),
        ))?;
        let proposal = serde_json::json!({
            "org_id": target_org_id,
            "env_id": target_env_id,
            "service": service,
            "settings": settings,
        });
        compiled_steps
            .push(owner_step_from_preflight(bearer, target_env_id, contract, proposal).await?);
    }
    for (role, operations) in parsed.roles_view() {
        let mut owners: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for operation in operations {
            owners
                .entry(operation_service(&operation)?)
                .or_default()
                .push(operation);
        }
        for (owner, owner_operations) in owners {
            let contract = planning_contract(&contracts, "role", Some(&owner)).ok_or((
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("no plannable role contract for {role} in {owner}"),
            ))?;
            let proposal = serde_json::json!({
                "org_id": target_org_id,
                "env_id": target_env_id,
                "role": role,
                "operations": owner_operations,
            });
            compiled_steps
                .push(owner_step_from_preflight(bearer, target_env_id, contract, proposal).await?);
        }
    }
    for (operation, constraint) in parsed.rules_view() {
        let owner = operation_service(&operation)?;
        let contract = planning_contract(&contracts, "rule", Some(&owner)).ok_or((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("no plannable rule contract for {owner}"),
        ))?;
        let proposal = serde_json::json!({
            "org_id": target_org_id,
            "env_id": target_env_id,
            "operation": operation,
            "constraint": constraint,
        });
        compiled_steps
            .push(owner_step_from_preflight(bearer, target_env_id, contract, proposal).await?);
    }
    let steps = serde_json::Value::Array(topological_steps(compiled_steps)?);
    let canonical = serde_json::to_string(&serde_json::json!({
        "target_org_id": target_org_id,
        "target_env_id": target_env_id,
        "blueprint": blueprint,
        "steps": steps,
    }))
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let digest = blake3::hash(canonical.as_bytes()).to_hex().to_string();
    let mut tx = begin_tx(&state, &caller, env_id).await?;
    let revision: i64 = load_chat(&mut tx, body.conversation_id, env_id)
        .await?
        .get("revision");
    if revision != body.draft_revision {
        return Err((
            StatusCode::CONFLICT,
            "draft revision changed during preflight".into(),
        ));
    }
    // Idempotent planning (DESIGN.md §8 invariant 8): a plan is
    // content-addressed by (digest, env_id), so planning an UNCHANGED draft
    // again returns the existing plan instead of failing the unique
    // constraint. A plan in a terminal state is not reused - its digest was
    // already decided against; the operator must amend the draft to plan
    // again (a changed draft produces a new digest).
    let existing = sqlx::query(
        "SELECT id, target_env_id, digest, state, steps FROM command.plans WHERE digest = $1 AND env_id = $2",
    )
    .bind(&digest)
    .bind(env_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;
    if let Some(row) = existing {
        let state: String = row.get("state");
        tx.commit().await.map_err(err_db)?;
        if !plan_state_is_reusable(&state) {
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "a plan for this draft digest already reached state {state}; amend the draft before planning again"
                ),
            ));
        }
        return Ok(Json(PlanRecord {
            id: row.get("id"),
            target_env_id: row.get("target_env_id"),
            digest: row.get("digest"),
            state,
            steps: row.get("steps"),
        }));
    }
    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO command.plans
           (conversation_id, owner_sub, target_org_id, target_env_id, digest, blueprint, steps, expires_at, env_id)
           VALUES ($1, $2, $3, $4, $5, $6, $7, now() + interval '24 hours', $8)
           RETURNING id"#,
    )
    .bind(body.conversation_id)
    .bind(caller.holding_subject())
    .bind(target_org_id)
    .bind(target_env_id)
    .bind(&digest)
    .bind(&blueprint)
    .bind(&steps)
    .bind(env_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(PlanRecord {
        id,
        target_env_id,
        digest,
        state: "planned".into(),
        steps,
    }))
}

/// Return one visible immutable plan.
#[utoipa::path(get, path = "/v1/environment-change-plans/{id}", params(("id" = Uuid, Path)), responses((status = 200, body = PlanRecord)), security(("sentin8:command:plan:read" = [])), tag = "command")]
pub async fn get_plan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<PlanRecord>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:plan:read").await?;
    let env_id = holding_env(&caller)?;
    let mut tx = begin_tx(&state, &caller, env_id).await?;
    let row = sqlx::query("SELECT id, target_env_id, digest, state, steps FROM command.plans WHERE id = $1 AND env_id = $2")
        .bind(id).bind(env_id).fetch_optional(&mut *tx).await.map_err(err_db)?
        .ok_or((StatusCode::NOT_FOUND, "plan not found".into()))?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(PlanRecord {
        id,
        target_env_id: row.get("target_env_id"),
        digest: row.get("digest"),
        state: row.get("state"),
        steps: row.get("steps"),
    }))
}

/// Plan approval decision.
#[derive(Deserialize, ToSchema)]
pub struct PlanDecisionRequest {
    /// Exact plan digest being reviewed.
    pub digest: String,
    /// `approved` or `rejected`.
    pub decision: String,
}

/// Record an append-only decision under live Command policy.
#[utoipa::path(post, path = "/v1/environment-change-plans/{id}/decisions", params(("id" = Uuid, Path)), request_body = PlanDecisionRequest, responses((status = 200, body = PlanRecord), (status = 409, description = "Digest mismatch")), security(("sentin8:command:plan:approve" = [])), tag = "command")]
pub async fn decide_plan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<PlanDecisionRequest>,
) -> Result<Json<PlanRecord>, (StatusCode, String)> {
    if !matches!(body.decision.as_str(), "approved" | "rejected") {
        return Err((StatusCode::BAD_REQUEST, "invalid decision".into()));
    }
    let caller = authorize(&state, &headers, "sentin8:command:plan:approve").await?;
    let env_id = holding_env(&caller)?;
    let mut tx = begin_tx(&state, &caller, env_id).await?;
    let plan = sqlx::query("SELECT id, owner_sub, target_env_id, digest, state, steps FROM command.plans WHERE id = $1 AND env_id = $2 FOR UPDATE")
        .bind(id).bind(env_id).fetch_optional(&mut *tx).await.map_err(err_db)?
        .ok_or((StatusCode::NOT_FOUND, "plan not found".into()))?;
    if plan.get::<String, _>("digest") != body.digest {
        return Err((StatusCode::CONFLICT, "plan digest changed".into()));
    }
    if body.decision == "approved" && plan.get::<String, _>("owner_sub") == caller.holding_subject()
    {
        return Err((
            StatusCode::FORBIDDEN,
            "proposer cannot approve the plan".into(),
        ));
    }
    if plan.get::<String, _>("state") != "planned" {
        return Err((
            StatusCode::CONFLICT,
            "plan is not awaiting a decision".into(),
        ));
    }
    sqlx::query("INSERT INTO command.plan_decisions (plan_id, actor_sub, decision, plan_digest, env_id) VALUES ($1,$2,$3,$4,$5)")
        .bind(id).bind(caller.holding_subject()).bind(&body.decision).bind(&body.digest).bind(env_id)
        .execute(&mut *tx).await.map_err(err_db)?;
    sqlx::query("UPDATE command.plans SET state = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(&body.decision)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(PlanRecord {
        id,
        target_env_id: plan.get("target_env_id"),
        digest: body.digest,
        state: body.decision,
        steps: plan.get("steps"),
    }))
}

/// Request to start an approved plan run.
#[derive(Deserialize, ToSchema)]
pub struct CreateRunRequest {
    /// Exact approved plan UUID.
    pub plan_id: Uuid,
    /// Exact plan digest accepted by the client.
    pub digest: String,
}

/// Durable run status.
#[derive(Serialize, ToSchema)]
pub struct RunRecord {
    /// Run UUID.
    pub id: Uuid,
    /// Plan UUID.
    pub plan_id: Uuid,
    /// State.
    pub state: String,
    /// Ordered server-generated step positions.
    pub steps: Vec<i32>,
}

/// Start an approved plan run. Steps are claimed separately by the runner.
#[utoipa::path(post, path = "/v1/environment-change-runs", request_body = CreateRunRequest, responses((status = 200, body = RunRecord)), security(("sentin8:command:run:write" = [])), tag = "command")]
pub async fn create_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateRunRequest>,
) -> Result<Json<RunRecord>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:run:write").await?;
    let env_id = holding_env(&caller)?;
    let mut tx = begin_tx(&state, &caller, env_id).await?;
    let plan = sqlx::query(
        "SELECT digest, state, steps FROM command.plans WHERE id = $1 AND env_id = $2 FOR UPDATE",
    )
    .bind(body.plan_id)
    .bind(env_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?
    .ok_or((StatusCode::NOT_FOUND, "plan not found".into()))?;
    if plan.get::<String, _>("digest") != body.digest
        || plan.get::<String, _>("state") != "approved"
    {
        return Err((
            StatusCode::CONFLICT,
            "plan is not the approved digest".into(),
        ));
    }
    let run_id: Uuid = sqlx::query_scalar(
        "INSERT INTO command.runs (plan_id, actor_sub, env_id) VALUES ($1,$2,$3) RETURNING id",
    )
    .bind(body.plan_id)
    .bind(caller.holding_subject())
    .bind(env_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;
    let plan_steps = plan
        .get::<serde_json::Value, _>("steps")
        .as_array()
        .cloned()
        .unwrap_or_default();
    let step_positions: Vec<i32> = (0..plan_steps.len() as i32).collect();
    let no_steps = plan_steps.is_empty();
    for (position, step) in plan_steps.into_iter().enumerate() {
        let operation_id = step
            .get("operation_id")
            .and_then(serde_json::Value::as_str)
            .ok_or((StatusCode::CONFLICT, "step missing operation_id".into()))?;
        let owner_service = step
            .get("owner_service")
            .and_then(serde_json::Value::as_str)
            .ok_or((StatusCode::CONFLICT, "step missing owner_service".into()))?;
        let method = step
            .get("method")
            .and_then(serde_json::Value::as_str)
            .ok_or((StatusCode::CONFLICT, "step missing method".into()))?;
        let path = step
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or((StatusCode::CONFLICT, "step missing path".into()))?;
        let replay_key = format!("{run_id}:{position}:{operation_id}");
        sqlx::query(r#"INSERT INTO command.run_steps
            (run_id, position, operation_id, owner_service, method, path, request, expected_revision, replay_key, env_id)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)"#)
            .bind(run_id).bind(position as i32).bind(operation_id).bind(owner_service).bind(method).bind(path)
            .bind(step.get("request").cloned().unwrap_or(serde_json::json!({})))
            .bind(step.get("expected_revision").and_then(serde_json::Value::as_str))
            .bind(replay_key).bind(env_id).execute(&mut *tx).await.map_err(err_db)?;
    }
    sqlx::query("UPDATE command.plans SET state = 'applying', updated_at = now() WHERE id = $1")
        .bind(body.plan_id)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(RunRecord {
        id: run_id,
        plan_id: body.plan_id,
        state: if no_steps {
            "verified".into()
        } else {
            "pending".into()
        },
        steps: step_positions,
    }))
}

/// Return one visible run.
#[utoipa::path(get, path = "/v1/environment-change-runs/{id}", params(("id" = Uuid, Path)), responses((status = 200, body = RunRecord)), security(("sentin8:command:run:read" = [])), tag = "command")]
pub async fn get_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<RunRecord>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:run:read").await?;
    let env_id = holding_env(&caller)?;
    let mut tx = begin_tx(&state, &caller, env_id).await?;
    let row =
        sqlx::query("SELECT id, plan_id, state FROM command.runs WHERE id = $1 AND env_id = $2")
            .bind(id)
            .bind(env_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(err_db)?
            .ok_or((StatusCode::NOT_FOUND, "run not found".into()))?;
    let steps = sqlx::query_scalar("SELECT position FROM command.run_steps WHERE run_id = $1 AND env_id = $2 ORDER BY position")
        .bind(id).bind(env_id).fetch_all(&mut *tx).await.map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(RunRecord {
        id,
        plan_id: row.get("plan_id"),
        state: row.get("state"),
        steps,
    }))
}

/// Owner execution result retained with a run step.
#[derive(Serialize, ToSchema)]
pub struct RunStepRecord {
    /// Run UUID.
    pub run_id: Uuid,
    /// Stable ordered position.
    pub position: i32,
    /// Current step state.
    pub state: String,
    /// Owner receipt after a successful authenticated request.
    pub owner_receipt: Option<serde_json::Value>,
}

/// Execute the next concrete, server-generated step under the caller's live authority.
///
/// Completed evidence is reused. Unknown and blocked outcomes are visible and
/// require explicit reconciliation rather than an unconditional replay.
#[utoipa::path(
    post,
    path = "/v1/environment-change-runs/{id}/steps/{position}/execute",
    params(("id" = Uuid, Path), ("position" = i32, Path)),
    responses((status = 200, body = RunStepRecord), (status = 409, description = "Step unavailable or blocked")),
    security(("sentin8:command:run:write" = [])),
    tag = "command"
)]
pub async fn execute_run_step(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((run_id, position)): Path<(Uuid, i32)>,
) -> Result<Json<RunStepRecord>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:run:write").await?;
    let env_id = holding_env(&caller)?;
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    let mut tx = begin_tx(&state, &caller, env_id).await?;
    let step = sqlx::query(
        r#"SELECT s.id, s.owner_service, s.method, s.path, s.request, s.replay_key,
                  s.expected_revision, s.state, s.owner_receipt, r.state AS run_state
           FROM command.run_steps s JOIN command.runs r ON r.id = s.run_id
           WHERE s.run_id = $1 AND s.position = $2 AND s.env_id = $3 FOR UPDATE"#,
    )
    .bind(run_id)
    .bind(position)
    .bind(env_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?
    .ok_or((StatusCode::NOT_FOUND, "run step not found".into()))?;
    let step_state: String = step.get("state");
    if step_state == "completed" {
        return Ok(Json(RunStepRecord {
            run_id,
            position,
            state: step_state,
            owner_receipt: step.get("owner_receipt"),
        }));
    }
    if !matches!(
        step.get::<String, _>("run_state").as_str(),
        "pending" | "applying"
    ) || !matches!(step_state.as_str(), "pending" | "claimed")
    {
        return Err((StatusCode::CONFLICT, "run step is not executable".into()));
    }
    let step_id: Uuid = step.get("id");
    let owner_service: String = step.get("owner_service");
    let method: String = step.get("method");
    let path: String = step.get("path");
    let request: serde_json::Value = step.get("request");
    let replay_key: String = step.get("replay_key");
    let expected_revision: Option<String> = step.get("expected_revision");
    sqlx::query("UPDATE command.run_steps SET state = 'claimed', attempts = attempts + 1, updated_at = now() WHERE id = $1")
        .bind(step_id)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
    sqlx::query("UPDATE command.runs SET state = 'applying', lease_actor = $2, lease_expires_at = now() + interval '5 minutes', updated_at = now() WHERE id = $1")
        .bind(run_id)
        .bind(caller.holding_subject())
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;

    let base = if owner_service == "sentin8:sys" {
        state.config.sys_url.clone()
    } else {
        format!(
            "https://{}",
            sentin8::config::Sentin8Config::from_env().platform_domain(&owner_service)
        )
    };
    if !path.starts_with("/v1/") || path.contains("//") || path.contains("..") {
        return Err((StatusCode::CONFLICT, "stored step path is invalid".into()));
    }
    let client = reqwest::Client::builder()
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let request_builder = match method.as_str() {
        "PUT" => client.put(format!("{base}{path}")),
        "POST" => client.post(format!("{base}{path}")),
        "PATCH" => client.patch(format!("{base}{path}")),
        "DELETE" => client.delete(format!("{base}{path}")),
        _ => return Err((StatusCode::CONFLICT, "stored step method is invalid".into())),
    };
    let mut owner_request = request_builder
        .header(axum::http::header::AUTHORIZATION, bearer)
        // The platform tenancy contract (`x-sentin8-target-env-id`) - the
        // owner's TLS middleware strips `x-sentin8-env-id` and re-derives it
        // from the platform-plane Host mapping (the SYSTEM env).
        .header("x-sentin8-target-env-id", env_id.to_string())
        .header("X-Idempotency-Key", &replay_key);
    if let Some(revision) = expected_revision {
        owner_request = owner_request.header(axum::http::header::IF_MATCH, revision);
    }
    let response = owner_request.json(&request).send().await;

    let owner_result = match response {
        Ok(response) => {
            let status = response.status();
            let receipt = response
                .json::<serde_json::Value>()
                .await
                .unwrap_or_else(|_| serde_json::json!({"status": status.as_u16()}));
            Ok((status.is_success(), receipt, status))
        }
        Err(error) => Err(error.to_string()),
    };
    let mut finish = begin_tx(&state, &caller, env_id).await?;
    match owner_result {
        Ok((true, receipt, _)) => {
            sqlx::query("UPDATE command.run_steps SET state = 'completed', owner_receipt = $2, error = NULL, updated_at = now() WHERE id = $1")
                .bind(step_id).bind(&receipt).execute(&mut *finish).await.map_err(err_db)?;
            sqlx::query("INSERT INTO command.evidence (run_step_id, owner_service, receipt, verified, env_id) VALUES ($1,$2,$3,false,$4) ON CONFLICT (run_step_id, owner_service) DO UPDATE SET receipt = EXCLUDED.receipt")
                .bind(step_id).bind(&owner_service).bind(&receipt).bind(env_id).execute(&mut *finish).await.map_err(err_db)?;
            sqlx::query(
                r#"UPDATE command.runs SET state = CASE
                    WHEN EXISTS (SELECT 1 FROM command.run_steps WHERE run_id = $1 AND state <> 'completed')
                    THEN 'applying' ELSE 'configured' END,
                    lease_actor = NULL, lease_expires_at = NULL, updated_at = now() WHERE id = $1"#,
            ).bind(run_id).execute(&mut *finish).await.map_err(err_db)?;
            finish.commit().await.map_err(err_db)?;
            Ok(Json(RunStepRecord {
                run_id,
                position,
                state: "completed".into(),
                owner_receipt: Some(receipt),
            }))
        }
        Ok((false, receipt, status)) => {
            let message = format!("owner returned HTTP {status}: {receipt}");
            sqlx::query("UPDATE command.run_steps SET state = 'blocked', owner_receipt = $2, error = $3, updated_at = now() WHERE id = $1")
                .bind(step_id).bind(&receipt).bind(&message).execute(&mut *finish).await.map_err(err_db)?;
            sqlx::query("UPDATE command.runs SET state = 'blocked', lease_actor = NULL, lease_expires_at = NULL, updated_at = now() WHERE id = $1")
                .bind(run_id).execute(&mut *finish).await.map_err(err_db)?;
            finish.commit().await.map_err(err_db)?;
            Err((StatusCode::BAD_GATEWAY, message))
        }
        Err(message) => {
            sqlx::query("UPDATE command.run_steps SET state = 'unknown', error = $2, updated_at = now() WHERE id = $1")
                .bind(step_id).bind(&message).execute(&mut *finish).await.map_err(err_db)?;
            sqlx::query("UPDATE command.runs SET state = 'blocked', lease_actor = NULL, lease_expires_at = NULL, updated_at = now() WHERE id = $1")
                .bind(run_id).execute(&mut *finish).await.map_err(err_db)?;
            finish.commit().await.map_err(err_db)?;
            Err((
                StatusCode::BAD_GATEWAY,
                format!("owner outcome is unknown: {message}"),
            ))
        }
    }
}

async fn owner_read_back(
    bearer: &str,
    target_env_id: Uuid,
    contract: &OwnerOperationContract,
    request: &serde_json::Value,
) -> Result<serde_json::Value, (StatusCode, String)> {
    let path = contract
        .declaration
        .get("planning")
        .and_then(|planning| planning.get("read_back_path"))
        .and_then(serde_json::Value::as_str)
        .ok_or((
            StatusCode::CONFLICT,
            "owner read-back path is missing".into(),
        ))?;
    let owner = sentin8::config::Sentin8Config::from_env().platform_domain(&contract.service_type);
    reqwest::Client::builder()
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .get(format!("https://{owner}{path}"))
        .query(&[
            ("target_env_id", target_env_id.to_string()),
            ("operation_id", contract.operation_id.clone()),
            ("request", request.to_string()),
        ])
        .header(axum::http::header::AUTHORIZATION, bearer)
        .header("X-Sentin8-Env-Id", target_env_id.to_string())
        .send()
        .await
        .and_then(|response| response.error_for_status())
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("owner read-back failed: {e}"),
            )
        })?
        .json()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("invalid owner read-back result: {e}"),
            )
        })
}

/// Reconcile one unknown step with the owner's authenticated read-back API.
#[utoipa::path(post, path = "/v1/environment-change-runs/{id}/steps/{position}/resume", params(("id" = Uuid, Path), ("position" = i32, Path)), responses((status = 200, body = RunStepRecord)), security(("sentin8:command:run:write" = [])), tag = "command")]
pub async fn resume_run_step(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((run_id, position)): Path<(Uuid, i32)>,
) -> Result<Json<RunStepRecord>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:run:write").await?;
    let env_id = holding_env(&caller)?;
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    let mut tx = begin_tx(&state, &caller, env_id).await?;
    let step = sqlx::query(
        r#"SELECT s.id, s.operation_id, s.request, s.state, s.owner_receipt,
                  COALESCE(r.lease_expires_at <= now(), false) AS lease_expired
           FROM command.run_steps s JOIN command.runs r ON r.id = s.run_id
          WHERE s.run_id = $1 AND s.position = $2 AND s.env_id = $3"#,
    )
    .bind(run_id)
    .bind(position)
    .bind(env_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?
    .ok_or((StatusCode::NOT_FOUND, "run step not found".into()))?;
    tx.commit().await.map_err(err_db)?;
    let state_name: String = step.get("state");
    if state_name == "completed" {
        return Ok(Json(RunStepRecord {
            run_id,
            position,
            state: state_name,
            owner_receipt: step.get("owner_receipt"),
        }));
    }
    if state_name != "unknown" && !(state_name == "claimed" && step.get::<bool, _>("lease_expired"))
    {
        return Err((
            StatusCode::CONFLICT,
            "only unknown or expired claimed outcomes can be reconciled".into(),
        ));
    }
    let contracts = fetch_owner_contracts(&state, bearer, env_id).await?;
    let operation_id: String = step.get("operation_id");
    let contract = contracts
        .iter()
        .find(|contract| contract.operation_id == operation_id)
        .ok_or((
            StatusCode::CONFLICT,
            "owner contract is no longer visible".into(),
        ))?;
    let evidence = owner_read_back(
        bearer,
        env_id,
        contract,
        &step.get::<serde_json::Value, _>("request"),
    )
    .await?;
    let owner_state = evidence
        .get("state")
        .and_then(serde_json::Value::as_str)
        .ok_or((
            StatusCode::BAD_GATEWAY,
            "owner read-back omitted state".into(),
        ))?;
    let step_id: Uuid = step.get("id");
    let mut update = begin_tx(&state, &caller, env_id).await?;
    match owner_state {
        "present" => {
            sqlx::query("UPDATE command.run_steps SET state = 'completed', owner_receipt = $2, error = NULL, updated_at = now() WHERE id = $1 AND state IN ('unknown','claimed')")
                .bind(step_id).bind(&evidence).execute(&mut *update).await.map_err(err_db)?;
            sqlx::query("INSERT INTO command.evidence (run_step_id, owner_service, receipt, verified, env_id) VALUES ($1,$2,$3,true,$4) ON CONFLICT (run_step_id, owner_service) DO UPDATE SET receipt = EXCLUDED.receipt, verified = true")
                .bind(step_id).bind(&contract.service_type).bind(&evidence).bind(env_id).execute(&mut *update).await.map_err(err_db)?;
        }
        "absent" => {
            sqlx::query("UPDATE command.run_steps SET state = 'pending', error = NULL, updated_at = now() WHERE id = $1 AND state IN ('unknown','claimed')")
                .bind(step_id).execute(&mut *update).await.map_err(err_db)?;
        }
        other => {
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("owner read-back returned invalid state: {other}"),
            ))
        }
    }
    sqlx::query("UPDATE command.runs SET state = 'applying', updated_at = now() WHERE id = $1 AND env_id = $2")
        .bind(run_id).bind(env_id).execute(&mut *update).await.map_err(err_db)?;
    update.commit().await.map_err(err_db)?;
    Ok(Json(RunStepRecord {
        run_id,
        position,
        state: owner_state_to_step(owner_state).into(),
        owner_receipt: (owner_state == "present").then_some(evidence),
    }))
}

fn owner_state_to_step(owner_state: &str) -> &'static str {
    if owner_state == "present" {
        "completed"
    } else {
        "pending"
    }
}

/// Verify all completed steps through their declared owner read-back operation.
#[utoipa::path(post, path = "/v1/environment-change-runs/{id}/verify", params(("id" = Uuid, Path)), responses((status = 200, body = RunRecord)), security(("sentin8:command:run:read" = [])), tag = "command")]
pub async fn verify_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<Uuid>,
) -> Result<Json<RunRecord>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:run:read").await?;
    let env_id = holding_env(&caller)?;
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".into()))?;
    let mut tx = begin_tx(&state, &caller, env_id).await?;
    let run =
        sqlx::query("SELECT id, plan_id, state FROM command.runs WHERE id = $1 AND env_id = $2")
            .bind(run_id)
            .bind(env_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(err_db)?
            .ok_or((StatusCode::NOT_FOUND, "run not found".into()))?;
    let steps = sqlx::query("SELECT id, operation_id, request, state FROM command.run_steps WHERE run_id = $1 AND env_id = $2 ORDER BY position")
        .bind(run_id).bind(env_id).fetch_all(&mut *tx).await.map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    if steps.is_empty()
        || steps
            .iter()
            .any(|step| step.get::<String, _>("state") != "completed")
    {
        return Err((StatusCode::CONFLICT, "run has incomplete steps".into()));
    }
    let contracts = fetch_owner_contracts(&state, bearer, env_id).await?;
    for step in &steps {
        let operation_id: String = step.get("operation_id");
        let contract = contracts
            .iter()
            .find(|contract| contract.operation_id == operation_id)
            .ok_or((
                StatusCode::CONFLICT,
                "owner verification contract is unavailable".into(),
            ))?;
        let evidence = owner_read_back(
            bearer,
            env_id,
            contract,
            &step.get::<serde_json::Value, _>("request"),
        )
        .await?;
        if evidence.get("state").and_then(serde_json::Value::as_str) != Some("present") {
            return Err((
                StatusCode::CONFLICT,
                "owner verification did not confirm the applied state".into(),
            ));
        }
        let mut evidence_tx = begin_tx(&state, &caller, env_id).await?;
        sqlx::query("INSERT INTO command.evidence (run_step_id, owner_service, receipt, verified, env_id) VALUES ($1,$2,$3,true,$4) ON CONFLICT (run_step_id, owner_service) DO UPDATE SET receipt = EXCLUDED.receipt, verified = true")
            .bind(step.get::<Uuid, _>("id")).bind(&contract.service_type).bind(&evidence).bind(env_id)
            .execute(&mut *evidence_tx).await.map_err(err_db)?;
        evidence_tx.commit().await.map_err(err_db)?;
    }
    let mut update = begin_tx(&state, &caller, env_id).await?;
    let plan_id: Uuid = run.get("plan_id");
    let verified_run = sqlx::query("UPDATE command.runs SET state = 'verified', updated_at = now() WHERE id = $1 AND env_id = $2 AND state = 'configured'")
        .bind(run_id).bind(env_id).execute(&mut *update).await.map_err(err_db)?;
    if verified_run.rows_affected() != 1 {
        return Err((
            StatusCode::CONFLICT,
            "run is not configured or changed during verification".into(),
        ));
    }
    sqlx::query("UPDATE command.plans SET state = 'verified', updated_at = now() WHERE id = $1 AND env_id = $2")
        .bind(plan_id).bind(env_id).execute(&mut *update).await.map_err(err_db)?;
    update.commit().await.map_err(err_db)?;
    Ok(Json(RunRecord {
        id: run_id,
        plan_id,
        state: "verified".into(),
        steps: Vec::new(),
    }))
}

/// Cancel a run before it claims more work.
#[utoipa::path(post, path = "/v1/environment-change-runs/{id}/cancel", params(("id" = Uuid, Path)), responses((status = 200, body = RunRecord)), security(("sentin8:command:run:write" = [])), tag = "command")]
pub async fn cancel_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<RunRecord>, (StatusCode, String)> {
    let caller = authorize(&state, &headers, "sentin8:command:run:write").await?;
    let env_id = holding_env(&caller)?;
    let mut tx = begin_tx(&state, &caller, env_id).await?;
    let row = sqlx::query("UPDATE command.runs SET state = 'cancelled', updated_at = now() WHERE id = $1 AND env_id = $2 AND state IN ('pending','blocked') RETURNING id, plan_id, state")
        .bind(id).bind(env_id).fetch_optional(&mut *tx).await.map_err(err_db)?.ok_or((StatusCode::CONFLICT, "run cannot be cancelled".into()))?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(RunRecord {
        id,
        plan_id: row.get("plan_id"),
        state: row.get("state"),
        steps: Vec::new(),
    }))
}

#[cfg(test)]
mod tests {
    use super::{
        bind_owner_path, draft_projection, omitted_pointers, operation_service, planning_contract,
        topological_steps, OwnerOperationContract,
    };

    #[test]
    fn owner_paths_are_bound_and_cannot_traverse() {
        let request = serde_json::json!({"id": "abc/../raw", "revision": 4});
        assert_eq!(
            bind_owner_path("/v1/items/{id}/{revision}", &request).unwrap(),
            "/v1/items/abc%2F..%2Fraw/4"
        );
        assert!(bind_owner_path("/v1/items/{missing}", &request).is_err());
        assert!(bind_owner_path("/v1/../items", &request).is_err());
    }

    #[test]
    fn unknown_vertical_contract_is_selected_without_hardcoded_service_knowledge() {
        let contracts = vec![OwnerOperationContract {
            operation_id: "example:mail:settings:update".into(),
            service_type: "example:mail".into(),
            method: "PUT".into(),
            path: "/v1/settings".into(),
            declaration: serde_json::json!({
                "exposure": "configuration_plannable",
                "planning": {"resource_identity": "service"}
            }),
        }];
        let selected = planning_contract(&contracts, "service", Some("example:mail")).unwrap();
        assert_eq!(selected.operation_id, "example:mail:settings:update");
        assert!(planning_contract(&contracts, "role", Some("example:mail")).is_none());
    }

    #[test]
    fn plans_honor_owner_dependencies_and_reject_cycles() {
        let ordered = topological_steps(vec![
            serde_json::json!({"operation_id":"b", "request": {}, "dependencies":["a"]}),
            serde_json::json!({"operation_id":"a", "request": {}, "dependencies":[]}),
            serde_json::json!({"operation_id":"a", "request": {"resource":"second"}, "dependencies":[]}),
        ]).unwrap();
        assert_eq!(ordered[2]["operation_id"], "b");
        assert!(topological_steps(vec![
            serde_json::json!({"operation_id":"a", "request": {}, "dependencies":["b"]}),
            serde_json::json!({"operation_id":"b", "request": {}, "dependencies":["a"]}),
        ])
        .is_err());
    }

    #[test]
    fn owner_operations_are_qualified_and_exports_are_redacted() {
        assert_eq!(
            operation_service("bank8:payments:instruction:release").unwrap(),
            "bank8:payments"
        );
        assert!(operation_service("payments:release").is_err());
        let blueprint = serde_json::json!({
            "services": {"bank8:payments": {"settings": {"webhook": "secret://key", "limit": 4}}}
        });
        let projection = draft_projection(&blueprint);
        assert_eq!(
            projection["services"]["bank8:payments"]["settings"]["webhook"],
            "<omitted>"
        );
        assert_eq!(
            projection["services"]["bank8:payments"]["settings"]["limit"],
            "<omitted>"
        );
        assert_eq!(
            omitted_pointers(&projection),
            vec![
                "/services/bank8:payments/limit",
                "/services/bank8:payments/webhook"
            ]
        );
    }
}

#[cfg(test)]
mod proposal_parse_tests {
    //! The structured-proposal parser tolerates code fences some local
    //! instruct models wrap JSON in (a 0.5B model answers ```json ... ```).

    use super::parse_proposal_json;

    #[test]
    fn plain_json_parses() {
        assert_eq!(parse_proposal_json(r#"{"explanation":"x"}"#).unwrap()["explanation"], "x");
    }

    #[test]
    fn json_in_code_fences_parses() {
        let fenced = "```json\n{\"explanation\":\"x\",\"open_questions\":[]}\n```";
        let v = parse_proposal_json(fenced).unwrap();
        assert_eq!(v["explanation"], "x");
        assert!(v["open_questions"].is_array());
    }

    #[test]
    fn bare_code_fences_parse() {
        let fenced = "```\n{\"explanation\":\"y\"}\n```";
        assert_eq!(parse_proposal_json(fenced).unwrap()["explanation"], "y");
    }

    #[test]
    fn non_json_is_an_error() {
        assert!(parse_proposal_json("not json at all").is_err());
    }
}

/// Whether an existing plan for the same `(digest, env_id)` may be reused by
/// a repeated plan request (DESIGN.md §8 invariant 8).
///
/// Active/in-flight states are reusable (the request is idempotent); a plan
/// that already reached a terminal state is never re-served - the caller is
/// told to amend the draft.
fn plan_state_is_reusable(state: &str) -> bool {
    matches!(
        state,
        "planned" | "approved" | "applying" | "blocked" | "configured"
    )
}

#[cfg(test)]
mod plan_reuse_tests {
    //! DESIGN.md §8 invariant 8: a repeated plan request reuses an active
    //! plan and refuses a terminal one.

    use super::plan_state_is_reusable;

    #[test]
    fn active_plan_states_are_reusable() {
        for state in ["planned", "approved", "applying", "blocked", "configured"] {
            assert!(plan_state_is_reusable(state), "{state} must be reusable");
        }
    }

    #[test]
    fn terminal_plan_states_are_never_reused() {
        for state in ["rejected", "stale", "cancelled", "verified"] {
            assert!(
                !plan_state_is_reusable(state),
                "{state} must never be reused"
            );
        }
    }
}
