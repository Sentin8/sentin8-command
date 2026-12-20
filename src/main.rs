// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Command
// SPDX-License-Identifier: Apache-2.0

//! Sentin8:Command service binary.

mod admin_ui;
mod auth;
mod blueprint;
mod config;
mod handlers;
mod openapi;
mod registration;
mod server;

use utoipa::OpenApi;

#[cfg_attr(test, allow(dead_code))]
static OPENAPI_DUMP: fn() -> serde_json::Value =
    || serde_json::to_value(openapi::CommandOpenApi::openapi()).unwrap_or(serde_json::Value::Null);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    sentin8::shell::serve(
        sentin8::shell::Sentin8Shell::new("sentin8:command", "SENTIN8_COMMAND")
            .with_registration(registration::print)
            .with_state(server::build_state)
            .with_own_health()
            .with_router(|router, _state| server::routes(router))
            .with_openapi(openapi::CommandOpenApi::openapi()),
    )
    .await
}
