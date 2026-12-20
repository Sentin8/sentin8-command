// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Command
// SPDX-License-Identifier: Apache-2.0

//! Sentin8:Command owns tenant environment conversations and change state.

#![deny(missing_docs)]

/// Command-owned SDUI definitions and form adapters.
pub mod admin_ui;
/// Authentication bridge.
pub mod auth;
/// Blueprint validation and revisioned draft rules.
pub mod blueprint;
/// Runtime configuration.
pub mod config;
/// Command HTTP handlers.
pub mod handlers;
/// Generated OpenAPI contract.
pub mod openapi;
/// Service registration.
pub mod registration;
/// Server state and routes.
pub mod server;

#[cfg_attr(test, allow(dead_code))]
static OPENAPI_DUMP: fn() -> serde_json::Value = || {
    use utoipa::OpenApi as _;
    serde_json::to_value(openapi::CommandOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
};
