// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Command
// SPDX-License-Identifier: Apache-2.0

//! Authentication bridge for Sentin8:Command.

use axum::http::HeaderMap;
use axum::http::StatusCode;

pub use sentin8::auth::client::AuthContext;

/// Verify the bearer token and return its live-authentication claims.
///
/// # Errors
///
/// Returns an authentication error for missing, invalid, or expired tokens.
pub async fn verify(
    config: &crate::config::CommandConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    sentin8::auth::client::verify_bearer_token(&config.auth_client, headers).await
}
