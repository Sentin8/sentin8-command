// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Command
// SPDX-License-Identifier: Apache-2.0

//! Service configuration for Sentin8:Command.

use std::env;

use sentin8::auth::client::{Client as AuthClient, ClientOptions};

/// Runtime configuration and reusable Auth client.
#[derive(Debug, Clone)]
pub struct CommandConfig {
    /// Shared Auth discovery and JWKS client.
    pub auth_client: AuthClient,
    /// Sys owner API base URL.
    pub sys_url: String,
    /// Optional AI structured-inference API base URL.
    pub ai_url: String,
}

impl CommandConfig {
    /// Load Command configuration from the platform environment.
    ///
    /// # Examples
    ///
    /// ```
    /// # std::env::set_var("SENTIN8_AUTH_ISSUER", "https://auth.invalid");
    /// sentin8::tls::crypto::install_platform_provider();
    /// let config = sentin8_command_server::config::CommandConfig::from_env();
    /// assert!(config.sys_url.starts_with("https://"));
    /// ```
    pub fn from_env() -> Self {
        let platform = sentin8::config::Sentin8Config::from_env();
        Self {
            auth_client: AuthClient::new(ClientOptions {
                base_url: platform.sentin8_auth_issuer(),
                ..Default::default()
            }),
            sys_url: env::var("SENTIN8_SYS_URL").unwrap_or_else(|_| platform.sentin8_sys_url()),
            ai_url: env::var("SENTIN8_AI_URL").unwrap_or_else(|_| platform.sentin8_ai_url()),
        }
    }
}
