// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Command
// SPDX-License-Identifier: Apache-2.0

//! OpenAPI drift guard for the shared client surface.

use sentin8::shell::drift_guard::{assert_openapi_covers_router, served_routes, spec_pairs};

#[tokio::test]
async fn command_openapi_covers_every_served_route() {
    let router: axum::Router<sentin8_command_server::server::AppState> =
        sentin8_command_server::server::routes(axum::Router::new());
    let served = served_routes(&router);
    let pairs = spec_pairs(
        &<sentin8_command_server::openapi::CommandOpenApi as utoipa::OpenApi>::openapi(),
    );
    assert_openapi_covers_router(&served, &pairs, &[]);
}
