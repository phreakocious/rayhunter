//! HTTP Basic auth for the web UI.
//!
//! Auth is opt-in: it is enforced only when both `auth_username` and
//! `auth_password` are set to non-empty values. When unset, the daemon logs a
//! warning at boot and the web UI shows a persistent banner.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use subtle::ConstantTimeEq;

use crate::config::Config;
use crate::server::ServerState;

/// Returns the configured credentials, or None if auth is disabled.
///
/// A half-configured pair (one field set, the other not) disables auth and is
/// reported by `warn_if_unauthenticated`. Failing open is deliberate: locking a
/// user out of a headless device they may not be able to reach physically is
/// worse than the status quo they already had.
pub fn credentials(config: &Config) -> Option<(String, String)> {
    match (&config.auth_username, &config.auth_password) {
        (Some(user), Some(pass)) if !user.is_empty() && !pass.is_empty() => {
            Some((user.clone(), pass.clone()))
        }
        _ => None,
    }
}

/// Logs a warning at boot when the web UI is unauthenticated.
pub fn warn_if_unauthenticated(config: &Config) {
    if credentials(config).is_some() {
        return;
    }
    if config.auth_username.is_some() || config.auth_password.is_some() {
        log::error!(
            "auth_username and auth_password must BOTH be set; auth is DISABLED until both are configured"
        );
    }
    log::warn!(
        "web UI is UNAUTHENTICATED on port {}. Anyone on this network can read your captures and change your configuration. Set auth_username and auth_password in your config to enable HTTP Basic auth.",
        config.port
    );
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Basic realm=\"rayhunter\"")],
        "unauthorized",
    )
        .into_response()
}

pub async fn require_auth(
    State(state): State<Arc<ServerState>>,
    request: Request,
    next: Next,
) -> Response {
    let Some((username, password)) = credentials(&state.config) else {
        return next.run(request).await;
    };

    let Some(header_value) = request.headers().get(header::AUTHORIZATION) else {
        return unauthorized();
    };
    let Ok(header_str) = header_value.to_str() else {
        return unauthorized();
    };
    let Some(encoded) = header_str
        .strip_prefix("Basic ")
        .or_else(|| header_str.strip_prefix("basic "))
    else {
        return unauthorized();
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
        return unauthorized();
    };
    let Ok(decoded) = String::from_utf8(decoded) else {
        return unauthorized();
    };
    let Some((given_user, given_pass)) = decoded.split_once(':') else {
        return unauthorized();
    };

    // Non-short-circuiting `&` so both comparisons always run. ConstantTimeEq
    // on slices of differing length returns 0 without comparing contents,
    // which leaks length only — acceptable here.
    let user_ok: bool = given_user.as_bytes().ct_eq(username.as_bytes()).into();
    let pass_ok: bool = given_pass.as_bytes().ct_eq(password.as_bytes()).into();

    if user_ok & pass_ok {
        next.run(request).await
    } else {
        unauthorized()
    }
}
