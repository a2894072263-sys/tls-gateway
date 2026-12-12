use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use tokio::sync::Semaphore;
use tracing::{error, info};

use crate::{
    adapter::execute_fetch,
    pool::SessionPool,
    profiles::ProfileRegistry,
    protocol::{
        ErrorResponse, FetchRequest, HealthResponse, ProfileListResponse, ReloadResponse,
        SetSessionCookiesRequest, SetSessionCookiesResponse,
    },
};

#[derive(Clone)]
pub struct AppState {
    pub registry: ProfileRegistry,
    pub pool: SessionPool,
    pub semaphore: Arc<Semaphore>,
    pub max_concurrency: usize,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/profiles", get(list_profiles))
        .route("/v1/profiles/reload", post(reload_profiles))
        .route("/v1/sessions/{session_id}", delete(delete_session))
        .route(
            "/v1/sessions/{session_id}/cookies",
            post(set_session_cookies),
        )
        .route("/v1/fetch", post(handle_fetch))
        .with_state(state)
}

async fn healthz(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        loaded_profiles: state.registry.len(),
        cached_sessions: state.pool.entry_count().await,
        available_concurrency: state.semaphore.available_permits(),
        max_concurrency: state.max_concurrency,
    })
}

async fn list_profiles(State(state): State<AppState>) -> Json<ProfileListResponse> {
    let profiles = state.registry.list();
    Json(ProfileListResponse {
        count: profiles.len(),
        profiles,
    })
}

async fn reload_profiles(State(state): State<AppState>) -> Response {
    match state.registry.reload() {
        Ok(count) => {
            let cleared = state.pool.invalidate_all().await;
            info!(profile_count = count, cleared_sessions = cleared, "profiles reloaded");
            (
                StatusCode::OK,
                Json(ReloadResponse {
                    reloaded: true,
                    profile_count: count,
                    cleared_sessions: cleared,
                }),
            )
                .into_response()
        }
        Err(e) => {
            error!(error = %e, "profile reload failed");
            (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!("{e:#}"),
                    code: "RELOAD_FAILED",
                }),
            )
                .into_response()
        }
    }
}

async fn delete_session(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
) -> Response {
    if session_id == "all" {
        let cleared = state.pool.invalidate_all().await;
        (
            StatusCode::OK,
            Json(serde_json::json!({ "cleared": "all", "approx_count": cleared })),
        )
            .into_response()
    } else {
        state.pool.invalidate_session(&session_id).await;
        (
            StatusCode::OK,
            Json(serde_json::json!({ "cleared": session_id })),
        )
            .into_response()
    }
}

async fn set_session_cookies(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    Json(req): Json<SetSessionCookiesRequest>,
) -> Response {
    match state
        .pool
        .set_session_cookies(&session_id, &req.url, &req.cookies)
        .await
    {
        Ok(added) => (
            StatusCode::OK,
            Json(SetSessionCookiesResponse { session_id, added }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("{e:#}"),
                code: "INVALID_COOKIES",
            }),
        )
            .into_response(),
    }
}

async fn handle_fetch(
    State(state): State<AppState>,
    Json(req): Json<FetchRequest>,
) -> Response {
    let permit = match state.semaphore.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(ErrorResponse {
                    error: "gateway concurrency limit reached".to_string(),
                    code: "CONCURRENCY_LIMIT",
                }),
            )
                .into_response();
        }
    };

    let _guard = permit;

    let (effective_profile, client) = match state
        .pool
        .acquire(
            &req.session_id,
            &req.profile,
            req.custom_fp.as_ref(),
            req.proxy.clone(),
            req.proxy_headers.clone(),
            req.verify,
            req.force_http1,
        )
        .await
    {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!("{e:#}"),
                    code: "CLIENT_INIT_ERROR",
                }),
            )
                .into_response();
        }
    };

    match execute_fetch(&client, &req, &effective_profile).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(ErrorResponse {
                error: format!("{e:#}"),
                code: "UPSTREAM_ERROR",
            }),
        )
            .into_response(),
    }
}
