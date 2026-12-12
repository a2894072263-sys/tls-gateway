use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{
        Path, Query, State,
        ws::{Message as AxumWsMessage, WebSocket as AxumWebSocket, WebSocketUpgrade},
    },
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::Semaphore;
use tracing::{error, info};
use wreq::ws::message::Message as WreqWsMessage;

use crate::{
    adapter::{execute_fetch, open_upstream_ws},
    pool::SessionPool,
    profiles::ProfileRegistry,
    protocol::{
        CustomFingerprintOverride, ErrorResponse, FetchRequest, GetSessionCookiesQuery,
        GetSessionCookiesResponse, HealthResponse, ProfileListResponse, ReloadResponse,
        SetSessionCookiesRequest, SetSessionCookiesResponse, WsProxyQuery,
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
            get(get_session_cookies).post(set_session_cookies),
        )
        .route("/v1/ws", get(handle_ws_proxy))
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

async fn get_session_cookies(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    Query(query): Query<GetSessionCookiesQuery>,
) -> Response {
    let include_http_only = query.include_http_only.unwrap_or(true);
    match state
        .pool
        .get_session_cookies(&session_id, query.url.as_deref(), include_http_only)
        .await
    {
        Ok((cookies, cookie_header)) => (
            StatusCode::OK,
            Json(GetSessionCookiesResponse {
                session_id: session_id.trim().to_string(),
                cookies,
                cookie_header,
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("{e:#}"),
                code: "INVALID_COOKIE_QUERY",
            }),
        )
            .into_response(),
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

async fn handle_ws_proxy(
    State(state): State<AppState>,
    Query(query): Query<WsProxyQuery>,
    ws: WebSocketUpgrade,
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

    let headers: Vec<[String; 2]> = match query.headers_b64.as_deref() {
        Some(raw) if !raw.trim().is_empty() => match B64
            .decode(raw.trim())
            .ok()
            .and_then(|b| serde_json::from_slice::<Vec<[String; 2]>>(&b).ok())
        {
            Some(h) => h,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "invalid headers_b64 JSON payload".to_string(),
                        code: "INVALID_WS_HEADERS",
                    }),
                )
                    .into_response();
            }
        },
        _ => Vec::new(),
    };

    let custom_fp: Option<CustomFingerprintOverride> = match query.custom_fp_b64.as_deref() {
        Some(raw) if !raw.trim().is_empty() => match B64
            .decode(raw.trim())
            .ok()
            .and_then(|b| serde_json::from_slice::<CustomFingerprintOverride>(&b).ok())
        {
            Some(fp) => Some(fp),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "invalid custom_fp_b64 JSON payload".to_string(),
                        code: "INVALID_WS_CUSTOM_FP",
                    }),
                )
                    .into_response();
            }
        },
        _ => None,
    };

    let protocols: Vec<String> = query
        .protocols
        .as_deref()
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let session_id = query.session_id.unwrap_or_default();
    let profile = query
        .profile
        .unwrap_or_else(|| "chrome_149_macos".to_string());
    let verify = query.verify.unwrap_or(true);
    let replace_default_headers = query.replace_default_headers.unwrap_or(false);

    let (_, client) = match state
        .pool
        .acquire(
            &session_id,
            &profile,
            custom_fp.as_ref(),
            query.proxy.clone(),
            Vec::new(),
            verify,
            false,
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

    let upstream = match open_upstream_ws(
        &client,
        &query.url,
        &headers,
        &protocols,
        replace_default_headers,
    )
    .await
    {
        Ok(u) => u,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(ErrorResponse {
                    error: format!("{e:#}"),
                    code: "UPSTREAM_WS_ERROR",
                }),
            )
                .into_response();
        }
    };

    let ws = if let Some(negotiated) = upstream
        .protocol()
        .and_then(|hv| hv.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ws.protocols([negotiated.to_string()])
    } else if !protocols.is_empty() {
        ws.protocols(protocols)
    } else {
        ws
    };

    ws.on_upgrade(move |downstream| async move {
        let _guard = permit;
        pump_websocket(downstream, upstream).await;
    })
    .into_response()
}

async fn pump_websocket(
    downstream: AxumWebSocket,
    upstream: wreq::ws::WebSocket,
) {
    let (mut ds_tx, mut ds_rx) = downstream.split();
    let (mut us_tx, mut us_rx) = upstream.split();

    loop {
        tokio::select! {
            msg = ds_rx.next() => {
                match msg {
                    Some(Ok(AxumWsMessage::Text(t))) => {
                        if us_tx.send(WreqWsMessage::text(t.to_string())).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(AxumWsMessage::Binary(b))) => {
                        if us_tx.send(WreqWsMessage::binary(b)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(AxumWsMessage::Ping(p))) => {
                        if us_tx.send(WreqWsMessage::Ping(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(AxumWsMessage::Pong(p))) => {
                        if us_tx.send(WreqWsMessage::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(AxumWsMessage::Close(_))) | None | Some(Err(_)) => {
                        let _ = us_tx.send(WreqWsMessage::Close(None)).await;
                        break;
                    }
                }
            }
            msg = us_rx.next() => {
                match msg {
                    Some(Ok(WreqWsMessage::Text(t))) => {
                        if ds_tx.send(AxumWsMessage::Text(t.as_str().into())).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(WreqWsMessage::Binary(b))) => {
                        if ds_tx.send(AxumWsMessage::Binary(b)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(WreqWsMessage::Ping(p))) => {
                        if ds_tx.send(AxumWsMessage::Ping(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(WreqWsMessage::Pong(p))) => {
                        if ds_tx.send(AxumWsMessage::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(WreqWsMessage::Close(_))) | None | Some(Err(_)) => {
                        let _ = ds_tx.send(AxumWsMessage::Close(None)).await;
                        break;
                    }
                }
            }
        }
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
