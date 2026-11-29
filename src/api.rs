use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json};
use axum::routing::{delete, get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::config::Config;
use crate::whitelist::Whitelist;

/// 白名单最大条目数（防内存溢出）
const MAX_WHITELIST_ENTRIES: usize = 10_000;

/// API 共享状态
pub struct AppState {
    pub config: Config,
    pub whitelist: Arc<RwLock<Whitelist>>,
    pub start_time: Instant,
    pub config_path: String,
    pub active_connections: Arc<std::sync::atomic::AtomicU64>,
}

#[derive(Serialize)]
struct StatusResponse {
    version: &'static str,
    uptime_secs: u64,
    active_connections: u64,
    whitelist_count: usize,
}

#[derive(Serialize)]
struct WhitelistResponse {
    count: usize,
    entries: Vec<String>,
}

#[derive(Deserialize)]
struct AddCidrRequest {
    cidr: String,
}


/// 创建 axum router
pub fn create_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/status", get(status_handler))
        .route("/api/reload", post(reload_handler))
        .route("/api/whitelist", get(whitelist_list))
        .route("/api/whitelist", post(whitelist_add))
        .route("/api/whitelist/{cidr}", delete(whitelist_remove))
        .route("/api/connections", get(connections_handler))
        .with_state(state)
}

/// Bearer token 认证检查
fn check_auth(headers: &HeaderMap, secrets: &[String]) -> bool {
    if secrets.is_empty() {
        return true;
    }

    let auth = match headers.get("authorization") {
        Some(v) => match v.to_str() {
            Ok(s) => s,
            Err(_) => return false,
        },
        None => return false,
    };

    if let Some(token) = auth.strip_prefix("Bearer ") {
        secrets.iter().any(|s| s == token)
    } else {
        false
    }
}

macro_rules! require_auth {
    ($headers:expr, $state:expr) => {
        if !check_auth(&$headers, &$state.config.api.secret) {
            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "unauthorized"}))).into_response();
        }
    };
}

async fn status_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> axum::response::Response {
    require_auth!(headers, state);

    let wl = state.whitelist.read().await;
    let resp = StatusResponse {
        version: "v4.0.1",
        uptime_secs: state.start_time.elapsed().as_secs(),
        active_connections: state.active_connections.load(std::sync::atomic::Ordering::Relaxed),
        whitelist_count: wl.count(),
    };

    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap())).into_response()
}

async fn reload_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> axum::response::Response {
    require_auth!(headers, state);

    match Config::load(&state.config_path) {
        Ok(new_cfg) => {
            let mut wl = state.whitelist.write().await;
            *wl = Whitelist::new(&new_cfg.whitelist);
            info!("config reloaded");
            (StatusCode::OK, Json(serde_json::json!({"message": "reloaded"}))).into_response()
        }
        Err(e) => {
            warn!(error = %e, "reload failed");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response()
        }
    }
}

async fn whitelist_list(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> axum::response::Response {
    require_auth!(headers, state);

    let wl = state.whitelist.read().await;
    let resp = WhitelistResponse {
        count: wl.count(),
        entries: wl.list(),
    };

    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap())).into_response()
}

async fn whitelist_add(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(body): Json<AddCidrRequest>,
) -> axum::response::Response {
    require_auth!(headers, state);

    let mut wl = state.whitelist.write().await;

    // 内存防溢出：限制最大条目数
    if wl.count() >= MAX_WHITELIST_ENTRIES {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": format!("whitelist limit reached (max {})", MAX_WHITELIST_ENTRIES)})),
        ).into_response();
    }

    if wl.add(&body.cidr) {
        info!(cidr = %body.cidr, "whitelist added");
        (StatusCode::OK, Json(serde_json::json!({"message": "added"}))).into_response()
    } else {
        (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid or duplicate CIDR"}))).into_response()
    }
}

async fn whitelist_remove(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Path(cidr): Path<String>,
) -> axum::response::Response {
    require_auth!(headers, state);

    let mut wl = state.whitelist.write().await;
    if wl.remove(&cidr) {
        info!(cidr = %cidr, "whitelist removed");
        (StatusCode::OK, Json(serde_json::json!({"message": "removed"}))).into_response()
    } else {
        (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "CIDR not found"}))).into_response()
    }
}

async fn connections_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> axum::response::Response {
    require_auth!(headers, state);

    let count = state.active_connections.load(std::sync::atomic::Ordering::Relaxed);
    (StatusCode::OK, Json(serde_json::json!({"active": count}))).into_response()
}
