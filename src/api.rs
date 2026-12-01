use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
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


/// 创建 axum router。认证中间件作用于所有请求，先于任何提取器（如 JSON body）执行
pub fn create_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/status", get(status_handler))
        .route("/api/reload", post(reload_handler))
        .route("/api/whitelist", get(whitelist_list))
        .route("/api/whitelist", post(whitelist_add))
        .route("/api/whitelist/{cidr}", delete(whitelist_remove))
        .route("/api/connections", get(connections_handler))
        .layer(middleware::from_fn_with_state(Arc::clone(&state), auth_middleware))
        .with_state(state)
}

async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    if !check_auth(req.headers(), &state.config.api.secret) {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "unauthorized"}))).into_response();
    }
    next.run(req).await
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
        // 与每个 secret 都比较一次，不提前退出
        secrets
            .iter()
            .fold(false, |ok, s| ok | constant_time_eq(s.as_bytes(), token.as_bytes()))
    } else {
        false
    }
}

/// 常量时间比较：耗时只与长度有关，不随首个不同字节的位置变化
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

async fn status_handler(State(state): State<Arc<AppState>>) -> Response {
    let wl = state.whitelist.read().await;
    let resp = StatusResponse {
        version: crate::VERSION,
        uptime_secs: state.start_time.elapsed().as_secs(),
        active_connections: state.active_connections.load(std::sync::atomic::Ordering::Relaxed),
        whitelist_count: wl.count(),
    };

    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap())).into_response()
}

async fn reload_handler(State(state): State<Arc<AppState>>) -> Response {
    // 只重新加载白名单，其他配置需重启生效。
    // 配置和白名单都校验通过才替换；任一失败保留现有白名单
    let loaded = Config::load(&state.config_path).and_then(|cfg| Whitelist::new(&cfg.whitelist));
    match loaded {
        Ok(new_wl) => {
            let empty = !new_wl.is_enabled();
            *state.whitelist.write().await = new_wl;
            info!("config reloaded (whitelist only)");
            if empty {
                warn!("whitelist is empty after reload: ALL clients are allowed");
            }
            (StatusCode::OK, Json(serde_json::json!({"message": "reloaded"}))).into_response()
        }
        Err(e) => {
            warn!(error = %e, "reload failed, keeping current whitelist");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response()
        }
    }
}

async fn whitelist_list(State(state): State<Arc<AppState>>) -> Response {
    let wl = state.whitelist.read().await;
    let resp = WhitelistResponse {
        count: wl.count(),
        entries: wl.list(),
    };

    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap())).into_response()
}

async fn whitelist_add(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AddCidrRequest>,
) -> Response {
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
    State(state): State<Arc<AppState>>,
    Path(cidr): Path<String>,
) -> Response {
    let mut wl = state.whitelist.write().await;
    if wl.remove(&cidr) {
        info!(cidr = %cidr, "whitelist removed");
        if !wl.is_enabled() {
            warn!("whitelist is now empty: ALL clients are allowed");
        }
        (StatusCode::OK, Json(serde_json::json!({"message": "removed"}))).into_response()
    } else {
        (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "CIDR not found"}))).into_response()
    }
}

async fn connections_handler(State(state): State<Arc<AppState>>) -> Response {
    let count = state.active_connections.load(std::sync::atomic::Ordering::Relaxed);
    (StatusCode::OK, Json(serde_json::json!({"active": count}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn state(secrets: &[&str], config_path: &str) -> Arc<AppState> {
        let mut config: Config = serde_json::from_str("{}").unwrap();
        config.api.secret = secrets.iter().map(|s| s.to_string()).collect();
        Arc::new(AppState {
            config,
            whitelist: Arc::new(RwLock::new(Whitelist::new(&["10.0.0.0/8".into()]).unwrap())),
            start_time: Instant::now(),
            config_path: config_path.to_string(),
            active_connections: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        })
    }

    /// 启动 API 并返回监听地址
    async fn serve(state: Arc<AppState>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, create_router(state)).await.unwrap() });
        addr
    }

    /// 发送原始 HTTP 请求，返回状态码
    async fn call(addr: std::net::SocketAddr, method: &str, path: &str, headers: &[&str], body: &str) -> u16 {
        let mut req = format!("{} {} HTTP/1.1\r\nHost: test\r\nConnection: close\r\nContent-Length: {}\r\n", method, path, body.len());
        for h in headers {
            req.push_str(h);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        req.push_str(body);

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        resp.split(' ').nth(1).unwrap().parse().unwrap()
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secret1"));
        assert!(constant_time_eq(b"", b""));
    }

    #[tokio::test]
    async fn test_auth_before_body_extraction() {
        let addr = serve(state(&["s3cret"], "")).await;
        // 无 token + 非法 JSON body：必须先得到 401，而不是 400/415/422
        let json = "content-type: application/json";
        assert_eq!(call(addr, "POST", "/api/whitelist", &[json], "not json").await, 401);
        assert_eq!(call(addr, "POST", "/api/whitelist", &[], "").await, 401);
        // 认证通过后才轮到 body 校验
        let auth = "authorization: Bearer s3cret";
        assert_eq!(call(addr, "POST", "/api/whitelist", &[auth, json], "not json").await, 400);
    }

    #[tokio::test]
    async fn test_auth_tokens() {
        let addr = serve(state(&["first", "second"], "")).await;
        let status = |h: &'static [&'static str]| call(addr, "GET", "/api/status", h, "");
        assert_eq!(status(&[]).await, 401);
        assert_eq!(status(&["authorization: Bearer wrong"]).await, 401);
        assert_eq!(status(&["authorization: second"]).await, 401);
        assert_eq!(status(&["authorization: Bearer first"]).await, 200);
        assert_eq!(status(&["authorization: Bearer second"]).await, 200);
        // 未知路由同样先认证
        assert_eq!(call(addr, "GET", "/nope", &[], "").await, 401);

        // 未配置 secret：不认证
        let open = serve(state(&[], "")).await;
        assert_eq!(call(open, "GET", "/api/status", &[], "").await, 200);
    }

    #[tokio::test]
    async fn test_add_bare_ip_via_api() {
        let st = state(&[], "");
        let addr = serve(Arc::clone(&st)).await;
        let json = "content-type: application/json";
        assert_eq!(call(addr, "POST", "/api/whitelist", &[json], r#"{"cidr":"1.2.3.4"}"#).await, 200);
        assert!(st.whitelist.read().await.is_allowed("1.2.3.4".parse().unwrap()));
        assert_eq!(call(addr, "DELETE", "/api/whitelist/1.2.3.4", &[], "").await, 200);
        assert!(!st.whitelist.read().await.is_allowed("1.2.3.4".parse().unwrap()));
    }

    #[tokio::test]
    async fn test_reload_rejects_bad_whitelist() {
        let path = std::env::temp_dir().join(format!("stream-reload-test-{}.json", std::process::id()));
        std::fs::write(&path, r#"{ "whitelist": ["not-a-cidr"] }"#).unwrap();

        let st = state(&[], path.to_str().unwrap());
        let addr = serve(Arc::clone(&st)).await;
        assert_eq!(call(addr, "POST", "/api/reload", &[], "").await, 500);
        // 原白名单保留，没有退化为“允许所有”
        assert_eq!(st.whitelist.read().await.list(), vec!["10.0.0.0/8"]);

        std::fs::write(&path, r#"{ "whitelist": ["192.168.0.0/16", "8.8.8.8"] }"#).unwrap();
        assert_eq!(call(addr, "POST", "/api/reload", &[], "").await, 200);
        assert_eq!(st.whitelist.read().await.list(), vec!["192.168.0.0/16", "8.8.8.8/32"]);

        let _ = std::fs::remove_file(&path);
    }
}
