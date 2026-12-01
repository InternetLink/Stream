mod api;
mod config;
mod dialer;
mod proxy;
mod relay;
mod whitelist;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use clap::Parser;
use tokio::sync::{RwLock, Semaphore};
use tracing::{info, error, warn};
use tracing_subscriber::EnvFilter;

/// 版本号唯一来源：Cargo.toml
const VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

#[derive(Parser)]
#[command(name = "stream", version = VERSION, about = "High-performance IPv4 SNI/HTTP transparent proxy")]
struct Cli {
    /// Config file path
    #[arg(short = 'c', long = "config", default_value = "stream.json")]
    config: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // 加载配置
    let cfg = config::Config::load(&cli.config)?;

    // 初始化日志
    init_logging(&cfg.log);

    // 启动阶段的任何错误（白名单无效、端口绑定失败等）都让进程以非零状态退出
    let result = run(cli, cfg).await;
    if let Err(e) = &result {
        error!("fatal: {:#}", e);
    }
    result
}

async fn run(cli: Cli, cfg: config::Config) -> Result<()> {
    info!("Stream {}", VERSION);

    // 并发上限的自动值依赖提升后的 RLIMIT_NOFILE
    #[cfg(target_os = "linux")]
    let auto_max_connections = raise_nofile_limit().map_or(64, |soft| (soft / 8).max(64));
    #[cfg(not(target_os = "linux"))]
    let auto_max_connections: u64 = 4096;

    let max_connections = match cfg.limits.max_connections {
        0 => auto_max_connections,
        n => n,
    };
    let max_connections = usize::try_from(max_connections)
        .unwrap_or(usize::MAX)
        .min(Semaphore::MAX_PERMITS);
    info!(
        max_connections,
        auto = cfg.limits.max_connections == 0,
        "connection limit"
    );

    // 创建共享状态
    let idle_timeout = Duration::from_secs(cfg.timeouts.idle);
    let connect_timeout = Duration::from_secs(cfg.timeouts.connect);

    let whitelist = Arc::new(RwLock::new(
        whitelist::Whitelist::new(&cfg.whitelist).context("invalid whitelist in config")?,
    ));
    let deny_targets = cfg
        .deny_targets
        .iter()
        .map(|e| whitelist::parse_entry(e).ok_or_else(|| anyhow!("invalid deny_targets entry {:?}", e)))
        .collect::<Result<Vec<_>>>()?;
    if !deny_targets.is_empty() {
        info!(count = deny_targets.len(), "deny_targets loaded");
    }

    if cfg.allow_private_targets {
        warn!("allow_private_targets enabled: clients can reach loopback/private/link-local and this host's own addresses");
    }

    // 未允许私有目标时，这里会为每个地址族选定可靠的本机地址探测方式，都不可用则拒绝启动
    let dialer = Arc::new(dialer::Dialer::new(connect_timeout, cfg.allow_private_targets, deny_targets)?);
    let active_connections = Arc::new(AtomicU64::new(0));
    let tracker = proxy::ConnTracker::new(max_connections, Arc::clone(&active_connections));

    // 白名单信息
    {
        let wl = whitelist.read().await;
        if wl.is_enabled() {
            info!(count = wl.count(), "whitelist enabled");
        } else {
            info!("whitelist disabled (allow all)");
        }
    }

    // 绑定所有 TLS / HTTP 监听地址，任一失败即退出
    let mut listeners = Vec::new();
    if !cfg.tcp.tls.is_empty() {
        let tls = proxy::Proxy::Tls(Arc::new(proxy::tls::TlsProxy::new(
            Arc::clone(&dialer),
            Arc::clone(&whitelist),
            idle_timeout,
        )));
        for addr in &cfg.tcp.tls {
            listeners.push(proxy::ProxyListener::bind(addr, tls.clone()).await?);
        }
    }
    if !cfg.tcp.http.is_empty() {
        let http = proxy::Proxy::Http(Arc::new(proxy::http::HttpProxy::new(
            Arc::clone(&dialer),
            Arc::clone(&whitelist),
            idle_timeout,
        )));
        for addr in &cfg.tcp.http {
            listeners.push(proxy::ProxyListener::bind(addr, http.clone()).await?);
        }
    }

    // 所有监听器共用一个 accept 循环（共享并发许可）
    tokio::spawn(proxy::serve(listeners, tracker));

    // 启动管理 API
    if cfg.api.enabled {
        let api_listen = config::normalize_addr(&cfg.api.listen);
        if cfg.api.secret.is_empty() {
            warn!(addr = %api_listen, "API secret is empty: management API is UNAUTHENTICATED");
        }

        // 先绑定再 spawn，绑定失败直接返回错误
        let listener = tokio::net::TcpListener::bind(&api_listen)
            .await
            .with_context(|| format!("API bind {}", api_listen))?;
        info!(addr = %api_listen, "API server listening");

        let app_state = Arc::new(api::AppState {
            config: cfg,
            whitelist: Arc::clone(&whitelist),
            start_time: Instant::now(),
            config_path: cli.config,
            active_connections: Arc::clone(&active_connections),
        });

        let router = api::create_router(app_state);

        // 限制请求体大小为 1MB（防内存溢出）
        let router = router.layer(axum::extract::DefaultBodyLimit::max(1024 * 1024));

        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, router).await {
                error!(error = %e, "API server error");
            }
        });
    }

    // 运行时统计
    let conn_counter = Arc::clone(&active_connections);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            let count = conn_counter.load(Ordering::Relaxed);
            info!(active_connections = count, "runtime stats");
        }
    });

    info!("Stream {} started", VERSION);

    // 等待关闭信号
    shutdown_signal().await?;
    info!("Shutting down...");

    Ok(())
}

/// 等待 SIGINT，Unix 下同时等待 SIGTERM（systemd stop 发送的是 SIGTERM）
async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            r = tokio::signal::ctrl_c() => r?,
            _ = term.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

/// 将 RLIMIT_NOFILE 软限制提升到硬限制（Go 运行时会自动做，Rust 不会）。
/// 软限制常见默认值为 1024，而每个 splice 连接占 6 个 fd。返回最终生效的软限制
#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)] // rlim_t 在 64 位 Linux 上是 u64，在部分 32 位目标上是 u32
fn raise_nofile_limit() -> Option<u64> {
    let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) != 0 {
            return None;
        }
        if rl.rlim_cur < rl.rlim_max {
            let raised = libc::rlimit { rlim_cur: rl.rlim_max, rlim_max: rl.rlim_max };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                rl.rlim_cur = rl.rlim_max;
            }
        }
    }
    info!(soft = rl.rlim_cur, hard = rl.rlim_max, "open files limit");
    Some(rl.rlim_cur as u64)
}

fn init_logging(log_cfg: &config::LogConfig) {
    let filter = match log_cfg.level.as_str() {
        "debug" => "stream=debug",
        "warn" => "stream=warn",
        "error" => "stream=error",
        "trace" => "stream=trace",
        _ => "stream=info",
    };

    if !log_cfg.filename.is_empty() {
        let dir = std::path::Path::new(&log_cfg.filename)
            .parent()
            .unwrap_or(std::path::Path::new("."));

        if std::fs::create_dir_all(dir).is_err() {
            eprintln!("WARNING: cannot create log dir {:?}, falling back to console", dir);
            tracing_subscriber::fmt()
                .with_env_filter(EnvFilter::new(filter))
                .init();
            return;
        }

        let filename = std::path::Path::new(&log_cfg.filename)
            .file_name()
            .unwrap_or_default()
            .to_str()
            .unwrap_or("stream.log");

        let file_appender = tracing_appender::rolling::never(dir, filename);
        tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::new(filter))
            .with_writer(file_appender)
            .with_ansi(false)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::new(filter))
            .init();
    }
}
