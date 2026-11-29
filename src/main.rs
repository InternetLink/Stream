mod api;
mod config;
mod dialer;
mod proxy;
mod relay;
mod whitelist;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use clap::Parser;
use tokio::sync::RwLock;
use tracing::{info, error};
use tracing_subscriber::EnvFilter;

const VERSION: &str = "v4.0.1";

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

    info!("Stream {}", VERSION);

    #[cfg(target_os = "linux")]
    raise_nofile_limit();

    // 创建共享状态
    let idle_timeout = Duration::from_secs(cfg.timeouts.idle);
    let connect_timeout = Duration::from_secs(cfg.timeouts.connect);

    let whitelist = Arc::new(RwLock::new(whitelist::Whitelist::new(&cfg.whitelist)));
    let dialer = Arc::new(dialer::Dialer::new(connect_timeout));
    let active_connections = Arc::new(AtomicU64::new(0));

    // 白名单信息
    {
        let wl = whitelist.read().await;
        if wl.is_enabled() {
            info!(count = wl.count(), "whitelist enabled");
        } else {
            info!("whitelist disabled (allow all)");
        }
    }

    // 启动 TLS 代理
    if !cfg.tcp.tls.is_empty() {
        let tls_proxy = Arc::new(proxy::tls::TlsProxy::new(
            cfg.tcp.tls.clone(),
            Arc::clone(&dialer),
            Arc::clone(&whitelist),
            idle_timeout,
        ));
        if let Err(e) = tls_proxy.start().await {
            error!(error = %e, "TLS proxy start failed");
        }
    }

    // 启动 HTTP 代理
    if !cfg.tcp.http.is_empty() {
        let http_proxy = Arc::new(proxy::http::HttpProxy::new(
            cfg.tcp.http.clone(),
            Arc::clone(&dialer),
            Arc::clone(&whitelist),
            idle_timeout,
        ));
        if let Err(e) = http_proxy.start().await {
            error!(error = %e, "HTTP proxy start failed");
        }
    }

    // 启动管理 API
    if cfg.api.enabled {
        let api_listen = config::normalize_addr(&cfg.api.listen);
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
            let listener = tokio::net::TcpListener::bind(&api_listen).await.unwrap();
            info!(addr = %api_listen, "API server listening");
            axum::serve(listener, router).await.unwrap();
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
    tokio::signal::ctrl_c().await?;
    info!("Shutting down...");

    Ok(())
}

/// 将 RLIMIT_NOFILE 软限制提升到硬限制（Go 运行时会自动做，Rust 不会）。
/// 软限制常见默认值为 1024，而每个 splice 连接占 6 个 fd
#[cfg(target_os = "linux")]
fn raise_nofile_limit() {
    let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) != 0 {
            return;
        }
        if rl.rlim_cur < rl.rlim_max {
            let raised = libc::rlimit { rlim_cur: rl.rlim_max, rlim_max: rl.rlim_max };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                rl.rlim_cur = rl.rlim_max;
            }
        }
    }
    info!(soft = rl.rlim_cur, hard = rl.rlim_max, "open files limit");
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
