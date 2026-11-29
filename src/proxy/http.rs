use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use crate::dialer::Dialer;
use crate::relay;
use crate::whitelist::Whitelist;

/// HTTP 透明代理
pub struct HttpProxy {
    listen_addrs: Vec<String>,
    dialer: Arc<Dialer>,
    whitelist: Arc<tokio::sync::RwLock<Whitelist>>,
    idle_timeout: Duration,
}

impl HttpProxy {
    pub fn new(
        listen_addrs: Vec<String>,
        dialer: Arc<Dialer>,
        whitelist: Arc<tokio::sync::RwLock<Whitelist>>,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            listen_addrs,
            dialer,
            whitelist,
            idle_timeout,
        }
    }

    /// 启动所有 HTTP 监听
    pub async fn start(self: Arc<Self>) -> Result<()> {
        for addr in &self.listen_addrs {
            let normalized = crate::config::normalize_addr(addr);
            let listener = TcpListener::bind(&normalized).await?;
            info!(addr = %normalized, "HTTP proxy listening");

            let proxy = Arc::clone(&self);
            tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, addr)) => {
                            let p = Arc::clone(&proxy);
                            tokio::spawn(async move {
                                if let Err(e) = p.handle_conn(stream, addr).await {
                                    debug!(error = %e, client = %addr, "HTTP connection error");
                                }
                            });
                        }
                        Err(e) => {
                            warn!(error = %e, "HTTP accept error");
                            super::accept_backoff(&e).await;
                        }
                    }
                }
            });
        }
        Ok(())
    }

    async fn handle_conn(&self, mut stream: TcpStream, addr: SocketAddr) -> Result<()> {
        // 白名单检查
        {
            let wl = self.whitelist.read().await;
            if wl.is_enabled() && !wl.is_allowed(addr.ip()) {
                debug!(client = %addr, "HTTP: client not in whitelist");
                return Ok(());
            }
        }

        // 读取首包
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(
            Duration::from_secs(30),
            stream.read(&mut buf),
        )
        .await??;

        if n == 0 {
            return Ok(());
        }

        let data = &buf[..n];

        // 解析 HTTP 请求
        let (method, host) = match parse_http_request(data) {
            Some(r) => r,
            None => return Ok(()),
        };

        if host.is_empty() {
            return Ok(());
        }

        if method == "CONNECT" {
            self.handle_connect(stream, &host, addr).await
        } else {
            self.handle_http(stream, &host, data, addr).await
        }
    }

    /// CONNECT 隧道
    async fn handle_connect(
        &self,
        mut stream: TcpStream,
        host: &str,
        addr: SocketAddr,
    ) -> Result<()> {
        let target = if host.contains(':') {
            host.to_string()
        } else {
            format!("{}:443", host)
        };

        let backend = self.dialer.dial(&target).await?;

        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;

        info!(client = %addr, host = %host, "CONNECT tunnel");

        relay::relay(stream, backend, self.idle_timeout).await?;
        Ok(())
    }

    /// 普通 HTTP 转发
    async fn handle_http(
        &self,
        stream: TcpStream,
        host: &str,
        data: &[u8],
        addr: SocketAddr,
    ) -> Result<()> {
        let target = if host.contains(':') {
            host.to_string()
        } else {
            format!("{}:80", host)
        };

        let mut backend = self.dialer.dial(&target).await?;

        info!(client = %addr, host = %host, "HTTP relay");

        // 发送原始请求
        backend.write_all(data).await?;

        relay::relay(stream, backend, self.idle_timeout).await?;
        Ok(())
    }
}

/// 解析 HTTP 请求提取 Method 和 Host
fn parse_http_request(data: &[u8]) -> Option<(String, String)> {
    let text = std::str::from_utf8(data).ok()?;
    let mut lines = text.lines();

    let request_line = lines.next()?;
    let parts: Vec<&str> = request_line.splitn(3, ' ').collect();
    if parts.len() < 2 {
        return None;
    }

    let method = parts[0].to_string();
    let mut host = String::new();

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.strip_prefix("Host: ").or_else(|| line.strip_prefix("host: ")) {
            host = value.trim().to_string();
            break;
        }
    }

    // CONNECT 的 host 在请求行
    if method == "CONNECT" && host.is_empty() {
        host = parts[1].to_string();
    }

    if host.is_empty() {
        return None;
    }

    Some((method, host))
}
