pub mod tls;
pub mod http;

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info, warn};

/// 主机名（不含端口）的最大长度
pub const MAX_HOST_LEN: usize = 255;

/// SNI / Host 值的字符检查：非空，只含 ASCII 字母、数字、`.`、`-`、`_`；
/// allow_port_and_ipv6 为 true 时（HTTP Host / CONNECT 目标）另外允许 `[`、`]`、`:`。
/// 这些值由客户端控制且会写入日志，拒绝控制字符等可防日志注入。
/// 长度上限 MAX_HOST_LEN 针对主机部分（不含端口），由调用方在拆分端口后检查
pub fn has_valid_host_chars(s: &str, allow_port_and_ipv6: bool) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'-' | b'_')
                || (allow_port_and_ipv6 && matches!(b, b'[' | b']' | b':'))
        })
}

/// 代理类型，accept 后按监听器分发到对应处理器
#[derive(Clone)]
pub enum Proxy {
    Tls(Arc<tls::TlsProxy>),
    Http(Arc<http::HttpProxy>),
}

impl Proxy {
    fn name(&self) -> &'static str {
        match self {
            Proxy::Tls(_) => "TLS",
            Proxy::Http(_) => "HTTP",
        }
    }

    async fn handle(&self, stream: TcpStream, addr: SocketAddr) -> Result<()> {
        match self {
            Proxy::Tls(p) => p.handle_conn(stream, addr).await,
            Proxy::Http(p) => p.handle_conn(stream, addr).await,
        }
    }
}

/// 已绑定的监听器及其处理器
pub struct ProxyListener {
    listener: TcpListener,
    proxy: Proxy,
}

impl ProxyListener {
    /// 绑定监听地址，失败时返回带地址的错误
    pub async fn bind(addr: &str, proxy: Proxy) -> Result<Self> {
        let normalized = crate::config::normalize_addr(addr);
        let listener = TcpListener::bind(&normalized)
            .await
            .with_context(|| format!("{} proxy bind {}", proxy.name(), normalized))?;
        info!(addr = %normalized, "{} proxy listening", proxy.name());
        Ok(Self { listener, proxy })
    }

    #[cfg(test)]
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

/// 单个 accept 循环服务全部监听器（TLS + HTTP）。
/// 先取一个并发许可，再同时在所有监听器上等待 accept：全局只有这一个许可被空闲等待占用。
/// 许可耗尽时没有任何监听器调用 accept，新连接留在内核 backlog
pub async fn serve(listeners: Vec<ProxyListener>, tracker: ConnTracker) {
    if listeners.is_empty() {
        return;
    }
    // 轮询起点轮转，避免某个监听器持续繁忙时饿死其他监听器
    let mut next = 0;
    loop {
        let Some(permit) = tracker.acquire().await else { return };

        let (idx, result) = std::future::poll_fn(|cx| {
            for k in 0..listeners.len() {
                let i = (next + k) % listeners.len();
                if let Poll::Ready(r) = listeners[i].listener.poll_accept(cx) {
                    return Poll::Ready((i, r));
                }
            }
            Poll::Pending
        })
        .await;
        next = (idx + 1) % listeners.len();

        let proxy = &listeners[idx].proxy;
        match result {
            Ok((stream, addr)) => {
                let guard = tracker.track(permit);
                let proxy = proxy.clone();
                tokio::spawn(async move {
                    let _guard = guard;
                    if let Err(e) = proxy.handle(stream, addr).await {
                        debug!(error = %e, client = %addr, "{} connection error", proxy.name());
                    }
                });
            }
            Err(e) => {
                warn!(error = %e, "{} accept error", proxy.name());
                accept_backoff(&e).await;
            }
        }
    }
}

/// accept 失败后退避。EMFILE 等资源错误时待接受的连接仍留在 backlog，
/// 不等待就重试会立即再次失败，导致 CPU 空转并刷屏日志
pub async fn accept_backoff(e: &io::Error) {
    if !matches!(
        e.kind(),
        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
    ) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// 并发连接限制 + 活动连接计数，所有监听器共享
#[derive(Clone)]
pub struct ConnTracker {
    limit: Arc<Semaphore>,
    active: Arc<AtomicU64>,
}

impl ConnTracker {
    pub fn new(max_connections: usize, active: Arc<AtomicU64>) -> Self {
        Self {
            limit: Arc::new(Semaphore::new(max_connections)),
            active,
        }
    }

    /// 在 accept 之前获取许可：达到上限时在此等待，新连接留在内核 backlog 中，
    /// 而不是 accept 后再因 fd 耗尽失败。信号量从不 close，故不会返回 None
    pub async fn acquire(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.limit).acquire_owned().await.ok()
    }

    /// 连接开始：持有许可并计数，守卫 drop 时归还许可并减计数
    pub fn track(&self, permit: OwnedSemaphorePermit) -> ConnGuard {
        self.active.fetch_add(1, Ordering::Relaxed);
        ConnGuard {
            _permit: permit,
            active: Arc::clone(&self.active),
        }
    }
}

/// 单个连接的 RAII 守卫，生命周期与连接相同
pub struct ConnGuard {
    _permit: OwnedSemaphorePermit,
    active: Arc<AtomicU64>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialer::Dialer;
    use crate::whitelist::Whitelist;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn test_has_valid_host_chars() {
        assert!(has_valid_host_chars("example.com", false));
        assert!(has_valid_host_chars("a-b_c.example.com", false));
        assert!(has_valid_host_chars("EXAMPLE.COM.", false));
        assert!(has_valid_host_chars("_sip._tcp.example.com", false));
        assert!(has_valid_host_chars("xn--fsq.xn--0zwm56d", false));
        assert!(has_valid_host_chars("1.2.3.4", false));
        assert!(!has_valid_host_chars("", false));
        assert!(!has_valid_host_chars("a.com:443", false)); // SNI 不允许端口
        assert!(!has_valid_host_chars("[::1]", false));
        assert!(has_valid_host_chars("a.com:8080", true));
        assert!(has_valid_host_chars("[2001:db8::1]:443", true));
        // 控制字符 / 空白 / 非 ASCII（日志注入）
        for bad in ["a.com\nINFO fake", "a.com\r", "a com", "a.com\t", "a\u{1b}[31m", "例子.com", "a/b", "a@b", "a%0a"] {
            assert!(!has_valid_host_chars(bad, true), "{:?}", bad);
        }
    }

    fn test_proxies(dialer: Arc<Dialer>) -> (Proxy, Proxy) {
        let wl = Arc::new(tokio::sync::RwLock::new(Whitelist::new(&[]).unwrap()));
        let idle = Duration::from_secs(5);
        (
            Proxy::Tls(Arc::new(tls::TlsProxy::new(Arc::clone(&dialer), Arc::clone(&wl), idle))),
            Proxy::Http(Arc::new(http::HttpProxy::new(dialer, wl, idle))),
        )
    }

    /// 启动 TLS + HTTP 两个监听器，返回 (tls 地址, http 地址)
    async fn start_pair(tracker: ConnTracker, dialer: Arc<Dialer>) -> (SocketAddr, SocketAddr) {
        let (tls, http) = test_proxies(dialer);
        let tls_l = ProxyListener::bind("127.0.0.1:0", tls).await.unwrap();
        let http_l = ProxyListener::bind("127.0.0.1:0", http).await.unwrap();
        let addrs = (tls_l.local_addr().unwrap(), http_l.local_addr().unwrap());
        tokio::spawn(serve(vec![tls_l, http_l], tracker));
        addrs
    }

    /// 等待代理关闭连接（读到 EOF 或错误）；在 wait 内未关闭返回 false
    async fn closed_within(stream: &mut TcpStream, wait: Duration) -> bool {
        let mut b = [0u8; 64];
        matches!(tokio::time::timeout(wait, stream.read(&mut b)).await, Ok(Ok(0)) | Ok(Err(_)))
    }

    /// 发送非法首包，代理处理后会立即关闭连接
    async fn probe(addr: SocketAddr, payload: &[u8], wait: Duration) -> bool {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(payload).await.unwrap();
        closed_within(&mut c, wait).await
    }

    const BAD_HTTP: &[u8] = b"garbage\r\n\r\n";
    const BAD_TLS: &[u8] = b"\x17\x03\x03\x00\x01x";

    /// 端到端：CONNECT 指向代理自己的监听地址必须被拒绝，不能形成自环耗尽连接许可。
    /// 地址取本机非回环地址（无则用 127.0.0.1）。注意：普通开发机上该地址通常是私有地址，
    /// 由地址段规则拒绝，并不覆盖本机探测；只有 STREAM_TEST_LOCAL_IP 指定一个配置在本机上的
    /// 非私有地址时（如 Linux 容器中加到 lo 的 203.0.113.7），本测试才验证本机探测路径
    #[tokio::test]
    async fn test_connect_to_own_address_is_refused() {
        let ip = crate::dialer::test_local_ip().unwrap_or(std::net::Ipv4Addr::LOCALHOST.into());
        let active = Arc::new(AtomicU64::new(0));
        let tracker = ConnTracker::new(32, Arc::clone(&active));
        let (_, http) = test_proxies(Arc::new(Dialer::new(Duration::from_secs(2), false, vec![]).unwrap()));
        let Ok(listener) = ProxyListener::bind(&SocketAddr::new(ip, 0).to_string(), http).await else {
            eprintln!("skip: cannot listen on {}", ip);
            return;
        };
        let addr = listener.local_addr().unwrap();
        if crate::dialer::is_blocked_ip(ip) {
            eprintln!("note: {} is in a blocked range; this run covers the range rule, not the local probe", ip);
        }
        tokio::spawn(serve(vec![listener], tracker));

        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(format!("CONNECT {} HTTP/1.1\r\n\r\n", addr).as_bytes()).await.unwrap();
        // 拒绝时直接关闭，不会回 200
        assert!(closed_within(&mut c, Duration::from_secs(2)).await, "self CONNECT must be refused");

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(active.load(Ordering::Relaxed), 0, "no looping connections may remain");
    }

    /// 上限为 1 时两个监听器轮流都能被服务，不需要另一个监听器先有流量
    #[tokio::test]
    async fn test_single_permit_serves_all_listeners() {
        let active = Arc::new(AtomicU64::new(0));
        let tracker = ConnTracker::new(1, Arc::clone(&active));
        let dialer = Arc::new(Dialer::new(Duration::from_secs(2), false, vec![]).unwrap());
        let (tls_addr, http_addr) = start_pair(tracker, dialer).await;

        let w = Duration::from_secs(2);
        for _ in 0..2 {
            assert!(probe(http_addr, BAD_HTTP, w).await, "HTTP not served");
            assert!(probe(tls_addr, BAD_TLS, w).await, "TLS not served");
        }
        for _ in 0..3 {
            assert!(probe(http_addr, BAD_HTTP, w).await, "HTTP not served repeatedly");
        }
        for _ in 0..3 {
            assert!(probe(tls_addr, BAD_TLS, w).await, "TLS not served repeatedly");
        }
    }

    /// 达到上限时不再 accept：新连接留在 backlog，许可归还后才被处理
    #[tokio::test]
    async fn test_limit_reached_leaves_connection_in_backlog() {
        let active = Arc::new(AtomicU64::new(0));
        let tracker = ConnTracker::new(1, Arc::clone(&active));
        let dialer = Arc::new(Dialer::new(Duration::from_secs(2), false, vec![]).unwrap());
        let (tls_addr, http_addr) = start_pair(tracker, dialer).await;

        // A 占住唯一许可：请求头未发完，代理一直在等
        let mut a = TcpStream::connect(http_addr).await.unwrap();
        a.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        for _ in 0..100 {
            if active.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(active.load(Ordering::Relaxed), 1);

        // B 连到另一个监听器：TCP 握手由内核完成，但不会被 accept / 处理
        let mut b = TcpStream::connect(tls_addr).await.unwrap();
        b.write_all(BAD_TLS).await.unwrap();
        assert!(!closed_within(&mut b, Duration::from_millis(300)).await, "B must wait in backlog");
        assert_eq!(active.load(Ordering::Relaxed), 1);

        // A 关闭后许可归还，B 被处理
        drop(a);
        assert!(closed_within(&mut b, Duration::from_secs(2)).await, "B must be served after A closes");
    }

    #[tokio::test]
    async fn test_conn_tracker_limit_and_count() {
        let active = Arc::new(AtomicU64::new(0));
        let tracker = ConnTracker::new(2, Arc::clone(&active));

        let g1 = tracker.track(tracker.acquire().await.unwrap());
        let g2 = tracker.track(tracker.acquire().await.unwrap());
        assert_eq!(active.load(Ordering::Relaxed), 2);

        // 达到上限，第三个许可必须等待
        let pending = tokio::time::timeout(Duration::from_millis(50), tracker.acquire()).await;
        assert!(pending.is_err());

        drop(g1);
        assert_eq!(active.load(Ordering::Relaxed), 1);
        let g3 = tokio::time::timeout(Duration::from_millis(50), tracker.acquire())
            .await
            .expect("permit must be released when guard drops")
            .map(|p| tracker.track(p));
        assert_eq!(active.load(Ordering::Relaxed), 2);

        drop(g2);
        drop(g3);
        assert_eq!(active.load(Ordering::Relaxed), 0);
    }
}
